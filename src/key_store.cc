/*
 * File: key_store.cc
 *
 * Validate a bounded JSON document before publishing it to concurrent readers.
 */

// Self
#include "key_store.h"

// C
#if !defined(_WIN32)
#include <fcntl.h>    // O_CLOEXEC, O_NOFOLLOW, O_NONBLOCK, O_RDONLY, open
#include <sys/stat.h> // fstat, S_ISREG, stat
#include <unistd.h>   // close, read
#endif

// C++
#include <algorithm>     // std::find
#include <cerrno>        // EINTR, errno
#include <cstddef>       // size_t
#include <cstdint>       // uintmax_t
#include <filesystem>    // std::filesystem::file_size, std::filesystem::is_regular_file, std::filesystem::path, std::filesystem::path::string_type::npos, std::filesystem::path::value_type, std::filesystem::symlink_status
#if defined(_WIN32)
#include <fstream>       // std::ifstream
#include <ios>           // std::ios::binary, std::streamsize
#endif
#include <memory>        // std::atomic_load, std::atomic_store, std::make_shared, std::shared_ptr
#include <mutex>         // std::lock_guard, std::mutex
#include <string>        // std::string
#include <unordered_set> // std::unordered_set
#include <utility>       // std::move
#include <vector>        // std::vector

// Other libraries
#include "nlohmann/json.hpp" // nlohmann::json, nlohmann::json::parse, nlohmann::json::parse_error, nlohmann::json::parse_event_t
#include <glog/logging.h>    // LOG, PLOG

// This Project's

// Banned
#include "banned.h"

namespace key_store {
namespace {

const std::shared_ptr<nlohmann::json> c_EmptyStore_{std::make_shared<nlohmann::json>(nullptr)};

std::shared_ptr<nlohmann::json> Parse(const unsigned char *p_Data, size_t p_Len) {
  if (!p_Data || !p_Len || p_Len > c_MaxKeyStoreSize_) {
    LOG(ERROR) << "Invalid key store buffer or byte count " << p_Len;
    return {};
  }

  // The JSON lexer can treat a raw NUL as end of input. Reject it even
  // after a complete document so that trailing bytes cannot be ignored.
  if (std::find(p_Data, p_Data + p_Len, 0) != p_Data + p_Len) {
    LOG(ERROR) << "Unexpected NUL byte in key store";
    return {};
  }

  // Compare decoded names within each object, including escaped spellings.
  // Without this check a later duplicate silently replaces the earlier key.
  std::vector<std::unordered_set<std::string>> s_Objects;
  bool s_Duplicate{false};
  const auto s_CheckNames{[&](int, nlohmann::json::parse_event_t p_Event, nlohmann::json &p_Value) {
    if (p_Event == nlohmann::json::parse_event_t::object_start) {
      s_Objects.emplace_back();
    } else if (p_Event == nlohmann::json::parse_event_t::object_end) {
      s_Objects.pop_back();
    } else if (p_Event == nlohmann::json::parse_event_t::key && !s_Objects.back().insert(p_Value.get_ref<const std::string &>()).second) {
      s_Duplicate = true;
    }
    return true; }};
  nlohmann::json s_Document{};
  s_Document = nlohmann::json::parse(p_Data, p_Data + p_Len, s_CheckNames);
  if (s_Duplicate) {
    LOG(ERROR) << "Duplicate key store member";
    return {};
  }
  if (!s_Document.is_object()) {
    LOG(ERROR) << "Key store root must be a JSON object";
    return {};
  }
  return std::make_shared<nlohmann::json>(std::move(s_Document));
}

#if !defined(_WIN32)
struct File {
  int fd;
  ~File() {
    if (fd >= 0 && close(fd) != 0) {
      PLOG(ERROR) << "Cannot close key store";
    }
  }
};
#endif

std::shared_ptr<nlohmann::json> ReadFile(const std::filesystem::path &p_Path) {
  if (p_Path.empty() || p_Path.native().find(std::filesystem::path::value_type{}) != std::filesystem::path::string_type::npos) {
    LOG(ERROR) << "Empty or invalid key store path";
    return {};
  }

#if defined(_WIN32)
  if (!std::filesystem::is_regular_file(std::filesystem::symlink_status(p_Path))) {
    LOG(ERROR) << "Expected a regular key store file";
    return {};
  }
  const auto s_Size{std::filesystem::file_size(p_Path)};
  if (!s_Size || s_Size > c_MaxKeyStoreSize_) {
    LOG(ERROR) << "Invalid key store file size " << s_Size;
    return {};
  }
  std::ifstream s_File(p_Path, std::ios::binary);
  std::vector<unsigned char> s_Data(static_cast<size_t>(s_Size) + 1);
  s_File.read(reinterpret_cast<char *>(s_Data.data()), static_cast<std::streamsize>(s_Data.size())); // Flawfinder: ignore - Read length is the allocated vector size, capped at 1 MiB plus one byte.
  if (!s_File.eof() || s_File.bad() || s_File.gcount() != static_cast<std::streamsize>(s_Size)) {
    LOG(ERROR) << "Cannot read complete key store";
    return {};
  }
#else
  // Inspect the opened descriptor, not a path that may change before open.
  const File s_File{open(p_Path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)}; // Flawfinder: ignore - Refuse final symlinks and validate the opened descriptor with fstat before reading.
  if (s_File.fd < 0) {
    PLOG(ERROR) << "Cannot open key store " << p_Path;
    return {};
  }
  struct stat s_Status{};
  if (fstat(s_File.fd, &s_Status) != 0 || !S_ISREG(s_Status.st_mode) || s_Status.st_size <= 0 || static_cast<uintmax_t>(s_Status.st_size) > c_MaxKeyStoreSize_) {
    LOG(ERROR) << "Expected a nonempty regular key store file of at most " << c_MaxKeyStoreSize_ << " bytes";
    return {};
  }
  const size_t s_Size{static_cast<size_t>(s_Status.st_size)};
  // Probe one extra byte so a growing file cannot exceed the cap or be
  // accepted as a valid prefix. Also reject a file shortened during reading.
  std::vector<unsigned char> s_Data(s_Size + 1);
  size_t s_Total{0};
  while (s_Total < s_Data.size()) {
    const auto s_Count{read(s_File.fd, s_Data.data() + s_Total, s_Data.size() - s_Total)}; // Flawfinder: ignore - Each read is limited to the remaining bytes in the vector.
    if (s_Count < 0) {
      if (errno == EINTR) {
        continue;
      }
      PLOG(ERROR) << "Cannot read key store";
      return {};
    }
    if (!s_Count) {
      break;
    }
    s_Total += static_cast<size_t>(s_Count);
  }
  if (s_Total != s_Size) {
    LOG(ERROR) << "Key store size changed during read";
    return {};
  }
#endif
  return Parse(s_Data.data(), static_cast<size_t>(s_Size));
}

} // namespace

std::shared_ptr<nlohmann::json> g_KeyStore{c_EmptyStore_};
std::mutex g_KeyStoreLoadMutex;

// Publish exactly once per attempt, including exceptions. Parser diagnostics
// can quote input tokens, so only report the byte offset.
template <typename Loader, typename... Args>
static bool Reload(Loader p_Load, const Args &...p_Args) noexcept {
  const std::lock_guard<std::mutex> s_Lock{g_KeyStoreLoadMutex};
  std::shared_ptr<nlohmann::json> s_Next;
  try {
    s_Next = p_Load(p_Args...);
  } catch (const nlohmann::json::parse_error &e) {
    LOG(ERROR) << "Invalid key store JSON at byte " << e.byte;
  } catch (...) {
    LOG(ERROR) << "Unable to load key store";
  }
  const bool s_Loaded{static_cast<bool>(s_Next)};
  std::atomic_store(&g_KeyStore, s_Loaded ? std::move(s_Next) : c_EmptyStore_);
  return s_Loaded;
}

bool LoadKeyStore(const std::filesystem::path &p_Path) noexcept {
  return Reload(ReadFile, p_Path);
}

bool LoadKeyStoreFromBuffer(const unsigned char *p_Data, size_t p_Len) noexcept {
  return Reload(Parse, p_Data, p_Len);
}

bool IsKeyStoreLoaded() noexcept {
  const auto s_Current{std::atomic_load(&g_KeyStore)};
  return s_Current && s_Current->is_object();
}

} // namespace key_store
