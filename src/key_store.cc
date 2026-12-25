/*
 * File: key_store.cc
 *
 * Summary:
 *     Thread-safe JSON key-store loader.
 *
 * Description:
 *     Implements LoadKeyStore() and LoadKeyStoreFromBuffer(), which parse a
 *     JSON key document (from disk or from a caller-supplied buffer) and
 *     publish it atomically so that reader threads never see a partially-
 *     loaded store. Uses mutex plus atomic_store for single-writer/multi-
 *     reader pattern. Failed reloads replace the store with a null sentinel.
 *
 * Responsibilities:
 *     - File validation (existence, size, permissions)
 *     - JSON parsing with trailing-data check
 *     - Atomic publish of parsed key store
 *     - Diagnostic logging on open failures
 *
 * Notes:
 *     The null-keystore sentinel ensures failed reloads do not leave stale
 *     data. File size is checked against `c_MaxKeyStoreSize_` from the header.
 */

// Self
#include "key_store.h"

// C
#if defined(_WIN32)
#include <io.h> // _access
#else
#include <unistd.h> // access, R_OK
#endif

// C++
#include <cctype>       // std::isspace
#include <cerrno>       // errno
#include <cstddef>      // size_t
#include <cstdint>      // uintmax_t
#include <cstdio>       // EOF
#include <cstring>      // std::strerror
#include <exception>    // std::exception
#include <filesystem>   // std::filesystem::file_size, std::filesystem::filesystem_error, std::filesystem::is_regular_file, std::filesystem::path, std::filesystem::perms, std::filesystem::perms::group_read, std::filesystem::perms::none, std::filesystem::perms::others_read, std::filesystem::perms::owner_read, std::filesystem::status
#include <fstream>      // std::ifstream
#include <ios>          // std::ios::binary, std::ios::in
#include <memory>       // std::atomic_load, std::atomic_store, std::make_shared, std::shared_ptr
#include <mutex>        // std::lock_guard, std::mutex
#include <sstream>      // std::ostringstream
#include <string>       // std::string
#include <system_error> // std::error_code
#include <utility>      // std::move

// Other libraries
#include <glog/logging.h>    // LOG
#include <nlohmann/json.hpp> // nlohmann::json, nlohmann::json::parse, nlohmann::json::parse_error

// This Project's

// Banned
#include "banned.h"

#if defined(_WIN32)
// @brief Access-mode constant for read permission on Windows.
constexpr int c_AccessReadOk_{4};
// @brief Portable wrapper around `_access()` on Windows.
inline int CheckFileAccess(const char *p_Path, int p_Mode) noexcept {
  return _access(p_Path, p_Mode); // Flawfinder: ignore - _access() is used *only* for diagnostic logging after an ifstream open has already failed. We do not make any security decision based on its result, so the TOCTOU race warning is not relevant.
}
#else
// @brief Access-mode constant for read permission on POSIX systems.
constexpr int c_AccessReadOk_{R_OK};
// @brief Portable wrapper around `access()` on POSIX systems.
inline int CheckFileAccess(const char *p_Path, int p_Mode) noexcept {
  return access(p_Path, p_Mode); // Flawfinder: ignore - access() is used *only* for diagnostic logging after an ifstream open has already failed. We do not make any security decision based on its result, so the TOCTOU race warning is not relevant.
}
#endif

namespace key_store {

// ============================================================================
// Module-level state
// ============================================================================

// @brief The active key store. Always accessed via std::atomic_load /
//        std::atomic_store so that readers never see a torn pointer.
std::shared_ptr<nlohmann::json> g_KeyStore{std::make_shared<nlohmann::json>(nullptr)};

// @brief Guards concurrent calls to LoadKeyStore() LoadKeyStoreFromBuffer().
std::mutex g_KeyStoreLoadMutex;

// ============================================================================
// Internal helpers
// ============================================================================

/*
 * @brief Returns a shared pointer to a JSON `null` sentinel.
 *
 * Used on every error path in LoadKeyStore()/LoadKeyStoreFromBuffer() to
 * atomically reset the store to a well-defined "empty" state.
 *
 * Thread-safe: uses C++11 magic-static initialisation (guaranteed by the
 * standard to occur exactly once, even under concurrent calls).
 */
[[nodiscard]] static std::shared_ptr<nlohmann::json> GetNullKeyStore() noexcept {
  static const std::shared_ptr<nlohmann::json> s_NullKeyStore{std::make_shared<nlohmann::json>(nullptr)};
  return s_NullKeyStore;
}

// ============================================================================
// Public API
// ============================================================================

/*
 * @brief Loads and validates a JSON key-store file, publishing it atomically.
 *
 * Validation steps (in order):
 *   1. Path must be non-empty.
 *   2. Path must refer to an existing regular file.
 *   3. File size must be non-zero and <= c_MaxKeyStoreSize_.
 *   4. File must be openable for reading (with diagnostics on failure).
 *   5. Contents must parse as valid JSON.
 *   6. No trailing data after the JSON object.
 *   7. The root JSON value must be an object (`{}`), not an array or scalar.
 *
 * On any failure the store is reset to a JSON `null` sentinel so that
 * subsequent TryGetKeyData() calls fail cleanly.
 *
 * @param p_Path  Filesystem path to the key-store JSON file.
 * @return true if the file was loaded and validated successfully.
 */
bool LoadKeyStore(const std::filesystem::path &p_Path) noexcept {
  // Serialise concurrent LoadKeyStore calls.
  std::lock_guard<std::mutex> s_Lock(g_KeyStoreLoadMutex);

  // --- Empty path -----------------------------------------------------------
  if (p_Path.empty()) {
    LOG(ERROR) << "Key store path is empty";
    std::atomic_store(&g_KeyStore, GetNullKeyStore());
    return false;
  }

  // --- Existence and type ---------------------------------------------------
  try {
    if (!std::filesystem::is_regular_file(p_Path)) {
      LOG(ERROR) << "Key store path does not exist or is not a regular file: " << p_Path;
      std::atomic_store(&g_KeyStore, GetNullKeyStore());
      return false;
    }
  } catch (const std::filesystem::filesystem_error &e) {
    LOG(ERROR) << "Filesystem error while checking key store path " << p_Path << ": " << e.what();
    std::atomic_store(&g_KeyStore, GetNullKeyStore());
    return false;
  }

  // --- File-size bounds -----------------------------------------------------
  try {
    uintmax_t s_Filesize{std::filesystem::file_size(p_Path)};
    if (s_Filesize == 0) {
      LOG(ERROR) << "Key store file is empty: " << p_Path;
      std::atomic_store(&g_KeyStore, GetNullKeyStore());
      return false;
    }
    if (s_Filesize > c_MaxKeyStoreSize_) {
      LOG(ERROR) << "Key store file is too large (" << s_Filesize << " bytes, max " << c_MaxKeyStoreSize_ << "): " << p_Path;
      std::atomic_store(&g_KeyStore, GetNullKeyStore());
      return false;
    }
  } catch (const std::filesystem::filesystem_error &e) {
    LOG(ERROR) << "Filesystem error while checking key store file size for " << p_Path << ": " << e.what();
    std::atomic_store(&g_KeyStore, GetNullKeyStore());
    return false;
  }

  // --- Open the file --------------------------------------------------------
  std::ifstream s_InputFile(p_Path, std::ios::in | std::ios::binary);
  if (!s_InputFile.is_open()) {
    // Gather as much diagnostic information as possible so that the operator
    // does not need to re-run under strace to figure out why the open failed.
    std::filesystem::perms s_Perms{std::filesystem::perms::none};
    std::error_code s_ErrorCode;
    try {
      s_Perms = std::filesystem::status(p_Path, s_ErrorCode).permissions();
    } catch (const std::filesystem::filesystem_error &e) {
      LOG(ERROR) << "Error getting file status for permissions: " << e.what();
      s_Perms = std::filesystem::perms::none;
    }

    std::string s_AccessMsg;
#if defined(_WIN32) || defined(__unix) || defined(__unix__) || defined(__APPLE__)
#if defined(_WIN32)
    // On Windows path::c_str() returns const wchar_t*; narrow it first.
    int s_AccessResult{CheckFileAccess(p_Path.string().c_str(), c_AccessReadOk_)};
#else
    int s_AccessResult{CheckFileAccess(p_Path.c_str(), c_AccessReadOk_)};
#endif
    // Capture errno immediately - any subsequent call could clobber it.
    int s_SavedErrno{errno};
    if (s_AccessResult == 0) {
      s_AccessMsg = "File is accessible for reading by this process";
    } else {
      std::ostringstream s_OutputStringStream;
      s_OutputStringStream << "File is NOT accessible for reading by this process (" << std::strerror(s_SavedErrno) << ")";
      s_AccessMsg = s_OutputStringStream.str();
    }
#else
    s_AccessMsg = "access() check not available on this platform";
#endif

    if (s_ErrorCode) {
      LOG(ERROR) << "Key store file could not be opened for reading: " << p_Path << ". Filesystem error: " << s_ErrorCode.message() << ". " << s_AccessMsg;
    } else {
      const bool s_HasReadPerm{((s_Perms & std::filesystem::perms::owner_read) != std::filesystem::perms::none || (s_Perms & std::filesystem::perms::group_read) != std::filesystem::perms::none || (s_Perms & std::filesystem::perms::others_read) != std::filesystem::perms::none)};
      LOG(ERROR) << "Key store file could not be opened for reading: " << p_Path << ". Permissions (POSIX bits): " << (s_HasReadPerm ? "readable" : "not readable") << ". " << s_AccessMsg;
    }

    std::atomic_store(&g_KeyStore, GetNullKeyStore());
    return false;
  }

  // --- Parse, trailing-data check, root-type check --------------------------
  try {
    // Brace-init with a single json value invokes the initializer_list ctor on
    // MSVC/MinGW, wrapping the result in an array. Use default-init + assign.
    nlohmann::json s_TempKeyStore{};
    s_TempKeyStore = nlohmann::json::parse(s_InputFile);

    // Consume any trailing whitespace after the JSON document.
    int s_NextChar{s_InputFile.peek()};
    while (s_NextChar != EOF && std::isspace(s_NextChar)) {
      s_InputFile.get();
      s_NextChar = s_InputFile.peek();
    }
    // If we are not at EOF, there is unexpected trailing data.
    if (s_NextChar != EOF) {
      LOG(ERROR) << "Key store file " << p_Path << " contains trailing data after JSON object.";
      std::atomic_store(&g_KeyStore, GetNullKeyStore());
      return false;
    }

    // The root value must be a JSON object so that nested key lookup works.
    if (!s_TempKeyStore.is_object()) {
      LOG(ERROR) << "Key store root is not a JSON object in file: " << p_Path;
      std::atomic_store(&g_KeyStore, GetNullKeyStore());
      return false;
    }

    // Atomically publish the new key store. Uses sequentially-consistent
    // ordering so that any thread calling GetKeyData() immediately after this
    // point is guaranteed to see the new data.
    std::atomic_store(&g_KeyStore, std::make_shared<nlohmann::json>(std::move(s_TempKeyStore)));
  } catch (const nlohmann::json::parse_error &e) {
    LOG(ERROR) << "Failed to parse key store file " << p_Path << ". JSON error: " << e.what();
    std::atomic_store(&g_KeyStore, GetNullKeyStore());
    return false;
  } catch (const std::exception &e) {
    LOG(ERROR) << "Unexpected error while parsing key store file " << p_Path << ": " << e.what();
    std::atomic_store(&g_KeyStore, GetNullKeyStore());
    return false;
  } catch (...) {
    LOG(ERROR) << "Unknown error occurred while parsing key store file: " << p_Path;
    std::atomic_store(&g_KeyStore, GetNullKeyStore());
    return false;
  }

  return true;
}

bool LoadKeyStoreFromBuffer(const unsigned char *p_Data, size_t p_Len) noexcept {
  std::lock_guard<std::mutex> s_Lock(g_KeyStoreLoadMutex);

  if (p_Data == nullptr) {
    LOG(ERROR) << "Key store buffer is NULL";
    std::atomic_store(&g_KeyStore, GetNullKeyStore());
    return false;
  }
  if (p_Len == 0) {
    LOG(ERROR) << "Key store buffer is empty";
    std::atomic_store(&g_KeyStore, GetNullKeyStore());
    return false;
  }
  if (p_Len > c_MaxKeyStoreSize_) {
    LOG(ERROR) << "Key store buffer is too large (" << p_Len << " bytes, max " << c_MaxKeyStoreSize_ << ")";
    std::atomic_store(&g_KeyStore, GetNullKeyStore());
    return false;
  }

  try {
    nlohmann::json s_TempKeyStore{};
    const char *s_Begin{reinterpret_cast<const char *>(p_Data)};
    s_TempKeyStore = nlohmann::json::parse(s_Begin, s_Begin + p_Len);

    if (!s_TempKeyStore.is_object()) {
      LOG(ERROR) << "Key store root is not a JSON object";
      std::atomic_store(&g_KeyStore, GetNullKeyStore());
      return false;
    }

    std::atomic_store(&g_KeyStore, std::make_shared<nlohmann::json>(std::move(s_TempKeyStore)));
  } catch (const nlohmann::json::parse_error &e) {
    LOG(ERROR) << "Failed to parse key store buffer. JSON error: " << e.what();
    std::atomic_store(&g_KeyStore, GetNullKeyStore());
    return false;
  } catch (const std::exception &e) {
    LOG(ERROR) << "Unexpected error while parsing key store buffer: " << e.what();
    std::atomic_store(&g_KeyStore, GetNullKeyStore());
    return false;
  } catch (...) {
    LOG(ERROR) << "Unknown error occurred while parsing key store buffer";
    std::atomic_store(&g_KeyStore, GetNullKeyStore());
    return false;
  }

  return true;
}

bool IsKeyStoreLoaded() noexcept {
  std::shared_ptr<nlohmann::json> s_KeyStore{std::atomic_load(&g_KeyStore)};
  return s_KeyStore && !s_KeyStore->is_null();
}

} // namespace key_store
