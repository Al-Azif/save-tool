/*
 * File: common.cc
 *
 * Summary:
 *     Implementation of common utility functions.
 *
 * Description:
 *     Implements magic validation, file I/O helpers, ZIP extraction and
 *     packing, string utilities, path safety checks, and hex dump formatting.
 *
 * Responsibilities:
 *     - Magic byte comparison (CheckMagic)
 *     - File reading and writing (WriteFile, WritePreparedFile)
 *     - ZIP archive extraction and creation
 *     - Path safety validation (IsPathSafe)
 *     - Hex dump formatting (HexDump)
 */

// Self
#include "common.h"

// C
#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h> // CloseHandle, CompareStringOrdinal, CreateFileA, CreateFileMappingA, CSTR_LESS_THAN, DWORD, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_MAP_READ, FILE_SHARE_READ, GENERIC_READ, GetFileAttributesW, GetFileSizeEx, HANDLE, INVALID_FILE_ATTRIBUTES, INVALID_HANDLE_VALUE, LARGE_INTEGER, MapViewOfFile, OPEN_EXISTING, PAGE_READONLY, TRUE, UnmapViewOfFile
#undef ERROR // Windows.h defines ERROR=0; glog uses ERROR as a severity token
#else
#include <fcntl.h>    // open, O_NONBLOCK, O_RDONLY
#include <sys/mman.h> // madvise, MADV_SEQUENTIAL, MAP_FAILED, MAP_PRIVATE, mmap, munmap, PROT_READ
#include <sys/stat.h> // fstat, struct stat, S_ISREG
#include <unistd.h>   // close
#endif

// C++
#include <algorithm>    // std::all_of, std::any_of, std::min, std::sort, std::transform
#include <array>        // std::array
#include <cctype>       // std::isspace
#include <charconv>     // std::from_chars, std::from_chars_result
#include <cstddef>      // size_t
#include <cstdint>      // int64_t, uint32_t, uint64_t, uintmax_t, uintptr_t
#include <cstring>      // std::memcmp
#include <exception>    // std::exception
#include <filesystem>   // std::filesystem::absolute, std::filesystem::canonical, std::filesystem::create_directories, std::filesystem::create_directory, std::filesystem::directory_entry, std::filesystem::equivalent, std::filesystem::exists, std::filesystem::file_size, std::filesystem::file_status, std::filesystem::file_type::not_found, std::filesystem::is_directory, std::filesystem::is_empty, std::filesystem::is_regular_file, std::filesystem::is_symlink, std::filesystem::path, std::filesystem::path::string_type::npos, std::filesystem::path::value_type, std::filesystem::permissions, std::filesystem::recursive_directory_iterator, std::filesystem::remove, std::filesystem::rename, std::filesystem::resize_file, std::filesystem::symlink_status, std::filesystem::u8path, std::filesystem::weakly_canonical
#include <fstream>      // std::ifstream, std::ofstream
#include <functional>   // std::function
#include <ios>          // std::ios::beg, std::ios::binary, std::ios::in, std::ios::out, std::ios::trunc, std::streamoff, std::streamsize
#include <limits>       // std::numeric_limits
#include <map>          // std::map
#include <memory>       // std::unique_ptr
#include <string>       // std::string, std::string::npos, std::to_string
#include <string_view>  // std::string_view, std::string_view::npos
#include <system_error> // std::errc, std::errc::file_exists, std::error_code
#include <vector>       // std::vector

// Other libraries
#include <glog/logging.h> // LOG
#include <zip.h>          // ZIP_CHECKCONS, zip_close, ZIP_CM_STORE, zip_compression_method_supported, ZIP_CREATE, zip_dir_add, zip_discard, ZIP_EM_NONE, zip_fclose, zip_file_add, zip_file_get_external_attributes, zip_file_strerror, zip_file_t, ZIP_FL_ENC_UTF_8, zip_fopen_index, zip_fread, zip_get_num_entries, zip_int64_t, zip_open_from_source, ZIP_OPSYS_UNIX, ZIP_RDONLY, zip_set_file_compression, zip_source_buffer_create, zip_source_close, zip_source_file_create, zip_source_free, zip_source_keep, zip_source_open, zip_source_read, zip_source_stat, zip_source_t, zip_source_win32w_create, ZIP_STAT_COMP_METHOD, ZIP_STAT_ENCRYPTION_METHOD, zip_stat_index, ZIP_STAT_NAME, ZIP_STAT_SIZE, zip_stat_t, zip_strerror, zip_t, ZIP_TRUNCATE, zip_uint32_t, zip_uint64_t, zip_uint8_t

// This Project's

// Banned
#include "banned.h"

// ============================================================================
// Magic validation
// ============================================================================

/*
 * @brief Compares the first @p p_MagicLen bytes of @p p_Input against @p
 *        p_Magic.
 *
 * All three pointer/size preconditions are checked defensively before the
 * comparison. When the comparison fails and @p p_Silent is false, a LOG(ERROR)
 * is emitted; the silent path is used by callers that probe multiple possible
 * magical constants (e.g. the three ZIP variants).
 *
 * We cannot validate that @p p_Input points to a buffer of at least @p
 * p_MagicLen bytes - raw pointers carry no size information. Callers must
 * ensure this themselves. A `strnlen`-based guard was considered but rejected
 * because several magic constants contain embedded NULL bytes, which `strnlen`
 * would interpret as a premature end-of-string.
 */
bool CheckMagic(const unsigned char *p_Input, const char *p_Magic, size_t p_MagicLen, bool p_Silent) {
  if (p_Input == nullptr) {
    if (!p_Silent) {
      LOG(ERROR) << "Input data is NULL";
    }
    return false;
  }
  if (p_Magic == nullptr) {
    if (!p_Silent) {
      LOG(ERROR) << "Input magic is NULL";
    }
    return false;
  }
  if (p_MagicLen == 0) {
    if (!p_Silent) {
      LOG(ERROR) << "Magic length is zero";
    }
    return false;
  }

  if (std::memcmp(p_Input, p_Magic, p_MagicLen) != 0) {
    if (!p_Silent) {
      LOG(ERROR) << "Magic does not match";
    }
    return false;
  }

  return true;
}

namespace {

bool ValidPath(const std::filesystem::path &p_Path) {
  return !p_Path.empty() && p_Path.native().find(std::filesystem::path::value_type{}) == std::filesystem::path::string_type::npos;
}

bool CheckPathStatus(const std::filesystem::path &p_Path, std::filesystem::file_status &p_Status) {
  std::error_code s_Error;
  p_Status = std::filesystem::symlink_status(p_Path, s_Error);
  if (p_Status.type() == std::filesystem::file_type::not_found) {
    return true;
  }
  if (s_Error || std::filesystem::is_symlink(p_Status)) {
    LOG(ERROR) << "Cannot use path or symbolic link: " << p_Path;
    return false;
  }
#ifdef _WIN32
  // Directory junctions are not always reported as symbolic links.
  const DWORD s_Attributes{GetFileAttributesW(p_Path.c_str())};
  if (s_Attributes == INVALID_FILE_ATTRIBUTES || (s_Attributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
    LOG(ERROR) << "Cannot use reparse point: " << p_Path;
    return false;
  }
#endif
  return true;
}

} // namespace

bool CheckMagicFile(const std::filesystem::path &p_FilePath, const char *p_Magic, size_t p_MagicLen, bool p_Silent) {
  if (!ValidPath(p_FilePath) || !p_Magic || !p_MagicLen) {
    if (!p_Silent) {
      LOG(ERROR) << "Missing file path or magic bytes";
    }
    return false;
  }
  std::error_code s_Error;
  if (!std::filesystem::is_regular_file(p_FilePath, s_Error)) {
    if (!p_Silent) {
      LOG(ERROR) << "Expected a regular input file: " << p_FilePath;
    }
    return false;
  }
  std::ifstream s_Input{p_FilePath, std::ios::binary};
  if (!s_Input) {
    if (!p_Silent) {
      LOG(ERROR) << "Unable to open " << p_FilePath;
    }
    return false;
  }
  // Compare bounded chunks so a long signature requires no heap allocation
  // or seek to determine the file size.
  std::array<unsigned char, 4096> s_Buffer;
  for (size_t i{0}; i < p_MagicLen;) {
    const size_t s_Count{std::min(s_Buffer.size(), p_MagicLen - i)};
    if (!s_Input.read(reinterpret_cast<char *>(s_Buffer.data()), static_cast<std::streamsize>(s_Count))) { // Flawfinder: ignore - s_Count is bounded by the array size
      if (!p_Silent) {
        LOG(ERROR) << "Cannot read complete magic from " << p_FilePath;
      }
      return false;
    }
    if (!CheckMagic(s_Buffer.data(), p_Magic + i, s_Count, p_Silent)) {
      return false;
    }
    i += s_Count;
  }
  return true;
}

// ============================================================================
// Buffer utilities
// ============================================================================

bool BuffersOverlap(const unsigned char *p_In, size_t p_InLen, const std::vector<unsigned char> &p_Out) {
  if (!p_In || !p_InLen || p_Out.empty()) {
    return false;
  }
  // Compare address distances on our flat-address targets. Never form an
  // out-of-bounds end pointer or add an untrusted length to an address.
  const uintptr_t s_Input{reinterpret_cast<uintptr_t>(p_In)};
  const uintptr_t s_Output{reinterpret_cast<uintptr_t>(p_Out.data())};
  return s_Input < s_Output ? s_Output - s_Input < p_InLen : s_Input - s_Output < p_Out.size();
}

SemanticVersion::SemanticVersion(const std::string &p_VersionStr) : major{0}, minor{0}, patch{0} {
  const char *s_Next{p_VersionStr.data()};
  const char *s_End{s_Next + p_VersionStr.size()};
  std::array<int, 3> s_Fields{};
  for (size_t i{0}; i < s_Fields.size(); i++) {
    if (i && (s_Next == s_End || *s_Next++ != '.')) {
      return;
    }
    if (s_Next == s_End || *s_Next < '0' || *s_Next > '9') {
      return;
    }
    const std::from_chars_result s_Result{std::from_chars(s_Next, s_End, s_Fields[i])};
    if (s_Result.ec != std::errc{}) {
      return;
    }
    s_Next = s_Result.ptr;
  }
  major = s_Fields[0];
  minor = s_Fields[1];
  patch = s_Fields[2];
}

// ============================================================================
// String utilities
// ============================================================================

/*
 * @brief Returns true if @p p_InputString is empty or consists entirely of
 *        whitespace characters.
 *
 * Uses `std::isspace` with a `static_cast<unsigned char>` to avoid undefined
 * behaviour on negative char values (common on platforms where `char` is
 * signed).
 */
bool IsEmptyString(std::string_view p_InputString) noexcept {
  return p_InputString.empty() || std::all_of(p_InputString.begin(), p_InputString.end(), [](unsigned char c) { return std::isspace(c); });
}

/*
 * @brief Returns true if @p p_Input ends with the substring @p p_Match.
 *
 * Edge cases:
 *   - @p p_Input shorter than @p p_Match -> false (cannot contain it).
 */
bool EndsWith(std::string_view p_Input, std::string_view p_Match) noexcept {
  return p_Input.size() >= p_Match.size() && p_Input.compare(p_Input.size() - p_Match.size(), p_Match.size(), p_Match) == 0;
}

bool StartsWith(std::string_view p_Input, std::string_view p_Match) noexcept {
  return p_Input.size() >= p_Match.size() && p_Input.compare(0, p_Match.size(), p_Match) == 0;
}

// ============================================================================
// File I/O
// ============================================================================

bool CheckDirectoryPath(const std::filesystem::path &p_Root) {
  if (!ValidPath(p_Root)) {
    LOG(ERROR) << "Empty directory path or embedded null";
    return false;
  }
  std::filesystem::path s_Path{p_Root.root_path()};
  for (const std::filesystem::path &l_Part : p_Root.relative_path()) {
    s_Path /= l_Part;
#ifdef __APPLE__
    if (s_Path == "/var") {
      std::error_code s_Error;
      if (std::filesystem::equivalent(s_Path, "/private/var", s_Error) && !s_Error) {
        continue;
      }
    }
#endif
    std::filesystem::file_status s_Status;
    if (!CheckPathStatus(s_Path, s_Status)) {
      return false;
    }
    if (s_Status.type() != std::filesystem::file_type::not_found && !std::filesystem::is_directory(s_Status)) {
      LOG(ERROR) << "Expected a directory at " << s_Path;
      return false;
    }
  }
  return true;
}

bool MappedFile::Open(const std::string &p_Path) {
  this->Close();
  if (p_Path.empty() || p_Path.find('\0') != std::string::npos) {
    LOG(ERROR) << "Invalid mapping path";
    return false;
  }
#if defined(_WIN32)

  HANDLE s_FileHandle{CreateFileA(p_Path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr)};
  if (s_FileHandle == INVALID_HANDLE_VALUE) {
    LOG(ERROR) << "Unable to open " << p_Path;
    return false;
  }

  LARGE_INTEGER s_FileSize{};
  if (!GetFileSizeEx(s_FileHandle, &s_FileSize)) {
    LOG(ERROR) << "Unable to stat " << p_Path;
    CloseHandle(s_FileHandle);
    return false;
  }

  if (s_FileSize.QuadPart <= 0 || static_cast<uintmax_t>(s_FileSize.QuadPart) > std::numeric_limits<size_t>::max()) {
    LOG(ERROR) << "Invalid file size for mapping: " << p_Path;
    CloseHandle(s_FileHandle);
    return false;
  }

  HANDLE s_MapHandle{CreateFileMappingA(s_FileHandle, nullptr, PAGE_READONLY, 0, 0, nullptr)};
  if (s_MapHandle == nullptr) {
    LOG(ERROR) << "Unable to map " << p_Path;
    CloseHandle(s_FileHandle);
    return false;
  }

  const void *s_View{MapViewOfFile(s_MapHandle, FILE_MAP_READ, 0, 0, 0)};
  if (s_View == nullptr) {
    LOG(ERROR) << "Unable to map " << p_Path;
    CloseHandle(s_MapHandle);
    CloseHandle(s_FileHandle);
    return false;
  }

  this->m_Data = static_cast<const unsigned char *>(s_View);
  this->m_Size = static_cast<size_t>(s_FileSize.QuadPart);
  this->m_FileHandle = s_FileHandle;
  this->m_MapHandle = s_MapHandle;

#else

  const int s_Fd{open(p_Path.c_str(), O_RDONLY | O_NONBLOCK)}; // Flawfinder: ignore - readonly mmap only, no file creation or shell/exec semantics; caller validates extracted paths and this is not used to write or alter filesystem state
  if (s_Fd < 0) {
    LOG(ERROR) << "Unable to open " << p_Path;
    return false;
  }

  struct stat s_Stat{};
  if (fstat(s_Fd, &s_Stat) != 0) {
    LOG(ERROR) << "Unable to stat " << p_Path;
    close(s_Fd);
    return false;
  }

  if (!S_ISREG(s_Stat.st_mode) || s_Stat.st_size <= 0 || static_cast<uintmax_t>(s_Stat.st_size) > std::numeric_limits<size_t>::max()) {
    LOG(ERROR) << "Invalid file size for mapping: " << p_Path;
    close(s_Fd);
    return false;
  }

  const void *s_Mapped{mmap(nullptr, s_Stat.st_size, PROT_READ, MAP_PRIVATE, s_Fd, 0)};
  close(s_Fd);
  if (s_Mapped == MAP_FAILED) {
    LOG(ERROR) << "Unable to map " << p_Path;
    return false;
  }

  this->m_Data = static_cast<const unsigned char *>(s_Mapped);
  this->m_Size = static_cast<size_t>(s_Stat.st_size);

#ifdef MADV_SEQUENTIAL
  // Advisory only. A rejected hint does not invalidate the mapping.
  (void)madvise(const_cast<void *>(s_Mapped), this->m_Size, MADV_SEQUENTIAL); // Flawfinder: ignore - madvise requires void* but only updates the kernel access hint
#endif

#endif
  return true;
}

void MappedFile::Close() {
#if defined(_WIN32)
  if (this->m_Data != nullptr) {
    UnmapViewOfFile(this->m_Data);
    this->m_Data = nullptr;
    this->m_Size = 0;
  }
  if (this->m_MapHandle != nullptr) {
    CloseHandle(static_cast<HANDLE>(this->m_MapHandle));
    this->m_MapHandle = nullptr;
  }
  if (this->m_FileHandle != nullptr) {
    CloseHandle(static_cast<HANDLE>(this->m_FileHandle));
    this->m_FileHandle = nullptr;
  }
#else
  if (this->m_Data != nullptr) {
    munmap(const_cast<unsigned char *>(this->m_Data), this->m_Size); // Flawfinder: ignore - const_cast is required by the munmap signature; the pages are not modified
    this->m_Data = nullptr;
    this->m_Size = 0;
  }
#endif
}

const unsigned char *MappedFile::Data() const {
  return this->m_Data;
}

size_t MappedFile::Size() const {
  return this->m_Size;
}

MappedFile::~MappedFile() {
  this->Close();
}

namespace {

constexpr uint64_t c_MaxOffset_{std::numeric_limits<std::streamoff>::max()};

bool PrepareDestination(const std::filesystem::path &p_Path, bool p_Create, std::filesystem::file_status &p_Status) {
  if (!ValidPath(p_Path) || !p_Path.has_filename()) {
    LOG(ERROR) << "Invalid output path";
    return false;
  }
  std::error_code s_Error;
  const std::filesystem::path s_Parent{p_Path.parent_path()};
  if (!s_Parent.empty() && !CheckDirectoryPath(s_Parent)) {
    return false;
  }
  if (p_Create && !s_Parent.empty()) {
    std::filesystem::create_directories(s_Parent, s_Error);
    if (s_Error) {
      LOG(ERROR) << "Cannot create directory " << s_Parent << ": " << s_Error.message();
      return false;
    }
  }
  p_Status = std::filesystem::symlink_status(p_Path, s_Error);
  if (p_Status.type() == std::filesystem::file_type::not_found && p_Create) {
    return true;
  }
  if (s_Error || !std::filesystem::is_regular_file(p_Status)) {
    LOG(ERROR) << "Expected a regular output file: " << p_Path;
    return false;
  }
  return true;
}

bool WriteBytes(std::ofstream &p_File, const unsigned char *p_Data, size_t p_Len) {
  while (p_Len) {
    const size_t s_Count{std::min(p_Len, static_cast<size_t>(std::numeric_limits<std::streamsize>::max()))};
    if (!p_File.write(reinterpret_cast<const char *>(p_Data), static_cast<std::streamsize>(s_Count))) {
      return false;
    }
    p_Len -= s_Count;
    p_Data += s_Count;
  }
  return true;
}

// Claim a sibling directory exclusively. A failed or throwing exporter can
// only leave its own staging file to clean up, never the previous output.
class PreparedOutput {
public:
  PreparedOutput() = default;
  PreparedOutput(const PreparedOutput &) = delete;
  PreparedOutput &operator=(const PreparedOutput &) = delete;

  ~PreparedOutput() {
    if (m_Dir.empty()) {
      return;
    }
    std::error_code s_Error;
    if (!m_File.empty()) {
      std::filesystem::remove(m_File, s_Error);
      if (s_Error) {
        LOG(ERROR) << "Cannot remove partial file " << m_File << ": " << s_Error.message();
      }
    }
    std::filesystem::remove(m_Dir, s_Error);
    if (s_Error) {
      LOG(ERROR) << "Cannot remove staging directory " << m_Dir << ": " << s_Error.message();
    }
  }

  bool Initialize(const std::filesystem::path &p_Path, const std::filesystem::file_status &p_Status, size_t p_OutputSize, std::ofstream &p_File) {
    if (!Create(p_Path)) {
      return false;
    }
    // New, sequential ZIP outputs need only one open and no resize.
    if (!p_OutputSize && !std::filesystem::is_regular_file(p_Status)) {
      p_File = std::ofstream{m_File, std::ios::binary};
      if (!p_File) {
        LOG(ERROR) << "Cannot create staged output for " << p_Path;
        return false;
      }
      return true;
    }
    // Resize before reopening for patching. Unwritten regions read as zeros.
    std::ofstream s_Empty{m_File, std::ios::binary};
    s_Empty.close();
    if (!s_Empty) {
      LOG(ERROR) << "Cannot create staged output for " << p_Path;
      return false;
    }
    std::error_code s_Error;
    if (std::filesystem::is_regular_file(p_Status)) {
      std::filesystem::permissions(m_File, p_Status.permissions(), s_Error);
      if (s_Error) {
        LOG(ERROR) << "Cannot copy permissions for " << p_Path << ": " << s_Error.message();
        return false;
      }
    }
    std::filesystem::resize_file(m_File, p_OutputSize, s_Error);
    if (s_Error) {
      LOG(ERROR) << "Cannot size output for " << p_Path << ": " << s_Error.message();
      return false;
    }
    p_File = std::ofstream{m_File, std::ios::out | std::ios::in | std::ios::binary};
    if (!p_File) {
      LOG(ERROR) << "Cannot open staged output for " << p_Path;
      return false;
    }
    return true;
  }

  const std::filesystem::path &Path() const {
    return m_File;
  }

  bool Publish(const std::filesystem::path &p_Path) {
    std::error_code s_Error;
    std::filesystem::rename(m_File, p_Path, s_Error);
    if (s_Error) {
      LOG(ERROR) << "Cannot publish " << p_Path << ": " << s_Error.message();
      return false;
    }
    m_File.clear();
    return true;
  }

private:
  bool Create(const std::filesystem::path &p_Path) {
    std::error_code s_Error;
    for (size_t i{0}; i < 128; i++) {
      std::filesystem::path s_Candidate{p_Path.parent_path() / (".prepared-" + std::to_string(i))};
      if (s_Candidate == p_Path) {
        continue;
      }
      if (std::filesystem::create_directory(s_Candidate, s_Error)) {
        m_Dir.swap(s_Candidate);
        m_File = m_Dir / "output";
        return true;
      }
      if (s_Error && s_Error != std::errc::file_exists) {
        LOG(ERROR) << "Cannot stage " << p_Path << ": " << s_Error.message();
        return false;
      }
    }
    LOG(ERROR) << "No free staging directory for " << p_Path;
    return false;
  }

  std::filesystem::path m_Dir;
  std::filesystem::path m_File;
};

} // namespace

bool WriteFile(const unsigned char *p_Input, size_t p_InputLen, const std::filesystem::path &p_OutputPath, int64_t p_Offset) {
  if ((!p_Input && p_InputLen) || p_Offset < 0 || static_cast<uint64_t>(p_Offset) > c_MaxOffset_ || p_InputLen > c_MaxOffset_ - static_cast<uint64_t>(p_Offset)) {
    LOG(ERROR) << "Invalid output buffer, offset or length";
    return false;
  }
  std::filesystem::file_status s_Status;
  if (!PrepareDestination(p_OutputPath, p_Offset == 0, s_Status)) {
    return false;
  }
  std::ofstream s_File{p_OutputPath, std::ios::binary | std::ios::out | (p_Offset ? std::ios::in : std::ios::trunc)};
  if (!s_File || (p_Offset && !s_File.seekp(static_cast<std::streamoff>(p_Offset), std::ios::beg))) {
    LOG(ERROR) << "Cannot open or seek in " << p_OutputPath;
    return false;
  }
  if (!WriteBytes(s_File, p_Input, p_InputLen)) {
    LOG(ERROR) << "Failed to write " << p_OutputPath;
    return false;
  }
  s_File.close();
  if (!s_File) {
    LOG(ERROR) << "Failed to close " << p_OutputPath;
    return false;
  }
  return true;
}

bool WritePreparedFile(const std::filesystem::path &p_Path, const std::function<bool(const std::function<bool(size_t p_OutputSize)> &p_Prepare, const std::function<bool(uint64_t p_Offset, const unsigned char *p_Data, size_t p_Len)> &p_WriteAt)> &p_Export) {
  if (!p_Export) {
    LOG(ERROR) << "Chunk writer is empty";
    return false;
  }
  std::filesystem::file_status s_Status;
  if (!PrepareDestination(p_Path, true, s_Status)) {
    return false;
  }

  // Declare the stream after its owner so it closes before cleanup.
  PreparedOutput s_Staged;
  std::ofstream s_File;
  size_t s_Size{0};
  uint64_t s_Position{0};
  bool s_Failed{false};
  const auto s_Prepare{[&](size_t p_OutputSize) {
    if (s_Failed || s_File.is_open() || p_OutputSize > c_MaxOffset_) {
      LOG(ERROR) << "Repeated preparation or invalid output size";
      s_Failed = true;
      return false;
    }
    if (!s_Staged.Initialize(p_Path, s_Status, p_OutputSize, s_File)) {
      s_Failed = true;
      return false;
    }
    s_Size = p_OutputSize;
    return true; }};

  const auto s_WriteAt{[&](uint64_t p_Offset, const unsigned char *p_Data, size_t p_Len) {
    if (s_Failed || !s_File.is_open() || p_Offset > s_Size || p_Len > s_Size - p_Offset || (!p_Data && p_Len)) {
      LOG(ERROR) << "Invalid prepared write at offset " << p_Offset << " of length " << p_Len;
      s_Failed = true;
      return false;
    }
    if (!p_Len) {
      return true;
    }
    if ((s_Position != p_Offset && !s_File.seekp(static_cast<std::streamoff>(p_Offset),std::ios::beg)) || !WriteBytes(s_File,p_Data,p_Len)) {
      LOG(ERROR) << "Cannot write to " << p_Path << " at offset " << p_Offset;
      s_Failed = true;
      return false;
    }
    s_Position = p_Offset + p_Len;
    return true; }};

  if (!p_Export(s_Prepare, s_WriteAt) || s_Failed || !s_File.is_open()) {
    LOG(ERROR) << "Incomplete export to " << p_Path;
    return false;
  }
  s_File.close();
  if (!s_File) {
    LOG(ERROR) << "Failed to close staged output for " << p_Path;
    return false;
  }
  return s_Staged.Publish(p_Path);
}

// ============================================================================
// ZIP paths
// ============================================================================

namespace {

// Keep member names portable. Windows treats device names, alternate data
// streams and trailing dots/spaces specially even under a relative root.
bool ValidZipComponent(std::string_view p_Part) {
  if (p_Part.empty() || p_Part.back() == '.' || p_Part.back() == ' ' || p_Part.find_first_of("<>:\"/\\|?*") != std::string_view::npos) {
    return false;
  }
  if (std::any_of(p_Part.begin(), p_Part.end(), [](unsigned char p_Char) { return p_Char < 0x20; })) {
    return false;
  }
  std::string_view s_Stem{p_Part.substr(0, p_Part.find('.'))};
  while (!s_Stem.empty() && s_Stem.back() == ' ') {
    s_Stem.remove_suffix(1);
  }
  if (s_Stem.size() < 3 || s_Stem.size() > 7) {
    return true;
  }
  std::string s_Name{s_Stem};
  std::transform(s_Name.begin(), s_Name.end(), s_Name.begin(), [](char p_Char) { return p_Char >= 'a' && p_Char <= 'z' ? static_cast<char>(p_Char - 'a' + 'A') : p_Char; });
  if (s_Name == "CON" || s_Name == "PRN" || s_Name == "AUX" || s_Name == "NUL" || s_Name == "CONIN$" || s_Name == "CONOUT$") {
    return false;
  }
  if (s_Name.compare(0, 3, "COM") == 0 || s_Name.compare(0, 3, "LPT") == 0) {
    const std::string_view s_Number{s_Stem.substr(3)};
    return !(s_Number.size() == 1 && s_Number.front() >= '1' && s_Number.front() <= '9') && s_Number != "\xC2\xB9" && s_Number != "\xC2\xB2" && s_Number != "\xC2\xB3";
  }
  return true;
}

// Extraction validates the original spelling. The public sanitizer also
// supports cleaning legacy names and always emits ZIP-style separators.
bool ParseZipName(std::string_view p_Name, bool p_Strict, std::string &p_Result) {
  if (p_Name.empty() || (p_Strict && (p_Name.front() == '/' || p_Name.find('\\') != std::string_view::npos))) {
    return false;
  }
  while (!p_Name.empty()) {
    const size_t s_End{p_Name.find_first_of("/\\")};
    const std::string_view s_Part{p_Name.substr(0, s_End)};
    if (s_Part == "..") {
      if (p_Strict) {
        return false;
      }
    } else if (!s_Part.empty() && s_Part != ".") {
      if (!ValidZipComponent(s_Part)) {
        return false;
      }
      if (!p_Result.empty()) {
        p_Result.push_back('/');
      }
      p_Result.append(s_Part);
    }
    if (s_End == std::string_view::npos) {
      break;
    }
    p_Name.remove_prefix(s_End + 1);
  }
  return true;
}

} // namespace

bool IsPathSafe(const std::string &p_Filename) {
  std::string s_Name;
  return ParseZipName(p_Filename, true, s_Name) && !s_Name.empty();
}

std::string SanitizeZipEntryName(const std::string &p_Name) {
  std::string s_Name;
  if (!ParseZipName(p_Name, false, s_Name)) {
    return {};
  }
  return s_Name;
}

namespace {

// An empty directory is a valid archive. Older libzip releases remove the
// backing file on close when there are no members. Emit the empty end record.
constexpr std::array<unsigned char, 22> c_EmptyZip_{'P', 'K', 5, 6};

bool CheckZipTarget(const std::filesystem::path &p_Path, bool p_Directory, const std::filesystem::path &p_Archive) {
  std::filesystem::file_status s_Status;
  if (!CheckPathStatus(p_Path, s_Status)) {
    return false;
  }
  if (s_Status.type() == std::filesystem::file_type::not_found) {
    return true;
  }
  if (p_Directory) {
    return std::filesystem::is_directory(s_Status);
  }
  if (!std::filesystem::is_regular_file(s_Status)) {
    return false;
  }
  std::error_code s_Error;
  return p_Archive.empty() || (!std::filesystem::equivalent(p_Path, p_Archive, s_Error) && !s_Error);
}

struct ZipEntry {
  std::filesystem::path m_Path;
  zip_uint64_t m_Index;
  zip_uint64_t m_Size;
  bool m_Directory;
};

enum class ZipPathKind { Parent, Directory, File };

struct ZipPathLess {
  bool operator()(const std::filesystem::path &p_Left, const std::filesystem::path &p_Right) const {
#ifdef _WIN32
    return CompareStringOrdinal(p_Left.c_str(), -1, p_Right.c_str(), -1, TRUE) == CSTR_LESS_THAN;
#else
    return p_Left < p_Right;
#endif
  }
};

// Reserve implicit parents too. A file cannot later become a directory,
// and a directory marker may validly occur after its children.
bool RegisterZipPath(std::map<std::filesystem::path, ZipPathKind, ZipPathLess> &p_Paths, const std::filesystem::path &p_Root, const std::filesystem::path &p_Relative, bool p_Directory, const std::filesystem::path &p_Archive) {
  std::filesystem::path s_Current{p_Root};
  const std::filesystem::path s_Target{p_Root / p_Relative};
  for (const std::filesystem::path &l_Part : p_Relative) {
    s_Current /= l_Part;
    const bool s_Leaf{s_Current == s_Target};
    const ZipPathKind s_Kind{s_Leaf ? (p_Directory ? ZipPathKind::Directory : ZipPathKind::File) : ZipPathKind::Parent};
    const auto [s_It, s_New]{p_Paths.try_emplace(s_Current, s_Kind)};
    if (s_New) {
      if (!CheckZipTarget(s_Current, s_Kind != ZipPathKind::File, p_Archive)) {
        return false;
      }
    } else if (!s_Leaf && s_It->second != ZipPathKind::File) {
      continue;
    } else if (s_Kind == ZipPathKind::Directory && s_It->second == ZipPathKind::Parent) {
      s_It->second = s_Kind;
    } else {
      return false;
    }
  }
  return true;
}

bool ReadZipDirectory(zip_t *p_Zip, const std::filesystem::path &p_Root, const std::filesystem::path &p_Archive, std::vector<ZipEntry> &p_Entries) {
  const zip_int64_t s_Count{zip_get_num_entries(p_Zip, 0)};
  if (s_Count < 0 || !CheckDirectoryPath(p_Root)) {
    LOG(ERROR) << "Cannot read ZIP directory or use output root " << p_Root;
    return false;
  }
  std::map<std::filesystem::path, ZipPathKind, ZipPathLess> s_Paths;
  uint64_t s_Total{0};
  for (zip_int64_t i{0}; i < s_Count; i++) {
    const zip_uint64_t s_Index{static_cast<zip_uint64_t>(i)};
    zip_stat_t s_Info{};
    zip_uint8_t s_System{0};
    zip_uint32_t s_Attributes{0};
    constexpr zip_uint64_t c_Required_{ZIP_STAT_NAME | ZIP_STAT_SIZE | ZIP_STAT_ENCRYPTION_METHOD | ZIP_STAT_COMP_METHOD};
    if (zip_stat_index(p_Zip, s_Index, 0, &s_Info) != 0 || (s_Info.valid & c_Required_) != c_Required_ || !s_Info.name || zip_file_get_external_attributes(p_Zip, s_Index, 0, &s_System, &s_Attributes) != 0) {
      LOG(ERROR) << "Cannot read ZIP entry " << i << ": " << zip_strerror(p_Zip);
      return false;
    }
    if (s_Info.size > c_MaxZipUncompressedSize_ - s_Total) {
      LOG(ERROR) << "ZIP entry " << i << " exceeds remaining extraction budget";
      return false;
    }
    if (s_Info.encryption_method != ZIP_EM_NONE || !zip_compression_method_supported(s_Info.comp_method, 0)) {
      LOG(ERROR) << "Encrypted or unsupported ZIP entry " << i;
      return false;
    }
    s_Total += s_Info.size;
    const std::string_view s_Raw{s_Info.name};
    std::string s_Name;
    if (!ParseZipName(s_Raw, true, s_Name)) {
      LOG(ERROR) << "Invalid ZIP entry name at index " << i;
      return false;
    }
    const bool s_Directory{s_Raw.back() == '/'};
    if (!s_Directory && EndsWith(s_Raw, "/.")) {
      LOG(ERROR) << "Invalid ZIP filename at index " << i;
      return false;
    }
    // Unix external attributes store the file type in the upper mode bits.
    const zip_uint32_t s_Type{s_System == ZIP_OPSYS_UNIX ? (s_Attributes >> 16) & 0170000u : 0u};
    if ((s_Type && s_Type != (s_Directory ? 0040000u : 0100000u)) || (s_Directory && s_Info.size) || (!s_Directory && s_Name.empty())) {
      LOG(ERROR) << "Unsupported ZIP entry type at index " << i;
      return false;
    }
    if (s_Name.empty()) {
      continue; // A "./" directory marker refers to the output root.
    }
    const std::filesystem::path s_Relative{std::filesystem::u8path(s_Name)};
    if (s_Relative.has_root_path() || !RegisterZipPath(s_Paths, p_Root, s_Relative, s_Directory, p_Archive)) {
      LOG(ERROR) << "Conflicting or unsafe ZIP destination at index " << i;
      return false;
    }
    p_Entries.push_back({p_Root / s_Relative, s_Index, s_Info.size, s_Directory});
  }
  return true;
}

bool ExtractZip(zip_t *p_Zip, const std::filesystem::path &p_Root, const std::filesystem::path &p_Archive) {
  std::vector<ZipEntry> s_Entries;
  if (!ReadZipDirectory(p_Zip, p_Root, p_Archive, s_Entries)) {
    return false;
  }
  std::filesystem::create_directories(p_Root);
  std::array<unsigned char, 65536> s_Buffer;
  for (const ZipEntry &l_Entry : s_Entries) {
    std::unique_ptr<zip_file_t, decltype(&zip_fclose)> s_File{zip_fopen_index(p_Zip, l_Entry.m_Index, 0), zip_fclose};
    if (!s_File) {
      LOG(ERROR) << "Cannot open ZIP member " << l_Entry.m_Index << ": " << zip_strerror(p_Zip);
      return false;
    }
    if (l_Entry.m_Directory) {
      if (zip_fread(s_File.get(), s_Buffer.data(), 1) != 0 || zip_fclose(s_File.release()) != 0) {
        LOG(ERROR) << "Invalid ZIP directory data for " << l_Entry.m_Path;
        return false;
      }
      std::filesystem::create_directories(l_Entry.m_Path);
      continue;
    }
    // Stage each regular file separately. Even an empty file needs a read
    // through EOF so libzip can report a decompression or CRC error.
    std::filesystem::file_status s_Status;
    PreparedOutput s_Staged;
    std::ofstream s_Out;
    if (!PrepareDestination(l_Entry.m_Path, true, s_Status) || !s_Staged.Initialize(l_Entry.m_Path, s_Status, 0, s_Out)) {
      return false;
    }
    zip_uint64_t s_Remaining{l_Entry.m_Size};
    for (;;) {
      const zip_int64_t s_Read{zip_fread(s_File.get(), s_Buffer.data(), s_Buffer.size())};
      if (s_Read < 0 || static_cast<zip_uint64_t>(s_Read) > s_Remaining) {
        LOG(ERROR) << "Invalid ZIP data for " << l_Entry.m_Path << ": " << zip_file_strerror(s_File.get());
        return false;
      }
      if (!s_Read) {
        break;
      }
      if (!WriteBytes(s_Out, s_Buffer.data(), static_cast<size_t>(s_Read))) {
        LOG(ERROR) << "Cannot write extracted file " << l_Entry.m_Path;
        return false;
      }
      s_Remaining -= static_cast<zip_uint64_t>(s_Read);
    }
    s_Out.close();
    if (zip_fclose(s_File.release()) != 0 || s_Remaining || !s_Out) {
      LOG(ERROR) << "Incomplete ZIP member " << l_Entry.m_Path;
      return false;
    }
    if (!s_Staged.Publish(l_Entry.m_Path)) {
      return false;
    }
  }
  return true;
}

bool OpenAndExtract(std::unique_ptr<zip_source_t, decltype(&zip_source_free)> &p_Source, const std::filesystem::path &p_Root, const std::filesystem::path &p_Archive) {
  if (!p_Source || !ValidPath(p_Root)) {
    LOG(ERROR) << "Missing ZIP source or output directory";
    return false;
  }
  std::unique_ptr<zip_t, decltype(&zip_discard)> s_Zip{zip_open_from_source(p_Source.get(), ZIP_RDONLY | ZIP_CHECKCONS, nullptr), zip_discard};
  if (!s_Zip) {
    LOG(ERROR) << "Invalid or inconsistent ZIP archive";
    return false;
  }
  (void)p_Source.release(); // The archive owns the source after a successful open.
  return ExtractZip(s_Zip.get(), p_Root, p_Archive);
}

std::unique_ptr<zip_source_t, decltype(&zip_source_free)> FileSource(const std::filesystem::path &p_Path) {
#ifdef _WIN32
  return {zip_source_win32w_create(p_Path.c_str(), 0, -1, nullptr), zip_source_free};
#else
  return {zip_source_file_create(p_Path.c_str(), 0, -1, nullptr), zip_source_free};
#endif
}

} // namespace

bool ExtractZipMemoryToDir(const unsigned char *p_Input, size_t p_InputLen, const std::filesystem::path &p_OutputPath) try {
  if (!p_Input || p_InputLen < c_EmptyZip_.size() || p_InputLen > c_MaxOffset_) {
    LOG(ERROR) << "Missing or invalid ZIP data";
    return false;
  }
  std::unique_ptr<zip_source_t, decltype(&zip_source_free)> s_Source{zip_source_buffer_create(p_Input, p_InputLen, 0, nullptr), zip_source_free};
  return OpenAndExtract(s_Source, p_OutputPath, {});
} catch (const std::exception &p_Error) {
  LOG(ERROR) << "ZIP extraction failed: " << p_Error.what();
  return false;
}

bool ExtractZipFileToDir(const std::string &p_InputPath, const std::string &p_OutputPath) try {
  const std::filesystem::path s_Input{p_InputPath};
  if (IsEmptyString(p_InputPath) || IsEmptyString(p_OutputPath) || !ValidPath(s_Input) || !std::filesystem::is_regular_file(s_Input) || std::filesystem::file_size(s_Input) < c_EmptyZip_.size()) {
    LOG(ERROR) << "Invalid ZIP input file or output directory";
    return false;
  }
  std::unique_ptr<zip_source_t, decltype(&zip_source_free)> s_Source{FileSource(s_Input)};
  return OpenAndExtract(s_Source, p_OutputPath, s_Input);
} catch (const std::exception &p_Error) {
  LOG(ERROR) << "ZIP extraction failed: " << p_Error.what();
  return false;
}

// ============================================================================
// ZIP creation
// ============================================================================

namespace {

bool ZipInputDirectory(const std::string &p_InputPath, std::filesystem::path &p_Base) {
  std::filesystem::file_status s_Status;
  if (IsEmptyString(p_InputPath) || !ValidPath(p_InputPath) || !CheckDirectoryPath(p_InputPath) || !CheckPathStatus(p_InputPath, s_Status) || !std::filesystem::is_directory(s_Status)) {
    LOG(ERROR) << "Expected a directory to pack";
    return false;
  }
  p_Base = std::filesystem::canonical(p_InputPath);
  return true;
}

bool PackEntries(zip_t *p_Zip, const std::filesystem::path &p_Base) {
  // Collect paths without following links, then add them in stable order.
  std::vector<std::filesystem::path> s_Paths;
  for (const std::filesystem::directory_entry &l_Entry : std::filesystem::recursive_directory_iterator(p_Base)) {
    std::filesystem::file_status s_Status;
    if (!CheckPathStatus(l_Entry.path(), s_Status) || (!std::filesystem::is_directory(s_Status) && !std::filesystem::is_regular_file(s_Status))) {
      LOG(ERROR) << "Cannot archive special file " << l_Entry.path();
      return false;
    }
    s_Paths.push_back(l_Entry.path());
  }
  std::sort(s_Paths.begin(), s_Paths.end());
  for (const std::filesystem::path &l_Path : s_Paths) {
    const std::string s_Name{l_Path.lexically_relative(p_Base).generic_u8string()};
    if (!IsPathSafe(s_Name)) {
      LOG(ERROR) << "Nonportable ZIP member path: " << l_Path;
      return false;
    }
    if (std::filesystem::is_directory(l_Path)) {
      if (zip_dir_add(p_Zip, s_Name.c_str(), ZIP_FL_ENC_UTF_8) < 0) {
        LOG(ERROR) << "Cannot add ZIP directory " << l_Path << ": " << zip_strerror(p_Zip);
        return false;
      }
      continue;
    }
    std::unique_ptr<zip_source_t, decltype(&zip_source_free)> s_Source{FileSource(l_Path)};
    if (!s_Source) {
      LOG(ERROR) << "Cannot open ZIP input " << l_Path;
      return false;
    }
    const zip_int64_t s_Index{zip_file_add(p_Zip, s_Name.c_str(), s_Source.get(), ZIP_FL_ENC_UTF_8)};
    if (s_Index < 0) {
      LOG(ERROR) << "Cannot add " << l_Path << ": " << zip_strerror(p_Zip);
      return false;
    }
    (void)s_Source.release();
    if (zip_set_file_compression(p_Zip, static_cast<zip_uint64_t>(s_Index), ZIP_CM_STORE, 0) != 0) {
      LOG(ERROR) << "Cannot select stored ZIP format: " << zip_strerror(p_Zip);
      return false;
    }
  }
  return true;
}

bool FinishZip(std::unique_ptr<zip_t, decltype(&zip_discard)> &p_Zip, const std::filesystem::path &p_Base) {
  if (!p_Zip || !PackEntries(p_Zip.get(), p_Base)) {
    LOG(ERROR) << "Cannot create ZIP for " << p_Base;
    return false;
  }
  if (zip_close(p_Zip.get()) != 0) {
    LOG(ERROR) << "Cannot finalize ZIP: " << zip_strerror(p_Zip.get());
    return false;
  }
  (void)p_Zip.release(); // zip_close frees the archive only on success.
  return true;
}

} // namespace

bool PackDirToZipMemory(const std::string &p_InputPath, std::vector<unsigned char> &p_Output) try {
  std::filesystem::path s_Base;
  if (!ZipInputDirectory(p_InputPath, s_Base)) {
    return false;
  }
  if (std::filesystem::is_empty(s_Base)) {
    p_Output.assign(c_EmptyZip_.begin(), c_EmptyZip_.end());
    return true;
  }

  std::unique_ptr<zip_source_t, decltype(&zip_source_free)> s_Source{zip_source_buffer_create(nullptr, 0, 0, nullptr), zip_source_free};
  if (!s_Source) {
    LOG(ERROR) << "Cannot create in-memory ZIP source";
    return false;
  }
  std::unique_ptr<zip_t, decltype(&zip_discard)> s_Zip{zip_open_from_source(s_Source.get(), ZIP_CREATE | ZIP_TRUNCATE, nullptr), zip_discard};
  if (!s_Zip) {
    LOG(ERROR) << "Cannot open in-memory ZIP";
    return false;
  }
  // Retain a separate reference so the finalized bytes survive zip_close.
  zip_source_keep(s_Source.get());
  if (!FinishZip(s_Zip, s_Base)) {
    return false;
  }
  zip_stat_t s_Info{};
  std::vector<unsigned char> s_Data;
  if (zip_source_stat(s_Source.get(), &s_Info) != 0 || !(s_Info.valid & ZIP_STAT_SIZE) || s_Info.size < c_EmptyZip_.size() || s_Info.size > s_Data.max_size()) {
    LOG(ERROR) << "Invalid finalized ZIP size";
    return false;
  }
  s_Data.resize(static_cast<size_t>(s_Info.size));
  if (zip_source_open(s_Source.get()) != 0) {
    LOG(ERROR) << "Cannot read finalized ZIP";
    return false;
  }
  size_t s_Offset{0};
  while (s_Offset < s_Data.size()) {
    const zip_int64_t s_Count{zip_source_read(s_Source.get(), s_Data.data() + s_Offset, s_Data.size() - s_Offset)};
    if (s_Count <= 0 || static_cast<zip_uint64_t>(s_Count) > s_Data.size() - s_Offset) {
      break;
    }
    s_Offset += static_cast<size_t>(s_Count);
  }
  if (zip_source_close(s_Source.get()) != 0 || s_Offset != s_Data.size()) {
    LOG(ERROR) << "Incomplete in-memory ZIP";
    return false;
  }
  p_Output.swap(s_Data);
  return true;
} catch (const std::exception &p_Error) {
  LOG(ERROR) << "ZIP creation failed: " << p_Error.what();
  return false;
}

bool PackDirToZipFile(const std::string &p_InputPath, const std::string &p_OutputPath) try {
  std::filesystem::path s_Base;
  const std::filesystem::path s_Output{p_OutputPath};
  if (!ZipInputDirectory(p_InputPath, s_Base) || IsEmptyString(p_OutputPath) || !ValidPath(s_Output)) {
    LOG(ERROR) << "Invalid ZIP input or output path";
    return false;
  }
  const std::filesystem::path s_Parent{std::filesystem::weakly_canonical(std::filesystem::absolute(s_Output).parent_path())};
  for (std::filesystem::path s_Path{s_Parent}; !s_Path.empty(); s_Path = s_Path.parent_path()) {
    if (s_Path == s_Base || (std::filesystem::exists(s_Path) && std::filesystem::equivalent(s_Path, s_Base))) {
      LOG(ERROR) << "ZIP destination must be outside the input directory";
      return false;
    }
    if (s_Path == s_Path.root_path()) {
      break;
    }
  }
  std::filesystem::file_status s_Status;
  if (!PrepareDestination(s_Output, true, s_Status)) {
    return false;
  }
  PreparedOutput s_Staged;
  std::ofstream s_File;
  if (!s_Staged.Initialize(s_Output, s_Status, 0, s_File)) {
    return false;
  }
  const bool s_Empty{std::filesystem::is_empty(s_Base)};
  if (s_Empty && !WriteBytes(s_File, c_EmptyZip_.data(), c_EmptyZip_.size())) {
    LOG(ERROR) << "Cannot write empty ZIP";
    return false;
  }
  s_File.close();
  if (!s_File) {
    LOG(ERROR) << "Cannot close ZIP staging file";
    return false;
  }
  if (!s_Empty) {
    std::unique_ptr<zip_source_t, decltype(&zip_source_free)> s_Source{FileSource(s_Staged.Path())};
    if (!s_Source) {
      LOG(ERROR) << "Cannot open ZIP staging file";
      return false;
    }
    std::unique_ptr<zip_t, decltype(&zip_discard)> s_Zip{zip_open_from_source(s_Source.get(), ZIP_CREATE | ZIP_TRUNCATE, nullptr), zip_discard};
    if (!s_Zip) {
      LOG(ERROR) << "Cannot create ZIP archive";
      return false;
    }
    (void)s_Source.release();
    if (!FinishZip(s_Zip, s_Base)) {
      return false;
    }
  }
  return s_Staged.Publish(s_Output);
} catch (const std::exception &p_Error) {
  LOG(ERROR) << "ZIP creation failed: " << p_Error.what();
  return false;
}

// ============================================================================
// Diagnostic hex dump
// ============================================================================

/*
 * @brief Produces a human-readable hex dump formatted like `xxd` /
 *        `hexdump -C`.
 *
 * Each row contains:
 *   - An optional prefix string (handy for indenting inside log messages).
 *   - An 8-digit hex offset, expanded for files larger than 4 GiB.
 *   - 16 hex bytes separated by spaces (with an extra gap after byte 7).
 *   - An ASCII representation (non-printable bytes shown as '.').
 *
 * Fully optimized: single allocation, no stringstream, no locale/formatting overhead.
 */
std::string HexDump(const void *p_Pointer, size_t p_Len, std::string_view p_Prefix) {
  if (p_Pointer == nullptr || p_Len == 0) {
    return {};
  }

  const unsigned char *s_Buf{static_cast<const unsigned char *>(p_Pointer)};

  // Rough upper bound: prefix + "XXXXXXXX: " + 16 * 3 + gap + 16 ASCII + '\n'
  // 8 + 2 + 49 + 1 + 16 + 1 = ~77 chars per line + prefix
  const size_t s_Lines{1 + (p_Len - 1) / 16};
  const size_t s_Digits{p_Len - 1 > std::numeric_limits<uint32_t>::max() ? 16u : 8u};
  std::string s_Output;
  const size_t s_MaxRow{s_Output.max_size() / s_Lines};
  const size_t s_RowSize{s_Digits + 69};
  if (s_MaxRow < s_RowSize || p_Prefix.size() > s_MaxRow - s_RowSize) {
    LOG(ERROR) << "Hex dump exceeds maximum string size";
    return {};
  }
  s_Output.reserve(s_Lines * (p_Prefix.size() + s_RowSize));
  constexpr char c_Hex_[]{"0123456789ABCDEF"};
  for (size_t i{0}; i < p_Len; i += 16) {
    if (i) {
      s_Output.push_back('\n');
    }
    s_Output.append(p_Prefix);
    for (size_t j{s_Digits}; j > 0; --j) {
      s_Output.push_back(c_Hex_[(static_cast<uint64_t>(i) >> ((j - 1) * 4)) & 0xF]);
    }
    s_Output.append(": ");
    const size_t s_Count{std::min<size_t>(16, p_Len - i)};
    for (size_t j{0}; j < 16; j++) {
      if (j < s_Count) {
        const unsigned char s_Char{s_Buf[i + j]};
        s_Output.push_back(c_Hex_[s_Char >> 4]);
        s_Output.push_back(c_Hex_[s_Char & 0xF]);
        s_Output.push_back(' ');
      } else {
        s_Output.append("   ");
      }
      if (j == 7) {
        s_Output.push_back(' ');
      }
    }
    s_Output.push_back(' ');
    for (size_t j{0}; j < s_Count; j++) {
      const unsigned char s_Char{s_Buf[i + j]};
      s_Output.push_back(s_Char >= 0x20 && s_Char <= 0x7E ? static_cast<char>(s_Char) : '.');
    }
  }
  return s_Output;
}
