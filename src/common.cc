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
#include <windows.h> // CloseHandle, CreateFileA, CreateFileMappingA, FILE_ATTRIBUTE_NORMAL, FILE_MAP_READ, FILE_SHARE_READ, GENERIC_READ, GetFileSizeEx, HANDLE, INVALID_HANDLE_VALUE, LARGE_INTEGER, MapViewOfFile, OPEN_EXISTING, PAGE_READONLY, UnmapViewOfFile
#undef ERROR // Windows.h defines ERROR=0; glog uses ERROR as a severity token
#else
#include <fcntl.h>    // O_RDONLY, open
#include <sys/mman.h> // MAP_FAILED, MAP_PRIVATE, mmap, munmap, PROT_READ
#include <sys/stat.h> // fstat, struct stat
#include <unistd.h>   // close
#endif

// C++
#include <algorithm>    // std::all_of, std::replace, std::sort
#include <cctype>       // std::isprint, std::isspace
#include <cstddef>      // size_t
#include <cstdint>      // int64_t, uint32_t, uint64_t, uintmax_t
#include <cstdio>       // BUFSIZ
#include <cstring>      // std::memcmp
#include <filesystem>   // std::filesystem::create_directories, std::filesystem::directory_entry, std::filesystem::directory_iterator, std::filesystem::exists, std::filesystem::file_size, std::filesystem::is_directory, std::filesystem::is_regular_file, std::filesystem::path, std::filesystem::remove, std::filesystem::resize_file
#include <fstream>      // std::ifstream, std::ofstream
#include <functional>   // std::function
#include <ios>          // std::ios::beg, std::ios::binary, std::ios::end, std::ios::in, std::ios::out, std::ios::trunc, std::streamoff, std::streamsize
#include <string>       // std::string, std::string::npos
#include <string_view>  // std::string_view
#include <system_error> // std::error_code
#include <vector>       // std::vector

// Other libraries
#include <glog/logging.h> // LOG
#include <zip.h>          // zip_close, ZIP_CM_STORE, ZIP_CREATE, zip_dir_add, zip_discard, zip_error_fini, zip_error_init_with_code, zip_error_strerror, zip_error_t, zip_fclose, zip_file, zip_file_add, ZIP_FL_ENC_UTF_8, ZIP_FL_OVERWRITE, zip_fopen_index, zip_fread, zip_get_num_entries, zip_int64_t, zip_open, zip_open_from_source, ZIP_RDONLY, zip_set_file_compression, zip_source_buffer_create, zip_source_file, zip_source_free, zip_source_t, zip_stat, zip_stat_index, zip_strerror, zip_t, ZIP_TRUNCATE, zip_uint64_t

// This Project's

// Banned
#include "banned.h"

// ============================================================================
// Magic validation
// ============================================================================

/*
 * @brief Compares the first @p p_MagicLen bytes of @p p_Input against @p
          p_Magic.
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

/*
 * @brief Reads the first @p p_MagicLen bytes of a file and delegates to
 *        CheckMagic().
 *
 * Opens the file in binary mode, seeks to the end to check the file size, then
 * reads exactly @p p_MagicLen bytes from the beginning. This ensures that
 * arbitrarily large files can be probed efficiently.
 */
bool CheckMagicFile(const std::filesystem::path &p_FilePath, const char *p_Magic, size_t p_MagicLen, bool p_Silent) {
  if (IsEmptyString(p_FilePath.string())) {
    LOG(ERROR) << "Empty path argument";
    return false;
  }
  if (p_Magic == nullptr) {
    LOG(ERROR) << "Input magic is NULL";
    return false;
  }
  if (p_MagicLen == 0) {
    LOG(ERROR) << "Magic length is zero";
    return false;
  }

  std::ifstream s_InputFile(p_FilePath, std::ios::in | std::ios::binary);
  if (!s_InputFile || !s_InputFile.good()) {
    s_InputFile.close();
    LOG(ERROR) << "Unable to open file " << p_FilePath;
    return false;
  }

  // Seek to end -> get size -> seek back. This is the simplest portable way to
  // determine the file size from a binary stream.
  s_InputFile.seekg(0, std::ios::end);
  uint64_t s_InputLen{static_cast<uint64_t>(s_InputFile.tellg())};
  s_InputFile.seekg(0, std::ios::beg);

  if (s_InputLen < p_MagicLen) {
    s_InputFile.close();
    LOG(ERROR) << "File too small for magic check: " << p_FilePath;
    return false;
  }

  // Small magics (all real uses are 4 bytes) read into a stack buffer; only
  // oversized probes allocate
  unsigned char s_MagicStack[16]{0}; // Flawfinder: ignore - Fixed-size stack buffer, read length is clamped to sizeof(s_MagicStack) by s_UseStackBuffer
  const bool s_UseStackBuffer{p_MagicLen <= sizeof(s_MagicStack)};
  std::vector<unsigned char> s_InputData(s_UseStackBuffer ? 0 : p_MagicLen, '\0');
  unsigned char *s_ReadBuffer{s_UseStackBuffer ? s_MagicStack : s_InputData.data()};
  if (!s_InputFile.read(reinterpret_cast<char *>(s_ReadBuffer), p_MagicLen).good()) { // Flawfinder: ignore - Buffer sized to p_MagicLen, checked above
    s_InputFile.close();
    LOG(ERROR) << "Unable to read input file " << p_FilePath;
    return false;
  }
  s_InputFile.close();

  return CheckMagic(s_ReadBuffer, p_Magic, p_MagicLen, p_Silent);
}

// ============================================================================
// Buffer utilities
// ============================================================================

/*
 * @brief Returns true if a read-only input buffer overlaps a vector's storage.
 *
 * Overlap detection is done with a simple range check:
 *   [in, in + inLen) ∩ [out.data(), out.data() + out.size()) ≠ ∅
 *
 * Called both *before* the vector is modified (catching the case where the
 * caller passed a pointer into the vector's existing storage) and *after*
 * resizing (catching the rare case where the allocator hands back a block that
 * overlaps the input).
 */
bool BuffersOverlap(const unsigned char *p_In, size_t p_InLen, const std::vector<unsigned char> &p_Out) {
  return p_In != nullptr && !p_Out.empty() && p_In < p_Out.data() + p_Out.size() && p_In + p_InLen > p_Out.data();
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

// ============================================================================
// File I/O
// ============================================================================

/*
 * @brief Writes @p p_InputLen bytes from @p p_Input to the file at @p
          p_OutputPath.
 *
 * Behaviour varies depending on @p p_Offset:
 *   - `p_Offset == 0`: Opens the file with `ios::trunc`, replacing any
 *     existing content. Parent directories are created as needed.
 *   - `p_Offset != 0`: Opens the file with `ios::in | ios::out` (the file must
 *     already exist), seeks to the offset, and overwrites from there. This
 *     mode is currently used only by ExtractZipMemoryToDir() for incremental
 *     chunk writes.
 *
 * A warning is logged when @p p_InputLen is zero. Zero-byte files are
 * legitimate, but they are uncommon enough that a log entry helps during
 * debugging.
 */
#if defined(_WIN32)
bool MappedFile::Open(const std::string &p_Path) {
  this->Close();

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

  if (s_FileSize.QuadPart <= 0) {
    LOG(ERROR) << "File is empty: " << p_Path;
    CloseHandle(s_FileHandle);
    return false;
  }

  HANDLE s_MapHandle{CreateFileMappingA(s_FileHandle, nullptr, PAGE_READONLY, 0, 0, nullptr)};
  if (s_MapHandle == nullptr) {
    LOG(ERROR) << "Unable to map " << p_Path;
    CloseHandle(s_FileHandle);
    return false;
  }

  void *s_View{MapViewOfFile(s_MapHandle, FILE_MAP_READ, 0, 0, 0)};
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

  return true;
}

void MappedFile::Close() {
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
}
#else
bool MappedFile::Open(const std::string &p_Path) {
  this->Close();

  int s_Fd{open(p_Path.c_str(), O_RDONLY)}; // Flawfinder: ignore - readonly mmap only, no file creation or shell/exec semantics; caller validates extracted paths and this is not used to write or alter filesystem state
  if (s_Fd < 0) {
    LOG(ERROR) << "Unable to open " << p_Path;
    return false;
  }

  struct stat s_Stat {};
  if (fstat(s_Fd, &s_Stat) != 0) {
    LOG(ERROR) << "Unable to stat " << p_Path;
    close(s_Fd);
    return false;
  }

  if (s_Stat.st_size <= 0) {
    LOG(ERROR) << "File is empty: " << p_Path;
    close(s_Fd);
    return false;
  }

  void *s_Mapped{mmap(nullptr, s_Stat.st_size, PROT_READ, MAP_PRIVATE, s_Fd, 0)};
  close(s_Fd);
  if (s_Mapped == MAP_FAILED) {
    LOG(ERROR) << "Unable to map " << p_Path;
    return false;
  }

  this->m_Data = static_cast<const unsigned char *>(s_Mapped);
  this->m_Size = static_cast<size_t>(s_Stat.st_size);

  // Files are walked sequentially; let the kernel drop pages aggressively
  // after they are read instead of holding the whole file resident.
  madvise(s_Mapped, s_Stat.st_size, MADV_SEQUENTIAL);

  return true;
}

void MappedFile::Close() {
  if (this->m_Data != nullptr) {
    munmap(const_cast<unsigned char *>(this->m_Data), this->m_Size); // Flawfinder: ignore - const_cast is required by the munmap signature; the pages are not modified
    this->m_Data = nullptr;
    this->m_Size = 0;
  }
}
#endif

const unsigned char *MappedFile::Data() const {
  return this->m_Data;
}

size_t MappedFile::Size() const {
  return this->m_Size;
}

MappedFile::~MappedFile() {
  this->Close();
}

bool WriteFile(const unsigned char *p_Input, size_t p_InputLen, const std::filesystem::path &p_OutputPath, int64_t p_Offset) {
  if (p_Input == nullptr && p_InputLen != 0) {
    LOG(ERROR) << "Input data is NULL";
    return false;
  }

  if (p_OutputPath.empty()) {
    LOG(ERROR) << "Empty path argument";
    return false;
  }

  // Zero-byte files are valid, but logging helps spot bugs.
  if (p_InputLen == 0) {
    LOG(WARNING) << "Input length is zero";
  }

  // Create parent directories (equivalent to `mkdir -p`). Use parent_path()
  // rather than remove_filename(): the latter leaves a trailing slash, which
  // libc++'s create_directories rejects (macOS) while libstdc++ accepts it.
  const std::filesystem::path s_RootDirectory{p_OutputPath.parent_path()};
  if (!s_RootDirectory.empty()) {
    if (!std::filesystem::exists(s_RootDirectory)) {
      if (!std::filesystem::create_directories(s_RootDirectory)) {
        LOG(ERROR) << "Failed to create directory: " << s_RootDirectory;
        return false;
      }
    }
  }

  // Reject paths that resolve to a directory or special file.
  if (std::filesystem::exists(p_OutputPath) && !std::filesystem::is_regular_file(p_OutputPath)) {
    LOG(ERROR) << "Output path exists, but is not a file: " << p_OutputPath;
    return false;
  }

  // --- Write with offset (patchable, file must already exist) ---------------
  if (p_Offset != 0) {
    std::ofstream s_OutputFile(p_OutputPath, std::ios::out | std::ios::in | std::ios::binary);
    if (!s_OutputFile || !s_OutputFile.good()) {
      LOG(ERROR) << "Cannot open output file: " << p_OutputPath;
      s_OutputFile.close();
      return false;
    }

    s_OutputFile.seekp(p_Offset, std::ios::beg);
    s_OutputFile.write(reinterpret_cast<const char *>(p_Input), p_InputLen);
    if (!s_OutputFile) {
      LOG(ERROR) << "Failed to write to file: " << p_OutputPath;
      s_OutputFile.close();
      return false;
    }
    s_OutputFile.close();

    return true;
  }

  // --- Write without offset (truncate and replace) --------------------------
  std::ofstream s_OutputFile(p_OutputPath, std::ios::out | std::ios::trunc | std::ios::binary);
  if (!s_OutputFile || !s_OutputFile.good()) {
    LOG(ERROR) << "Cannot open output file: " << p_OutputPath;
    s_OutputFile.close();
    return false;
  }

  s_OutputFile.write(reinterpret_cast<const char *>(p_Input), p_InputLen);
  if (!s_OutputFile) {
    LOG(ERROR) << "Failed to write to file: " << p_OutputPath;
    s_OutputFile.close();
    return false;
  }
  s_OutputFile.close();

  return true;
}

bool WritePreparedFile(const std::filesystem::path &p_Path, const std::function<bool(const std::function<bool(size_t p_OutputSize)> &p_Prepare, const std::function<bool(uint64_t p_Offset, const unsigned char *p_Data, size_t p_Len)> &p_WriteAt)> &p_Export) {
  if (!p_Export) {
    LOG(ERROR) << "Chunk writer is empty";
    return false;
  }

  if (p_Path.empty()) {
    LOG(ERROR) << "Empty path argument";
    return false;
  }

  const std::filesystem::path s_RootDirectory{p_Path.parent_path()};
  if (!s_RootDirectory.empty() && !std::filesystem::exists(s_RootDirectory) && !std::filesystem::create_directories(s_RootDirectory)) {
    LOG(ERROR) << "Failed to create directory: " << s_RootDirectory;
    return false;
  }

  if (std::filesystem::exists(p_Path) && !std::filesystem::is_regular_file(p_Path)) {
    LOG(ERROR) << "Output path exists, but is not a file: " << p_Path;
    return false;
  }

  const auto s_Prepare{[&p_Path](size_t p_OutputSize) {
    std::ofstream s_OutputFile(p_Path, std::ios::out | std::ios::binary | std::ios::trunc);
    if (!s_OutputFile || !s_OutputFile.good()) {
      LOG(ERROR) << "Cannot open output file: " << p_Path;
      s_OutputFile.close();
      return false;
    }
    s_OutputFile.close();
    // Size the file up-front; the gap bytes between the written regions read
    // back as zeros, matching the zero-filled vector export
    std::error_code s_ErrorCode{};
    std::filesystem::resize_file(p_Path, p_OutputSize, s_ErrorCode);
    if (s_ErrorCode) {
      LOG(ERROR) << "Failed to resize output file: " << p_Path;
      return false;
    }
    return true; }};
  const auto s_WriteAt{[&p_Path](uint64_t p_Offset, const unsigned char *p_Data, size_t p_Len) {
    // Zero-length writes are no-ops. Offset 0 uses in|out rather than
    // WriteFile's truncate-on-offset-0 branch so the pre-sized zeros survive.
    if (p_Len == 0) {
      return true;
    }
    std::ofstream s_OutputFile(p_Path, std::ios::out | std::ios::in | std::ios::binary);
    if (!s_OutputFile || !s_OutputFile.good()) {
      LOG(ERROR) << "Cannot open output file: " << p_Path;
      s_OutputFile.close();
      return false;
    }
    s_OutputFile.seekp(static_cast<std::streamoff>(p_Offset), std::ios::beg);
    s_OutputFile.write(reinterpret_cast<const char *>(p_Data), static_cast<std::streamsize>(p_Len));
    if (!s_OutputFile) {
      LOG(ERROR) << "Failed to write to file: " << p_Path;
      s_OutputFile.close();
      return false;
    }
    s_OutputFile.close();
    return true; }};

  if (!p_Export(s_Prepare, s_WriteAt)) {
    if (std::filesystem::exists(p_Path) && !std::filesystem::remove(p_Path)) {
      LOG(ERROR) << "Failed to remove partial output file: " << p_Path;
    }
    return false;
  }

  return true;
}

// ============================================================================
// Path-safety helpers
// ============================================================================

/*
 * @brief Returns true if @p filename is safe to use as a relative filesystem
 *        path component.
 *
 * Rejects empty strings, absolute paths (leading '/'), embedded NULL bytes,
 * backslashes, and any path component that is exactly "..". The ".." check
 * matches the four shapes a "/"-sandwiched search for "/../" would catch:
 * bare "..", "../prefix", "suffix/..", and interior "/../" — without
 * false-positives on names like "safe..name".
 *
 * Callers that compose this path with an output directory should still
 * canonicalise and verify containment as an additional safety net, but this
 * function itself is now a meaningful first traversal barrier.
 */
bool IsPathSafe(const std::string &p_Filename) {
  if (p_Filename.empty()) {
    return false;
  }

  // Absolute paths are never acceptable as relative ZIP/download targets.
  if (p_Filename[0] == '/') {
    return false;
  }

  // Embedded NULL bytes can be used to truncate paths on some filesystems.
  if (p_Filename.find('\0') != std::string::npos) {
    return false;
  }

  // Backslashes are not a valid path separator on the target platform and can
  // be used to smuggle Windows-style traversal sequences. Normalisation of
  // backslashes is the job of SanitizeZipEntryName(), not this validator.
  if (p_Filename.find('\\') != std::string::npos) {
    return false;
  }

  // Reject ".." as a path component without rejecting filenames that merely
  // contain two adjacent dots (e.g. "safe..name"). A ".." component is a bare
  // "..", a leading "../", a trailing "/..", or an interior "/../"; checking
  // those four shapes directly is the same predicate a "/"-sandwiched substring
  // search implements, without building a copy of the string.
  if (p_Filename == ".." || p_Filename.compare(0, 3, "../") == 0 || (p_Filename.size() >= 3 && p_Filename.compare(p_Filename.size() - 3, 3, "/..") == 0) || p_Filename.find("/../") != std::string::npos) {
    return false;
  }

  return true;
}

/*
 * @brief Sanitizes a raw ZIP entry name into a safe relative path.
 *
 * Converts backslashes to forward slashes and then rebuilds the path from only
 * its "normal" components, discarding the root separator, current- directory
 * ('.' ), and parent-directory ('..') elements.
 *
 * This is a defense-in-depth complement to IsPathSafe() and the canonical
 * containment check in ExtractZipMemoryToDir().
 */
std::string SanitizeZipEntryName(const std::string &p_Name) {
  // Normalise Windows-style backslash separators first.
  std::string s_Normalized{p_Name};
  std::replace(s_Normalized.begin(), s_Normalized.end(), '\\', '/');

  // Walk every path component and retain only ordinary names.
  std::filesystem::path s_Result;
  for (const std::filesystem::path &l_Comp : std::filesystem::path(s_Normalized)) {
    const std::string s_CompStr{l_Comp.string()};
    if (s_CompStr == "/" || s_CompStr == "." || s_CompStr == ".." || s_CompStr.empty()) {
      continue;
    }
    s_Result /= l_Comp;
  }

  return s_Result.string();
}

// ============================================================================
// ZIP extraction
// ============================================================================

/*
 * @brief Opens @p p_Path as a fresh binary output stream for a ZIP entry.
 *
 * Mirrors WriteFile()'s truncate-path guards (empty path, not-a-regular-file
 * rejection, open failure) so the per-entry stream used by the ZIP extractors
 * fails with the same log lines WriteFile() would have produced; the parent
 * directories have already been created by the caller.
 *
 * @return true when @p p_Output is open and ready for writes.
 */
static bool OpenZipEntryStream(const std::filesystem::path &p_Path, std::ofstream &p_Output) {
  if (p_Path.empty()) {
    LOG(ERROR) << "Empty path argument";
    return false;
  }

  if (std::filesystem::exists(p_Path) && !std::filesystem::is_regular_file(p_Path)) {
    LOG(ERROR) << "Output path exists, but is not a file: " << p_Path;
    return false;
  }

  p_Output.open(p_Path, std::ios::out | std::ios::trunc | std::ios::binary); // Flawfinder: ignore - Caller supplies the extraction destination and it is validated as a regular file before opening
  if (!p_Output || !p_Output.good()) {
    LOG(ERROR) << "Cannot open output file: " << p_Path;
    return false;
  }

  return true;
}

/*
 * @brief Extracts a ZIP archive held in memory into a directory on disk.
 *
 * Uses libzip's source-from-buffer API to avoid writing the archive to a
 * temporary file first. Each entry is read in BUFSIZ-sized chunks and streamed
 * to the corresponding output path through a single std::ofstream per entry
 * (opened lazily, so zero-byte entries produce no file).
 *
 * The function probes three ZIP magic signatures because a valid archive can
 * start with any of them depending on how it was created:
 *   - PK\x03\x04 - normal local file header.
 *   - PK\x05\x06 - empty archive (end-of-central-directory only).
 *   - PK\x07\x08 - spanned/split archive.
 *
 * **Path-traversal protection** is applied in three layers for every entry:
 *   1. IsPathSafe()           - rejects absolute paths, NULL bytes,
 *                               backslashes, and any ".." path component.
 *   2. SanitizeZipEntryName() - strips '.', '..', and root '/' components.
 *   3. Lexical containment    - verifies the normalised path stays inside @p
 *                               p_OutputPath via lexically_relative().
 *
 * In addition to the traversal checks, the implementation tracks both the
 * declared uncompressed size of each entry and the running total of all
 * entries. If an individual entry claims to expand to more than
 * `c_MaxZipUncompressedSize_` bytes or if the cumulative uncompressed data
 * would overflow that budget, extraction aborts early. This defends the web
 * service against simple ZIP-bomb attacks; callers may raise the limit by
 * changing the constant in `common.h`.
 *
 * Directory entries (size == 0 and name ending with '/') are skipped after
 * their parent directories have been created, since the directory creation is
 * handled inline for every entry.
 */
bool ExtractZipMemoryToDir(const unsigned char *p_Input, size_t p_InputLen, const std::filesystem::path &p_OutputPath) {
  if (p_Input == nullptr) {
    LOG(ERROR) << "Input data is NULL";
    return false;
  }
  if (p_InputLen == 0) {
    LOG(ERROR) << "Input length is zero";
    return false;
  }

  if (p_InputLen < sizeof(c_ZipMagic_) && p_InputLen < sizeof(c_ZipEmptyMagic_) && p_InputLen < sizeof(c_ZipSpannedMagic_)) {
    LOG(ERROR) << "Invalid size";
    return false;
  }

  if (p_OutputPath.empty()) {
    LOG(ERROR) << "Empty path argument";
    return false;
  }

  // Probe all three valid ZIP magic signatures.
  if (!CheckMagic(p_Input, c_ZipMagic_, sizeof(c_ZipMagic_), true) &&           //
      !CheckMagic(p_Input, c_ZipEmptyMagic_, sizeof(c_ZipEmptyMagic_), true) && //
      !CheckMagic(p_Input, c_ZipSpannedMagic_, sizeof(c_ZipSpannedMagic_), true)) {
    LOG(ERROR) << "Invalid ZIP magic";
    return false;
  }

  // Create a libzip source backed by the in-memory buffer. The `0` flag tells
  // libzip not to take ownership of the buffer (we manage its lifetime
  // externally).
  zip_source_t *s_Source{zip_source_buffer_create(p_Input, p_InputLen, 0, nullptr)};
  if (s_Source == nullptr) {
    LOG(ERROR) << "zip_source_buffer_create";
    return false;
  }

  zip_t *s_Zip{zip_open_from_source(s_Source, 0, nullptr)};
  if (s_Zip == nullptr) {
    zip_source_free(s_Source);
    LOG(ERROR) << "zip_open_from_source";
    return false;
  }

  uint64_t s_TotalUncompressed{0};

  // Iterate every entry in the archive.
  for (int64_t i{0}; i < zip_get_num_entries(s_Zip, 0); i++) {
    struct zip_stat s_ZipStat;
    if (zip_stat_index(s_Zip, i, 0, &s_ZipStat) == 0) {
      const std::string s_RawName{s_ZipStat.name};

      // --- ZIP bomb defenses ------------------------------------------------
      // Reject any single entry whose claimed uncompressed size is absurd, and
      // also refuse archives whose summed uncompressed payload would exceed
      // our global budget. We perform these checks before any data is read to
      // avoid doing work for malformed or malicious archives.
      if (s_ZipStat.size > c_MaxZipUncompressedSize_) {
        LOG(ERROR) << "ZIP entry too large (" << s_ZipStat.name << ") size=" << s_ZipStat.size;
        zip_discard(s_Zip);
        return false;
      }
      if (s_TotalUncompressed + s_ZipStat.size > c_MaxZipUncompressedSize_) {
        LOG(ERROR) << "Total uncompressed ZIP payload exceeds limit";
        zip_discard(s_Zip);
        return false;
      }
      s_TotalUncompressed += s_ZipStat.size;

      // --- Layer 1: path-safety check ---------------------------------------
      // Rejects absolute paths, embedded NULL bytes, backslashes, and any ".."
      // component (see IsPathSafe()).
      if (!IsPathSafe(s_RawName)) {
        LOG(ERROR) << "ZIP entry has unsafe name, aborting extraction: " << s_RawName;
        zip_discard(s_Zip);
        return false;
      }

      // --- Layer 2: sanitize by stripping '.', '..' and root components -----
      // We shouldn't change much because basically everything that needs
      // change will fail the `IsPathSafe` check above
      const std::string s_SafeName{SanitizeZipEntryName(s_RawName)};
      if (s_SafeName.empty()) {
        // Entry reduces to nothing after sanitization (e.g. a bare ".." entry).
        // Skip it - there is nothing meaningful to extract here.
        LOG(WARNING) << "ZIP entry name sanitized to empty, skipping: " << s_RawName;
        continue;
      }

      std::filesystem::path s_ExtractedFilePath(p_OutputPath);
      s_ExtractedFilePath /= s_SafeName;

      // --- Layer 3: canonical containment check -----------------------------
      // Verify that the lexically normalised extracted path stays within the
      // output directory, even after any residual '..' components.
      {
        const std::filesystem::path s_NormRoot{std::filesystem::path(p_OutputPath).lexically_normal()};
        const std::filesystem::path s_NormEntry{s_ExtractedFilePath.lexically_normal()};
        const std::filesystem::path s_Rel{s_NormEntry.lexically_relative(s_NormRoot)};
        // If the relative path starts with ".." the entry escapes the root.
        if (!s_Rel.empty() && s_Rel.begin() != s_Rel.end() && s_Rel.begin()->string() == "..") {
          LOG(ERROR) << "ZIP entry escapes output directory, aborting: " << s_RawName;
          zip_discard(s_Zip);
          return false;
        }
      }

      LOG(INFO) << "Extracting " << s_SafeName << " to " << s_ExtractedFilePath << "...";

      // Ensure parent directories exist. Use parent_path() rather than
      // remove_filename(): the latter leaves a trailing slash, which libc++'s
      // create_directories rejects (macOS) while libstdc++ accepts it.
      const std::filesystem::path s_RootDirectory{s_ExtractedFilePath.parent_path()};
      if (!std::filesystem::exists(s_RootDirectory)) {
        if (!std::filesystem::create_directories(s_RootDirectory)) {
          LOG(ERROR) << "Failed to create directory: " << s_RootDirectory;
          zip_discard(s_Zip);
          return false;
        }
      }

      // Skip pure directory entries - detected by the trailing '/' in the RAW
      // entry name and a zero payload size (the directory itself has already
      // been created above via parent_path/create_directories).
      if (s_ZipStat.size == 0 && !s_RawName.empty() && s_RawName.back() == '/') {
        continue;
      }

      struct zip_file *s_ZippedFile{zip_fopen_index(s_Zip, i, 0)};
      if (!s_ZippedFile) {
        LOG(ERROR) << "zip_fopen_index";
        zip_discard(s_Zip);
        return false;
      }

      // Read in BUFSIZ chunks and stream them through a single output stream
      // per entry, instead of re-running WriteFile (and its path guards, open,
      // seek, and close) for every chunk. The stream opens lazily so a
      // zero-byte entry still produces no file, exactly as the WriteFile loop
      // did.
      std::vector<unsigned char> s_Buffer(BUFSIZ, '\0');
      uint64_t s_Sum{0};
      std::ofstream s_OutputFile;
      while (s_Sum != s_ZipStat.size) {
        int64_t s_ReadLen{zip_fread(s_ZippedFile, s_Buffer.data(), s_Buffer.size())};
        if (s_ReadLen < 0) {
          LOG(ERROR) << "zip_fread";
          zip_fclose(s_ZippedFile);
          zip_discard(s_Zip);
          return false;
        }
        if (!s_OutputFile.is_open() && !OpenZipEntryStream(s_ExtractedFilePath, s_OutputFile)) {
          LOG(ERROR) << "Failed to extract " << s_SafeName << " to " << s_ExtractedFilePath;
          zip_fclose(s_ZippedFile);
          zip_discard(s_Zip);
          return false;
        }
        s_OutputFile.write(reinterpret_cast<const char *>(s_Buffer.data()), s_ReadLen);
        if (!s_OutputFile) {
          LOG(ERROR) << "Failed to write to file: " << s_ExtractedFilePath;
          LOG(ERROR) << "Failed to extract " << s_SafeName << " to " << s_ExtractedFilePath;
          zip_fclose(s_ZippedFile);
          zip_discard(s_Zip);
          return false;
        }
        s_Sum += s_ReadLen;
      }
      s_OutputFile.close();
      zip_fclose(s_ZippedFile);

      LOG(INFO) << "Extracted " << s_SafeName;
    } else {
      LOG(ERROR) << "zip_stat_index";
      zip_discard(s_Zip);
      return false;
    }
  }

  // zip_discard frees the zip_t without writing changes (we opened in read-
  // only mode, so there are no pending writes).
  zip_discard(s_Zip);

  return true;
}

bool ExtractZipFileToDir(const std::string &p_InputPath, const std::string &p_OutputPath) {
  if (IsEmptyString(p_InputPath)) {
    LOG(ERROR) << "Empty input path argument";
    return false;
  }

  if (IsEmptyString(p_OutputPath)) {
    LOG(ERROR) << "Empty output path argument";
    return false;
  }

  // Validate the magic bytes on disk before handing the file to libzip,
  // mirroring the check performed by ExtractZipMemoryToDir().
  if (!CheckMagicFile(p_InputPath, c_ZipMagic_, sizeof(c_ZipMagic_), true) &&           //
      !CheckMagicFile(p_InputPath, c_ZipEmptyMagic_, sizeof(c_ZipEmptyMagic_), true) && //
      !CheckMagicFile(p_InputPath, c_ZipSpannedMagic_, sizeof(c_ZipSpannedMagic_), true)) {
    LOG(ERROR) << "Invalid ZIP magic in file: " << p_InputPath;
    return false;
  }

  int s_Err{0};
  zip_t *s_Zip{zip_open(p_InputPath.c_str(), ZIP_RDONLY, &s_Err)};
  if (s_Zip == nullptr) {
    zip_error_t s_ZipError;
    zip_error_init_with_code(&s_ZipError, s_Err);
    LOG(ERROR) << "zip_open(" << p_InputPath << "): " << zip_error_strerror(&s_ZipError);
    zip_error_fini(&s_ZipError);
    return false;
  }

  uint64_t s_TotalUncompressed{0};

  // Iterate every entry in the archive.
  for (int64_t i{0}; i < zip_get_num_entries(s_Zip, 0); i++) {
    struct zip_stat s_ZipStat;
    if (zip_stat_index(s_Zip, i, 0, &s_ZipStat) == 0) {
      const std::string s_RawName{s_ZipStat.name};

      // --- ZIP bomb defenses ------------------------------------------------
      if (s_ZipStat.size > c_MaxZipUncompressedSize_) {
        LOG(ERROR) << "ZIP entry too large (" << s_ZipStat.name << ") size=" << s_ZipStat.size;
        zip_discard(s_Zip);
        return false;
      }
      if (s_TotalUncompressed + s_ZipStat.size > c_MaxZipUncompressedSize_) {
        LOG(ERROR) << "Total uncompressed ZIP payload exceeds limit";
        zip_discard(s_Zip);
        return false;
      }
      s_TotalUncompressed += s_ZipStat.size;

      // --- Layer 1: path-safety check ---------------------------------------
      if (!IsPathSafe(s_RawName)) {
        LOG(ERROR) << "ZIP entry has unsafe name, aborting extraction: " << s_RawName;
        zip_discard(s_Zip);
        return false;
      }

      // --- Layer 2: sanitize by stripping '.', '..' and root components -----
      const std::string s_SafeName{SanitizeZipEntryName(s_RawName)};
      if (s_SafeName.empty()) {
        LOG(WARNING) << "ZIP entry name sanitized to empty, skipping: " << s_RawName;
        continue;
      }

      std::filesystem::path s_ExtractedFilePath(p_OutputPath);
      s_ExtractedFilePath /= s_SafeName;

      // --- Layer 3: canonical containment check -----------------------------
      {
        const std::filesystem::path s_NormRoot{std::filesystem::path(p_OutputPath).lexically_normal()};
        const std::filesystem::path s_NormEntry{s_ExtractedFilePath.lexically_normal()};
        const std::filesystem::path s_Rel{s_NormEntry.lexically_relative(s_NormRoot)};
        if (!s_Rel.empty() && s_Rel.begin() != s_Rel.end() && s_Rel.begin()->string() == "..") {
          LOG(ERROR) << "ZIP entry escapes output directory, aborting: " << s_RawName;
          zip_discard(s_Zip);
          return false;
        }
      }

      LOG(INFO) << "Extracting " << s_SafeName << " to " << s_ExtractedFilePath << "...";

      // Ensure parent directories exist (parent_path, not remove_filename —
      // see ExtractZipMemoryToDir for the libc++ trailing-slash issue).
      const std::filesystem::path s_RootDirectory{s_ExtractedFilePath.parent_path()};
      if (!std::filesystem::exists(s_RootDirectory)) {
        if (!std::filesystem::create_directories(s_RootDirectory)) {
          LOG(ERROR) << "Failed to create directory: " << s_RootDirectory;
          zip_discard(s_Zip);
          return false;
        }
      }

      // Skip pure directory entries.
      if (s_ZipStat.size == 0 && !s_RawName.empty() && s_RawName.back() == '/') {
        continue;
      }

      struct zip_file *s_ZippedFile{zip_fopen_index(s_Zip, i, 0)};
      if (!s_ZippedFile) {
        LOG(ERROR) << "zip_fopen_index";
        zip_discard(s_Zip);
        return false;
      }

      // Stream extraction in BUFSIZ chunks through a single output stream per
      // entry (see ExtractZipMemoryToDir for why the stream opens lazily).
      std::vector<unsigned char> s_Buffer(BUFSIZ, '\0');
      uint64_t s_Sum{0};
      std::ofstream s_OutputFile;
      while (s_Sum != s_ZipStat.size) {
        int64_t s_ReadLen{zip_fread(s_ZippedFile, s_Buffer.data(), s_Buffer.size())};
        if (s_ReadLen < 0) {
          LOG(ERROR) << "zip_fread";
          zip_fclose(s_ZippedFile);
          zip_discard(s_Zip);
          return false;
        }
        if (!s_OutputFile.is_open() && !OpenZipEntryStream(s_ExtractedFilePath, s_OutputFile)) {
          LOG(ERROR) << "Failed to extract " << s_SafeName << " to " << s_ExtractedFilePath;
          zip_fclose(s_ZippedFile);
          zip_discard(s_Zip);
          return false;
        }
        s_OutputFile.write(reinterpret_cast<const char *>(s_Buffer.data()), s_ReadLen);
        if (!s_OutputFile) {
          LOG(ERROR) << "Failed to write to file: " << s_ExtractedFilePath;
          LOG(ERROR) << "Failed to extract " << s_SafeName << " to " << s_ExtractedFilePath;
          zip_fclose(s_ZippedFile);
          zip_discard(s_Zip);
          return false;
        }
        s_Sum += s_ReadLen;
      }
      s_OutputFile.close();
      zip_fclose(s_ZippedFile);

      LOG(INFO) << "Extracted " << s_SafeName;
    } else {
      LOG(ERROR) << "zip_stat_index";
      zip_discard(s_Zip);
      return false;
    }
  }

  zip_discard(s_Zip);

  return true;
}

// ============================================================================
// ZIP packing
// ============================================================================

/*
 * @brief Recursively adds directory contents to an open ZIP archive.
 *
 * This is a private helper used by PackDirToZipFile(). It walks the directory
 * tree rooted at @p p_CurrentPath and adds each regular file and sub-directory
 * to the archive. @p p_Prefix tracks the relative path inside the ZIP (empty
 * for the top level).
 *
 * Files are stored uncompressed (ZIP_CM_STORE) for speed. When the archived
 * files are already small or incompressible, compression provides no
 * meaningful benefit, and the uncompressed format makes debugging with
 * external tools easier.
 *
 * @param p_Zip          Open libzip archive handle.
 * @param p_BasePath     Root directory on disk (used for relative-path
 *                       computation).
 * @param p_CurrentPath  Current directory being traversed.
 * @param p_Prefix       Path prefix inside the ZIP.
 * @return true on success.
 */
static bool AddDirectoryToZip(zip_t *p_Zip, const std::filesystem::path &p_BasePath, const std::filesystem::path &p_CurrentPath, const std::string &p_Prefix) {
  // Host filesystems enumerate directory entries in arbitrary order (ext4 hash
  // order vs APFS), so sort the paths for a reproducible archive layout.
  std::vector<std::filesystem::path> s_Paths;
  for (const std::filesystem::directory_entry &l_Entry : std::filesystem::directory_iterator(p_CurrentPath)) {
    // cppcheck-suppress useStlAlgorithm - Project convention uses raw loops, std::transform rewrite is forbidden
    s_Paths.push_back(l_Entry.path());
  }
  std::sort(s_Paths.begin(), s_Paths.end());

  for (const std::filesystem::path &l_Path : s_Paths) {
    std::string s_RelName{p_Prefix.empty() ? l_Path.filename().string() : p_Prefix + "/" + l_Path.filename().string()};

    if (std::filesystem::is_directory(l_Path)) {
      // Add an explicit directory entry to the archive so that empty
      // directories are preserved.
      if (zip_dir_add(p_Zip, (s_RelName + "/").c_str(), ZIP_FL_ENC_UTF_8) < 0) {
        LOG(ERROR) << "zip_dir_add failed for: " << s_RelName;
        return false;
      }
      // Recurse into the sub-directory.
      if (!AddDirectoryToZip(p_Zip, p_BasePath, l_Path, s_RelName)) {
        return false;
      }
    } else if (std::filesystem::is_regular_file(l_Path)) {
      // Create a zip source directly from the file on disk. libzip will read
      // the file lazily when zip_close() is called.
#if defined(_WIN32)
      // On Windows path::c_str() returns const wchar_t*; narrow it first.
      zip_source_t *s_Src{zip_source_file(p_Zip, l_Path.string().c_str(), 0, -1)};
#else
      zip_source_t *s_Src{zip_source_file(p_Zip, l_Path.c_str(), 0, -1)};
#endif
      if (s_Src == nullptr) {
        LOG(ERROR) << "zip_source_file failed for: " << s_RelName << " - " << zip_strerror(p_Zip);
        return false;
      }

      zip_int64_t s_Idx{zip_file_add(p_Zip, s_RelName.c_str(), s_Src, ZIP_FL_ENC_UTF_8 | ZIP_FL_OVERWRITE)};
      if (s_Idx < 0) {
        zip_source_free(s_Src);
        LOG(ERROR) << "zip_file_add failed for: " << s_RelName << " - " << zip_strerror(p_Zip);
        return false;
      }

      // Store uncompressed for speed
      zip_set_file_compression(p_Zip, static_cast<zip_uint64_t>(s_Idx), ZIP_CM_STORE, 0);
    }
  }

  return true;
}

/*
 * @brief Packs a directory tree into an in-memory ZIP archive.
 *
 * Uses a temporary file as an intermediary because libzip does not cleanly
 * support writing multi-file archives entirely in memory. The temporary file
 * is read back into @p p_Output and then deleted.
 */
bool PackDirToZipMemory(const std::string &p_InputPath, std::vector<unsigned char> &p_Output) {
  if (IsEmptyString(p_InputPath)) {
    LOG(ERROR) << "Empty path argument";
    return false;
  }
  if (!std::filesystem::is_directory(p_InputPath)) {
    LOG(ERROR) << "Not a directory: " << p_InputPath;
    return false;
  }

  // Write to a temporary file, then read the result into memory.
  std::string s_TmpPath{p_InputPath + ".tmp.zip"};
  if (!PackDirToZipFile(p_InputPath, s_TmpPath)) {
    return false;
  }

  uintmax_t s_Size{std::filesystem::file_size(s_TmpPath)};
  p_Output.resize(s_Size);
  std::ifstream s_In(s_TmpPath, std::ios::binary);
  if (!s_In) {
    LOG(ERROR) << "Cannot open temp zip: " << s_TmpPath;
    std::filesystem::remove(s_TmpPath);
    return false;
  }
  s_In.read(reinterpret_cast<char *>(p_Output.data()), static_cast<std::streamsize>(s_Size)); // Flawfinder: ignore - Vector resized to file size, read length bounded
  s_In.close();
  std::filesystem::remove(s_TmpPath);

  return true;
}

/*
 * @brief Packs a directory tree into a ZIP file on disk.
 *
 * Creates (or truncates) the output file, recursively adds every file and sub-
 * directory via AddDirectoryToZip(), and finalises the archive with
 * zip_close(). All files are stored uncompressed (ZIP_CM_STORE).
 */
bool PackDirToZipFile(const std::string &p_InputPath, const std::string &p_OutputPath) {
  if (IsEmptyString(p_InputPath)) {
    LOG(ERROR) << "Empty input path argument";
    return false;
  }
  if (IsEmptyString(p_OutputPath)) {
    LOG(ERROR) << "Empty output path argument";
    return false;
  }
  if (!std::filesystem::is_directory(p_InputPath)) {
    LOG(ERROR) << "Not a directory: " << p_InputPath;
    return false;
  }

  int s_Err{0};
  zip_t *s_Zip{zip_open(p_OutputPath.c_str(), ZIP_CREATE | ZIP_TRUNCATE, &s_Err)};
  if (s_Zip == nullptr) {
    zip_error_t s_ZipError;
    zip_error_init_with_code(&s_ZipError, s_Err);
    LOG(ERROR) << "zip_open failed: " << zip_error_strerror(&s_ZipError);
    zip_error_fini(&s_ZipError);
    return false;
  }

  std::filesystem::path s_Base(p_InputPath);
  if (!AddDirectoryToZip(s_Zip, s_Base, s_Base, "")) {
    zip_discard(s_Zip);
    return false;
  }

  // zip_close flushes pending writes and finalises the archive. On failure we
  // fall back to zip_discard (which frees resources without writing).
  if (zip_close(s_Zip) != 0) {
    LOG(ERROR) << "zip_close failed: " << zip_strerror(s_Zip);
    zip_discard(s_Zip);
    return false;
  }

  LOG(INFO) << "Created zip: " << p_OutputPath;

  return true;
}

// ============================================================================
// Numeric utilities
// ============================================================================

/*
 * @brief Rounds @p p_NumToRound up to the nearest multiple of @p p_Multiple.
 *
 * Returns @p p_NumToRound unchanged when @p p_Multiple is zero (to avoid
 * division-by-zero) or when @p p_NumToRound is already aligned.
 */
uint32_t RoundUp(uint32_t p_NumToRound, uint32_t p_Multiple) {
  if (p_Multiple == 0) {
    return p_NumToRound;
  }

  uint32_t s_Remainder{p_NumToRound % p_Multiple};
  if (s_Remainder == 0) {
    return p_NumToRound;
  }

  return p_NumToRound + p_Multiple - s_Remainder;
}

// ============================================================================
// Diagnostic hex dump
// ============================================================================

/*
 * @brief Produces a human-readable hex dump formatted like `xxd` /
          `hexdump -C`.
 *
 * Each row contains:
 *   - An optional prefix string (handy for indenting inside log messages).
 *   - An 8-digit hex offset.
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
  const size_t s_Lines{(p_Len + 15) / 16};
  std::string s_Output;
  s_Output.reserve(s_Lines * (p_Prefix.size() + 77));

  static constexpr char s_Hex[] = "0123456789ABCDEF";

  for (size_t i{0}; i < p_Len; i += 16) {
    // Prefix
    s_Output.append(p_Prefix);

    // 8-digit offset
    for (int j{28}; j >= 0; j -= 4) {
      s_Output.push_back(s_Hex[(i >> j) & 0xF]);
    }
    s_Output.append(": ");

    // Hex bytes (with extra space after byte 7)
    for (size_t j{0}; j < 16; ++j) {
      if (i + j < p_Len) {
        const unsigned char s_Char{s_Buf[i + j]};
        s_Output.push_back(s_Hex[s_Char >> 4]);
        s_Output.push_back(s_Hex[s_Char & 0xF]);
        s_Output.push_back(' ');
      } else {
        s_Output.append("   ");
      }
      if (j == 7) {
        s_Output.push_back(' ');
      }
    }

    s_Output.push_back(' ');

    // ASCII column
    for (size_t j{0}; j < 16; ++j) {
      if (i + j < p_Len) {
        const unsigned char s_Char{s_Buf[i + j]};
        s_Output.push_back(std::isprint(s_Char) ? static_cast<char>(s_Char) : '.');
      }
    }

    if (i + 16 < p_Len) {
      s_Output.push_back('\n');
    }
  }

  return s_Output;
}
