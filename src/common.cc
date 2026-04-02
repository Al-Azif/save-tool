// This is an open source non-commercial project. Dear PVS-Studio, please check it.
// PVS-Studio Static Code Analyzer for C, C++, C#, and Java: https://pvs-studio.com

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
 *     - File reading and writing (WriteFile)
 *     - ZIP archive extraction and creation
 *     - Path safety validation (IsPathSafe)
 *     - Hex dump formatting (HexDump)
 */

// Self
#include "common.h"

// C

// C++
#include <algorithm>  // std::all_of, std::replace
#include <cctype>     // std::isprint, std::isspace
#include <cstddef>    // size_t
#include <cstdint>    // int64_t, uint8_t, uint32_t, uint64_t, uintmax_t
#include <cstring>    // std::memcmp
#include <filesystem> // std::filesystem::create_directories, std::filesystem::directory_entry, std::filesystem::directory_iterator, std::filesystem::exists, std::filesystem::file_size, std::filesystem::is_directory, std::filesystem::is_regular_file, std::filesystem::path, std::filesystem::remove
#include <fstream>    // std::ifstream, std::ofstream
#include <iomanip>    // std::setfill, std::setw
#include <ios>        // std::hex, std::ios::beg, std::ios::binary, std::ios::end, std::ios::in, std::ios::out, std::ios::trunc, std::streamsize, std::uppercase
#include <sstream>    // std::stringstream
#include <string>     // std::string
#include <vector>     // std::vector

// Other libraries
#include <glog/logging.h> // LOG
#include <zip.h>          // zip_close, zip_dir_add, zip_discard, zip_error_fini, zip_error_init_with_code, zip_error_strerror, zip_error_t, zip_fclose, zip_file, zip_file_add, zip_fopen_index, zip_fread, zip_get_num_entries, zip_int64_t, zip_open, zip_open_from_source, zip_set_file_compression, zip_source_buffer_create, zip_source_file, zip_source_free, zip_source_t, zip_stat, zip_stat_index, zip_strerror, zip_t, zip_uint64_t, ZIP_CM_STORE, ZIP_CREATE, ZIP_FL_ENC_UTF_8, ZIP_FL_OVERWRITE, ZIP_RDONLY, ZIP_TRUNCATE

// This Project's

// Banned
#include "../external/banned/banned.h"

// ============================================================================
// Magic validation
// ============================================================================

/*
 * @brief Compares the first @p p_MagicLen bytes of @p p_Input against @p
          p_Magic.
 *
 * All three pointer / size preconditions are checked defensively before the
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
    LOG(ERROR) << "Input data is NULL";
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

  std::vector<unsigned char> s_InputData(p_MagicLen);
  if (!s_InputFile.read(reinterpret_cast<char *>(s_InputData.data()), p_MagicLen).good()) { // Flawfinder: ignore - Buffer sized to p_MagicLen, checked above
    s_InputFile.close();
    LOG(ERROR) << "Unable to read input file " << p_FilePath;
    return false;
  }
  s_InputFile.close();

  return CheckMagic(s_InputData.data(), p_Magic, p_MagicLen, p_Silent);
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
bool IsEmptyString(const std::string &p_InputString) {
  if (p_InputString.empty() || std::all_of(p_InputString.begin(), p_InputString.end(), [](char c) { return std::isspace(static_cast<unsigned char>(c)); })) {
    return true;
  }

  return false;
}

/*
 * @brief Returns true if @p p_Input ends with the substring @p p_Match.
 *
 * Edge cases:
 *   - Empty @p p_Match -> trivially true (every string ends with "").
 *   - Empty @p p_Input with non-empty @p p_Match -> false.
 *   - @p p_Input shorter than @p p_Match -> false (cannot contain it).
 */
bool EndsWith(const std::string &p_Input, const std::string &p_Match) {
  if (IsEmptyString(p_Match)) {
    return true;
  }

  // p_Input is empty but p_Match is not - already handled by the check above.
  if (IsEmptyString(p_Input)) {
    return false;
  }

  if (p_Input.size() < p_Match.size()) {
    return false;
  }

  if (p_Input.compare(p_Input.size() - p_Match.size(), p_Match.size(), p_Match) == 0) {
    return true;
  }

  return false;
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
bool WriteFile(const unsigned char *p_Input, size_t p_InputLen, const std::string &p_OutputPath, int64_t p_Offset) {
  if (p_Input == nullptr && p_InputLen != 0) {
    LOG(ERROR) << "Input data is NULL";
    return false;
  }

  if (IsEmptyString(p_OutputPath)) {
    LOG(ERROR) << "Empty path argument";
    return false;
  }

  // Zero-byte files are valid, but logging helps spot bugs.
  if (p_InputLen == 0) {
    LOG(WARNING) << "Input length is zero";
  }

  // Create parent directories (equivalent to `mkdir -p`).
  std::filesystem::path s_RootDirectory(p_OutputPath);
  s_RootDirectory.remove_filename();
  if (!IsEmptyString(s_RootDirectory.string())) {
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

// ============================================================================
// Path-safety helpers
// ============================================================================

/*
 * @brief Returns true if @p filename is safe to use as a relative filesystem
 *        path component.
 *
 * Rejects empty strings, absolute paths (leading '/'), embedded NULL bytes,
 * backslashes, and any path component that is exactly "..". The ".." check
 * uses a slash-sandwich: the string is enclosed in '/' and searched for
 * "/../", which catches bare "..", "../prefix", "suffix/..", and interior
 * "/../" without false-positives on names like "safe..name" (which becomes
 * "/safe..name/" - no match).
 *
 * Callers that compose this path with an output directory should still
 * canonicalise and verify containment as an additional safety net, but this
 * function itself is now a meaningful first traversal barrier.
 */
bool IsPathSafe(const std::string &filename) {
  if (filename.empty()) {
    return false;
  }

  // Absolute paths are never acceptable as relative ZIP / download targets.
  if (filename[0] == '/') {
    return false;
  }

  // Embedded NULL bytes can be used to truncate paths on some filesystems.
  if (filename.find('\0') != std::string::npos) {
    return false;
  }

  // Backslashes are not a valid path separator on the target platform and can
  // be used to smuggle Windows-style traversal sequences. Normalisation of
  // backslashes is the job of SanitizeZipEntryName(), not this validator.
  if (filename.find('\\') != std::string::npos) {
    return false;
  }

  // Reject ".." as a path component without rejecting filenames that merely
  // contain two adjacent dots (e.g. "safe..name"). Surrounding the string with
  // '/' turns a bare ".." into "/../" and an interior "a/.." into "/a/../",
  // both of which contain the substring "/../". A filename like "safe..name"
  // becomes "/safe..name/", which does not match.
  const std::string s_Sandwiched{'/' + filename + '/'};
  if (s_Sandwiched.find("/../") != std::string::npos) {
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
std::string SanitizeZipEntryName(const std::string &name) {
  // Normalise Windows-style backslash separators first.
  std::string s_Normalized{name};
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
 * @brief Extracts a ZIP archive held in memory into a directory on disk.
 *
 * Uses libzip's source-from-buffer API to avoid writing the archive to a
 * temporary file first. Each entry is read in BUFSIZ-sized chunks and written
 * to the corresponding output path via WriteFile().
 *
 * The function probes three ZIP magic signatures because a valid archive can
 * start with any of them depending on how it was created:
 *   - PK\x03\x04 - normal local file header.
 *   - PK\x05\x06 - empty archive (end-of-central-directory only).
 *   - PK\x07\x08 - spanned / split archive.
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
bool ExtractZipMemoryToDir(const unsigned char *p_Input, size_t p_InputLen, const std::string &p_OutputPath) {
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

  if (IsEmptyString(p_OutputPath)) {
    LOG(ERROR) << "Empty path argument";
    return false;
  }

  // Probe all three valid ZIP magic signatures.
  if (!CheckMagic(p_Input, c_ZipMagic_, sizeof(c_ZipMagic_)) &&           //
      !CheckMagic(p_Input, c_ZipEmptyMagic_, sizeof(c_ZipEmptyMagic_)) && //
      !CheckMagic(p_Input, c_ZipSpannedMagic_, sizeof(c_ZipSpannedMagic_))) {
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
      // component (via the slash-sandwich trick in IsPathSafe()).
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

      // Ensure parent directories exist.
      std::filesystem::path s_RootDirectory{s_ExtractedFilePath};
      s_RootDirectory.remove_filename();
      if (!std::filesystem::exists(s_RootDirectory)) {
        if (!std::filesystem::create_directories(s_RootDirectory)) {
          LOG(ERROR) << "Failed to create directory: " << s_RootDirectory;
          zip_discard(s_Zip);
          return false;
        }
      }

      // Skip pure directory entries - detected by the trailing '/' in the RAW
      // entry name and a zero payload size (the directory itself has already
      // been created above via remove_filename / create_directories).
      if (s_ZipStat.size == 0 && !s_RawName.empty() && s_RawName.back() == '/') {
        continue;
      }

      struct zip_file *s_ZippedFile{zip_fopen_index(s_Zip, i, 0)};
      if (!s_ZippedFile) {
        LOG(ERROR) << "zip_fopen_index";
        zip_discard(s_Zip);
        return false;
      }

      // Read in BUFSIZ chunks and write incrementally using the offset
      // parameter of WriteFile. This avoids allocating the full file in memory
      // and mirrors a streaming extraction pattern.
      std::vector<unsigned char> s_Buffer(BUFSIZ, '\0');
      uint64_t l_Sum{0};
      while (l_Sum != s_ZipStat.size) {
        int64_t s_ReadLen{zip_fread(s_ZippedFile, s_Buffer.data(), s_Buffer.size())};
        if (s_ReadLen < 0) {
          LOG(ERROR) << "zip_fread";
          zip_fclose(s_ZippedFile);
          zip_discard(s_Zip);
          return false;
        }
        if (!WriteFile(s_Buffer.data(), s_ReadLen, s_ExtractedFilePath, l_Sum)) {
          LOG(ERROR) << "Failed to extract " << s_SafeName << " to " << s_ExtractedFilePath;
          zip_fclose(s_ZippedFile);
          zip_discard(s_Zip);
          return false;
        }
        l_Sum += s_ReadLen;
      }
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

      // Ensure parent directories exist.
      std::filesystem::path s_RootDirectory{s_ExtractedFilePath};
      s_RootDirectory.remove_filename();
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

      // Stream extraction in BUFSIZ chunks.
      std::vector<unsigned char> s_Buffer(BUFSIZ, '\0');
      uint64_t l_Sum{0};
      while (l_Sum != s_ZipStat.size) {
        int64_t s_ReadLen{zip_fread(s_ZippedFile, s_Buffer.data(), s_Buffer.size())};
        if (s_ReadLen < 0) {
          LOG(ERROR) << "zip_fread";
          zip_fclose(s_ZippedFile);
          zip_discard(s_Zip);
          return false;
        }
        if (!WriteFile(s_Buffer.data(), s_ReadLen, s_ExtractedFilePath, l_Sum)) {
          LOG(ERROR) << "Failed to extract " << s_SafeName << " to " << s_ExtractedFilePath;
          zip_fclose(s_ZippedFile);
          zip_discard(s_Zip);
          return false;
        }
        l_Sum += s_ReadLen;
      }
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
  for (const std::filesystem::directory_entry &l_Entry : std::filesystem::directory_iterator(p_CurrentPath)) {
    std::string s_RelName{p_Prefix.empty() ? l_Entry.path().filename().string() : p_Prefix + "/" + l_Entry.path().filename().string()};

    if (l_Entry.is_directory()) {
      // Add an explicit directory entry to the archive so that empty
      // directories are preserved.
      if (zip_dir_add(p_Zip, (s_RelName + "/").c_str(), ZIP_FL_ENC_UTF_8) < 0) {
        LOG(ERROR) << "zip_dir_add failed for: " << s_RelName;
        return false;
      }
      // Recurse into the sub-directory.
      if (!AddDirectoryToZip(p_Zip, p_BasePath, l_Entry.path(), s_RelName)) {
        return false;
      }
    } else if (l_Entry.is_regular_file()) {
      // Create a zip source directly from the file on disk. libzip will read
      // the file lazily when zip_close() is called.
      zip_source_t *s_Src{zip_source_file(p_Zip, l_Entry.path().c_str(), 0, -1)};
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
 * @brief Produces a human-readable hex dump formatted like`xxd` /
          `hexdump -C`.
 *
 * Each row contains:
 *   - An optional prefix string (handy for indenting inside log messages).
 *   - An 8-digit hex offset.
 *   - 16 hex bytes separated by spaces (with an extra gap after byte 7).
 *   - An ASCII representation (non-printable bytes shown as '.').
 *
 * Based on the public-domain hex-dump snippet from
 * https://stackoverflow.com/a/29865.
 */
std::string HexDump(const void *p_Pointer, size_t p_Len, const std::string &p_Prefix) {
  if (p_Pointer == nullptr || p_Len == 0) {
    return std::string();
  }

  const unsigned char *s_Buffer{static_cast<const unsigned char *>(p_Pointer)};

  std::stringstream s_OutputString;

  for (size_t i{0}; i < p_Len; i += 16) {
    // Offset column.
    s_OutputString << p_Prefix << std::uppercase << std::setfill('0') << std::setw(8) << std::hex << i << ": ";

    // Hex column (16 bytes per row, space-separated, extra gap at byte 7).
    for (uint8_t j{0}; j < 16; j++) {
      if (i + j < p_Len) {
        s_OutputString << std::uppercase << std::setfill('0') << std::setw(2) << std::hex << static_cast<uint32_t>(s_Buffer[i + j]) << " ";
      } else {
        s_OutputString << "   ";
      }
      if (j == 7) {
        s_OutputString << " ";
      }
    }

    s_OutputString << " ";

    // ASCII column (printable characters, or '.' for non-printable).
    for (uint8_t j{0}; j < 16; j++) {
      if (i + j < p_Len) {
        if (std::isprint(static_cast<unsigned char>(s_Buffer[i + j]))) {
          s_OutputString << s_Buffer[i + j];
        } else {
          s_OutputString << ".";
        }
      }
    }

    // Newline between rows, but not after the last row.
    if (i + 16 < p_Len) {
      s_OutputString << "\n";
    }
  }

  return s_OutputString.str();
}
