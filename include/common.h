/*
 * File: common.h
 *
 * Summary:
 *     Common utility functions and constants shared across the entire project.
 *
 * Description:
 *     Provides general-purpose helpers: hex formatting, string inspection,
 *     file I/O, ZIP compression and decompression, semantic versioning, and
 *     OS-portable path constants. Template helpers (Hex, SemanticVersion) are
 *     defined inline so they are visible at every call site for instantiation.
 *
 * Responsibilities:
 *     - Hex formatting (Hex template)
 *     - String inspection (IsEmptyString, EndsWith)
 *     - File I/O (WriteFile, WritePreparedFile, CheckMagic)
 *     - ZIP archive operations
 *     - Semantic versioning (SemanticVersion)
 *     - OS-portable path constants
 *
 * Notes:
 *     ZIP magic constants are defined as const arrays (not constexpr) because
 *     their values contain non-printable characters. Targets strict ISO C++17
 *     (no compiler extensions).
 */

#ifndef COMMON_H_
#define COMMON_H_

#include <algorithm>   // std::min
#include <cstddef>     // size_t
#include <cstdint>     // int64_t, uint32_t, uint64_t
#include <filesystem>  // std::filesystem::path
#include <functional>  // std::function
#include <iomanip>     // std::setfill, std::setw
#include <ios>         // std::hex, std::uppercase
#include <sstream>     // std::stringstream
#include <string>      // std::string
#include <string_view> // std::string_view
#include <vector>      // std::vector

// ============================================================================
// Platform constants
// ============================================================================

/*
 * @brief Maximum path length (in characters) used for stack-allocated path
          buffers throughout the project.
 *
 * 255 was chosen because it aligns with the POSIX NAME_MAX limit and is
 * sufficient for the relative paths that appear inside typical container
 * images. Longer absolute paths are handled via std::string /
 * std::filesystem::path.
 */
constexpr size_t c_MaxPath_{255};

/*
 * @brief OS-specific directory separator character and its string form.
 *
 * On Windows the backslash is the canonical separator; everywhere else we use
 * a forward slash. These constants are used when composing or splitting raw
 * path strings (as opposed to std::filesystem::path, which handles separators
 * automatically).
 */
#ifdef _WIN32
constexpr char c_OsSep_{'\\'};
constexpr const char *c_ConstOsSep_{"\\"};
#else
constexpr char c_OsSep_{'/'};
constexpr const char *c_ConstOsSep_{"/"};
#endif

// ============================================================================
// ZIP magic constants
// ============================================================================

/*
 * @brief Standard ZIP local-file-header magic (PK\x03\x04).
 *
 * Used by CheckMagic() to identify normal ZIP archives before attempting
 * extraction. Three distinct magic values are checked because ZIP archives can
 * begin with different signature types depending on how they were created.
 */
const char c_ZipMagic_[0x4]{'\x50', '\x4B', '\x03', '\x04'}; // Flawfinder: ignore - Fixed-size magic constant, buffer overflow not possible

/*
 * @brief Empty ZIP archive magic (PK\x05\x06 - end-of-central-directory only).
 */
const char c_ZipEmptyMagic_[0x4]{'\x50', '\x4B', '\x05', '\x06'}; // Flawfinder: ignore - Fixed-size magic constant, buffer overflow not possible

/*
 * @brief Spanned/split ZIP archive magic (PK\x07\x08).
 */
const char c_ZipSpannedMagic_[0x4]{'\x50', '\x4B', '\x07', '\x08'}; // Flawfinder: ignore - Fixed-size magic constant, buffer overflow not possible

/*
 * @brief Maximum total uncompressed bytes that we'll tolerate during ZIP
 *        extraction.
 *
 * This is a defensive limit suitable for the web service context where a
 * malicious client could upload a specially crafted archive. Any archive whose
 * entries claim to expand to more than this amount will be rejected before
 * writing a single byte to disk.
 */
constexpr uint64_t c_MaxZipUncompressedSize_{1024ULL * 1024ULL * 1024ULL};

// ============================================================================
// Utility macros
// ============================================================================

/*
 * @def UNUSED(x)
 * @brief Silences "unused parameter" warnings without a `[[maybe_unused]]`
 *        attribute.
 *
 * We use the cast-to-void idiom rather than `[[maybe_unused]]` because some
 * older toolchains and static analysers do not fully support the C++17
 * attribute, and `(void)(x)` is universally portable.
 */
#define UNUSED(x) (void)(x)

// ============================================================================
// Hex formatting
// ============================================================================

/*
 * @brief Converts an integral value to an uppercase hexadecimal string.
 *
 * @tparam T
 *     Any unsigned integer type (uint8_t through uint64_t).
 * @param x
 *     The value to format.
 * @param p_Trim
 *     If true, leading "00" pairs are stripped (down to a minimum of two hex
 *     digits) so that small values print concisely. Defaults to true.
 * @param p_Prepend
 *     If true, a "0x" prefix is prepended. Defaults to true.
 * @return A human-readable hex string (e.g. "0x1A", "0x00FF").
 *
 * Why a template rather than an overload set?
 *   A single template avoids writing separate overloads for each integer width
 *   while still preserving the exact number of hex digits via `sizeof(T)`. The
 *   widening cast to `uint64_t` ensures `std::hex` formats the full value
 *   regardless of the actual type width.
 */
template <class T>
inline std::string Hex(T x, bool p_Trim = true, bool p_Prepend = true) {
  std::stringstream s_HexAssembler;
  s_HexAssembler << std::uppercase << std::hex << std::setw(sizeof(T) * 2) << std::setfill('0') << static_cast<uint64_t>(x);
  std::string s_Output{s_HexAssembler.str()};
  if (p_Trim) {
    // Remove leading zero-pairs but always keep at least two hex digits so
    // that the value "0" still prints as "0x00" rather than an empty string.
    s_Output.erase(0, std::min(s_Output.find_first_not_of("00"), s_Output.size() - 2));
  }
  if (p_Prepend) {
    s_Output = "0x" + s_Output;
  }

  return s_Output;
}

// ============================================================================
// Semantic versioning
// ============================================================================

/*
 * @brief A simple Major.Minor.Patch version number with comparison operators.
 *
 * Used to compare version numbers parsed from metadata or configuration files.
 * The version string must be in the form "M.m.p"; any trailing characters
 * after the third integer are silently ignored.
 *
 * Only the three standard comparison operators are provided (<, ==, >). `<=`
 * and `>=` can be composed from those if ever needed; they were omitted to
 * keep the struct minimal.
 */
struct SemanticVersion {
  int major;
  int minor;
  int patch;

  /*
   * @brief Constructs a SemanticVersion by parsing a "M.m.p" string.
   *
   * Fields that cannot be parsed default to 0. This is intentional: a
   * malformed version string should not crash; it simply compares as the
   * lowest possible version.
   */
  explicit SemanticVersion(const std::string &p_VersionStr) : major(0), minor(0), patch(0) {
    char s_Dot;
    std::stringstream s_StringStream(p_VersionStr);
    s_StringStream >> major >> s_Dot >> minor >> s_Dot >> patch;
  }

  /** @brief Lexicographic less-than comparison (major, then minor, then patch). */
  bool operator<(const SemanticVersion &p_Other) const {
    if (major != p_Other.major) {
      return major < p_Other.major;
    }
    if (minor != p_Other.minor) {
      return minor < p_Other.minor;
    }

    return patch < p_Other.patch;
  }

  /** @brief Exact equality comparison of all three components. */
  bool operator==(const SemanticVersion &p_Other) const {
    return major == p_Other.major && minor == p_Other.minor && patch == p_Other.patch;
  }

  /** @brief Lexicographic greater-than comparison (delegates to operator<). */
  bool operator>(const SemanticVersion &p_Other) const {
    return p_Other < *this;
  }
};

// ============================================================================
// File and buffer utilities (implemented in common.cc)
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
 *
 * @param p_In
 *     Pointer to the read-only input buffer.
 * @param p_InLen
 *     Length of the input buffer in bytes.
 * @param p_Out
 *     The output vector whose backing storage is tested.
 * @return true if the ranges overlap.
 */
bool BuffersOverlap(const unsigned char *p_In, size_t p_InLen, const std::vector<unsigned char> &p_Out);

/*
 * @brief Compares the first @p p_MagicLen bytes of @p p_Input against @p
          p_Magic.
 *
 * @param p_Input
 *     Pointer to the buffer to inspect.
 * @param p_Magic
 *     Pointer to the expected magic bytes.
 * @param p_MagicLen
 *     Number of bytes to compare.
 * @param p_Silent
 *     If true, suppress the LOG(ERROR) on mismatch. Useful when the caller is
 *     probing multiple possible formats and a mismatch is expected.
 * @return true if the first @p p_MagicLen bytes match exactly.
 *
 * @note Callers are responsible for ensuring that @p p_Input points to a
 *       buffer of at least @p p_MagicLen bytes. The function cannot validate
 *       buffer length from a raw pointer alone.
 */
bool CheckMagic(const unsigned char *p_Input, const char *p_Magic, size_t p_MagicLen, bool p_Silent = false);

/*
 * @brief Reads the first @p p_MagicLen bytes of a file and compares them
          against @p p_Magic.
 *
 * This is a convenience wrapper around CheckMagic() that handles file I/O. The
 * file is opened in binary mode and only the magic-length prefix is read, so
 * arbitrarily large files can be checked efficiently.
 *
 * @param p_FilePath
 *     Path to the file to inspect.
 * @param p_Magic
 *     Pointer to the expected magic bytes.
 * @param p_MagicLen
 *     Number of bytes to compare.
 * @param p_Silent
 *     If true, suppress the LOG(ERROR) on mismatch.
 * @return true if the file's leading bytes match the magic.
 */
bool CheckMagicFile(const std::filesystem::path &p_FilePath, const char *p_Magic, size_t p_MagicLen, bool p_Silent = false);

/*
 * @brief Returns true if @p p_InputString is empty or consists entirely of
 *        whitespace.
 *
 * Used throughout the project to reject blank path arguments and optional
 * string parameters before doing any real work.
 */
bool IsEmptyString(std::string_view p_InputString) noexcept;

/*
 * @brief Returns true if @p p_Input ends with the substring @p p_Match.
 *
 * An empty @p p_Match is treated as a trivially successful match (every string
 * "ends with" an empty string).
 */
bool EndsWith(std::string_view p_Input, std::string_view p_Match) noexcept;

/*
 * @brief Writes @p p_InputLen bytes from @p p_Input to the file at @p
          p_OutputPath.
 *
 * Parent directories are created automatically (equivalent to `mkdir -p`). If
 * @p p_Offset is non-zero the file is opened in read-write mode and the data
 * is written starting at that byte offset; otherwise the file is truncated and
 * rewritten from scratch.
 *
 * @param p_Input
 *     Pointer to the data to write.
 * @param p_InputLen
 *     Number of bytes to write.
 * @param p_OutputPath
 *     Destination file path.
 * @param p_Offset
 *     Byte offset within the file at which to begin writing. Defaults to 0
 *     (meaning truncate + write from start). Non-zero offsets are currently
 *     only used by ExtractZipMemoryToDir() for incremental chunk writes.
 * @return true on success, false on I/O error.
 */
bool WriteFile(const unsigned char *p_Input, size_t p_InputLen, const std::filesystem::path &p_OutputPath, int64_t p_Offset = 0);

/*
 * @brief Streams a sized image to @p p_Path through prepare/writeAt callbacks.
 *
 * Parent directories are created automatically. @p p_Export is called with a
 * prepare callback that truncates @p p_Path and resizes it to the requested
 * byte count (gap and trailing bytes read back as zeros) and a writeAt
 * callback that patches bytes at an offset without truncating. Zero-length
 * writes are no-ops. A failed export removes the partial file.
 *
 * @param p_Path
 *     Destination file path.
 * @param p_Export
 *     Callback receiving (prepare, writeAt). Must return false on failure.
 * @return true on success.
 */
bool WritePreparedFile(const std::filesystem::path &p_Path, const std::function<bool(const std::function<bool(size_t p_OutputSize)> &p_Prepare, const std::function<bool(uint64_t p_Offset, const unsigned char *p_Data, size_t p_Len)> &p_WriteAt)> &p_Export);

/*
 * @brief Read-only memory mapping of a file (RAII).
 *
 * Maps the whole file read-only on Open() and unmaps on Close()/destruction.
 * The mapped pages are backed by the file itself (evictable, shared with the
 * page cache), so walking a very large image this way does not keep it
 * resident in RAM the way a std::vector copy does. Cross-platform: uses
 * mmap on POSIX and MapViewOfFile on Windows.
 *
 * Non-copyable; the mapping is owned by this instance.
 */
class MappedFile {
public:
  bool Open(const std::string &p_Path);
  void Close();
  const unsigned char *Data() const;
  size_t Size() const;

  MappedFile() = default;
  ~MappedFile();

  MappedFile(const MappedFile &) = delete;
  MappedFile &operator=(const MappedFile &) = delete;

private:
  const unsigned char *m_Data{nullptr};
  size_t m_Size{0};
#ifdef _WIN32
  void *m_FileHandle{nullptr}; // HANDLE — stored as void* to avoid pulling <windows.h> into the header
  void *m_MapHandle{nullptr};  // HANDLE
#endif
};

/*
 * @brief Returns true if @p filename is safe to use as a relative filesystem
 *        path component.
 *
 * Rejects empty strings, paths that begin with '/' (absolute paths), paths
 * containing embedded NULL bytes, and paths containing a backslash. Note that
 * ".." path components ARE rejected here: the string is surrounded with '/'
 * before checking for "/../", which catches bare "..", leading "../", trailing
 * "/..", and interior "/../" segments without falsely rejecting filenames that
 * merely contain two adjacent dots (e.g. "safe..name").
 *
 * @param p_Filename
 *     The filename or relative path to inspect.
 * @return true if the filename passes all lightweight sanity checks.
 */
bool IsPathSafe(const std::string &p_Filename);

/*
 * @brief Sanitizes a raw ZIP entry name into a safe relative path.
 *
 * Converts backslashes to forward slashes and then iterates over path
 * components, discarding the root separator ('/'), current-directory ('.') and
 * parent-directory ('..') elements. This prevents path-traversal attacks from
 * maliciously crafted ZIP archives.
 *
 * This function is intended as a defense-in-depth complement to IsPathSafe()
 * and the canonical-path containment check performed in
 * ExtractZipMemoryToDir().
 *
 * @param p_Name
 *     The raw ZIP entry name as stored in the archive.
 * @return A cleaned relative path suitable for appending to an output
 *         directory. Returns an empty string if no valid components remain
 *         (e.g. the entry was only "..").
 */
std::string SanitizeZipEntryName(const std::string &p_Name);

/*
 * @brief Extracts a ZIP archive held in memory to a directory on disk.
 *
 * Every entry in the archive is extracted into @p p_OutputPath, preserving the
 * internal directory structure. Parent directories are created as needed.
 *
 * @param p_Input
 *     Pointer to the ZIP data.
 * @param p_InputLen
 *     Size of the ZIP data in bytes.
 * @param p_OutputPath
 *     Filesystem directory to extract into.
 * @return true on success, false on I/O or ZIP parsing error.
 */
bool ExtractZipMemoryToDir(const unsigned char *p_Input, size_t p_InputLen, const std::filesystem::path &p_OutputPath);

/*
 * @brief Extracts a ZIP archive on disk to a directory.
 *
 * Functionally identical to ExtractZipMemoryToDir() but opens the archive
 * directly from a file path via @c zip_open(), avoiding the need to load the
 * entire ZIP into an in-memory buffer first.
 *
 * @param p_InputPath
 *     Filesystem path to the ZIP file.
 * @param p_OutputPath
 *     Filesystem directory to extract into.
 * @return true on success, false on I/O or ZIP parsing error.
 */
bool ExtractZipFileToDir(const std::string &p_InputPath, const std::string &p_OutputPath);

/*
 * @brief Packs a directory tree into an in-memory ZIP archive.
 *
 * Internally this creates a temporary ZIP file on disk via PackDirToZipFile(),
 * reads it back into @p p_Output, and then removes the temporary file. This
 * two-step approach is used because libzip does not cleanly support writing
 * multi-file archives entirely in-memory.
 *
 * @param p_InputPath
 *     Filesystem directory whose contents should be archived.
 * @param p_Output
 *     Destination buffer (resized by the function).
 * @return true on success.
 */
bool PackDirToZipMemory(const std::string &p_InputPath, std::vector<unsigned char> &p_Output);

/*
 * @brief Packs a directory tree into a ZIP file on disk.
 *
 * Files are stored uncompressed (ZIP_CM_STORE) for speed. The uncompressed
 * format simplifies debugging with external tools and is preferred when the
 * archived files are already small or incompressible.
 *
 * @param p_InputPath
 *     Filesystem directory whose contents should be archived.
 * @param p_OutputPath
 *     Destination ZIP file path.
 * @return true on success.
 */
bool PackDirToZipFile(const std::string &p_InputPath, const std::string &p_OutputPath);

/*
 * @brief Rounds @p p_NumToRound up to the nearest multiple of @p p_Multiple.
 *
 * Returns @p p_NumToRound unchanged when @p p_Multiple is 0 (to avoid division
 * by zero) or when @p p_NumToRound is already a multiple.
 *
 * Used for aligning buffer sizes to block boundaries in block-cipher or
 * serialisation code.
 */
uint32_t RoundUp(uint32_t p_NumToRound, uint32_t p_Multiple);

/*
 * @brief Produces a traditional hex-dump string (offset + hex bytes + ASCII).
 *
 * Output is formatted in 16-byte rows with an optional per-line prefix. Non-
 * printable bytes are rendered as '.'. This is the same layout used by `xxd` /
 * `hexdump -C` and is the primary diagnostic tool for inspecting raw
 * cryptographic material during development.
 *
 * @param p_Pointer
 *     Pointer to the data to dump.
 * @param p_Len
 *     Number of bytes to dump.
 * @param p_Prefix
 *     Optional string prepended to every line (handy for indenting inside log
 *     messages).
 * @return The formatted hex-dump string (may be multi-line).
 */
std::string HexDump(const void *p_Pointer, size_t p_Len, std::string_view p_Prefix = {});

#endif // COMMON_H_
