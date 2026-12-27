/*
 * File: common.h
 *
 * Summary:
 *     Common utility functions and constants shared across the entire project.
 *
 * Description:
 *     Provides general-purpose helpers: hex formatting, string inspection,
 *     file I/O, ZIP compression and decompression, semantic versioning, and
 *     OS-portable path constants. Template helpers (Hex, RoundUp) are
 *     defined inline so they are visible at every call site for instantiation.
 *
 * Responsibilities:
 *     - Hex formatting (Hex template)
 *     - String inspection (IsEmptyString, EndsWith, StartsWith)
 *     - File I/O (WriteFile, WritePreparedFile, CheckMagic)
 *     - ZIP archive operations
 *     - Semantic versioning (SemanticVersion)
 *     - OS-portable path constants
 */

#ifndef COMMON_H_
#define COMMON_H_

#include <cstddef>     // size_t
#include <cstdint>     // int64_t, uint32_t, uint64_t
#include <filesystem>  // std::filesystem::path
#include <functional>  // std::function
#include <limits>      // std::numeric_limits
#include <string>      // std::string
#include <string_view> // std::string_view
#include <type_traits> // std::conditional_t, std::is_signed_v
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
 * Signatures are byte sequences. Use their full size with CheckMagic().
 * Archive validation is performed by libzip during extraction.
 */
inline constexpr char c_ZipMagic_[0x4]{'\x50', '\x4B', '\x03', '\x04'}; // Flawfinder: ignore - Fixed-size magic constant, buffer overflow not possible

/*
 * @brief Empty ZIP archive magic (PK\x05\x06 - end-of-central-directory only).
 */
inline constexpr char c_ZipEmptyMagic_[0x4]{'\x50', '\x4B', '\x05', '\x06'}; // Flawfinder: ignore - Fixed-size magic constant, buffer overflow not possible

/*
 * @brief Spanned/split ZIP archive magic (PK\x07\x08).
 */
inline constexpr char c_ZipSpannedMagic_[0x4]{'\x50', '\x4B', '\x07', '\x08'}; // Flawfinder: ignore - Fixed-size magic constant, buffer overflow not possible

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
 *     An integer up to 64 bits. Signed values use their original width.
 * @param p_Value
 *     The value to format.
 * @param p_Trim
 *     Remove leading zeros, retaining at least two digits.
 * @param p_Prepend
 *     Include the "0x" prefix.
 */
template <class T>
inline std::string Hex(T p_Value, bool p_Trim = true, bool p_Prepend = true) {
  static_assert(sizeof(T) <= sizeof(uint64_t), "Hex supports up to 64 bits");
  constexpr char c_Digits_[]{"0123456789ABCDEF"};
  uint64_t s_Value{static_cast<uint64_t>(p_Value)};
  size_t s_Width{sizeof(T) * 2};
  if constexpr (sizeof(T) > 1) {
    while (p_Trim && s_Width > 2 && (s_Value >> ((s_Width - 1) * 4)) == 0) {
      --s_Width;
    }
  }
  std::string s_Output(s_Width + (p_Prepend ? 2 : 0), '0');
  if (p_Prepend) {
    s_Output[1] = 'x';
  }
  for (size_t i{0}; i < s_Width; i++) {
    s_Output[s_Output.size() - 1 - i] = c_Digits_[s_Value & 0xF];
    s_Value >>= 4;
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
   * Leading zeros and suffixes are accepted for firmware versions.
   * A missing, negative or overflowing component resets all fields to zero.
   */
  explicit SemanticVersion(const std::string &p_VersionStr);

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
 * @brief Compares the first @p p_MagicLen bytes of @p p_Input against @p
 *        p_Magic.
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
 *        against @p p_Magic.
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
 * @brief Returns true if a read-only input buffer overlaps a vector's storage.
 *
 * Overlap detection is done with a simple range check:
 *   [in, in + inLen) ∩ [out.data(), out.data() + out.size()) ≠ ∅
 *
 * Empty ranges never overlap. Check before changing the vector.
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
 * @brief Returns true if @p p_Input starts with the substring @p p_Match.
 *
 * An empty @p p_Match is treated as a trivially successful match (every string
 * "starts with" an empty string).
 */
bool StartsWith(std::string_view p_Input, std::string_view p_Match) noexcept;

/**
 * Check a nonempty directory path before creating or traversing it.
 * Missing directories are allowed. Existing components must be directories
 * and cannot be symbolic links or Windows reparse points. On macOS the
 * system alias from /var to /private/var is accepted.
 */
bool CheckDirectoryPath(const std::filesystem::path &p_Path);

/*
 * @brief Read-only memory mapping of a file (RAII).
 *
 * Maps the whole file read-only on Open() and unmaps on Close()/destruction.
 * The mapped pages are backed by the file itself (evictable, shared with the
 * page cache), so walking a very large image this way does not keep it
 * resident in RAM the way a std::vector copy does. Cross-platform: uses
 * mmap on POSIX and MapViewOfFile on Windows.
 *
 * The mapping belongs to this instance. Keep the backing file unchanged
 * while mapped. Use Close() before opening a different file.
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
 * @brief Writes @p p_InputLen bytes from @p p_Input to the file at @p
 *        p_OutputPath.
 *
 * Offset zero creates missing parents and truncates or creates the file.
 * Positive offsets update an existing file without truncating it.
 * Use WritePreparedFile for replacement that preserves the original on failure.
 *
 * @param p_Input
 *     Pointer to the data to write.
 * @param p_InputLen
 *     Number of bytes to write.
 * @param p_OutputPath
 *     Destination file path.
 * @param p_Offset
 *     Nonnegative byte offset. Defaults to zero.
 * @return true on success, false on invalid input or I/O error. The destination
 *     must be a regular file or a new path. Symlink destinations are rejected.
 */
bool WriteFile(const unsigned char *p_Input, size_t p_InputLen, const std::filesystem::path &p_OutputPath, int64_t p_Offset = 0);

/*
 * @brief Streams a sized image to @p p_Path through prepare/writeAt callbacks.
 *
 * Prepare exactly once before writing. Each write must fit in the declared
 * size. Gaps read as zeros. The callbacks are synchronous and must not be
 * retained. A successful export replaces the destination after close.
 * On failure an existing destination is preserved.
 *
 * @param p_Path
 *     Destination file path.
 * @param p_Export
 *     Callback receiving (prepare, writeAt). Must return false on failure.
 * @return true on success.
 */
bool WritePreparedFile(const std::filesystem::path &p_Path, const std::function<bool(const std::function<bool(size_t p_OutputSize)> &p_Prepare, const std::function<bool(uint64_t p_Offset, const unsigned char *p_Data, size_t p_Len)> &p_WriteAt)> &p_Export);

/*
 * @brief Checks a relative ZIP path for portable file and directory names.
 *
 * Rejects rooted names, backslashes, traversal, control bytes, Windows
 * device names, stream syntax, and trailing dots or spaces in components.
 * Filesystem links and duplicate targets are checked during extraction.
 */
bool IsPathSafe(const std::string &p_Filename);

/*
 * @brief Normalizes separators and removes empty, "." and ".." components.
 *
 * Returns a slash-separated name or an empty string if no usable path
 * remains. Validate untrusted names before normalizing them.
 */
std::string SanitizeZipEntryName(const std::string &p_Name);

/*
 * @brief Extracts a ZIP archive held in memory to a directory on disk.
 *
 * Validate the directory, names and total size before writing. Only regular
 * files and directories are supported. Each file replaces its destination
 * after its data has been read and checked. A later read or I/O failure
 * may leave previously completed files. Use a stable output directory
 * without concurrent writers.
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
 * Uses the same validation as ExtractZipMemoryToDir() and reads the archive
 * directly from disk.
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
 * Uses a writable libzip buffer source. A failed pack leaves the previous
 * output intact. Empty directories and zero-byte files are preserved.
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
 * Files use ZIP_CM_STORE and paths are sorted. Place the destination
 * outside the input tree. A successful close publishes the staged file.
 * Both packing functions reject links and special files.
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
 * Return zero for negative arguments or if the result cannot be represented. Preserve the width of
 * large file offsets instead of narrowing them to 32 bits.
 */
template <typename T, typename U>
constexpr std::conditional_t<(sizeof(T) > sizeof(uint32_t) || sizeof(U) > sizeof(uint32_t)), uint64_t, uint32_t> RoundUp(T p_NumToRound, U p_Multiple) {
  if constexpr (std::is_signed_v<T>) {
    if (p_NumToRound < 0) {
      return 0;
    }
  }
  if constexpr (std::is_signed_v<U>) {
    if (p_Multiple < 0) {
      return 0;
    }
  }
  const std::conditional_t<(sizeof(T) > sizeof(uint32_t) || sizeof(U) > sizeof(uint32_t)), uint64_t, uint32_t> s_Multiple{static_cast<std::conditional_t<(sizeof(T) > sizeof(uint32_t) || sizeof(U) > sizeof(uint32_t)), uint64_t, uint32_t>>(p_Multiple)};
  const std::conditional_t<(sizeof(T) > sizeof(uint32_t) || sizeof(U) > sizeof(uint32_t)), uint64_t, uint32_t> s_Value{static_cast<std::conditional_t<(sizeof(T) > sizeof(uint32_t) || sizeof(U) > sizeof(uint32_t)), uint64_t, uint32_t>>(p_NumToRound)};
  if (!s_Multiple) {
    return s_Value;
  }
  const std::conditional_t<(sizeof(T) > sizeof(uint32_t) || sizeof(U) > sizeof(uint32_t)), uint64_t, uint32_t> s_Remainder{s_Value % s_Multiple};
  const std::conditional_t<(sizeof(T) > sizeof(uint32_t) || sizeof(U) > sizeof(uint32_t)), uint64_t, uint32_t> s_Add{s_Remainder ? s_Multiple - s_Remainder : 0};
  return s_Value > std::numeric_limits<std::conditional_t<(sizeof(T) > sizeof(uint32_t) || sizeof(U) > sizeof(uint32_t)), uint64_t, uint32_t>>::max() - s_Add ? 0 : s_Value + s_Add;
}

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
