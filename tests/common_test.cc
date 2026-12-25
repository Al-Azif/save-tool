/*
 * File: common_test.cc
 *
 * Summary:
 *     Unit tests for common.h utility functions.
 *
 * Description:
 *     Covers string helpers, magic validation, file I/O, numeric formatting,
 *     ZIP helpers.
 */

// Self
#include "common.h"

// C

// C++
#include <algorithm>    // std::min
#include <cstdint>      // uint32_t, uint64_t
#include <cstring>      // std::memcmp
#include <filesystem>   // std::filesystem::create_directories, std::filesystem::create_directory, std::filesystem::exists, std::filesystem::path, std::filesystem::remove_all, std::filesystem::temp_directory_path
#include <fstream>      // std::ifstream, std::ofstream
#include <ios>          // std::ios::binary
#include <string>       // std::string, std::string::npos
#include <system_error> // std::error_code
#include <vector>       // std::vector

// Other libraries
#include <gtest/gtest.h> // EXPECT_EQ, EXPECT_FALSE, EXPECT_NE, EXPECT_TRUE, TEST

// This Project's

// Banned
#include "banned.h"

// ============================================================================
// Test helpers
// ============================================================================

/*
 * @brief Build a temporary file path and ensure it does not already exist.
 *
 * Any pre-existing file or directory at the returned path is removed so that
 * each test starts with a clean slate. Exceptions during cleanup are silently
 * swallowed - the helper must never cause a test to abort.
 *
 * @param[in] p_Name Leaf name appended to the system temp directory.
 * @return The full path to the (now non-existent) temporary location.
 */
static std::filesystem::path MakeTempPath(const std::string &p_Name) {
  std::filesystem::path s_Path{std::filesystem::temp_directory_path() / p_Name};
  // Attempt to remove anything at this path; if it's a non-empty directory use
  // remove_all and ignore errors so the caller starts with a clean slate.
  try {
    if (std::filesystem::exists(s_Path)) {
      std::error_code s_ErrorCode;
      std::filesystem::remove_all(s_Path, s_ErrorCode);
      (void)s_ErrorCode;
    }
  } catch (...) {
    // Ignore - helper should never throw
  }
  return s_Path;
}

// ============================================================================
// String helpers
// ============================================================================

// @brief Verify that @c IsEmptyString recognises empty, whitespace-only, and
//        non-empty strings correctly.
TEST(Common, IsEmptyString) {
  EXPECT_TRUE(IsEmptyString(""));
  EXPECT_TRUE(IsEmptyString("   \t\n"));
  EXPECT_FALSE(IsEmptyString("foo"));
}

// @brief Verify @c EndsWith for matching, non-matching, empty, and whitespace
//        edge cases.
TEST(Common, EndsWith) {
  EXPECT_TRUE(EndsWith("foobar", "bar"));
  EXPECT_FALSE(EndsWith("foobar", "baz"));

  EXPECT_TRUE(EndsWith("", ""));      // Both empty -> true
  EXPECT_TRUE(EndsWith("foo", ""));   // Non-empty input with empty match
  EXPECT_FALSE(EndsWith("foo", " "));
  EXPECT_TRUE(EndsWith("foo ", " "));
  EXPECT_TRUE(EndsWith("   ", "  "));
  EXPECT_FALSE(EndsWith(" ", "  "));

  EXPECT_FALSE(EndsWith("", "nonempty")); // Empty input cannot end with non-empty
}

// ============================================================================
// Magic-number validation
// ============================================================================

// @brief Verify in-memory magic checks with valid, invalid, null-pointer, and
//        zero-length inputs.
TEST(Common, CheckMagic) {
  const unsigned char s_Data[] = "MAGIC";
  EXPECT_TRUE(CheckMagic(s_Data, "MAGIC", 5, true));
  EXPECT_FALSE(CheckMagic(s_Data, "NOMAG", 5, true));
  EXPECT_FALSE(CheckMagic(nullptr, "M", 1));
  EXPECT_FALSE(CheckMagic(s_Data, nullptr, 1));
  EXPECT_FALSE(CheckMagic(s_Data, "M", 0));
}

// @brief Verify file-based magic checks by writing a known header to disk and
//        comparing against both a matching and a non-matching magic.
TEST(Common, CheckMagicFile) {
  std::filesystem::path s_Path{MakeTempPath("common_magic_test.bin")};
  std::ofstream s_Ofs(s_Path, std::ios::binary);
  s_Ofs.write("MAGIC", 5);
  s_Ofs.close();

  EXPECT_TRUE(CheckMagicFile(s_Path.string(), "MAGIC", 5, true));
  EXPECT_FALSE(CheckMagicFile(s_Path.string(), "WRONG", 5, true));
  EXPECT_FALSE(CheckMagicFile("", "M", 1, true));
}

// ============================================================================
// Binary file I/O
// ============================================================================

// @brief Round-trip test: write a small buffer, read it back, then write at an
//        offset and confirm only the targeted byte changed.
TEST(Common, WriteFileAndRoundtrip) {
  std::filesystem::path s_Path{MakeTempPath("common_write_test.bin")};
  unsigned char s_Sample[]{0x01, 0x02, 0x03};
  EXPECT_TRUE(WriteFile(s_Sample, sizeof(s_Sample), s_Path.string()));
  std::ifstream s_Ifs(s_Path, std::ios::binary);
  std::vector<unsigned char> s_Buf(sizeof(s_Sample));
  s_Ifs.read(reinterpret_cast<char *>(s_Buf.data()), s_Buf.size()); // Flawfinder: ignore - Read length equals the output vector size, cannot overflow
  EXPECT_EQ(std::memcmp(s_Buf.data(), s_Sample, s_Buf.size()), 0);
  // Offset write
  unsigned char s_More[]{0xFF};
  EXPECT_TRUE(WriteFile(s_More, sizeof(s_More), s_Path.string(), 1));
  s_Ifs.seekg(0);
  s_Ifs.read(reinterpret_cast<char *>(s_Buf.data()), s_Buf.size()); // Flawfinder: ignore - Read length equals the output vector size, cannot overflow
  EXPECT_EQ(s_Buf[1], 0xFF);
}

// ============================================================================
// Numeric & formatting utilities
// ============================================================================

// @brief Test @c RoundUp alignment and @c HexDump formatting for both small
//        buffers and buffers that exceed one 16-byte row.
TEST(Common, RoundUpAndHexDump) {
  EXPECT_EQ(RoundUp(5, 4), 8u);
  EXPECT_EQ(RoundUp(8, 4), 8u);
  EXPECT_EQ(RoundUp(5, 0), 5u);
  const unsigned char s_Bytes[] = "AB";
  std::string s_Dump{HexDump(s_Bytes, 2)};
  EXPECT_NE(s_Dump.find("41"), std::string::npos); // 'A' hex
  // Non-printable bytes should be represented as '.' in the ASCII column
  unsigned char s_Buf[17]; // Flawfinder: ignore - Fixed-size test buffer, length is a compile-time constant
  for (int i{0}; i < 17; ++i) {
    s_Buf[i] = static_cast<unsigned char>(i);
  }
  std::string s_More{HexDump(s_Buf, 17)};
  EXPECT_NE(s_More.find("00:"), std::string::npos);
  EXPECT_NE(s_More.find("0F"), std::string::npos);
}

// @brief Test @c Hex template for trimmed/padded/0x-prefixed output as
//        well as @c SemanticVersion comparison operators including multi-digit
//        component parsing.
TEST(Common, HexFormattingAndVersionComparison) {
  // Hex() emits full-width output when trim==false.
  EXPECT_EQ(Hex<uint32_t>(0x00, false, false), "00000000");
  EXPECT_EQ(Hex<uint32_t>(0x10, true, false), "10");
  EXPECT_EQ(Hex<uint32_t>(0x10, false, true), "0x00000010");

  SemanticVersion s_V1("1.2.3");
  SemanticVersion s_V2("1.3.0");
  EXPECT_TRUE(s_V1 < s_V2);
  EXPECT_FALSE(s_V2 < s_V1);
  EXPECT_FALSE(s_V1 == s_V2);

  // Operator> is implemented in terms of operator<, make sure it behaves as
  // the logical inverse for all relevant pairs.
  EXPECT_TRUE(s_V2 > s_V1);
  EXPECT_FALSE(s_V1 > s_V2);

  SemanticVersion s_V3("1.2.3");
  EXPECT_TRUE(s_V1 == s_V3);
  EXPECT_FALSE(s_V1 > s_V3); // Equal versions are not greater-than
  EXPECT_FALSE(s_V1 > s_V1); // Reflexive check

  SemanticVersion s_V4("0.9.9");
  EXPECT_TRUE(s_V4 < s_V1);
  EXPECT_FALSE(s_V4 > s_V1);

  // Verify parsing and comparison with multi-digit components
  SemanticVersion s_V5("1.10.2");
  SemanticVersion s_V6("1.9.12");
  EXPECT_TRUE(s_V6 < s_V5); // 9 < 10 in minor
  EXPECT_FALSE(s_V5 < s_V6);
  EXPECT_TRUE(s_V5 > s_V6);

  SemanticVersion s_V7("2.0.0");
  SemanticVersion s_V8("2.0.10");
  EXPECT_TRUE(s_V7 < s_V8);
  EXPECT_FALSE(s_V8 < s_V7);
}

// ============================================================================
// WriteFile error paths
// ============================================================================

// @brief Verify that @c WriteFile rejects null pointers, empty paths, and
//        paths that resolve to a directory rather than a regular file.
TEST(Common, WriteFileErrorsAndValidation) {
  unsigned char s_Sample[]{0xAA};
  // null pointer
  EXPECT_FALSE(WriteFile(nullptr, 1, "somepath"));
  // Empty path
  EXPECT_FALSE(WriteFile(s_Sample, sizeof(s_Sample), ""));
  // Output path is directory
  std::filesystem::path s_Dir{MakeTempPath("write_dir")};
  std::filesystem::create_directory(s_Dir);
  EXPECT_FALSE(WriteFile(s_Sample, sizeof(s_Sample), s_Dir.string()));
}

// ============================================================================
// ZIP helpers
// ============================================================================

// @brief End-to-end test for the ZIP utility functions.
//
// Creates a temporary directory tree with nested files, packs it into both an
// in-memory ZIP and a file-based ZIP, then extracts the in-memory result to a
// new directory and verifies that the original structure is reproduced. Error
// paths (empty path, non-existent directory, null/zero-length buffers,
// corrupt data) are exercised as well.
TEST(Common, ZipHelpers) {
  // Prepare a directory with some files
  std::filesystem::path s_Base{MakeTempPath("ziptest_dir")};
  // Ensure directory is completely empty (MakeTempPath only removes non-
  // directory or empty ones)
  try {
    std::filesystem::remove_all(s_Base);
  } catch (...) {
  }
  std::filesystem::create_directories(s_Base / "sub");
  std::ofstream(s_Base / "file.txt") << "hello";
  std::ofstream(s_Base / "sub" / "inner.txt") << "world";

  std::vector<unsigned char> s_ZipData;
  EXPECT_TRUE(PackDirToZipMemory(s_Base.string(), s_ZipData));
  EXPECT_FALSE(PackDirToZipMemory("", s_ZipData));
  EXPECT_FALSE(PackDirToZipMemory("nonexistent", s_ZipData));

  std::string s_ZipFile{s_Base.string() + ".out.zip"};
  EXPECT_TRUE(PackDirToZipFile(s_Base.string(), s_ZipFile));
  EXPECT_FALSE(PackDirToZipFile("", s_ZipFile));
  EXPECT_FALSE(PackDirToZipFile(s_Base.string(), ""));
  EXPECT_FALSE(PackDirToZipFile("notadir", s_ZipFile));

  std::filesystem::path s_OutDir{MakeTempPath("ziptest_out")};
  EXPECT_TRUE(ExtractZipMemoryToDir(s_ZipData.data(), s_ZipData.size(), s_OutDir.string()));
  EXPECT_TRUE(std::filesystem::exists(s_OutDir / "file.txt"));
  EXPECT_TRUE(std::filesystem::exists(s_OutDir / "sub" / "inner.txt"));

  EXPECT_FALSE(ExtractZipMemoryToDir(nullptr, 0, s_OutDir.string()));
  EXPECT_FALSE(ExtractZipMemoryToDir(s_ZipData.data(), 0, s_OutDir.string()));
  EXPECT_FALSE(ExtractZipMemoryToDir(s_ZipData.data(), 1, ""));
  unsigned char s_Bad[]{0, 1, 2, 3};
  EXPECT_FALSE(ExtractZipMemoryToDir(s_Bad, sizeof(s_Bad), s_OutDir.string()));

  // ZIP bomb protections
  // Create a directory containing a single file whose uncompressed size
  // exceeds the limit defined in common.h. Pack it and ensure extraction fails
  // early.
  {
    std::filesystem::path s_BombDir{MakeTempPath("zip_bomb")};
    std::filesystem::create_directories(s_BombDir);
    std::ofstream s_Ofs(s_BombDir / "big.dat", std::ios::binary);
    const uint64_t s_FillSize{c_MaxZipUncompressedSize_ + 1};
    const std::string s_Chunk(1024, 'A');
    uint64_t s_Written{0};
    while (s_Written < s_FillSize) {
      uint64_t s_ToWrite{std::min<uint64_t>(s_Chunk.size(), s_FillSize - s_Written)};
      s_Ofs.write(s_Chunk.data(), s_ToWrite);
      s_Written += s_ToWrite;
    }
    s_Ofs.close();

    std::vector<unsigned char> s_BombZip;
    EXPECT_TRUE(PackDirToZipMemory(s_BombDir.string(), s_BombZip));
    std::filesystem::path s_BombOut{MakeTempPath("zip_bomb_out")};
    EXPECT_FALSE(ExtractZipMemoryToDir(s_BombZip.data(), s_BombZip.size(), s_BombOut.string()));
  }

  {
    // Total-size limit: two files whose combined size exceeds the cap.
    std::filesystem::path s_BombDir2{MakeTempPath("zip_bomb2")};
    std::filesystem::create_directories(s_BombDir2);
    const uint64_t s_Half{c_MaxZipUncompressedSize_ / 2 + 1};
    std::ofstream(s_BombDir2 / "a", std::ios::binary).write(std::string(s_Half, 'X').data(), s_Half);
    std::ofstream(s_BombDir2 / "b", std::ios::binary).write(std::string(s_Half, 'Y').data(), s_Half);
    std::vector<unsigned char> s_BombZip2;
    EXPECT_TRUE(PackDirToZipMemory(s_BombDir2.string(), s_BombZip2));
    std::filesystem::path s_BombOut2{MakeTempPath("zip_bomb_out2")};
    EXPECT_FALSE(ExtractZipMemoryToDir(s_BombZip2.data(), s_BombZip2.size(), s_BombOut2.string()));
  }

  // Cleanup directories created during the test to avoid filesystem error
  try {
    std::filesystem::remove_all(s_Base);
  } catch (...) {
    // Ignore; test success doesn't depend on filesystem cleanup
  }
  try {
    std::filesystem::remove_all(s_OutDir);
  } catch (...) {
  }
}

// ============================================================================
// IsPathSafe
// ============================================================================

// @brief Verify that @c IsPathSafe enforces all lightweight sanity rules.
TEST(Common, IsPathSafe) {
  // Empty strings are always rejected.
  EXPECT_FALSE(IsPathSafe(""));

  // Absolute paths (leading '/') are rejected.
  EXPECT_FALSE(IsPathSafe("/etc/passwd"));
  EXPECT_FALSE(IsPathSafe("/"));

  // Embedded NULL bytes are rejected.
  std::string s_NullStr("bad\0name", 8);
  EXPECT_FALSE(IsPathSafe(s_NullStr));

  // Backslash separators are rejected.
  EXPECT_FALSE(IsPathSafe("back\\slash"));

  // "..", leading "../", interior "/../", and trailing "/.." are ALL rejected
  // because they are path-traversal components. The slash-sandwich check is
  // used so that embedded dots in a plain filename are not affected.
  EXPECT_FALSE(IsPathSafe(".."));
  EXPECT_FALSE(IsPathSafe("../etc/passwd"));
  EXPECT_FALSE(IsPathSafe("dir/../file.txt"));
  EXPECT_FALSE(IsPathSafe("a/.."));

  // Normal relative paths pass.
  EXPECT_TRUE(IsPathSafe("filename.txt"));
  EXPECT_TRUE(IsPathSafe("sub/dir/file.bin"));
  EXPECT_TRUE(IsPathSafe("safe..name"));
  EXPECT_TRUE(IsPathSafe(".hidden"));
}

// ============================================================================
// SanitizeZipEntryName
// ============================================================================

// @brief Verify that @c SanitizeZipEntryName strips traversal components and
//        leaves clean relative paths unchanged.
TEST(Common, SanitizeZipEntryName) {
  // ".." components are stripped completely.
  EXPECT_EQ(SanitizeZipEntryName("../etc/passwd"), "etc/passwd");
  EXPECT_EQ(SanitizeZipEntryName("../../escape.txt"), "escape.txt");
  EXPECT_EQ(SanitizeZipEntryName("a/../../b.txt"), "a/b.txt");

  // A bare ".." or entries that reduce to nothing return an empty string.
  EXPECT_EQ(SanitizeZipEntryName(".."), "");
  EXPECT_EQ(SanitizeZipEntryName("../.."), "");
  EXPECT_EQ(SanitizeZipEntryName("."), "");

  // Leading absolute '/' is stripped.
  EXPECT_EQ(SanitizeZipEntryName("/etc/passwd"), "etc/passwd");
  EXPECT_EQ(SanitizeZipEntryName("/"), "");

  // Backslashes are converted to forward slashes before processing.
  EXPECT_EQ(SanitizeZipEntryName("dir\\file.txt"), "dir/file.txt");
  EXPECT_EQ(SanitizeZipEntryName("..\\evil.txt"), "evil.txt");

  // Normal relative paths pass through unchanged.
  EXPECT_EQ(SanitizeZipEntryName("file.txt"), "file.txt");
  EXPECT_EQ(SanitizeZipEntryName("sub/dir/file.bin"), "sub/dir/file.bin");

  // Trailing '/' (directory marker in ZIP entries) -> directory name only.
  EXPECT_EQ(SanitizeZipEntryName("dir/"), "dir");
  EXPECT_EQ(SanitizeZipEntryName("sub/dir/"), "sub/dir");
}
