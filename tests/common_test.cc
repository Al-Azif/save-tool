// This is an open source non-commercial project. Dear PVS-Studio, please check it.
// PVS-Studio Static Code Analyzer for C, C++, C#, and Java: https://pvs-studio.com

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
#include <filesystem>   // std::filesystem::create_directories, std::filesystem::create_directory, std::filesystem::exists, std::filesystem::file_size, std::filesystem::path, std::filesystem::remove_all, std::filesystem::temp_directory_path
#include <fstream>      // std::ofstream, std::ifstream
#include <string>       // std::string
#include <system_error> // std::error_code
#include <vector>       // std::vector

// Other libraries
#include <gtest/gtest.h> // testing::Test, EXPECT_*

// This Project's

// Banned
#include "../external/banned/banned.h"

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
 * @param[in] name Leaf name appended to the system temp directory.
 * @return The full path to the (now non-existent) temporary location.
 */
static std::filesystem::path makeTempPath(const std::string &name) {
  std::filesystem::path p{std::filesystem::temp_directory_path() / name};
  // Attempt to remove anything at this path; if it's a non-empty directory use
  // remove_all and ignore errors so the caller starts with a clean slate.
  try {
    if (std::filesystem::exists(p)) {
      std::error_code ec;
      std::filesystem::remove_all(p, ec);
      (void)ec;
    }
  } catch (...) {
    // Ignore - helper should never throw
  }
  return p;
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

// @brief Verify @c EndsWith for matching, non-matching, empty, and whitespace-
//        only edge cases.
TEST(Common, EndsWith) {
  EXPECT_TRUE(EndsWith("foobar", "bar"));
  EXPECT_FALSE(EndsWith("foobar", "baz"));

  // Empty/whitespace patterns are considered matches of any string
  EXPECT_TRUE(EndsWith("", ""));      // Both empty -> true
  EXPECT_TRUE(EndsWith("foo", ""));   // Non-empty input with empty match
  EXPECT_TRUE(EndsWith("   ", "  ")); // Whitespace-only treated as empty

  EXPECT_FALSE(EndsWith("", "nonempty")); // Empty input cannot end with non-empty
}

// ============================================================================
// Magic-number validation
// ============================================================================

// @brief Verify in-memory magic checks with valid, invalid, null-pointer, and
//        zero-length inputs.
TEST(Common, CheckMagic) {
  const unsigned char data[] = "MAGIC";
  EXPECT_TRUE(CheckMagic(data, "MAGIC", 5, true));
  EXPECT_FALSE(CheckMagic(data, "NOMAG", 5, true));
  EXPECT_FALSE(CheckMagic(nullptr, "M", 1));
  EXPECT_FALSE(CheckMagic(data, nullptr, 1));
  EXPECT_FALSE(CheckMagic(data, "M", 0));
}

// @brief Verify file-based magic checks by writing a known header to disk and
//        comparing against both a matching and a non-matching magic.
TEST(Common, CheckMagicFile) {
  std::filesystem::path path{makeTempPath("common_magic_test.bin")};
  std::ofstream ofs(path, std::ios::binary);
  ofs.write("MAGIC", 5);
  ofs.close();

  EXPECT_TRUE(CheckMagicFile(path.string(), "MAGIC", 5, true));
  EXPECT_FALSE(CheckMagicFile(path.string(), "WRONG", 5, true));
  EXPECT_FALSE(CheckMagicFile("", "M", 1, true));
}

// ============================================================================
// Binary file I/O
// ============================================================================

// @brief Round-trip test: write a small buffer, read it back, then write at an
//        offset and confirm only the targeted byte changed.
TEST(Common, WriteFileAndRoundtrip) {
  std::filesystem::path path{makeTempPath("common_write_test.bin")};
  unsigned char sample[] = {0x01, 0x02, 0x03};
  EXPECT_TRUE(WriteFile(sample, sizeof(sample), path.string()));
  std::ifstream ifs(path, std::ios::binary);
  std::vector<unsigned char> buf(sizeof(sample));
  ifs.read(reinterpret_cast<char *>(buf.data()), buf.size());
  EXPECT_EQ(memcmp(buf.data(), sample, buf.size()), 0);
  // Offset write
  unsigned char more[] = {0xFF};
  EXPECT_TRUE(WriteFile(more, sizeof(more), path.string(), 1));
  ifs.seekg(0);
  ifs.read(reinterpret_cast<char *>(buf.data()), buf.size());
  EXPECT_EQ(buf[1], 0xFF);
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
  const unsigned char bytes[] = "AB";
  std::string dump{HexDump(bytes, 2)};
  EXPECT_NE(dump.find("41"), std::string::npos); // 'A' hex
  // Non-printable bytes should be represented as '.' in the ASCII column
  unsigned char buf[17];
  for (int i{0}; i < 17; ++i) {
    buf[i] = static_cast<unsigned char>(i);
  }
  std::string more{HexDump(buf, 17)};
  EXPECT_NE(more.find("00:"), std::string::npos);
  EXPECT_NE(more.find("0F"), std::string::npos);
}

// @brief Test @c Hex template for trimmed / padded / 0x-prefixed output as
//        well as @c SemanticVersion comparison operators including multi-digit
//        component parsing.
TEST(Common, HexFormattingAndVersionComparison) {
  // Hex() emits full-width output when trim==false.
  EXPECT_EQ(Hex<uint32_t>(0x00, false, false), "00000000");
  EXPECT_EQ(Hex<uint32_t>(0x10, true, false), "10");
  EXPECT_EQ(Hex<uint32_t>(0x10, false, true), "0x00000010");

  SemanticVersion v1("1.2.3");
  SemanticVersion v2("1.3.0");
  EXPECT_TRUE(v1 < v2);
  EXPECT_FALSE(v2 < v1);
  EXPECT_FALSE(v1 == v2);

  // Operator> is implemented in terms of operator<, make sure it behaves as
  // the logical inverse for all relevant pairs.
  EXPECT_TRUE(v2 > v1);
  EXPECT_FALSE(v1 > v2);

  SemanticVersion v3("1.2.3");
  EXPECT_TRUE(v1 == v3);
  EXPECT_FALSE(v1 > v3); // Equal versions are not greater-than
  EXPECT_FALSE(v1 > v1); // Reflexive check

  SemanticVersion v4("0.9.9");
  EXPECT_TRUE(v4 < v1);
  EXPECT_FALSE(v4 > v1);

  // Verify parsing and comparison with multi-digit components
  SemanticVersion v5("1.10.2");
  SemanticVersion v6("1.9.12");
  EXPECT_TRUE(v6 < v5); // 9 < 10 in minor
  EXPECT_FALSE(v5 < v6);
  EXPECT_TRUE(v5 > v6);

  SemanticVersion v7("2.0.0");
  SemanticVersion v8("2.0.10");
  EXPECT_TRUE(v7 < v8);
  EXPECT_FALSE(v8 < v7);
}

// ============================================================================
// WriteFile error paths
// ============================================================================

// @brief Verify that @c WriteFile rejects null pointers, empty paths, and
//        paths that resolve to a directory rather than a regular file.
TEST(Common, WriteFileErrorsAndValidation) {
  unsigned char sample[] = {0xAA};
  // null pointer
  EXPECT_FALSE(WriteFile(nullptr, 1, "somepath"));
  // Empty path
  EXPECT_FALSE(WriteFile(sample, sizeof(sample), ""));
  // Output path is directory
  std::filesystem::path dir{makeTempPath("write_dir")};
  std::filesystem::create_directory(dir);
  EXPECT_FALSE(WriteFile(sample, sizeof(sample), dir.string()));
}

// ============================================================================
// ZIP helpers
// ============================================================================

// @brief End-to-end test for the ZIP utility functions.
//
// Creates a temporary directory tree with nested files, packs it into both an
// in-memory ZIP and a file-based ZIP, then extracts the in-memory result to a
// new directory and verifies that the original structure is reproduced. Error
// paths (empty path, non-existent directory, null / zero-length buffers,
// corrupt data) are exercised as well.
TEST(Common, ZipHelpers) {
  // Prepare a directory with some files
  std::filesystem::path base{makeTempPath("ziptest_dir")};
  // Ensure directory is completely empty (makeTempPath only removes non-
  // directory or empty ones)
  try {
    std::filesystem::remove_all(base);
  } catch (...) {
  }
  std::filesystem::create_directories(base / "sub");
  std::ofstream(base / "file.txt") << "hello";
  std::ofstream(base / "sub" / "inner.txt") << "world";

  std::vector<unsigned char> zipdata;
  EXPECT_TRUE(PackDirToZipMemory(base.string(), zipdata));
  EXPECT_FALSE(PackDirToZipMemory("", zipdata));
  EXPECT_FALSE(PackDirToZipMemory("nonexistent", zipdata));

  std::string zipfile{base.string() + ".out.zip"};
  EXPECT_TRUE(PackDirToZipFile(base.string(), zipfile));
  EXPECT_FALSE(PackDirToZipFile("", zipfile));
  EXPECT_FALSE(PackDirToZipFile(base.string(), ""));
  EXPECT_FALSE(PackDirToZipFile("notadir", zipfile));

  std::filesystem::path outdir{makeTempPath("ziptest_out")};
  EXPECT_TRUE(ExtractZipMemoryToDir(zipdata.data(), zipdata.size(), outdir.string()));
  EXPECT_TRUE(std::filesystem::exists(outdir / "file.txt"));
  EXPECT_TRUE(std::filesystem::exists(outdir / "sub" / "inner.txt"));

  EXPECT_FALSE(ExtractZipMemoryToDir(nullptr, 0, outdir.string()));
  EXPECT_FALSE(ExtractZipMemoryToDir(zipdata.data(), 0, outdir.string()));
  EXPECT_FALSE(ExtractZipMemoryToDir(zipdata.data(), 1, ""));
  unsigned char bad[] = {0, 1, 2, 3};
  EXPECT_FALSE(ExtractZipMemoryToDir(bad, sizeof(bad), outdir.string()));

  // ZIP bomb protections
  // Create a directory containing a single file whose uncompressed size
  // exceeds the limit defined in common.h. Pack it and ensure extraction fails
  // early.
  {
    std::filesystem::path bombdir{makeTempPath("zip_bomb")};
    std::filesystem::create_directories(bombdir);
    std::ofstream ofs(bombdir / "big.dat", std::ios::binary);
    const uint64_t fill_size{c_MaxZipUncompressedSize_ + 1};
    const std::string chunk(1024, 'A');
    uint64_t written{0};
    while (written < fill_size) {
      uint64_t towrite{std::min<uint64_t>(chunk.size(), fill_size - written)};
      ofs.write(chunk.data(), towrite);
      written += towrite;
    }
    ofs.close();

    std::vector<unsigned char> bombzip;
    EXPECT_TRUE(PackDirToZipMemory(bombdir.string(), bombzip));
    std::filesystem::path bombout{makeTempPath("zip_bomb_out")};
    EXPECT_FALSE(ExtractZipMemoryToDir(bombzip.data(), bombzip.size(), bombout.string()));
  }

  {
    // Total-size limit: two files whose combined size exceeds the cap.
    std::filesystem::path bombdir2{makeTempPath("zip_bomb2")};
    std::filesystem::create_directories(bombdir2);
    const uint64_t half{c_MaxZipUncompressedSize_ / 2 + 1};
    std::ofstream(bombdir2 / "a", std::ios::binary).write(std::string(half, 'X').data(), half);
    std::ofstream(bombdir2 / "b", std::ios::binary).write(std::string(half, 'Y').data(), half);
    std::vector<unsigned char> bombzip2;
    EXPECT_TRUE(PackDirToZipMemory(bombdir2.string(), bombzip2));
    std::filesystem::path bombout2{makeTempPath("zip_bomb_out2")};
    EXPECT_FALSE(ExtractZipMemoryToDir(bombzip2.data(), bombzip2.size(), bombout2.string()));
  }

  // Cleanup directories created during the test to avoid filesystem error
  try {
    std::filesystem::remove_all(base);
  } catch (...) {
    // Ignore; test success doesn't depend on filesystem cleanup
  }
  try {
    std::filesystem::remove_all(outdir);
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
  std::string nullstr("bad\0name", 8);
  EXPECT_FALSE(IsPathSafe(nullstr));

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
