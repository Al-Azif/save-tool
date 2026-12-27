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
#include <cstddef>      // size_t
#include <cstdint>      // int64_t, int8_t, uint32_t, uint64_t
#include <cstring>      // std::memcmp
#include <filesystem>   // std::filesystem::create_directories, std::filesystem::create_directory, std::filesystem::create_directory_symlink, std::filesystem::create_symlink, std::filesystem::exists, std::filesystem::file_size, std::filesystem::is_directory, std::filesystem::is_empty, std::filesystem::path, std::filesystem::remove_all, std::filesystem::temp_directory_path, std::filesystem::u8path
#include <fstream>      // std::ifstream, std::ofstream
#include <ios>          // std::ios::binary
#include <limits>       // std::numeric_limits
#include <optional>     // std::optional
#include <stdexcept>    // std::runtime_error
#include <string>       // std::string, std::string::npos, std::to_string
#include <system_error> // std::error_code
#include <vector>       // std::vector

// Other libraries
#include <gtest/gtest.h> // ASSERT_EQ, ASSERT_TRUE, EXPECT_EQ, EXPECT_FALSE, EXPECT_NE, EXPECT_THROW, EXPECT_TRUE, TEST_F, testing::Test

// This Project's

// Banned
#include "banned.h"

// ============================================================================
// Test helpers
// ============================================================================

// Only clean up a directory this test process successfully created.
class CommonTestDirectory {
public:
  CommonTestDirectory() {
    const std::filesystem::path s_Base{std::filesystem::temp_directory_path()};
    for (size_t i{0}; i < 1024; i++) {
      m_Path = s_Base / ("common-test-" + std::to_string(i));
      if (std::filesystem::create_directory(m_Path)) {
        return;
      }
    }
    throw std::runtime_error{"Cannot create common test directory"};
  }

  ~CommonTestDirectory() {
    std::error_code s_Error;
    std::filesystem::remove_all(m_Path, s_Error);
  }

  CommonTestDirectory(const CommonTestDirectory &) = delete;
  CommonTestDirectory &operator=(const CommonTestDirectory &) = delete;

  std::filesystem::path m_Path;
};

// Repeated or shuffled runs must never inherit files from an earlier test.
class Common : public testing::Test {
protected:
  std::filesystem::path MakeTempPath(const std::string &p_Name) {
    if (!m_Directory) {
      m_Directory.emplace();
    }
    return m_Directory->m_Path / p_Name;
  }

  void RejectZip(const std::vector<unsigned char> &p_Zip, const std::filesystem::path &p_Target) {
    const std::filesystem::path s_File{MakeTempPath("invalid.zip")};
    ASSERT_TRUE(WriteFile(p_Zip.data(), p_Zip.size(), s_File));
    EXPECT_FALSE(ExtractZipMemoryToDir(p_Zip.data(), p_Zip.size(), p_Target));
    EXPECT_FALSE(ExtractZipFileToDir(s_File.string(), p_Target.string()));
  }

private:
  std::optional<CommonTestDirectory> m_Directory;
};

// ============================================================================
// String helpers
// ============================================================================

// @brief Verify that @c IsEmptyString recognises empty, whitespace-only, and
//        non-empty strings correctly.
TEST_F(Common, IsEmptyString) {
  EXPECT_TRUE(IsEmptyString(""));
  EXPECT_TRUE(IsEmptyString("   \t\n"));
  EXPECT_FALSE(IsEmptyString("foo"));
}

// @brief Verify @c EndsWith for matching, non-matching, empty, and whitespace
//        edge cases.
TEST_F(Common, EndsWith) {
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
TEST_F(Common, CheckMagic) {
  const unsigned char s_Data[] = "MAGIC";
  EXPECT_TRUE(CheckMagic(s_Data, "MAGIC", 5, true));
  EXPECT_FALSE(CheckMagic(s_Data, "NOMAG", 5, true));
  EXPECT_FALSE(CheckMagic(nullptr, "M", 1));
  EXPECT_FALSE(CheckMagic(s_Data, nullptr, 1));
  EXPECT_FALSE(CheckMagic(s_Data, "M", 0));
}

// @brief Verify file-based magic checks by writing a known header to disk and
//        comparing against both a matching and a non-matching magic.
TEST_F(Common, CheckMagicFile) {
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
TEST_F(Common, WriteFileAndRoundtrip) {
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
TEST_F(Common, RoundUpAndHexDump) {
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
TEST_F(Common, HexFormattingAndVersionComparison) {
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
TEST_F(Common, WriteFileErrorsAndValidation) {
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

TEST_F(Common, BufferOverlapBoundaries) {
  const std::vector<unsigned char> s_Bytes(8);
  const unsigned char s_Other{1};
  EXPECT_FALSE(BuffersOverlap(nullptr, 1, s_Bytes));
  EXPECT_FALSE(BuffersOverlap(s_Bytes.data() + 3, 0, s_Bytes));
  EXPECT_FALSE(BuffersOverlap(s_Bytes.data() + s_Bytes.size(), 1, s_Bytes));
  EXPECT_FALSE(BuffersOverlap(&s_Other, 1, s_Bytes));
  EXPECT_FALSE(BuffersOverlap(&s_Other, 1, {}));
  EXPECT_TRUE(BuffersOverlap(s_Bytes.data(), s_Bytes.size(), s_Bytes));
  EXPECT_TRUE(BuffersOverlap(s_Bytes.data() + 7, 1, s_Bytes));
  EXPECT_TRUE(BuffersOverlap(s_Bytes.data() + 1, std::numeric_limits<size_t>::max(), s_Bytes));
}

TEST_F(Common, VersionParsingIsAllOrNothing) {
  const SemanticVersion s_Zero{"0.0.0"};
  EXPECT_TRUE(SemanticVersion{"02.000.009-beta"} == SemanticVersion{"2.0.9"});
  for (const char *l_Bad : {"", "2", "2.1", "2:1:0", "2.1.", "2..3", "-2.1.0", "2.-1.3", "2.1.-3", "1.2.9999999999999999999999999"}) {
    EXPECT_TRUE(SemanticVersion{l_Bad} == s_Zero);
  }
}

TEST_F(Common, RoundingLimits) {
  constexpr uint32_t c_Max_{std::numeric_limits<uint32_t>::max()};
  EXPECT_EQ(c_Max_, RoundUp(c_Max_, 0));
  EXPECT_EQ(c_Max_, RoundUp(c_Max_, 3));
  EXPECT_EQ(0u, RoundUp(c_Max_, 2));
  EXPECT_EQ(c_Max_, RoundUp(1u, c_Max_));
  EXPECT_EQ(0u, RoundUp(0u, 7));
  EXPECT_EQ(0u, RoundUp(-1, 4));
  EXPECT_EQ(0u, RoundUp(1, -4));
  EXPECT_EQ(0x100000000ULL, RoundUp(1u, uint64_t{0x100000000ULL}));
  EXPECT_EQ(0x100000010ULL, RoundUp(uint64_t{0x100000001ULL}, 16));
  EXPECT_EQ(0u, RoundUp(std::numeric_limits<uint64_t>::max(), 16));
}

TEST_F(Common, ExactHexFormatting) {
  EXPECT_EQ("0x00", Hex(0u));
  EXPECT_EQ("0x0F", Hex(15u));
  EXPECT_EQ("ABC", Hex(0xABCu, true, false));
  EXPECT_EQ("0000000000000ABC", Hex(uint64_t{0xABC}, false, false));
  EXPECT_EQ("0xFFFFFFFFFFFFFFFF", Hex(std::numeric_limits<uint64_t>::max()));
  EXPECT_EQ("FF", Hex<int8_t>(-1, false, false));
  const std::vector<unsigned char> s_Data{0x00, 0x20, 0x41, 0x7E, 0x7F, 0x80, 0xFF, 0x10, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38};
  const std::string s_Expected{">00000000: 00 20 41 7E 7F 80 FF 10  30 31 32 33 34 35 36 37  . A~....01234567\n>00000010: 38" + std::string(48, ' ') + "8"};
  EXPECT_EQ(s_Expected, HexDump(s_Data.data(), s_Data.size(), ">"));
  EXPECT_TRUE(HexDump(nullptr, 1).empty());
  EXPECT_TRUE(HexDump(s_Data.data(), 0).empty());
  EXPECT_TRUE(HexDump(s_Data.data(), std::numeric_limits<size_t>::max()).empty());
}

TEST_F(Common, MagicAcrossReadBoundary) {
  const std::filesystem::path s_Path{MakeTempPath("magic-long")};
  std::string s_Magic(4097, 'a');
  s_Magic[10] = '\0';
  ASSERT_TRUE(WriteFile(reinterpret_cast<const unsigned char *>(s_Magic.data()), s_Magic.size(), s_Path));
  EXPECT_TRUE(CheckMagicFile(s_Path, s_Magic.data(), s_Magic.size(), true));
  s_Magic.back() = 'b';
  EXPECT_FALSE(CheckMagicFile(s_Path, s_Magic.data(), s_Magic.size(), true));
  s_Magic.back() = 'a';
  s_Magic.push_back('a');
  EXPECT_FALSE(CheckMagicFile(s_Path, s_Magic.data(), s_Magic.size(), true));
  EXPECT_FALSE(CheckMagicFile(s_Path, nullptr, 1, true));
  EXPECT_FALSE(CheckMagicFile(s_Path, "", 0, true));
  EXPECT_FALSE(CheckMagicFile(s_Path.parent_path(), "a", 1, true));
}

TEST_F(Common, MappedFileLifecycle) {
  const std::filesystem::path s_Path{MakeTempPath("mapped")};
  const std::vector<unsigned char> s_Data{0, 1, 0, 255};
  MappedFile s_File;
  EXPECT_FALSE(s_File.Open(s_Path.string()));
  ASSERT_TRUE(WriteFile(nullptr, 0, s_Path));
  EXPECT_FALSE(s_File.Open(s_Path.string()));
  EXPECT_FALSE(s_File.Open(s_Path.parent_path().string()));
  ASSERT_TRUE(WriteFile(s_Data.data(), s_Data.size(), s_Path));
  ASSERT_TRUE(s_File.Open(s_Path.string()));
  ASSERT_EQ(s_File.Size(), s_Data.size());
  EXPECT_EQ(0, std::memcmp(s_File.Data(), s_Data.data(), s_Data.size()));
  EXPECT_FALSE(s_File.Open(s_Path.string() + '\0' + "suffix"));
  EXPECT_EQ(nullptr, s_File.Data());
  EXPECT_EQ(0u, s_File.Size());
  ASSERT_TRUE(s_File.Open(s_Path.string()));
  s_File.Close();
  s_File.Close();
  EXPECT_EQ(nullptr, s_File.Data());
  EXPECT_EQ(0u, s_File.Size());
}

TEST_F(Common, FileErrorsPreserveContent) {
  const std::filesystem::path s_Path{MakeTempPath("write") / "nested" / "data"};
  const unsigned char s_Byte{'X'};
  EXPECT_FALSE(WriteFile(&s_Byte, 1, s_Path, 1));
  EXPECT_FALSE(std::filesystem::exists(s_Path));
  ASSERT_TRUE(WriteFile(&s_Byte, 1, s_Path));
  EXPECT_FALSE(WriteFile(&s_Byte, 1, s_Path, -1));
  EXPECT_FALSE(WriteFile(&s_Byte, 1, s_Path, std::numeric_limits<int64_t>::max()));
  EXPECT_FALSE(WriteFile(nullptr, 0, s_Path.string() + '\0' + "ignored"));
  EXPECT_FALSE(WriteFile(&s_Byte, 1, s_Path / "child"));
  EXPECT_FALSE(CheckMagicFile(s_Path.string() + '\0' + "ignored", "X", 1, true));
  EXPECT_TRUE(CheckMagicFile(s_Path, "X", 1, true));
  ASSERT_TRUE(WriteFile(nullptr, 0, s_Path));
  EXPECT_EQ(0u, std::filesystem::file_size(s_Path));
}

TEST_F(Common, PreparedFilePatchesAndGaps) {
  const std::filesystem::path s_Path{MakeTempPath("prepared") / "image"};
  const unsigned char s_Data[]{'A', 'B'};
  ASSERT_TRUE(WritePreparedFile(s_Path, [&](const auto &p_Prepare, const auto &p_WriteAt) { return p_Prepare(9) && p_WriteAt(5, s_Data, 2) && p_WriteAt(0, s_Data, 2) && p_WriteAt(2, s_Data, 2) && p_WriteAt(1, s_Data, 1) && p_WriteAt(9, nullptr, 0); }));
  EXPECT_EQ(9u, std::filesystem::file_size(s_Path));
  EXPECT_TRUE(CheckMagicFile(s_Path, "AAAB\0AB\0\0", 9, true));
  ASSERT_TRUE(WritePreparedFile(s_Path, [](const auto &p_Prepare, const auto &) { return p_Prepare(0); }));
  EXPECT_EQ(0u, std::filesystem::file_size(s_Path));
}

TEST_F(Common, PreparedFileRejectsInvalidExports) {
  const std::filesystem::path s_Path{MakeTempPath("failed-export") / "image"};
  const unsigned char s_Byte{'X'};
  EXPECT_FALSE(WritePreparedFile(s_Path, {}));
  EXPECT_FALSE(WritePreparedFile(s_Path, [](const auto &p_Prepare, const auto &) {p_Prepare(4);return false; }));
  EXPECT_FALSE(std::filesystem::exists(s_Path));
  EXPECT_TRUE(std::filesystem::is_empty(s_Path.parent_path()));
  ASSERT_TRUE(WriteFile(&s_Byte, 1, s_Path));
  EXPECT_FALSE(WritePreparedFile(s_Path, [](const auto &, const auto &) { return false; }));
  EXPECT_TRUE(CheckMagicFile(s_Path, "X", 1, true));
  EXPECT_FALSE(WritePreparedFile(s_Path, [](const auto &, const auto &) { return true; }));
  EXPECT_FALSE(WritePreparedFile(s_Path, [&](const auto &, const auto &p_WriteAt) { return p_WriteAt(0, &s_Byte, 1); }));
  EXPECT_FALSE(WritePreparedFile(s_Path, [](const auto &p_Prepare, const auto &) { return p_Prepare(4) && p_Prepare(3); }));
  EXPECT_FALSE(WritePreparedFile(s_Path, [](const auto &p_Prepare, const auto &p_WriteAt) { return p_Prepare(4) && p_WriteAt(0, nullptr, 1); }));
  EXPECT_FALSE(WritePreparedFile(s_Path, [&](const auto &p_Prepare, const auto &p_WriteAt) {
    EXPECT_TRUE(p_Prepare(1));
    EXPECT_FALSE(p_WriteAt(1,&s_Byte,1));
    return true; }));
  EXPECT_FALSE(WritePreparedFile(s_Path, [&](const auto &p_Prepare, const auto &p_WriteAt) { return p_Prepare(4) && p_WriteAt(std::numeric_limits<uint64_t>::max(), &s_Byte, 1); }));
  EXPECT_THROW(WritePreparedFile(s_Path, [](const auto &p_Prepare, const auto &) -> bool {p_Prepare(3);throw std::runtime_error{"export"}; }), std::runtime_error);
  EXPECT_TRUE(CheckMagicFile(s_Path, "X", 1, true));
  EXPECT_EQ(1u, std::filesystem::file_size(s_Path));
}

TEST_F(Common, PreparedFileFailedReplacementPreservesOriginal) {
  const std::filesystem::path s_Path{MakeTempPath("export-rollback")};
  const unsigned char s_Original{'A'};
  ASSERT_TRUE(WriteFile(&s_Original, 1, s_Path));
  EXPECT_FALSE(WritePreparedFile(s_Path, [&](const auto &p_Prepare, const auto &p_WriteAt) {
    const unsigned char s_New{'B'};
    EXPECT_TRUE(p_Prepare(4));
    EXPECT_TRUE(p_WriteAt(0,&s_New,1));
    EXPECT_TRUE(CheckMagicFile(s_Path,"A",1,true));
    return false; }));
  EXPECT_TRUE(CheckMagicFile(s_Path, "A", 1, true));
  EXPECT_EQ(1u, std::filesystem::file_size(s_Path));
}

#ifndef _WIN32
TEST_F(Common, OutputHelpersRejectSymlinks) {
  const std::filesystem::path s_Path{MakeTempPath("link")};
  const std::filesystem::path s_Target{MakeTempPath("target")};
  const unsigned char s_Original{'A'};
  ASSERT_TRUE(WriteFile(&s_Original, 1, s_Target));
  std::filesystem::create_symlink(s_Target, s_Path);
  EXPECT_FALSE(WriteFile(nullptr, 0, s_Path));
  EXPECT_FALSE(WritePreparedFile(s_Path, [](const auto &p_Prepare, const auto &) { return p_Prepare(0); }));
  EXPECT_TRUE(CheckMagicFile(s_Target, "A", 1, true));

  const auto dir = MakeTempPath("parent-target");
  const auto link = MakeTempPath("parent-link");
  ASSERT_TRUE(std::filesystem::create_directory(dir));
  std::filesystem::create_directory_symlink(dir, link);
  EXPECT_TRUE(CheckDirectoryPath(dir / "missing"));
  EXPECT_FALSE(CheckDirectoryPath({}));
  EXPECT_FALSE(CheckDirectoryPath(dir.string() + std::string(1, '\0') + "ignored"));
  EXPECT_FALSE(CheckDirectoryPath(s_Target / "child"));
  EXPECT_FALSE(CheckDirectoryPath(link / "missing"));
  EXPECT_FALSE(WriteFile(&s_Original, 1, link / "missing" / "file"));
  EXPECT_FALSE(WritePreparedFile(link / "other", [](const auto &prepare, const auto &) { return prepare(0); }));
  EXPECT_TRUE(std::filesystem::is_empty(dir));
}
#endif

// ============================================================================
// ZIP helpers
// ============================================================================

namespace {

// Independent ZIP32 fixture. The raw deflate stream decodes to "123456789".
// Set both size fields directly to exercise limits without allocating GiBs.
struct ZipRecord {
  std::string m_Name;
  uint32_t m_Size{9};
  uint32_t m_Attributes{0};
  uint32_t m_Crc{0xCBF43926};
  uint32_t m_Flags{0};
  uint32_t m_Method{8};
};

std::vector<unsigned char> MakeZip(const std::vector<ZipRecord> &p_Members) {
  const std::vector<unsigned char> s_Deflated{0x33, 0x34, 0x32, 0x36, 0x31, 0x35, 0x33, 0xB7, 0xB0, 0x04, 0x00};
  std::vector<unsigned char> s_Bytes;
  const auto s_Append{[&](size_t p_Value, size_t p_Width) {
    for (size_t i{0}; i < p_Width; i++) {
      s_Bytes.push_back(static_cast<unsigned char>(p_Value & 0xFF));
      p_Value >>= 8;
    } }};
  const auto s_Header{[&](const ZipRecord &p_Record) {
    s_Append(20, 2);
    s_Append(p_Record.m_Flags, 2);
    s_Append(p_Record.m_Method, 2);
    s_Append(0, 4);
    s_Append(p_Record.m_Crc, 4);
    s_Append(s_Deflated.size(), 4);
    s_Append(p_Record.m_Size, 4);
    s_Append(p_Record.m_Name.size(), 2);
    s_Append(0, 2); }};
  std::vector<size_t> s_Offsets;
  for (const ZipRecord &l_Record : p_Members) {
    s_Offsets.push_back(s_Bytes.size());
    s_Append(0x04034B50, 4);
    s_Header(l_Record);
    s_Bytes.insert(s_Bytes.end(), l_Record.m_Name.begin(), l_Record.m_Name.end());
    s_Bytes.insert(s_Bytes.end(), s_Deflated.begin(), s_Deflated.end());
  }
  const size_t s_Directory{s_Bytes.size()};
  for (size_t i{0}; i < p_Members.size(); i++) {
    const ZipRecord &s_Record{p_Members[i]};
    s_Append(0x02014B50, 4);
    s_Append(0x0314, 2); // Unix origin
    s_Header(s_Record);
    s_Append(0, 6);
    s_Append(s_Record.m_Attributes, 4);
    s_Append(s_Offsets[i], 4);
    s_Bytes.insert(s_Bytes.end(), s_Record.m_Name.begin(), s_Record.m_Name.end());
  }
  const size_t s_Size{s_Bytes.size() - s_Directory};
  s_Append(0x06054B50, 4);
  s_Append(0, 4);
  s_Append(p_Members.size(), 2);
  s_Append(p_Members.size(), 2);
  s_Append(s_Size, 4);
  s_Append(s_Directory, 4);
  s_Append(0, 2);
  return s_Bytes;
}

} // namespace

TEST_F(Common, ZipHelpers) {
  const std::filesystem::path s_Base{MakeTempPath("zip-source")};
  std::filesystem::create_directories(s_Base / "sub" / "empty-dir");
  std::ofstream(s_Base / "empty");
  std::ofstream(s_Base / "sub" / "file.txt", std::ios::binary) << "hello";
  const std::string s_Big(150001, 'Q');
  std::ofstream(s_Base / "big", std::ios::binary) << s_Big;
  const std::filesystem::path s_Unicode{std::filesystem::u8path(u8"café.bin")};
  std::ofstream(s_Base / s_Unicode) << "ok";
  const std::string s_Sentinel{s_Base.string() + ".tmp.zip"};
  std::ofstream(s_Sentinel) << "keep";
  std::vector<unsigned char> s_Zip;
  ASSERT_TRUE(PackDirToZipMemory(s_Base.string(), s_Zip));
  EXPECT_TRUE(CheckMagicFile(s_Sentinel, "keep", 4));
  const std::filesystem::path s_File{MakeTempPath("packed") / "output.zip"};
  ASSERT_TRUE(PackDirToZipFile(s_Base.string(), s_File.string()));
  const std::filesystem::path s_Memory{MakeTempPath("memory-out")};
  const std::filesystem::path s_Disk{MakeTempPath("disk-out")};
  ASSERT_TRUE(std::filesystem::create_directory(s_Memory));
  std::ofstream(s_Memory / "empty") << "truncate";
  ASSERT_TRUE(ExtractZipMemoryToDir(s_Zip.data(), s_Zip.size(), s_Memory));
  ASSERT_TRUE(ExtractZipFileToDir(s_File.string(), s_Disk.string()));
  for (const std::filesystem::path &l_Dir : {s_Memory, s_Disk}) {
    EXPECT_TRUE(std::filesystem::is_directory(l_Dir / "sub" / "empty-dir"));
    EXPECT_EQ(0u, std::filesystem::file_size(l_Dir / "empty"));
    EXPECT_TRUE(CheckMagicFile(l_Dir / "sub" / "file.txt", "hello", 5));
    EXPECT_TRUE(CheckMagicFile(l_Dir / s_Unicode, "ok", 2));
    EXPECT_EQ(s_Big.size(), std::filesystem::file_size(l_Dir / "big"));
    EXPECT_TRUE(CheckMagicFile(l_Dir / "big", s_Big.data(), s_Big.size()));
  }
}

TEST_F(Common, ZipEmptyArchive) {
  const std::filesystem::path s_Base{MakeTempPath("empty-root")};
  std::filesystem::create_directory(s_Base);
  const std::filesystem::path s_File{MakeTempPath("empty.zip")};
  const std::filesystem::path s_Dir{MakeTempPath("empty-out")};
  std::vector<unsigned char> s_Output{42};
  ASSERT_TRUE(PackDirToZipMemory(s_Base.string(), s_Output));
  EXPECT_EQ(MakeZip({}), s_Output);
  ASSERT_TRUE(PackDirToZipFile(s_Base.string(), s_File.string()));
  EXPECT_EQ(22u, std::filesystem::file_size(s_File));
  ASSERT_TRUE(ExtractZipFileToDir(s_File.string(), s_Dir.string()));
  EXPECT_TRUE(std::filesystem::is_empty(s_Dir));
  EXPECT_TRUE(ExtractZipMemoryToDir(s_Output.data(), s_Output.size(), s_Dir));
}

TEST_F(Common, ZipInvalidArguments) {
  const std::filesystem::path s_Base{MakeTempPath("invalid-root")};
  std::filesystem::create_directory(s_Base);
  const std::filesystem::path s_File{s_Base / "regular"};
  std::ofstream(s_File) << "keep";
  std::vector<unsigned char> s_Zip{42};
  EXPECT_FALSE(PackDirToZipMemory("", s_Zip));
  EXPECT_FALSE(PackDirToZipMemory(s_File.string(), s_Zip));
  EXPECT_FALSE(PackDirToZipMemory(s_Base.string() + '\0' + "suffix", s_Zip));
  EXPECT_EQ(std::vector<unsigned char>{42}, s_Zip);
  EXPECT_FALSE(PackDirToZipFile("", s_File.string()));
  EXPECT_FALSE(PackDirToZipFile(s_Base.string(), ""));
  EXPECT_FALSE(PackDirToZipFile(s_Base.string(), s_File.string()));
  EXPECT_FALSE(PackDirToZipFile(s_Base.string(), (s_Base / "new" / "self.zip").string()));
  EXPECT_FALSE(std::filesystem::exists(s_Base / "new"));
  EXPECT_TRUE(CheckMagicFile(s_File, "keep", 4));
  EXPECT_FALSE(ExtractZipMemoryToDir(nullptr, 42, s_Base));
  EXPECT_FALSE(ExtractZipMemoryToDir(s_Zip.data(), 0, s_Base));
  EXPECT_FALSE(ExtractZipMemoryToDir(s_Zip.data(), 1, s_Base));
  EXPECT_FALSE(ExtractZipFileToDir("", s_Base.string()));
  EXPECT_FALSE(ExtractZipFileToDir(s_File.string(), ""));
  RejectZip(std::vector<unsigned char>(32), s_Base);
  const std::vector<unsigned char> s_Good{MakeZip({{"file"}})};
  EXPECT_FALSE(ExtractZipMemoryToDir(s_Good.data(), s_Good.size(), ""));
  EXPECT_FALSE(ExtractZipMemoryToDir(s_Good.data(), s_Good.size(), s_File));
}

TEST_F(Common, ZipIndependentDeflate) {
  const std::vector<unsigned char> s_Zip{MakeZip({{"./nested//data"}})};
  const std::filesystem::path s_Out{MakeTempPath("deflate")};
  ASSERT_TRUE(ExtractZipMemoryToDir(s_Zip.data(), s_Zip.size(), s_Out));
  EXPECT_TRUE(CheckMagicFile(s_Out / "nested" / "data", "123456789", 9));
}

TEST_F(Common, ZipPreflightLimits) {
  const std::filesystem::path s_Out{MakeTempPath("zip-limits")};
  constexpr uint32_t c_Limit_{static_cast<uint32_t>(c_MaxZipUncompressedSize_)};
  RejectZip(MakeZip({{"huge", c_Limit_ + 1}}), s_Out);
  RejectZip(MakeZip({{"small"}, {"large", c_Limit_}}), s_Out);
  EXPECT_FALSE(std::filesystem::exists(s_Out));
}

TEST_F(Common, ZipRejectsConflictsBeforeWriting) {
  const std::filesystem::path s_Out{MakeTempPath("conflicts")};
  for (const char *l_Name : {"../parent", "a/../b", "/root", "C:/file", "a\\b", "name:stream", "aux.log", "dir/CON", "valid/./file", "valid//file", "valid", "valid/file/sub", "marker/", "file/."}) {
    RejectZip(MakeZip({{"valid/file"}, {l_Name}}), s_Out);
    EXPECT_FALSE(std::filesystem::exists(s_Out));
  }
  RejectZip(MakeZip({{"link", 9, 0120777u << 16}}), s_Out);
  RejectZip(MakeZip({{"pipe", 9, 0010644u << 16}}), s_Out);
  RejectZip(MakeZip({{"first"}, {"unsupported", 9, 0, 0xCBF43926, 0, 0xFFFF}}), s_Out);
  RejectZip(MakeZip({{"locked", 9, 0, 0xCBF43926, 1}}), s_Out);
  EXPECT_FALSE(std::filesystem::exists(s_Out));
}

TEST_F(Common, ZipRejectsCorruptPayloads) {
  const std::filesystem::path s_Out{MakeTempPath("corrupt")};
  std::filesystem::create_directory(s_Out);
  std::ofstream(s_Out / "data") << "keep";
  RejectZip(MakeZip({{"data", 9, 0, 1}}), s_Out);
  RejectZip(MakeZip({{"data", 10}}), s_Out);
  RejectZip(MakeZip({{"data", 8}}), s_Out);
  std::vector<unsigned char> s_Truncated{MakeZip({{"data"}})};
  s_Truncated.pop_back();
  RejectZip(s_Truncated, s_Out);
  EXPECT_TRUE(CheckMagicFile(s_Out / "data", "keep", 4));
  EXPECT_EQ(4u, std::filesystem::file_size(s_Out / "data"));
}

TEST_F(Common, ZipReplacesExistingOutputs) {
  const std::filesystem::path s_Input{MakeTempPath("replacement-input")};
  const std::filesystem::path s_Archive{MakeTempPath("replacement.zip")};
  const std::filesystem::path s_Out{MakeTempPath("replacement-output")};
  std::filesystem::create_directory(s_Input);
  std::ofstream(s_Input / "file") << "original";
  ASSERT_TRUE(PackDirToZipFile(s_Input.string(), s_Archive.string()));
  ASSERT_TRUE(ExtractZipFileToDir(s_Archive.string(), s_Out.string()));
  std::ofstream(s_Input / "file") << "new";
  ASSERT_TRUE(PackDirToZipFile(s_Input.string(), s_Archive.string()));
  ASSERT_TRUE(ExtractZipFileToDir(s_Archive.string(), s_Out.string()));
  EXPECT_EQ(3u, std::filesystem::file_size(s_Out / "file"));
  EXPECT_TRUE(CheckMagicFile(s_Out / "file", "new", 3));
}

TEST_F(Common, ZipCannotOverwriteInput) {
  const std::filesystem::path s_Out{MakeTempPath("own-archive")};
  const std::filesystem::path s_File{s_Out / "self.zip"};
  const std::vector<unsigned char> s_Zip{MakeZip({{"self.zip"}})};
  ASSERT_TRUE(WriteFile(s_Zip.data(), s_Zip.size(), s_File));
  EXPECT_FALSE(ExtractZipFileToDir(s_File.string(), s_Out.string()));
  EXPECT_EQ(s_Zip.size(), std::filesystem::file_size(s_File));
}

#ifndef _WIN32
TEST_F(Common, ZipRejectsFilesystemLinks) {
  const std::filesystem::path s_Outside{MakeTempPath("outside")};
  const std::filesystem::path s_Root{MakeTempPath("links")};
  std::filesystem::create_directory(s_Outside);
  std::filesystem::create_directory(s_Root);
  std::ofstream(s_Outside / "data") << "keep";
  std::filesystem::create_directory_symlink(s_Outside, s_Root / "dir");
  std::filesystem::create_symlink(s_Outside / "data", s_Root / "leaf");
  RejectZip(MakeZip({{"dir/data"}}), s_Root);
  RejectZip(MakeZip({{"leaf"}}), s_Root);
  RejectZip(MakeZip({{"data"}}), s_Root / "dir");
  EXPECT_TRUE(CheckMagicFile(s_Outside / "data", "keep", 4));
  std::vector<unsigned char> s_Output{3};
  EXPECT_FALSE(PackDirToZipMemory(s_Root.string(), s_Output));
  EXPECT_EQ(std::vector<unsigned char>{3}, s_Output);
  EXPECT_FALSE(PackDirToZipFile(s_Root.string(), (s_Outside / "data").string()));
  EXPECT_TRUE(CheckMagicFile(s_Outside / "data", "keep", 4));
}
#endif

// ============================================================================
// IsPathSafe
// ============================================================================

// @brief Verify that @c IsPathSafe enforces all lightweight sanity rules.
TEST_F(Common, IsPathSafe) {
  for (const char *l_Name : {".", "./", "C:relative", "C:/root", "file:stream", "dir/NUL.txt", "con", "PRN", "COM1", "lpt9.log", "dir/bad.", "dir/end ", "line\nbreak"}) {
    EXPECT_FALSE(IsPathSafe(l_Name));
  }
  EXPECT_TRUE(IsPathSafe("COM10.dat"));
  EXPECT_TRUE(IsPathSafe("./sub//file"));
  EXPECT_TRUE(IsPathSafe("folder/"));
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
TEST_F(Common, SanitizeZipEntryName) {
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
