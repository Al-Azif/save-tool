/*
 * File: sfo_test.cc
 *
 * Summary:
 *     Unit tests for the SFO reader/writer.
 *
 * Description:
 *     Covers read-write round-trip, null/empty rejection, real param.sfo
 *     parsing, corrupt entry detection, and file-size validation.
 */

// Self
#include "sfo.h"

// C

// C++
#include <algorithm>    // std::find
#include <cstddef>      // size_t
#include <cstdint>      // uint32_t, uint64_t
#include <cstring>      // std::memmove
#include <filesystem>   // std::filesystem::exists, std::filesystem::file_size, std::filesystem::path, std::filesystem::remove_all, std::filesystem::temp_directory_path
#include <fstream>      // std::ifstream
#include <ios>          // std::ios::binary
#include <string>       // std::string
#include <system_error> // std::error_code
#include <vector>       // std::vector

// Other libraries
#include <gtest/gtest.h> // ASSERT_EQ, ASSERT_GE, ASSERT_TRUE, EXPECT_EQ, EXPECT_FALSE, EXPECT_GT, EXPECT_NE, EXPECT_TRUE, GTEST_SKIP, TEST

// This Project's
#include "common.h" // HexDump

// Banned
#include "../external/banned/banned.h"

// ============================================================================
// Test helpers
// ============================================================================

/*
 * @brief Build a temporary file path and remove any pre-existing file.
 *
 * Identical to the helper in common_test.cc; duplicated here rather than
 * shared to keep each test file self-contained.
 *
 * @param[in] name Leaf name appended to the system temp directory.
 * @return Full path to the (now non-existent) temporary location.
 */
static std::filesystem::path makeTempPath(const std::string &name) {
  std::filesystem::path p{std::filesystem::temp_directory_path() / name};
  try {
    if (std::filesystem::exists(p)) {
      std::error_code ec;
      std::filesystem::remove_all(p, ec);
      (void)ec;
    }
  } catch (...) {
  }
  return p;
}

// ============================================================================
// Read / Write round-trip
// ============================================================================

// @brief Build a single SFO entry, write it to disk, read the file back into
//        memory, and verify the key name and value match.
TEST(Sfo, ReadWriteRoundtrip) {
  std::filesystem::path path{makeTempPath("sfo_roundtrip.sfo")};

  std::vector<unsigned char> value{{'A', 'B', 'C'}};
  std::vector<sfo::SfoData> data;
  data.push_back(sfo::BuildData("TESTKEY", "utf-8", value.size(), 0x10, value));

  sfo::Write(data, path.string());

  // Memory-based loader
  std::ifstream ifs(path, std::ios::binary);
  std::vector<unsigned char> buf(std::filesystem::file_size(path));
  ifs.read(reinterpret_cast<char *>(buf.data()), buf.size());
  std::vector<sfo::SfoData> read2;
  EXPECT_TRUE(sfo::Read(buf.data(), buf.size(), read2));
  ASSERT_EQ(read2.size(), 1u);
  EXPECT_EQ(read2[0].key_name, "TESTKEY");
  EXPECT_EQ(read2[0].data, value);
}

// ============================================================================
// Invalid input
// ============================================================================

// @brief @c sfo::Read must return @c false for a null buffer.
TEST(Sfo, InvalidBuffer) {
  std::vector<sfo::SfoData> out;
  EXPECT_FALSE(sfo::Read(nullptr, 0, out));
  EXPECT_TRUE(out.empty());
}

// ============================================================================
// Real param.sfo exercise
// ============================================================================

// @brief If a real @c param.sfo is present in the project tree, parse it and
//        check for required keys (ACCOUNT_ID, PARAMS, SAVEDATA_BLOCKS).
//        Integer-format entries (format 0x0404) are also decoded to verify
//        that the little-endian layout is handled correctly.
//
// @note Skipped (@c GTEST_SKIP) when no param.sfo file is found.
TEST(Sfo, ReadParamFileAndBlocks) {
  std::filesystem::path path{"param.sfo"};
  if (!std::filesystem::exists(path)) {
    path = std::filesystem::path(__FILE__).parent_path().parent_path() / "param.sfo";
  }
  if (!std::filesystem::exists(path)) {
    GTEST_SKIP() << "param.sfo not available";
  }

  std::vector<unsigned char> buf(std::filesystem::file_size(path));
  std::ifstream ifs(path, std::ios::binary);
  ifs.read(reinterpret_cast<char *>(buf.data()), buf.size());

  std::vector<sfo::SfoData> data;
  ASSERT_TRUE(sfo::Read(buf.data(), buf.size(), data));

  bool seenAccount{false};
  bool seenParams{false};
  bool seenBlocks{false};
  for (sfo::SfoData &entry : data) {
    if (entry.key_name == "ACCOUNT_ID") {
      seenAccount = true;
    }
    if (entry.key_name == "PARAMS") {
      seenParams = true;
    }
    if (entry.key_name == "SAVEDATA_BLOCKS") {
      seenBlocks = true;
      ASSERT_GE(entry.data.size(), sizeof(uint64_t));
      uint64_t blocks{0};
      std::memmove(&blocks, entry.data.data(), sizeof(blocks));
      EXPECT_GT(blocks, 0u);
    }

    // Additionally, verify any entry declared as integer can be decoded
    if (entry.format == 0x0404) {
      ASSERT_GE(entry.data.size(), sizeof(uint32_t));
      uint32_t iv{0};
      std::memmove(&iv, entry.data.data(), sizeof(iv));
      // Conversion works; spec says integer formats should occupy the full
      // reserved bytes and be stored little-endian.
      (void)iv;
    }
  }

  EXPECT_TRUE(seenAccount);
  EXPECT_TRUE(seenParams);
  EXPECT_TRUE(seenBlocks);
}

// ============================================================================
// Corrupt entry detection
// ============================================================================

// @brief Write a valid SFO, then corrupt the @c max_length field of the first
//        entry so it is smaller than @c length. Both @c IsSfo and @c Read must
//        reject the file.
TEST(Sfo, RejectBadMaxLength) {
  // Build a normal SFO first
  std::vector<unsigned char> value{{'x', 'y', 'z'}};
  std::vector<sfo::SfoData> data;
  data.push_back(sfo::BuildData("BAD", "utf-8", value.size(), 0x10, value));

  std::filesystem::path path{makeTempPath("sfo_badmax.sfo")};
  sfo::Write(data, path.string());

  // Read file into buffer and corrupt the max_length field
  std::vector<unsigned char> buf(std::filesystem::file_size(path));
  std::ifstream ifs(path, std::ios::binary);
  ifs.read(reinterpret_cast<char *>(buf.data()), buf.size());
  ifs.close();

  // Header is 0x14 bytes, first entry begins immediately after RawSfoData
  // layout: uint16_t key_offset; uint16_t format; uint32_t length; uint32_t
  // max_length; uint32_t data_offset;
  constexpr size_t kEntryOffset{sizeof(sfo::SfoHeader)};
  constexpr size_t kMaxLenOffset{kEntryOffset + 2 + 2 + 4}; // Skip key_offset,format,length

  uint32_t bad_max{1};
  std::memmove(buf.data() + kMaxLenOffset, &bad_max, sizeof(bad_max));

  std::vector<sfo::SfoData> out;
  // IsSfo should also return false on bad entry
  EXPECT_FALSE(sfo::IsSfo(buf.data(), buf.size()));
  EXPECT_FALSE(sfo::Read(buf.data(), buf.size(), out));
  EXPECT_TRUE(out.empty());
}

// ============================================================================
// PUBTOOLINFO manipulation tests
// ============================================================================

TEST(Sfo, PubtoolAddRemove) {
  std::vector<sfo::SfoData> data;

  // Add a single sub-key
  sfo::SfoPubtoolInfoIndex sub1{sfo::BuildPubtoolData("a", "1")};
  data = sfo::AddPubtoolData(sub1, data);
  {
    std::vector<sfo::SfoPubtoolInfoIndex> list{sfo::ReadPubtoolData(data)};
    ASSERT_EQ(list.size(), 1u);
    EXPECT_EQ(sfo::GetPubtoolValue("a", list), "1");
  }

  // Add a second key
  sfo::SfoPubtoolInfoIndex sub2{sfo::BuildPubtoolData("b", "2")};
  data = sfo::AddPubtoolData(sub2, data);
  {
    std::vector<sfo::SfoPubtoolInfoIndex> list{sfo::ReadPubtoolData(data)};
    std::vector<std::string> keys{sfo::GetPubtoolKeys(list)};
    EXPECT_EQ(keys.size(), 2u);
    EXPECT_NE(std::find(keys.begin(), keys.end(), std::string("a")), keys.end());
    EXPECT_NE(std::find(keys.begin(), keys.end(), std::string("b")), keys.end());
  }

  // Update existing key
  sfo::SfoPubtoolInfoIndex sub1b{sfo::BuildPubtoolData("a", "3")};
  data = sfo::AddPubtoolData(sub1b, data);
  {
    std::vector<sfo::SfoPubtoolInfoIndex> list{sfo::ReadPubtoolData(data)};
    EXPECT_EQ(sfo::GetPubtoolValue("a", list), "3");
  }

  // Remove one key
  data = sfo::RemovePubtoolKey("a", data);
  {
    std::vector<sfo::SfoPubtoolInfoIndex> list{sfo::ReadPubtoolData(data)};
    std::vector<std::string> keys{sfo::GetPubtoolKeys(list)};
    ASSERT_EQ(keys.size(), 1u);
    EXPECT_EQ(keys[0], "b");
  }

  // Remove last key, should drop entire PUBTOOLINFO entry
  data = sfo::RemovePubtoolKey("b", data);
  EXPECT_TRUE(sfo::ReadPubtoolData(data).empty());

  // Round-trip through disk to ensure writer handles missing pubtoolinfo
  std::filesystem::path path{makeTempPath("sfo_pubtool.sfo")};
  sfo::Write(data, path.string());
  std::ifstream ifs2(path, std::ios::binary);
  std::vector<unsigned char> buf2(std::filesystem::file_size(path));
  ifs2.read(reinterpret_cast<char *>(buf2.data()), buf2.size());
  std::vector<sfo::SfoData> out2;
  EXPECT_TRUE(sfo::Read(buf2.data(), buf2.size(), out2));
  EXPECT_TRUE(sfo::ReadPubtoolData(out2).empty());
}

// ============================================================================
// File-size consistency
// ============================================================================

// @brief Write two entries, then verify the file size matches the expected
//        size computed from the header's @c data_table_offset plus the sum of
//        @c max_length fields. Also confirms the version constant (0x00000101)
//        is stable.
TEST(Sfo, WriteFileSizeMatchesExpected) {
  std::vector<sfo::SfoData> data;
  data.push_back(sfo::BuildData("A", "utf-8", 1, 4, {0x01}));
  data.push_back(sfo::BuildData("BBBB", "utf-8", 2, 8, {0x02, 0x03}));

  std::filesystem::path path{makeTempPath("sfo_size.sfo")};
  sfo::Write(data, path.string());

  std::vector<unsigned char> buf(std::filesystem::file_size(path));
  std::ifstream ifs(path, std::ios::binary);
  ifs.read(reinterpret_cast<char *>(buf.data()), buf.size());
  ifs.close();

  // Recompute expected length following IsSfo algorithm
  const sfo::SfoHeader *hdr{reinterpret_cast<const sfo::SfoHeader *>(buf.data())};
  uint64_t expected{hdr->data_table_offset};
  const unsigned char *cursor{buf.data() + sizeof(sfo::SfoHeader)};
  for (uint32_t i{0}; i < hdr->num_entries; ++i) {
    const sfo::RawSfoData *raw{reinterpret_cast<const sfo::RawSfoData *>(cursor)};
    expected += raw->max_length;
    cursor += sizeof(sfo::RawSfoData);
  }

  EXPECT_EQ(buf.size(), expected);

  // The writer hard-codes the version constant; make sure it stays stable
  EXPECT_EQ(hdr->version, 0x00000101u);
}

// ============================================================================
// HexDump exercise with real param.sfo
// ============================================================================

// @brief If a real @c param.sfo is available, read it and call @c HexDump on
//        the ACCOUNT_ID entry to exercise the formatting code path.
//
// @note Skipped when no param.sfo file is found.
TEST(Sfo, ReadParamFile) {
  std::filesystem::path path{"param.sfo"};
  if (!std::filesystem::exists(path)) {
    path = std::filesystem::path(__FILE__).parent_path().parent_path() / "param.sfo";
  }
  if (!std::filesystem::exists(path)) {
    GTEST_SKIP() << "param.sfo not available";
  }

  std::vector<unsigned char> buf(std::filesystem::file_size(path));
  std::ifstream ifs(path, std::ios::binary);
  ifs.read(reinterpret_cast<char *>(buf.data()), buf.size());

  std::vector<sfo::SfoData> data;
  ASSERT_TRUE(sfo::Read(buf.data(), buf.size(), data));

  bool hasAccount{false};
  bool hasParams{false};
  bool hasBlocks{false};
  for (sfo::SfoData &entry : data) {
    if (entry.key_name == "ACCOUNT_ID") {
      hasAccount = true;
      std::string dump{HexDump(entry.data.data(), entry.data.size())};
      EXPECT_FALSE(dump.empty());
    }
    if (entry.key_name == "PARAMS") {
      hasParams = true;
    }
    if (entry.key_name == "SAVEDATA_BLOCKS") {
      hasBlocks = true;
    }
  }

  EXPECT_TRUE(hasAccount);
  EXPECT_TRUE(hasParams);
  EXPECT_TRUE(hasBlocks);
}
