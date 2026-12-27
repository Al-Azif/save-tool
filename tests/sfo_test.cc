// Self
#include "sfo.h"

// C
#include <stdlib.h> // mkdtemp

// C++
#include <algorithm>  // std::any_of, std::swap_ranges
#include <cstddef>    // size_t
#include <cstdint>    // UINT32_MAX
#include <filesystem> // std::filesystem::create_symlink, std::filesystem::exists, std::filesystem::path, std::filesystem::remove, std::filesystem::temp_directory_path
#include <fstream>    // std::ifstream
#include <ios>        // std::ios::binary
#include <iterator>   // std::istreambuf_iterator
#include <string>     // std::string
#include <vector>     // std::vector

// Other libraries
#include <gtest/gtest.h> // ASSERT_EQ, ASSERT_NE, ASSERT_TRUE, EXPECT_EQ, EXPECT_FALSE, EXPECT_TRUE, GTEST_SKIP, TEST, TEST_F, testing::Test

// This Project's

// Banned
#include "../external/banned/banned.h"

namespace {
using Bytes = std::vector<unsigned char>;
using Entries = std::vector<sfo::SfoData>;

// Hand-encoded, independent of the writer and the host's struct layout.
// Each row is a header, an index record, the key table or a value slot.
// clang-format off
const Bytes c_Fixture{
    0,'P','S','F', 1,1,0,0, 68,0,0,0, 76,0,0,0, 3,0,0,0,
    0,0, 4,0, 3,0,0,0, 3,0,0,0, 0,0,0,0,
    2,0, 4,4, 4,0,0,0, 4,0,0,0, 4,0,0,0,
    4,0, 4,2, 3,0,0,0, 8,0,0,0, 8,0,0,0,
    'A',0,'B',0,'C',0,0,0,
    0xFF,0,1,0,
    0x78,0x56,0x34,0x12,
    0xC3,0xA9,0,0,0,0,0,0
};
// clang-format on

Bytes Load(const std::filesystem::path &p_Path) {
  std::ifstream s_File(p_Path, std::ios::binary);
  EXPECT_TRUE(s_File.good());
  return {std::istreambuf_iterator<char>(s_File), std::istreambuf_iterator<char>()};
}

class SfoFile : public testing::Test {
protected:
  std::filesystem::path m_Path;

  void SetUp() override {
    std::string s_Template{(std::filesystem::temp_directory_path() / "sfo-test-XXXXXX").string()};
    ASSERT_NE(mkdtemp(s_Template.data()), nullptr);
    m_Path = std::filesystem::path(s_Template) / "param.sfo";
  }

  void TearDown() override {
    if (!m_Path.empty()) {
      std::filesystem::remove(m_Path);
      EXPECT_TRUE(std::filesystem::remove(m_Path.parent_path()));
    }
  }
};

TEST(Sfo, ReadsIndependentFixtureAtUnalignedAddress) {
  Bytes s_Buffer{0};
  s_Buffer.insert(s_Buffer.end(), c_Fixture.begin(), c_Fixture.end());
  Entries s_Data;
  ASSERT_TRUE(sfo::IsSfo(s_Buffer.data() + 1, c_Fixture.size()));
  ASSERT_TRUE(sfo::Read(s_Buffer.data() + 1, c_Fixture.size(), s_Data));
  EXPECT_EQ(sfo::GetKeys(s_Data), (std::vector<std::string>{"A", "B", "C"}));
  EXPECT_EQ(sfo::GetFormat("A", s_Data), 4);
  EXPECT_EQ(sfo::GetValue("A", s_Data), (Bytes{255, 0, 1}));
  EXPECT_EQ(sfo::GetValue("B", s_Data), (Bytes{0x78, 0x56, 0x34, 0x12}));
  EXPECT_EQ(sfo::GetLength("C", s_Data), 3U);
  EXPECT_EQ(sfo::GetMaxLength("C", s_Data), 8U);
  EXPECT_EQ(sfo::GetValue("C", s_Data), (Bytes{0xC3, 0xA9, 0}));
}

TEST(Sfo, LegacyVersionAndTextLength) {
  Bytes s_Buffer{c_Fixture};
  s_Buffer[4] = 0;
  s_Buffer[56] = 2;
  std::swap_ranges(s_Buffer.begin() + 20, s_Buffer.begin() + 36, s_Buffer.begin() + 52);
  Entries s_Data;
  ASSERT_TRUE(sfo::Read(s_Buffer.data(), s_Buffer.size(), s_Data));
  ASSERT_EQ(s_Data.size(), 3U);
  EXPECT_EQ(s_Data.front().key_name, "C");
  EXPECT_EQ(s_Data.front().length, 3U);
  EXPECT_EQ(s_Data.front().data, (Bytes{0xC3, 0xA9, 0}));
}

TEST(Sfo, InvalidBuffer) {
  Entries s_Data;
  EXPECT_FALSE(sfo::IsSfo(nullptr, c_Fixture.size()));
  EXPECT_FALSE(sfo::Read(nullptr, 0, s_Data));
  EXPECT_FALSE(sfo::Read(nullptr, c_Fixture.size(), s_Data));
  for (size_t i{0}; i < c_Fixture.size(); ++i) {
    EXPECT_FALSE(sfo::IsSfo(c_Fixture.data(), i)) << i;
    EXPECT_FALSE(sfo::Read(c_Fixture.data(), i, s_Data)) << i;
    EXPECT_TRUE(s_Data.empty());
  }
}

TEST(Sfo, RejectsMalformedTablesAndValues) {
  struct Change {
    size_t offset;
    unsigned char value;
  };
  const std::vector<Change> s_Cases{
      {1, 0},  {4, 2},  {8, 67},   {12, 67},  {12, 93},  {19, 255}, // Header
      {20, 8}, {20, 1}, {70, 'A'},                                  // Key table
      {23, 3}, {24, 4}, {28, 5},   {32, 1},   {35, 255},            // Format, length, overlap, alignment, range
      {40, 3}, {44, 5}, {48, 0},                                    // Integer width and alias
      {60, 7}, {60, 9}, {64, 12},  {67, 255}, {85, 255}, {86, 255}  // Last entry
  };
  for (const auto &l_Change : s_Cases) {
    Bytes s_Buffer{c_Fixture};
    s_Buffer[l_Change.offset] = l_Change.value;
    Entries s_Data(1);
    EXPECT_FALSE(sfo::IsSfo(s_Buffer.data(), s_Buffer.size())) << l_Change.offset;
    EXPECT_FALSE(sfo::Read(s_Buffer.data(), s_Buffer.size(), s_Data)) << l_Change.offset;
    EXPECT_TRUE(s_Data.empty());
  }
}

TEST(Sfo, RejectsUnterminatedKeyAndWrappedOffset) {
  Bytes s_Buffer{c_Fixture};
  s_Buffer[86] = s_Buffer[87] = 'X';
  EXPECT_FALSE(sfo::IsSfo(s_Buffer.data(), s_Buffer.size()));
  s_Buffer = c_Fixture;
  s_Buffer[73] = s_Buffer[74] = s_Buffer[75] = 'X';
  EXPECT_FALSE(sfo::IsSfo(s_Buffer.data(), s_Buffer.size()));
  s_Buffer = c_Fixture;
  s_Buffer[64] = 0xFC;
  s_Buffer[65] = s_Buffer[66] = s_Buffer[67] = 0xFF;
  EXPECT_FALSE(sfo::IsSfo(s_Buffer.data(), s_Buffer.size()));
}

TEST(Sfo, TextEncodingAndCapacity) {
  const std::vector<Bytes> s_Invalid{{0}, {0x80}, {0xC0, 0x80}, {0xC2}, {0xE0, 0x80, 0x80}, {0xED, 0xA0, 0x80}, {0xF0, 0x80, 0x80, 0x80}, {0xF4, 0x90, 0x80, 0x80}, {0xF5, 0x80, 0x80, 0x80}};
  for (auto l_Bytes : s_Invalid) {
    l_Bytes.push_back(0);
    EXPECT_TRUE(sfo::BuildData("T", "utf-8", l_Bytes.size(), 8, l_Bytes).key_name.empty());
  }
  const auto s_Exact{sfo::BuildData("T", "utf-8", 1, 1, {'A'})};
  EXPECT_EQ(s_Exact.data, (Bytes{'A', 0}));
  EXPECT_EQ(s_Exact.max_length, 2U);
  EXPECT_TRUE(sfo::BuildData("T", "utf-8", 2, 1, {'A', 'B'}).key_name.empty());
  EXPECT_EQ(sfo::BuildData("T", "utf-8", 0, 1, {}).data, Bytes{0});
  EXPECT_EQ(sfo::BuildData("T", "utf-8", 5, 5, {0xF4, 0x8F, 0xBF, 0xBF}).length, 5U);
}

TEST(Sfo, EditsAndInvalidEntries) {
  const Entries s_Data{sfo::BuildData("A", "special", 1, 1, {1})};
  const auto s_New{sfo::AddData(sfo::BuildData("A", "special", 1, 1, {2}), s_Data)};
  ASSERT_EQ(s_New.size(), 1U);
  EXPECT_EQ(sfo::GetValue("A", s_New), Bytes{2});
  EXPECT_EQ(sfo::GetValue("A", s_Data), Bytes{1});
  EXPECT_TRUE(sfo::RemoveKey("A", s_Data).empty());
  EXPECT_TRUE(sfo::BuildData("A", "unknown", 0, 0, {}).key_name.empty());
  EXPECT_TRUE(sfo::BuildData("A", "integer", 1, 4, {1}).key_name.empty());
  EXPECT_TRUE(sfo::BuildData("A", "special", 2, 2, {1}).key_name.empty());
  const sfo::SfoData s_Bad{"A", 0, 4, 2, 2, 0, {1}};
  EXPECT_TRUE(sfo::GetValue("A", {s_Bad}).empty());
  EXPECT_EQ(sfo::GetValue("A", sfo::AddData(s_Bad, s_Data)), Bytes{1});
}

TEST_F(SfoFile, ReadWriteRoundtrip) {
  const Entries s_Data{sfo::BuildData("C", "utf-8", 2, 8, {0xC3, 0xA9}), sfo::BuildData("B", "integer", 4, 4, {0x78, 0x56, 0x34, 0x12}), sfo::BuildData("A", "special", 3, 3, {255, 0, 1})};
  ASSERT_TRUE(sfo::Write(s_Data, m_Path.string()));
  EXPECT_EQ(s_Data.front().key_name, "C");
  const auto s_Bytes{Load(m_Path)};
  EXPECT_EQ(s_Bytes, c_Fixture);
  Entries s_Out;
  ASSERT_TRUE(sfo::Read(s_Bytes.data(), s_Bytes.size(), s_Out));
  EXPECT_EQ(sfo::GetValue("C", s_Out), s_Data.front().data);
  ASSERT_TRUE(sfo::Write({}, m_Path.string()));
  const auto s_Empty{Load(m_Path)};
  EXPECT_EQ(s_Empty.size(), 20U);
  EXPECT_TRUE(sfo::Read(s_Empty.data(), s_Empty.size(), s_Out));
  EXPECT_TRUE(s_Out.empty());
}

TEST_F(SfoFile, InvalidWritesPreserveExistingFile) {
  const auto s_Good{sfo::BuildData("B", "special", 1, 1, {42})};
  ASSERT_TRUE(sfo::Write({s_Good}, m_Path.string()));
  const auto s_Original{Load(m_Path)};
  EXPECT_FALSE(sfo::Write({s_Good, s_Good}, m_Path.string()));
  const Entries s_Bad{{}, {"A", 0, 4, 2, 2, 0, {1}}, {"A", 0, 4, 1, 0, 0, {1}}, {"A", 0, 4, 0, UINT32_MAX, 0, {}}, {"A", 0, 0x0204, 1, 2, 0, {'X'}}, {std::string("A\0B", 3), 0, 4, 0, 0, 0, {}}, {std::string(65535, 'A'), 0, 4, 0, 0, 0, {}}};
  for (const auto &l_Bad : s_Bad) {
    EXPECT_FALSE(sfo::Write({l_Bad, s_Good}, m_Path.string()));
  }
  EXPECT_EQ(Load(m_Path), s_Original);
}

TEST_F(SfoFile, RejectsInvalidDestinations) {
  EXPECT_FALSE(sfo::Write({}, ""));
  EXPECT_FALSE(sfo::Write({}, "  "));
  EXPECT_FALSE(sfo::Write({}, m_Path.parent_path().string()));
  EXPECT_FALSE(sfo::Write({}, (m_Path / "missing").string()));
  EXPECT_FALSE(sfo::Write({}, m_Path.string() + '\0'));
  std::filesystem::create_symlink(m_Path.parent_path(), m_Path);
  EXPECT_FALSE(sfo::Write({}, (m_Path / "nested").string()));
  EXPECT_FALSE(std::filesystem::exists(m_Path.parent_path() / "nested"));
  ASSERT_TRUE(std::filesystem::remove(m_Path));
  std::filesystem::create_symlink("missing", m_Path);
  EXPECT_FALSE(sfo::Write({}, m_Path.string()));
}

TEST_F(SfoFile, PubtoolAddRemove) {
  auto s_Data{sfo::AddPubtoolData(sfo::BuildPubtoolData("a", "1"), {})};
  s_Data = sfo::AddPubtoolData({"b", "2=3"}, s_Data);
  s_Data = sfo::AddPubtoolData({"a", "3"}, s_Data);
  ASSERT_TRUE(sfo::Write(s_Data, m_Path.string()));
  const auto s_Buffer{Load(m_Path)};
  ASSERT_TRUE(sfo::Read(s_Buffer.data(), s_Buffer.size(), s_Data));
  const auto s_Fields{sfo::ReadPubtoolData(s_Data)};
  EXPECT_EQ(sfo::GetPubtoolKeys(s_Fields), (std::vector<std::string>{"b", "a"}));
  EXPECT_EQ(sfo::GetPubtoolValue("a", s_Fields), "3");
  EXPECT_EQ(sfo::GetPubtoolValue("b", s_Fields), "2=3");
  s_Data = sfo::RemovePubtoolKey("b", s_Data);
  EXPECT_EQ(sfo::GetValue("PUBTOOLINFO", s_Data), (Bytes{'a', '=', '3', 0}));
  EXPECT_TRUE(sfo::RemovePubtoolKey("a", s_Data).empty());
}

TEST(Sfo, PubtoolLimitsAndMalformedFields) {
  const Entries s_Data{sfo::BuildData("PUBTOOLINFO", "utf-8", 3, 4, {'a', '=', '1'})};
  const std::vector<sfo::SfoPubtoolInfoIndex> s_Invalid{{"a", "12"}, {"a", "1,2"}, {"a=b", ""}, {"", ""}, {"a", std::string(1, '\0')}};
  for (const auto &l_Field : s_Invalid) {
    EXPECT_EQ(sfo::GetValue("PUBTOOLINFO", sfo::AddPubtoolData(l_Field, s_Data)), s_Data.front().data);
  }
  EXPECT_EQ(sfo::GetMaxLength("PUBTOOLINFO", sfo::AddPubtoolData({"a", "2"}, s_Data)), 4U);
  const Entries s_Bad{sfo::BuildData("PUBTOOLINFO", "utf-8", 5, 12, {'a', '=', '1', ',', 'b'})};
  EXPECT_TRUE(sfo::ReadPubtoolData(s_Bad).empty());
  EXPECT_EQ(sfo::GetValue("PUBTOOLINFO", sfo::AddPubtoolData({"b", "2"}, s_Bad)), s_Bad.front().data);
  EXPECT_EQ(sfo::GetLength("PUBTOOLINFO", sfo::AddPubtoolData({"a", std::string(509, 'X')}, {})), 512U);
  EXPECT_TRUE(sfo::AddPubtoolData({"a", std::string(510, 'X')}, {}).empty());
}

TEST_F(SfoFile, SaveMetadataPreservesBinaryFields) {
  // Exercise multi-byte sizes and offsets even without a local param.sfo.
  // The key table ends at byte 102 and the first value starts at byte 104.
  // clang-format off
  Bytes s_Buffer{
    0,'P','S','F', 1,1,0,0, 68,0,0,0, 104,0,0,0, 3,0,0,0,
    0,0, 4,0, 8,0,0,0, 8,0,0,0, 0,0,0,0,
    11,0, 4,0, 0,4,0,0, 0,4,0,0, 8,0,0,0,
    18,0, 4,0, 8,0,0,0, 8,0,0,0, 8,4,0,0
  };
  // clang-format on
  const std::string s_Keys{"ACCOUNT_ID\0PARAMS\0SAVEDATA_BLOCKS\0", 34};
  s_Buffer.insert(s_Buffer.end(), s_Keys.begin(), s_Keys.end());
  s_Buffer.resize(1144);
  s_Buffer[104] = 0xAB;
  s_Buffer[1135] = 0xFF;
  s_Buffer[1136] = 127;
  Entries s_Data;
  ASSERT_TRUE(sfo::Read(s_Buffer.data(), s_Buffer.size(), s_Data));
  EXPECT_EQ(sfo::GetLength("PARAMS", s_Data), 1024U);
  EXPECT_EQ(sfo::GetValue("SAVEDATA_BLOCKS", s_Data), (Bytes{127, 0, 0, 0, 0, 0, 0, 0}));
  ASSERT_TRUE(sfo::Write(s_Data, m_Path.string()));
  EXPECT_EQ(Load(m_Path), s_Buffer);
}

TEST_F(SfoFile, ReadParamFileAndBlocks) {
  std::filesystem::path s_Path{"param.sfo"};
  if (!std::filesystem::exists(s_Path)) {
    s_Path = std::filesystem::path(__FILE__).parent_path().parent_path() / "param.sfo";
  }
  if (!std::filesystem::exists(s_Path)) {
    GTEST_SKIP() << "param.sfo not available";
  }
  const auto s_Buffer{Load(s_Path)};
  Entries s_Data;
  ASSERT_TRUE(sfo::Read(s_Buffer.data(), s_Buffer.size(), s_Data));
  EXPECT_EQ(sfo::GetLength("ACCOUNT_ID", s_Data), 8U);
  EXPECT_FALSE(sfo::GetValue("PARAMS", s_Data).empty());
  const auto s_Blocks{sfo::GetValue("SAVEDATA_BLOCKS", s_Data)};
  ASSERT_EQ(s_Blocks.size(), 8U);
  EXPECT_TRUE(std::any_of(s_Blocks.begin(), s_Blocks.end(), [](unsigned char p_Byte) { return p_Byte != 0; }));
  ASSERT_TRUE(sfo::Write(s_Data, m_Path.string()));
  const auto s_Copy{Load(m_Path)};
  Entries s_Result;
  ASSERT_TRUE(sfo::Read(s_Copy.data(), s_Copy.size(), s_Result));
  ASSERT_EQ(s_Result.size(), s_Data.size());
  for (const auto &l_Entry : s_Data) {
    EXPECT_EQ(sfo::GetValue(l_Entry.key_name, s_Result), l_Entry.data);
    EXPECT_EQ(sfo::GetFormat(l_Entry.key_name, s_Result), l_Entry.format);
    EXPECT_EQ(sfo::GetMaxLength(l_Entry.key_name, s_Result), l_Entry.max_length);
  }
}

} // namespace
