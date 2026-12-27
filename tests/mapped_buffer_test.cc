/*
 * File: mapped_buffer_test.cc
 *
 * Verify ownership transfer, file lifetime and private writes.
 */

// Self
#include "mapped_buffer.h"

// C
#include <stdlib.h>   // mkdtemp
#include <sys/stat.h> // mkfifo

// C++
#include <filesystem>   // std::filesystem::path, std::filesystem::remove, std::filesystem::remove_all, std::filesystem::rename, std::filesystem::temp_directory_path
#include <fstream>      // std::ifstream, std::ofstream
#include <ios>          // std::ios::binary, std::streamsize
#include <string>       // std::string
#include <system_error> // std::error_code
#include <type_traits>  // std::is_copy_assignable_v, std::is_copy_constructible_v, std::is_nothrow_move_assignable_v, std::is_nothrow_move_constructible_v
#include <utility>      // std::move
#include <vector>       // std::vector

// Other libraries
#include <gtest/gtest.h> // ASSERT_EQ, ASSERT_NE, ASSERT_TRUE, EXPECT_EQ, EXPECT_FALSE, EXPECT_TRUE, TEST, TEST_F, testing::Test

// This Project's

// Banned
#include "banned.h"

namespace {

static_assert(!std::is_copy_constructible_v<MappedBuffer>);
static_assert(!std::is_copy_assignable_v<MappedBuffer>);
static_assert(std::is_nothrow_move_constructible_v<MappedBuffer>);
static_assert(std::is_nothrow_move_assignable_v<MappedBuffer>);

void ExpectEmpty(const MappedBuffer &p_Buffer) {
  EXPECT_TRUE(p_Buffer.empty());
  EXPECT_EQ(0u, p_Buffer.size());
  EXPECT_EQ(nullptr, p_Buffer.data());
}

class MappedBufferFile : public testing::Test {
protected:
  void SetUp() override {
    std::string s_Template{(std::filesystem::temp_directory_path() / "mapped-buffer-XXXXXX").string()};
    ASSERT_NE(nullptr, mkdtemp(s_Template.data()));
    m_Dir = s_Template;
    m_Path = (m_Dir / "image").string();
  }

  void TearDown() override {
    if (!m_Dir.empty()) {
      std::error_code s_Error;
      std::filesystem::remove_all(m_Dir, s_Error);
      EXPECT_FALSE(s_Error);
    }
  }

  std::filesystem::path m_Dir;
  std::string m_Path;
};

TEST(MappedBuffer, EmptyStorage) {
  MappedBuffer s_Default;
  ExpectEmpty(s_Default);
  std::vector<unsigned char> s_Reserved;
  s_Reserved.reserve(128);
  MappedBuffer s_Empty{std::move(s_Reserved)};
  ExpectEmpty(s_Empty);
  EXPECT_EQ(nullptr, s_Empty.data());
}

TEST(MappedBuffer, VectorMovesPreserveStorage) {
  std::vector<unsigned char> s_Bytes{0, 1, 255};
  const unsigned char *s_Address{s_Bytes.data()};
  MappedBuffer s_First{std::move(s_Bytes)};
  EXPECT_EQ(s_Address, s_First.data());
  MappedBuffer s_Second{std::move(s_First)};
  EXPECT_TRUE(s_First.empty());
  EXPECT_EQ(s_Address, s_Second.data());
  s_Second.data()[1] = 42;
  MappedBuffer s_Third{std::vector<unsigned char>(64)};
  s_Third = std::move(s_Second);
  EXPECT_TRUE(s_Second.empty());
  const MappedBuffer &s_View{s_Third};
  ASSERT_EQ(3u, s_View.size());
  EXPECT_EQ(s_Address, s_View.data());
  EXPECT_EQ(42, s_View.data()[1]);
  s_Third = MappedBuffer{};
  ExpectEmpty(s_Third);
}

TEST_F(MappedBufferFile, RejectsInvalidPathsAndNonRegularFiles) {
  const std::string s_Pipe{(m_Dir / "pipe").string()};
  ASSERT_EQ(0, mkfifo(s_Pipe.c_str(), 0600));
  const std::string s_Empty{(m_Dir / "empty").string()};
  ASSERT_TRUE(std::ofstream(s_Empty).good());
  ASSERT_TRUE(std::ofstream(m_Path).put('A').good());
  const std::vector<std::string> s_Paths{"", m_Path + ".missing", m_Path + '\0' + "suffix", m_Dir.string(), s_Empty, s_Pipe};
  for (const std::string &l_Path : s_Paths) {
    bool s_Ok{true};
    MappedBuffer s_Buffer{l_Path, s_Ok};
    EXPECT_FALSE(s_Ok);
    ExpectEmpty(s_Buffer);
  }
}

TEST_F(MappedBufferFile, WritesStayPrivateAcrossPages) {
  const std::string s_Bytes(65537, 'a');
  ASSERT_TRUE(std::ofstream(m_Path, std::ios::binary).write(s_Bytes.data(), static_cast<std::streamsize>(s_Bytes.size())).good());
  {
    bool s_Ok{false};
    MappedBuffer s_First{m_Path, s_Ok};
    ASSERT_TRUE(s_Ok);
    ASSERT_EQ(s_Bytes.size(), s_First.size());
    s_First.data()[0] = 0;
    s_First.data()[s_First.size() - 1] = 255;
    const MappedBuffer s_Second{m_Path, s_Ok};
    ASSERT_TRUE(s_Ok);
    ASSERT_EQ(s_Bytes.size(), s_Second.size());
    EXPECT_EQ('a', s_Second.data()[0]);
    EXPECT_EQ('a', s_Second.data()[s_Second.size() - 1]);
    EXPECT_EQ(0, s_First.data()[0]);
    EXPECT_EQ(255, s_First.data()[s_First.size() - 1]);
  }
  std::string s_Actual(s_Bytes.size(), '\0');
  ASSERT_TRUE(std::ifstream(m_Path, std::ios::binary).read(s_Actual.data(), static_cast<std::streamsize>(s_Actual.size())).good()); // Flawfinder: ignore - Read length matches the allocated string
  EXPECT_EQ(s_Bytes, s_Actual);
}

TEST_F(MappedBufferFile, MappingsFollowTheFileAcrossReplacement) {
  ASSERT_TRUE(std::ofstream(m_Path).put('A').good());
  bool s_Ok{false};
  MappedBuffer s_Original{m_Path, s_Ok};
  ASSERT_TRUE(s_Ok);
  const std::filesystem::path s_New{m_Dir / "replacement"};
  ASSERT_TRUE(std::ofstream(s_New).put('B').good());
  std::filesystem::rename(s_New, m_Path);
  MappedBuffer s_Replacement{m_Path, s_Ok};
  ASSERT_TRUE(s_Ok);
  ASSERT_TRUE(std::filesystem::remove(m_Path));
  EXPECT_EQ('A', s_Original.data()[0]);
  EXPECT_EQ('B', s_Replacement.data()[0]);
  s_Original = std::move(s_Replacement);
  EXPECT_TRUE(s_Replacement.empty());
  EXPECT_EQ('B', s_Original.data()[0]);
}

TEST_F(MappedBufferFile, TransfersMappingAndSwitchesBackingStorage) {
  ASSERT_TRUE(std::ofstream(m_Path).put('a').good());
  MappedBuffer s_Target{std::vector<unsigned char>(128)};
  const unsigned char *s_Address{nullptr};
  {
    bool s_Ok{false};
    MappedBuffer s_Source{m_Path, s_Ok};
    ASSERT_TRUE(s_Ok);
    s_Address = s_Source.data();
    s_Source.data()[0] = 'b';
    MappedBuffer s_Moved{std::move(s_Source)};
    // cppcheck-suppress accessMoved - The move constructor guarantees an empty, reusable source.
    ExpectEmpty(s_Source);
    s_Target = std::move(s_Moved);
    // cppcheck-suppress accessMoved - Move assignment guarantees an empty, reusable source.
    ExpectEmpty(s_Moved);
  }
  ASSERT_EQ(1u, s_Target.size());
  EXPECT_EQ(s_Address, s_Target.data());
  EXPECT_EQ('b', s_Target.data()[0]);
  MappedBuffer &s_Alias{s_Target};
  s_Target = std::move(s_Alias);
  EXPECT_EQ(s_Address, s_Target.data());
  s_Target = MappedBuffer{std::vector<unsigned char>{5, 6}};
  ASSERT_EQ(2u, s_Target.size());
  EXPECT_EQ(6, s_Target.data()[1]);
  EXPECT_EQ('a', std::ifstream(m_Path).get());
}

} // namespace
