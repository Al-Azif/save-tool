// This is an open source non-commercial project. Dear PVS-Studio, please check it.
// PVS-Studio Static Code Analyzer for C, C++, C#, and Java: https://pvs-studio.com

/*
 * File: save_data_test.cc
 *
 * Summary:
 *     Unit tests for save-data helper functions.
 *
 * Description:
 *     Covers GenerateCryptoKey, GenerateEncryptionKey, GenerateSigningKey, and ParseAuthCode.
 */

// Self
#include "save_data.h"

// C

// C++
#include <algorithm>
#include <filesystem> // std::filesystem::exists, std::filesystem::file_size, std::filesystem::path, std::filesystem::remove_all
#include <fstream>    // std::ofstream, std::ifstream
#include <utility>
#include <vector>     // std::vector

// Other libraries
#include <gtest/gtest.h> // testing::Test, EXPECT_*
#include <openssl/sha.h> // SHA256_DIGEST_LENGTH

// This Project's

// Banned
#include "../external/banned/banned.h"

using namespace save_data;

// ============================================================================
// Key generation
// ============================================================================

// @brief Verify @c GenerateCryptoKey produces a SHA-256-length output for
//        valid inputs and rejects wrong key/seed sizes and invalid type IDs.
TEST(SaveData, GenerateCryptoKey) {
  std::vector<unsigned char> key(0x20, 0x42);
  std::vector<unsigned char> seed(0x10, 0x01);
  std::vector<unsigned char> out;
  EXPECT_TRUE(GenerateCryptoKey(key, seed, 1, out));
  EXPECT_EQ(out.size(), SHA256_DIGEST_LENGTH); // Implementation uses HmacSha256
  EXPECT_FALSE(GenerateCryptoKey({0x01}, seed, 1, out));
  EXPECT_FALSE(GenerateCryptoKey(key, {0x01}, 1, out));
  EXPECT_FALSE(GenerateCryptoKey(key, seed, 3, out));
}

// ============================================================================
// Auth-code parsing
// ============================================================================

// @brief An empty buffer should be rejected by @c ParseAuthCode.
TEST(SaveData, ParseAuthCodeInvalid) {
  std::vector<unsigned char> empty;
  sd_auth_code_info info;
  bool has;
  EXPECT_FALSE(ParseAuthCode(empty.data(), empty.size(), &info, has));
}

// ============================================================================
// Convenience key wrappers
// ============================================================================

// @brief @c GenerateEncryptionKey and @c GenerateSigningKey should each
//        produce a full SHA-256 digest (32 bytes).
TEST(SaveData, GenerateOtherKeys) {
  std::vector<unsigned char> key(0x20, 0x42);
  std::vector<unsigned char> seed(0x10, 0x01);
  std::vector<unsigned char> out1, out2;
  EXPECT_TRUE(GenerateEncryptionKey(key, seed, out1));
  EXPECT_TRUE(GenerateSigningKey(key, seed, out2));
  EXPECT_EQ(out1.size(), SHA256_DIGEST_LENGTH);
  EXPECT_EQ(out2.size(), SHA256_DIGEST_LENGTH);
}

// ============================================================================
// Auth-code magic & version
// ============================================================================

// @brief Ensure @c ParseAuthCode handles zero-magic (no auth code present in
//        sd_key_ver <= 2 saves) as a non-error, and rejects non-zero wrong
//        magic or unsupported versions.
TEST(SaveData, ParseAuthCodeMagicAndVersion) {
  std::vector<unsigned char> buf(SD_AUTH_CODE_OFFSET + sizeof(save_data::sd_auth_code_info), 0);
  save_data::sd_auth_code_info info;
  bool has;

  // Zero magic: legitimate "no auth code" (sd_key_ver <= 2).
  // Should return true with has == false.
  EXPECT_TRUE(ParseAuthCode(buf.data(), buf.size(), &info, has));
  EXPECT_FALSE(has);

  // Non-zero wrong magic should fail.
  save_data::sd_auth_code *auth{reinterpret_cast<save_data::sd_auth_code *>(buf.data() + SD_AUTH_CODE_OFFSET)};
  auth->magic = 0xDEADBEEFCAFEBABE;
  EXPECT_FALSE(ParseAuthCode(buf.data(), buf.size(), &info, has));

  // Set correct magic but bad version
  uint64_t magic{__builtin_bswap64(0x792B1AC1BB9B9A45)};
  auth->magic = magic;
  auth->version_major = 2;
  auth->version_minor = 0;
  EXPECT_FALSE(ParseAuthCode(buf.data(), buf.size(), &info, has));
}

TEST(SaveData, FreshImagePaddingAndBackup) {
  constexpr size_t blockSize{0x8000};
  const auto dir = std::filesystem::temp_directory_path() / "save-tool-padding-test";
  ASSERT_TRUE(std::filesystem::create_directory(dir));
  struct Cleanup {
    std::filesystem::path path;
    ~Cleanup() { std::filesystem::remove_all(path); }
  } cleanup{dir};

  std::ofstream(dir / "data", std::ios::binary).put('x');
  std::vector<unsigned char> image;
  pfs::PfsImageLayout layout;
  auto build = [&](uint32_t blocks) {
    return pfs::PfsCreateImage(dir.string(), blockSize, pfs::PFS_FORMAT_32_SIGNED, true, true, 2, std::vector<unsigned char>(16), blocks, image, &layout);
  };
  for (auto [blocks, expected] : std::vector<std::pair<uint32_t, uint64_t>>{{128, 79}, {200, 115}, {320, 175}, {321, 176}, {322, 176}, {330, 180}, {352, 191}, {688, 359}, {1024, 527}}) {
    ASSERT_TRUE(build(blocks));
    ASSERT_EQ(layout.backup_block, expected);
    EXPECT_TRUE(std::equal(image.begin(), image.begin() + blockSize, image.begin() + expected * blockSize));
    EXPECT_NE(image[25 * blockSize + expected / 8] & (0x80 >> (expected % 8)), 0);
  }
  ASSERT_TRUE(build(96));
  ASSERT_EQ(layout.backup_block, 63u);
  ASSERT_LT(layout.used_block_count, 63u);
  // Block 25 holds blk_bitmap immediately after the 23 inode blocks.
  EXPECT_EQ(image[25 * blockSize + 7], 1u);
  encrypt_context ctx{};
  ctx.image_data = MappedBuffer(std::move(image));
  ctx.format = pfs::PFS_FORMAT_32_SIGNED;
  ctx.basic_block_size = blockSize;
  ctx.is_signed = ctx.is_encrypted = true;
  ctx.sd_key_ver = 2;
  ctx.enc_data_key.assign(16, 1);
  ctx.enc_tweak_key.assign(16, 2);
  ctx.sig_hmac_key.assign(32, 3);
  ctx.used_block_count = layout.used_block_count;
  ctx.backup_block = layout.backup_block;
  ASSERT_TRUE(Encrypt(ctx, dir.string(), (dir / "out").string()));
  const auto *data = ctx.image_data.data();
  EXPECT_TRUE(std::equal(data, data + blockSize, data + 63 * blockSize));
  auto zero = [](unsigned char b) { return b == 0; };
  EXPECT_FALSE(std::all_of(data + (layout.used_block_count - 1) * blockSize, data + layout.used_block_count * blockSize, zero));
  EXPECT_TRUE(std::all_of(data + layout.used_block_count * blockSize, data + 63 * blockSize, zero));
  EXPECT_TRUE(std::all_of(data + 64 * blockSize, data + 96 * blockSize, zero));

  // A file spanning block 63 must keep its data allocation.
  std::filesystem::remove(dir / "out");
  {
    std::ofstream file(dir / "data", std::ios::binary);
    for (int i{1}; i <= 40; ++i) {
      file << std::string(blockSize, static_cast<char>(i));
    }
  }
  ASSERT_TRUE(build(96));
  ASSERT_EQ(layout.used_block_count, 73u);
  ASSERT_EQ(layout.backup_block, 63u);
  EXPECT_EQ(image[62 * blockSize], 32);
  EXPECT_EQ(image[64 * blockSize], 33);
  EXPECT_EQ(image[71 * blockSize], 40);
  EXPECT_TRUE(std::equal(image.begin(), image.begin() + blockSize, image.begin() + 63 * blockSize));
  ctx.image_data = MappedBuffer(std::move(image));
  ctx.used_block_count = layout.used_block_count;
  ASSERT_TRUE(Encrypt(ctx, dir.string(), (dir / "out").string()));
  data = ctx.image_data.data();
  EXPECT_TRUE(std::equal(data, data + blockSize, data + 63 * blockSize));
  EXPECT_TRUE(std::all_of(data + 73 * blockSize, data + 96 * blockSize, zero));

  // A full allocation needs an extra block, including in the SFO estimate.
  std::filesystem::remove(dir / "out");
  std::filesystem::resize_file(dir / "data", 64 * blockSize);
  EXPECT_EQ(pfs::PfsEstimateImageBlocks(dir.string(), blockSize, pfs::PFS_FORMAT_32_SIGNED), 97u);
  ASSERT_TRUE(build(96));
  EXPECT_EQ(image.size(), 97 * blockSize);
  EXPECT_EQ(layout.backup_block, 64u);
  EXPECT_EQ(layout.used_block_count, 97u);
}
