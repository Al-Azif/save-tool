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
#include <filesystem> // std::filesystem::exists, std::filesystem::file_size, std::filesystem::path, std::filesystem::remove_all
#include <fstream>    // std::ofstream, std::ifstream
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
