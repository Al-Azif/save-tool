/*
 * File: save_data_test.cc
 *
 * Summary:
 *     Unit tests for save-data helper functions.
 *
 * Description:
 *     Checks offline save creation, extraction, metadata and error handling.
 */

// Self
#include "save_data.h"

// C
#include <stdlib.h> // mkdtemp

// C++
#include <algorithm>  // std::all_of, std::copy, std::fill
#include <array>      // std::array
#include <cstddef>    // size_t
#include <cstdint>    // int64_t, uint32_t, uint64_t
#include <cstring>    // std::memcmp
#include <filesystem> // std::filesystem::create_directory, std::filesystem::create_symlink, std::filesystem::exists, std::filesystem::is_symlink, std::filesystem::path, std::filesystem::remove, std::filesystem::remove_all, std::filesystem::resize_file, std::filesystem::temp_directory_path
#include <fstream>    // std::ifstream, std::ofstream
#include <ios>        // std::ios::binary
#include <memory>     // std::atomic_load, std::atomic_store, std::shared_ptr
#include <string>     // std::string
#include <utility>    // std::move, std::pair
#include <vector>     // std::vector

// Other libraries
#include <gtest/gtest.h>     // ASSERT_EQ, ASSERT_LT, ASSERT_NE, ASSERT_NO_FATAL_FAILURE, ASSERT_TRUE, EXPECT_EQ, EXPECT_FALSE, EXPECT_NE, EXPECT_TRUE, TEST, TEST_F, testing::Test
#include <nlohmann/json.hpp> // nlohmann::json
#include <openssl/evp.h>     // EVP_sha256
#include <openssl/hmac.h>    // HMAC
#include <openssl/sha.h>     // SHA256_DIGEST_LENGTH

// This Project's
#include "key_store.h"     // key_store::g_KeyStore, key_store::LoadKeyStoreFromBuffer
#include "mapped_buffer.h" // MappedBuffer
#include "pfs.h"           // pfs::PFS_FORMAT_32_SIGNED, pfs::PfsCreateImage, pfs::PfsEstimateImageBlocks, pfs::PfsImageLayout, pfs::PfsInitializeContext, pfs::PfsMakeContext, pfs::PfsReadBlocks
#include "sealed_key.h"    // sealed_key::Decrypt

// Banned
#include "../external/banned/banned.h"

using namespace save_data;

namespace {
using Bytes = std::vector<unsigned char>;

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
  Bytes buf(0x8001, 0);
  auto *data = buf.data() + 1;
  sd_auth_code_info info{};
  bool has{true};
  EXPECT_FALSE(ParseAuthCode(nullptr, 0x8000, &info, has));
  EXPECT_FALSE(ParseAuthCode(data, 0x8000, nullptr, has));
  EXPECT_TRUE(ParseAuthCode(data, 0x8000, &info, has));
  EXPECT_FALSE(has);
  data[0x7FFF] = 1;
  EXPECT_FALSE(ParseAuthCode(data, 0x8000, &info, has));
  data[0x7FFF] = 0;
  const Bytes magic{0x79, 0x2B, 0x1A, 0xC1, 0xBB, 0x9B, 0x9A, 0x45};
  std::copy(magic.begin(), magic.end(), data + 0x7F90);
  for (size_t len{0x7F90}; len < 0x8000; ++len) {
    info.copy_ctr = 42;
    has = true;
    EXPECT_FALSE(ParseAuthCode(data, len, &info, has));
    EXPECT_FALSE(has);
    EXPECT_EQ(info.copy_ctr, 0U);
  }
  data[0x7F98] = 2;
  EXPECT_FALSE(ParseAuthCode(data, 0x8000, &info, has));
  data[0x7F98] = 1;
  data[0x7F9C] = 2;
  EXPECT_FALSE(ParseAuthCode(data, 0x8000, &info, has));
  EXPECT_FALSE(has);
}

TEST(SaveData, KeyDerivationWireOrderAndAliasing) {
  const Bytes key(32, 0x42), seed(16, 0x7B);
  Bytes input(20, 0);
  std::copy(seed.begin(), seed.end(), input.begin() + 4);
  for (unsigned char index : {1, 2}) {
    input.front() = index;
    std::array<unsigned char, 32> expected{};
    unsigned int length{};
    ASSERT_NE(HMAC(EVP_sha256(), key.data(), key.size(), input.data(), input.size(), expected.data(), &length), nullptr);
    ASSERT_EQ(length, 32U);
    Bytes actual{key};
    ASSERT_TRUE(GenerateCryptoKey(actual, seed, index, actual));
    EXPECT_EQ(actual, Bytes(expected.begin(), expected.end()));
    EXPECT_FALSE(GenerateCryptoKey(key, seed, 0, actual));
    EXPECT_TRUE(actual.empty());
  }
}

class SaveImage : public testing::Test {
protected:
  std::filesystem::path dir;
  std::shared_ptr<nlohmann::json> previous{std::atomic_load(&key_store::g_KeyStore)};

  void SetUp() override {
    auto pattern = (std::filesystem::temp_directory_path() / "save-data-XXXXXX").string();
    ASSERT_NE(mkdtemp(pattern.data()), nullptr);
    dir = pattern;
  }

  void TearDown() override {
    std::atomic_store(&key_store::g_KeyStore, previous);
    if (!dir.empty()) {
      std::filesystem::remove_all(dir);
    }
  }

  static bool LoadKeys(const std::string &iv = std::string(32, '0')) {
    // Test-only material, independent of any local key store.
    const std::string key(32, '1'), sign(64, '2');
    const nlohmann::json keys{{"SAVE_DATA", {{"CONTENT_KEY", {key, key, key, key}}, {"CONTENT_IV", iv}, {"HDR_SIG_KEY", sign}, {"HDR_DATA_KEY", key}, {"HDR_DATA_IV", iv}, {"AUTH_CODE_KEY", key}, {"OPEN_PSID_SIG_KEY", key}}}, {"SEALED_KEY", {{"KEY_SIGN_KEY", {sign}}, {"KEY_ENC_KEY", {key}}}}};
    const auto json = keys.dump();
    return key_store::LoadKeyStoreFromBuffer(reinterpret_cast<const unsigned char *>(json.data()), json.size());
  }

  void Build(uint32_t version, encrypt_context &ctx, Bytes &raw, int64_t counter = -1) const {
    const auto input = dir / "input";
    ASSERT_TRUE(std::filesystem::create_directory(input));
    ASSERT_TRUE(std::ofstream(input / "data", std::ios::binary).put('x').good());
    Bytes image;
    pfs::PfsImageLayout layout;
    ASSERT_TRUE(pfs::PfsCreateImage(input.string(), 0x8000, pfs::PFS_FORMAT_32_SIGNED, true, true, version, Bytes(16), 96, image, &layout));
    ASSERT_TRUE(BuildEncryptContextFromParams(MappedBuffer(std::move(image)), version, {}, counter, ctx, raw));
    ASSERT_EQ(ctx.backup_block, layout.backup_block);
    ctx.used_block_count = layout.used_block_count;
    ctx.skip_pack = true;
  }
};

TEST_F(SaveImage, FreshImagePaddingAndBackup) {
  constexpr size_t blockSize{0x8000};
  std::ofstream(dir / "data", std::ios::binary).put('x');
  std::vector<unsigned char> image;
  pfs::PfsImageLayout layout;
  auto build = [&](uint32_t blocks) { return pfs::PfsCreateImage(dir.string(), blockSize, pfs::PFS_FORMAT_32_SIGNED, true, true, 2, std::vector<unsigned char>(16), blocks, image, &layout); };
  for (auto [blocks, expected] : std::vector<std::pair<uint32_t, uint64_t>>{{128, 79}, {200, 115}, {320, 175}, {321, 176}, {322, 176}, {330, 180}, {352, 191}, {688, 359}, {1024, 527}}) {
    ASSERT_TRUE(build(blocks));
    ASSERT_EQ(layout.backup_block, expected);
    EXPECT_TRUE(std::memcmp(image.data(), image.data() + expected * blockSize, blockSize) == 0);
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
  EXPECT_TRUE(std::memcmp(data, data + 63 * blockSize, blockSize) == 0);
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
  EXPECT_TRUE(std::memcmp(image.data(), image.data() + 63 * blockSize, blockSize) == 0);
  ctx.image_data = MappedBuffer(std::move(image));
  ctx.used_block_count = layout.used_block_count;
  ASSERT_TRUE(Encrypt(ctx, dir.string(), (dir / "out").string()));
  data = ctx.image_data.data();
  EXPECT_TRUE(std::memcmp(data, data + 63 * blockSize, blockSize) == 0);
  EXPECT_TRUE(std::all_of(data + 73 * blockSize, data + 96 * blockSize, zero));

  // Inspect the ciphertext through the block reader, then independently
  // recompute the expected digests at fixed wire offsets with OpenSSL.
  auto reader = pfs::PfsMakeContext(ctx.image_data);
  reader.enc_data_key = ctx.enc_data_key;
  reader.enc_tweak_key = ctx.enc_tweak_key;
  ASSERT_TRUE(pfs::PfsInitializeContext(reader));
  ASSERT_TRUE(reader.is_encrypted);
  std::vector<unsigned char> inodeBlock(blockSize), leaf(blockSize), inodePointers(blockSize), payload(blockSize);
  ASSERT_TRUE(pfs::PfsReadBlocks(reader, 2, inodeBlock.data(), 1));
  ASSERT_TRUE(pfs::PfsReadBlocks(reader, 72, leaf.data(), 1));
  ASSERT_TRUE(pfs::PfsReadBlocks(reader, 1, inodePointers.data(), 1));
  auto checkDigest = [&](const std::vector<unsigned char> &plain, const unsigned char *expected) {
    std::array<unsigned char,SHA256_DIGEST_LENGTH> digest{};
    unsigned int length{0};
    ASSERT_NE(HMAC(EVP_sha256(), ctx.sig_hmac_key.data(), static_cast<int>(ctx.sig_hmac_key.size()), plain.data(), plain.size(), digest.data(), &length), nullptr);
    ASSERT_EQ(length, SHA256_DIGEST_LENGTH);
    EXPECT_TRUE(std::memcmp(digest.data(),expected,digest.size())==0); };
  constexpr size_t direct{6 * 712 + 0x64};
  ASSERT_TRUE(pfs::PfsReadBlocks(reader, 31, payload.data(), 1));
  EXPECT_TRUE(std::all_of(payload.begin(), payload.end(), [](unsigned char b) { return b == 1; }));
  checkDigest(payload, inodeBlock.data() + direct);
  ASSERT_TRUE(pfs::PfsReadBlocks(reader, 64, payload.data(), 1));
  EXPECT_TRUE(std::all_of(payload.begin(), payload.end(), [](unsigned char b) { return b == 33; }));
  checkDigest(payload, leaf.data() + 20 * 36);
  checkDigest(leaf, inodeBlock.data() + direct + 12 * 36);
  checkDigest(inodeBlock, data + 0xb8);
  checkDigest(inodePointers, data + 0x298);
  ASSERT_TRUE(pfs::PfsReadBlocks(reader, 14, payload.data(), 1));
  checkDigest(payload, inodePointers.data());

  // A full allocation needs an extra block, including in the SFO estimate.
  std::filesystem::remove(dir / "out");
  std::filesystem::resize_file(dir / "data", 64 * blockSize);
  EXPECT_EQ(pfs::PfsEstimateImageBlocks(dir.string(), blockSize, pfs::PFS_FORMAT_32_SIGNED), 97u);
  ASSERT_TRUE(build(96));
  EXPECT_EQ(image.size(), 97 * blockSize);
  EXPECT_EQ(layout.backup_block, 64u);
  EXPECT_EQ(layout.used_block_count, 97u);
}

TEST_F(SaveImage, LegacyHeaderAndSealedKeyRoundTrip) {
  ASSERT_TRUE(LoadKeys());
  encrypt_context ctx{};
  Bytes raw, sealed, recovered;
  ASSERT_NO_FATAL_FAILURE(Build(2, ctx, raw));
  ASSERT_TRUE(CreateSealedKey(raw, 0, sealed));
  ASSERT_EQ(sealed.size(), 96U);
  ASSERT_TRUE(sealed_key::Decrypt(sealed.data(), sealed.size(), recovered));
  ASSERT_EQ(raw, recovered);
  const auto path = (dir / "save").string();
  ASSERT_TRUE(Encrypt(ctx, "", path));
  const auto *data = ctx.image_data.data();
  // Compute over the literal wire size and offsets, without production helpers.
  Bytes header(data, data + 0x5A0);
  std::fill(header.begin() + 0x380, header.end(), 0);
  std::array<unsigned char, 32> digest{};
  unsigned int length{};
  ASSERT_NE(HMAC(EVP_sha256(), ctx.sig_hmac_key.data(), ctx.sig_hmac_key.size(), header.data(), header.size(), digest.data(), &length), nullptr);
  ASSERT_EQ(length, 32U);
  EXPECT_TRUE(std::memcmp(digest.data(), data + 0x380, digest.size()) == 0);
  EXPECT_TRUE(std::all_of(data + 0x3A0, data + 0x5A0, [](unsigned char b) { return b == 0; }));
  bool ok{};
  MappedBuffer mapped(path, ok);
  ASSERT_TRUE(ok);
  mapped.data()[0x380] ^= 1;
  EXPECT_FALSE(Decrypt(std::move(mapped), raw, (dir / "bad").string()));
  EXPECT_FALSE(std::filesystem::exists(dir / "bad"));
  MappedBuffer blocked(path, ok);
  ASSERT_TRUE(ok);
  EXPECT_FALSE(Decrypt(std::move(blocked), recovered, path));
  ASSERT_TRUE(Decrypt(std::move(ctx.image_data), recovered, (dir / "out").string()));
  EXPECT_EQ(std::ifstream(dir / "out" / "data", std::ios::binary).get(), 'x');
}

TEST_F(SaveImage, ModernMetadataAndCounterPreservation) {
  ASSERT_TRUE(LoadKeys());
  encrypt_context ctx{};
  Bytes raw;
  ASSERT_NO_FATAL_FAILURE(Build(3, ctx, raw));
  ctx.open_psid.assign(16, 7);
  const auto path = (dir / "save").string();
  ASSERT_TRUE(Encrypt(ctx, "", path));
  sd_auth_code_info auth{};
  bool present{};
  ASSERT_TRUE(ParseAuthCode(ctx.image_data.data(), ctx.image_data.size(), &auth, present));
  ASSERT_TRUE(present);
  EXPECT_EQ(auth.copy_ctr, 0U);
  const Bytes firstHash(auth.pfs_hdr_hash1, auth.pfs_hdr_hash1 + 32);
  std::array<unsigned char, 32> signature{};
  unsigned int length{};
  ASSERT_NE(HMAC(EVP_sha256(), ctx.hdr_sig_key.data(), ctx.hdr_sig_key.size(), ctx.image_data.data(), 0x580, signature.data(), &length), nullptr);
  ASSERT_EQ(length, signature.size());
  EXPECT_EQ(std::memcmp(signature.data(), ctx.image_data.data() + 0x580, signature.size()), 0);
  bool match{};
  ASSERT_TRUE(VerifyOpenPsidDigest(ctx.image_data.data(), ctx.image_data.size(), ctx.open_psid, &match));
  EXPECT_TRUE(match);
  ASSERT_TRUE(VerifyOpenPsidDigest(ctx.image_data.data(), ctx.image_data.size(), Bytes(16, 8), &match));
  EXPECT_FALSE(match);
  ASSERT_TRUE(std::memcmp(ctx.image_data.data(), ctx.image_data.data() + 63 * 0x8000, 0x8000) == 0);

  // Repack a mapped save at the same path, retaining the original backup.
  bool ok{};
  ctx.image_data = MappedBuffer(path, ok);
  ASSERT_TRUE(ok);
  ctx.backup_block = 0;
  ctx.used_block_count = 0;
  ctx.copy_ctr = 9;
  ASSERT_TRUE(Encrypt(ctx, "", path));
  ctx.copy_ctr = -1;
  ctx.skip_pack = false;
  ASSERT_TRUE(std::ofstream(dir / "input" / "data", std::ios::binary).put('y').good());
  ASSERT_TRUE(Encrypt(ctx, (dir / "input").string(), path));
  MappedBuffer saved(path, ok);
  ASSERT_TRUE(ok);
  ASSERT_TRUE(ParseAuthCode(saved.data(), saved.size(), &auth, present));
  ASSERT_TRUE(present);
  EXPECT_EQ(auth.copy_ctr, 9U);
  EXPECT_NE(std::memcmp(firstHash.data(), auth.pfs_hdr_hash1, firstHash.size()), 0);
  EXPECT_TRUE(std::memcmp(auth.pfs_hdr_hash1, saved.data() + 0x380, 32) == 0);
  EXPECT_TRUE(std::memcmp(auth.pfs_hdr_hash2, saved.data() + 0x380, 32) == 0);
  ASSERT_TRUE(Decrypt(std::move(saved), raw, (dir / "out").string(), ctx.open_psid));
  EXPECT_EQ(std::ifstream(dir / "out" / "data", std::ios::binary).get(), 'y');
}

TEST_F(SaveImage, RejectsDamagedMetadataBeforeExtraction) {
  ASSERT_TRUE(LoadKeys());
  encrypt_context ctx{};
  Bytes raw;
  ASSERT_NO_FATAL_FAILURE(Build(3, ctx, raw, 42));
  const auto path = (dir / "save").string();
  ASSERT_TRUE(Encrypt(ctx, "", path));
  for (size_t offset : {0x38, 0x3A0, 0x580, 0x7F90, 0x7F98}) {
    bool ok{};
    MappedBuffer input(path, ok);
    ASSERT_TRUE(ok);
    input.data()[offset] ^= 0x80;
    EXPECT_FALSE(Decrypt(std::move(input), raw, (dir / "out").string())) << offset;
    EXPECT_FALSE(std::filesystem::exists(dir / "out"));
  }
}

TEST_F(SaveImage, RejectsBadContextBeforeMutation) {
  ASSERT_TRUE(LoadKeys());
  encrypt_context ctx{};
  Bytes raw;
  ASSERT_NO_FATAL_FAILURE(Build(3, ctx, raw));
  const Bytes original(ctx.image_data.data(), ctx.image_data.data() + ctx.image_data.size());
  const auto path = (dir / "save").string();
  ASSERT_TRUE(std::ofstream(path, std::ios::binary).put('a').good());
  ctx.hdr_sig_key.clear();
  EXPECT_FALSE(Encrypt(ctx, "", path));
  ctx.hdr_sig_key.assign(32, 2);
  ctx.backup_block = 96;
  EXPECT_FALSE(Encrypt(ctx, "", path));
  ctx.backup_block = 63;
  ctx.used_block_count = 97;
  EXPECT_FALSE(Encrypt(ctx, "", path));
  ctx.used_block_count = 0;
  ctx.sd_key_ver = 2;
  EXPECT_FALSE(Encrypt(ctx, "", path));
  ctx.sd_key_ver = 3;
  ASSERT_TRUE(LoadKeys("00"));
  EXPECT_FALSE(Encrypt(ctx, "", path));
  EXPECT_TRUE(std::memcmp(original.data(), ctx.image_data.data(), original.size()) == 0);
  EXPECT_EQ(std::ifstream(path, std::ios::binary).get(), 'a');
}

TEST_F(SaveImage, FailedBuildPreservesInputsAndOutputs) {
  ASSERT_TRUE(LoadKeys());
  encrypt_context ctx{};
  Bytes raw;
  ASSERT_NO_FATAL_FAILURE(Build(3, ctx, raw));
  const Bytes before{raw};
  auto image = std::move(ctx.image_data);
  const auto size = image.size();
  const auto attempt = [&](uint32_t version, const Bytes &psid, int64_t counter) { return BuildEncryptContextFromParams(std::move(image), version, psid, counter, ctx, raw); };
  EXPECT_FALSE(attempt(2, {}, 0));
  EXPECT_FALSE(attempt(3, Bytes(1), 0));
  EXPECT_FALSE(attempt(3, {}, -2));
  ASSERT_TRUE(LoadKeys("00"));
  EXPECT_FALSE(attempt(3, {}, 0));
  EXPECT_EQ(image.size(), size);
  EXPECT_EQ(raw, before);
  EXPECT_TRUE(ctx.image_data.empty());
  bool match{true};
  EXPECT_FALSE(VerifyOpenPsidDigest(nullptr, size, {}, &match));
  EXPECT_FALSE(match);
}

TEST_F(SaveImage, RefusesSymlinkOutput) {
  ASSERT_TRUE(LoadKeys());
  encrypt_context ctx{};
  Bytes raw;
  ASSERT_NO_FATAL_FAILURE(Build(2, ctx, raw));
  const auto link = dir / "link";
  std::filesystem::create_symlink(dir / "input" / "data", link);
  EXPECT_FALSE(Encrypt(ctx, "", link.string()));
  EXPECT_TRUE(std::filesystem::is_symlink(link));
  EXPECT_EQ(std::ifstream(dir / "input" / "data", std::ios::binary).get(), 'x');
}

} // namespace
