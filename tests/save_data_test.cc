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
#include <cstring>    // std::memcmp, std::memmove
#include <filesystem> // std::filesystem::create_directories, std::filesystem::create_directory, std::filesystem::create_symlink, std::filesystem::exists, std::filesystem::file_size, std::filesystem::is_directory, std::filesystem::is_symlink, std::filesystem::path, std::filesystem::recursive_directory_iterator, std::filesystem::remove, std::filesystem::remove_all, std::filesystem::resize_file, std::filesystem::temp_directory_path
#include <fstream>    // std::ifstream, std::ofstream
#include <ios>        // std::ios::binary, std::streamsize
#include <memory>     // std::atomic_load, std::atomic_store, std::shared_ptr
#include <string>     // std::string
#include <utility>    // std::move, std::pair
#include <vector>     // std::vector

// Other libraries
#include <gtest/gtest.h>     // ASSERT_EQ, ASSERT_LT, ASSERT_NE, ASSERT_NO_FATAL_FAILURE, ASSERT_TRUE, EXPECT_EQ, EXPECT_FALSE, EXPECT_NE, EXPECT_TRUE, TEST, TEST_F, testing::Test
#include "nlohmann/json.hpp" // nlohmann::json
#include <openssl/evp.h>     // EVP_sha256
#include <openssl/hmac.h>    // HMAC
#include <openssl/sha.h>     // SHA256_DIGEST_LENGTH

// This Project's
#include "common.h"        // ExtractZipMemoryToDir, PackDirToZipMemory, WriteFile
#include "key_store.h"     // key_store::g_KeyStore, key_store::LoadKeyStoreFromBuffer
#include "mapped_buffer.h" // MappedBuffer
#include "pfs.h"           // pfs::pfs_dinode, pfs::PFS_FORMAT_32_SIGNED, pfs::pfs_sblock32, pfs::PfsCreateImage, pfs::PfsEstimateImageBlocks, pfs::PfsGetDinode, pfs::PfsImageLayout, pfs::PfsInitializeContext, pfs::PfsMakeContext, pfs::PfsReadBlocks
#include "sealed_key.h"    // sealed_key::Decrypt
#include "sfo.h"           // sfo::AddData, sfo::BuildData, sfo::GetValue, sfo::Read, sfo::SfoData, sfo::Write

// Banned
#include "../external/banned/banned.h"

namespace {
using Bytes = std::vector<unsigned char>;

// ============================================================================
// Key generation
// ============================================================================

// @brief Verify @c save_data::GenerateCryptoKey produces a SHA-256-length output for
//        valid inputs and rejects wrong key/seed sizes and invalid type IDs.
TEST(SaveData, GenerateCryptoKey) {
  std::vector<unsigned char> key(0x20, 0x42);
  std::vector<unsigned char> seed(0x10, 0x01);
  std::vector<unsigned char> out;
  EXPECT_TRUE(save_data::GenerateCryptoKey(key, seed, 1, out));
  EXPECT_EQ(out.size(), SHA256_DIGEST_LENGTH); // Implementation uses HmacSha256
  EXPECT_FALSE(save_data::GenerateCryptoKey({0x01}, seed, 1, out));
  EXPECT_FALSE(save_data::GenerateCryptoKey(key, {0x01}, 1, out));
  EXPECT_FALSE(save_data::GenerateCryptoKey(key, seed, 3, out));
}

// ============================================================================
// Auth-code parsing
// ============================================================================

// @brief An empty buffer should be rejected by @c save_data::ParseAuthCode.
TEST(SaveData, ParseAuthCodeInvalid) {
  std::vector<unsigned char> empty;
  save_data::sd_auth_code_info info;
  bool has;
  EXPECT_FALSE(save_data::ParseAuthCode(empty.data(), empty.size(), &info, has));
}

// ============================================================================
// Convenience key wrappers
// ============================================================================

// @brief @c save_data::GenerateEncryptionKey and @c save_data::GenerateSigningKey should each
//        produce a full SHA-256 digest (32 bytes).
TEST(SaveData, GenerateOtherKeys) {
  std::vector<unsigned char> key(0x20, 0x42);
  std::vector<unsigned char> seed(0x10, 0x01);
  std::vector<unsigned char> out1, out2;
  EXPECT_TRUE(save_data::GenerateEncryptionKey(key, seed, out1));
  EXPECT_TRUE(save_data::GenerateSigningKey(key, seed, out2));
  EXPECT_EQ(out1.size(), SHA256_DIGEST_LENGTH);
  EXPECT_EQ(out2.size(), SHA256_DIGEST_LENGTH);
}

// ============================================================================
// Auth-code magic & version
// ============================================================================

// @brief Ensure @c save_data::ParseAuthCode handles zero-magic (no auth code present in
//        sd_key_ver <= 2 saves) as a non-error, and rejects non-zero wrong
//        magic or unsupported versions.
TEST(SaveData, ParseAuthCodeMagicAndVersion) {
  Bytes buf(0x8001, 0);
  auto *data = buf.data() + 1;
  save_data::sd_auth_code_info info{};
  bool has{true};
  EXPECT_FALSE(save_data::ParseAuthCode(nullptr, 0x8000, &info, has));
  EXPECT_FALSE(save_data::ParseAuthCode(data, 0x8000, nullptr, has));
  EXPECT_TRUE(save_data::ParseAuthCode(data, 0x8000, &info, has));
  EXPECT_FALSE(has);
  data[0x7FFF] = 1;
  EXPECT_FALSE(save_data::ParseAuthCode(data, 0x8000, &info, has));
  data[0x7FFF] = 0;
  const Bytes magic{0x79, 0x2B, 0x1A, 0xC1, 0xBB, 0x9B, 0x9A, 0x45};
  std::copy(magic.begin(), magic.end(), data + 0x7F90);
  for (size_t len{0x7F90}; len < 0x8000; ++len) {
    info.copy_ctr = 42;
    has = true;
    EXPECT_FALSE(save_data::ParseAuthCode(data, len, &info, has));
    EXPECT_FALSE(has);
    EXPECT_EQ(info.copy_ctr, 0U);
  }
  data[0x7F98] = 2;
  EXPECT_FALSE(save_data::ParseAuthCode(data, 0x8000, &info, has));
  data[0x7F98] = 1;
  data[0x7F9C] = 2;
  EXPECT_FALSE(save_data::ParseAuthCode(data, 0x8000, &info, has));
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
    ASSERT_TRUE(save_data::GenerateCryptoKey(actual, seed, index, actual));
    EXPECT_EQ(actual, Bytes(expected.begin(), expected.end()));
    EXPECT_FALSE(save_data::GenerateCryptoKey(key, seed, 0, actual));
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
    const auto json = nlohmann::json{{"PS4", keys}}.dump();
    return key_store::LoadKeyStoreFromBuffer(reinterpret_cast<const unsigned char *>(json.data()), json.size());
  }

  void Build(uint32_t version, save_data::encrypt_context &ctx, Bytes &raw, int64_t counter = -1) const {
    const auto input = dir / "input";
    ASSERT_TRUE(std::filesystem::create_directory(input));
    ASSERT_TRUE(std::ofstream(input / "data", std::ios::binary).put('x').good());
    Bytes image;
    pfs::PfsImageLayout layout;
    ASSERT_TRUE(pfs::PfsCreateImage(input.string(), 0x8000, pfs::PFS_FORMAT_32_SIGNED, true, true, version, Bytes(16), 96, image, &layout));
    ASSERT_TRUE(save_data::BuildEncryptContextFromParams(MappedBuffer(std::move(image)), version, {}, counter, ctx, raw));
    ASSERT_EQ(ctx.backup_block, layout.backup_block);
    ctx.used_block_count = layout.used_block_count;
    ctx.skip_pack = true;
  }

  static void CheckDigest(const save_data::encrypt_context &ctx, const Bytes &plain, const unsigned char *expected) {
    std::array<unsigned char, SHA256_DIGEST_LENGTH> digest{};
    unsigned int length{};
    ASSERT_NE(HMAC(EVP_sha256(), ctx.sig_hmac_key.data(), static_cast<int>(ctx.sig_hmac_key.size()), plain.data(), plain.size(), digest.data(), &length), nullptr);
    ASSERT_EQ(length, digest.size());
    EXPECT_EQ(std::memcmp(digest.data(), expected, digest.size()), 0);
  }

  // Persist both artifacts so each extraction exercises the sealed key and a
  // fresh mapping, independent of the plaintext image used during creation.
  void CreateSave(uint32_t version, save_data::encrypt_context &ctx) const {
    const auto input = dir / "input";
    Bytes image, raw, sealed;
    pfs::PfsImageLayout layout;
    ASSERT_TRUE(pfs::PfsCreateImage(input.string(), 0x8000, pfs::PFS_FORMAT_32_SIGNED, true, true, version, Bytes(16, 0x42), 97, image, &layout));
    ASSERT_EQ(layout.backup_block, 64U);
    ASSERT_TRUE(save_data::BuildEncryptContextFromParams(MappedBuffer(std::move(image)), version, version > 2 ? Bytes(16, 3) : Bytes{}, 7, ctx, raw));
    ASSERT_TRUE(save_data::CreateSealedKey(raw, 0, sealed));
    ASSERT_TRUE(WriteFile(sealed.data(), sealed.size(), dir / "sealed"));
    ctx.used_block_count = layout.used_block_count;
    ctx.skip_pack = true;
    ASSERT_TRUE(save_data::Encrypt(ctx, "", (dir / "save").string()));
    // Keep only the pre-derived repack parameters. Reopen the image on disk.
    ctx.image_data = MappedBuffer{};
    ctx.used_block_count = ctx.backup_block = 0;
    ctx.skip_pack = false;
    ctx.copy_ctr = -1;
    ctx.open_psid.clear();
  }

  void ExtractSave(const std::filesystem::path &output) const {
    bool ok{};
    MappedBuffer sealed((dir / "sealed").string(), ok);
    ASSERT_TRUE(ok);
    Bytes key;
    ASSERT_TRUE(sealed_key::Decrypt(sealed.data(), sealed.size(), key));
    MappedBuffer save((dir / "save").string(), ok);
    ASSERT_TRUE(ok);
    ASSERT_EQ(save.size(), 97U * 0x8000);
    EXPECT_EQ(std::memcmp(save.data(), save.data() + 64 * 0x8000, 0x8000), 0);
    ASSERT_TRUE(save_data::Decrypt(std::move(save), key, output.string()));
  }

  void Repack(save_data::encrypt_context &ctx, const std::filesystem::path &input, bool success = true) const {
    const auto path = (dir / "save").string();
    bool ok{};
    ctx.image_data = MappedBuffer(path, ok);
    ASSERT_TRUE(ok);
    ASSERT_EQ(save_data::Encrypt(ctx, input.string(), path), success);
    ctx.image_data = MappedBuffer{};
  }

  static void CheckTree(const std::filesystem::path &expected, const std::filesystem::path &actual) {
    size_t expectedCount{0};
    for (const auto &entry : std::filesystem::recursive_directory_iterator(expected)) {
      ++expectedCount;
      const auto path = actual / entry.path().lexically_relative(expected);
      if (entry.is_directory()) {
        EXPECT_TRUE(std::filesystem::is_directory(path)) << path;
        continue;
      }
      ASSERT_TRUE(std::filesystem::exists(path)) << path;
      ASSERT_EQ(entry.file_size(), std::filesystem::file_size(path)) << path;
      if (entry.file_size()) {
        bool ok{};
        MappedBuffer source(entry.path().string(), ok);
        ASSERT_TRUE(ok);
        MappedBuffer result(path.string(), ok);
        ASSERT_TRUE(ok);
        EXPECT_EQ(std::memcmp(source.data(), result.data(), source.size()), 0) << path;
      }
    }
    size_t actualCount{0};
    for (const auto &entry : std::filesystem::recursive_directory_iterator(actual)) {
      EXPECT_TRUE(entry.is_directory() || entry.is_regular_file());
      ++actualCount;
    }
    EXPECT_EQ(actualCount, expectedCount);
  }

  void RoundTrip(uint32_t version) const {
    ASSERT_TRUE(LoadKeys());
    const auto input = dir / "input";
    const auto unpacked = dir / "unpacked";
    const auto edited = dir / "edited";
    const auto param = std::filesystem::path("sce_sys") / "param.sfo";
    ASSERT_TRUE(std::filesystem::create_directories(input / "slots" / "empty-dir"));
    const Bytes binary{0, 255, 0, 1, 5, 9, 0, 0};
    ASSERT_TRUE(WriteFile(binary.data(), binary.size(), input / "slots" / "keep"));
    ASSERT_TRUE(WriteFile(nullptr, 0, input / "empty"));
    Bytes payload(40 * 0x8000 - 3);
    for (size_t i{0}; i < payload.size(); ++i) {
      payload[i] = static_cast<unsigned char>((i + i / 0x8000) % 251);
    }
    ASSERT_TRUE(WriteFile(payload.data(), payload.size(), input / "slots" / "progress"));
    ASSERT_TRUE(std::filesystem::create_directory(input / "sce_sys"));
    ASSERT_TRUE(sfo::Write({sfo::BuildData("TITLE", "utf-8", 4, 32, {'O', 'l', 'd', 0}), sfo::BuildData("ACCOUNT_ID", "special", 8, 8, binary)}, (input / param).string()));

    save_data::encrypt_context ctx{};
    ASSERT_NO_FATAL_FAILURE(CreateSave(version, ctx));
    ASSERT_NO_FATAL_FAILURE(ExtractSave(unpacked));
    ASSERT_NO_FATAL_FAILURE(CheckTree(input, unpacked));

    Bytes zip;
    ASSERT_TRUE(PackDirToZipMemory(unpacked.string(), zip));
    ASSERT_TRUE(ExtractZipMemoryToDir(zip.data(), zip.size(), edited));
    ASSERT_NO_FATAL_FAILURE(CheckTree(unpacked, edited));
    std::vector<sfo::SfoData> fields;
    {
      bool ok{};
      MappedBuffer data((edited / param).string(), ok);
      ASSERT_TRUE(ok);
      ASSERT_TRUE(sfo::Read(data.data(), data.size(), fields));
    }
    const Bytes title{'N', 'e', 'w', 0};
    fields = sfo::AddData(sfo::BuildData("TITLE", "utf-8", 4, 32, title), fields);
    ASSERT_EQ(sfo::GetValue("TITLE", fields), title);
    ASSERT_EQ(sfo::GetValue("ACCOUNT_ID", fields), binary);
    ASSERT_TRUE(sfo::Write(fields, (edited / param).string()));
    ASSERT_TRUE(WriteFile(binary.data(), binary.size(), edited / "empty"));
    payload.front() ^= 0xFF;
    payload.back() ^= 0xFF;
    ASSERT_TRUE(WriteFile(payload.data(), payload.size(), edited / "slots" / "progress"));
    ASSERT_NO_FATAL_FAILURE(Repack(ctx, edited));
    ASSERT_NO_FATAL_FAILURE(ExtractSave(dir / "final"));
    ASSERT_NO_FATAL_FAILURE(CheckTree(edited, dir / "final"));

    bool ok{};
    MappedBuffer saved((dir / "save").string(), ok);
    ASSERT_TRUE(ok);
    save_data::sd_auth_code_info info{};
    bool present{};
    ASSERT_TRUE(save_data::ParseAuthCode(saved.data(), saved.size(), &info, present));
    ASSERT_EQ(present, version > 2);
    if (present) {
      EXPECT_EQ(info.copy_ctr, 7U);
      bool match{};
      ASSERT_TRUE(save_data::VerifyOpenPsidDigest(saved.data(), saved.size(), Bytes(16, 3), &match));
      EXPECT_TRUE(match);
    }
  }
};

TEST_F(SaveImage, LegacySaveWorkflow) {
  ASSERT_NO_FATAL_FAILURE(RoundTrip(2));
}

TEST_F(SaveImage, ModernSaveWorkflow) {
  ASSERT_NO_FATAL_FAILURE(RoundTrip(3));
}

TEST_F(SaveImage, PartialRepackPreservesOmittedFilesAndRejectsMismatchedKey) {
  ASSERT_TRUE(LoadKeys());
  const auto input = dir / "input";
  const auto patch = dir / "patch";
  const Bytes original{0, 1, 2};
  const Bytes replacement{9, 0, 8, 0};
  ASSERT_TRUE(WriteFile(original.data(), original.size(), input / "slot" / "data"));
  ASSERT_TRUE(WriteFile(original.data(), original.size(), input / "keep"));
  save_data::encrypt_context ctx{};
  ASSERT_NO_FATAL_FAILURE(CreateSave(2, ctx));

  bool ok{};
  MappedBuffer firstKey((dir / "sealed").string(), ok);
  ASSERT_TRUE(ok);
  Bytes wrongKey;
  ASSERT_TRUE(sealed_key::Decrypt(firstKey.data(), firstKey.size(), wrongKey));
  ASSERT_NO_FATAL_FAILURE(CreateSave(2, ctx));
  MappedBuffer save((dir / "save").string(), ok);
  ASSERT_TRUE(ok);
  EXPECT_FALSE(save_data::Decrypt(std::move(save), wrongKey, (dir / "wrong-key").string()));
  EXPECT_FALSE(std::filesystem::exists(dir / "wrong-key"));

  ASSERT_TRUE(WriteFile(replacement.data(), replacement.size(), patch / "slot" / "data"));
  ASSERT_NO_FATAL_FAILURE(Repack(ctx, patch));
  ASSERT_NO_FATAL_FAILURE(ExtractSave(dir / "out"));
  ASSERT_TRUE(WriteFile(replacement.data(), replacement.size(), input / "slot" / "data"));
  ASSERT_NO_FATAL_FAILURE(CheckTree(input, dir / "out"));
}

TEST_F(SaveImage, ReopenedSaveRetainsAllocationAcrossSizeChanges) {
  ASSERT_TRUE(LoadKeys());
  constexpr size_t capacity{14 * 0x8000};
  const auto input = dir / "input";
  ASSERT_TRUE(std::filesystem::create_directory(input));
  Bytes data(capacity, 0xA5);
  ASSERT_TRUE(WriteFile(data.data(), data.size(), input / "data"));
  save_data::encrypt_context ctx{};
  ASSERT_NO_FATAL_FAILURE(CreateSave(3, ctx));
  const auto edited = dir / "edited";
  ASSERT_NO_FATAL_FAILURE(ExtractSave(edited));
  ASSERT_TRUE(WriteFile(nullptr, 0, edited / "data"));
  ASSERT_NO_FATAL_FAILURE(Repack(ctx, edited));
  ASSERT_NO_FATAL_FAILURE(ExtractSave(dir / "short"));
  EXPECT_EQ(std::filesystem::file_size(dir / "short" / "data"), 0U);

  // Extraction sees an empty file. Inspect the retained blocks separately,
  // including the two references in the indirect block.
  bool ok{};
  MappedBuffer shortened((dir / "save").string(), ok);
  ASSERT_TRUE(ok);
  auto reader = pfs::PfsMakeContext(shortened);
  reader.enc_data_key = ctx.enc_data_key;
  reader.enc_tweak_key = ctx.enc_tweak_key;
  ASSERT_TRUE(pfs::PfsInitializeContext(reader));
  pfs::pfs_dinode inode{};
  ASSERT_TRUE(pfs::PfsGetDinode(reader, 6, &inode));
  ASSERT_EQ(inode.size, 0U);
  ASSERT_EQ(inode.sdi32.block_count, 14U);
  const Bytes zeros(reader.basic_block_size);
  Bytes block(reader.basic_block_size);
  for (const auto &entry : inode.sdi32.direct_blocks) {
    ASSERT_TRUE(pfs::PfsReadBlocks(reader, entry.block_no, block.data(), 1));
    EXPECT_EQ(block, zeros);
    CheckDigest(ctx, zeros, entry.digest);
  }
  Bytes leaf(reader.basic_block_size);
  const auto &indirect = inode.sdi32.indirect_blocks[0];
  ASSERT_TRUE(pfs::PfsReadBlocks(reader, indirect.block_no, leaf.data(), 1));
  CheckDigest(ctx, leaf, indirect.digest);
  std::array<pfs::pfs_sblock32, 2> entries{};
  std::memmove(entries.data(), leaf.data(), sizeof(entries));
  for (const auto &entry : entries) {
    ASSERT_TRUE(pfs::PfsReadBlocks(reader, entry.block_no, block.data(), 1));
    EXPECT_EQ(block, zeros);
    CheckDigest(ctx, zeros, entry.digest);
  }

  // One byte too large must leave the on-disk save intact, even in place.
  const Bytes before(shortened.data(), shortened.data() + shortened.size());
  std::filesystem::resize_file(edited / "data", capacity + 1);
  ASSERT_NO_FATAL_FAILURE(Repack(ctx, edited, false));
  MappedBuffer after((dir / "save").string(), ok);
  ASSERT_TRUE(ok);
  ASSERT_EQ(before.size(), after.size());
  EXPECT_EQ(std::memcmp(before.data(), after.data(), before.size()), 0);

  std::fill(data.begin(), data.end(), 0x5A);
  ASSERT_TRUE(WriteFile(data.data(), data.size(), edited / "data"));
  ASSERT_NO_FATAL_FAILURE(Repack(ctx, edited));
  ASSERT_NO_FATAL_FAILURE(ExtractSave(dir / "restored"));
  ASSERT_NO_FATAL_FAILURE(CheckTree(edited, dir / "restored"));
}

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
  save_data::encrypt_context ctx{};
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
  ASSERT_TRUE(save_data::Encrypt(ctx, dir.string(), (dir / "out").string()));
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
  ASSERT_TRUE(save_data::Encrypt(ctx, dir.string(), (dir / "out").string()));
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
  constexpr size_t direct{6 * 712 + 0x64};
  ASSERT_TRUE(pfs::PfsReadBlocks(reader, 31, payload.data(), 1));
  EXPECT_TRUE(std::all_of(payload.begin(), payload.end(), [](unsigned char b) { return b == 1; }));
  CheckDigest(ctx, payload, inodeBlock.data() + direct);
  ASSERT_TRUE(pfs::PfsReadBlocks(reader, 64, payload.data(), 1));
  EXPECT_TRUE(std::all_of(payload.begin(), payload.end(), [](unsigned char b) { return b == 33; }));
  CheckDigest(ctx, payload, leaf.data() + 20 * 36);
  CheckDigest(ctx, leaf, inodeBlock.data() + direct + 12 * 36);
  CheckDigest(ctx, inodeBlock, data + 0xb8);
  CheckDigest(ctx, inodePointers, data + 0x298);
  ASSERT_TRUE(pfs::PfsReadBlocks(reader, 14, payload.data(), 1));
  CheckDigest(ctx, payload, inodePointers.data());

  // A full allocation needs an extra block, including in the SFO estimate.
  std::filesystem::remove(dir / "out");
  std::filesystem::resize_file(dir / "data", 64 * blockSize);
  EXPECT_EQ(pfs::PfsEstimateImageBlocks(dir.string(), blockSize, pfs::PFS_FORMAT_32_SIGNED), 97u);
  ASSERT_TRUE(build(96));
  EXPECT_EQ(image.size(), 97 * blockSize);
  EXPECT_EQ(layout.backup_block, 64u);
  EXPECT_EQ(layout.used_block_count, 97u);
}

TEST_F(SaveImage, MappedRepackReusesStorageAndClearsShortenedBlocks) {
  ASSERT_TRUE(LoadKeys());
  constexpr size_t n{32768};
  const auto input = dir / "input";
  ASSERT_TRUE(std::filesystem::create_directory(input));
  ASSERT_TRUE((std::ofstream(input / "data", std::ios::binary) << std::string(40 * n, 'x')).good());
  Bytes image, raw;
  pfs::PfsImageLayout layout;
  ASSERT_TRUE(pfs::PfsCreateImage(input.string(), n, pfs::PFS_FORMAT_32_SIGNED, true, true, 2, Bytes(16), 96, image, &layout));
  save_data::encrypt_context ctx{};
  ASSERT_TRUE(save_data::BuildEncryptContextFromParams(MappedBuffer(std::move(image)), 2, {}, -1, ctx, raw));
  ctx.used_block_count = layout.used_block_count;
  ctx.skip_pack = true;
  const auto original = (dir / "original").string();
  const auto output = (dir / "repacked").string();
  const auto *owned = ctx.image_data.data();
  ASSERT_TRUE(save_data::Encrypt(ctx, "", original));
  EXPECT_EQ(owned, ctx.image_data.data());

  bool ok{};
  ctx.image_data = MappedBuffer(original, ok);
  ASSERT_TRUE(ok);
  MappedBuffer reference(original, ok);
  ASSERT_TRUE(ok);
  ctx.used_block_count = ctx.backup_block = 0;
  ctx.skip_pack = false;
  const auto *mapped = ctx.image_data.data();
  ASSERT_TRUE(save_data::Encrypt(ctx, input.string(), output));
  ASSERT_EQ(mapped, ctx.image_data.data());
  ASSERT_EQ(ctx.image_data.size(), reference.size());
  EXPECT_EQ(std::memcmp(mapped, reference.data(), reference.size()), 0);

  std::filesystem::resize_file(input / "data", n + 7);
  ASSERT_TRUE(save_data::Encrypt(ctx, input.string(), output));
  ASSERT_EQ(mapped, ctx.image_data.data());
  EXPECT_NE(std::memcmp(mapped, reference.data(), reference.size()), 0);
  auto reader = pfs::PfsMakeContext(ctx.image_data);
  reader.enc_data_key = ctx.enc_data_key;
  reader.enc_tweak_key = ctx.enc_tweak_key;
  ASSERT_TRUE(pfs::PfsInitializeContext(reader));
  Bytes block(n);
  ASSERT_TRUE(pfs::PfsReadBlocks(reader, 32, block.data(), 1));
  EXPECT_TRUE(std::all_of(block.begin(), block.begin() + 7, [](unsigned char b) { return b == 'x'; }));
  EXPECT_TRUE(std::all_of(block.begin() + 7, block.end(), [](unsigned char b) { return b == 0; }));
  // Check both sides of the backup gap, including the last indirect data block.
  for (auto index : {33, 62, 64, 71}) {
    ASSERT_TRUE(pfs::PfsReadBlocks(reader, index, block.data(), 1));
    EXPECT_EQ(block, Bytes(n));
  }
  MappedBuffer saved(output, ok);
  ASSERT_TRUE(ok);
  ASSERT_TRUE(save_data::Decrypt(std::move(saved), raw, (dir / "out").string()));
  std::ifstream file(dir / "out" / "data", std::ios::binary);
  std::string contents(n + 8, 0);
  file.read(contents.data(), contents.size()); // Flawfinder: ignore - The destination is sized for the requested read.
  EXPECT_EQ(file.gcount(), static_cast<std::streamsize>(n + 7));
  EXPECT_EQ(contents.substr(0, n + 7), std::string(n + 7, 'x'));
}

TEST_F(SaveImage, LegacyHeaderAndSealedKeyRoundTrip) {
  ASSERT_TRUE(LoadKeys());
  save_data::encrypt_context ctx{};
  Bytes raw, sealed, recovered;
  ASSERT_NO_FATAL_FAILURE(Build(2, ctx, raw));
  ASSERT_TRUE(save_data::CreateSealedKey(raw, 0, sealed));
  ASSERT_EQ(sealed.size(), 96U);
  ASSERT_TRUE(sealed_key::Decrypt(sealed.data(), sealed.size(), recovered));
  ASSERT_EQ(raw, recovered);
  const auto path = (dir / "save").string();
  ASSERT_TRUE(save_data::Encrypt(ctx, "", path));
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
  EXPECT_FALSE(save_data::Decrypt(std::move(mapped), raw, (dir / "bad").string()));
  EXPECT_FALSE(std::filesystem::exists(dir / "bad"));
  MappedBuffer blocked(path, ok);
  ASSERT_TRUE(ok);
  EXPECT_FALSE(save_data::Decrypt(std::move(blocked), recovered, path));
  ASSERT_TRUE(save_data::Decrypt(std::move(ctx.image_data), recovered, (dir / "out").string()));
  EXPECT_EQ(std::ifstream(dir / "out" / "data", std::ios::binary).get(), 'x');
}

TEST_F(SaveImage, ModernMetadataAndCounterPreservation) {
  ASSERT_TRUE(LoadKeys());
  save_data::encrypt_context ctx{};
  Bytes raw;
  ASSERT_NO_FATAL_FAILURE(Build(3, ctx, raw));
  ctx.open_psid.assign(16, 7);
  const auto path = (dir / "save").string();
  ASSERT_TRUE(save_data::Encrypt(ctx, "", path));
  save_data::sd_auth_code_info auth{};
  bool present{};
  ASSERT_TRUE(save_data::ParseAuthCode(ctx.image_data.data(), ctx.image_data.size(), &auth, present));
  ASSERT_TRUE(present);
  EXPECT_EQ(auth.copy_ctr, 0U);
  const Bytes firstHash(auth.pfs_hdr_hash1, auth.pfs_hdr_hash1 + 32);
  std::array<unsigned char, 32> signature{};
  unsigned int length{};
  ASSERT_NE(HMAC(EVP_sha256(), ctx.hdr_sig_key.data(), ctx.hdr_sig_key.size(), ctx.image_data.data(), 0x580, signature.data(), &length), nullptr);
  ASSERT_EQ(length, signature.size());
  EXPECT_EQ(std::memcmp(signature.data(), ctx.image_data.data() + 0x580, signature.size()), 0);
  bool match{};
  ASSERT_TRUE(save_data::VerifyOpenPsidDigest(ctx.image_data.data(), ctx.image_data.size(), ctx.open_psid, &match));
  EXPECT_TRUE(match);
  ASSERT_TRUE(save_data::VerifyOpenPsidDigest(ctx.image_data.data(), ctx.image_data.size(), Bytes(16, 8), &match));
  EXPECT_FALSE(match);
  ASSERT_TRUE(std::memcmp(ctx.image_data.data(), ctx.image_data.data() + 63 * 0x8000, 0x8000) == 0);

  // Repack a mapped save at the same path, retaining the original backup.
  bool ok{};
  ctx.image_data = MappedBuffer(path, ok);
  ASSERT_TRUE(ok);
  ctx.backup_block = 0;
  ctx.used_block_count = 0;
  ctx.copy_ctr = 9;
  ASSERT_TRUE(save_data::Encrypt(ctx, "", path));
  ctx.copy_ctr = -1;
  ctx.skip_pack = false;
  ASSERT_TRUE(std::ofstream(dir / "input" / "data", std::ios::binary).put('y').good());
  ASSERT_TRUE(save_data::Encrypt(ctx, (dir / "input").string(), path));
  MappedBuffer saved(path, ok);
  ASSERT_TRUE(ok);
  ASSERT_TRUE(save_data::ParseAuthCode(saved.data(), saved.size(), &auth, present));
  ASSERT_TRUE(present);
  EXPECT_EQ(auth.copy_ctr, 9U);
  EXPECT_EQ(std::memcmp(saved.data(), saved.data() + 63 * 0x8000, 0x8000), 0);
  EXPECT_NE(std::memcmp(firstHash.data(), auth.pfs_hdr_hash1, firstHash.size()), 0);
  EXPECT_TRUE(std::memcmp(auth.pfs_hdr_hash1, saved.data() + 0x380, 32) == 0);
  EXPECT_TRUE(std::memcmp(auth.pfs_hdr_hash2, saved.data() + 0x380, 32) == 0);
  ASSERT_TRUE(save_data::Decrypt(std::move(saved), raw, (dir / "out").string(), ctx.open_psid));
  EXPECT_EQ(std::ifstream(dir / "out" / "data", std::ios::binary).get(), 'y');
}

TEST_F(SaveImage, RejectsDamagedMetadataBeforeExtraction) {
  ASSERT_TRUE(LoadKeys());
  save_data::encrypt_context ctx{};
  Bytes raw;
  ASSERT_NO_FATAL_FAILURE(Build(3, ctx, raw, 42));
  const auto path = (dir / "save").string();
  ASSERT_TRUE(save_data::Encrypt(ctx, "", path));
  for (size_t offset : {0x38, 0x3A0, 0x580, 0x7F90, 0x7F98}) {
    bool ok{};
    MappedBuffer input(path, ok);
    ASSERT_TRUE(ok);
    input.data()[offset] ^= 0x80;
    EXPECT_FALSE(save_data::Decrypt(std::move(input), raw, (dir / "out").string())) << offset;
    EXPECT_FALSE(std::filesystem::exists(dir / "out"));
  }
}

TEST_F(SaveImage, RejectsInconsistentRepackMetadataBeforeMutation) {
  ASSERT_TRUE(LoadKeys());
  save_data::encrypt_context ctx{};
  Bytes raw;
  ASSERT_NO_FATAL_FAILURE(Build(3, ctx, raw));
  const auto original = (dir / "original").string();
  const auto output = (dir / "output").string();
  ASSERT_TRUE(save_data::Encrypt(ctx, "", original));
  ctx.backup_block = ctx.used_block_count = 0;
  ASSERT_TRUE(std::ofstream(output).put('a').good());
  // Use a valid record from a different save to exercise the hash binding.
  std::filesystem::remove_all(dir / "input");
  save_data::encrypt_context second{};
  Bytes otherKey;
  ASSERT_NO_FATAL_FAILURE(Build(3, second, otherKey));
  ASSERT_TRUE(save_data::Encrypt(second, "", (dir / "second").string()));
  std::copy(second.image_data.data() + SD_AUTH_CODE_OFFSET, second.image_data.data() + 0x8000, ctx.image_data.data() + SD_AUTH_CODE_OFFSET);
  EXPECT_FALSE(save_data::Encrypt(ctx, "", output));
  EXPECT_FALSE(save_data::Decrypt(std::move(ctx.image_data), raw, (dir / "out").string()));
  EXPECT_FALSE(std::filesystem::exists(dir / "out"));
  for (size_t offset : {0x380, 0x580, 0x7F90, 0x7F98}) {
    bool ok{};
    ctx.image_data = MappedBuffer(original, ok);
    ASSERT_TRUE(ok);
    ctx.image_data.data()[offset] ^= 0x80;
    const Bytes before(ctx.image_data.data(), ctx.image_data.data() + ctx.image_data.size());
    EXPECT_FALSE(save_data::Encrypt(ctx, "", output)) << offset;
    EXPECT_EQ(std::memcmp(before.data(), ctx.image_data.data(), before.size()), 0);
    EXPECT_EQ(std::ifstream(output).get(), 'a');
  }
}

TEST_F(SaveImage, ValidatesOptionalPsidAndDeclaredBlockRange) {
  ASSERT_TRUE(LoadKeys());
  save_data::encrypt_context ctx{};
  Bytes raw;
  ASSERT_NO_FATAL_FAILURE(Build(2, ctx, raw));
  const auto output = (dir / "output").string();
  --ctx.used_block_count;
  EXPECT_FALSE(save_data::Encrypt(ctx, "", output));
  EXPECT_FALSE(std::filesystem::exists(output));

  // Rebuild after a failed pack since in-memory changes may already have occurred.
  std::filesystem::remove_all(dir / "input");
  ASSERT_NO_FATAL_FAILURE(Build(2, ctx, raw));
  ASSERT_TRUE(save_data::Encrypt(ctx, "", output));
  bool match{true};
  EXPECT_TRUE(save_data::VerifyOpenPsidDigest(ctx.image_data.data(), ctx.image_data.size(), {}, &match));
  EXPECT_FALSE(match);
  for (size_t size : {15, 17}) {
    match = true;
    EXPECT_FALSE(save_data::VerifyOpenPsidDigest(ctx.image_data.data(), ctx.image_data.size(), Bytes(size), &match));
    EXPECT_FALSE(match);
    bool ok{};
    MappedBuffer mapped(output, ok);
    ASSERT_TRUE(ok);
    EXPECT_FALSE(save_data::Decrypt(std::move(mapped), raw, (dir / "out").string(), Bytes(size)));
  }
  EXPECT_FALSE(std::filesystem::exists(dir / "out"));
}

TEST_F(SaveImage, RejectsBadContextBeforeMutation) {
  ASSERT_TRUE(LoadKeys());
  save_data::encrypt_context ctx{};
  Bytes raw;
  ASSERT_NO_FATAL_FAILURE(Build(3, ctx, raw));
  const Bytes original(ctx.image_data.data(), ctx.image_data.data() + ctx.image_data.size());
  const auto path = (dir / "save").string();
  ASSERT_TRUE(std::ofstream(path, std::ios::binary).put('a').good());
  ctx.hdr_sig_key.clear();
  EXPECT_FALSE(save_data::Encrypt(ctx, "", path));
  ctx.hdr_sig_key.assign(32, 2);
  ctx.backup_block = 96;
  EXPECT_FALSE(save_data::Encrypt(ctx, "", path));
  ctx.backup_block = 63;
  ctx.used_block_count = 97;
  EXPECT_FALSE(save_data::Encrypt(ctx, "", path));
  ctx.used_block_count = 0;
  ctx.sd_key_ver = 2;
  EXPECT_FALSE(save_data::Encrypt(ctx, "", path));
  ctx.sd_key_ver = 3;
  ASSERT_TRUE(LoadKeys("00"));
  EXPECT_FALSE(save_data::Encrypt(ctx, "", path));
  EXPECT_TRUE(std::memcmp(original.data(), ctx.image_data.data(), original.size()) == 0);
  EXPECT_EQ(std::ifstream(path, std::ios::binary).get(), 'a');
}

TEST_F(SaveImage, FailedBuildPreservesInputsAndOutputs) {
  ASSERT_TRUE(LoadKeys());
  save_data::encrypt_context ctx{};
  Bytes raw;
  ASSERT_NO_FATAL_FAILURE(Build(3, ctx, raw));
  const Bytes before{raw};
  auto image = std::move(ctx.image_data);
  const auto size = image.size();
  const auto attempt = [&](uint32_t version, const Bytes &psid, int64_t counter) { return save_data::BuildEncryptContextFromParams(std::move(image), version, psid, counter, ctx, raw); };
  image.data()[63 * 0x8000] ^= 1;
  EXPECT_FALSE(attempt(3, {}, 0));
  image.data()[63 * 0x8000] ^= 1;
  EXPECT_FALSE(attempt(2, {}, 0));
  EXPECT_FALSE(attempt(3, Bytes(1), 0));
  EXPECT_FALSE(attempt(3, {}, -2));
  ASSERT_TRUE(LoadKeys("00"));
  EXPECT_FALSE(attempt(3, {}, 0));
  EXPECT_EQ(image.size(), size);
  EXPECT_EQ(raw, before);
  EXPECT_TRUE(ctx.image_data.empty());
  bool match{true};
  EXPECT_FALSE(save_data::VerifyOpenPsidDigest(nullptr, size, {}, &match));
  EXPECT_FALSE(match);
}

TEST_F(SaveImage, RefusesSymlinkOutput) {
  ASSERT_TRUE(LoadKeys());
  save_data::encrypt_context ctx{};
  Bytes raw;
  ASSERT_NO_FATAL_FAILURE(Build(2, ctx, raw));
  const auto link = dir / "link";
  std::filesystem::create_symlink(dir / "input" / "data", link);
  EXPECT_FALSE(save_data::Encrypt(ctx, "", link.string()));
  EXPECT_TRUE(std::filesystem::is_symlink(link));
  const auto parent = dir / "parent";
  std::filesystem::create_symlink(dir / "input", parent);
  EXPECT_FALSE(save_data::Encrypt(ctx, "", (parent / "save").string()));
  EXPECT_FALSE(std::filesystem::exists(dir / "input" / "save"));
  ASSERT_TRUE(save_data::Encrypt(ctx, "", (dir / "regular").string()));
  EXPECT_EQ(std::ifstream(dir / "input" / "data", std::ios::binary).get(), 'x');
}

} // namespace
