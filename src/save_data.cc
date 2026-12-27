/*
 * Offline save-data processing. PFS owns the block layout and file operations.
 * This layer checks the save header and maintains its versioned metadata.
 */

// Self
#include "save_data.h"

// C
#include <stdlib.h>   // mkstemp
#include <sys/stat.h> // fchmod, lstat, S_ISREG, stat
#include <unistd.h>   // close, write

// C++
#include <algorithm>  // std::all_of, std::copy, std::fill_n, std::min
#include <array>      // std::array
#include <cerrno>     // EINTR, ENOENT, errno
#include <cstddef>    // offsetof, size_t
#include <cstdint>    // int64_t, uint32_t, uint64_t
#include <cstdio>     // std::remove, std::rename
#include <cstring>    // std::memcmp, std::memmove
#include <filesystem> // std::filesystem::filesystem_error, std::filesystem::is_directory, std::filesystem::path
#include <string>     // std::string, std::string::npos
#include <utility>    // std::move
#include <vector>     // std::vector

// Other libraries
#include <glog/logging.h>   // LOG, PLOG
#include <openssl/crypto.h> // CRYPTO_memcmp
#include <openssl/rand.h>   // RAND_bytes

// This Project's
#include "common.h"        // CheckDirectoryPath, Hex
#include "crypto.h"        // AesDecryptCbcCts, AesEncryptCbcCts, c_Aes128KeySizeBytes_, c_Aes192KeySizeBytes_, c_Aes256KeySizeBytes_, Cmac, HmacSha256
#include "key_store.h"     // key_store::TryGetKeyData
#include "mapped_buffer.h" // MappedBuffer
#include "pfs.h"           // KEYMGR_OPEN_PSID_SIZE, pfs::pfs_context, pfs::pfs_header, pfs::PfsImageLayout::BackupBlock, pfs::PfsInitializeContext, pfs::PfsMakeContext, pfs::PfsPackAll, pfs::PfsParseSuperRootDirectory, pfs::PfsSignAllBlocks, pfs::PfsUnpackAll, pfs::PfsWriteBlocks, pfs::sd_info_data, PFS_HASH_SIZE, PFS_MODE_ENCRYPTED_FLAG
#include "sealed_key.h"    // sealed_key::Encrypt, sealed_key::SealedKeyFile

// Banned
#include "../external/banned/banned.h"

namespace save_data {
namespace {

using Bytes = std::vector<unsigned char>;
constexpr size_t c_ImageKeySize_{sizeof(sealed_key::SealedKeyFile::encrypted_key)};
constexpr size_t c_WriteChunkSize_{16 * 1024 * 1024};
constexpr uint32_t c_FirstAuthVersion_{3};
constexpr size_t c_AesBlockSize_{sizeof(sd_auth_code::iv)};
constexpr uint64_t c_AuthMagic_{0x459A9BBBC11A2B79}; // Little-endian representation of the on-disk magic.
constexpr size_t c_AuthEnd_{SD_AUTH_CODE_OFFSET + sizeof(sd_auth_code)};
static_assert(c_ImageKeySize_ == PFS_HASH_SIZE);
static_assert(c_ImageKeySize_ == 2 * c_Aes128KeySizeBytes_);
static_assert(c_AesBlockSize_ == 16);

template <typename... Index>
bool LoadKey(Bytes &p_Result, const char *p_Name, Index... p_Index) {
  auto s_Key{key_store::TryGetKeyData("PS4", "SAVE_DATA", p_Name, p_Index...)};
  if (!s_Key || s_Key->empty()) {
    LOG(ERROR) << "Missing save-data key " << p_Name;
    return false;
  }
  p_Result = std::move(*s_Key);
  return true;
}

bool ValidAesKey(const Bytes &p_Key) {
  return p_Key.size() == c_Aes128KeySizeBytes_ || p_Key.size() == c_Aes192KeySizeBytes_ || p_Key.size() == c_Aes256KeySizeBytes_;
}

bool LoadCipher(Bytes &p_Key, Bytes &p_Iv, const uint32_t *p_Version) {
  const bool s_Loaded{p_Version ? LoadKey(p_Key, "CONTENT_KEY", *p_Version) && LoadKey(p_Iv, "CONTENT_IV") : LoadKey(p_Key, "HDR_DATA_KEY") && LoadKey(p_Iv, "HDR_DATA_IV")};
  if (!s_Loaded || !ValidAesKey(p_Key) || p_Iv.size() != c_AesBlockSize_) {
    LOG(ERROR) << "Invalid save-data cipher key or IV";
    return false;
  }
  return true;
}

bool DeriveKeys(const Bytes &p_ImageKey, const pfs::pfs_header &p_Header, Bytes &p_Tweak, Bytes &p_Data, Bytes &p_Signing) {
  const Bytes s_Seed(p_Header.crypt_seed, p_Header.crypt_seed + sizeof(p_Header.crypt_seed));
  Bytes s_Pair;
  if (!GenerateEncryptionKey(p_ImageKey, s_Seed, s_Pair) || !GenerateSigningKey(p_ImageKey, s_Seed, p_Signing)) {
    LOG(ERROR) << "Unable to derive PFS keys";
    return false;
  }
  p_Tweak.assign(s_Pair.begin(), s_Pair.begin() + c_Aes128KeySizeBytes_);
  p_Data.assign(s_Pair.begin() + c_Aes128KeySizeBytes_, s_Pair.end());
  return true;
}

bool Initialize(pfs::pfs_context &p_Ctx) {
  if (!pfs::PfsInitializeContext(p_Ctx)) {
    return false;
  }
  const auto &s_Header{*p_Ctx.header};
  // A save is a standalone image. The general PFS reader also accepts
  // embeddings with trailing blocks. Never multiply an untrusted block count.
  if (s_Header.data_block_count != p_Ctx.data.size() / p_Ctx.basic_block_size || (s_Header.sd_key_ver >= c_FirstAuthVersion_ && p_Ctx.basic_block_size < c_AuthEnd_)) {
    LOG(ERROR) << "Invalid save geometry for block size " << Hex(p_Ctx.basic_block_size);
    return false;
  }
  return true;
}

// A backup is writable only if its placement and original header agree.
uint64_t FindBackup(const pfs::pfs_context &ctx) {
  const auto &header = *ctx.header;
  const auto block = pfs::PfsImageLayout::BackupBlock(header.data_block_count);
  if (header.nbackup != 1 || block >= header.data_block_count || std::memcmp(ctx.data.data() + block * ctx.basic_block_size, ctx.data.data(), sizeof(header)) != 0) {
    return 0;
  }
  return block;
}

bool HeaderHash(const pfs::pfs_header &p_Header, const Bytes &p_Key, Bytes &p_Result) {
  // The hash covers a complete header with the hash and both trailing
  // metadata fields cleared. Preserve every byte preceding the hash.
  std::array<unsigned char, sizeof(pfs::pfs_header)> s_Buffer{};
  std::memmove(s_Buffer.data(), &p_Header, offsetof(pfs::pfs_header, header_hash));
  return HmacSha256(p_Key.data(), p_Key.size(), s_Buffer.data(), s_Buffer.size(), p_Result) && p_Result.size() == PFS_HASH_SIZE;
}

bool HeaderSignature(const pfs::pfs_header &p_Header, const Bytes &p_Key, Bytes &p_Result) {
  return !p_Key.empty() && HmacSha256(p_Key.data(), p_Key.size(), reinterpret_cast<const unsigned char *>(&p_Header), offsetof(pfs::pfs_header, bottom_signature), p_Result) && p_Result.size() == PFS_HASH_SIZE;
}

bool VerifyHeader(const pfs::pfs_header &header, const Bytes &key, const Bytes &signingKey) {
  Bytes hash;
  if (!HeaderHash(header, key, hash) || CRYPTO_memcmp(hash.data(), header.header_hash, PFS_HASH_SIZE) != 0) {
    LOG(ERROR) << "PFS header hash mismatch";
    return false;
  }
  if (header.sd_key_ver >= c_FirstAuthVersion_ && (!HeaderSignature(header, signingKey, hash) || CRYPTO_memcmp(hash.data(), header.bottom_signature, PFS_HASH_SIZE) != 0)) {
    LOG(ERROR) << "Save header signature verification failed";
    return false;
  }
  return true;
}

bool MatchesHeader(const sd_auth_code_info &auth, const pfs::pfs_header &header) {
  return CRYPTO_memcmp(auth.pfs_hdr_hash1, header.header_hash, PFS_HASH_SIZE) == 0 || CRYPTO_memcmp(auth.pfs_hdr_hash2, header.header_hash, PFS_HASH_SIZE) == 0;
}

bool DecodeAuth(const unsigned char *p_Data, size_t p_Size, sd_auth_code &p_Record, sd_auth_code_info &p_Info, bool &p_Present, Bytes &p_Key) {
  p_Present = false;
  if (!p_Data || p_Size < c_AuthEnd_) {
    LOG(ERROR) << "Missing or truncated auth-code record";
    return false;
  }
  const auto *s_Start{p_Data + SD_AUTH_CODE_OFFSET};
  if (std::all_of(s_Start, s_Start + sizeof(p_Record), [](unsigned char p_Byte) { return p_Byte == 0; })) {
    return true;
  }
  std::memmove(&p_Record, s_Start, sizeof(p_Record));
  if (p_Record.magic != c_AuthMagic_ || p_Record.version_major > 1 || p_Record.version_minor > 1) {
    LOG(ERROR) << "Invalid auth-code magic or unsupported version";
    return false;
  }
  Bytes s_Plain;
  if (!LoadKey(p_Key, "AUTH_CODE_KEY") || !ValidAesKey(p_Key) || AesDecryptCbcCts(p_Key.data(), p_Key.size(), p_Record.iv, s_Start + offsetof(sd_auth_code, data), sizeof(p_Info), s_Plain) != sizeof(p_Info)) {
    LOG(ERROR) << "Unable to decode auth-code metadata";
    return false;
  }
  std::memmove(&p_Info, s_Plain.data(), sizeof(p_Info));
  p_Present = true;
  return true;
}

bool DecodeInfo(pfs::sd_info_data &p_Info, const Bytes &p_Key, const Bytes &p_Iv) {
  Bytes s_Plain;
  if (AesDecryptCbcCts(p_Key.data(), p_Key.size(), p_Iv.data(), reinterpret_cast<const unsigned char *>(&p_Info), sizeof(p_Info), s_Plain) != sizeof(p_Info)) {
    LOG(ERROR) << "Unable to decode save header information";
    return false;
  }
  std::memmove(&p_Info, s_Plain.data(), sizeof(p_Info));
  return true;
}

bool PsidDigest(const Bytes &p_Psid, Bytes &p_Digest) {
  Bytes s_Key;
  return p_Psid.size() == KEYMGR_OPEN_PSID_SIZE && LoadKey(s_Key, "OPEN_PSID_SIG_KEY") && Cmac(s_Key.data(), s_Key.size(), p_Psid.data(), p_Psid.size(), p_Digest) && p_Digest.size() == sizeof(pfs::sd_info_data::open_psid_digest);
}

} // namespace

bool GenerateCryptoKey(const Bytes &p_Key, const Bytes &p_Seed, uint32_t p_Index, Bytes &p_Output) {
  if (p_Key.size() != c_ImageKeySize_ || p_Seed.size() != sizeof(pfs::pfs_header::crypt_seed) || (p_Index != 1 && p_Index != 2)) {
    LOG(ERROR) << "Invalid save key parameters, key size " << p_Key.size() << ", seed size " << p_Seed.size() << ", index " << p_Index;
    p_Output.clear();
    return false;
  }
  // Both supported indices fit in the first byte of a little-endian word.
  std::array<unsigned char, sizeof(p_Index) + sizeof(pfs::pfs_header::crypt_seed)> s_Input{};
  s_Input[0] = static_cast<unsigned char>(p_Index);
  std::copy(p_Seed.begin(), p_Seed.end(), s_Input.begin() + sizeof(p_Index));
  Bytes s_Result;
  if (!HmacSha256(p_Key.data(), p_Key.size(), s_Input.data(), s_Input.size(), s_Result) || s_Result.size() != c_ImageKeySize_) {
    p_Output.clear();
    return false;
  }
  p_Output = std::move(s_Result);
  return true;
}

bool GenerateEncryptionKey(const Bytes &p_Key, const Bytes &p_Seed, Bytes &p_Output) {
  return GenerateCryptoKey(p_Key, p_Seed, 1, p_Output);
}

bool GenerateSigningKey(const Bytes &p_Key, const Bytes &p_Seed, Bytes &p_Output) {
  return GenerateCryptoKey(p_Key, p_Seed, 2, p_Output);
}

bool ParseAuthCode(const unsigned char *p_Data, size_t p_DataLen, sd_auth_code_info *p_AuthInfo, bool &p_HasAuthInfo) {
  p_HasAuthInfo = false;
  if (!p_AuthInfo) {
    return false;
  }
  *p_AuthInfo = {};
  sd_auth_code s_Record{};
  Bytes s_Key;
  return DecodeAuth(p_Data, p_DataLen, s_Record, *p_AuthInfo, p_HasAuthInfo, s_Key);
}

bool VerifyOpenPsidDigest(const unsigned char *p_Data, size_t p_DataLen, const Bytes &p_OpenPsid, bool *p_OutMatch) {
  if (p_OutMatch) {
    *p_OutMatch = false;
  }
  if (!p_Data || p_DataLen < sizeof(pfs::pfs_header)) {
    return false;
  }
  if (p_OpenPsid.empty()) {
    return true;
  }
  if (p_OpenPsid.size() != KEYMGR_OPEN_PSID_SIZE) {
    LOG(ERROR) << "Invalid Open PSID length";
    return false;
  }
  Bytes s_Digest;
  if (!PsidDigest(p_OpenPsid, s_Digest)) {
    return false;
  }
  pfs::sd_info_data s_Info{};
  std::memmove(&s_Info, p_Data + offsetof(pfs::pfs_header, info_data), sizeof(s_Info));
  bool s_Match{CRYPTO_memcmp(s_Digest.data(), s_Info.open_psid_digest, s_Digest.size()) == 0};
  if (!s_Match && p_DataLen >= c_AuthEnd_) {
    sd_auth_code_info s_Auth{};
    bool s_Present{};
    if (!ParseAuthCode(p_Data, p_DataLen, &s_Auth, s_Present)) {
      return false;
    }
    if (s_Present) {
      Bytes s_Key, s_Iv;
      if (!LoadCipher(s_Key, s_Iv, nullptr) || !DecodeInfo(s_Info, s_Key, s_Iv)) {
        return false;
      }
      s_Match = CRYPTO_memcmp(s_Digest.data(), s_Info.open_psid_digest, s_Digest.size()) == 0;
    }
  }
  if (p_OutMatch) {
    *p_OutMatch = s_Match;
  }
  return true;
}

bool Decrypt(MappedBuffer &&p_Input, const Bytes &p_SealedKey, const std::string &p_OutputDir, const Bytes &p_OpenPsid) try {
  if (p_Input.size() < sizeof(pfs::pfs_header) || p_SealedKey.size() != c_ImageKeySize_ || (!p_OpenPsid.empty() && p_OpenPsid.size() != KEYMGR_OPEN_PSID_SIZE) || !CheckDirectoryPath(p_OutputDir)) {
    LOG(ERROR) << "Invalid save image, key material, Open PSID or extraction path";
    return false;
  }
  auto s_Ctx{pfs::PfsMakeContext(p_Input)};
  const auto &s_Header{*s_Ctx.header};
  Bytes s_Key, s_Iv, s_ImageKey;
  if (!LoadCipher(s_Key, s_Iv, &s_Header.sd_key_ver) || AesDecryptCbcCts(s_Key.data(), s_Key.size(), s_Iv.data(), p_SealedKey.data(), p_SealedKey.size(), s_ImageKey) != c_ImageKeySize_) {
    LOG(ERROR) << "Cannot decode save image key";
    return false;
  }
  if (!DeriveKeys(s_ImageKey, s_Header, s_Ctx.enc_tweak_key, s_Ctx.enc_data_key, s_Ctx.sig_hmac_key) || !Initialize(s_Ctx)) {
    LOG(ERROR) << "Unable to initialize save for extraction";
    return false;
  }
  Bytes s_SigningKey;
  if ((s_Header.sd_key_ver >= c_FirstAuthVersion_ && !LoadKey(s_SigningKey, "HDR_SIG_KEY")) || !VerifyHeader(s_Header, s_Ctx.sig_hmac_key, s_SigningKey)) {
    return false;
  }
  if (s_Header.sd_key_ver >= c_FirstAuthVersion_) {
    sd_auth_code_info s_Auth{};
    bool s_Present{};
    // A backup can refer to a previous generation. Require a match for
    // the current header without assuming that both generations are equal.
    if (!ParseAuthCode(p_Input.data(), p_Input.size(), &s_Auth, s_Present) || !s_Present || !MatchesHeader(s_Auth, s_Header)) {
      LOG(ERROR) << "No auth-code hash matches the current PFS header";
      return false;
    }
    if (!p_OpenPsid.empty()) {
      auto s_Info{s_Header.info_data};
      Bytes s_Digest;
      if (!PsidDigest(p_OpenPsid, s_Digest) || !LoadCipher(s_Key, s_Iv, nullptr) || !DecodeInfo(s_Info, s_Key, s_Iv)) {
        LOG(ERROR) << "Unable to verify Open PSID";
        return false;
      }
      if (CRYPTO_memcmp(s_Info.open_psid_digest, s_Digest.data(), s_Digest.size()) != 0) {
        LOG(WARNING) << "Open PSID does not match this save";
      }
    }
  }
  if (!pfs::PfsParseSuperRootDirectory(s_Ctx) || !pfs::PfsUnpackAll(s_Ctx, p_OutputDir)) {
    LOG(ERROR) << "Unable to extract PFS files";
    return false;
  }
  return true;
} catch (const std::filesystem::filesystem_error &e) {
  LOG(ERROR) << "Cannot extract save files: " << e.what();
  return false;
}

namespace {

// Prepare versioned metadata before modifying blocks. A missing key or malformed
// record must not leave a plaintext image only partially encrypted.
struct Metadata {
  sd_auth_code record{};
  sd_auth_code_info auth{};
  Bytes auth_key;
  Bytes encrypted_info;
};

bool PrepareMetadata(const encrypt_context &p_Context, const pfs::pfs_header &p_Header, Metadata &p_Meta) {
  bool s_Present{};
  if (p_Context.hdr_sig_key.empty() || !DecodeAuth(p_Context.image_data.data(), p_Context.image_data.size(), p_Meta.record, p_Meta.auth, s_Present, p_Meta.auth_key)) {
    LOG(ERROR) << "Missing signing key or invalid auth record";
    return false;
  }
  if (s_Present && !MatchesHeader(p_Meta.auth, p_Header)) {
    LOG(ERROR) << "Auth code does not match the save header";
    return false;
  }
  if (!s_Present) {
    if ((p_Header.mode & PFS_MODE_ENCRYPTED_FLAG) || !LoadKey(p_Meta.auth_key, "AUTH_CODE_KEY") || !ValidAesKey(p_Meta.auth_key)) {
      LOG(ERROR) << "Cannot initialize save authentication metadata";
      return false;
    }
    p_Meta.record.magic = c_AuthMagic_;
    p_Meta.record.version_major = 1;
  }
  if (p_Context.copy_ctr >= 0) {
    p_Meta.auth.copy_ctr = static_cast<uint64_t>(p_Context.copy_ctr);
  }
  auto s_Info{p_Header.info_data};
  Bytes s_Key, s_Iv;
  if (!LoadCipher(s_Key, s_Iv, nullptr) || (s_Present && !DecodeInfo(s_Info, s_Key, s_Iv))) {
    return false;
  }
  if (!p_Context.open_psid.empty()) {
    Bytes s_Digest;
    if (!PsidDigest(p_Context.open_psid, s_Digest)) {
      LOG(ERROR) << "Unable to generate Open PSID digest";
      return false;
    }
    std::copy(s_Digest.begin(), s_Digest.end(), s_Info.open_psid_digest);
  }
  if (RAND_bytes(s_Info.nonce, sizeof(s_Info.nonce)) != 1 || RAND_bytes(p_Meta.record.iv, sizeof(p_Meta.record.iv)) != 1) {
    LOG(ERROR) << "Cannot generate save metadata randomness";
    return false;
  }
  if (AesEncryptCbcCts(s_Key.data(), s_Key.size(), s_Iv.data(), reinterpret_cast<const unsigned char *>(&s_Info), sizeof(s_Info), p_Meta.encrypted_info) != sizeof(s_Info)) {
    LOG(ERROR) << "Unable to prepare encrypted save metadata";
    return false;
  }
  return true;
}

bool FinalizeHeader(encrypt_context &p_Context, pfs::pfs_header &p_Header, Metadata &p_Meta) {
  Bytes s_Hash;
  if (!HeaderHash(p_Header, p_Context.sig_hmac_key, s_Hash)) {
    LOG(ERROR) << "Cannot compute PFS header hash";
    return false;
  }
  std::copy(s_Hash.begin(), s_Hash.end(), p_Header.header_hash);
  if (p_Context.sd_key_ver < c_FirstAuthVersion_) {
    p_Header.info_data = {};
    std::fill_n(p_Header.bottom_signature, PFS_HASH_SIZE, 0);
    if (p_Context.basic_block_size >= c_AuthEnd_) {
      std::fill_n(p_Context.image_data.data() + SD_AUTH_CODE_OFFSET, sizeof(sd_auth_code), 0);
    }
    return true;
  }

  // A preserved copy counter does not imply unchanged file contents.
  std::copy(s_Hash.begin(), s_Hash.end(), p_Meta.auth.pfs_hdr_hash1);
  std::copy(s_Hash.begin(), s_Hash.end(), p_Meta.auth.pfs_hdr_hash2);
  Bytes s_Encrypted;
  if (AesEncryptCbcCts(p_Meta.auth_key.data(), p_Meta.auth_key.size(), p_Meta.record.iv, reinterpret_cast<const unsigned char *>(&p_Meta.auth), sizeof(p_Meta.auth), s_Encrypted) != sizeof(p_Meta.auth)) {
    LOG(ERROR) << "Cannot encrypt auth-code record";
    return false;
  }
  std::memmove(&p_Header.info_data, p_Meta.encrypted_info.data(), sizeof(p_Header.info_data));
  Bytes s_Signature;
  if (!HeaderSignature(p_Header, p_Context.hdr_sig_key, s_Signature)) {
    LOG(ERROR) << "Cannot sign save header";
    return false;
  }
  std::copy(s_Signature.begin(), s_Signature.end(), p_Header.bottom_signature);
  auto *s_Record{p_Context.image_data.data() + SD_AUTH_CODE_OFFSET};
  std::memmove(s_Record, &p_Meta.record, offsetof(sd_auth_code, data));
  std::copy(s_Encrypted.begin(), s_Encrypted.end(), s_Record + offsetof(sd_auth_code, data));
  return true;
}

// A sibling temporary file also allows the destination to be the file backing
// a private mapping. Truncating that file during the write can cause SIGBUS.
bool ValidDestination(const std::string &p_Path, struct stat &s_Status, bool &s_Exists) {
  const auto parent = std::filesystem::path(p_Path).parent_path();
  if (!parent.empty() && (!CheckDirectoryPath(parent) || !std::filesystem::is_directory(parent))) {
    return false;
  }
  s_Exists = lstat(p_Path.c_str(), &s_Status) == 0;
  return s_Exists ? S_ISREG(s_Status.st_mode) : errno == ENOENT;
}

bool WriteImage(const MappedBuffer &p_Image, const std::string &p_Path) {
  struct stat s_Status{};
  bool s_Exists{};
  if (!ValidDestination(p_Path, s_Status, s_Exists)) {
    LOG(ERROR) << "Invalid save destination";
    return false;
  }
  std::string s_Path{(std::filesystem::path(p_Path).parent_path() / ".save-XXXXXX").string()};
  const int s_Fd{mkstemp(s_Path.data())}; // Flawfinder: ignore - POSIX creates an exclusive mode-0600 file and writes use the returned descriptor.
  if (s_Fd < 0) {
    PLOG(ERROR) << "Cannot create temporary save";
    return false;
  }
  size_t s_Written{0};
  while (s_Written < p_Image.size()) {
    const auto s_Count{write(s_Fd, p_Image.data() + s_Written, std::min<size_t>(p_Image.size() - s_Written, c_WriteChunkSize_))};
    if (s_Count < 0 && errno == EINTR) {
      continue;
    }
    if (s_Count <= 0) {
      PLOG(ERROR) << "Cannot write save image";
      break;
    }
    s_Written += static_cast<size_t>(s_Count);
  }
  bool s_Ok{s_Written == p_Image.size() && (!s_Exists || fchmod(s_Fd, s_Status.st_mode & 0777) == 0)};
  if (close(s_Fd) != 0) {
    s_Ok = false;
  }
  if (!s_Ok || std::rename(s_Path.c_str(), p_Path.c_str()) != 0) {
    PLOG(ERROR) << "Cannot finalize save image";
    if (std::remove(s_Path.c_str()) != 0) {
      PLOG(ERROR) << "Cannot remove temporary save";
    }
    return false;
  }
  return true;
}

} // namespace

bool Encrypt(encrypt_context &p_EncCtx, const std::string &p_InputDir, const std::string &p_OutputPath) try {
  struct stat status{};
  bool exists{};
  if (p_OutputPath.empty() || p_OutputPath.find('\0') != std::string::npos || !ValidDestination(p_OutputPath, status, exists) || (!p_EncCtx.skip_pack && (!CheckDirectoryPath(p_InputDir) || !std::filesystem::is_directory(p_InputDir)))) {
    LOG(ERROR) << "Invalid save path";
    return false;
  }
  if (p_EncCtx.copy_ctr < -1 || (!p_EncCtx.open_psid.empty() && p_EncCtx.open_psid.size() != KEYMGR_OPEN_PSID_SIZE)) {
    LOG(ERROR) << "Invalid copy counter or Open PSID length";
    return false;
  }
  if (p_EncCtx.sig_hmac_key.size() != PFS_HASH_SIZE || (p_EncCtx.is_encrypted && (p_EncCtx.enc_data_key.size() != c_Aes128KeySizeBytes_ || p_EncCtx.enc_tweak_key.size() != c_Aes128KeySizeBytes_))) {
    LOG(ERROR) << "Invalid PFS key sizes";
    return false;
  }
  auto s_Ctx{pfs::PfsMakeContext(p_EncCtx.image_data)};
  s_Ctx.enc_tweak_key = p_EncCtx.enc_tweak_key;
  s_Ctx.enc_data_key = p_EncCtx.enc_data_key;
  s_Ctx.sig_hmac_key = p_EncCtx.sig_hmac_key;
  if (!Initialize(s_Ctx) || s_Ctx.basic_block_size != p_EncCtx.basic_block_size || s_Ctx.format != p_EncCtx.format || s_Ctx.is_signed != p_EncCtx.is_signed || (s_Ctx.is_encrypted && !p_EncCtx.is_encrypted) || s_Ctx.header->sd_key_ver != p_EncCtx.sd_key_ver) {
    LOG(ERROR) << "Invalid or mismatched PFS geometry, key version or mode";
    return false;
  }
  auto &s_Header{*s_Ctx.header};
  const auto s_Blocks{s_Header.data_block_count};
  const auto s_End{p_EncCtx.used_block_count ? p_EncCtx.used_block_count : s_Blocks};
  const auto s_Backup = FindBackup(s_Ctx);
  auto *s_Image{p_EncCtx.image_data.data()};
  if (s_End > s_Blocks || s_End <= s_Header.dinode_block_count || (!s_Ctx.is_encrypted && s_Header.nbackup && !s_Backup)) {
    LOG(ERROR) << "Invalid allocated range or missing PFS backup";
    return false;
  }
  if (p_EncCtx.backup_block != s_Backup && (!s_Ctx.is_encrypted || p_EncCtx.backup_block)) {
    LOG(ERROR) << "Invalid PFS backup block " << p_EncCtx.backup_block;
    return false;
  }
  if (s_Ctx.is_encrypted && !VerifyHeader(s_Header, s_Ctx.sig_hmac_key, p_EncCtx.hdr_sig_key)) {
    return false;
  }
  s_Ctx.block_limit = s_End;
  s_Ctx.reserved_block = s_Backup;
  Metadata s_Meta;
  if (p_EncCtx.sd_key_ver >= c_FirstAuthVersion_ && !PrepareMetadata(p_EncCtx, s_Header, s_Meta)) {
    return false;
  }
  if (!pfs::PfsParseSuperRootDirectory(s_Ctx)) {
    LOG(ERROR) << "Unable to parse super root directory";
    return false;
  }

  // Pack reads encrypted inodes. Convert allocated runs first, excluding the
  // reserved backup and any unused tail supplied by the PFS layout.
  // PFS digests cover plaintext. Finish packing and signing fresh images
  // before encrypting them so signing never has to decrypt them again.
  if (!p_EncCtx.skip_pack && !pfs::PfsPackAll(s_Ctx, p_InputDir)) {
    LOG(ERROR) << "Unable to pack save files";
    return false;
  }
  if (s_Ctx.is_signed && !pfs::PfsSignAllBlocks(s_Ctx)) {
    LOG(ERROR) << "Unable to sign PFS blocks";
    return false;
  }
  if (!s_Ctx.is_encrypted && p_EncCtx.is_encrypted) {
    s_Ctx.is_encrypted = true;
    const auto s_WriteRun = [&](uint64_t p_Start, uint64_t p_End) { return p_Start >= p_End || pfs::PfsWriteBlocks(s_Ctx, p_Start, s_Image + p_Start * s_Ctx.basic_block_size, p_End - p_Start); };
    if (!s_WriteRun(1, s_Backup ? std::min(s_Backup, s_End) : s_End) || (s_Backup && !s_WriteRun(s_Backup + 1, s_End))) {
      LOG(ERROR) << "Unable to encrypt allocated PFS blocks";
      return false;
    }
    s_Header.mode |= PFS_MODE_ENCRYPTED_FLAG;
  }
  if (!FinalizeHeader(p_EncCtx, s_Header, s_Meta)) {
    return false;
  }
  if (s_Backup) {
    std::memmove(s_Image + s_Backup * s_Ctx.basic_block_size, s_Image, s_Ctx.basic_block_size);
  }
  return WriteImage(p_EncCtx.image_data, p_OutputPath);
} catch (const std::filesystem::filesystem_error &e) {
  LOG(ERROR) << "Cannot pack save files: " << e.what();
  return false;
}

bool BuildEncryptContextFromParams(MappedBuffer &&p_ImageData, uint32_t p_SdKeyVer, const Bytes &p_OpenPsid, int64_t p_CopyCtr, encrypt_context &p_Ctx, Bytes &p_RawKeyMaterial) {
  auto s_Pfs{pfs::PfsMakeContext(p_ImageData)};
  if (p_CopyCtr < -1 || (!p_OpenPsid.empty() && p_OpenPsid.size() != KEYMGR_OPEN_PSID_SIZE) || !Initialize(s_Pfs) || s_Pfs.is_encrypted || s_Pfs.header->sd_key_ver != p_SdKeyVer) {
    LOG(ERROR) << "Invalid fresh save image or metadata";
    return false;
  }
  encrypt_context s_New{};
  s_New.backup_block = FindBackup(s_Pfs);
  if ((s_Pfs.header->nbackup && !s_New.backup_block) || !pfs::PfsParseSuperRootDirectory(s_Pfs)) {
    LOG(ERROR) << "Invalid fresh save backup or user root";
    return false;
  }
  Bytes s_Key, s_Iv;
  if (!LoadCipher(s_Key, s_Iv, &p_SdKeyVer) || (p_SdKeyVer >= c_FirstAuthVersion_ && !LoadKey(s_New.hdr_sig_key, "HDR_SIG_KEY"))) {
    return false;
  }
  Bytes s_ImageKey(c_ImageKeySize_), s_Raw;
  if (RAND_bytes(s_ImageKey.data(), static_cast<int>(s_ImageKey.size())) != 1 || AesEncryptCbcCts(s_Key.data(), s_Key.size(), s_Iv.data(), s_ImageKey.data(), s_ImageKey.size(), s_Raw) != c_ImageKeySize_) {
    LOG(ERROR) << "Cannot generate save image key";
    return false;
  }
  if (!DeriveKeys(s_ImageKey, *s_Pfs.header, s_New.enc_tweak_key, s_New.enc_data_key, s_New.sig_hmac_key)) {
    LOG(ERROR) << "Unable to prepare image keys";
    return false;
  }
  s_New.basic_block_size = s_Pfs.basic_block_size;
  s_New.sd_key_ver = p_SdKeyVer;
  s_New.is_signed = s_Pfs.is_signed;
  s_New.format = s_Pfs.format;
  s_New.open_psid = p_OpenPsid;
  s_New.copy_ctr = p_CopyCtr;
  // PfsCreateImage produces plaintext regardless of the requested output mode.
  s_New.is_encrypted = true;
  // Publish the outputs together only after all fallible preparation.
  s_New.image_data = std::move(p_ImageData);
  p_Ctx = std::move(s_New);
  p_RawKeyMaterial = std::move(s_Raw);
  return true;
}

bool CreateSealedKey(const Bytes &p_RawKeyMaterial, uint32_t p_Version, Bytes &p_SealedKeyData) {
  if (p_RawKeyMaterial.size() != c_ImageKeySize_) {
    LOG(ERROR) << "Invalid raw key material size " << p_RawKeyMaterial.size();
    return false;
  }
  std::array<unsigned char, c_AesBlockSize_> s_Iv{};
  Bytes s_Sealed;
  if (RAND_bytes(s_Iv.data(), static_cast<int>(s_Iv.size())) != 1 || !sealed_key::Encrypt(p_RawKeyMaterial.data(), p_RawKeyMaterial.size(), s_Iv.data(), s_Iv.size(), p_Version, s_Sealed)) {
    LOG(ERROR) << "Failed to create sealed key";
    return false;
  }
  p_SealedKeyData = std::move(s_Sealed);
  return true;
}

} // namespace save_data
