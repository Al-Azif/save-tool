// This is an open source non-commercial project. Dear PVS-Studio, please check it.
// PVS-Studio Static Code Analyzer for C, C++, C#, and Java: https://pvs-studio.com

/*
 * File: save_data.cc
 *
 * Summary:
 *     Save-data decryption and re-encryption pipeline.
 *
 * Description:
 *     Implements the top-level workflows for decrypting and re-encrypting
 *     save-data containers. Decrypt validates the PFS header, derives XTS/HMAC
 *     keys, verifies auth-code and Open-PSID digest, then extracts via
 *     PfsUnpackAll. Encrypt repacks files, re-encrypts blocks, recomputes
 *     signatures, and writes the output.
 *
 * Responsibilities:
 *     - Key derivation from sealed key and crypto seed
 *     - PFS header validation and HMAC verification
 *     - Auth-code parsing and re-encryption
 *     - Open-PSID digest verification and update
 *     - Full decrypt pipeline (Decrypt)
 *     - Full encrypt pipeline (Encrypt)
 *     - From-scratch save creation helpers
 *
 * Notes:
 *     Key derivation uses HMAC-SHA-256 with index 1 for encryption and index 2
 *     for signing. Block size is validated by power-of-two walk. The
 *     encrypt_context holds a full copy of image data for in-place
 *     modification.
 */

// Self
#include "save_data.h"

// C

// C++
#include <algorithm> // std::copy
#include <cstdint>   // int64_t, uint32_t, uint64_t
#include <cstring>   // std::memcmp, std::memmove, std::memset
#include <fstream>   // std::ofstream
#include <ios>       // std::ios::binary, std::ios::out, std::ios::trunc
#include <stdexcept> // std::exception
#include <string>    // std::string
#include <utility>   // std::move
#include <vector>    // std::vector

// Other libraries
#include <glog/logging.h> // LOG, VLOG
#include <openssl/rand.h> // RAND_bytes

// This Project's
#include "common.h"        // Hex, HexDump, UNUSED
#include "crypto.h"        // AesDecryptCbcCts, AesEncryptCbc, AesEncryptCbcCts, Cmac, HmacSha256
#include "key_store.h"     // key_store::GetKeyData
#include "mapped_buffer.h" // MappedBuffer
#include "pfs.h"           // pfs::ilog2_64, pfs::pfs_context, pfs::pfs_header, pfs::PfsParseSuperRootDirectory, pfs::PfsPackAll, pfs::PfsUnpackAll
#include "sealed_key.h"    // sealed_key::Encrypt

// Banned
#include "../external/banned/banned.h"

// @brief AES key size used throughout the PS4 key-manager subsystem.
#define KEYMGR_AES_KEY_SIZE 0x10

// @brief Seed size used in the PS4 key-manager key-derivation function.
#define KEYMGR_SEED_SIZE 0x10

// @brief Expected length (bytes) of the encrypted portion of a sealed key.
#define SEALED_KEY_ENCRYPTED_KEY_SIZE 0x20

// @brief Convenience macro - element count for a C-style array.
#define COUNT_OF(x) (sizeof(x) / sizeof(x[0]))

namespace save_data {

// ============================================================================
// Key derivation helpers
// ============================================================================

/*
 * @brief Derives a cryptographic sub-key via HMAC-SHA-256.
 *
 * Constructs an input buffer of `index || seed` (little-endian index, followed
 * by the seed bytes) and HMACs it with @p p_Key. This is the PS4's standard
 * key-derivation pattern for save-data:
 *   - Index 1 -> encryption key (first 16 bytes = tweak key, next 16 = data
 *                key).
 *   - Index 2 -> signing key (all 32 bytes are the HMAC key).
 *
 * @param p_Key    Master key (expected 32 bytes = two AES-128 keys).
 * @param p_Seed   Crypt seed from the PFS header (expected 16 bytes).
 * @param p_Index  Derivation index: 1 for encryption, 2 for signing.
 * @param p_Output [out] 32-byte derived key.
 * @return true on success.
 */
bool GenerateCryptoKey(const std::vector<unsigned char> &p_Key, const std::vector<unsigned char> &p_Seed, const uint32_t p_Index, std::vector<unsigned char> &p_Output) {
  std::vector<unsigned char>().swap(p_Output);

  if (p_Key.size() != 0x20) {
    LOG(ERROR) << "Invalid key size";
    LOG(ERROR) << "  Expected: " << Hex(KEYMGR_SEED_SIZE * 2);
    LOG(ERROR) << "  Actual:   " << Hex(p_Key.size());
    return false;
  }

  if (p_Seed.size() != 0x10) {
    LOG(ERROR) << "Invalid seed size";
    LOG(ERROR) << "  Expected: " << Hex(KEYMGR_SEED_SIZE);
    LOG(ERROR) << "  Actual:   " << Hex(p_Seed.size());
    return false;
  }

  if (p_Index != 1 && p_Index != 2) {
    LOG(ERROR) << "Invalid index";
    LOG(ERROR) << "  Expected: 1 or 2";
    LOG(ERROR) << "  Actual:   " << p_Index;
    return false;
  }

  // Build the derivation input: little-endian index followed by the seed.
  std::vector<unsigned char> s_Temp(sizeof(p_Index) + KEYMGR_SEED_SIZE, '\0');
  for (size_t i{0}; i < sizeof(p_Index); i++) {
    s_Temp[i] = p_Index >> (i * 8);
  }
  std::copy(p_Seed.begin(), p_Seed.begin() + KEYMGR_SEED_SIZE, s_Temp.begin() + sizeof(p_Index));

  return HmacSha256(p_Key.data(), p_Key.size(), s_Temp.data(), s_Temp.size(), p_Output);
}

/*
 * @brief Derives the encryption key (index 1) from the image key and seed.
 *
 * Convenience wrapper around GenerateCryptoKey(). The returned 32-byte key is
 * split by the caller: bytes [0..15] -> tweak key, [16..31] -> data key.
 */
bool GenerateEncryptionKey(const std::vector<unsigned char> &p_Key, const std::vector<unsigned char> &p_Seed, std::vector<unsigned char> &p_Output) {
  return GenerateCryptoKey(p_Key, p_Seed, 1, p_Output);
}

/*
 * @brief Derives the HMAC signing key (index 2) from the image key and seed.
 *
 * Convenience wrapper around GenerateCryptoKey(). The full 32-byte output is
 * used directly as the HMAC-SHA-256 key for signature verification /
 * generation.
 */
bool GenerateSigningKey(const std::vector<unsigned char> &p_Key, const std::vector<unsigned char> &p_Seed, std::vector<unsigned char> &p_Output) {
  return GenerateCryptoKey(p_Key, p_Seed, 2, p_Output);
}

// ============================================================================
// Auth-code parsing
// ============================================================================

/*
 * @brief Parses and decrypts the auth-code block from a save-data buffer.
 *
 * The auth-code is an encrypted block located at a fixed offset
 * (SD_AUTH_CODE_OFFSET) within the save-data image. It contains:
 *   - Magic value (0x792B1AC1BB9B9A45) for validation.
 *   - Version fields (must be <= 1.1).
 *   - Encrypted payload (`sd_auth_code_info`), decrypted here with
 *     AUTH_CODE_KEY via AES-CBC-CTS.
 *
 * The decrypted info contains PFS header hashes, the copy counter, and
 * other metadata used to verify save integrity.
 *
 * @param p_Input      Full save-data buffer.
 * @param p_AuthInfo   [out] Decrypted auth-code info structure.
 * @param p_HasAuthInfo [out] Set to true if an auth-code was found and parsed;
 *                      false otherwise.
 * @return true on success (or if no auth-code is present).
 */
bool ParseAuthCode(const unsigned char *p_Data, size_t p_DataLen, sd_auth_code_info *p_AuthInfo, bool &p_HasAuthInfo) {
  p_HasAuthInfo = false;

  if (p_DataLen < SD_AUTH_CODE_OFFSET + sizeof(*p_AuthInfo)) {
    LOG(ERROR) << "Input file size is too small to be valid (" << p_DataLen << " bytes)";
    return false;
  }

  const sd_auth_code *s_AuthCode{reinterpret_cast<const sd_auth_code *>(p_Data + SD_AUTH_CODE_OFFSET)};

  // Validate auth-code magic (stored as big-endian on disk).
  const uint64_t s_AuthCodeMagic{__builtin_bswap64(0x792B1AC1BB9B9A45)}; // Endian swapped
  if (std::memcmp(&s_AuthCode->magic, &s_AuthCodeMagic, sizeof(s_AuthCode->magic)) != 0) {
    // sd_key_ver <= 2 saves do not have an auth code block at all; the entire
    // region is zeroed. Treat an all-zero magic as a normal "no auth code
    // present" condition rather than an error.
    const uint64_t s_Zero{0};
    if (std::memcmp(&s_AuthCode->magic, &s_Zero, sizeof(s_AuthCode->magic)) == 0) {
      VLOG(1) << "No auth code present (magic is zero)";
      return true;
    }
    LOG(ERROR) << "Invalid auth code magic";
    LOG(ERROR) << "  Expected: " << Hex(__builtin_bswap64(s_AuthCodeMagic));
    LOG(ERROR) << "  Actual:   " << Hex(__builtin_bswap64(s_AuthCode->magic));
    return false;
  }

  p_HasAuthInfo = true;

  // Version check - only versions up to 1.1 are supported.
  if (s_AuthCode->version_major > 1 || s_AuthCode->version_minor > 1) {
    LOG(ERROR) << "Unsupported auth code version(s)";
    LOG(ERROR) << "  Expected:";
    LOG(ERROR) << "    Major: <=1";
    LOG(ERROR) << "    Minor: <=1";
    LOG(ERROR) << "  Actual:";
    LOG(ERROR) << "    Major: " << s_AuthCode->version_major;
    LOG(ERROR) << "    Minor: " << s_AuthCode->version_minor;
    return false;
  }

  // Retrieve the auth-code decryption key from the key store.
  std::vector<unsigned char> s_AuthCodeKey;
  try {
    s_AuthCodeKey = key_store::GetKeyData("SAVE_DATA", "AUTH_CODE_KEY");
  } catch (const std::exception &e) {
    LOG(ERROR) << "Failed to retrieve AUTH_CODE_KEY: " << e.what();
    return false;
  }
  VLOG(3) << "AUTH_CODE_KEY:\n" << HexDump(s_AuthCodeKey.data(), s_AuthCodeKey.size());

  if (s_AuthCodeKey.empty()) { // Should be caught by exception, this should technically never be reached
    LOG(ERROR) << "Retrieved AUTH_CODE_KEY is empty.";
    return false;
  }

  // Decrypt the auth-code payload (AES-CBC-CTS).
  std::vector<unsigned char> s_Output;
  if (AesDecryptCbcCts(s_AuthCodeKey.data(), s_AuthCodeKey.size(), s_AuthCode->iv, s_AuthCode->data, sizeof(s_AuthCode->data), s_Output) != sizeof(s_AuthCode->data)) {
    LOG(ERROR) << "Unable to decrypt auth code info";
    return false;
  }
  std::memmove(p_AuthInfo, s_Output.data(), sizeof(*p_AuthInfo));

  return true;
}

// ============================================================================
// Helper implementations
// ============================================================================

bool VerifyOpenPsidDigest(const unsigned char *p_Data, size_t p_DataLen, const std::vector<unsigned char> &p_OpenPsid, bool *p_OutMatch) {
  if (p_OutMatch) {
    *p_OutMatch = false;
  }

  if (p_DataLen < sizeof(pfs::pfs_header)) {
    return false;
  }

  // We'll work on a local copy of the header's info_data block since it may
  // need to be decrypted later. Do *not* alter the caller's buffer.
  const pfs::pfs_header *s_HeaderPtr = reinterpret_cast<const pfs::pfs_header *>(p_Data);
  pfs::sd_info_data s_InfoData;
  std::memmove(&s_InfoData, &s_HeaderPtr->info_data, sizeof(s_InfoData));

  // No PSID provided is not an error; simply report no match.
  if (p_OpenPsid.empty()) {
    return true;
  }

  if (p_OpenPsid.size() != KEYMGR_OPEN_PSID_SIZE) {
    // Size mismatch - caller may want to log this as a warning but it's not
    // treated as a crypto failure.
    return true;
  }

  // Compute the CMAC up front so we can compare against the header directly.
  std::vector<unsigned char> s_SigKey;
  try {
    s_SigKey = key_store::GetKeyData("SAVE_DATA", "OPEN_PSID_SIG_KEY");
  } catch (const std::exception &e) {
    LOG(ERROR) << "Failed to retrieve OPEN_PSID_SIG_KEY: " << e.what();
    return false;
  }
  VLOG(3) << "OPEN_PSID_SIG_KEY:\n" << HexDump(s_SigKey.data(), s_SigKey.size());

  if (s_SigKey.empty()) { // Should be caught by exception, this should technically never be reached
    LOG(ERROR) << "Retrieved OPEN_PSID_SIG_KEY is empty.";
    return false;
  }

  std::vector<unsigned char> s_Hash;
  if (!Cmac(s_SigKey.data(), s_SigKey.size(), p_OpenPsid.data(), p_OpenPsid.size(), s_Hash)) {
    return false;
  }

  // Fast path: if the header already contains the plaintext digest we can
  // answer immediately. This handles the case where the caller has already
  // decrypted `info_data` (e.g. the Decrypt() pipeline) and avoids performing
  // a redundant decryption below.
  if (std::memcmp(s_Hash.data(), s_HeaderPtr->info_data.open_psid_digest, s_Hash.size()) == 0) {
    if (p_OutMatch) {
      *p_OutMatch = true;
    }
    return true;
  }

  // Digest did not match the plaintext value in the header. We may be able to
  // recover a plaintext digest by decrypting the info_data block that is
  // sometimes stored inside a valid auth-code. Parsing the auth-code is not
  // fatal; if parsing fails we simply treat the situation as "no auth code"
  // and report a mismatch.
  bool s_Match{false};
  sd_auth_code_info s_AuthInfo; // Will only be consulted if s_HasAuth becomes true
  bool s_HasAuth{false};

  if (ParseAuthCode(p_Data, p_DataLen, &s_AuthInfo, s_HasAuth) && s_HasAuth) {
    // Decrypt the info_data block using the HDR_DATA_KEY/IV pair. This is the
    // same logic used by Decrypt() earlier in the pipeline. Any failure during
    // decryption leaves `match` set to false.
    std::vector<unsigned char> s_HeaderDataKey;
    try {
      s_HeaderDataKey = key_store::GetKeyData("SAVE_DATA", "HDR_DATA_KEY");
    } catch (const std::exception &e) {
      s_HeaderDataKey.clear();
    }

    std::vector<unsigned char> s_HeaderDataIv;
    try {
      s_HeaderDataIv = key_store::GetKeyData("SAVE_DATA", "HDR_DATA_IV");
    } catch (const std::exception &e) {
      s_HeaderDataIv.clear();
    }

    if (!s_HeaderDataKey.empty() && !s_HeaderDataIv.empty()) {
      std::vector<unsigned char> s_Decrypted;
      if (AesDecryptCbcCts(s_HeaderDataKey.data(), s_HeaderDataKey.size(), s_HeaderDataIv.data(), reinterpret_cast<unsigned char *>(&s_InfoData), sizeof(s_InfoData), s_Decrypted) == sizeof(s_InfoData)) {
        std::memmove(&s_InfoData, s_Decrypted.data(), sizeof(s_InfoData));
        s_Match = (std::memcmp(s_Hash.data(), s_InfoData.open_psid_digest, s_Hash.size()) == 0);
      }
    }
  }

  if (p_OutMatch) {
    *p_OutMatch = s_Match;
  }

  return true;
}

// ============================================================================
// Decryption pipeline
// ============================================================================

/*
 * @brief Decrypts a PS4 save-data container and extracts its files.
 *
 * High-level workflow:
 *   1. Validate the PFS header magic and image size.
 *   2. Retrieve the content key and IV from the key store (indexed by
 *      `sd_key_ver` from the PFS header).
 *   3. Decrypt the sealed key -> image key, then derive the XTS encryption and
 *      HMAC signing sub-keys.
 *   4. Optionally verify the header signature (for key versions > 2).
 *   5. Parse and optionally verify the auth-code block (Open-PSID digest, PFS
 *      header hashes, copy counter, ShellUI PAID).
 *   6. Set up the PFS context (format, block sizes, encryption state).
 *   7. Parse the super-root directory to find the user-root inode.
 *   8. Extract all files via pfs::PfsUnpackAll().
 *
 * @param p_Input     Raw save-data image (PFS container).
 * @param p_SealedKey Decrypted sealed key (32 bytes).
 * @param p_OutputDir Directory to extract files into.
 * @param p_OpenPsid  Optional Open PSID for digest verification.
 * @return true on success.
 */
bool Decrypt(MappedBuffer &&p_Input, const std::vector<unsigned char> &p_SealedKey, const std::string &p_OutputDir, const std::vector<unsigned char> &p_OpenPsid) {
  if (p_Input.size() < sizeof(pfs::pfs_header)) {
    LOG(ERROR) << "Input file size is too small to be valid. (" << p_Input.size() << " bytes)";
    return false;
  }

  if (p_SealedKey.size() != SEALED_KEY_ENCRYPTED_KEY_SIZE) {
    LOG(ERROR) << "Invalid sealed key size";
    LOG(ERROR) << "  Expected: " << Hex(SEALED_KEY_ENCRYPTED_KEY_SIZE);
    LOG(ERROR) << "  Actual:   " << Hex(p_SealedKey.size());
    return false;
  }

  pfs::pfs_header *s_Header{reinterpret_cast<pfs::pfs_header *>(p_Input.data())};

  // --- PFS header magic validation ------------------------------------------
  const uint64_t s_PfsMagic{__builtin_bswap64(0x0B2A330100000000)}; // Endian swapped
  if (std::memcmp(&s_Header->magic, &s_PfsMagic, sizeof(s_Header->magic)) != 0) {
    LOG(ERROR) << "Invalid PFS magic";
    LOG(ERROR) << "  Expected: " << Hex(__builtin_bswap64(s_PfsMagic));
    LOG(ERROR) << "  Actual:   " << Hex(__builtin_bswap64(s_Header->magic));
    return false;
  }

  // TODO: This is being rounded up? Page size?
  if (s_Header->data_block_count * s_Header->basic_block_size != p_Input.size()) {
    LOG(ERROR) << "Invalid input file size";
    LOG(ERROR) << "  Expected: " << s_Header->data_block_count * s_Header->basic_block_size << " bytes";
    LOG(ERROR) << "  Actual:   " << p_Input.size() << " bytes";
    return false;
  }

  // --- Key retrieval and derivation -----------------------------------------

  // Retrieve the per-firmware content key for this save's sd_key_ver.
  std::vector<unsigned char> s_ContentKey;
  try {
    s_ContentKey = key_store::GetKeyData("SAVE_DATA", "CONTENT_KEY", s_Header->sd_key_ver);
  } catch (const std::exception &e) {
    // TODO: This message isn't always the reason why we got here
    LOG(ERROR) << "Content key index out of range (Index: " << s_Header->sd_key_ver << ")";
    LOG(ERROR) << "  This could be a new, missing, or mislabeled key... or a corrupt save file";
    return false;
  }
  VLOG(3) << "s_ContentKey:\n" << HexDump(s_ContentKey.data(), s_ContentKey.size());

  if (s_ContentKey.empty()) { // Should be caught by exception, this should technically never be reached
    LOG(ERROR) << "Retrieved CONTENT_KEY is empty.";
    return false;
  }

  std::vector<unsigned char> s_ContentIV;
  try {
    s_ContentIV = key_store::GetKeyData("SAVE_DATA", "CONTENT_IV");
  } catch (const std::exception &e) {
    LOG(ERROR) << "Failed to retrieve CONTENT_IV: " << e.what();
    return false;
  }
  VLOG(3) << "s_ContentIV:\n" << HexDump(s_ContentIV.data(), s_ContentIV.size());

  if (s_ContentIV.empty()) { // Should be caught by exception, this should technically never be reached
    LOG(ERROR) << "Retrieved CONTENT_IV is empty.";
    return false;
  }

  std::vector<unsigned char> s_Seed;
  std::vector<unsigned char> s_ImageKey;
  std::vector<unsigned char> s_MKey{p_SealedKey};
  std::vector<unsigned char> s_EncTweakKey;
  std::vector<unsigned char> s_EncDataKey;
  std::vector<unsigned char> s_SigHmacKey;

  // Copy the crypt seed from the PFS header.
  s_Seed.insert(s_Seed.begin(), s_Header->crypt_seed, s_Header->crypt_seed + sizeof(s_Header->crypt_seed));

  // Decrypt the sealed key -> image key.
  if (AesDecryptCbcCts(s_ContentKey.data(), s_ContentKey.size(), s_ContentIV.data(), s_MKey.data(), s_MKey.size(), s_ImageKey) != s_MKey.size()) {
    LOG(ERROR) << "Unable to decrypt image key";
    return false;
  }

  // Derive the encryption sub-keys (index 1).
  std::vector<unsigned char> s_TempKey;
  if (!GenerateEncryptionKey(s_ImageKey, s_Seed, s_TempKey)) {
    LOG(ERROR) << "Unable to generate decryption keys";
    return false;
  }
  // First half -> tweak key; second half -> data key.
  s_EncTweakKey.insert(s_EncTweakKey.begin(), s_TempKey.begin(), s_TempKey.begin() + KEYMGR_AES_KEY_SIZE);
  s_EncDataKey.insert(s_EncDataKey.begin(), s_TempKey.begin() + KEYMGR_AES_KEY_SIZE, s_TempKey.begin() + KEYMGR_AES_KEY_SIZE * 2);

  // Derive the HMAC signing key (index 2).
  if (!GenerateSigningKey(s_ImageKey, s_Seed, s_TempKey)) {
    LOG(ERROR) << "Unable to generate signing key";
    return false;
  }
  s_SigHmacKey.insert(s_SigHmacKey.begin(), s_TempKey.begin(), s_TempKey.end());

  VLOG(3) << "s_Seed:\n" << HexDump(s_Seed.data(), s_Seed.size());
  VLOG(3) << "s_ImageKey:\n" << HexDump(s_ImageKey.data(), s_ImageKey.size());
  VLOG(3) << "s_MKey:\n" << HexDump(s_MKey.data(), s_MKey.size());
  VLOG(3) << "s_EncTweakKey:\n" << HexDump(s_EncTweakKey.data(), s_EncTweakKey.size());
  VLOG(3) << "s_EncDataKey:\n" << HexDump(s_EncDataKey.data(), s_EncDataKey.size());
  VLOG(3) << "s_SigHmacKey:\n" << HexDump(s_SigHmacKey.data(), s_SigHmacKey.size());

  // --- Header signature verification (key versions > 2) ---------------------
  if (s_Header->sd_key_ver > 2) {
    std::vector<unsigned char> s_HdrSigKey;
    try {
      s_HdrSigKey = key_store::GetKeyData("SAVE_DATA", "HDR_SIG_KEY");
    } catch (const std::exception &e) {
      LOG(ERROR) << "Failed to retrieve HDR_SIG_KEY: " << e.what();
      return false;
    }
    VLOG(3) << "HDR_SIG_KEY:\n" << HexDump(s_HdrSigKey.data(), s_HdrSigKey.size());

    if (s_HdrSigKey.empty()) { // Should be caught by exception, this should technically never be reached
      LOG(ERROR) << "Retrieved HDR_SIG_KEY is empty.";
      return false;
    }

    // Compute HMAC-SHA-256 over the header (excluding the bottom signature
    // field itself) and compare with the stored signature.
    std::vector<unsigned char> s_Hash;
    if (!HmacSha256(s_HdrSigKey.data(), s_HdrSigKey.size(), reinterpret_cast<unsigned char *>(s_Header), sizeof(*s_Header) - sizeof(s_Header->bottom_signature), s_Hash)) {
      LOG(ERROR) << "Unable to generate HMAC for save data header signature";
      return false;
    }
    if (std::memcmp(s_Hash.data(), s_Header->bottom_signature, s_Hash.size()) != 0) {
      LOG(ERROR) << "Invalid save data header signature";
      LOG(ERROR) << "  Expected: " << HexDump(s_Hash.data(), s_Hash.size());
      LOG(ERROR) << "  Actual:   " << HexDump(s_Header->bottom_signature, s_Hash.size());
      return false;
    }
  }

  // --- Auth-code verification -----------------------------------------------
  sd_auth_code_info s_AuthCodeInfo;
  std::memset(&s_AuthCodeInfo, '\0', sizeof(s_AuthCodeInfo));
  bool s_HasAuthCode{false};
  if (!ParseAuthCode(p_Input.data(), p_Input.size(), &s_AuthCodeInfo, s_HasAuthCode)) {
    LOG(WARNING) << "Unable to parse auth code";
  } else if (s_HasAuthCode) {
    // Decrypt the header's info_data block to access the Open-PSID digest,
    // partial IDPS, and PAID values stored inside it.
    std::vector<unsigned char> s_HdrDataKey;
    try {
      s_HdrDataKey = key_store::GetKeyData("SAVE_DATA", "HDR_DATA_KEY");
    } catch (const std::exception &e) {
      LOG(ERROR) << "Failed to retrieve HDR_DATA_KEY: " << e.what();
      return false;
    }
    VLOG(3) << "HDR_DATA_KEY:\n" << HexDump(s_HdrDataKey.data(), s_HdrDataKey.size());

    if (s_HdrDataKey.empty()) { // Should be caught by exception, this should technically never be reached
      LOG(ERROR) << "Retrieved HDR_DATA_KEY is empty.";
      return false;
    }

    std::vector<unsigned char> s_HdrDataIv;
    try {
      s_HdrDataIv = key_store::GetKeyData("SAVE_DATA", "HDR_DATA_IV");
    } catch (const std::exception &e) {
      LOG(ERROR) << "Failed to retrieve HDR_DATA_IV: " << e.what();
      return false;
    }
    VLOG(3) << "HDR_DATA_IV:\n" << HexDump(s_HdrDataIv.data(), s_HdrDataIv.size());

    if (s_HdrDataIv.empty()) { // Should be caught by exception, this should technically never be reached
      LOG(ERROR) << "Retrieved HDR_DATA_IV is empty.";
      return false;
    }

    // Decrypt info_data in-place so subsequent fields can be inspected.
    std::vector<unsigned char> s_Output;
    if (AesDecryptCbcCts(s_HdrDataKey.data(), s_HdrDataKey.size(), s_HdrDataIv.data(), reinterpret_cast<unsigned char *>(&s_Header->info_data), sizeof(s_Header->info_data), s_Output) != sizeof(s_Header->info_data)) {
      LOG(ERROR) << "Unable to decrypt header info data";
      return false;
    }
    std::memmove(&s_Header->info_data, s_Output.data(), sizeof(s_Header->info_data));

    // Cross-check the two PFS header hashes stored in the auth-code against
    // the header's own hash field.
    if (std::memcmp(s_AuthCodeInfo.pfs_hdr_hash1, s_Header->header_hash, sizeof(s_AuthCodeInfo.pfs_hdr_hash1)) != 0) {
      LOG(WARNING) << "Invalid PFS header #1 hash in auth code";
      LOG(WARNING) << "  Expected: " << HexDump(s_Header->header_hash, sizeof(s_Header->header_hash));
      LOG(WARNING) << "  Actual:   " << HexDump(s_AuthCodeInfo.pfs_hdr_hash1, sizeof(s_AuthCodeInfo.pfs_hdr_hash1));
    }

    if (std::memcmp(s_AuthCodeInfo.pfs_hdr_hash2, s_Header->header_hash, sizeof(s_AuthCodeInfo.pfs_hdr_hash2)) != 0) {
      LOG(WARNING) << "Invalid PFS header #2 hash in auth code";
      LOG(WARNING) << "  Expected: " << HexDump(s_Header->header_hash, sizeof(s_Header->header_hash));
      LOG(WARNING) << "  Actual:   " << HexDump(s_AuthCodeInfo.pfs_hdr_hash2, sizeof(s_AuthCodeInfo.pfs_hdr_hash2));
    }

    VLOG(2) << "s_AuthCodeInfo:\n" << HexDump(&s_AuthCodeInfo, sizeof(s_AuthCodeInfo));
    VLOG(2) << "s_Header.info_data:\n" << HexDump(&s_Header->info_data, sizeof(s_Header->info_data));

    LOG(INFO) << "Open PSID Digest:\n" << HexDump(&s_Header->info_data.open_psid_digest, sizeof(s_Header->info_data.open_psid_digest));
    LOG(INFO) << "Partial IDPS:\n" << HexDump(&s_Header->info_data.partial_idps, sizeof(s_Header->info_data.partial_idps));
    LOG(INFO) << "Game PAID: " << Hex(s_Header->info_data.game_paid, false);
    LOG(INFO) << "ShellUI PAID: " << Hex(s_Header->info_data.shellui_paid, false);
    LOG(INFO) << "PFS Header Hash #1:\n" << HexDump(&s_AuthCodeInfo.pfs_hdr_hash1, sizeof(s_AuthCodeInfo.pfs_hdr_hash1));
    LOG(INFO) << "PFS Header Hash #2:\n" << HexDump(&s_AuthCodeInfo.pfs_hdr_hash2, sizeof(s_AuthCodeInfo.pfs_hdr_hash2));
    LOG(INFO) << "Copy Counter: " << s_AuthCodeInfo.copy_ctr;

    // This isn't required, but can be used to verify the save file belongs to
    // the user's console. Delegate to the new public helper so callers outside
    // of SaveDataController can perform the same check.
    if (!p_OpenPsid.empty()) {
      if (p_OpenPsid.size() != KEYMGR_OPEN_PSID_SIZE) {
        LOG(WARNING) << "Invalid Open PSID size, skipping verification";
      }
      bool psidMatch{false};
      if (!VerifyOpenPsidDigest(p_Input.data(), p_Input.size(), p_OpenPsid, &psidMatch)) {
        LOG(WARNING) << "Unable to verify Open PSID digest";
      } else if (!psidMatch) {
        LOG(WARNING) << "Open PSID digest does not match";
        // TODO: Should we have a function to get the OpenPSID digest rather than a verification function so we can print the output here?
        // LOG(WARNING) << "  Expected: " << HexDump(s_Expected.data(), s_Expected.size());
        // LOG(WARNING) << "  Actual:   " << HexDump(&s_Header->info_data.open_psid_digest, sizeof(s_Header->info_data.open_psid_digest));
      } else {
        LOG(INFO) << "Open PSID matches save";
      }
    }

    // Sanity-check the ShellUI PAID against known valid values.
    if (s_Header->info_data.shellui_paid != 0x0000000000000000 && //
        s_Header->info_data.shellui_paid != 0x3800000000000010 && // SHELLCORE
        s_Header->info_data.shellui_paid != 0x380000000000000F && // SHELLUI
        s_Header->info_data.shellui_paid != 0x3800000000000015 && // NPXS21003
        s_Header->info_data.shellui_paid != 0x3800000000000033    // SECURE UI PROCESS
    ) {
      LOG(WARNING) << "Unexpected ShellUI PAID ( " << Hex(s_Header->info_data.shellui_paid, false) << ")";
    }
  } else {
    LOG(INFO) << "No auth code present (sd_key_ver=" << s_Header->sd_key_ver << ")";
  }

  // --- PFS context initialisation -------------------------------------------

  bool s_IsEncrypted{(s_Header->mode & PFS_MODE_ENCRYPTED_FLAG) != 0};
  bool s_IsSigned{(s_Header->mode & PFS_MODE_SIGNED_FLAG) != 0};

  // Validate that the basic block size is a supported power of two.
  {
    size_t s_TestBlockSize{PFS_MIN_BLOCK_SIZE};
    bool s_Found{false};
    while (s_TestBlockSize <= PFS_MAX_BLOCK_SIZE) {
      if (s_TestBlockSize == s_Header->basic_block_size) {
        s_Found = true;
        break;
      }
      s_TestBlockSize *= 2;
    }
    if (!s_Found) {
      LOG(ERROR) << "Unsupported basic block size: " << Hex(s_Header->basic_block_size);
      return false;
    }
  }

  // Build the PFS context with all derived keys and size parameters.
  pfs::pfs_context s_Ctx{p_Input, s_Header, 0, 0, 0, 0, 0, 0, pfs::PFS_FORMAT_32, false, false, 0, 0, 0, 0, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, 0, 0};

  s_Ctx.basic_block_size = s_Header->basic_block_size;
  s_Ctx.basic_block_mask = ~(s_Ctx.basic_block_size - 1);
  s_Ctx.basic_block_qmask = ~s_Ctx.basic_block_mask;
  s_Ctx.basic_block_size_shift = pfs::ilog2_64(s_Ctx.basic_block_size);

  s_Ctx.encdec_sector_size = PFS_ENCDEC_SECTOR_SIZE;
  s_Ctx.encdec_sector_size_shift = PFS_ENCDEC_SECTOR_SIZE_SHIFT;

  s_Ctx.is_encrypted = s_IsEncrypted;
  s_Ctx.is_signed = s_IsSigned;
  s_Ctx.enc_tweak_key = s_EncTweakKey;
  s_Ctx.enc_data_key = s_EncDataKey;
  s_Ctx.sig_hmac_key = s_SigHmacKey;

  // Pre-build the concatenated XTS key and sector scratch buffer.
  s_Ctx.xts_key.reserve(s_Ctx.enc_data_key.size() + s_Ctx.enc_tweak_key.size());
  s_Ctx.xts_key.insert(s_Ctx.xts_key.end(), s_Ctx.enc_data_key.begin(), s_Ctx.enc_data_key.end());
  s_Ctx.xts_key.insert(s_Ctx.xts_key.end(), s_Ctx.enc_tweak_key.begin(), s_Ctx.enc_tweak_key.end());
  s_Ctx.sector_scratch.resize(PFS_ENCDEC_SECTOR_SIZE);

  // Pre-allocate PFS scratch buffers to avoid per-call heap allocations.
  s_Ctx.dinode_scratch.resize(s_Ctx.basic_block_size);
  s_Ctx.indirect_scratch_0.resize(s_Ctx.basic_block_size);
  s_Ctx.indirect_scratch_1.resize(s_Ctx.basic_block_size);
  s_Ctx.file_read_scratch.resize(s_Ctx.basic_block_size * 2);

  // Determine PFS format variant and set struct sizes accordingly.
  s_Ctx.format = static_cast<pfs::pfs_format>(s_Header->mode & PFS_MODE_FORMAT_MASK);

  switch (s_Ctx.format) {
  case pfs::PFS_FORMAT_32:
    LOG(INFO) << "PFS Format: PFS_FORMAT_32";
    s_Ctx.dinode_struct_size = PFS_DINODE_TOP_STRUCT_SIZE + PFS_DINODE32_STRUCT_SIZE;
    s_Ctx.block_info_struct_size = sizeof(pfs::pfs_block32);
    break;
  case pfs::PFS_FORMAT_32_SIGNED:
    LOG(INFO) << "PFS Format: PFS_FORMAT_32_SIGNED";
    s_Ctx.dinode_struct_size = PFS_DINODE_TOP_STRUCT_SIZE + PFS_SDINODE32_STRUCT_SIZE;
    s_Ctx.block_info_struct_size = sizeof(pfs::pfs_sblock32);
    break;
  case pfs::PFS_FORMAT_64:
    LOG(INFO) << "PFS Format: PFS_FORMAT_64";
    s_Ctx.dinode_struct_size = PFS_DINODE_TOP_STRUCT_SIZE + PFS_DINODE64_STRUCT_SIZE;
    s_Ctx.block_info_struct_size = sizeof(pfs::pfs_block64);
    break;
  case pfs::PFS_FORMAT_64_SIGNED:
    LOG(INFO) << "PFS Format: PFS_FORMAT_64_SIGNED";
    s_Ctx.dinode_struct_size = PFS_DINODE_TOP_STRUCT_SIZE + PFS_SDINODE64_STRUCT_SIZE;
    s_Ctx.block_info_struct_size = sizeof(pfs::pfs_sblock64);
    break;
  default:
    LOG(ERROR) << "PFS Format: Unsupported (" << (s_Header->mode & PFS_MODE_FORMAT_MASK) << ")";
    return false;
  }

  // Compute derived block/inode counts from the struct sizes.
  s_Ctx.indirect_ptrs_per_block = s_Ctx.basic_block_size / s_Ctx.block_info_struct_size;
  s_Ctx.inodes_per_block = s_Ctx.basic_block_size / s_Ctx.dinode_struct_size;

  int64_t s_IndirectPtrCount{static_cast<int64_t>(s_Ctx.indirect_ptrs_per_block)};
  for (size_t i{0}; i < COUNT_OF(s_Ctx.indirect_ptrs_per_block_for_level); ++i) {
    s_Ctx.indirect_ptrs_per_block_for_level[i] = s_IndirectPtrCount;
    s_IndirectPtrCount *= s_Ctx.indirect_ptrs_per_block;
  }

  s_Ctx.super_root_dir_ino = static_cast<uint32_t>(s_Header->super_root_dir_ino);
  s_Ctx.user_root_dir_ino = 0;

  LOG(INFO) << "PFS block size: " << Hex(s_Ctx.basic_block_size);
  LOG(INFO) << "PFS encrypted: " << (s_Ctx.is_encrypted ? "yes" : "no");
  LOG(INFO) << "PFS signed: " << (s_Ctx.is_signed ? "yes" : "no");
  LOG(INFO) << "PFS dinode count: " << s_Header->dinode_count;
  LOG(INFO) << "PFS data block count: " << s_Header->data_block_count;
  LOG(INFO) << "PFS super root dir ino: " << s_Ctx.super_root_dir_ino;

  // --- Parse super root and extract files -----------------------------------

  if (!pfs::PfsParseSuperRootDirectory(s_Ctx)) {
    LOG(ERROR) << "Unable to parse super root directory";
    return false;
  }

  if (!pfs::PfsUnpackAll(s_Ctx, p_OutputDir)) {
    LOG(ERROR) << "Unable to extract PFS files";
    return false;
  }

  LOG(INFO) << "PFS extraction complete";
  return true;
}

// ============================================================================
// Encryption / packing pipeline
// ============================================================================

/*
 * @brief Repacks modified files into a PFS image and writes it to disk.
 *
 * High-level workflow:
 *   1. Set up a PFS context from the encrypt context's cached parameters.
 *   2. Parse the super-root directory to find the user-root inode.
 *   3. Pack all files from @p p_InputDir into the PFS image via
 *      pfs::PfsPackAll().
 *   4. Optionally update the Open-PSID digest (if a new PSID was provided in
 *      the encrypt context).
 *   5. Optionally update the auth-code copy counter.
 *   6. Re-sign the header (for key versions > 2).
 *   7. Write the final image to @p p_OutputPath.
 *
 * @param p_EncCtx    Encrypt context (built by BuildEncryptContextFromParams).
 * @param p_InputDir  Directory containing modified files.
 * @param p_OutputPath Destination path for the re-encrypted save.
 * @return true on success.
 */
bool Encrypt(encrypt_context &p_EncCtx, const std::string &p_InputDir, const std::string &p_OutputPath) {
  if (p_EncCtx.image_data.size() < sizeof(pfs::pfs_header)) {
    LOG(ERROR) << "Image data is too small to be valid. (" << p_EncCtx.image_data.size() << " bytes)";
    return false;
  }

  pfs::pfs_header *s_Header{reinterpret_cast<pfs::pfs_header *>(p_EncCtx.image_data.data())};

  // --- PFS context initialisation (mirrors Decrypt's setup) -----------------
  pfs::pfs_context s_Ctx{p_EncCtx.image_data, s_Header, 0, 0, 0, 0, 0, 0, pfs::PFS_FORMAT_32, false, false, 0, 0, 0, 0, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, 0, 0};

  s_Ctx.basic_block_size = p_EncCtx.basic_block_size;
  s_Ctx.basic_block_mask = ~(s_Ctx.basic_block_size - 1);
  s_Ctx.basic_block_qmask = ~s_Ctx.basic_block_mask;
  s_Ctx.basic_block_size_shift = pfs::ilog2_64(s_Ctx.basic_block_size);

  s_Ctx.encdec_sector_size = PFS_ENCDEC_SECTOR_SIZE;
  s_Ctx.encdec_sector_size_shift = PFS_ENCDEC_SECTOR_SIZE_SHIFT;

  // Determine whether the image is CURRENTLY encrypted by inspecting the
  // header mode, not the desired output state in p_EncCtx. For the old repack
  // flow the image is already encrypted (flag set); for from-scratch images
  // produced by PfsCreateImage the data is plaintext (flag clear).
  bool s_ImageIsPlaintext{(s_Header->mode & PFS_MODE_ENCRYPTED_FLAG) == 0};
  s_Ctx.is_encrypted = !s_ImageIsPlaintext;
  s_Ctx.is_signed = p_EncCtx.is_signed;
  s_Ctx.enc_tweak_key = p_EncCtx.enc_tweak_key;
  s_Ctx.enc_data_key = p_EncCtx.enc_data_key;
  s_Ctx.sig_hmac_key = p_EncCtx.sig_hmac_key;

  // Pre-build the concatenated XTS key and sector scratch buffer.
  s_Ctx.xts_key.reserve(s_Ctx.enc_data_key.size() + s_Ctx.enc_tweak_key.size());
  s_Ctx.xts_key.insert(s_Ctx.xts_key.end(), s_Ctx.enc_data_key.begin(), s_Ctx.enc_data_key.end());
  s_Ctx.xts_key.insert(s_Ctx.xts_key.end(), s_Ctx.enc_tweak_key.begin(), s_Ctx.enc_tweak_key.end());
  s_Ctx.sector_scratch.resize(PFS_ENCDEC_SECTOR_SIZE);

  // Pre-allocate PFS scratch buffers to avoid per-call heap allocations.
  s_Ctx.dinode_scratch.resize(s_Ctx.basic_block_size);
  s_Ctx.indirect_scratch_0.resize(s_Ctx.basic_block_size);
  s_Ctx.indirect_scratch_1.resize(s_Ctx.basic_block_size);
  s_Ctx.file_read_scratch.resize(s_Ctx.basic_block_size * 2);

  s_Ctx.format = p_EncCtx.format;

  switch (s_Ctx.format) {
  case pfs::PFS_FORMAT_32:
    s_Ctx.dinode_struct_size = PFS_DINODE_TOP_STRUCT_SIZE + PFS_DINODE32_STRUCT_SIZE;
    s_Ctx.block_info_struct_size = sizeof(pfs::pfs_block32);
    break;
  case pfs::PFS_FORMAT_32_SIGNED:
    s_Ctx.dinode_struct_size = PFS_DINODE_TOP_STRUCT_SIZE + PFS_SDINODE32_STRUCT_SIZE;
    s_Ctx.block_info_struct_size = sizeof(pfs::pfs_sblock32);
    break;
  case pfs::PFS_FORMAT_64:
    s_Ctx.dinode_struct_size = PFS_DINODE_TOP_STRUCT_SIZE + PFS_DINODE64_STRUCT_SIZE;
    s_Ctx.block_info_struct_size = sizeof(pfs::pfs_block64);
    break;
  case pfs::PFS_FORMAT_64_SIGNED:
    s_Ctx.dinode_struct_size = PFS_DINODE_TOP_STRUCT_SIZE + PFS_SDINODE64_STRUCT_SIZE;
    s_Ctx.block_info_struct_size = sizeof(pfs::pfs_sblock64);
    break;
  default:
    LOG(ERROR) << "PFS Format: Unsupported (" << static_cast<int>(s_Ctx.format) << ")";
    return false;
  }

  s_Ctx.indirect_ptrs_per_block = s_Ctx.basic_block_size / s_Ctx.block_info_struct_size;
  s_Ctx.inodes_per_block = s_Ctx.basic_block_size / s_Ctx.dinode_struct_size;

  int64_t s_IndirectPtrCount{static_cast<int64_t>(s_Ctx.indirect_ptrs_per_block)};
  for (size_t i{0}; i < COUNT_OF(s_Ctx.indirect_ptrs_per_block_for_level); ++i) {
    s_Ctx.indirect_ptrs_per_block_for_level[i] = s_IndirectPtrCount;
    s_IndirectPtrCount *= s_Ctx.indirect_ptrs_per_block;
  }

  s_Ctx.super_root_dir_ino = static_cast<uint32_t>(s_Header->super_root_dir_ino);
  s_Ctx.user_root_dir_ino = 0;

  LOG(INFO) << "PFS block size: " << Hex(s_Ctx.basic_block_size);
  LOG(INFO) << "PFS encrypted: " << (s_Ctx.is_encrypted ? "yes" : "no");
  LOG(INFO) << "PFS signed: " << (s_Ctx.is_signed ? "yes" : "no");

  // --- Parse and pack -------------------------------------------------------

  if (!pfs::PfsParseSuperRootDirectory(s_Ctx)) {
    LOG(ERROR) << "Unable to parse super root directory";
    return false;
  }

  // If the image is still plaintext but the output must be encrypted, encrypt
  // allocated blocks in-place before PfsPackAll runs. PfsPackAll reads
  // inodes via PfsReadBlocks (which decrypts), so the image must already be in
  // its encrypted form for those reads to succeed.
  if (s_ImageIsPlaintext && p_EncCtx.is_encrypted) {
    s_Ctx.is_encrypted = true;
    uint64_t s_TotalBlocks{p_EncCtx.image_data.size() >> s_Ctx.basic_block_size_shift};

    // Determine how many blocks to bulk-encrypt. When the caller provides a
    // used_block_count, only those blocks are covered here; PfsSignAllBlocks
    // will later add signing overflow blocks using PfsWriteBlocks (which
    // encrypts them individually). Padding blocks beyond the used range are
    // left unencrypted (all zeros) to match the PS4 kernel's behaviour.
    uint64_t s_EncryptEnd{s_TotalBlocks};
    if (p_EncCtx.used_block_count > 0 && p_EncCtx.used_block_count < s_TotalBlocks) {
      s_EncryptEnd = p_EncCtx.used_block_count;
      LOG(INFO) << "Encrypting blocks 1-" << (s_EncryptEnd - 1) << " (" << (s_TotalBlocks - s_EncryptEnd) << " padding blocks left unencrypted)";
    }

    std::vector<unsigned char> s_PlainBlock(s_Ctx.basic_block_size);
    for (uint64_t b{1}; b < s_EncryptEnd; ++b) {
      if (b == p_EncCtx.backup_block) {
        continue;
      }
      const unsigned char *s_Src{p_EncCtx.image_data.data() + (b << s_Ctx.basic_block_size_shift)};
      std::memmove(s_PlainBlock.data(), s_Src, s_Ctx.basic_block_size);
      if (!pfs::PfsWriteBlocks(s_Ctx, b, s_PlainBlock.data(), 1)) {
        LOG(ERROR) << "Failed to encrypt block " << b;
        return false;
      }
    }
    s_Header->mode |= PFS_MODE_ENCRYPTED_FLAG;
    LOG(INFO) << "Encrypted " << (s_EncryptEnd - 1 - (p_EncCtx.backup_block != 0 && p_EncCtx.backup_block < s_EncryptEnd)) << " blocks in-place";
  }

  if (!p_EncCtx.skip_pack) {
    if (!pfs::PfsPackAll(s_Ctx, p_InputDir)) {
      LOG(ERROR) << "Unable to pack PFS files";
      return false;
    }
  } else {
    LOG(INFO) << "Skipping PfsPackAll (skip_pack flag set)";
  }

  // --- Compute per-block HMAC digests (signed formats only) -----------------
  if (s_Ctx.is_signed) {
    if (!pfs::PfsSignAllBlocks(s_Ctx)) {
      LOG(ERROR) << "Unable to sign PFS blocks";
      return false;
    }
  }

  // --- Recompute header hash so that auth-code values are valid -------------
  auto ComputeHeaderHash = [&s_Ctx](pfs::pfs_header *hdr) -> bool {
    // The header "hash" is actually an HMAC-SHA-256 keyed with the PFS signing
    // key and covers the entire pfs_header (0x5A0 bytes). During computation
    // the header_hash, bottom_signature, and info_data fields are zeroed -
    // they are authentication-time-dependent and must be excluded from the
    // digest input.
    uint8_t s_BackupHash[PFS_HASH_SIZE];
    uint8_t s_BackupSig[PFS_HASH_SIZE];
    pfs::sd_info_data s_BackupInfo;
    std::memmove(s_BackupHash, hdr->header_hash, sizeof(s_BackupHash));
    std::memmove(s_BackupSig, hdr->bottom_signature, sizeof(s_BackupSig));
    std::memmove(&s_BackupInfo, &hdr->info_data, sizeof(s_BackupInfo));

    std::memset(hdr->header_hash, 0, sizeof(hdr->header_hash));
    std::memset(hdr->bottom_signature, 0, sizeof(hdr->bottom_signature));
    std::memset(&hdr->info_data, 0, sizeof(hdr->info_data));

    std::vector<unsigned char> h;
    bool s_Ok = HmacSha256(s_Ctx.sig_hmac_key.data(), s_Ctx.sig_hmac_key.size(), reinterpret_cast<unsigned char *>(hdr), sizeof(*hdr), h);

    // Restore backed-up fields before checking the result.
    std::memmove(hdr->bottom_signature, s_BackupSig, sizeof(s_BackupSig));
    std::memmove(&hdr->info_data, &s_BackupInfo, sizeof(s_BackupInfo));

    if (!s_Ok) {
      std::memmove(hdr->header_hash, s_BackupHash, sizeof(s_BackupHash));
      return false;
    }
    std::memmove(hdr->header_hash, h.data(), h.size());
    return true; };

  if (!ComputeHeaderHash(s_Header)) {
    LOG(ERROR) << "Failed to compute header hash";
    return false;
  }

  // --- Update Open-PSID digest and/or copy counter --------------------------
  // sd_key_ver <= 2 saves do not use encrypted info_data, auth codes, or
  // header signatures. These fields must remain zeroed in the final output.
  if (p_EncCtx.sd_key_ver <= 2) {
    std::memset(&s_Header->info_data, 0, sizeof(s_Header->info_data));
    std::memset(s_Header->bottom_signature, 0, sizeof(s_Header->bottom_signature));
    LOG(INFO) << "sd_key_ver=" << p_EncCtx.sd_key_ver << ": info_data/auth-code/bottom_signature left zeroed (not used in this format)";
  } else {
    bool s_NeedsInfoDataUpdate{!p_EncCtx.open_psid.empty()};
    bool s_NeedsAuthCodeUpdate{p_EncCtx.copy_ctr >= 0};

    // Retrieve HDR_DATA_KEY/IV early; we'll always re-encrypt the info_data
    // block if we have them (even when no fields change). This ensures the
    // decryption path doesn't see plaintext zeros and produce the misleading
    // D_K(0) pattern shown in the bug report.
    std::vector<unsigned char> s_HdrDataKey;
    std::vector<unsigned char> s_HdrDataIv;
    bool s_HdrKeysAvailable{true};
    try {
      s_HdrDataKey = key_store::GetKeyData("SAVE_DATA", "HDR_DATA_KEY");
      s_HdrDataIv = key_store::GetKeyData("SAVE_DATA", "HDR_DATA_IV");
    } catch (const std::exception &e) {
      LOG(ERROR) << "Failed to retrieve HDR_DATA_KEY/IV: " << e.what();
      s_HdrKeysAvailable = false;
    }
    if (s_HdrKeysAvailable && (s_HdrDataKey.empty() || s_HdrDataIv.empty())) {
      LOG(ERROR) << "Retrieved HDR_DATA_KEY or HDR_DATA_IV is empty.";
      return false;
    }

    if (s_HdrKeysAvailable) {
      // Decrypt existing info_data (if encrypted) or copy plaintext.
      std::vector<unsigned char> s_DecInfoData;
      if (!s_ImageIsPlaintext) {
        if (AesDecryptCbcCts(s_HdrDataKey.data(), s_HdrDataKey.size(), s_HdrDataIv.data(), reinterpret_cast<unsigned char *>(&s_Header->info_data), sizeof(s_Header->info_data), s_DecInfoData) != sizeof(s_Header->info_data)) {
          LOG(ERROR) << "Unable to decrypt header info data";
          return false;
        }
      } else {
        s_DecInfoData.assign(reinterpret_cast<unsigned char *>(&s_Header->info_data), reinterpret_cast<unsigned char *>(&s_Header->info_data) + sizeof(s_Header->info_data));
      }
      pfs::sd_info_data *s_InfoData{reinterpret_cast<pfs::sd_info_data *>(s_DecInfoData.data())};

      if (s_NeedsInfoDataUpdate) {
        if (p_EncCtx.open_psid.size() != KEYMGR_OPEN_PSID_SIZE) {
          LOG(ERROR) << "Invalid Open PSID size";
          LOG(ERROR) << "  Expected: " << Hex(KEYMGR_OPEN_PSID_SIZE);
          LOG(ERROR) << "  Actual:   " << Hex(p_EncCtx.open_psid.size());
          return false;
        }

        std::vector<unsigned char> s_OpenPsidSigKey;
        try {
          s_OpenPsidSigKey = key_store::GetKeyData("SAVE_DATA", "OPEN_PSID_SIG_KEY");
        } catch (const std::exception &e) {
          LOG(ERROR) << "Failed to retrieve OPEN_PSID_SIG_KEY: " << e.what();
          return false;
        }
        if (s_OpenPsidSigKey.empty()) {
          LOG(ERROR) << "Retrieved OPEN_PSID_SIG_KEY is empty.";
          return false;
        }

        std::vector<unsigned char> s_NewDigest;
        if (!Cmac(s_OpenPsidSigKey.data(), s_OpenPsidSigKey.size(), p_EncCtx.open_psid.data(), p_EncCtx.open_psid.size(), s_NewDigest)) {
          LOG(ERROR) << "Unable to generate CMAC for new Open PSID digest";
          return false;
        }
        std::memmove(s_InfoData->open_psid_digest, s_NewDigest.data(), sizeof(s_InfoData->open_psid_digest));
        LOG(INFO) << "Updated Open PSID digest";
      }

      // Randomize the info_data nonce to prevent ciphertext correlation across
      // re-encryptions. Done after all plaintext modifications (PSID update,
      // etc.) and before re-encryption so the encrypted output and any
      // subsequent signatures (bottom_signature) account for the new value.
      if (RAND_bytes(s_InfoData->nonce, sizeof(s_InfoData->nonce)) != 1) {
        LOG(ERROR) << "Failed to generate random nonce for info_data";
        return false;
      }
      VLOG(2) << "Randomized info_data nonce:\n" << HexDump(s_InfoData->nonce, sizeof(s_InfoData->nonce));

      std::vector<unsigned char> s_EncInfoData;
      if (AesEncryptCbcCts(s_HdrDataKey.data(), s_HdrDataKey.size(), s_HdrDataIv.data(), s_DecInfoData.data(), s_DecInfoData.size(), s_EncInfoData) != sizeof(s_Header->info_data)) {
        LOG(ERROR) << "Unable to encrypt header info data";
        return false;
      }
      std::memmove(&s_Header->info_data, s_EncInfoData.data(), sizeof(s_Header->info_data));
    }

    // Update auth-code (copy counter and PFS header hashes) if requested.
    if (s_NeedsAuthCodeUpdate) {
      if (p_EncCtx.image_data.size() < SD_AUTH_CODE_OFFSET + sizeof(sd_auth_code)) {
        LOG(ERROR) << "Image data is too small to contain an auth code";
        return false;
      }

      sd_auth_code *s_AuthCode{reinterpret_cast<sd_auth_code *>(p_EncCtx.image_data.data() + SD_AUTH_CODE_OFFSET)};

      const uint64_t s_AuthCodeMagic{__builtin_bswap64(0x792B1AC1BB9B9A45)};
      bool s_IsNewAuthCode{std::memcmp(&s_AuthCode->magic, &s_AuthCodeMagic, sizeof(s_AuthCode->magic)) != 0};

      // Retrieve auth code key (needed for both new and existing auth codes).
      std::vector<unsigned char> s_AuthCodeKey;
      try {
        s_AuthCodeKey = key_store::GetKeyData("SAVE_DATA", "AUTH_CODE_KEY");
      } catch (const std::exception &e) {
        LOG(ERROR) << "Failed to retrieve AUTH_CODE_KEY: " << e.what();
        return false;
      }
      if (s_AuthCodeKey.empty()) {
        LOG(ERROR) << "Retrieved AUTH_CODE_KEY is empty.";
        return false;
      }

      if (s_IsNewAuthCode) {
        // No existing auth code - create one from scratch.
        LOG(INFO) << "Creating new auth code block";

        // Set auth code header fields.
        std::memmove(&s_AuthCode->magic, &s_AuthCodeMagic, sizeof(s_AuthCode->magic));
        s_AuthCode->version_major = 1;
        s_AuthCode->version_minor = 0;

        // Generate a random IV.
        if (RAND_bytes(s_AuthCode->iv, sizeof(s_AuthCode->iv)) != 1) {
          LOG(ERROR) << "Failed to generate random IV for auth code";
          return false;
        }

        // Build the plaintext auth code info.
        sd_auth_code_info s_NewInfo;
        std::memset(&s_NewInfo, 0, sizeof(s_NewInfo));
        std::memmove(s_NewInfo.pfs_hdr_hash1, s_Header->header_hash, sizeof(s_NewInfo.pfs_hdr_hash1));
        std::memmove(s_NewInfo.pfs_hdr_hash2, s_Header->header_hash, sizeof(s_NewInfo.pfs_hdr_hash2));
        s_NewInfo.copy_ctr = static_cast<uint64_t>(p_EncCtx.copy_ctr);

        // Encrypt the auth code info.
        std::vector<unsigned char> s_EncAuthCode;
        if (AesEncryptCbcCts(s_AuthCodeKey.data(), s_AuthCodeKey.size(), s_AuthCode->iv, reinterpret_cast<unsigned char *>(&s_NewInfo), sizeof(s_NewInfo), s_EncAuthCode) != sizeof(s_AuthCode->data)) {
          LOG(ERROR) << "Unable to encrypt new auth code info";
          return false;
        }
        std::memmove(s_AuthCode->data, s_EncAuthCode.data(), sizeof(s_AuthCode->data));
        LOG(INFO) << "Auth code created (copy_ctr=" << p_EncCtx.copy_ctr << ")";
      } else {
        // Existing auth code - decrypt, modify, re-encrypt.
        std::vector<unsigned char> s_DecAuthCode;
        if (AesDecryptCbcCts(s_AuthCodeKey.data(), s_AuthCodeKey.size(), s_AuthCode->iv, s_AuthCode->data, sizeof(s_AuthCode->data), s_DecAuthCode) != sizeof(s_AuthCode->data)) {
          LOG(ERROR) << "Unable to decrypt auth code info for copy counter update";
          return false;
        }
        sd_auth_code_info *s_AuthInfo{reinterpret_cast<sd_auth_code_info *>(s_DecAuthCode.data())};

        LOG(INFO) << "Updating copy counter: " << s_AuthInfo->copy_ctr << " -> " << p_EncCtx.copy_ctr;
        s_AuthInfo->copy_ctr = static_cast<uint64_t>(p_EncCtx.copy_ctr);

        // Synchronise PFS header hashes with the current header_hash.
        std::memmove(s_AuthInfo->pfs_hdr_hash1, s_Header->header_hash, sizeof(s_AuthInfo->pfs_hdr_hash1));
        std::memmove(s_AuthInfo->pfs_hdr_hash2, s_Header->header_hash, sizeof(s_AuthInfo->pfs_hdr_hash2));

        // Re-encrypt auth-code payload.
        std::vector<unsigned char> s_EncAuthCode;
        if (AesEncryptCbcCts(s_AuthCodeKey.data(), s_AuthCodeKey.size(), s_AuthCode->iv, s_DecAuthCode.data(), s_DecAuthCode.size(), s_EncAuthCode) != sizeof(s_AuthCode->data)) {
          LOG(ERROR) << "Unable to re-encrypt auth code info";
          return false;
        }
        std::memmove(s_AuthCode->data, s_EncAuthCode.data(), sizeof(s_AuthCode->data));
        LOG(INFO) << "Auth code updated";
      }
    }
  } // sd_key_ver > 2

  // --- Re-sign header (key versions > 2) ------------------------------------
  if (p_EncCtx.sd_key_ver > 2 && !p_EncCtx.hdr_sig_key.empty()) {
    std::vector<unsigned char> s_Hash;
    if (!HmacSha256(p_EncCtx.hdr_sig_key.data(), p_EncCtx.hdr_sig_key.size(), reinterpret_cast<unsigned char *>(s_Header), sizeof(*s_Header) - sizeof(s_Header->bottom_signature), s_Hash)) {
      LOG(ERROR) << "Unable to generate HMAC for save data header signature";
      return false;
    }
    std::memmove(s_Header->bottom_signature, s_Hash.data(), s_Hash.size());
    LOG(INFO) << "Header signature regenerated";
  }

  // A fresh save has no previous generation. Snapshot the complete finalized
  // header block, including the auth code at its end, without applying XTS.
  if (p_EncCtx.backup_block != 0) {
    const uint64_t s_Backup{p_EncCtx.backup_block};
    if (!s_ImageIsPlaintext || !p_EncCtx.used_block_count || s_Ctx.basic_block_size < sizeof(pfs::pfs_header) || s_Backup >= p_EncCtx.image_data.size() / s_Ctx.basic_block_size || std::memcmp(p_EncCtx.image_data.data() + s_Backup * s_Ctx.basic_block_size, s_Header, 16) != 0) {
      LOG(ERROR) << "Invalid PFS backup block " << s_Backup;
      return false;
    }
    std::memmove(p_EncCtx.image_data.data() + s_Backup * s_Ctx.basic_block_size, p_EncCtx.image_data.data(), s_Ctx.basic_block_size);
  }

  // --- Write output file ----------------------------------------------------
  std::ofstream s_OutFile(p_OutputPath, std::ios::out | std::ios::binary | std::ios::trunc);
  if (!s_OutFile.good()) {
    LOG(ERROR) << "Unable to create output file: " << p_OutputPath;
    return false;
  }
  s_OutFile.write(reinterpret_cast<const char *>(p_EncCtx.image_data.data()), p_EncCtx.image_data.size());
  if (!s_OutFile.good()) {
    LOG(ERROR) << "Unable to write output file";
    s_OutFile.close();
    return false;
  }
  s_OutFile.close();

  LOG(INFO) << "PFS packing complete: " << p_OutputPath;
  return true;
}

// ============================================================================
// From-scratch save creation
// ============================================================================

/*
 * @brief Builds an encrypt_context from a freshly-created PFS image.
 *
 * See the header for the full description.
 */
bool BuildEncryptContextFromParams(MappedBuffer &&p_ImageData, uint32_t p_SdKeyVer, const std::vector<unsigned char> &p_OpenPsid, int64_t p_CopyCtr, encrypt_context &p_Ctx, std::vector<unsigned char> &p_RawKeyMaterial) {
  if (p_ImageData.size() < sizeof(pfs::pfs_header)) {
    LOG(ERROR) << "Image data too small to contain a PFS header (" << p_ImageData.size() << " bytes)";
    return false;
  }

  const pfs::pfs_header *s_Header{reinterpret_cast<const pfs::pfs_header *>(p_ImageData.data())};

  // --- Generate a cryptographically random 32-byte image key ----------------
  std::vector<unsigned char> s_ImageKey(SEALED_KEY_ENCRYPTED_KEY_SIZE);
  if (RAND_bytes(s_ImageKey.data(), static_cast<int>(s_ImageKey.size())) != 1) {
    LOG(ERROR) << "Failed to generate random image key";
    return false;
  }
  VLOG(3) << "Generated image key:\n" << HexDump(s_ImageKey.data(), s_ImageKey.size());

  // --- Retrieve CONTENT_KEY / CONTENT_IV from key store ---------------------
  std::vector<unsigned char> s_ContentKey;
  try {
    s_ContentKey = key_store::GetKeyData("SAVE_DATA", "CONTENT_KEY", p_SdKeyVer);
  } catch (const std::exception &e) {
    LOG(ERROR) << "Content key index out of range (Index: " << p_SdKeyVer << ")";
    return false;
  }
  if (s_ContentKey.empty()) {
    LOG(ERROR) << "Retrieved CONTENT_KEY is empty.";
    return false;
  }

  std::vector<unsigned char> s_ContentIV;
  try {
    s_ContentIV = key_store::GetKeyData("SAVE_DATA", "CONTENT_IV");
  } catch (const std::exception &e) {
    LOG(ERROR) << "Failed to retrieve CONTENT_IV: " << e.what();
    return false;
  }
  if (s_ContentIV.empty()) {
    LOG(ERROR) << "Retrieved CONTENT_IV is empty.";
    return false;
  }

  // --- Encrypt image key -> raw key material (for sealed-key creation) ------
  if (AesEncryptCbcCts(s_ContentKey.data(), s_ContentKey.size(), s_ContentIV.data(), s_ImageKey.data(), s_ImageKey.size(), p_RawKeyMaterial) != s_ImageKey.size()) {
    LOG(ERROR) << "Failed to encrypt image key into raw key material";
    return false;
  }
  VLOG(3) << "Raw key material:\n" << HexDump(p_RawKeyMaterial.data(), p_RawKeyMaterial.size());

  // --- Derive encryption and signing keys from image_key + crypt_seed -------
  std::vector<unsigned char> s_Seed(s_Header->crypt_seed, s_Header->crypt_seed + sizeof(s_Header->crypt_seed));

  std::vector<unsigned char> s_TempKey;
  if (!GenerateEncryptionKey(s_ImageKey, s_Seed, s_TempKey)) {
    LOG(ERROR) << "Failed to generate encryption keys";
    return false;
  }
  p_Ctx.enc_tweak_key.assign(s_TempKey.begin(), s_TempKey.begin() + KEYMGR_AES_KEY_SIZE);
  p_Ctx.enc_data_key.assign(s_TempKey.begin() + KEYMGR_AES_KEY_SIZE, s_TempKey.begin() + KEYMGR_AES_KEY_SIZE * 2);

  if (!GenerateSigningKey(s_ImageKey, s_Seed, s_TempKey)) {
    LOG(ERROR) << "Failed to generate signing key";
    return false;
  }
  p_Ctx.sig_hmac_key = s_TempKey;

  VLOG(3) << "s_Seed:\n" << HexDump(s_Seed.data(), s_Seed.size());
  VLOG(3) << "s_ImageKey:\n" << HexDump(s_ImageKey.data(), s_ImageKey.size());
  VLOG(3) << "s_EncTweakKey:\n" << HexDump(p_Ctx.enc_tweak_key.data(), p_Ctx.enc_tweak_key.size());
  VLOG(3) << "s_EncDataKey:\n" << HexDump(p_Ctx.enc_data_key.data(), p_Ctx.enc_data_key.size());
  VLOG(3) << "s_SigHmacKey:\n" << HexDump(p_Ctx.sig_hmac_key.data(), p_Ctx.sig_hmac_key.size());

  // --- Populate remaining context fields ------------------------------------
  p_Ctx.image_data = std::move(p_ImageData);
  p_Ctx.basic_block_size = s_Header->basic_block_size;
  p_Ctx.sd_key_ver = p_SdKeyVer;
  p_Ctx.is_encrypted = (s_Header->mode & PFS_MODE_ENCRYPTED_FLAG) != 0;
  p_Ctx.is_signed = (s_Header->mode & PFS_MODE_SIGNED_FLAG) != 0;
  p_Ctx.format = static_cast<pfs::pfs_format>(s_Header->mode & PFS_MODE_FORMAT_MASK);
  p_Ctx.open_psid = p_OpenPsid;
  p_Ctx.copy_ctr = p_CopyCtr;
  p_Ctx.sealed_key_version = 0;
  p_Ctx.used_block_count = 0;
  p_Ctx.backup_block = 0;
  p_Ctx.skip_pack = false;

  // Retrieve header signing key if needed (key versions > 2).
  p_Ctx.hdr_sig_key.clear();
  if (p_SdKeyVer > 2) {
    try {
      p_Ctx.hdr_sig_key = key_store::GetKeyData("SAVE_DATA", "HDR_SIG_KEY");
    } catch (const std::exception &e) {
      LOG(ERROR) << "Failed to retrieve HDR_SIG_KEY: " << e.what();
      return false;
    }
    if (p_Ctx.hdr_sig_key.empty()) {
      LOG(ERROR) << "Retrieved HDR_SIG_KEY is empty.";
      return false;
    }
    VLOG(3) << "HDR_SIG_KEY:\n" << HexDump(p_Ctx.hdr_sig_key.data(), p_Ctx.hdr_sig_key.size());
  }

  LOG(INFO) << "Encrypt context built from params (sd_key_ver=" << p_SdKeyVer << ")";
  return true;
}

/*
 * @brief Creates a 96-byte sealed-key file from raw key material.
 */
bool CreateSealedKey(const std::vector<unsigned char> &p_RawKeyMaterial, uint32_t p_Version, std::vector<unsigned char> &p_SealedKeyData) {
  if (p_RawKeyMaterial.size() != SEALED_KEY_ENCRYPTED_KEY_SIZE) {
    LOG(ERROR) << "Invalid raw key material size: expected " << SEALED_KEY_ENCRYPTED_KEY_SIZE << ", got " << p_RawKeyMaterial.size();
    return false;
  }

  // Generate a random 16-byte IV for the sealed key.
  std::vector<unsigned char> s_Iv(KEYMGR_AES_KEY_SIZE);
  if (RAND_bytes(s_Iv.data(), static_cast<int>(s_Iv.size())) != 1) {
    LOG(ERROR) << "Failed to generate random IV for sealed key";
    return false;
  }

  if (!sealed_key::Encrypt(p_RawKeyMaterial.data(), p_RawKeyMaterial.size(), s_Iv.data(), p_Version, p_SealedKeyData)) {
    LOG(ERROR) << "Failed to create sealed key";
    return false;
  }

  LOG(INFO) << "Sealed key created (version=" << p_Version << ", " << p_SealedKeyData.size() << " bytes)";
  return true;
}

} // namespace save_data
