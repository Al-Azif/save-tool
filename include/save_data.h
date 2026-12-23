/*
 * File: save_data.h
 *
 * Summary:
 *     Core save-data decryption and encryption API.
 *
 * Description:
 *     Highest-level interface for working with save files. Orchestrates
 *     sealed_key, crypto, pfs, and sfo modules into decrypt and encrypt
 *     pipelines. Decrypt: sealed-key -> derive keys -> parse auth code ->
 *     decrypt PFS -> unpack files. Encrypt: derive keys -> repack PFS -> re-
 *     encrypt -> recompute signatures -> write output.
 *
 * Responsibilities:
 *     - Key derivation (GenerateCryptoKey and helpers)
 *     - Auth-code parsing and validation
 *     - Full decrypt pipeline (Decrypt)
 *     - Full encrypt pipeline (Encrypt)
 *     - From-scratch save creation
 *     - Open PSID digest verification
 *
 * Notes:
 *     The encrypt_context struct bundles all pre-derived state needed for
 *     encryption. Decrypt takes input as MappedBuffer&& for copy-on-write
 *     semantics.
 */

#ifndef SAVE_DATA_H_
#define SAVE_DATA_H_

#include <cstdint> // int64_t, uint8_t, uint32_t, uint64_t
#include <string>  // std::string
#include <vector>  // std::vector

#include "mapped_buffer.h" // MappedBuffer
#include "pfs.h"           // PFS_HASH_SIZE, pfs::pfs_format, pfs::pfs_header

// ============================================================================
// Binary layout constants
// ============================================================================

/*
 * @brief Size of the `sd_auth_code_info` structure in bytes (0x50 = 80).
 *
 * This is the encrypted payload inside the auth-code block.
 */
#define SD_AUTH_CODE_INFO_STRUCT_SIZE 0x50

/*
 * @brief Byte offset of the auth-code block within the save file.
 *
 * The auth code always lives at 0x7F90 bytes from the start of the save image,
 * just before the final padding / trailer.
 */
#define SD_AUTH_CODE_OFFSET 0x7F90

namespace save_data {

// ============================================================================
// Constants
// ============================================================================

/*
 * @brief Minimum acceptable save-file size in bytes (~3 MiB).
 *
 * Saves smaller than this cannot contain a valid PFS image. The value comes
 * from 96 sealed-key blocks x 32 KiB basic-block-size, which is the smallest
 * viable geometry.
 */
inline constexpr size_t c_MinSaveSize_{96 * 32768};

// ============================================================================
// On-disk structures
// ============================================================================

/*
 * @brief Authenticated information embedded inside the auth-code block.
 *
 * Contains two independent SHA-256 hashes of the PFS super-block header and a
 * monotonically increasing copy counter. The two hashes cover different sub-
 * ranges of the header; both must match for the save to be accepted.
 */
typedef struct {
  uint8_t pfs_hdr_hash1[PFS_HASH_SIZE]; /**< SHA-256 of PFS header region 1. */
  uint8_t pfs_hdr_hash2[PFS_HASH_SIZE]; /**< SHA-256 of PFS header region 2. */
  uint64_t copy_ctr;                    /**< Copy counter (incremented on every save). */
  uint64_t padding;                     /**< Explicit padding to reach SD_AUTH_CODE_INFO_STRUCT_SIZE. */
} sd_auth_code_info;

/*
 * @brief Top-level auth-code block found at SD_AUTH_CODE_OFFSET in the save.
 *
 * The block starts with a magic / version header, followed by a 16-byte IV,
 * and then the AES-CBC-encrypted `sd_auth_code_info`. The IV is used to
 * decrypt the `info` / `data` union.
 */
typedef struct {
  uint64_t magic;         /**< Auth-code magic identifier. */
  uint32_t version_major; /**< Major version of the auth-code format. */
  uint32_t version_minor; /**< Minor version of the auth-code format. */
  uint8_t iv[0x10];       /**< AES-CBC initialisation vector. */
  union {
    sd_auth_code_info info;                      /**< Typed view of the decrypted payload. */
    uint8_t data[SD_AUTH_CODE_INFO_STRUCT_SIZE]; /**< Raw view of the (possibly still encrypted) payload. */
  };
} sd_auth_code;

// ============================================================================
// Encrypt context
// ============================================================================

/*
 * @brief All pre-derived state needed to encrypt / repack a save file.
 *
 * Built by `BuildEncryptContextFromParams()` for a from-scratch save, or
 * constructed manually for testing purposes.
 *
 * **Why a struct instead of constructor arguments?**
 *   There are over a dozen fields. Named members make call sites self-
 *   documenting and avoid positional-argument confusion.
 */
typedef struct encrypt_context {
  MappedBuffer image_data;                  /**< PFS image template - modified in place during encryption. */
  std::vector<unsigned char> enc_tweak_key; /**< AES-XTS tweak key (second half of the double-width key). */
  std::vector<unsigned char> enc_data_key;  /**< AES-XTS data key (first half). */
  std::vector<unsigned char> sig_hmac_key;  /**< HMAC-SHA-256 key for PFS header signing. */
  std::vector<unsigned char> hdr_sig_key;   /**< Header signature key (needed when `sd_key_ver > 2`). */
  bool is_encrypted;                        /**< Whether data blocks are AES-XTS encrypted. */
  bool is_signed;                           /**< Whether inodes carry per-block digests. */
  pfs::pfs_format format;                   /**< PFS inode format (32/64, plain/signed). */
  uint32_t basic_block_size;                /**< Native block size of the PFS image. */
  uint32_t sd_key_ver;                      /**< Save-data key version from the PFS super-block. */
  std::vector<unsigned char> open_psid;     /**< Open PSID to write into the PFS header (empty = keep original). */
  int64_t copy_ctr;                         /**< Copy-counter override (-1 = keep original, >= 0 = use this value). */
  uint32_t sealed_key_version;              /**< Sealed-key version override (0 = keep the version from the original). */
  uint64_t used_block_count{0};             /**< Number of blocks with actual data (pre-signing, pre-padding).
                                                 When non-zero, only blocks 1..used_block_count-1 are bulk-encrypted;
                                                 signing may add more blocks afterwards. 0 = encrypt all blocks. */
  uint64_t backup_block{0};                 /**< Reserved block for a finalized header snapshot, or zero. */
  bool skip_pack;                           /**< When true, skip PfsPackAll (data is already in the image). */
} encrypt_context;

// ============================================================================
// Open PSID digest helper
// ============================================================================

/*
 * @brief Verify an Open PSID against the digest stored in a save-data image.
 *
 * This duplicates the digest-check portion of @c Decrypt so callers can
 * perform the check independently (for logging or pre-validation). A non-error
 * return value only means the header was parseable; the actual comparison
 * result is written to @p p_OutMatch if provided. `p_OutMatch` will be set to
 * `false` when no check was performed (empty PSID, bad size, or header
 * malformed.
 *
 * @param p_Input      Raw save file data.
 * @param p_OpenPsid   Open PSID to verify (16 bytes).
 * @param[out] p_OutMatch  If non-null, receives the comparison result. Set to
 *                         false if no check was performed (empty/invalid PSID
 *                         or malformed header).
 * @return true on success (header parsed without errors), false on error.
 */
bool VerifyOpenPsidDigest(const unsigned char *p_Data, size_t p_DataLen, const std::vector<unsigned char> &p_OpenPsid, bool *p_OutMatch = nullptr);

// ============================================================================
// Key derivation
// ============================================================================

/*
 * @brief Low-level key derivation: HMAC-SHA-256( @p p_Key , @p p_Seed || @p p_Index ).
 *
 * This is the fundamental building block for deriving encryption and signing
 * keys from the PFS crypto seed. The index suffix selects which derived key is
 * produced (e.g. index 1 -> encryption, index 2 -> signing).
 *
 * @param p_Key    Base key material (from the key store).
 * @param p_Seed   Crypto seed (from the PFS super-block).
 * @param p_Index  Derivation index.
 * @param[out] p_Output  32-byte derived key.
 * @return true on success.
 */
bool GenerateCryptoKey(const std::vector<unsigned char> &p_Key, const std::vector<unsigned char> &p_Seed, const uint32_t p_Index, std::vector<unsigned char> &p_Output);

/*
 * @brief Derives the PFS encryption key (data + tweak) from the base key and seed.
 *
 * Internally calls `GenerateCryptoKey` with a fixed encryption index.
 */
bool GenerateEncryptionKey(const std::vector<unsigned char> &p_Key, const std::vector<unsigned char> &p_Seed, std::vector<unsigned char> &p_Output);

/*
 * @brief Derives the PFS signing (HMAC) key from the base key and seed.
 *
 * Internally calls `GenerateCryptoKey` with a fixed signing index.
 */
bool GenerateSigningKey(const std::vector<unsigned char> &p_Key, const std::vector<unsigned char> &p_Seed, std::vector<unsigned char> &p_Output);

// ============================================================================
// Auth-code parsing
// ============================================================================

/*
 * @brief Parses and decrypts the auth-code block from the raw save file.
 *
 * @param p_Input        Raw save file data.
 * @param[out] p_AuthInfo  Receives the decrypted auth-code info if present.
 * @param[out] p_HasAuthInfo  Set to true if a valid auth-code was found and
 *                            decrypted, false otherwise.
 * @return true on success (even if no auth info is present).
 */
bool ParseAuthCode(const unsigned char *p_Data, size_t p_DataLen, sd_auth_code_info *p_AuthInfo, bool &p_HasAuthInfo);

// ============================================================================
// High-level pipelines
// ============================================================================

/*
 * @brief Decrypts a PS4 save file and extracts its contents to disk.
 *
 * Full pipeline:
 *   1. Validate sealed-key file.
 *   2. Derive encryption and signing keys from the PFS crypto seed.
 *   3. Verify the PFS header HMAC.
 *   4. Set up a PFS context and unpack every file to @p p_OutputDir.
 *   5. Optionally parse and log the auth-code block.
 *
 * @param p_Input      PFS image buffer (moved - caller must use std::move; the
 *                     buffer is consumed and left in a valid-but-unspecified
 *                     state). May be mmap-backed.
 * @param p_SealedKey  Raw sealed-key file (96 bytes).
 * @param p_OutputDir  Directory to extract files into.
 * @param p_OpenPsid   Optional Open PSID (16 bytes) used for key derivation on
 *                     certain firmware versions. Pass an empty vector to use
 *                     the PSID embedded in the header.
 * @return true on success.
 */
bool Decrypt(MappedBuffer &&p_Input, const std::vector<unsigned char> &p_SealedKey, const std::string &p_OutputDir, const std::vector<unsigned char> &p_OpenPsid = {});

/*
 * @brief Encrypts / repacks a save file from modified on-disk files.
 *
 * Full pipeline:
 *   1. Pack the contents of @p p_InputDir back into the PFS image template
 *      stored in @p p_EncCtx.
 *   2. Re-encrypt data blocks (AES-XTS).
 *   3. Recompute the PFS header hashes and HMAC signature.
 *   4. Re-encrypt and update the auth-code block.
 *   5. Write the complete save file to @p p_OutputPath.
 *
 * @param p_EncCtx     Encryption context (modified in place).
 * @param p_InputDir   Directory containing the modified save files.
 * @param p_OutputPath Destination path for the encrypted save.
 * @return true on success.
 */
bool Encrypt(encrypt_context &p_EncCtx, const std::string &p_InputDir, const std::string &p_OutputPath);

// ============================================================================
// From-scratch save creation
// ============================================================================

/*
 * @brief Builds an encrypt_context from a freshly-created PFS image and user-
          specified parameters (no original save needed).
 *
 * Generates a fresh random image key and derives all cryptographic material
 * from it. Specifically, it:
 *   1. Generates a cryptographically random 32-byte image key.
 *   2. Encrypts it with CONTENT_KEY/CONTENT_IV to produce the raw key material
 *      that will later go into the sealed-key file.
 *   3. Derives encryption (AES-XTS) and signing (HMAC) keys from the image key
 *      and the PFS header's crypto seed.
 *   4. Populates the encrypt_context so that Encrypt() can proceed.
 *
 * The caller is responsible for passing the raw key material to
 * CreateSealedKey() to produce the sealed-key file.
 *
 * @param p_ImageData         PFS image (from pfs::PfsCreateImage()).
 * @param p_SdKeyVer          Save-data key version.
 * @param p_OpenPsid          Open PSID (16 bytes, or empty to skip).
 * @param p_CopyCtr           Copy counter (-1 = default 0).
 * @param[out] p_Ctx          Populated encrypt context.
 * @param[out] p_RawKeyMaterial  32-byte encrypted image key (feed this to
 *                               CreateSealedKey()).
 * @return true on success.
 */
bool BuildEncryptContextFromParams(MappedBuffer &&p_ImageData, uint32_t p_SdKeyVer, const std::vector<unsigned char> &p_OpenPsid, int64_t p_CopyCtr, encrypt_context &p_Ctx, std::vector<unsigned char> &p_RawKeyMaterial);

/*
 * @brief Creates a 96-byte sealed-key file from raw key material.
 *
 * Generates a random 16-byte IV, then delegates to sealed_key::Encrypt() which
 * AES-CBC-encrypts the key material and appends an HMAC tag.
 *
 * @param p_RawKeyMaterial   32-byte encrypted image key (from
 *                           BuildEncryptContextFromParams()).
 * @param p_Version          Sealed-key format version.
 * @param[out] p_SealedKeyData  96-byte sealed-key file on success.
 * @return true on success.
 */
bool CreateSealedKey(const std::vector<unsigned char> &p_RawKeyMaterial, uint32_t p_Version, std::vector<unsigned char> &p_SealedKeyData);

} // namespace save_data

#endif // SAVE_DATA_H_
