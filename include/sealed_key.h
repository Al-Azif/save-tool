/*
 * File: sealed_key.h
 *
 * Summary:
 *     Sealed-key file format definition and encrypt/decrypt API.
 *
 * Description:
 *     A sealed key is a 96-byte binary file (pfsSKKey) created by the PS4 when
 *     a save is written to storage. It contains an AES-128-CBC-encrypted copy
 *     of the PFS encryption key plus an HMAC-SHA-256 authentication tag.
 *     Before a save can be decrypted, the sealed key must itself be decrypted
 *     to recover the PFS key material.
 *
 * Responsibilities:
 *     - Sealed-key format definition (SealedKeyFile struct)
 *     - Decryption of sealed keys (Decrypt)
 *     - Encryption of PFS keys into sealed format (Encrypt)
 *     - Compile-time layout assertions
 *
 * Notes:
 *     96-byte binary format with manual byte-level serialisation for the
 *     version field to ensure little-endian encoding regardless of host byte
 *     order.
 */

#ifndef SEALED_KEY_H_
#define SEALED_KEY_H_

#include <array>   // std::array
#include <cstddef> // size_t
#include <cstdint> // uint32_t
#include <vector>  // std::vector

#include <openssl/sha.h> // SHA256_DIGEST_LENGTH

namespace sealed_key {

// ============================================================================
// Magic constant
// ============================================================================

/*
 * @brief The 8-byte file magic identifying a sealed-key file (`"pfsSKKey"`).
 */
constexpr char c_SealedKeyMagic_[0x8]{'p', 'f', 's', 'S', 'K', 'K', 'e', 'y'}; // Flawfinder: ignore - Fixed magic string used for file header identification

// ============================================================================
// On-disk structure
// ============================================================================

#pragma pack(push, 1)
/*
 * @brief In-memory representation of the 96-byte sealed-key file.
 *
 * Packed to 1-byte alignment so that `sizeof(SealedKeyFile) == 96` and the
 * struct can be directly compared to raw file bytes.
 */
struct SealedKeyFile {
  std::array<unsigned char, 0x8> magic;                        /**< File magic: `"pfsSKKey"`. */
  uint32_t version;                                            /**< Format version (LE on disk). */
  std::array<unsigned char, 0x4> padding_0x04;                 /**< Padding (always zero). */
  std::array<unsigned char, 0x10> iv;                          /**< AES-128-CBC initialisation vector. */
  std::array<unsigned char, 0x20> encrypted_key;               /**< Encrypted PFS key (32 bytes). */
  std::array<unsigned char, SHA256_DIGEST_LENGTH> hmac_digest; /**< HMAC-SHA-256 authentication tag. */
};
#pragma pack(pop)

// ============================================================================
// Public API
// ============================================================================

/*
 * @brief Checks whether @p p_Input begins with the sealed-key magic.
 *
 * @param p_Input     Pointer to the candidate data.
 * @param p_InputLen  Size of the data in bytes.
 * @return true if the first 8 bytes match `c_SealedKeyMagic_`.
 */
bool IsSealedKey(const unsigned char *const p_Input, size_t p_InputLen);

/*
 * @brief Decrypts a sealed-key file and returns the PFS key material.
 *
 * Steps:
 *   1. Deserialise the 96-byte input into a `SealedKeyFile`.
 *   2. Recompute the HMAC-SHA-256 tag and compare it to the stored tag.
 *   3. Decrypt the `encrypted_key` field with AES-128-CBC using the IV from
 *      the header and a key looked up from the key store.
 *
 * @param p_Input     Raw sealed-key file data (must be 96 bytes).
 * @param p_InputLen  Data length.
 * @param[out] p_Output  32-byte decrypted PFS key written here.
 * @return true on success (valid HMAC and successful decryption).
 */
bool Decrypt(const unsigned char *const p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output);

/*
 * @brief Encrypts a 32-byte PFS key into a sealed-key-format output.
 *
 * Constructs a complete 96-byte sealed-key file with the given IV, version,
 * and key material. The HMAC tag is computed and appended at the end.
 *
 * @param p_Key       PFS key to seal (32 bytes).
 * @param p_KeyLen    Key length.
 * @param p_Iv        16-byte IV to use for AES-CBC encryption.
 * @param p_Version   Format version to embed in the header.
 * @param[out] p_Output  96-byte sealed-key file written here.
 * @return true on success.
 */
bool Encrypt(const unsigned char *const p_Key, size_t p_KeyLen, const unsigned char *const p_Iv, uint32_t p_Version, std::vector<unsigned char> &p_Output);

// ============================================================================
// Layout assertions
// ============================================================================

/** Ensure the struct has not been padded by the compiler. */
static_assert(sizeof(SealedKeyFile) == 96, "SealedKeyFile struct size mismatch with serialization logic");

/** Ensure the magic field is exactly the same size as the magic constant. */
static_assert(sizeof(c_SealedKeyMagic_) == sizeof(SealedKeyFile::magic), "Magic size mismatch");

} // namespace sealed_key

#endif // SEALED_KEY_H_
