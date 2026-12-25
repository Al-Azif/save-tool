/*
 * File: sealed_key.cc
 *
 * Summary:
 *     Sealed-key decryption and re-encryption.
 *
 * Description:
 *     Implements decryption and encryption of the 96-byte sealed-key container
 *     that wraps the per-save AES key. Uses manual byte-level serialisation
 *     for portability across architectures. Two system keys from the key store
 *     control the process: KEY_ENC_KEY for AES-CBC and KEY_SIGN_KEY for
 *     HMAC-SHA-256.
 *
 * Responsibilities:
 *     - Sealed-key magic validation (IsSealedKey)
 *     - Sealed-key decryption (Decrypt)
 *     - Sealed-key encryption (Encrypt)
 *     - HMAC serialisation for integrity check
 *
 * Notes:
 *     Separate HMAC serialisation helper excludes the digest field since the
 *     HMAC covers everything except itself. Empty-key guards after exception
 *     catch provide belt-and-suspenders defence.
 */

// Self
#include "sealed_key.h"

// C

// C++
#include <cstddef>   // size_t
#include <cstdint>   // uint32_t
#include <cstring>   // std::memcmp, std::memmove, std::memset
#include <exception> // std::exception
#include <iterator>  // std::begin, std::end
#include <vector>    // std::vector

// Other libraries
#include <glog/logging.h> // LOG, VLOG
#include <openssl/sha.h>  // SHA256_DIGEST_LENGTH

// This Project's
#include "common.h"    // BuffersOverlap, CheckMagic, HexDump
#include "crypto.h"    // AesDecryptCbc, AesEncryptCbc, HmacSha256
#include "key_store.h" // key_store::GetKeyData

// Banned
#include "banned.h"

namespace sealed_key {

// ============================================================================
// Internal serialisation helpers
// ============================================================================

/*
 * @brief Deserialises a 96-byte buffer into a SealedKeyFile struct.
 *
 * Each field is copied individually with explicit little-endian decoding for
 * the version integer, so the code is correct regardless of host byte order.
 *
 * @param[in]  p_Input    Raw sealed-key bytes (must be exactly
 *                         `sizeof(SealedKeyFile)` bytes).
 * @param[in]  p_InputLen Length of @p p_Input.
 * @param[out] p_Output   Populated struct (zeroed first).
 *
 * @return true on success, false on validation failure.
 *
 * @note p_Output is zeroed even on failure - the caller never sees
 *       partially-initialised data.
 */
static bool DeserializeSealedKeyFile(const unsigned char *const p_Input, size_t p_InputLen, SealedKeyFile &p_Output) {
  bool s_ArgError{false};

  if (p_Input == nullptr) {
    LOG(ERROR) << "Input data is NULL";
    s_ArgError = true;
  }
  if (p_InputLen == 0) {
    LOG(ERROR) << "Input length is zero";
    s_ArgError = true;
  }
  if (p_InputLen != sizeof(SealedKeyFile)) {
    LOG(ERROR) << "Invalid size";
    s_ArgError = true;
  }

  // TODO: Check for overlap of p_Input and p_Output, if so return false

  std::memset(&p_Output, '\0', sizeof(p_Output));

  if (s_ArgError) {
    return false;
  }

  size_t s_Offset{0};

  // Magic bytes ("pfsSKKey").
  std::memmove(p_Output.magic.data(), p_Input, sizeof(p_Output.magic));
  s_Offset += sizeof(p_Output.magic);

  // Version - little-endian uint32. Decoded manually so the code is
  // correct on both LE and BE hosts.
  p_Output.version = (static_cast<uint32_t>(p_Input[s_Offset + 0]) << 0) | (static_cast<uint32_t>(p_Input[s_Offset + 1]) << 8) | (static_cast<uint32_t>(p_Input[s_Offset + 2]) << 16) | (static_cast<uint32_t>(p_Input[s_Offset + 3]) << 24);
  s_Offset += sizeof(p_Output.version);

  // Padding (4 bytes, expected to be zero).
  std::memmove(p_Output.padding_0x04.data(), p_Input + s_Offset, sizeof(p_Output.padding_0x04));
  s_Offset += sizeof(p_Output.padding_0x04);

  // AES-CBC initialisation vector for the encrypted key.
  std::memmove(p_Output.iv.data(), p_Input + s_Offset, sizeof(p_Output.iv));
  s_Offset += sizeof(p_Output.iv);

  // The AES-CBC-encrypted per-save key (32 bytes).
  std::memmove(p_Output.encrypted_key.data(), p_Input + s_Offset, sizeof(p_Output.encrypted_key));
  s_Offset += sizeof(p_Output.encrypted_key);

  // HMAC-SHA-256 digest over bytes 0x00 through 0x3F.
  std::memmove(p_Output.hmac_digest.data(), p_Input + s_Offset, sizeof(p_Output.hmac_digest));

  return true;
}

/*
 * @brief Serialises a SealedKeyFile for HMAC computation.
 *
 * Produces bytes 0x00-0x3F (magic + version + padding + iv + encrypted_key) -
 * everything *except* the HMAC digest itself. The digest is computed over
 * exactly this output.
 *
 * @param[in] p_Input The struct to serialise.
 * @return Byte vector of the HMAC input data.
 */
static std::vector<unsigned char> SerializeSealedKeyFileForHmac(const SealedKeyFile &p_Input) {
  std::vector<unsigned char> s_Output;
  s_Output.reserve(0x40);
  s_Output.insert(s_Output.end(), std::begin(p_Input.magic), std::end(p_Input.magic));

  // Serialize uint32_t version as little-endian.
  s_Output.push_back((p_Input.version >> 0) & 0xFF);
  s_Output.push_back((p_Input.version >> 8) & 0xFF);
  s_Output.push_back((p_Input.version >> 16) & 0xFF);
  s_Output.push_back((p_Input.version >> 24) & 0xFF);

  s_Output.insert(s_Output.end(), std::begin(p_Input.padding_0x04), std::end(p_Input.padding_0x04));

  s_Output.insert(s_Output.end(), std::begin(p_Input.iv), std::end(p_Input.iv));
  s_Output.insert(s_Output.end(), std::begin(p_Input.encrypted_key), std::end(p_Input.encrypted_key));
  // Do NOT include hmac_digest - it is the value we are computing.

  return s_Output;
}

/*
 * @brief Serialises a complete SealedKeyFile to a byte vector.
 *
 * Produces the full 96-byte on-disk representation including the HMAC digest.
 * Used after encryption + HMAC computation to produce the output file.
 *
 * @param[in] p_Input The struct to serialise.
 * @return Byte vector of the full sealed-key file.
 */
static std::vector<unsigned char> SerializeSealedKeyFile(const SealedKeyFile &p_Input) {
  std::vector<unsigned char> s_Output;
  s_Output.reserve(0x60);
  s_Output.insert(s_Output.end(), std::begin(p_Input.magic), std::end(p_Input.magic));

  // Serialize uint32_t version as little-endian.
  s_Output.push_back((p_Input.version >> 0) & 0xFF);
  s_Output.push_back((p_Input.version >> 8) & 0xFF);
  s_Output.push_back((p_Input.version >> 16) & 0xFF);
  s_Output.push_back((p_Input.version >> 24) & 0xFF);

  s_Output.insert(s_Output.end(), std::begin(p_Input.padding_0x04), std::end(p_Input.padding_0x04));

  s_Output.insert(s_Output.end(), std::begin(p_Input.iv), std::end(p_Input.iv));
  s_Output.insert(s_Output.end(), std::begin(p_Input.encrypted_key), std::end(p_Input.encrypted_key));
  s_Output.insert(s_Output.end(), std::begin(p_Input.hmac_digest), std::end(p_Input.hmac_digest));

  return s_Output;
}

// ============================================================================
// Public API
// ============================================================================

/*
 * @brief Checks whether a buffer looks like a valid sealed-key file.
 *
 * Validates the magic bytes at offset 0 and the overall size. Does **not**
 * verify the HMAC digest - call Decrypt() for full validation.
 *
 * @param[in] p_Input    Buffer to inspect.
 * @param[in] p_InputLen Length of @p p_Input.
 *
 * @return true if the buffer passes the magic + size checks.
 */
bool IsSealedKey(const unsigned char *const p_Input, size_t p_InputLen) {
  if (p_Input == nullptr) {
    LOG(ERROR) << "Input data is NULL";
    return false;
  }

  if (p_InputLen < sizeof(c_SealedKeyMagic_)) {
    LOG(ERROR) << "Invalid size";
    return false;
  }

  if (!CheckMagic(p_Input, c_SealedKeyMagic_, sizeof(c_SealedKeyMagic_), true)) {
    LOG(ERROR) << "Invalid magic";
    return false;
  }

  if (p_InputLen != sizeof(SealedKeyFile)) {
    LOG(ERROR) << "Invalid size";
    return false;
  }

  return true;
}

/*
 * @brief Decrypts a sealed-key file and outputs the plaintext per-save key.
 *
 * Workflow:
 *   1. Validate magic + size via IsSealedKey().
 *   2. Deserialise the 96-byte buffer into a SealedKeyFile struct.
 *   3. Retrieve KEY_SIGN_KEY from the key store (version-specific).
 *   4. Recompute the HMAC-SHA-256 over fields 0x00-0x3F and compare with the
 *      stored digest. Reject the file if they differ (tampered or wrong key
 *      version).
 *   5. Retrieve KEY_ENC_KEY from the key store.
 *   6. AES-128-CBC-decrypt the 32-byte encrypted_key using the IV from the
 *      sealed-key header.
 *
 * @param[in]  p_Input    96-byte sealed-key data.
 * @param[in]  p_InputLen Must be exactly 96.
 * @param[out] p_Output   Receives the 32-byte plaintext key on success.
 *                        Cleared on failure.
 *
 * @return true on success; false otherwise (error details are logged).
 */
bool Decrypt(const unsigned char *const p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output) {
  bool s_ArgError{false};

  if (p_Input == nullptr) {
    LOG(ERROR) << "Input data is NULL";
    s_ArgError = true;
  }
  if (p_InputLen == 0) {
    LOG(ERROR) << "Input length is zero";
    s_ArgError = true;
  }
  // Overlap check: if the output vector's backing storage sits within the
  // input range, the in-place operation would corrupt source data.
  if (BuffersOverlap(p_Input, p_InputLen, p_Output)) {
    LOG(ERROR) << "Input and output buffers overlap";
    return false;
  }

  std::vector<unsigned char>().swap(p_Output);

  if (s_ArgError) {
    return false;
  }

  // --- Magic + size check ---------------------------------------------------
  if (!IsSealedKey(p_Input, p_InputLen)) {
    LOG(ERROR) << "File is not a sealed key";
    return false;
  }

  // --- Deserialise ----------------------------------------------------------
  SealedKeyFile s_SealedKeyFile;
  if (!DeserializeSealedKeyFile(p_Input, p_InputLen, s_SealedKeyFile)) {
    LOG(ERROR) << "Failed to deserialize sealed key";
    return false;
  }

  VLOG(1) << "s_SealedKeyFile->version:\n" << HexDump(&s_SealedKeyFile.version, sizeof(s_SealedKeyFile.version));
  VLOG(1) << "s_SealedKeyFile->iv:\n" << HexDump(s_SealedKeyFile.iv.data(), sizeof(s_SealedKeyFile.iv));
  VLOG(1) << "s_SealedKeyFile->encrypted_key:\n" << HexDump(s_SealedKeyFile.encrypted_key.data(), sizeof(s_SealedKeyFile.encrypted_key));
  VLOG(1) << "s_SealedKeyFile->hmac_digest:\n" << HexDump(s_SealedKeyFile.hmac_digest.data(), sizeof(s_SealedKeyFile.hmac_digest));

  // --- Retrieve KEY_SIGN_KEY ------------------------------------------------
  std::vector<unsigned char> s_KeySignKey;
  try {
    s_KeySignKey = key_store::GetKeyData("SEALED_KEY", "KEY_SIGN_KEY", s_SealedKeyFile.version);
  } catch (const std::exception &e) {
    LOG(ERROR) << "Failed to retrieve KEY_SIGN_KEY for version " << s_SealedKeyFile.version << ": " << e.what();
    return false;
  }
  VLOG(3) << "KEY_SIGN_KEY:\n" << HexDump(s_KeySignKey.data(), s_KeySignKey.size());

  if (s_KeySignKey.empty()) { // Should be caught by exception, this should technically never be reached
    LOG(ERROR) << "Retrieved KEY_SIGN_KEY is empty for version " << s_SealedKeyFile.version;
    return false;
  }

  // --- HMAC verification ----------------------------------------------------
  std::vector<unsigned char> s_HmacInput{SerializeSealedKeyFileForHmac(s_SealedKeyFile)};
  std::vector<unsigned char> s_HmacDigestReal(SHA256_DIGEST_LENGTH, '\0');
  if (!HmacSha256(s_KeySignKey.data(), s_KeySignKey.size(), s_HmacInput.data(), s_HmacInput.size(), s_HmacDigestReal)) {
    LOG(WARNING) << "Error calculating HMAC digest";
    return false;
  }
  VLOG(2) << "s_HmacDigestReal:\n" << HexDump(s_HmacDigestReal.data(), s_HmacDigestReal.size());

  if (std::memcmp(s_SealedKeyFile.hmac_digest.data(), s_HmacDigestReal.data(), sizeof(s_SealedKeyFile.hmac_digest)) != 0) {
    LOG(WARNING) << "Digests do not match";
    return false;
  }

  // --- Retrieve KEY_ENC_KEY -------------------------------------------------
  std::vector<unsigned char> s_KeyEncKey;
  try {
    s_KeyEncKey = key_store::GetKeyData("SEALED_KEY", "KEY_ENC_KEY", s_SealedKeyFile.version);
  } catch (const std::exception &e) {
    LOG(ERROR) << "Failed to retrieve KEY_ENC_KEY for version " << s_SealedKeyFile.version << ": " << e.what();
    return false;
  }
  VLOG(3) << "KEY_ENC_KEY:\n" << HexDump(s_KeyEncKey.data(), s_KeyEncKey.size());

  if (s_KeyEncKey.empty()) { // Should be caught by exception, this should technically never be reached
    LOG(ERROR) << "Retrieved KEY_ENC_KEY is empty for version " << s_SealedKeyFile.version;
    return false;
  }

  // --- AES-128-CBC decryption of the per-save key ---------------------------
  if (AesDecryptCbc(s_KeyEncKey.data(), s_KeyEncKey.size(), s_SealedKeyFile.iv.data(), s_SealedKeyFile.encrypted_key.data(), sizeof(s_SealedKeyFile.encrypted_key), p_Output) != sizeof(s_SealedKeyFile.encrypted_key)) {
    LOG(ERROR) << "Error decrypting data";
    std::vector<unsigned char>().swap(p_Output);
    return false;
  }

  return true;
}

// ============================================================================
// Re-encryption (sealed-key construction)
// ============================================================================

/*
 * @brief Encrypts a plaintext per-save key into a sealed-key file.
 *
 * The inverse of Decrypt(). Builds a SealedKeyFile struct from scratch:
 *   1. Writes the magic bytes and caller-supplied version.
 *   2. AES-128-CBC-encrypts @p p_Key using KEY_ENC_KEY and the supplied IV.
 *   3. Computes the HMAC-SHA-256 digest over all fields except the digest
 *      itself, then appends it.
 *   4. Serialises the struct to a 96-byte output buffer.
 *
 * @param[in]  p_Key      Plaintext per-save key (must be exactly 32 bytes,
 *                         i.e. `sizeof(SealedKeyFile::encrypted_key)`).
 * @param[in]  p_KeyLen   Length of @p p_Key.
 * @param[in]  p_Iv       AES-CBC IV (must be at least 16 bytes).
 * @param[in]  p_Version  Key version to embed in the header.
 * @param[out] p_Output   Receives the 96-byte sealed-key file.
 *
 * @return true on success.
 */
bool Encrypt(const unsigned char *const p_Key, size_t p_KeyLen, const unsigned char *const p_Iv, uint32_t p_Version, std::vector<unsigned char> &p_Output) {
  std::vector<unsigned char>().swap(p_Output);

  if (p_Key == nullptr) {
    LOG(ERROR) << "Key data is NULL";
    return false;
  }
  if (p_KeyLen != sizeof(SealedKeyFile::encrypted_key)) {
    LOG(ERROR) << "Key length is invalid. Expected " << sizeof(SealedKeyFile::encrypted_key) << ", got " << p_KeyLen;
    return false;
  }
  if (p_Iv == nullptr) {
    LOG(ERROR) << "IV is NULL";
    return false;
  }

  // --- Retrieve system keys -------------------------------------------------
  std::vector<unsigned char> s_KeyEncKey;
  try {
    s_KeyEncKey = key_store::GetKeyData("SEALED_KEY", "KEY_ENC_KEY", p_Version);
  } catch (const std::exception &e) {
    LOG(ERROR) << "Failed to retrieve KEY_ENC_KEY for version " << p_Version << ": " << e.what();
    return false;
  }
  VLOG(3) << "KEY_ENC_KEY:\n" << HexDump(s_KeyEncKey.data(), s_KeyEncKey.size());

  if (s_KeyEncKey.empty()) { // Should be caught by exception, this should technically never be reached
    LOG(ERROR) << "Retrieved KEY_ENC_KEY is empty for version " << p_Version;
    return false;
  }

  std::vector<unsigned char> s_KeySignKey;
  try {
    s_KeySignKey = key_store::GetKeyData("SEALED_KEY", "KEY_SIGN_KEY", p_Version);
  } catch (const std::exception &e) {
    LOG(ERROR) << "Failed to retrieve KEY_SIGN_KEY for version " << p_Version << ": " << e.what();
    return false;
  }
  VLOG(3) << "KEY_SIGN_KEY:\n" << HexDump(s_KeySignKey.data(), s_KeySignKey.size());

  if (s_KeySignKey.empty()) { // Should be caught by exception, this should technically never be reached
    LOG(ERROR) << "Retrieved KEY_SIGN_KEY is empty for version " << p_Version;
    return false;
  }

  // --- Populate the SealedKeyFile struct ------------------------------------
  SealedKeyFile s_SealedKeyFile;
  std::memset(&s_SealedKeyFile, '\0', sizeof(s_SealedKeyFile));

  // Write magic bytes. Size compatibility between c_SealedKeyMagic_ and the
  // magic field is enforced by a static_assert in sealed_key.h.
  // cppcheck-suppress bufferAccessOutOfBounds - Fixed-size magic constant copied within its bounds, size equality enforced by static_assert in sealed_key.h, cppcheck false positive
  std::memmove(s_SealedKeyFile.magic.data(), c_SealedKeyMagic_, sizeof(s_SealedKeyFile.magic));
  s_SealedKeyFile.version = p_Version;

  // Copy the caller-supplied IV. This assumes p_Iv points to at least 16
  // bytes; the caller is responsible for providing a sufficiently-sized
  // buffer.
  std::memmove(s_SealedKeyFile.iv.data(), p_Iv, sizeof(s_SealedKeyFile.iv));

  // --- AES-128-CBC encrypt the plaintext key --------------------------------
  std::vector<unsigned char> s_EncryptedKey;
  if (AesEncryptCbc(s_KeyEncKey.data(), s_KeyEncKey.size(), p_Iv, p_Key, p_KeyLen, s_EncryptedKey) != p_KeyLen) {
    LOG(ERROR) << "Error encrypting key";
    return false;
  }
  if (s_EncryptedKey.size() != sizeof(s_SealedKeyFile.encrypted_key)) {
    LOG(ERROR) << "Encrypted key size mismatch";
    return false;
  }
  std::memmove(s_SealedKeyFile.encrypted_key.data(), s_EncryptedKey.data(), sizeof(s_SealedKeyFile.encrypted_key));

  // --- Compute HMAC-SHA-256 over everything except the digest ---------------
  std::vector<unsigned char> s_HmacInput{SerializeSealedKeyFileForHmac(s_SealedKeyFile)};
  std::vector<unsigned char> s_HmacDigest;
  if (!HmacSha256(s_KeySignKey.data(), s_KeySignKey.size(), s_HmacInput.data(), s_HmacInput.size(), s_HmacDigest)) {
    LOG(WARNING) << "Error calculating HMAC digest";
    return false;
  }
  if (s_HmacDigest.size() != sizeof(s_SealedKeyFile.hmac_digest)) {
    LOG(ERROR) << "HMAC digest size mismatch";
    return false;
  }
  std::memmove(s_SealedKeyFile.hmac_digest.data(), s_HmacDigest.data(), sizeof(s_SealedKeyFile.hmac_digest));

  // --- Serialise the complete struct to the output buffer -------------------
  p_Output = SerializeSealedKeyFile(s_SealedKeyFile);

  return true;
}

} // namespace sealed_key
