/*
 * File: sealed_key.h
 *
 * PS4 pfsSKKey files contain 32 bytes of encrypted key material. The
 * authentication tag covers the original bytes at offsets 0x00 through 0x3F.
 */

#ifndef SEALED_KEY_H_
#define SEALED_KEY_H_

#include <array>   // std::array
#include <cstddef> // offsetof, size_t
#include <cstdint> // uint16_t, uint32_t
#include <vector>  // std::vector

#include <openssl/sha.h> // SHA256_DIGEST_LENGTH

namespace sealed_key {

constexpr char c_SealedKeyMagic_[0x8]{'p', 'f', 's', 'S', 'K', 'K', 'e', 'y'}; // Flawfinder: ignore - Fixed-size format identifier, never used as a C string.

// Layout description only. Decode the little-endian keyset explicitly so that
// buffers need no particular alignment or host byte order.
struct SealedKeyFile {
  std::array<unsigned char, 8> magic{};
  uint16_t version{}; // Keyset index, not a firmware version.
  std::array<unsigned char, 6> reserved{};
  std::array<unsigned char, 16> iv{};
  std::array<unsigned char, 32> encrypted_key{};
  std::array<unsigned char, SHA256_DIGEST_LENGTH> hmac_digest{};
};

static_assert(sizeof(SealedKeyFile) == 0x60);
static_assert(sizeof(c_SealedKeyMagic_) == sizeof(SealedKeyFile::magic));
static_assert(offsetof(SealedKeyFile, magic) == 0);
static_assert(offsetof(SealedKeyFile, version) == 0x08);
static_assert(offsetof(SealedKeyFile, reserved) == 0x0A);
static_assert(offsetof(SealedKeyFile, iv) == 0x10);
static_assert(offsetof(SealedKeyFile, encrypted_key) == 0x20);
static_assert(offsetof(SealedKeyFile, hmac_digest) == 0x40);

// Check the length, magic and reserved bytes without a key store. This does
// not authenticate the file or establish that its keyset is available.
bool IsSealedKey(const unsigned char *p_Input, size_t p_InputLen);

// Authenticate the complete record before decrypting its 32-byte payload.
// Both operations reject input/output overlap without changing the aliased
// vector. Other failures leave an empty output.
bool Decrypt(const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output);

// Seal exactly 32 bytes with a 16-byte IV. The 32-bit API argument must fit
// the 16-bit keyset field. On success the output contains exactly 96 bytes.
bool Encrypt(const unsigned char *p_Key, size_t p_KeyLen, const unsigned char *p_Iv, size_t p_IvLen, uint32_t p_Version, std::vector<unsigned char> &p_Output);

// Compatibility overload. The caller must provide 16 accessible IV bytes.
bool Encrypt(const unsigned char *p_Key, size_t p_KeyLen, const unsigned char *p_Iv, uint32_t p_Version, std::vector<unsigned char> &p_Output);

} // namespace sealed_key

#endif // SEALED_KEY_H_
