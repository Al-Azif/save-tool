/*
 * File: sealed_key.cc
 *
 * Encode and authenticate the 96-byte PS4 sealed-key record in wire order.
 */

// Self
#include "sealed_key.h"

// C

// C++
#include <algorithm> // std::all_of, std::copy, std::copy_n
#include <cstddef>   // offsetof, size_t
#include <cstdint>   // INT32_MAX, int32_t, UINT16_MAX, uint32_t
#include <mutex>     // std::lock_guard, std::mutex
#include <utility>   // std::move
#include <vector>    // std::vector

// Other libraries
#include <glog/logging.h> // LOG

// This Project's
#include "common.h"    // BuffersOverlap, CheckMagic
#include "crypto.h"    // AesDecryptCbc, AesEncryptCbc, c_Aes128KeySizeBytes_, GetOpenSsl, HmacSha256
#include "key_store.h" // key_store::g_KeyStoreLoadMutex, key_store::TryGetKeyData

// Banned
#include "banned.h"

namespace sealed_key {
namespace {

constexpr size_t c_KeysetOffset_{offsetof(SealedKeyFile, version)};
constexpr size_t c_ReservedOffset_{offsetof(SealedKeyFile, reserved)};
constexpr size_t c_IvOffset_{offsetof(SealedKeyFile, iv)};
constexpr size_t c_PayloadOffset_{offsetof(SealedKeyFile, encrypted_key)};
constexpr size_t c_DigestOffset_{offsetof(SealedKeyFile, hmac_digest)};

struct KeyPair {
  std::vector<unsigned char> encryption;
  std::vector<unsigned char> signing;
};

bool LoadKeys(uint32_t p_Keyset, KeyPair &p_Keys) {
  // A reload between independent lookups could mix keys from two stores.
  // Release the writer lock before doing any cryptographic work.
  const std::lock_guard<std::mutex> s_Lock{key_store::g_KeyStoreLoadMutex};
  auto s_Signing{key_store::TryGetKeyData("PS4", "SEALED_KEY", "KEY_SIGN_KEY", p_Keyset)};
  if (!s_Signing || s_Signing->empty() || s_Signing->size() > INT32_MAX) {
    LOG(ERROR) << "Missing or invalid signing key for keyset " << p_Keyset;
    return false;
  }
  auto s_Encryption{key_store::TryGetKeyData("PS4", "SEALED_KEY", "KEY_ENC_KEY", p_Keyset)};
  if (!s_Encryption || s_Encryption->size() != c_Aes128KeySizeBytes_) {
    LOG(ERROR) << "Missing or invalid AES-128 key for keyset " << p_Keyset;
    return false;
  }
  p_Keys.signing = std::move(*s_Signing);
  p_Keys.encryption = std::move(*s_Encryption);
  return true;
}

bool ComputeDigest(const std::vector<unsigned char> &p_Key, const unsigned char *p_Record, std::vector<unsigned char> &p_Digest) {
  if (!HmacSha256(p_Key.data(), static_cast<int32_t>(p_Key.size()), p_Record, c_DigestOffset_, p_Digest) || p_Digest.size() != sizeof(SealedKeyFile::hmac_digest)) {
    LOG(ERROR) << "Unable to compute sealed-key authentication tag";
    return false;
  }
  return true;
}

} // namespace

bool IsSealedKey(const unsigned char *p_Input, size_t p_InputLen) {
  return p_Input && p_InputLen == sizeof(SealedKeyFile) && CheckMagic(p_Input, c_SealedKeyMagic_, sizeof(c_SealedKeyMagic_), true) && std::all_of(p_Input + c_ReservedOffset_, p_Input + c_IvOffset_, [](unsigned char p_Byte) { return p_Byte == 0; });
}

bool Decrypt(const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output) {
  if (p_InputLen == sizeof(SealedKeyFile) && BuffersOverlap(p_Input, p_InputLen, p_Output)) {
    LOG(ERROR) << "Input and output buffers overlap";
    return false;
  }
  std::vector<unsigned char>().swap(p_Output);
  if (!IsSealedKey(p_Input, p_InputLen)) {
    LOG(ERROR) << "Invalid sealed-key size, magic or reserved bytes";
    return false;
  }

  const uint32_t s_Keyset{static_cast<uint32_t>(p_Input[c_KeysetOffset_]) | (static_cast<uint32_t>(p_Input[c_KeysetOffset_ + 1]) << 8)};
  KeyPair s_Keys;
  std::vector<unsigned char> s_Digest;
  if (!LoadKeys(s_Keyset, s_Keys) || !ComputeDigest(s_Keys.signing, p_Input, s_Digest)) {
    return false;
  }
  if (!GetOpenSsl()->DigestMatches(s_Digest.data(), p_Input + c_DigestOffset_, s_Digest.size())) {
    LOG(ERROR) << "Sealed-key authentication failed";
    return false;
  }

  constexpr size_t c_Size_{sizeof(SealedKeyFile::encrypted_key)};
  if (AesDecryptCbc(s_Keys.encryption.data(), s_Keys.encryption.size(), p_Input + c_IvOffset_, p_Input + c_PayloadOffset_, c_Size_, p_Output) != c_Size_ || p_Output.size() != c_Size_) {
    LOG(ERROR) << "Unable to decrypt sealed-key payload";
    std::vector<unsigned char>().swap(p_Output);
    return false;
  }
  return true;
}

bool Encrypt(const unsigned char *p_Key, size_t p_KeyLen, const unsigned char *p_Iv, size_t p_IvLen, uint32_t p_Version, std::vector<unsigned char> &p_Output) {
  // Validate each extent before passing it to the range comparison. Aliased
  // inputs would be invalidated by clearing the output vector.
  if ((p_KeyLen == sizeof(SealedKeyFile::encrypted_key) && BuffersOverlap(p_Key, p_KeyLen, p_Output)) || (p_IvLen == sizeof(SealedKeyFile::iv) && BuffersOverlap(p_Iv, p_IvLen, p_Output))) {
    LOG(ERROR) << "Input and output buffers overlap";
    return false;
  }
  bool s_ArgError{false};
  if (!p_Key || p_KeyLen != sizeof(SealedKeyFile::encrypted_key)) {
    LOG(ERROR) << "Expected 32 bytes of key material";
    s_ArgError = true;
  }
  if (!p_Iv || p_IvLen != sizeof(SealedKeyFile::iv)) {
    LOG(ERROR) << "Expected a 16-byte IV";
    s_ArgError = true;
  }
  if (p_Version > UINT16_MAX) {
    LOG(ERROR) << "Keyset exceeds the 16-bit field";
    s_ArgError = true;
  }
  std::vector<unsigned char>().swap(p_Output);
  KeyPair s_Keys;
  if (s_ArgError || !LoadKeys(p_Version, s_Keys)) {
    return false;
  }

  std::vector<unsigned char> s_Ciphertext;
  if (AesEncryptCbc(s_Keys.encryption.data(), s_Keys.encryption.size(), p_Iv, p_Key, p_KeyLen, s_Ciphertext) != p_KeyLen || s_Ciphertext.size() != p_KeyLen) {
    LOG(ERROR) << "Unable to encrypt sealed-key payload";
    return false;
  }

  // Build the wire image once. Value initialization zeroes the reserved bytes.
  std::vector<unsigned char> s_Record(sizeof(SealedKeyFile), 0);
  std::copy_n(c_SealedKeyMagic_, sizeof(c_SealedKeyMagic_), s_Record.begin());
  s_Record[c_KeysetOffset_] = static_cast<unsigned char>(p_Version);
  s_Record[c_KeysetOffset_ + 1] = static_cast<unsigned char>(p_Version >> 8);
  std::copy_n(p_Iv, p_IvLen, s_Record.begin() + c_IvOffset_);
  std::copy(s_Ciphertext.begin(), s_Ciphertext.end(), s_Record.begin() + c_PayloadOffset_);
  std::vector<unsigned char> s_Digest;
  if (!ComputeDigest(s_Keys.signing, s_Record.data(), s_Digest)) {
    return false;
  }
  std::copy(s_Digest.begin(), s_Digest.end(), s_Record.begin() + c_DigestOffset_);
  p_Output = std::move(s_Record);
  return true;
}

bool Encrypt(const unsigned char *p_Key, size_t p_KeyLen, const unsigned char *p_Iv, uint32_t p_Version, std::vector<unsigned char> &p_Output) {
  return Encrypt(p_Key, p_KeyLen, p_Iv, sizeof(SealedKeyFile::iv), p_Version, p_Output);
}

} // namespace sealed_key
