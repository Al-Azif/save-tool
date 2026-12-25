/*
 * File: sealed_key_test.cc
 *
 * Summary:
 *     Unit tests for sealed-key encrypt/decrypt.
 *
 * Description:
 *     Covers IsSealedKey, Encrypt/Decrypt round-trip, HMAC tamper detection,
 *     and missing key-store entries.
 */

// Self
#include "sealed_key.h"

// C

// C++
#include <algorithm>  // std::copy_n
#include <cstddef>    // size_t
#include <cstring>    // std::memcmp, std::memset
#include <filesystem> // std::filesystem::path, std::filesystem::temp_directory_path
#include <fstream>    // std::ofstream
#include <string>     // std::string
#include <vector>     // std::vector

// Other libraries
#include <gtest/gtest.h> // ASSERT_TRUE, EXPECT_EQ, EXPECT_FALSE, EXPECT_TRUE, TEST

// This Project's
#include "key_store.h" // key_store::LoadKeyStore

// Banned
#include "banned.h"

using namespace sealed_key;

// ============================================================================
// Test helpers
// ============================================================================

/*
 * @brief Write a JSON key-store to the temp directory and load it via @c
 *        key_store::LoadKeyStore.
 *
 * This is called at the beginning of most tests to set up the global key store
 * singleton with the keys that Encrypt/Decrypt expect to find.
 *
 * @param[in] p_Content Raw JSON string to write to the temp file.
 */
static void PrepareKeyStore(const std::string &p_Content) {
  // Reuse earlier helper by writing file
  std::filesystem::path s_Path{std::filesystem::temp_directory_path() / "sealed_keystore.json"};
  std::ofstream s_Ofs(s_Path);
  s_Ofs << p_Content;
  s_Ofs.close();
  (void)key_store::LoadKeyStore(s_Path);
}

// ============================================================================
// IsSealedKey
// ============================================================================

// @brief Null pointer and undersized buffer must both be rejected.
TEST(SealedKey, IsSealedKeyInvalid) {
  EXPECT_FALSE(IsSealedKey(nullptr, 0));
  unsigned char s_Buf[10]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  EXPECT_FALSE(IsSealedKey(s_Buf, sizeof(s_Buf)));
}

// ============================================================================
// Constants
// ============================================================================

/*
 * @brief A minimal but valid key-store JSON containing the two keys that the
 *        sealed-key module requires: @c KEY_SIGN_KEY (HMAC) and @c KEY_ENC_KEY
 *        (AES-CBC).
 *
 * Each key is provided as a single-element array of 16-byte hex strings so
 * that @c GetKeyData("SEALED_KEY", "KEY_SIGN_KEY", 0) works.
 */
static const char *c_ValidKeystore_ = R"({
        "SEALED_KEY": {
            "KEY_SIGN_KEY": ["00112233445566778899aabbccddeeff"],
            "KEY_ENC_KEY": ["ffeeddccbbaa99887766554433221100"]
        }
    })";

// ============================================================================
// Round-trip encrypt -> decrypt
// ============================================================================

// @brief Happy-path: encrypt a sample key, verify @c IsSealedKey, decrypt it,
//        and confirm the plaintext matches.
TEST(SealedKey, EncryptDecryptRoundTrip) {
  // Happy path: round trip with valid keystore
  PrepareKeyStore(c_ValidKeystore_);

  unsigned char s_SampleKey[sizeof(SealedKeyFile::encrypted_key)]; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  for (size_t i{0}; i < sizeof(s_SampleKey); i++) {
    s_SampleKey[i] = static_cast<unsigned char>(i);
  }
  unsigned char s_Iv[sizeof(SealedKeyFile::iv)]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  std::vector<unsigned char> s_Sealed;
  ASSERT_TRUE(Encrypt(s_SampleKey, sizeof(s_SampleKey), s_Iv, 0, s_Sealed));
  EXPECT_TRUE(IsSealedKey(s_Sealed.data(), s_Sealed.size()));
  std::vector<unsigned char> s_Decrypted;
  ASSERT_TRUE(Decrypt(s_Sealed.data(), s_Sealed.size(), s_Decrypted));
  EXPECT_EQ(s_Decrypted.size(), sizeof(s_SampleKey));
  EXPECT_EQ(std::memcmp(s_Decrypted.data(), s_SampleKey, s_Decrypted.size()), 0);
}

// ============================================================================
// IsSealedKey edge cases
// ============================================================================

// @brief Test combinations of correct/incorrect magic and correct/incorrect
//        size to ensure both conditions are checked independently.
TEST(SealedKey, IsSealedKeyEdgeCases) {
  unsigned char s_Buf[96]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  // Correct magic but too short
  std::copy_n(c_SealedKeyMagic_, sizeof(c_SealedKeyMagic_), s_Buf);
  EXPECT_FALSE(IsSealedKey(s_Buf, sizeof(s_Buf) - 1));

  // Correct magic and correct length should pass since IsSealedKey doesn't
  // inspect contents
  EXPECT_TRUE(IsSealedKey(s_Buf, sizeof(s_Buf)));

  // Wrong magic, correct size
  std::memset(s_Buf, 0xff, sizeof(s_Buf));
  EXPECT_FALSE(IsSealedKey(s_Buf, sizeof(s_Buf)));
}

// ============================================================================
// Encrypt argument validation
// ============================================================================

// @brief Null pointers, wrong sizes, and missing key-store entries should all
//        cause @c Encrypt to return @c false.
TEST(SealedKey, EncryptArgumentValidation) {
  unsigned char s_Key[sizeof(SealedKeyFile::encrypted_key)]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  unsigned char s_Iv[sizeof(SealedKeyFile::iv)]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  std::vector<unsigned char> s_Out;

  // null pointers/invalid sizes
  EXPECT_FALSE(Encrypt(nullptr, sizeof(s_Key), s_Iv, 0, s_Out));
  EXPECT_FALSE(Encrypt(s_Key, sizeof(s_Key) - 1, s_Iv, 0, s_Out));
  EXPECT_FALSE(Encrypt(s_Key, sizeof(s_Key), nullptr, 0, s_Out));

  // Missing keystore entries
  PrepareKeyStore("{}");
  EXPECT_FALSE(Encrypt(s_Key, sizeof(s_Key), s_Iv, 0, s_Out));
}

// ============================================================================
// Encrypt key-length mismatch
// ============================================================================

// @brief When @c KEY_ENC_KEY has the wrong byte length, the AES-CBC encryption
//        step must fail, causing @c Encrypt to return @c false.
TEST(SealedKey, EncryptKeyStoreKeyLengthMismatch) {
  // Key store has an encryption key of wrong length to force AesEncryptCbc
  // failure
  PrepareKeyStore(R"({
        "SEALED_KEY": {
            "KEY_SIGN_KEY": ["00112233445566778899aabbccddeeff"],
            "KEY_ENC_KEY": ["00"]
        }
    })");

  unsigned char s_Key[sizeof(SealedKeyFile::encrypted_key)]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  unsigned char s_Iv[sizeof(SealedKeyFile::iv)]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  std::vector<unsigned char> s_Out;
  EXPECT_FALSE(Encrypt(s_Key, sizeof(s_Key), s_Iv, 0, s_Out));
}

// ============================================================================
// Decrypt argument validation
// ============================================================================

// @brief Overlapping buffers, null pointers, and zero-length inputs must all
//        be rejected by @c Decrypt.
TEST(SealedKey, DecryptArgumentValidation) {
  std::vector<unsigned char> s_V(10);
  // Overlapping buffers should be rejected early
  EXPECT_FALSE(Decrypt(s_V.data(), s_V.size(), s_V));
  // null/zero length
  std::vector<unsigned char> s_Out;
  EXPECT_FALSE(Decrypt(nullptr, 0, s_Out));
  EXPECT_FALSE(Decrypt(s_V.data(), 0, s_Out));
}

// @brief Garbage data that does not contain a valid sealed-key header must be
//        rejected.
TEST(SealedKey, DecryptWithInvalidInputs) {
  std::vector<unsigned char> s_Out;
  unsigned char s_Garbage[32]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  EXPECT_FALSE(Decrypt(s_Garbage, sizeof(s_Garbage), s_Out));
}

// ============================================================================
// HMAC tamper detection
// ============================================================================

// @brief Encrypt a valid sealed key, then flip the last byte (part of the HMAC
//        tag). Decryption must fail because the tag no longer matches.
TEST(SealedKey, DecryptHmacMismatch) {
  PrepareKeyStore(c_ValidKeystore_);

  unsigned char s_SampleKey[sizeof(SealedKeyFile::encrypted_key)]; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  for (size_t i{0}; i < sizeof(s_SampleKey); i++) {
    s_SampleKey[i] = static_cast<unsigned char>(i);
  }
  unsigned char s_Iv[sizeof(SealedKeyFile::iv)]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  std::vector<unsigned char> s_Sealed;
  ASSERT_TRUE(Encrypt(s_SampleKey, sizeof(s_SampleKey), s_Iv, 0, s_Sealed));

  // Flip a bit in the HMAC area (last byte)
  s_Sealed.back() ^= 1;
  std::vector<unsigned char> s_Decrypted;
  EXPECT_FALSE(Decrypt(s_Sealed.data(), s_Sealed.size(), s_Decrypted));
}

// ============================================================================
// Missing/wrong key-store entries on decrypt
// ============================================================================

// @brief After encrypting with a valid key store, load an empty store so that
//        @c GetKeyData throws, causing @c Decrypt to fail gracefully.
TEST(SealedKey, DecryptMissingKeys) {
  // Create a valid sealed blob then clear keystore
  PrepareKeyStore(c_ValidKeystore_);
  unsigned char s_SampleKey[sizeof(SealedKeyFile::encrypted_key)]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  unsigned char s_Iv[sizeof(SealedKeyFile::iv)]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  std::vector<unsigned char> s_Sealed;
  ASSERT_TRUE(Encrypt(s_SampleKey, sizeof(s_SampleKey), s_Iv, 0, s_Sealed));

  // Load empty store so GetKeyData will throw
  PrepareKeyStore("{}");
  std::vector<unsigned char> s_Decrypted;
  EXPECT_FALSE(Decrypt(s_Sealed.data(), s_Sealed.size(), s_Decrypted));
}

// @brief Encrypt with a valid key store, then swap in a store whose @c
//        KEY_ENC_KEY has an impossible length. The AES-CBC decryption step
//        should fail, causing @c Decrypt to return @c false.
TEST(SealedKey, DecryptWrongEncKey) {
  // Create a good sealed blob
  PrepareKeyStore(c_ValidKeystore_);
  unsigned char s_SampleKey[sizeof(SealedKeyFile::encrypted_key)]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  unsigned char s_Iv[sizeof(SealedKeyFile::iv)]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  std::vector<unsigned char> s_Sealed;
  ASSERT_TRUE(Encrypt(s_SampleKey, sizeof(s_SampleKey), s_Iv, 0, s_Sealed));

  // Now change keystore so encryption key is wrong length -> decryption should
  // fail
  PrepareKeyStore(R"({
        "SEALED_KEY": {
            "KEY_SIGN_KEY": ["00112233445566778899aabbccddeeff"],
            "KEY_ENC_KEY": ["00"]
        }
    })");
  std::vector<unsigned char> s_Decrypted;
  EXPECT_FALSE(Decrypt(s_Sealed.data(), s_Sealed.size(), s_Decrypted));
}
