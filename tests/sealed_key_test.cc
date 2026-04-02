// This is an open source non-commercial project. Dear PVS-Studio, please check it.
// PVS-Studio Static Code Analyzer for C, C++, C#, and Java: https://pvs-studio.com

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
#include <filesystem> // std::filesystem::exists, std::filesystem::path, std::filesystem::remove_all
#include <fstream>    // std::ofstream
#include <vector>     // std::vector

// Other libraries
#include <gtest/gtest.h> // testing macros

// This Project's
#include "key_store.h" // key_store::LoadKeyStore

// Banned
#include "../external/banned/banned.h"

using namespace sealed_key;

// ============================================================================
// Test helpers
// ============================================================================

/*
 * @brief Write a JSON key-store to the temp directory and load it via @c
 *        key_store::LoadKeyStore.
 *
 * This is called at the beginning of most tests to set up the global key store
 * singleton with the keys that Encrypt / Decrypt expect to find.
 *
 * @param[in] content Raw JSON string to write to the temp file.
 */
static void prepareKeyStore(const std::string &content) {
  // Reuse earlier helper by writing file
  std::filesystem::path path{std::filesystem::temp_directory_path() / "sealed_keystore.json"};
  std::ofstream ofs(path);
  ofs << content;
  ofs.close();
  (void)key_store::LoadKeyStore(path);
}

// ============================================================================
// IsSealedKey
// ============================================================================

// @brief Null pointer and undersized buffer must both be rejected.
TEST(SealedKey, IsSealedKeyInvalid) {
  EXPECT_FALSE(IsSealedKey(nullptr, 0));
  unsigned char buf[10] = {0};
  EXPECT_FALSE(IsSealedKey(buf, sizeof(buf)));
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
static const char *s_ValidKeystore = R"({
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
  prepareKeyStore(s_ValidKeystore);

  unsigned char sampleKey[sizeof(SealedKeyFile::encrypted_key)];
  for (size_t i{0}; i < sizeof(sampleKey); i++) {
    sampleKey[i] = static_cast<unsigned char>(i);
  }
  unsigned char iv[sizeof(SealedKeyFile::iv)] = {0};
  std::vector<unsigned char> sealed;
  ASSERT_TRUE(Encrypt(sampleKey, sizeof(sampleKey), iv, 0, sealed));
  EXPECT_TRUE(IsSealedKey(sealed.data(), sealed.size()));
  std::vector<unsigned char> decrypted;
  ASSERT_TRUE(Decrypt(sealed.data(), sealed.size(), decrypted));
  EXPECT_EQ(decrypted.size(), sizeof(sampleKey));
  EXPECT_EQ(memcmp(decrypted.data(), sampleKey, decrypted.size()), 0);
}

// ============================================================================
// IsSealedKey edge cases
// ============================================================================

// @brief Test combinations of correct/incorrect magic and correct/incorrect
//        size to ensure both conditions are checked independently.
TEST(SealedKey, IsSealedKeyEdgeCases) {
  unsigned char buf[96] = {0};
  // Correct magic but too short
  std::copy_n(c_SealedKeyMagic_, sizeof(c_SealedKeyMagic_), buf);
  EXPECT_FALSE(IsSealedKey(buf, sizeof(buf) - 1));

  // Correct magic and correct length should pass since IsSealedKey doesn't
  // inspect contents
  EXPECT_TRUE(IsSealedKey(buf, sizeof(buf)));

  // Wrong magic, correct size
  memset(buf, 0xff, sizeof(buf));
  EXPECT_FALSE(IsSealedKey(buf, sizeof(buf)));
}

// ============================================================================
// Encrypt argument validation
// ============================================================================

// @brief Null pointers, wrong sizes, and missing key-store entries should all
//        cause @c Encrypt to return @c false.
TEST(SealedKey, EncryptArgumentValidation) {
  unsigned char key[sizeof(SealedKeyFile::encrypted_key)] = {0};
  unsigned char iv[sizeof(SealedKeyFile::iv)] = {0};
  std::vector<unsigned char> out;

  // null pointers / invalid sizes
  EXPECT_FALSE(Encrypt(nullptr, sizeof(key), iv, 0, out));
  EXPECT_FALSE(Encrypt(key, sizeof(key) - 1, iv, 0, out));
  EXPECT_FALSE(Encrypt(key, sizeof(key), nullptr, 0, out));

  // Missing keystore entries
  prepareKeyStore("{}");
  EXPECT_FALSE(Encrypt(key, sizeof(key), iv, 0, out));
}

// ============================================================================
// Encrypt key-length mismatch
// ============================================================================

// @brief When @c KEY_ENC_KEY has the wrong byte length, the AES-CBC encryption
//        step must fail, causing @c Encrypt to return @c false.
TEST(SealedKey, EncryptKeyStoreKeyLengthMismatch) {
  // Key store has an encryption key of wrong length to force AesEncryptCbc
  // failure
  prepareKeyStore(R"({
        "SEALED_KEY": {
            "KEY_SIGN_KEY": ["00112233445566778899aabbccddeeff"],
            "KEY_ENC_KEY": ["00"]
        }
    })");

  unsigned char key[sizeof(SealedKeyFile::encrypted_key)] = {0};
  unsigned char iv[sizeof(SealedKeyFile::iv)] = {0};
  std::vector<unsigned char> out;
  EXPECT_FALSE(Encrypt(key, sizeof(key), iv, 0, out));
}

// ============================================================================
// Decrypt argument validation
// ============================================================================

// @brief Overlapping buffers, null pointers, and zero-length inputs must all
//        be rejected by @c Decrypt.
TEST(SealedKey, DecryptArgumentValidation) {
  std::vector<unsigned char> v(10);
  // Overlapping buffers should be rejected early
  EXPECT_FALSE(Decrypt(v.data(), v.size(), v));
  // null/zero length
  std::vector<unsigned char> out;
  EXPECT_FALSE(Decrypt(nullptr, 0, out));
  EXPECT_FALSE(Decrypt(v.data(), 0, out));
}

// @brief Garbage data that does not contain a valid sealed-key header must be
//        rejected.
TEST(SealedKey, DecryptWithInvalidInputs) {
  std::vector<unsigned char> out;
  unsigned char garbage[32] = {0};
  EXPECT_FALSE(Decrypt(garbage, sizeof(garbage), out));
}

// ============================================================================
// HMAC tamper detection
// ============================================================================

// @brief Encrypt a valid sealed key, then flip the last byte (part of the HMAC
//        tag). Decryption must fail because the tag no longer matches.
TEST(SealedKey, DecryptHmacMismatch) {
  prepareKeyStore(s_ValidKeystore);

  unsigned char sampleKey[sizeof(SealedKeyFile::encrypted_key)];
  for (size_t i{0}; i < sizeof(sampleKey); i++) {
    sampleKey[i] = static_cast<unsigned char>(i);
  }
  unsigned char iv[sizeof(SealedKeyFile::iv)] = {0};
  std::vector<unsigned char> sealed;
  ASSERT_TRUE(Encrypt(sampleKey, sizeof(sampleKey), iv, 0, sealed));

  // Flip a bit in the HMAC area (last byte)
  sealed.back() ^= 1;
  std::vector<unsigned char> decrypted;
  EXPECT_FALSE(Decrypt(sealed.data(), sealed.size(), decrypted));
}

// ============================================================================
// Missing / wrong key-store entries on decrypt
// ============================================================================

// @brief After encrypting with a valid key store, load an empty store so that
//        @c GetKeyData throws, causing @c Decrypt to fail gracefully.
TEST(SealedKey, DecryptMissingKeys) {
  // Create a valid sealed blob then clear keystore
  prepareKeyStore(s_ValidKeystore);
  unsigned char sampleKey[sizeof(SealedKeyFile::encrypted_key)] = {0};
  unsigned char iv[sizeof(SealedKeyFile::iv)] = {0};
  std::vector<unsigned char> sealed;
  ASSERT_TRUE(Encrypt(sampleKey, sizeof(sampleKey), iv, 0, sealed));

  // Load empty store so GetKeyData will throw
  prepareKeyStore("{}");
  std::vector<unsigned char> decrypted;
  EXPECT_FALSE(Decrypt(sealed.data(), sealed.size(), decrypted));
}

// @brief Encrypt with a valid key store, then swap in a store whose @c
//        KEY_ENC_KEY has an impossible length. The AES-CBC decryption step
//        should fail, causing @c Decrypt to return @c false.
TEST(SealedKey, DecryptWrongEncKey) {
  // Create a good sealed blob
  prepareKeyStore(s_ValidKeystore);
  unsigned char sampleKey[sizeof(SealedKeyFile::encrypted_key)] = {0};
  unsigned char iv[sizeof(SealedKeyFile::iv)] = {0};
  std::vector<unsigned char> sealed;
  ASSERT_TRUE(Encrypt(sampleKey, sizeof(sampleKey), iv, 0, sealed));

  // Now change keystore so encryption key is wrong length -> decryption should
  // fail
  prepareKeyStore(R"({
        "SEALED_KEY": {
            "KEY_SIGN_KEY": ["00112233445566778899aabbccddeeff"],
            "KEY_ENC_KEY": ["00"]
        }
    })");
  std::vector<unsigned char> decrypted;
  EXPECT_FALSE(Decrypt(sealed.data(), sealed.size(), decrypted));
}
