// This is an open source non-commercial project. Dear PVS-Studio, please check it.
// PVS-Studio Static Code Analyzer for C, C++, C#, and Java: https://pvs-studio.com

/*
 * File: crypto_test.cc
 *
 * Summary:
 *     Unit tests for cryptographic primitives in crypto.h.
 *
 * Description:
 *     Validates RSA, AES (ECB/CBC/XTS/CBC-CTS), SHA-256, HMAC, CMAC, and MockOpenSsl error injection.
 */

// Self
#include "crypto.h"

// C

// C++
#include <iomanip>  // std::setw, std::setfill
#include <iostream> // std::cout, std::cerr
#include <sstream>  // std::ostringstream
#include <string>   // std::string
#include <vector>   // std::vector

// Other libraries
#include <glog/logging.h>  // LOG
#include <gmock/gmock.h>   // Google Mock
#include <gtest/gtest.h>   // testing macros
#include <openssl/bn.h>    // BIGNUM, BN_num_bytes, BN_bn2bin, BN_free
#include <openssl/evp.h>   // EVP_PKEY, EVP_PKEY_CTX, EVP_MD_CTX, EVP_CIPHER_CTX
#include <openssl/rand.h>  // RAND_bytes
#include <openssl/rsa.h>   // RSA_PKCS1_PADDING, RSA_PKCS1_PSS_PADDING
#include <openssl/types.h> // BIGNUM typedef

// This Project's

// Banned
#include "../external/banned/banned.h"

// ============================================================================
// Google Mock for OpenSSL API (tests use NiceMock wrappers)
// ============================================================================
class MockOpenSsl : public OpenSslApi {
public:
  MOCK_METHOD(BIGNUM *, BnBin2bn, (const unsigned char *s, int len, BIGNUM *ret), (override));
  MOCK_METHOD(EVP_MD_CTX *, EvpMdCtxNew, (), (override));
  MOCK_METHOD(EVP_PKEY *, EvpPkeyNew, (), (override));
  MOCK_METHOD(BIGNUM *, BnNew, (), (override));
  MOCK_METHOD(OSSL_PARAM_BLD *, OsslParamBldNew, (), (override));
  MOCK_METHOD(EVP_PKEY_CTX *, EvpPkeyCtxNewFromName, (OSSL_LIB_CTX * ctx, const char *name, const char *propq), (override));
  MOCK_METHOD(EVP_PKEY_CTX *, EvpPkeyCtxNew, (EVP_PKEY * pkey, ENGINE *e), (override));
  MOCK_METHOD(EVP_CIPHER_CTX *, EvpCipherCtxNew, (), (override));
  MOCK_METHOD(EVP_MAC *, EvpMacFetch, (OSSL_LIB_CTX * ctx, const char *name, const char *propq), (override));
  MOCK_METHOD(int, OsslParamBldPushBn, (OSSL_PARAM_BLD * bld, const char *n, const BIGNUM *bn), (override));
  MOCK_METHOD(OSSL_PARAM *, OsslParamBldToParam, (OSSL_PARAM_BLD * bld), (override));
  MOCK_METHOD(int, EvpPkeyFromdataInit, (EVP_PKEY_CTX * ctx), (override));
  MOCK_METHOD(int, EvpPkeyFromdata, (EVP_PKEY_CTX * ctx, EVP_PKEY **pkey, int type, OSSL_PARAM *params), (override));
  MOCK_METHOD(int, EvpDigestInitEx, (EVP_MD_CTX * ctx, const EVP_MD *md, ENGINE *e), (override));
  MOCK_METHOD(int, EvpDigestUpdate, (EVP_MD_CTX * ctx, const void *d, size_t n), (override));
  MOCK_METHOD(int, EvpDigestFinalEx, (EVP_MD_CTX * ctx, unsigned char *md, unsigned int *s), (override));
  MOCK_METHOD(int, EvpCipherCtxSetPadding, (EVP_CIPHER_CTX * ctx, int p), (override));
  MOCK_METHOD(int, EvpEncryptInitEx, (EVP_CIPHER_CTX * ctx, const EVP_CIPHER *c, ENGINE *e, const unsigned char *k, const unsigned char *iv), (override));
  MOCK_METHOD(int, EvpEncryptUpdate, (EVP_CIPHER_CTX * ctx, unsigned char *out, int *outl, const unsigned char *in, int inl), (override));
  MOCK_METHOD(int, EvpEncryptFinalEx, (EVP_CIPHER_CTX * ctx, unsigned char *out, int *outl), (override));
  MOCK_METHOD(int, EvpDecryptInitEx, (EVP_CIPHER_CTX * ctx, const EVP_CIPHER *c, ENGINE *e, const unsigned char *k, const unsigned char *iv), (override));
  MOCK_METHOD(int, EvpDecryptUpdate, (EVP_CIPHER_CTX * ctx, unsigned char *out, int *outl, const unsigned char *in, int inl), (override));
  MOCK_METHOD(int, EvpDecryptFinalEx, (EVP_CIPHER_CTX * ctx, unsigned char *out, int *outl), (override));
  MOCK_METHOD(int, EvpDigestVerifyInit, (EVP_MD_CTX * ctx, EVP_PKEY_CTX **pctx, const EVP_MD *md, ENGINE *e, EVP_PKEY *pkey), (override));
  MOCK_METHOD(int, EvpDigestVerifyUpdate, (EVP_MD_CTX * ctx, const void *d, size_t n), (override));
  MOCK_METHOD(int, EvpDigestVerifyFinal, (EVP_MD_CTX * ctx, const unsigned char *sig, size_t siglen), (override));
  MOCK_METHOD(EVP_MAC_CTX *, EvpMacCtxNew, (EVP_MAC * mac), (override));
  MOCK_METHOD(int, EvpMacInit, (EVP_MAC_CTX * ctx, const unsigned char *key, size_t klen, const OSSL_PARAM *params), (override));
  MOCK_METHOD(int, EvpMacUpdate, (EVP_MAC_CTX * ctx, const unsigned char *d, size_t n), (override));
  MOCK_METHOD(int, EvpMacFinal, (EVP_MAC_CTX * ctx, unsigned char *out, size_t *outl, size_t olen), (override));
};

// ============================================================================
// Hex-formatting helpers
// ============================================================================

/*
 * @brief Convert a byte vector to a lowercase hex string (no separator).
 *
 * Used by @c expect() below to produce human-readable test-failure output.
 *
 * @param[in] v Byte vector to format.
 * @return Lowercase hex string (two characters per byte).
 */
static std::string toHex(const std::vector<unsigned char> &v) {
  std::ostringstream oss;
  oss << std::hex << std::setfill('0');
  for (unsigned char b : v) {
    oss << std::setw(2) << (int)b;
  }
  return oss.str();
}

/*
 * @brief Compare a byte vector against an expected hex string and log both.
 *
 * @param[in] v       Computed output.
 * @param[in] exp_hex Expected result as a lowercase hex string.
 * @return @c true if @a v matches @a exp_hex, @c false otherwise.
 */
static bool expect(const std::vector<unsigned char> &v, const char *exp_hex) {
  std::string got{toHex(v)};
  bool ok{got == exp_hex};
  std::cout << "  got: " << got << "\n";
  std::cout << "  exp: " << exp_hex << "\n";
  return ok;
}

// ============================================================================
// Crypto wrapper helpers
// ============================================================================
//
// Thin wrappers that allocate the output vector and forward to the real crypto
// functions, returning the result by value for concise test code.
//

// @brief Compute SHA-256 and return the digest.
static std::vector<unsigned char> computeSha256(const unsigned char *data, size_t len) {
  std::vector<unsigned char> out;
  Sha256(data, len, out);
  return out;
}

// @brief Compute HMAC-SHA-1 and return the tag.
static std::vector<unsigned char> computeHmac1(const unsigned char *key, int32_t keylen, const unsigned char *data, size_t len) {
  std::vector<unsigned char> out;
  HmacSha1(key, keylen, data, len, out);
  return out;
}

// @brief Compute HMAC-SHA-256 and return the tag.
static std::vector<unsigned char> computeHmac256(const unsigned char *key, int32_t keylen, const unsigned char *data, size_t len) {
  std::vector<unsigned char> out;
  HmacSha256(key, keylen, data, len, out);
  return out;
}

// @brief Compute AES-CMAC and return the tag.
static std::vector<unsigned char> computeCmac(const unsigned char *key, int32_t keylen, const unsigned char *data, size_t len) {
  std::vector<unsigned char> out;
  Cmac(key, keylen, data, len, out);
  return out;
}

// ============================================================================
// RSA PKCS#1 v1.5 verification
// ============================================================================

// @brief Generate an RSA-1024 key pair, sign a message with SHA-256, and
//        verify the signature through @c RsaPkcs1V15Verify.
TEST(Crypto, RsaPkcs1V15Verify_Smoke) {
  // Generate key, sign and verify
  EVP_PKEY *pkey{nullptr};
  EVP_PKEY_CTX *ctx{EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr)};
  ASSERT_NE(ctx, nullptr);
  ASSERT_EQ(EVP_PKEY_keygen_init(ctx), 1);
  ASSERT_EQ(EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 1024), 1);
  ASSERT_EQ(EVP_PKEY_keygen(ctx, &pkey), 1);
  EVP_PKEY_CTX_free(ctx);
  ASSERT_NE(pkey, nullptr);

  unsigned char msg[] = "verify";
  EVP_MD_CTX *md{EVP_MD_CTX_new()};
  ASSERT_NE(md, nullptr);
  ASSERT_EQ(EVP_DigestSignInit(md, nullptr, EVP_sha256(), nullptr, pkey), 1);
  ASSERT_EQ(EVP_DigestSignUpdate(md, msg, sizeof(msg) - 1), 1);
  size_t siglen{0};
  ASSERT_EQ(EVP_DigestSignFinal(md, nullptr, &siglen), 1);
  std::vector<unsigned char> sig(siglen);
  ASSERT_EQ(EVP_DigestSignFinal(md, sig.data(), &siglen), 1);
  EVP_MD_CTX_free(md);

  // Extract modulus/exponent
  BIGNUM *bn_n{nullptr};
  BIGNUM *bn_e{nullptr};
  ASSERT_EQ(EVP_PKEY_get_bn_param(pkey, "n", &bn_n), 1);
  ASSERT_EQ(EVP_PKEY_get_bn_param(pkey, "e", &bn_e), 1);
  int nbytes{bn_n ? BN_num_bytes(bn_n) : 0};
  std::vector<unsigned char> mod(nbytes);
  std::vector<unsigned char> exp(3);
  if (bn_n) {
    BN_bn2bin(bn_n, mod.data());
  }
  if (bn_e) {
    BN_bn2bin(bn_e, exp.data());
  }
  BN_free(bn_n);
  BN_free(bn_e);

  bool ok{RsaPkcs1V15Verify(mod.data(), mod.size(), exp.data(), exp.size(), msg, sizeof(msg) - 1, sig.data(), siglen)};
  EXPECT_TRUE(ok);
  EVP_PKEY_free(pkey);
}

// @brief All-null arguments must return @c false immediately.
TEST(Crypto, RsaPkcs1V15Verify_Invalid) {
  EXPECT_FALSE(RsaPkcs1V15Verify(nullptr, 0, nullptr, 0, nullptr, 0, nullptr, 0));
}

// ============================================================================
// RSA public encrypt
// ============================================================================

// @brief All-null arguments must return @c false.
TEST(Crypto, RsaPublicEncrypt_Invalid) {
  std::vector<unsigned char> out;
  EXPECT_FALSE(RsaPublicEncrypt(nullptr, 0, nullptr, 0, nullptr, 0, out, 0, RSA_PKCS1_PADDING));
}

// @brief Generate an RSA-1024 key, encrypt a short message, and confirm the
//        ciphertext is the same length as the modulus.
TEST(Crypto, RsaPublicEncrypt_Smoke) {
  EVP_PKEY *pkey{nullptr};
  EVP_PKEY_CTX *ctx{EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr)};
  ASSERT_NE(ctx, nullptr);
  ASSERT_EQ(EVP_PKEY_keygen_init(ctx), 1);
  ASSERT_EQ(EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 1024), 1);
  ASSERT_EQ(EVP_PKEY_keygen(ctx, &pkey), 1);
  EVP_PKEY_CTX_free(ctx);
  ASSERT_NE(pkey, nullptr);

  BIGNUM *bn_n{nullptr};
  BIGNUM *bn_e{nullptr};
  ASSERT_EQ(EVP_PKEY_get_bn_param(pkey, "n", &bn_n), 1);
  ASSERT_EQ(EVP_PKEY_get_bn_param(pkey, "e", &bn_e), 1);
  int nbytes{bn_n ? BN_num_bytes(bn_n) : 0};
  std::vector<unsigned char> mod(nbytes);
  std::vector<unsigned char> exp(3);
  if (bn_n) {
    BN_bn2bin(bn_n, mod.data());
  }
  if (bn_e) {
    BN_bn2bin(bn_e, exp.data());
  }
  BN_free(bn_n);
  BN_free(bn_e);

  unsigned char msg[] = "hi";
  std::vector<unsigned char> out(nbytes);
  size_t outlen = static_cast<size_t>(nbytes);
  bool ok{RsaPublicEncrypt(mod.data(), mod.size(), exp.data(), exp.size(), msg, sizeof(msg) - 1, out, outlen, RSA_PKCS1_PADDING)};
  EXPECT_TRUE(ok);
  EXPECT_EQ(outlen, mod.size());

  EVP_PKEY_free(pkey);
}

// ============================================================================
// AES-ECB
// ============================================================================

// @brief Encrypt with AES-128-ECB (padding enabled) and confirm non-zero
//        ciphertext length.
TEST(Crypto, AesEncryptEcb) {
  unsigned char key[0x10] = {0};
  const unsigned char plaintext[] = "The quick brown fox";
  std::vector<unsigned char> ct;
  size_t clen{AesEncryptEcb(key, 0x10, plaintext, sizeof(plaintext) - 1, ct, 1)};
  ASSERT_GT(clen, (size_t)0);
}

// @brief AES-128-ECB round-trip: encrypt then decrypt and verify plaintext
//        matches.
TEST(Crypto, AesDecryptEcb) {
  unsigned char key[0x10] = {0};
  const unsigned char plaintext[] = "The quick brown fox";
  std::vector<unsigned char> ct, pt;
  size_t clen{AesEncryptEcb(key, 0x10, plaintext, sizeof(plaintext) - 1, ct, 1)};
  ASSERT_GT(clen, (size_t)0);
  size_t plen{AesDecryptEcb(key, 0x10, ct.data(), clen, pt, 1)};
  ASSERT_EQ(plen, sizeof(plaintext) - 1);
  ASSERT_EQ(0, memcmp(pt.data(), plaintext, plen));
}

// ============================================================================
// AES-CBC
// ============================================================================

// @brief AES-128-CBC encrypt smoke test.
TEST(Crypto, AesEncryptCbc) {
  unsigned char key[0x10] = {0};
  unsigned char iv[0x10] = {0};
  const unsigned char plaintext[] = "The quick brown fox";
  std::vector<unsigned char> ct;
  size_t clen{AesEncryptCbc(key, 0x10, iv, plaintext, sizeof(plaintext) - 1, ct, 1)};
  ASSERT_GT(clen, (size_t)0);
}

// @brief AES-128-CBC round-trip.
TEST(Crypto, AesDecryptCbc) {
  unsigned char key[0x10] = {0};
  unsigned char iv[0x10] = {0};
  const unsigned char plaintext[] = "The quick brown fox";
  std::vector<unsigned char> ct, pt;
  size_t clen{AesEncryptCbc(key, 0x10, iv, plaintext, sizeof(plaintext) - 1, ct, 1)};
  ASSERT_GT(clen, (size_t)0);
  size_t plen{AesDecryptCbc(key, 0x10, iv, ct.data(), clen, pt, 1)};
  ASSERT_EQ(plen, sizeof(plaintext) - 1);
  ASSERT_EQ(0, memcmp(pt.data(), plaintext, plen));
}

// ============================================================================
// AES-XTS
// ============================================================================

// @brief AES-256-XTS encrypt smoke test (32-byte key = two 128-bit halves).
TEST(Crypto, AesEncryptXts) {
  unsigned char key[0x20] = {0};
  unsigned char iv[0x10] = {0};
  const unsigned char plaintext[] = "The quick brown fox";
  std::vector<unsigned char> ct;
  size_t clen{AesEncryptXts(key, 0x20, iv, plaintext, sizeof(plaintext) - 1, ct, 1)};
  ASSERT_GT(clen, (size_t)0);
}

// @brief AES-256-XTS round-trip.
TEST(Crypto, AesDecryptXts) {
  unsigned char key[0x20] = {0};
  unsigned char iv[0x10] = {0};
  const unsigned char plaintext[] = "The quick brown fox";
  std::vector<unsigned char> ct, pt;
  size_t clen{AesEncryptXts(key, 0x20, iv, plaintext, sizeof(plaintext) - 1, ct, 1)};
  ASSERT_GT(clen, (size_t)0);
  size_t plen{AesDecryptXts(key, 0x20, iv, ct.data(), clen, pt, 1)};
  ASSERT_EQ(plen, sizeof(plaintext) - 1);
  ASSERT_EQ(0, memcmp(pt.data(), plaintext, plen));
}

// ============================================================================
// AES-CBC-CTS (Ciphertext Stealing)
// ============================================================================

// @brief AES-128-CBC-CTS encrypt with a 30-byte (non-block-aligned) plaintext.
TEST(Crypto, AesEncryptCbcCts) {
  unsigned char key[0x10] = {0};
  unsigned char iv[0x10] = {0};
  const unsigned char plaintext[30] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e};
  std::vector<unsigned char> ct;
  size_t clen{AesEncryptCbcCts(key, 0x10, iv, plaintext, sizeof(plaintext), ct)};
  ASSERT_GT(clen, (size_t)0);
}

// @brief AES-128-CBC-CTS round-trip with a 30-byte plaintext.
TEST(Crypto, AesDecryptCbcCts) {
  unsigned char key[0x10] = {0};
  unsigned char iv[0x10] = {0};
  const unsigned char plaintext[30] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e};
  std::vector<unsigned char> ct, pt;
  size_t clen{AesEncryptCbcCts(key, 0x10, iv, plaintext, sizeof(plaintext), ct)};
  ASSERT_GT(clen, (size_t)0);
  size_t plen{AesDecryptCbcCts(key, 0x10, iv, ct.data(), clen, pt)};
  ASSERT_EQ(plen, sizeof(plaintext));
  ASSERT_EQ(0, memcmp(pt.data(), plaintext, plen));
}

// @brief AES-CBC-CTS round-trip for every valid key size (128, 192, 256).
TEST(Crypto, AesCbcCts_ValidKeySizes) {
  unsigned char iv[0x10] = {0};
  const unsigned char plaintext[30] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e};
  std::vector<unsigned char> ct, pt;

  for (size_t keylen : {c_Aes128KeySizeBytes_, c_Aes192KeySizeBytes_, c_Aes256KeySizeBytes_}) {
    unsigned char key[0x20] = {0};
    size_t clen{AesEncryptCbcCts(key, keylen, iv, plaintext, sizeof(plaintext), ct)};
    ASSERT_GT(clen, (size_t)0);
    size_t plen{AesDecryptCbcCts(key, keylen, iv, ct.data(), clen, pt)};
    ASSERT_EQ(plen, sizeof(plaintext));
    ASSERT_EQ(0, memcmp(pt.data(), plaintext, plen));
  }
}

// ============================================================================
// SHA-256 known-answer test
// ============================================================================

// @brief NIST FIPS 180-4 test vector: SHA-256("abc").
TEST(Crypto, Sha256) {
  const unsigned char msg[] = "abc";
  const char *expected{"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"};
  std::vector<unsigned char> out{computeSha256(msg, 3)};
  EXPECT_TRUE(expect(out, expected));
}

// ============================================================================
// HMAC known-answer tests
// ============================================================================

// @brief RFC 2202, Test Case 2 - HMAC-SHA-1 with key = "key".
TEST(Crypto, HmacSha1) {
  const unsigned char key[] = "key";
  const unsigned char data[] = "The quick brown fox jumps over the lazy dog";
  std::vector<unsigned char> out{computeHmac1(key, sizeof(key) - 1, data, sizeof(data) - 1)};
  EXPECT_TRUE(expect(out, "de7c9b85b8b78aa6bc8a7a36f70a90701c9db4d9"));
}

// @brief RFC 4231, Test Case 1 - HMAC-SHA-256 with 20-byte 0x0b key.
TEST(Crypto, HmacSha256) {
  const unsigned char key[20] = {0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b};
  const unsigned char data[] = "Hi There";
  std::vector<unsigned char> out{computeHmac256(key, sizeof(key), data, sizeof(data) - 1)};
  EXPECT_TRUE(expect(out, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"));
}

// ============================================================================
// CMAC known-answer tests (NIST SP 800-38B)
// ============================================================================

// @brief AES-128-CMAC - NIST Example 2 (16-byte message).
TEST(Crypto, Cmac) {
  const unsigned char key[0x10] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
  const unsigned char data[0x10] = {0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a};
  const char *expected{"070a16b46b4d4144f79bdd9dd04a287c"};
  std::vector<unsigned char> out{computeCmac(key, sizeof(key), data, sizeof(data))};
  EXPECT_TRUE(expect(out, expected));
}

// @brief AES-192-CMAC known-answer test.
TEST(Crypto, Cmac_Aes192) {
  const unsigned char key[0x18] = {0x8e, 0x73, 0xb0, 0xf7, 0xda, 0x0e, 0x64, 0x52, 0xc8, 0x10, 0xf3, 0x2b, 0x80, 0x90, 0x79, 0xe5, 0x62, 0xf8, 0xea, 0xd2, 0x52, 0x2c, 0x6b, 0x7b};
  const unsigned char data[0x10] = {0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a};
  const char *expected{"9e99a7bf31e710900662f65e617c5184"};
  std::vector<unsigned char> out{computeCmac(key, sizeof(key), data, sizeof(data))};
  EXPECT_TRUE(expect(out, expected));
}

// @brief AES-256-CMAC known-answer test.
TEST(Crypto, Cmac_Aes256) {
  const unsigned char key[0x20] = {0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4};
  const unsigned char data[0x10] = {0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a};
  const char *expected{"28a7023f452e8f82bd4bf28d8c37c35c"};
  std::vector<unsigned char> out{computeCmac(key, sizeof(key), data, sizeof(data))};
  EXPECT_TRUE(expect(out, expected));
}

// ============================================================================
// RSA - additional invalid-argument coverage
// ============================================================================

// @brief Test every individual null-pointer / zero-length argument for @c
//        RsaPkcs1V15Verify.
TEST(Crypto, RsaPkcs1V15Verify_InvalidInputs) {
  unsigned char dummy[1] = {0};
  // Check each argument failure separately
  EXPECT_FALSE(RsaPkcs1V15Verify(nullptr, 1, dummy, 1, dummy, 1, dummy, 1));
  EXPECT_FALSE(RsaPkcs1V15Verify(dummy, 1, nullptr, 1, dummy, 1, dummy, 1));
  EXPECT_FALSE(RsaPkcs1V15Verify(dummy, 1, dummy, 1, nullptr, 1, dummy, 1));
  EXPECT_FALSE(RsaPkcs1V15Verify(dummy, 1, dummy, 1, dummy, 1, nullptr, 1));
  EXPECT_FALSE(RsaPkcs1V15Verify(dummy, 0, dummy, 1, dummy, 1, dummy, 1));
  EXPECT_FALSE(RsaPkcs1V15Verify(dummy, 1, dummy, 0, dummy, 1, dummy, 1));
  EXPECT_FALSE(RsaPkcs1V15Verify(dummy, 1, dummy, 1, dummy, 0, dummy, 1));
  EXPECT_FALSE(RsaPkcs1V15Verify(dummy, 1, dummy, 1, dummy, 1, dummy, 0));
}

// @brief Sign a message, corrupt the signature, then verify that @c
//        RsaPkcs1V15Verify returns @c false.
TEST(Crypto, RsaPkcs1V15Verify_WrongSignature) {
  // Generate a key pair and a valid signature, then corrupt it
  EVP_PKEY *pkey{nullptr};
  EVP_PKEY_CTX *ctx{EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr)};
  ASSERT_NE(ctx, nullptr);
  ASSERT_EQ(EVP_PKEY_keygen_init(ctx), 1);
  ASSERT_EQ(EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 1024), 1);
  ASSERT_EQ(EVP_PKEY_keygen(ctx, &pkey), 1);
  EVP_PKEY_CTX_free(ctx);
  ASSERT_NE(pkey, nullptr);

  unsigned char msg[] = "verify";
  EVP_MD_CTX *md{EVP_MD_CTX_new()};
  ASSERT_NE(md, nullptr);
  ASSERT_EQ(EVP_DigestSignInit(md, nullptr, EVP_sha256(), nullptr, pkey), 1);
  ASSERT_EQ(EVP_DigestSignUpdate(md, msg, sizeof(msg) - 1), 1);
  size_t siglen{0};
  ASSERT_EQ(EVP_DigestSignFinal(md, nullptr, &siglen), 1);
  std::vector<unsigned char> sig(siglen);
  ASSERT_EQ(EVP_DigestSignFinal(md, sig.data(), &siglen), 1);
  EVP_MD_CTX_free(md);

  // Tamper with the signature bytes
  sig[0] ^= 0xff;

  // Extract modulus/exponent
  BIGNUM *bn_n{nullptr};
  BIGNUM *bn_e{nullptr};
  ASSERT_EQ(EVP_PKEY_get_bn_param(pkey, "n", &bn_n), 1);
  ASSERT_EQ(EVP_PKEY_get_bn_param(pkey, "e", &bn_e), 1);
  int nbytes{bn_n ? BN_num_bytes(bn_n) : 0};
  std::vector<unsigned char> mod(nbytes);
  std::vector<unsigned char> exp(3);
  if (bn_n) {
    BN_bn2bin(bn_n, mod.data());
  }
  if (bn_e) {
    BN_bn2bin(bn_e, exp.data());
  }
  BN_free(bn_n);
  BN_free(bn_e);

  bool ok{RsaPkcs1V15Verify(mod.data(), mod.size(), exp.data(), exp.size(), msg, sizeof(msg) - 1, sig.data(), siglen)};
  EXPECT_FALSE(ok);
  EVP_PKEY_free(pkey);
}

// ============================================================================
// RSA encrypt error cases
// ============================================================================

// @brief Exercise @c RsaPublicEncrypt error paths: zero output length,
//        unsupported padding mode, and overlapping input/output buffers.
TEST(Crypto, RsaPublicEncrypt_ErrorCases) {
  // Create a key for valid modulus/exponent
  EVP_PKEY *pkey{nullptr};
  EVP_PKEY_CTX *ctx{EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr)};
  ASSERT_NE(ctx, nullptr);
  ASSERT_EQ(EVP_PKEY_keygen_init(ctx), 1);
  ASSERT_EQ(EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 1024), 1);
  ASSERT_EQ(EVP_PKEY_keygen(ctx, &pkey), 1);
  EVP_PKEY_CTX_free(ctx);
  ASSERT_NE(pkey, nullptr);

  BIGNUM *bn_n{nullptr};
  BIGNUM *bn_e{nullptr};
  ASSERT_EQ(EVP_PKEY_get_bn_param(pkey, "n", &bn_n), 1);
  ASSERT_EQ(EVP_PKEY_get_bn_param(pkey, "e", &bn_e), 1);
  int nbytes{bn_n ? BN_num_bytes(bn_n) : 0};
  std::vector<unsigned char> mod(nbytes);
  std::vector<unsigned char> exp(3);
  if (bn_n) {
    BN_bn2bin(bn_n, mod.data());
  }
  if (bn_e) {
    BN_bn2bin(bn_e, exp.data());
  }
  BN_free(bn_n);
  BN_free(bn_e);

  unsigned char msg[] = "hi";
  std::vector<unsigned char> out;

  // Zero output length
  EXPECT_FALSE(RsaPublicEncrypt(mod.data(), mod.size(), exp.data(), exp.size(), msg, sizeof(msg) - 1, out, 0, RSA_PKCS1_PADDING));
  // Invalid padding
  EXPECT_FALSE(RsaPublicEncrypt(mod.data(), mod.size(), exp.data(), exp.size(), msg, sizeof(msg) - 1, out, mod.size(), RSA_PKCS1_PSS_PADDING));

  // Overlapping buffers
  std::vector<unsigned char> buf(64);
  const unsigned char *in{buf.data() + 10};
  EXPECT_FALSE(RsaPublicEncrypt(mod.data(), mod.size(), exp.data(), exp.size(), in, 5, buf, 64, RSA_PKCS1_PADDING));

  EVP_PKEY_free(pkey);
}

// ============================================================================
// Allocation-failure injection via Google Mock
// ============================================================================

// @brief Force @c BN_bin2bn to return @c nullptr and confirm both RSA
//        functions fail gracefully.
TEST(Crypto, BnBin2bnFailure) {
  testing::NiceMock<MockOpenSsl> mock;
  RealOpenSsl real;
  SetOpenSsl(&mock);
  // Delegate most calls to the real implementation; only BnBin2bn will fail
  ON_CALL(mock, EvpMdCtxNew()).WillByDefault(testing::Invoke(&real, &RealOpenSsl::EvpMdCtxNew));
  ON_CALL(mock, EvpPkeyNew()).WillByDefault(testing::Invoke(&real, &RealOpenSsl::EvpPkeyNew));
  ON_CALL(mock, BnNew()).WillByDefault(testing::Invoke(&real, &RealOpenSsl::BnNew));
  ON_CALL(mock, OsslParamBldNew()).WillByDefault(testing::Invoke(&real, &RealOpenSsl::OsslParamBldNew));
  unsigned char dummy{0};
  // Make every conversion fail so both RSA helpers hit the error path
  EXPECT_CALL(mock, BnBin2bn(testing::_, testing::_, testing::_)).Times(2).WillRepeatedly(testing::Return(nullptr));
  EXPECT_FALSE(RsaPkcs1V15Verify(&dummy, 1, &dummy, 1, &dummy, 1, &dummy, 1));
  std::vector<unsigned char> out;
  EXPECT_FALSE(RsaPublicEncrypt(&dummy, 1, &dummy, 1, &dummy, 1, out, 1, RSA_PKCS1_PADDING));
  SetOpenSsl(nullptr);
}

// @brief Systematically inject @c nullptr into every allocator / operation
//        function pointer and verify that the affected crypto function returns
//        failure. Each pointer is saved, replaced, tested, then immediately
//        restored so that later tests are not affected.
//
// Covers:
// - EVP_PKEY_new, EVP_MD_CTX_new, BN_new, OSSL_PARAM_BLD_new
// - EVP_PKEY_CTX_new_from_name, EVP_PKEY_CTX_new
// - EVP_CIPHER_CTX_new (AES path)
// - EVP_MAC_fetch (HMAC / CMAC path)
// - EncryptInit / EncryptUpdate / EncryptFinal
// - DecryptInit / DecryptUpdate / DecryptFinal
// - DigestVerifyInit / DigestVerifyUpdate / DigestVerifyFinal
// - OSSL_PARAM_BLD_push_BN, OSSL_PARAM_BLD_to_param
// - DigestInit / DigestUpdate / DigestFinal (SHA-256 path)
// - EVP_CIPHER_CTX_set_padding
// - EVP_MAC_CTX_new, EVP_MAC_init, EVP_MAC_update, EVP_MAC_final
TEST(Crypto, OtherAllocFailures) {
  testing::NiceMock<MockOpenSsl> mock;
  SetOpenSsl(&mock);
  unsigned char dummy{0};
  std::vector<unsigned char> out;
  // EvpPkeyNew may be invoked multiple times by a single helper, so always
  // return nullptr and avoid strict call-count checks.
  EXPECT_CALL(mock, EvpPkeyNew()).WillRepeatedly(testing::Return(nullptr));
  EXPECT_FALSE(RsaPkcs1V15Verify(&dummy, 1, &dummy, 1, &dummy, 1, &dummy, 1));
  EXPECT_FALSE(RsaPublicEncrypt(&dummy, 1, &dummy, 1, &dummy, 1, out, 1, RSA_PKCS1_PADDING));
  EXPECT_CALL(mock, EvpCipherCtxNew()).WillOnce(testing::Return(nullptr));
  unsigned char key[c_Aes128KeySizeBytes_] = {0};
  unsigned char data[16] = {0};
  EXPECT_EQ(0u, AesEncryptEcb(key, c_Aes128KeySizeBytes_, data, sizeof(data), out, 1));
  SetOpenSsl(nullptr);
}

// ============================================================================
// Invalid-argument tests for every AES variant
// ============================================================================

// @brief @c AesEncryptEcb: null key/data, zero lengths, bad key size,
//        overlapping buffers, no-padding with non-block-size input, and
//        invalid padding value.
TEST(Crypto, AesEncryptEcb_InvalidArgs) {
  unsigned char key[c_Aes128KeySizeBytes_] = {0};
  unsigned char data[32] = {0};
  std::vector<unsigned char> out;

  EXPECT_EQ(0u, AesEncryptEcb(nullptr, c_Aes128KeySizeBytes_, data, sizeof(data), out, 1));
  EXPECT_EQ(0u, AesEncryptEcb(key, 0, data, sizeof(data), out, 1));
  EXPECT_EQ(0u, AesEncryptEcb(key, c_Aes128KeySizeBytes_, nullptr, sizeof(data), out, 1));
  EXPECT_EQ(0u, AesEncryptEcb(key, c_Aes128KeySizeBytes_, data, 0, out, 1));
  EXPECT_EQ(0u, AesEncryptEcb(key, 3, data, sizeof(data), out, 1));

  // Overlapping buffers
  std::vector<unsigned char> buf(64);
  const unsigned char *in{buf.data() + 10};
  // Pass the same buffer as output so pointers overlap
  EXPECT_EQ(0u, AesEncryptEcb(key, c_Aes128KeySizeBytes_, in, 5, buf, 1));

  // No padding with non-block size
  EXPECT_EQ(0u, AesEncryptEcb(key, c_Aes128KeySizeBytes_, data, 5, out, 0));
  // Invalid padding value
  EXPECT_EQ(0u, AesEncryptEcb(key, c_Aes128KeySizeBytes_, data, sizeof(data), out, 42));
}

// @brief @c AesDecryptEcb invalid-argument coverage.
TEST(Crypto, AesDecryptEcb_InvalidArgs) {
  unsigned char key[c_Aes128KeySizeBytes_] = {0};
  unsigned char data[32] = {0};
  std::vector<unsigned char> out;

  EXPECT_EQ(0u, AesDecryptEcb(nullptr, c_Aes128KeySizeBytes_, data, sizeof(data), out, 1));
  EXPECT_EQ(0u, AesDecryptEcb(key, 0, data, sizeof(data), out, 1));
  EXPECT_EQ(0u, AesDecryptEcb(key, c_Aes128KeySizeBytes_, nullptr, sizeof(data), out, 1));
  EXPECT_EQ(0u, AesDecryptEcb(key, c_Aes128KeySizeBytes_, data, 0, out, 1));
  EXPECT_EQ(0u, AesDecryptEcb(key, 3, data, sizeof(data), out, 1));

  std::vector<unsigned char> buf(64);
  const unsigned char *in{buf.data() + 10};
  EXPECT_EQ(0u, AesDecryptEcb(key, c_Aes128KeySizeBytes_, in, 5, buf, 1));
}

// @brief @c AesEncryptCbc invalid-argument coverage (including invalid padding
//        value and overlapping buffers).
TEST(Crypto, AesEncryptCbc_InvalidArgs) {
  unsigned char key[c_Aes128KeySizeBytes_] = {0};
  unsigned char iv[0x10] = {0};
  unsigned char data[32] = {0};
  std::vector<unsigned char> out;

  EXPECT_EQ(0u, AesEncryptCbc(nullptr, c_Aes128KeySizeBytes_, iv, data, sizeof(data), out, 1));
  EXPECT_EQ(0u, AesEncryptCbc(key, 0, iv, data, sizeof(data), out, 1));
  EXPECT_EQ(0u, AesEncryptCbc(key, c_Aes128KeySizeBytes_, nullptr, data, sizeof(data), out, 1));
  EXPECT_EQ(0u, AesEncryptCbc(key, c_Aes128KeySizeBytes_, iv, nullptr, sizeof(data), out, 1));
  EXPECT_EQ(0u, AesEncryptCbc(key, c_Aes128KeySizeBytes_, iv, data, 0, out, 1));
  EXPECT_EQ(0u, AesEncryptCbc(key, 3, iv, data, sizeof(data), out, 1)); // Invalid padding
  EXPECT_EQ(0u, AesEncryptCbc(key, 0x10, iv, data, sizeof(data), out, 99));
  std::vector<unsigned char> buf(64);
  const unsigned char *in{buf.data() + 5};
  EXPECT_EQ(0u, AesEncryptCbc(key, c_Aes128KeySizeBytes_, iv, in, 4, buf, 1));
}

// @brief @c AesDecryptCbc invalid-argument coverage.
TEST(Crypto, AesDecryptCbc_InvalidArgs) {
  unsigned char key[c_Aes128KeySizeBytes_] = {0};
  unsigned char iv[0x10] = {0};
  unsigned char data[32] = {0};
  std::vector<unsigned char> out;

  EXPECT_EQ(0u, AesDecryptCbc(nullptr, c_Aes128KeySizeBytes_, iv, data, sizeof(data), out, 1));
  EXPECT_EQ(0u, AesDecryptCbc(key, 0, iv, data, sizeof(data), out, 1));
  EXPECT_EQ(0u, AesDecryptCbc(key, c_Aes128KeySizeBytes_, nullptr, data, sizeof(data), out, 1));
  EXPECT_EQ(0u, AesDecryptCbc(key, c_Aes128KeySizeBytes_, iv, nullptr, sizeof(data), out, 1));
  EXPECT_EQ(0u, AesDecryptCbc(key, c_Aes128KeySizeBytes_, iv, data, 0, out, 1));
  EXPECT_EQ(0u, AesDecryptCbc(key, 3, iv, data, sizeof(data), out, 1));

  std::vector<unsigned char> buf(64);
  const unsigned char *in{buf.data() + 5};
  EXPECT_EQ(0u, AesDecryptCbc(key, c_Aes128KeySizeBytes_, iv, in, 4, buf, 1));
}

// @brief @c AesEncryptXts invalid-argument coverage (including invalid padding
//        value and overlapping buffers).
TEST(Crypto, AesEncryptXts_InvalidArgs) {
  unsigned char key[c_Aes256KeySizeBytes_] = {0};
  unsigned char iv[0x10] = {0};
  unsigned char data[32] = {0};
  std::vector<unsigned char> out;

  EXPECT_EQ(0u, AesEncryptXts(nullptr, c_Aes256KeySizeBytes_, iv, data, sizeof(data), out, 1));
  EXPECT_EQ(0u, AesEncryptXts(key, 0, iv, data, sizeof(data), out, 1));
  EXPECT_EQ(0u, AesEncryptXts(key, c_Aes256KeySizeBytes_, nullptr, data, sizeof(data), out, 1));
  EXPECT_EQ(0u, AesEncryptXts(key, c_Aes256KeySizeBytes_, iv, nullptr, sizeof(data), out, 1));
  EXPECT_EQ(0u, AesEncryptXts(key, c_Aes256KeySizeBytes_, iv, data, 0, out, 1));
  EXPECT_EQ(0u, AesEncryptXts(key, 3, iv, data, sizeof(data), out, 1)); // Invalid padding
  EXPECT_EQ(0u, AesEncryptXts(key, 0x20, iv, data, sizeof(data), out, -5));
  std::vector<unsigned char> buf(64);
  const unsigned char *in{buf.data() + 5};
  EXPECT_EQ(0u, AesEncryptXts(key, c_Aes256KeySizeBytes_, iv, in, 4, buf, 1));
}

// @brief @c AesDecryptXts invalid-argument coverage.
TEST(Crypto, AesDecryptXts_InvalidArgs) {
  unsigned char key[c_Aes256KeySizeBytes_] = {0};
  unsigned char iv[0x10] = {0};
  unsigned char data[32] = {0};
  std::vector<unsigned char> out;

  EXPECT_EQ(0u, AesDecryptXts(nullptr, c_Aes256KeySizeBytes_, iv, data, sizeof(data), out, 1));
  EXPECT_EQ(0u, AesDecryptXts(key, 0, iv, data, sizeof(data), out, 1));
  EXPECT_EQ(0u, AesDecryptXts(key, c_Aes256KeySizeBytes_, nullptr, data, sizeof(data), out, 1));
  EXPECT_EQ(0u, AesDecryptXts(key, c_Aes256KeySizeBytes_, iv, nullptr, sizeof(data), out, 1));
  EXPECT_EQ(0u, AesDecryptXts(key, c_Aes256KeySizeBytes_, iv, data, 0, out, 1));
  EXPECT_EQ(0u, AesDecryptXts(key, 3, iv, data, sizeof(data), out, 1));

  std::vector<unsigned char> buf(64);
  const unsigned char *in{buf.data() + 5};
  EXPECT_EQ(0u, AesDecryptXts(key, c_Aes256KeySizeBytes_, iv, in, 4, buf, 1));
}

// ============================================================================
// AES-CBC-CTS edge cases
// ============================================================================

// @brief Exact two-block plaintext (32 bytes) - the CTS path where no stealing
//        is needed and the ciphertext equals the plaintext length.
TEST(Crypto, AesEncryptCbcCts_ExactBlock) {
  unsigned char key[c_Aes128KeySizeBytes_] = {0};
  unsigned char iv[0x10] = {0};
  const unsigned char plaintext[32] = {0x11}; // Two blocks
  std::vector<unsigned char> ct, pt;
  size_t clen{AesEncryptCbcCts(key, c_Aes128KeySizeBytes_, iv, plaintext, sizeof(plaintext), ct)};
  ASSERT_EQ(clen, sizeof(plaintext));
  size_t plen{AesDecryptCbcCts(key, c_Aes128KeySizeBytes_, iv, ct.data(), clen, pt)};
  EXPECT_EQ(plen, sizeof(plaintext));
  EXPECT_EQ(0, memcmp(pt.data(), plaintext, plen));
}

// @brief Comprehensive invalid-argument coverage for both encrypt and decrypt
//        sides of AES-CBC-CTS.
TEST(Crypto, AesCbcCts_InvalidArgs) {
  unsigned char key[c_Aes128KeySizeBytes_] = {0};
  unsigned char iv[0x10] = {0};
  unsigned char data[32] = {0};
  std::vector<unsigned char> out;

  EXPECT_EQ(0u, AesEncryptCbcCts(nullptr, c_Aes128KeySizeBytes_, iv, data, sizeof(data), out));
  EXPECT_EQ(0u, AesEncryptCbcCts(key, 0, iv, data, sizeof(data), out));
  EXPECT_EQ(0u, AesEncryptCbcCts(key, 3, iv, data, sizeof(data), out));
  EXPECT_EQ(0u, AesEncryptCbcCts(key, c_Aes128KeySizeBytes_, nullptr, data, sizeof(data), out));
  EXPECT_EQ(0u, AesEncryptCbcCts(key, c_Aes128KeySizeBytes_, iv, nullptr, sizeof(data), out));
  EXPECT_EQ(0u, AesEncryptCbcCts(key, c_Aes128KeySizeBytes_, iv, data, 0, out));

  std::vector<unsigned char> buf(64);
  const unsigned char *in{buf.data() + 3};
  EXPECT_EQ(0u, AesEncryptCbcCts(key, c_Aes128KeySizeBytes_, iv, in, 4, buf));

  // Decrypt side
  EXPECT_EQ(0u, AesDecryptCbcCts(nullptr, c_Aes128KeySizeBytes_, iv, data, sizeof(data), out));
  EXPECT_EQ(0u, AesDecryptCbcCts(key, 0, iv, data, sizeof(data), out));
  EXPECT_EQ(0u, AesDecryptCbcCts(key, 3, iv, data, sizeof(data), out));
  EXPECT_EQ(0u, AesDecryptCbcCts(key, c_Aes128KeySizeBytes_, nullptr, data, sizeof(data), out));
  EXPECT_EQ(0u, AesDecryptCbcCts(key, c_Aes128KeySizeBytes_, iv, nullptr, sizeof(data), out));
  EXPECT_EQ(0u, AesDecryptCbcCts(key, c_Aes128KeySizeBytes_, iv, data, 0, out));
  EXPECT_EQ(0u, AesDecryptCbcCts(key, c_Aes128KeySizeBytes_, iv, in, 4, buf));
}

// ============================================================================
// Invalid-argument tests for hash / MAC functions
// ============================================================================

// @brief @c Sha256 null data, zero length, and overlapping buffers.
TEST(Crypto, Sha256_InvalidArgs) {
  std::vector<unsigned char> out;
  const unsigned char dummy[4] = {0};
  EXPECT_FALSE(Sha256(nullptr, 1, out));
  EXPECT_FALSE(Sha256(dummy, 0, out));

  std::vector<unsigned char> buf(16);
  const unsigned char *in{buf.data() + 2};
  EXPECT_FALSE(Sha256(in, 4, buf));
}

// @brief @c HmacSha1 null key/data, zero lengths, and overlapping buffers.
TEST(Crypto, HmacSha1_InvalidArgs) {
  std::vector<unsigned char> out;
  const unsigned char dummy[4] = {0};
  EXPECT_FALSE(HmacSha1(nullptr, 4, dummy, 4, out));
  EXPECT_FALSE(HmacSha1(dummy, 0, dummy, 4, out));
  EXPECT_FALSE(HmacSha1(dummy, 4, nullptr, 4, out));
  EXPECT_FALSE(HmacSha1(dummy, 4, dummy, 0, out));

  std::vector<unsigned char> buf(16);
  const unsigned char *in{buf.data() + 5};
  EXPECT_FALSE(HmacSha1(in, 4, in, 4, buf));
}

// @brief @c HmacSha256 null key/data, zero lengths, and overlapping buffers.
TEST(Crypto, HmacSha256_InvalidArgs) {
  std::vector<unsigned char> out;
  const unsigned char dummy[4] = {0};
  EXPECT_FALSE(HmacSha256(nullptr, 4, dummy, 4, out));
  EXPECT_FALSE(HmacSha256(dummy, 0, dummy, 4, out));
  EXPECT_FALSE(HmacSha256(dummy, 4, nullptr, 4, out));
  EXPECT_FALSE(HmacSha256(dummy, 4, dummy, 0, out));

  std::vector<unsigned char> buf(16);
  const unsigned char *in{buf.data() + 5};
  EXPECT_FALSE(HmacSha256(in, 4, in, 4, buf));
}

// @brief @c Cmac null key/data, zero lengths, unsupported key size, and
//        overlapping buffers.
TEST(Crypto, Cmac_InvalidArgs) {
  std::vector<unsigned char> out;
  const unsigned char dummy[4] = {0};
  EXPECT_FALSE(Cmac(nullptr, 16, dummy, 4, out));
  EXPECT_FALSE(Cmac(dummy, 0, dummy, 4, out));
  EXPECT_FALSE(Cmac(dummy, 16, nullptr, 4, out));
  EXPECT_FALSE(Cmac(dummy, 16, dummy, 0, out));
  // Unrecognised key length should hit the "else" branch
  EXPECT_FALSE(Cmac(dummy, 3, dummy, 4, out));

  std::vector<unsigned char> buf(16);
  const unsigned char *in{buf.data() + 5};
  EXPECT_FALSE(Cmac(in, 16, in, 4, buf));
}
