/*
 * File: crypto_test.cc
 *
 * Summary:
 *     Unit tests for cryptographic primitives in crypto.h.
 *
 * Description:
 *     Validates RSA, AES (ECB/CBC/XTS/CBC-CTS), SHA-256, HMAC, CMAC, and
 *     MockOpenSsl error injection.
 */

// Self
#include "crypto.h"

// C

// C++
#include <cstddef>  // size_t
#include <cstdint>  // int32_t
#include <cstring>  // std::memcmp
#include <iomanip>  // std::setfill, std::setw
#include <ios>      // std::hex
#include <iostream> // std::cout
#include <limits>   // std::numeric_limits
#include <sstream>  // std::ostringstream
#include <string>   // std::string
#include <vector>   // std::vector

// Other libraries
#include <gmock/gmock.h>   // EXPECT_CALL, MOCK_METHOD, ON_CALL, testing::_, testing::Invoke, testing::NiceMock, testing::Return
#include <gtest/gtest.h>   // ASSERT_EQ, ASSERT_GT, ASSERT_NE, ASSERT_TRUE, EXPECT_EQ, EXPECT_FALSE, EXPECT_TRUE, TEST
#include <openssl/bn.h>    // BN_bn2bin, BN_free, BN_num_bytes
#include <openssl/evp.h>   // EVP_DigestSignFinal, EVP_DigestSignInit, EVP_DigestSignUpdate, EVP_MD_CTX_free, EVP_MD_CTX_new, EVP_PKEY_CTX_free, EVP_PKEY_CTX_new_id, EVP_PKEY_free, EVP_PKEY_get_bn_param, EVP_PKEY_keygen, EVP_PKEY_keygen_init, EVP_PKEY_RSA, EVP_sha256
#include <openssl/rsa.h>   // EVP_PKEY_CTX_set_rsa_keygen_bits, RSA_NO_PADDING, RSA_PKCS1_OAEP_PADDING, RSA_PKCS1_PADDING, RSA_PKCS1_PSS_PADDING
#include <openssl/types.h> // BIGNUM, ENGINE, EVP_CIPHER, EVP_CIPHER_CTX, EVP_MAC, EVP_MAC_CTX, EVP_MD, EVP_MD_CTX, EVP_PKEY, EVP_PKEY_CTX, OSSL_LIB_CTX, OSSL_PARAM, OSSL_PARAM_BLD

// This Project's

// Banned
#include "banned.h"

// ============================================================================
// Google Mock for OpenSSL API (tests use NiceMock wrappers)
// ============================================================================
class MockOpenSsl : public OpenSslApi {
public:
  MOCK_METHOD(bool, DigestMatches, (const unsigned char *, const unsigned char *, size_t), (override));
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
  MOCK_METHOD(int, EvpDigestSignInit, (EVP_MD_CTX * ctx, EVP_PKEY_CTX **pctx, const EVP_MD *md, ENGINE *e, EVP_PKEY *pkey), (override));
  MOCK_METHOD(int, EvpDigestSignUpdate, (EVP_MD_CTX * ctx, const void *d, size_t n), (override));
  MOCK_METHOD(int, EvpDigestSignFinal, (EVP_MD_CTX * ctx, unsigned char *sig, size_t *siglen), (override));
  MOCK_METHOD(int, EvpPkeyGetBits, (const EVP_PKEY *pkey), (override));
  MOCK_METHOD(int, EvpPkeyCtxSetRsaPadding, (EVP_PKEY_CTX * ctx, int pad), (override));
  MOCK_METHOD(int, EvpPkeyEncryptInit, (EVP_PKEY_CTX * ctx), (override));
  MOCK_METHOD(int, EvpPkeyEncrypt, (EVP_PKEY_CTX * ctx, unsigned char *out, size_t *outlen, const unsigned char *in, size_t inlen), (override));
  MOCK_METHOD(int, EvpPkeyDecryptInit, (EVP_PKEY_CTX * ctx), (override));
  MOCK_METHOD(int, EvpPkeyDecrypt, (EVP_PKEY_CTX * ctx, unsigned char *out, size_t *outlen, const unsigned char *in, size_t inlen), (override));
  MOCK_METHOD(EVP_MAC_CTX *, EvpMacCtxNew, (EVP_MAC * mac), (override));
  MOCK_METHOD(int, EvpMacInit, (EVP_MAC_CTX * ctx, const unsigned char *key, size_t klen, const OSSL_PARAM *params), (override));
  MOCK_METHOD(int, EvpMacUpdate, (EVP_MAC_CTX * ctx, const unsigned char *d, size_t n), (override));
  MOCK_METHOD(int, EvpMacFinal, (EVP_MAC_CTX * ctx, unsigned char *out, size_t *outl, size_t olen), (override));
  MOCK_METHOD(int, RandBytes, (unsigned char *p_Buf, int p_Num), (override));
};

// ============================================================================
// Hex-formatting helpers
// ============================================================================

/*
 * @brief Convert a byte vector to a lowercase hex string (no separator).
 *
 * Used by @c Expect() below to produce human-readable test-failure output.
 *
 * @param[in] p_V Byte vector to format.
 * @return Lowercase hex string (two characters per byte).
 */
static std::string ToHex(const std::vector<unsigned char> &p_V) {
  std::ostringstream s_Oss;
  s_Oss << std::hex << std::setfill('0');
  for (unsigned char l_B : p_V) {
    s_Oss << std::setw(2) << (int)l_B;
  }
  return s_Oss.str();
}

/*
 * @brief Compare a byte vector against an expected hex string and log both.
 *
 * @param[in] p_V       Computed output.
 * @param[in] p_ExpHex  Expected result as a lowercase hex string.
 * @return @c true if @a p_V matches @a p_ExpHex, @c false otherwise.
 */
static bool Expect(const std::vector<unsigned char> &p_V, const char *p_ExpHex) {
  std::string s_Got{ToHex(p_V)};
  bool s_Ok{s_Got == p_ExpHex};
  std::cout << "  got: " << s_Got << "\n";
  std::cout << "  exp: " << p_ExpHex << "\n";
  return s_Ok;
}

// ============================================================================
// Crypto wrapper helpers
// ============================================================================
//
// Thin wrappers that allocate the output vector and forward to the real crypto
// functions, returning the result by value for concise test code.
//

// @brief Compute SHA-256 and return the digest.
static std::vector<unsigned char> ComputeSha256(const unsigned char *p_Data, size_t p_Len) {
  std::vector<unsigned char> s_Out;
  Sha256(p_Data, p_Len, s_Out);
  return s_Out;
}

// @brief Compute HMAC-SHA-1 and return the tag.
static std::vector<unsigned char> ComputeHmac1(const unsigned char *p_Key, int32_t p_KeyLen, const unsigned char *p_Data, size_t p_Len) {
  std::vector<unsigned char> s_Out;
  HmacSha1(p_Key, p_KeyLen, p_Data, p_Len, s_Out);
  return s_Out;
}

// @brief Compute HMAC-SHA-256 and return the tag.
static std::vector<unsigned char> ComputeHmac256(const unsigned char *p_Key, int32_t p_KeyLen, const unsigned char *p_Data, size_t p_Len) {
  std::vector<unsigned char> s_Out;
  HmacSha256(p_Key, p_KeyLen, p_Data, p_Len, s_Out);
  return s_Out;
}

// @brief Compute AES-CMAC and return the tag.
static std::vector<unsigned char> ComputeCmac(const unsigned char *p_Key, int32_t p_KeyLen, const unsigned char *p_Data, size_t p_Len) {
  std::vector<unsigned char> s_Out;
  Cmac(p_Key, p_KeyLen, p_Data, p_Len, s_Out);
  return s_Out;
}

// ============================================================================
// RSA PKCS#1 v1.5 verification
// ============================================================================

// @brief Generate an RSA-1024 key pair, sign a message with SHA-256, and
//        verify the signature through @c RsaPkcs1V15Verify.
TEST(Crypto, RsaPkcs1V15Verify_Smoke) {
  // Generate key, sign and verify
  EVP_PKEY *s_Pkey{nullptr};
  EVP_PKEY_CTX *s_Ctx{EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr)};
  ASSERT_NE(s_Ctx, nullptr);
  ASSERT_EQ(EVP_PKEY_keygen_init(s_Ctx), 1);
  ASSERT_EQ(EVP_PKEY_CTX_set_rsa_keygen_bits(s_Ctx, 1024), 1);
  ASSERT_EQ(EVP_PKEY_keygen(s_Ctx, &s_Pkey), 1);
  EVP_PKEY_CTX_free(s_Ctx);
  ASSERT_NE(s_Pkey, nullptr);

  unsigned char s_Msg[] = "verify";
  EVP_MD_CTX *s_Md{EVP_MD_CTX_new()};
  ASSERT_NE(s_Md, nullptr);
  ASSERT_EQ(EVP_DigestSignInit(s_Md, nullptr, EVP_sha256(), nullptr, s_Pkey), 1);
  ASSERT_EQ(EVP_DigestSignUpdate(s_Md, s_Msg, sizeof(s_Msg) - 1), 1);
  size_t s_SigLen{0};
  ASSERT_EQ(EVP_DigestSignFinal(s_Md, nullptr, &s_SigLen), 1);
  std::vector<unsigned char> s_Sig(s_SigLen);
  ASSERT_EQ(EVP_DigestSignFinal(s_Md, s_Sig.data(), &s_SigLen), 1);
  EVP_MD_CTX_free(s_Md);

  // Extract modulus/exponent
  BIGNUM *s_BnN{nullptr};
  BIGNUM *s_BnE{nullptr};
  ASSERT_EQ(EVP_PKEY_get_bn_param(s_Pkey, "n", &s_BnN), 1);
  ASSERT_EQ(EVP_PKEY_get_bn_param(s_Pkey, "e", &s_BnE), 1);
  int s_NBytes{s_BnN ? BN_num_bytes(s_BnN) : 0};
  std::vector<unsigned char> s_Mod(s_NBytes);
  std::vector<unsigned char> s_Exp(3);
  if (s_BnN) {
    BN_bn2bin(s_BnN, s_Mod.data());
  }
  if (s_BnE) {
    BN_bn2bin(s_BnE, s_Exp.data());
  }
  BN_free(s_BnN);
  BN_free(s_BnE);

  bool s_Ok{RsaPkcs1V15Verify(s_Mod.data(), s_Mod.size(), s_Exp.data(), s_Exp.size(), s_Msg, sizeof(s_Msg) - 1, s_Sig.data(), s_SigLen)};
  EXPECT_TRUE(s_Ok);
  EVP_PKEY_free(s_Pkey);
}

// @brief All-null arguments must return @c false immediately.
TEST(Crypto, RsaPkcs1V15Verify_Invalid) {
  EXPECT_FALSE(RsaPkcs1V15Verify(nullptr, 0, nullptr, 0, nullptr, 0, nullptr, 0));
}

// ============================================================================
// RSA PKCS#1 v1.5 signing
// ============================================================================

// @brief Generate an RSA-1024 key pair, sign a message with @c RsaPkcs1V15Sign,
//        and confirm the signature verifies through @c RsaPkcs1V15Verify.
TEST(Crypto, RsaPkcs1V15Sign_Smoke) {
  EVP_PKEY *s_Pkey{nullptr};
  EVP_PKEY_CTX *s_Ctx{EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr)};
  ASSERT_NE(s_Ctx, nullptr);
  ASSERT_EQ(EVP_PKEY_keygen_init(s_Ctx), 1);
  ASSERT_EQ(EVP_PKEY_CTX_set_rsa_keygen_bits(s_Ctx, 1024), 1);
  ASSERT_EQ(EVP_PKEY_keygen(s_Ctx, &s_Pkey), 1);
  EVP_PKEY_CTX_free(s_Ctx);
  ASSERT_NE(s_Pkey, nullptr);

  // Extract modulus and both exponents
  BIGNUM *s_BnN{nullptr};
  BIGNUM *s_BnE{nullptr};
  BIGNUM *s_BnD{nullptr};
  ASSERT_EQ(EVP_PKEY_get_bn_param(s_Pkey, "n", &s_BnN), 1);
  ASSERT_EQ(EVP_PKEY_get_bn_param(s_Pkey, "e", &s_BnE), 1);
  ASSERT_EQ(EVP_PKEY_get_bn_param(s_Pkey, "d", &s_BnD), 1);
  int s_NBytes{s_BnN ? BN_num_bytes(s_BnN) : 0};
  int s_DBytes{s_BnD ? BN_num_bytes(s_BnD) : 0};
  std::vector<unsigned char> s_Mod(s_NBytes);
  std::vector<unsigned char> s_Exp(3);
  std::vector<unsigned char> s_Priv(s_DBytes);
  if (s_BnN) {
    BN_bn2bin(s_BnN, s_Mod.data());
  }
  if (s_BnE) {
    BN_bn2bin(s_BnE, s_Exp.data());
  }
  if (s_BnD) {
    BN_bn2bin(s_BnD, s_Priv.data());
  }
  BN_free(s_BnN);
  BN_free(s_BnE);
  BN_free(s_BnD);

  unsigned char s_Msg[] = "sign";
  std::vector<unsigned char> s_Sig;
  bool s_Ok{RsaPkcs1V15Sign(s_Mod.data(), s_Mod.size(), s_Exp.data(), s_Exp.size(), s_Priv.data(), s_Priv.size(), s_Msg, sizeof(s_Msg) - 1, s_Sig, s_Mod.size())};
  EXPECT_TRUE(s_Ok);
  EXPECT_EQ(s_Sig.size(), s_Mod.size());

  // The signature must verify against the same key material.
  bool s_Verified{RsaPkcs1V15Verify(s_Mod.data(), s_Mod.size(), s_Exp.data(), s_Exp.size(), s_Msg, sizeof(s_Msg) - 1, s_Sig.data(), s_Sig.size())};
  EXPECT_TRUE(s_Verified);
  EVP_PKEY_free(s_Pkey);
}

// @brief All-null arguments must return @c false.
TEST(Crypto, RsaPkcs1V15Sign_Invalid) {
  std::vector<unsigned char> s_Out;
  EXPECT_FALSE(RsaPkcs1V15Sign(nullptr, 0, nullptr, 0, nullptr, 0, nullptr, 0, s_Out, 0));
}

// ============================================================================
// RSA public encrypt
// ============================================================================

// @brief All-null arguments must return @c false.
TEST(Crypto, RsaPublicEncrypt_Invalid) {
  std::vector<unsigned char> s_Out;
  EXPECT_FALSE(RsaPublicEncrypt(nullptr, 0, nullptr, 0, nullptr, 0, s_Out, 0, RSA_PKCS1_PADDING));
}

// @brief Generate an RSA-1024 key, encrypt a short message, and confirm the
//        ciphertext is the same length as the modulus.
TEST(Crypto, RsaPublicEncrypt_Smoke) {
  EVP_PKEY *s_Pkey{nullptr};
  EVP_PKEY_CTX *s_Ctx{EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr)};
  ASSERT_NE(s_Ctx, nullptr);
  ASSERT_EQ(EVP_PKEY_keygen_init(s_Ctx), 1);
  ASSERT_EQ(EVP_PKEY_CTX_set_rsa_keygen_bits(s_Ctx, 1024), 1);
  ASSERT_EQ(EVP_PKEY_keygen(s_Ctx, &s_Pkey), 1);
  EVP_PKEY_CTX_free(s_Ctx);
  ASSERT_NE(s_Pkey, nullptr);

  BIGNUM *s_BnN{nullptr};
  BIGNUM *s_BnE{nullptr};
  ASSERT_EQ(EVP_PKEY_get_bn_param(s_Pkey, "n", &s_BnN), 1);
  ASSERT_EQ(EVP_PKEY_get_bn_param(s_Pkey, "e", &s_BnE), 1);
  int s_NBytes{s_BnN ? BN_num_bytes(s_BnN) : 0};
  std::vector<unsigned char> s_Mod(s_NBytes);
  std::vector<unsigned char> s_Exp(3);
  if (s_BnN) {
    BN_bn2bin(s_BnN, s_Mod.data());
  }
  if (s_BnE) {
    BN_bn2bin(s_BnE, s_Exp.data());
  }
  BN_free(s_BnN);
  BN_free(s_BnE);

  unsigned char s_Msg[] = "hi";
  std::vector<unsigned char> s_Out(s_NBytes);
  size_t s_OutLen{static_cast<size_t>(s_NBytes)};
  bool s_Ok{RsaPublicEncrypt(s_Mod.data(), s_Mod.size(), s_Exp.data(), s_Exp.size(), s_Msg, sizeof(s_Msg) - 1, s_Out, s_OutLen, RSA_PKCS1_PADDING)};
  EXPECT_TRUE(s_Ok);
  EXPECT_EQ(s_OutLen, s_Mod.size());

  EVP_PKEY_free(s_Pkey);
}

// ============================================================================
// RSA private decrypt
// ============================================================================

// @brief Generate an RSA-1024 key, encrypt a short message with the public key,
//        decrypt it with @c RsaPrivateDecrypt, and confirm the plaintext
//        round-trips.
TEST(Crypto, RsaPrivateDecrypt_Smoke) {
  EVP_PKEY *s_Pkey{nullptr};
  EVP_PKEY_CTX *s_Ctx{EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr)};
  ASSERT_NE(s_Ctx, nullptr);
  ASSERT_EQ(EVP_PKEY_keygen_init(s_Ctx), 1);
  ASSERT_EQ(EVP_PKEY_CTX_set_rsa_keygen_bits(s_Ctx, 1024), 1);
  ASSERT_EQ(EVP_PKEY_keygen(s_Ctx, &s_Pkey), 1);
  EVP_PKEY_CTX_free(s_Ctx);
  ASSERT_NE(s_Pkey, nullptr);

  // Extract modulus and both exponents
  BIGNUM *s_BnN{nullptr};
  BIGNUM *s_BnE{nullptr};
  BIGNUM *s_BnD{nullptr};
  ASSERT_EQ(EVP_PKEY_get_bn_param(s_Pkey, "n", &s_BnN), 1);
  ASSERT_EQ(EVP_PKEY_get_bn_param(s_Pkey, "e", &s_BnE), 1);
  ASSERT_EQ(EVP_PKEY_get_bn_param(s_Pkey, "d", &s_BnD), 1);
  int s_NBytes{s_BnN ? BN_num_bytes(s_BnN) : 0};
  int s_DBytes{s_BnD ? BN_num_bytes(s_BnD) : 0};
  std::vector<unsigned char> s_Mod(s_NBytes);
  std::vector<unsigned char> s_Exp(3);
  std::vector<unsigned char> s_Priv(s_DBytes);
  if (s_BnN) {
    BN_bn2bin(s_BnN, s_Mod.data());
  }
  if (s_BnE) {
    BN_bn2bin(s_BnE, s_Exp.data());
  }
  if (s_BnD) {
    BN_bn2bin(s_BnD, s_Priv.data());
  }
  BN_free(s_BnN);
  BN_free(s_BnE);
  BN_free(s_BnD);

  unsigned char s_Msg[] = "hi";
  std::vector<unsigned char> s_Ct;
  ASSERT_TRUE(RsaPublicEncrypt(s_Mod.data(), s_Mod.size(), s_Exp.data(), s_Exp.size(), s_Msg, sizeof(s_Msg) - 1, s_Ct, s_Mod.size(), RSA_PKCS1_PADDING));

  std::vector<unsigned char> s_Pt;
  bool s_Ok{RsaPrivateDecrypt(s_Mod.data(), s_Mod.size(), s_Exp.data(), s_Exp.size(), s_Priv.data(), s_Priv.size(), s_Ct.data(), s_Ct.size(), s_Pt, s_Mod.size(), RSA_PKCS1_PADDING)};
  EXPECT_TRUE(s_Ok);
  ASSERT_EQ(s_Pt.size(), sizeof(s_Msg) - 1);
  EXPECT_EQ(0, std::memcmp(s_Pt.data(), s_Msg, s_Pt.size()));

  EXPECT_TRUE(RsaPublicEncrypt(s_Mod.data(), s_Mod.size(), s_Exp.data(), s_Exp.size(), s_Msg, sizeof(s_Msg) - 1, s_Ct, std::numeric_limits<size_t>::max(), RSA_PKCS1_OAEP_PADDING));
  EXPECT_TRUE(RsaPrivateDecrypt(s_Mod.data(), s_Mod.size(), s_Exp.data(), s_Exp.size(), s_Priv.data(), s_Priv.size(), s_Ct.data(), s_Ct.size(), s_Pt, s_Mod.size(), RSA_PKCS1_OAEP_PADDING));
  EXPECT_EQ("6869", ToHex(s_Pt));
  EXPECT_FALSE(RsaPublicEncrypt(s_Mod.data(), s_Mod.size(), s_Exp.data(), s_Exp.size(), s_Msg, sizeof(s_Msg) - 1, s_Ct, 1, RSA_PKCS1_PADDING));
  EXPECT_TRUE(s_Ct.empty());
  const auto s_Copy{s_Mod};
  EXPECT_FALSE(RsaPublicEncrypt(s_Mod.data(), s_Mod.size(), s_Exp.data(), s_Exp.size(), s_Msg, sizeof(s_Msg) - 1, s_Mod, s_Mod.size(), RSA_PKCS1_PADDING));
  EXPECT_EQ(s_Copy, s_Mod);

  EVP_PKEY_free(s_Pkey);
}

// @brief Raw (RSA_NO_PADDING) round-trip: encrypt a full-key-size block with
//        the public key and decrypt it back with @c RsaPrivateDecrypt.
TEST(Crypto, RsaPrivateDecrypt_NoPadding) {
  EVP_PKEY *s_Pkey{nullptr};
  EVP_PKEY_CTX *s_Ctx{EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr)};
  ASSERT_NE(s_Ctx, nullptr);
  ASSERT_EQ(EVP_PKEY_keygen_init(s_Ctx), 1);
  ASSERT_EQ(EVP_PKEY_CTX_set_rsa_keygen_bits(s_Ctx, 1024), 1);
  ASSERT_EQ(EVP_PKEY_keygen(s_Ctx, &s_Pkey), 1);
  EVP_PKEY_CTX_free(s_Ctx);
  ASSERT_NE(s_Pkey, nullptr);

  BIGNUM *s_BnN{nullptr};
  BIGNUM *s_BnE{nullptr};
  BIGNUM *s_BnD{nullptr};
  ASSERT_EQ(EVP_PKEY_get_bn_param(s_Pkey, "n", &s_BnN), 1);
  ASSERT_EQ(EVP_PKEY_get_bn_param(s_Pkey, "e", &s_BnE), 1);
  ASSERT_EQ(EVP_PKEY_get_bn_param(s_Pkey, "d", &s_BnD), 1);
  int s_NBytes{s_BnN ? BN_num_bytes(s_BnN) : 0};
  int s_DBytes{s_BnD ? BN_num_bytes(s_BnD) : 0};
  std::vector<unsigned char> s_Mod(s_NBytes);
  std::vector<unsigned char> s_Exp(3);
  std::vector<unsigned char> s_Priv(s_DBytes);
  if (s_BnN) {
    BN_bn2bin(s_BnN, s_Mod.data());
  }
  if (s_BnE) {
    BN_bn2bin(s_BnE, s_Exp.data());
  }
  if (s_BnD) {
    BN_bn2bin(s_BnD, s_Priv.data());
  }
  BN_free(s_BnN);
  BN_free(s_BnE);
  BN_free(s_BnD);

  // A block of 0x42 bytes is numerically smaller than any exact-1024-bit
  // modulus (whose top byte is >= 0x80), so it is a valid raw RSA input.
  std::vector<unsigned char> s_Block(s_Mod.size(), 0x42);
  std::vector<unsigned char> s_Ct;
  ASSERT_TRUE(RsaPublicEncrypt(s_Mod.data(), s_Mod.size(), s_Exp.data(), s_Exp.size(), s_Block.data(), s_Block.size(), s_Ct, s_Mod.size(), RSA_NO_PADDING));

  std::vector<unsigned char> s_Pt;
  bool s_Ok{RsaPrivateDecrypt(s_Mod.data(), s_Mod.size(), s_Exp.data(), s_Exp.size(), s_Priv.data(), s_Priv.size(), s_Ct.data(), s_Ct.size(), s_Pt, s_Mod.size(), RSA_NO_PADDING)};
  EXPECT_TRUE(s_Ok);
  EXPECT_EQ(s_Pt, s_Block);

  EVP_PKEY_free(s_Pkey);
}

// @brief All-null arguments must return @c false.
TEST(Crypto, RsaPrivateDecrypt_Invalid) {
  std::vector<unsigned char> s_Out;
  EXPECT_FALSE(RsaPrivateDecrypt(nullptr, 0, nullptr, 0, nullptr, 0, nullptr, 0, s_Out, 0, RSA_PKCS1_PADDING));
}

// ============================================================================
// AES-ECB
// ============================================================================

// @brief Encrypt with AES-128-ECB (padding enabled) and confirm non-zero
//        ciphertext length.
TEST(Crypto, AesEncryptEcb) {
  const unsigned char s_Key[0x10]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const unsigned char s_Plaintext[] = "The quick brown fox";
  std::vector<unsigned char> s_Ct;
  size_t s_Clen{AesEncryptEcb(s_Key, 0x10, s_Plaintext, sizeof(s_Plaintext) - 1, s_Ct, 1)};
  ASSERT_GT(s_Clen, size_t{0});
}

// @brief AES-128-ECB round-trip: encrypt then decrypt and verify plaintext
//        matches.
TEST(Crypto, AesDecryptEcb) {
  const unsigned char s_Key[0x10]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const unsigned char s_Plaintext[] = "The quick brown fox";
  std::vector<unsigned char> s_Ct, s_Pt;
  size_t s_Clen{AesEncryptEcb(s_Key, 0x10, s_Plaintext, sizeof(s_Plaintext) - 1, s_Ct, 1)};
  ASSERT_GT(s_Clen, size_t{0});
  size_t s_Plen{AesDecryptEcb(s_Key, 0x10, s_Ct.data(), s_Clen, s_Pt, 1)};
  ASSERT_EQ(s_Plen, sizeof(s_Plaintext) - 1);
  ASSERT_EQ(0, std::memcmp(s_Pt.data(), s_Plaintext, s_Plen));
}

// ============================================================================
// AES-CBC
// ============================================================================

// @brief AES-128-CBC encrypt smoke test.
TEST(Crypto, AesEncryptCbc) {
  const unsigned char s_Key[0x10]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const unsigned char s_Iv[0x10]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const unsigned char s_Plaintext[] = "The quick brown fox";
  std::vector<unsigned char> s_Ct;
  size_t s_Clen{AesEncryptCbc(s_Key, 0x10, s_Iv, s_Plaintext, sizeof(s_Plaintext) - 1, s_Ct, 1)};
  ASSERT_GT(s_Clen, size_t{0});
}

// @brief AES-128-CBC round-trip.
TEST(Crypto, AesDecryptCbc) {
  const unsigned char s_Key[0x10]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const unsigned char s_Iv[0x10]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const unsigned char s_Plaintext[] = "The quick brown fox";
  std::vector<unsigned char> s_Ct, s_Pt;
  size_t s_Clen{AesEncryptCbc(s_Key, 0x10, s_Iv, s_Plaintext, sizeof(s_Plaintext) - 1, s_Ct, 1)};
  ASSERT_GT(s_Clen, size_t{0});
  size_t s_Plen{AesDecryptCbc(s_Key, 0x10, s_Iv, s_Ct.data(), s_Clen, s_Pt, 1)};
  ASSERT_EQ(s_Plen, sizeof(s_Plaintext) - 1);
  ASSERT_EQ(0, std::memcmp(s_Pt.data(), s_Plaintext, s_Plen));
}

// ============================================================================
// AES-XTS
// ============================================================================

// @brief AES-256-XTS encrypt smoke test (64-byte key pair).
TEST(Crypto, AesEncryptXts) {
  unsigned char s_Key[0x40]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  s_Key[0x20] = 1; // Distinct 256-bit data and tweak keys.
  const unsigned char s_Iv[0x10]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const unsigned char s_Plaintext[] = "The quick brown fox";
  std::vector<unsigned char> s_Ct;
  size_t s_Clen{AesEncryptXts(s_Key, 0x20, s_Iv, s_Plaintext, sizeof(s_Plaintext) - 1, s_Ct, 1)};
  ASSERT_GT(s_Clen, size_t{0});
}

// @brief AES-256-XTS round-trip.
TEST(Crypto, AesDecryptXts) {
  unsigned char s_Key[0x40]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  s_Key[0x20] = 1; // Distinct 256-bit data and tweak keys.
  const unsigned char s_Iv[0x10]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const unsigned char s_Plaintext[] = "The quick brown fox";
  std::vector<unsigned char> s_Ct, s_Pt;
  size_t s_Clen{AesEncryptXts(s_Key, 0x20, s_Iv, s_Plaintext, sizeof(s_Plaintext) - 1, s_Ct, 1)};
  ASSERT_GT(s_Clen, size_t{0});
  size_t s_Plen{AesDecryptXts(s_Key, 0x20, s_Iv, s_Ct.data(), s_Clen, s_Pt, 1)};
  ASSERT_EQ(s_Plen, sizeof(s_Plaintext) - 1);
  ASSERT_EQ(0, std::memcmp(s_Pt.data(), s_Plaintext, s_Plen));
}

// ============================================================================
// AES-CBC-CTS (Ciphertext Stealing)
// ============================================================================

// @brief AES-128-CBC-CTS encrypt with a 30-byte (non-block-aligned) plaintext.
TEST(Crypto, AesEncryptCbcCts) {
  const unsigned char s_Key[0x10]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const unsigned char s_Iv[0x10]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const unsigned char s_Plaintext[30]{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  std::vector<unsigned char> s_Ct;
  size_t s_Clen{AesEncryptCbcCts(s_Key, 0x10, s_Iv, s_Plaintext, sizeof(s_Plaintext), s_Ct)};
  ASSERT_GT(s_Clen, size_t{0});
}

// @brief AES-128-CBC-CTS round-trip with a 30-byte plaintext.
TEST(Crypto, AesDecryptCbcCts) {
  const unsigned char s_Key[0x10]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const unsigned char s_Iv[0x10]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const unsigned char s_Plaintext[30]{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  std::vector<unsigned char> s_Ct, s_Pt;
  size_t s_Clen{AesEncryptCbcCts(s_Key, 0x10, s_Iv, s_Plaintext, sizeof(s_Plaintext), s_Ct)};
  ASSERT_GT(s_Clen, size_t{0});
  size_t s_Plen{AesDecryptCbcCts(s_Key, 0x10, s_Iv, s_Ct.data(), s_Clen, s_Pt)};
  ASSERT_EQ(s_Plen, sizeof(s_Plaintext));
  ASSERT_EQ(0, std::memcmp(s_Pt.data(), s_Plaintext, s_Plen));
}

// @brief AES-CBC-CTS round-trip for every valid key size (128, 192, 256).
TEST(Crypto, AesCbcCts_ValidKeySizes) {
  const unsigned char s_Iv[0x10]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const unsigned char s_Plaintext[30]{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  std::vector<unsigned char> s_Ct, s_Pt;

  for (size_t l_KeyLen : {c_Aes128KeySizeBytes_, c_Aes192KeySizeBytes_, c_Aes256KeySizeBytes_}) {
    const unsigned char s_Key[0x20]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
    size_t s_Clen{AesEncryptCbcCts(s_Key, l_KeyLen, s_Iv, s_Plaintext, sizeof(s_Plaintext), s_Ct)};
    ASSERT_GT(s_Clen, size_t{0});
    size_t s_Plen{AesDecryptCbcCts(s_Key, l_KeyLen, s_Iv, s_Ct.data(), s_Clen, s_Pt)};
    ASSERT_EQ(s_Plen, sizeof(s_Plaintext));
    ASSERT_EQ(0, std::memcmp(s_Pt.data(), s_Plaintext, s_Plen));
  }
}

// ============================================================================
// SHA-256 known-answer test
// ============================================================================

// @brief NIST FIPS 180-4 test vector: SHA-256("abc").
TEST(Crypto, Sha256) {
  const unsigned char s_Msg[] = "abc";
  const char *s_Expected{"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"};
  std::vector<unsigned char> s_Out{ComputeSha256(s_Msg, 3)};
  EXPECT_TRUE(Expect(s_Out, s_Expected));
}

// ============================================================================
// HMAC known-answer tests
// ============================================================================

// @brief RFC 2202, Test Case 2 - HMAC-SHA-1 with key = "key".
TEST(Crypto, HmacSha1) {
  const unsigned char s_Key[] = "key";
  const unsigned char s_Data[] = "The quick brown fox jumps over the lazy dog";
  std::vector<unsigned char> s_Out{ComputeHmac1(s_Key, sizeof(s_Key) - 1, s_Data, sizeof(s_Data) - 1)};
  EXPECT_TRUE(Expect(s_Out, "de7c9b85b8b78aa6bc8a7a36f70a90701c9db4d9"));
}

// @brief RFC 4231, Test Case 1 - HMAC-SHA-256 with 20-byte 0x0b key.
TEST(Crypto, HmacSha256) {
  const unsigned char s_Key[20]{0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const unsigned char s_Data[] = "Hi There";
  std::vector<unsigned char> s_Out{ComputeHmac256(s_Key, sizeof(s_Key), s_Data, sizeof(s_Data) - 1)};
  EXPECT_TRUE(Expect(s_Out, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"));
}

// ============================================================================
// CMAC known-answer tests (NIST SP 800-38B)
// ============================================================================

// @brief AES-128-CMAC - NIST Example 2 (16-byte message).
TEST(Crypto, Cmac) {
  const unsigned char s_Key[0x10]{0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const unsigned char s_Data[0x10]{0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const char *s_Expected{"070a16b46b4d4144f79bdd9dd04a287c"};
  std::vector<unsigned char> s_Out{ComputeCmac(s_Key, sizeof(s_Key), s_Data, sizeof(s_Data))};
  EXPECT_TRUE(Expect(s_Out, s_Expected));
}

// @brief AES-192-CMAC known-answer test.
TEST(Crypto, Cmac_Aes192) {
  const unsigned char s_Key[0x18]{0x8e, 0x73, 0xb0, 0xf7, 0xda, 0x0e, 0x64, 0x52, 0xc8, 0x10, 0xf3, 0x2b, 0x80, 0x90, 0x79, 0xe5, 0x62, 0xf8, 0xea, 0xd2, 0x52, 0x2c, 0x6b, 0x7b}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const unsigned char s_Data[0x10]{0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const char *s_Expected{"9e99a7bf31e710900662f65e617c5184"};
  std::vector<unsigned char> s_Out{ComputeCmac(s_Key, sizeof(s_Key), s_Data, sizeof(s_Data))};
  EXPECT_TRUE(Expect(s_Out, s_Expected));
}

// @brief AES-256-CMAC known-answer test.
TEST(Crypto, Cmac_Aes256) {
  const unsigned char s_Key[0x20]{0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const unsigned char s_Data[0x10]{0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const char *s_Expected{"28a7023f452e8f82bd4bf28d8c37c35c"};
  std::vector<unsigned char> s_Out{ComputeCmac(s_Key, sizeof(s_Key), s_Data, sizeof(s_Data))};
  EXPECT_TRUE(Expect(s_Out, s_Expected));
}

// ============================================================================
// RSA - additional invalid-argument coverage
// ============================================================================

// @brief Test every individual null-pointer/zero-length argument for @c
//        RsaPkcs1V15Verify.
TEST(Crypto, RsaPkcs1V15Verify_InvalidInputs) {
  const unsigned char s_Dummy[1]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  // Check each argument failure separately
  EXPECT_FALSE(RsaPkcs1V15Verify(nullptr, 1, s_Dummy, 1, s_Dummy, 1, s_Dummy, 1));
  EXPECT_FALSE(RsaPkcs1V15Verify(s_Dummy, 1, nullptr, 1, s_Dummy, 1, s_Dummy, 1));
  EXPECT_FALSE(RsaPkcs1V15Verify(s_Dummy, 1, s_Dummy, 1, nullptr, 1, s_Dummy, 1));
  EXPECT_FALSE(RsaPkcs1V15Verify(s_Dummy, 1, s_Dummy, 1, s_Dummy, 1, nullptr, 1));
  EXPECT_FALSE(RsaPkcs1V15Verify(s_Dummy, 0, s_Dummy, 1, s_Dummy, 1, s_Dummy, 1));
  EXPECT_FALSE(RsaPkcs1V15Verify(s_Dummy, 1, s_Dummy, 0, s_Dummy, 1, s_Dummy, 1));
  EXPECT_FALSE(RsaPkcs1V15Verify(s_Dummy, 1, s_Dummy, 1, s_Dummy, 0, s_Dummy, 1));
  EXPECT_FALSE(RsaPkcs1V15Verify(s_Dummy, 1, s_Dummy, 1, s_Dummy, 1, s_Dummy, 0));
}

// @brief Test every individual null-pointer/zero-length argument for @c
//        RsaPkcs1V15Sign.
TEST(Crypto, RsaPkcs1V15Sign_InvalidInputs) {
  const unsigned char s_Dummy[1]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  std::vector<unsigned char> s_Out;
  // Check each argument failure separately
  EXPECT_FALSE(RsaPkcs1V15Sign(nullptr, 1, s_Dummy, 1, s_Dummy, 1, s_Dummy, 1, s_Out, 1));
  EXPECT_FALSE(RsaPkcs1V15Sign(s_Dummy, 1, nullptr, 1, s_Dummy, 1, s_Dummy, 1, s_Out, 1));
  EXPECT_FALSE(RsaPkcs1V15Sign(s_Dummy, 1, s_Dummy, 1, nullptr, 1, s_Dummy, 1, s_Out, 1));
  EXPECT_FALSE(RsaPkcs1V15Sign(s_Dummy, 1, s_Dummy, 1, s_Dummy, 1, nullptr, 1, s_Out, 1));
  EXPECT_FALSE(RsaPkcs1V15Sign(s_Dummy, 0, s_Dummy, 1, s_Dummy, 1, s_Dummy, 1, s_Out, 1));
  EXPECT_FALSE(RsaPkcs1V15Sign(s_Dummy, 1, s_Dummy, 0, s_Dummy, 1, s_Dummy, 1, s_Out, 1));
  EXPECT_FALSE(RsaPkcs1V15Sign(s_Dummy, 1, s_Dummy, 1, s_Dummy, 0, s_Dummy, 1, s_Out, 1));
  EXPECT_FALSE(RsaPkcs1V15Sign(s_Dummy, 1, s_Dummy, 1, s_Dummy, 1, s_Dummy, 0, s_Out, 1));
  EXPECT_FALSE(RsaPkcs1V15Sign(s_Dummy, 1, s_Dummy, 1, s_Dummy, 1, s_Dummy, 1, s_Out, 0));

  // Overlapping buffers
  std::vector<unsigned char> s_Buf(64);
  const unsigned char *s_In{s_Buf.data() + 10};
  EXPECT_FALSE(RsaPkcs1V15Sign(s_Dummy, 1, s_Dummy, 1, s_Dummy, 1, s_In, 5, s_Buf, 64));
}

// @brief Sign a message, corrupt the signature, then verify that @c
//        RsaPkcs1V15Verify returns @c false.
TEST(Crypto, RsaPkcs1V15Verify_WrongSignature) {
  // Generate a key pair and a valid signature, then corrupt it
  EVP_PKEY *s_Pkey{nullptr};
  EVP_PKEY_CTX *s_Ctx{EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr)};
  ASSERT_NE(s_Ctx, nullptr);
  ASSERT_EQ(EVP_PKEY_keygen_init(s_Ctx), 1);
  ASSERT_EQ(EVP_PKEY_CTX_set_rsa_keygen_bits(s_Ctx, 1024), 1);
  ASSERT_EQ(EVP_PKEY_keygen(s_Ctx, &s_Pkey), 1);
  EVP_PKEY_CTX_free(s_Ctx);
  ASSERT_NE(s_Pkey, nullptr);

  unsigned char s_Msg[] = "verify";
  EVP_MD_CTX *s_Md{EVP_MD_CTX_new()};
  ASSERT_NE(s_Md, nullptr);
  ASSERT_EQ(EVP_DigestSignInit(s_Md, nullptr, EVP_sha256(), nullptr, s_Pkey), 1);
  ASSERT_EQ(EVP_DigestSignUpdate(s_Md, s_Msg, sizeof(s_Msg) - 1), 1);
  size_t s_SigLen{0};
  ASSERT_EQ(EVP_DigestSignFinal(s_Md, nullptr, &s_SigLen), 1);
  std::vector<unsigned char> s_Sig(s_SigLen);
  ASSERT_EQ(EVP_DigestSignFinal(s_Md, s_Sig.data(), &s_SigLen), 1);
  EVP_MD_CTX_free(s_Md);

  // Tamper with the signature bytes
  s_Sig[0] ^= 0xff;

  // Extract modulus/exponent
  BIGNUM *s_BnN{nullptr};
  BIGNUM *s_BnE{nullptr};
  ASSERT_EQ(EVP_PKEY_get_bn_param(s_Pkey, "n", &s_BnN), 1);
  ASSERT_EQ(EVP_PKEY_get_bn_param(s_Pkey, "e", &s_BnE), 1);
  int s_NBytes{s_BnN ? BN_num_bytes(s_BnN) : 0};
  std::vector<unsigned char> s_Mod(s_NBytes);
  std::vector<unsigned char> s_Exp(3);
  if (s_BnN) {
    BN_bn2bin(s_BnN, s_Mod.data());
  }
  if (s_BnE) {
    BN_bn2bin(s_BnE, s_Exp.data());
  }
  BN_free(s_BnN);
  BN_free(s_BnE);

  bool s_Ok{RsaPkcs1V15Verify(s_Mod.data(), s_Mod.size(), s_Exp.data(), s_Exp.size(), s_Msg, sizeof(s_Msg) - 1, s_Sig.data(), s_SigLen)};
  EXPECT_FALSE(s_Ok);
  EVP_PKEY_free(s_Pkey);
}

// ============================================================================
// RSA encrypt error cases
// ============================================================================

// @brief Exercise @c RsaPublicEncrypt error paths: zero output length,
//        unsupported padding mode, and overlapping input/output buffers.
TEST(Crypto, RsaPublicEncrypt_ErrorCases) {
  // Create a key for valid modulus/exponent
  EVP_PKEY *s_Pkey{nullptr};
  EVP_PKEY_CTX *s_Ctx{EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr)};
  ASSERT_NE(s_Ctx, nullptr);
  ASSERT_EQ(EVP_PKEY_keygen_init(s_Ctx), 1);
  ASSERT_EQ(EVP_PKEY_CTX_set_rsa_keygen_bits(s_Ctx, 1024), 1);
  ASSERT_EQ(EVP_PKEY_keygen(s_Ctx, &s_Pkey), 1);
  EVP_PKEY_CTX_free(s_Ctx);
  ASSERT_NE(s_Pkey, nullptr);

  BIGNUM *s_BnN{nullptr};
  BIGNUM *s_BnE{nullptr};
  ASSERT_EQ(EVP_PKEY_get_bn_param(s_Pkey, "n", &s_BnN), 1);
  ASSERT_EQ(EVP_PKEY_get_bn_param(s_Pkey, "e", &s_BnE), 1);
  int s_NBytes{s_BnN ? BN_num_bytes(s_BnN) : 0};
  std::vector<unsigned char> s_Mod(s_NBytes);
  std::vector<unsigned char> s_Exp(3);
  if (s_BnN) {
    BN_bn2bin(s_BnN, s_Mod.data());
  }
  if (s_BnE) {
    BN_bn2bin(s_BnE, s_Exp.data());
  }
  BN_free(s_BnN);
  BN_free(s_BnE);

  unsigned char s_Msg[] = "hi";
  std::vector<unsigned char> s_Out;

  // Zero output length
  EXPECT_FALSE(RsaPublicEncrypt(s_Mod.data(), s_Mod.size(), s_Exp.data(), s_Exp.size(), s_Msg, sizeof(s_Msg) - 1, s_Out, 0, RSA_PKCS1_PADDING));
  // Invalid padding
  EXPECT_FALSE(RsaPublicEncrypt(s_Mod.data(), s_Mod.size(), s_Exp.data(), s_Exp.size(), s_Msg, sizeof(s_Msg) - 1, s_Out, s_Mod.size(), RSA_PKCS1_PSS_PADDING));

  // Overlapping buffers
  std::vector<unsigned char> s_Buf(64);
  const unsigned char *s_In{s_Buf.data() + 10};
  EXPECT_FALSE(RsaPublicEncrypt(s_Mod.data(), s_Mod.size(), s_Exp.data(), s_Exp.size(), s_In, 5, s_Buf, 64, RSA_PKCS1_PADDING));

  EVP_PKEY_free(s_Pkey);
}

// @brief Exercise @c RsaPrivateDecrypt error paths: zero output length,
//        unsupported padding mode, and overlapping input/output buffers.
TEST(Crypto, RsaPrivateDecrypt_ErrorCases) {
  // Create a key for valid modulus/exponent material
  EVP_PKEY *s_Pkey{nullptr};
  EVP_PKEY_CTX *s_Ctx{EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr)};
  ASSERT_NE(s_Ctx, nullptr);
  ASSERT_EQ(EVP_PKEY_keygen_init(s_Ctx), 1);
  ASSERT_EQ(EVP_PKEY_CTX_set_rsa_keygen_bits(s_Ctx, 1024), 1);
  ASSERT_EQ(EVP_PKEY_keygen(s_Ctx, &s_Pkey), 1);
  EVP_PKEY_CTX_free(s_Ctx);
  ASSERT_NE(s_Pkey, nullptr);

  BIGNUM *s_BnN{nullptr};
  BIGNUM *s_BnE{nullptr};
  BIGNUM *s_BnD{nullptr};
  ASSERT_EQ(EVP_PKEY_get_bn_param(s_Pkey, "n", &s_BnN), 1);
  ASSERT_EQ(EVP_PKEY_get_bn_param(s_Pkey, "e", &s_BnE), 1);
  ASSERT_EQ(EVP_PKEY_get_bn_param(s_Pkey, "d", &s_BnD), 1);
  int s_NBytes{s_BnN ? BN_num_bytes(s_BnN) : 0};
  int s_DBytes{s_BnD ? BN_num_bytes(s_BnD) : 0};
  std::vector<unsigned char> s_Mod(s_NBytes);
  std::vector<unsigned char> s_Exp(3);
  std::vector<unsigned char> s_Priv(s_DBytes);
  if (s_BnN) {
    BN_bn2bin(s_BnN, s_Mod.data());
  }
  if (s_BnE) {
    BN_bn2bin(s_BnE, s_Exp.data());
  }
  if (s_BnD) {
    BN_bn2bin(s_BnD, s_Priv.data());
  }
  BN_free(s_BnN);
  BN_free(s_BnE);
  BN_free(s_BnD);

  unsigned char s_Msg[] = "hi";
  std::vector<unsigned char> s_Out;

  // Zero output length
  EXPECT_FALSE(RsaPrivateDecrypt(s_Mod.data(), s_Mod.size(), s_Exp.data(), s_Exp.size(), s_Priv.data(), s_Priv.size(), s_Msg, sizeof(s_Msg) - 1, s_Out, 0, RSA_PKCS1_PADDING));
  // Invalid padding
  EXPECT_FALSE(RsaPrivateDecrypt(s_Mod.data(), s_Mod.size(), s_Exp.data(), s_Exp.size(), s_Priv.data(), s_Priv.size(), s_Msg, sizeof(s_Msg) - 1, s_Out, s_Mod.size(), RSA_PKCS1_PSS_PADDING));

  // Overlapping buffers
  std::vector<unsigned char> s_Buf(64);
  const unsigned char *s_In{s_Buf.data() + 10};
  EXPECT_FALSE(RsaPrivateDecrypt(s_Mod.data(), s_Mod.size(), s_Exp.data(), s_Exp.size(), s_Priv.data(), s_Priv.size(), s_In, 5, s_Buf, 64, RSA_PKCS1_PADDING));

  EVP_PKEY_free(s_Pkey);
}

// ============================================================================
// Allocation-failure injection via Google Mock
// ============================================================================

// @brief Force @c BN_bin2bn to return @c nullptr and confirm both RSA
//        functions fail gracefully.
TEST(Crypto, BnBin2bnFailure) {
  testing::NiceMock<MockOpenSsl> s_Mock;
  RealOpenSsl s_Real;
  SetOpenSsl(&s_Mock);
  // Delegate most calls to the real implementation; only BnBin2bn will fail
  ON_CALL(s_Mock, EvpMdCtxNew()).WillByDefault(testing::Invoke(&s_Real, &RealOpenSsl::EvpMdCtxNew));
  ON_CALL(s_Mock, EvpPkeyNew()).WillByDefault(testing::Invoke(&s_Real, &RealOpenSsl::EvpPkeyNew));
  ON_CALL(s_Mock, BnNew()).WillByDefault(testing::Invoke(&s_Real, &RealOpenSsl::BnNew));
  ON_CALL(s_Mock, OsslParamBldNew()).WillByDefault(testing::Invoke(&s_Real, &RealOpenSsl::OsslParamBldNew));
  unsigned char s_Dummy{0};
  // Make every conversion fail so both RSA helpers hit the error path
  EXPECT_CALL(s_Mock, BnBin2bn(testing::_, testing::_, testing::_)).Times(2).WillRepeatedly(testing::Return(nullptr));
  EXPECT_FALSE(RsaPkcs1V15Verify(&s_Dummy, 1, &s_Dummy, 1, &s_Dummy, 1, &s_Dummy, 1));
  std::vector<unsigned char> s_Out;
  EXPECT_FALSE(RsaPublicEncrypt(&s_Dummy, 1, &s_Dummy, 1, &s_Dummy, 1, s_Out, 1, RSA_PKCS1_PADDING));
  SetOpenSsl(nullptr);
}

// Exercise key and cipher allocation failures.
TEST(Crypto, OtherAllocFailures) {
  testing::NiceMock<MockOpenSsl> s_Mock;
  SetOpenSsl(&s_Mock);
  unsigned char s_Dummy{0};
  std::vector<unsigned char> s_Out;
  // EvpPkeyNew may be invoked multiple times by a single helper, so always
  // return nullptr and avoid strict call-count checks.
  EXPECT_CALL(s_Mock, EvpPkeyNew()).WillRepeatedly(testing::Return(nullptr));
  EXPECT_FALSE(RsaPkcs1V15Verify(&s_Dummy, 1, &s_Dummy, 1, &s_Dummy, 1, &s_Dummy, 1));
  EXPECT_FALSE(RsaPublicEncrypt(&s_Dummy, 1, &s_Dummy, 1, &s_Dummy, 1, s_Out, 1, RSA_PKCS1_PADDING));
  EXPECT_FALSE(RsaPkcs1V15Sign(&s_Dummy, 1, &s_Dummy, 1, &s_Dummy, 1, &s_Dummy, 1, s_Out, 1));
  EXPECT_FALSE(RsaPrivateDecrypt(&s_Dummy, 1, &s_Dummy, 1, &s_Dummy, 1, &s_Dummy, 1, s_Out, 1, RSA_PKCS1_PADDING));
  EXPECT_CALL(s_Mock, EvpCipherCtxNew()).WillOnce(testing::Return(nullptr));
  const unsigned char s_Key[c_Aes128KeySizeBytes_]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  unsigned char s_Data[16]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  EXPECT_EQ(0u, AesEncryptEcb(s_Key, c_Aes128KeySizeBytes_, s_Data, sizeof(s_Data), s_Out, 1));
  SetOpenSsl(nullptr);
}

// @brief Inject failures into each mocked RSA operation call (@c
//        EVP_PKEY_get_bits, @c EVP_PKEY_encrypt_init, @c EVP_PKEY_encrypt,
//        @c EVP_PKEY_decrypt_init, @c EVP_PKEY_decrypt, and @c
//        EVP_PKEY_CTX_set_rsa_padding) and verify that @c RsaPublicEncrypt and
//        @c RsaPrivateDecrypt fail gracefully. All other calls delegate to the
//        real OpenSSL implementation so the key-construction path runs for
//        real.
TEST(Crypto, RsaPkeyOperationFailures) {
  // Generate a valid key so failures can be injected at the operation stage
  EVP_PKEY *s_Pkey{nullptr};
  EVP_PKEY_CTX *s_Ctx{EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr)};
  ASSERT_NE(s_Ctx, nullptr);
  ASSERT_EQ(EVP_PKEY_keygen_init(s_Ctx), 1);
  ASSERT_EQ(EVP_PKEY_CTX_set_rsa_keygen_bits(s_Ctx, 1024), 1);
  ASSERT_EQ(EVP_PKEY_keygen(s_Ctx, &s_Pkey), 1);
  EVP_PKEY_CTX_free(s_Ctx);
  ASSERT_NE(s_Pkey, nullptr);

  BIGNUM *s_BnN{nullptr};
  BIGNUM *s_BnE{nullptr};
  BIGNUM *s_BnD{nullptr};
  ASSERT_EQ(EVP_PKEY_get_bn_param(s_Pkey, "n", &s_BnN), 1);
  ASSERT_EQ(EVP_PKEY_get_bn_param(s_Pkey, "e", &s_BnE), 1);
  ASSERT_EQ(EVP_PKEY_get_bn_param(s_Pkey, "d", &s_BnD), 1);
  int s_NBytes{s_BnN ? BN_num_bytes(s_BnN) : 0};
  int s_DBytes{s_BnD ? BN_num_bytes(s_BnD) : 0};
  std::vector<unsigned char> s_Mod(s_NBytes);
  std::vector<unsigned char> s_Exp(3);
  std::vector<unsigned char> s_Priv(s_DBytes);
  if (s_BnN) {
    BN_bn2bin(s_BnN, s_Mod.data());
  }
  if (s_BnE) {
    BN_bn2bin(s_BnE, s_Exp.data());
  }
  if (s_BnD) {
    BN_bn2bin(s_BnD, s_Priv.data());
  }
  BN_free(s_BnN);
  BN_free(s_BnE);
  BN_free(s_BnD);

  testing::NiceMock<MockOpenSsl> s_Mock;
  RealOpenSsl s_Real;
  SetOpenSsl(&s_Mock);
  ON_CALL(s_Mock, EvpPkeyNew()).WillByDefault(testing::Invoke(&s_Real, &RealOpenSsl::EvpPkeyNew));
  ON_CALL(s_Mock, BnNew()).WillByDefault(testing::Invoke(&s_Real, &RealOpenSsl::BnNew));
  ON_CALL(s_Mock, OsslParamBldNew()).WillByDefault(testing::Invoke(&s_Real, &RealOpenSsl::OsslParamBldNew));
  ON_CALL(s_Mock, BnBin2bn(testing::_, testing::_, testing::_)).WillByDefault(testing::Invoke(&s_Real, &RealOpenSsl::BnBin2bn));
  ON_CALL(s_Mock, OsslParamBldPushBn(testing::_, testing::_, testing::_)).WillByDefault(testing::Invoke(&s_Real, &RealOpenSsl::OsslParamBldPushBn));
  ON_CALL(s_Mock, OsslParamBldToParam(testing::_)).WillByDefault(testing::Invoke(&s_Real, &RealOpenSsl::OsslParamBldToParam));
  ON_CALL(s_Mock, EvpPkeyCtxNewFromName(testing::_, testing::_, testing::_)).WillByDefault(testing::Invoke(&s_Real, &RealOpenSsl::EvpPkeyCtxNewFromName));
  ON_CALL(s_Mock, EvpPkeyFromdataInit(testing::_)).WillByDefault(testing::Invoke(&s_Real, &RealOpenSsl::EvpPkeyFromdataInit));
  ON_CALL(s_Mock, EvpPkeyFromdata(testing::_, testing::_, testing::_, testing::_)).WillByDefault(testing::Invoke(&s_Real, &RealOpenSsl::EvpPkeyFromdata));
  ON_CALL(s_Mock, EvpPkeyCtxNew(testing::_, testing::_)).WillByDefault(testing::Invoke(&s_Real, &RealOpenSsl::EvpPkeyCtxNew));
  ON_CALL(s_Mock, EvpPkeyGetBits(testing::_)).WillByDefault(testing::Invoke(&s_Real, &RealOpenSsl::EvpPkeyGetBits));
  ON_CALL(s_Mock, EvpPkeyCtxSetRsaPadding(testing::_, testing::_)).WillByDefault(testing::Invoke(&s_Real, &RealOpenSsl::EvpPkeyCtxSetRsaPadding));
  ON_CALL(s_Mock, EvpPkeyEncryptInit(testing::_)).WillByDefault(testing::Invoke(&s_Real, &RealOpenSsl::EvpPkeyEncryptInit));
  ON_CALL(s_Mock, EvpPkeyEncrypt(testing::_, testing::_, testing::_, testing::_, testing::_)).WillByDefault(testing::Invoke(&s_Real, &RealOpenSsl::EvpPkeyEncrypt));
  ON_CALL(s_Mock, EvpPkeyDecryptInit(testing::_)).WillByDefault(testing::Invoke(&s_Real, &RealOpenSsl::EvpPkeyDecryptInit));
  ON_CALL(s_Mock, EvpPkeyDecrypt(testing::_, testing::_, testing::_, testing::_, testing::_)).WillByDefault(testing::Invoke(&s_Real, &RealOpenSsl::EvpPkeyDecrypt));

  unsigned char s_Msg[] = "hi";
  std::vector<unsigned char> s_Out;

  // A failed import context allocation must stop before EVP_PKEY_fromdata_init.
  EXPECT_CALL(s_Mock, EvpPkeyCtxNewFromName(testing::_, testing::_, testing::_)).WillOnce(testing::Return(nullptr)).WillRepeatedly(testing::Invoke(&s_Real, &RealOpenSsl::EvpPkeyCtxNewFromName));
  EXPECT_FALSE(RsaPublicEncrypt(s_Mod.data(), s_Mod.size(), s_Exp.data(), s_Exp.size(), s_Msg, sizeof(s_Msg) - 1, s_Out, s_Mod.size(), RSA_PKCS1_PADDING));
  EXPECT_TRUE(s_Out.empty());

  // EVP_PKEY_get_bits failure (only reached on the RSA_NO_PADDING path)
  EXPECT_CALL(s_Mock, EvpPkeyGetBits(testing::_)).WillOnce(testing::Return(-1)).WillRepeatedly(testing::Invoke(&s_Real, &RealOpenSsl::EvpPkeyGetBits));
  EXPECT_FALSE(RsaPublicEncrypt(s_Mod.data(), s_Mod.size(), s_Exp.data(), s_Exp.size(), s_Msg, sizeof(s_Msg) - 1, s_Out, s_Mod.size(), RSA_NO_PADDING));

  // EVP_PKEY_encrypt_init failure
  EXPECT_CALL(s_Mock, EvpPkeyEncryptInit(testing::_)).WillOnce(testing::Return(0)).WillRepeatedly(testing::Invoke(&s_Real, &RealOpenSsl::EvpPkeyEncryptInit));
  EXPECT_FALSE(RsaPublicEncrypt(s_Mod.data(), s_Mod.size(), s_Exp.data(), s_Exp.size(), s_Msg, sizeof(s_Msg) - 1, s_Out, s_Mod.size(), RSA_PKCS1_PADDING));

  // EVP_PKEY_CTX_set_rsa_padding failure (encrypt path)
  EXPECT_CALL(s_Mock, EvpPkeyCtxSetRsaPadding(testing::_, testing::_)).WillOnce(testing::Return(0)).WillRepeatedly(testing::Invoke(&s_Real, &RealOpenSsl::EvpPkeyCtxSetRsaPadding));
  EXPECT_FALSE(RsaPublicEncrypt(s_Mod.data(), s_Mod.size(), s_Exp.data(), s_Exp.size(), s_Msg, sizeof(s_Msg) - 1, s_Out, s_Mod.size(), RSA_PKCS1_PADDING));

  // EVP_PKEY_encrypt failure
  EXPECT_CALL(s_Mock, EvpPkeyEncrypt(testing::_, testing::_, testing::_, testing::_, testing::_)).WillOnce(testing::Return(0)).WillRepeatedly(testing::Invoke(&s_Real, &RealOpenSsl::EvpPkeyEncrypt));
  EXPECT_FALSE(RsaPublicEncrypt(s_Mod.data(), s_Mod.size(), s_Exp.data(), s_Exp.size(), s_Msg, sizeof(s_Msg) - 1, s_Out, s_Mod.size(), RSA_PKCS1_PADDING));

  // EVP_PKEY_decrypt_init failure
  EXPECT_CALL(s_Mock, EvpPkeyDecryptInit(testing::_)).WillOnce(testing::Return(0)).WillRepeatedly(testing::Invoke(&s_Real, &RealOpenSsl::EvpPkeyDecryptInit));
  EXPECT_FALSE(RsaPrivateDecrypt(s_Mod.data(), s_Mod.size(), s_Exp.data(), s_Exp.size(), s_Priv.data(), s_Priv.size(), s_Msg, sizeof(s_Msg) - 1, s_Out, s_Mod.size(), RSA_PKCS1_PADDING));

  // EVP_PKEY_CTX_set_rsa_padding failure (decrypt path)
  EXPECT_CALL(s_Mock, EvpPkeyCtxSetRsaPadding(testing::_, testing::_)).WillOnce(testing::Return(0)).WillRepeatedly(testing::Invoke(&s_Real, &RealOpenSsl::EvpPkeyCtxSetRsaPadding));
  EXPECT_FALSE(RsaPrivateDecrypt(s_Mod.data(), s_Mod.size(), s_Exp.data(), s_Exp.size(), s_Priv.data(), s_Priv.size(), s_Msg, sizeof(s_Msg) - 1, s_Out, s_Mod.size(), RSA_PKCS1_PADDING));

  // EVP_PKEY_decrypt failure
  EXPECT_CALL(s_Mock, EvpPkeyDecrypt(testing::_, testing::_, testing::_, testing::_, testing::_)).WillOnce(testing::Return(0)).WillRepeatedly(testing::Invoke(&s_Real, &RealOpenSsl::EvpPkeyDecrypt));
  EXPECT_FALSE(RsaPrivateDecrypt(s_Mod.data(), s_Mod.size(), s_Exp.data(), s_Exp.size(), s_Priv.data(), s_Priv.size(), s_Msg, sizeof(s_Msg) - 1, s_Out, s_Mod.size(), RSA_PKCS1_PADDING));

  SetOpenSsl(nullptr);
  EVP_PKEY_free(s_Pkey);
}

// ============================================================================
// Invalid-argument tests for every AES variant
// ============================================================================

// @brief @c AesEncryptEcb: null key/data, zero lengths, bad key size,
//        overlapping buffers, no-padding with non-block-size input, and
//        invalid padding value.
TEST(Crypto, AesEncryptEcb_InvalidArgs) {
  const unsigned char s_Key[c_Aes128KeySizeBytes_]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  unsigned char s_Data[32]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  std::vector<unsigned char> s_Out;

  EXPECT_EQ(0u, AesEncryptEcb(nullptr, c_Aes128KeySizeBytes_, s_Data, sizeof(s_Data), s_Out, 1));
  EXPECT_EQ(0u, AesEncryptEcb(s_Key, 0, s_Data, sizeof(s_Data), s_Out, 1));
  EXPECT_EQ(0u, AesEncryptEcb(s_Key, c_Aes128KeySizeBytes_, nullptr, sizeof(s_Data), s_Out, 1));
  EXPECT_EQ(0u, AesEncryptEcb(s_Key, c_Aes128KeySizeBytes_, s_Data, 0, s_Out, 1));
  EXPECT_EQ(0u, AesEncryptEcb(s_Key, 3, s_Data, sizeof(s_Data), s_Out, 1));

  // Overlapping buffers
  std::vector<unsigned char> s_Buf(64);
  const unsigned char *s_In{s_Buf.data() + 10};
  // Pass the same buffer as output so pointers overlap
  EXPECT_EQ(0u, AesEncryptEcb(s_Key, c_Aes128KeySizeBytes_, s_In, 5, s_Buf, 1));

  // No padding with non-block size
  EXPECT_EQ(0u, AesEncryptEcb(s_Key, c_Aes128KeySizeBytes_, s_Data, 5, s_Out, 0));
  // Invalid padding value
  EXPECT_EQ(0u, AesEncryptEcb(s_Key, c_Aes128KeySizeBytes_, s_Data, sizeof(s_Data), s_Out, 42));
}

// @brief @c AesDecryptEcb invalid-argument coverage.
TEST(Crypto, AesDecryptEcb_InvalidArgs) {
  const unsigned char s_Key[c_Aes128KeySizeBytes_]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  unsigned char s_Data[32]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  std::vector<unsigned char> s_Out;

  EXPECT_EQ(0u, AesDecryptEcb(nullptr, c_Aes128KeySizeBytes_, s_Data, sizeof(s_Data), s_Out, 1));
  EXPECT_EQ(0u, AesDecryptEcb(s_Key, 0, s_Data, sizeof(s_Data), s_Out, 1));
  EXPECT_EQ(0u, AesDecryptEcb(s_Key, c_Aes128KeySizeBytes_, nullptr, sizeof(s_Data), s_Out, 1));
  EXPECT_EQ(0u, AesDecryptEcb(s_Key, c_Aes128KeySizeBytes_, s_Data, 0, s_Out, 1));
  EXPECT_EQ(0u, AesDecryptEcb(s_Key, 3, s_Data, sizeof(s_Data), s_Out, 1));

  std::vector<unsigned char> s_Buf(64);
  const unsigned char *s_In{s_Buf.data() + 10};
  EXPECT_EQ(0u, AesDecryptEcb(s_Key, c_Aes128KeySizeBytes_, s_In, 5, s_Buf, 1));
}

// @brief @c AesEncryptCbc invalid-argument coverage (including invalid padding
//        value and overlapping buffers).
TEST(Crypto, AesEncryptCbc_InvalidArgs) {
  const unsigned char s_Key[c_Aes128KeySizeBytes_]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const unsigned char s_Iv[0x10]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  unsigned char s_Data[32]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  std::vector<unsigned char> s_Out;

  EXPECT_EQ(0u, AesEncryptCbc(nullptr, c_Aes128KeySizeBytes_, s_Iv, s_Data, sizeof(s_Data), s_Out, 1));
  EXPECT_EQ(0u, AesEncryptCbc(s_Key, 0, s_Iv, s_Data, sizeof(s_Data), s_Out, 1));
  EXPECT_EQ(0u, AesEncryptCbc(s_Key, c_Aes128KeySizeBytes_, nullptr, s_Data, sizeof(s_Data), s_Out, 1));
  EXPECT_EQ(0u, AesEncryptCbc(s_Key, c_Aes128KeySizeBytes_, s_Iv, nullptr, sizeof(s_Data), s_Out, 1));
  EXPECT_EQ(0u, AesEncryptCbc(s_Key, c_Aes128KeySizeBytes_, s_Iv, s_Data, 0, s_Out, 1));
  EXPECT_EQ(0u, AesEncryptCbc(s_Key, 3, s_Iv, s_Data, sizeof(s_Data), s_Out, 1)); // Invalid padding
  EXPECT_EQ(0u, AesEncryptCbc(s_Key, 0x10, s_Iv, s_Data, sizeof(s_Data), s_Out, 99));
  std::vector<unsigned char> s_Buf(64);
  const unsigned char *s_In{s_Buf.data() + 5};
  EXPECT_EQ(0u, AesEncryptCbc(s_Key, c_Aes128KeySizeBytes_, s_Iv, s_In, 4, s_Buf, 1));
}

// @brief @c AesDecryptCbc invalid-argument coverage.
TEST(Crypto, AesDecryptCbc_InvalidArgs) {
  const unsigned char s_Key[c_Aes128KeySizeBytes_]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const unsigned char s_Iv[0x10]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  unsigned char s_Data[32]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  std::vector<unsigned char> s_Out;

  EXPECT_EQ(0u, AesDecryptCbc(nullptr, c_Aes128KeySizeBytes_, s_Iv, s_Data, sizeof(s_Data), s_Out, 1));
  EXPECT_EQ(0u, AesDecryptCbc(s_Key, 0, s_Iv, s_Data, sizeof(s_Data), s_Out, 1));
  EXPECT_EQ(0u, AesDecryptCbc(s_Key, c_Aes128KeySizeBytes_, nullptr, s_Data, sizeof(s_Data), s_Out, 1));
  EXPECT_EQ(0u, AesDecryptCbc(s_Key, c_Aes128KeySizeBytes_, s_Iv, nullptr, sizeof(s_Data), s_Out, 1));
  EXPECT_EQ(0u, AesDecryptCbc(s_Key, c_Aes128KeySizeBytes_, s_Iv, s_Data, 0, s_Out, 1));
  EXPECT_EQ(0u, AesDecryptCbc(s_Key, 3, s_Iv, s_Data, sizeof(s_Data), s_Out, 1));

  std::vector<unsigned char> s_Buf(64);
  const unsigned char *s_In{s_Buf.data() + 5};
  EXPECT_EQ(0u, AesDecryptCbc(s_Key, c_Aes128KeySizeBytes_, s_Iv, s_In, 4, s_Buf, 1));
}

// PFS reuses sector buffers across successive XTS operations.
TEST(Crypto, XtsPreservesSectorCapacity) {
  std::vector<unsigned char> key(32, 0);
  key[16] = 1;
  const std::vector<unsigned char> iv(16, 0);
  const std::vector<unsigned char> plain(4096, 0x5a);
  std::vector<unsigned char> cipher, decoded;
  cipher.reserve(8192);
  decoded.reserve(8192);
  const auto cipherCapacity = cipher.capacity();
  const auto decodedCapacity = decoded.capacity();
  ASSERT_EQ(AesEncryptXts(key.data(), 16, iv.data(), plain.data(), plain.size(), cipher), plain.size());
  ASSERT_EQ(AesDecryptXts(key.data(), 16, iv.data(), cipher.data(), cipher.size(), decoded), plain.size());
  EXPECT_EQ(decoded, plain);
  EXPECT_EQ(cipher.capacity(), cipherCapacity);
  EXPECT_EQ(decoded.capacity(), decodedCapacity);
}

TEST(Crypto, RandomBytesSizes) {
  std::vector<unsigned char> bytes;
  ASSERT_TRUE(RandomBytes(32, bytes));
  EXPECT_EQ(bytes.size(), 32u);
  EXPECT_TRUE(RandomBytes(0, bytes));
  EXPECT_TRUE(bytes.empty());
  EXPECT_FALSE(RandomBytes(static_cast<size_t>(std::numeric_limits<int>::max()) + 1, bytes));
  EXPECT_TRUE(bytes.empty());
}

TEST(Crypto, AesEncryptXts_InvalidArgs) {
  const unsigned char s_Key[2 * c_Aes256KeySizeBytes_]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const unsigned char s_Iv[0x10]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  unsigned char s_Data[32]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  std::vector<unsigned char> s_Out;

  EXPECT_EQ(0u, AesEncryptXts(nullptr, c_Aes256KeySizeBytes_, s_Iv, s_Data, sizeof(s_Data), s_Out, 1));
  EXPECT_EQ(0u, AesEncryptXts(s_Key, 0, s_Iv, s_Data, sizeof(s_Data), s_Out, 1));
  EXPECT_EQ(0u, AesEncryptXts(s_Key, c_Aes256KeySizeBytes_, nullptr, s_Data, sizeof(s_Data), s_Out, 1));
  EXPECT_EQ(0u, AesEncryptXts(s_Key, c_Aes256KeySizeBytes_, s_Iv, nullptr, sizeof(s_Data), s_Out, 1));
  EXPECT_EQ(0u, AesEncryptXts(s_Key, c_Aes256KeySizeBytes_, s_Iv, s_Data, 0, s_Out, 1));
  EXPECT_EQ(0u, AesEncryptXts(s_Key, 3, s_Iv, s_Data, sizeof(s_Data), s_Out, 1)); // Invalid padding
  EXPECT_EQ(0u, AesEncryptXts(s_Key, 0x20, s_Iv, s_Data, sizeof(s_Data), s_Out, -5));
  std::vector<unsigned char> s_Buf(64);
  const unsigned char *s_In{s_Buf.data() + 5};
  EXPECT_EQ(0u, AesEncryptXts(s_Key, c_Aes256KeySizeBytes_, s_Iv, s_In, 4, s_Buf, 1));
}

// @brief @c AesDecryptXts invalid-argument coverage.
TEST(Crypto, AesDecryptXts_InvalidArgs) {
  const unsigned char s_Key[2 * c_Aes256KeySizeBytes_]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const unsigned char s_Iv[0x10]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  unsigned char s_Data[32]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  std::vector<unsigned char> s_Out;

  EXPECT_EQ(0u, AesDecryptXts(nullptr, c_Aes256KeySizeBytes_, s_Iv, s_Data, sizeof(s_Data), s_Out, 1));
  EXPECT_EQ(0u, AesDecryptXts(s_Key, 0, s_Iv, s_Data, sizeof(s_Data), s_Out, 1));
  EXPECT_EQ(0u, AesDecryptXts(s_Key, c_Aes256KeySizeBytes_, nullptr, s_Data, sizeof(s_Data), s_Out, 1));
  EXPECT_EQ(0u, AesDecryptXts(s_Key, c_Aes256KeySizeBytes_, s_Iv, nullptr, sizeof(s_Data), s_Out, 1));
  EXPECT_EQ(0u, AesDecryptXts(s_Key, c_Aes256KeySizeBytes_, s_Iv, s_Data, 0, s_Out, 1));
  EXPECT_EQ(0u, AesDecryptXts(s_Key, 3, s_Iv, s_Data, sizeof(s_Data), s_Out, 1));

  std::vector<unsigned char> s_Buf(64);
  const unsigned char *s_In{s_Buf.data() + 5};
  EXPECT_EQ(0u, AesDecryptXts(s_Key, c_Aes256KeySizeBytes_, s_Iv, s_In, 4, s_Buf, 1));
}

// ============================================================================
// AES-CBC-CTS edge cases
// ============================================================================

// @brief Exact two-block plaintext (32 bytes) - the CTS path where no stealing
//        is needed and the ciphertext equals the plaintext length.
TEST(Crypto, AesEncryptCbcCts_ExactBlock) {
  const unsigned char s_Key[c_Aes128KeySizeBytes_]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const unsigned char s_Iv[0x10]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const unsigned char s_Plaintext[32]{0x11}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant (two blocks)
  std::vector<unsigned char> s_Ct, s_Pt;
  size_t s_Clen{AesEncryptCbcCts(s_Key, c_Aes128KeySizeBytes_, s_Iv, s_Plaintext, sizeof(s_Plaintext), s_Ct)};
  ASSERT_EQ(s_Clen, sizeof(s_Plaintext));
  size_t s_Plen{AesDecryptCbcCts(s_Key, c_Aes128KeySizeBytes_, s_Iv, s_Ct.data(), s_Clen, s_Pt)};
  EXPECT_EQ(s_Plen, sizeof(s_Plaintext));
  EXPECT_EQ(0, std::memcmp(s_Pt.data(), s_Plaintext, s_Plen));
}

// @brief Known-answer test for the "one full block + 4-byte tail" edge case.
//
// When the input consists of exactly one aligned block plus a partial tail,
// the tail keystream must be ECB_encrypt(IV), not ECB_encrypt(first ciphertext
// block). A pure round-trip test cannot catch a mistake here because
// encryption and decryption share the same tail path, so the expected
// ciphertext is pinned explicitly.
TEST(Crypto, AesCbcCts_OneBlockPlusTail) {
  const unsigned char s_Key[c_Aes128KeySizeBytes_]{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const unsigned char s_Iv[0x10]{0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const unsigned char s_Plaintext[20]{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0xde, 0xad, 0xbe, 0xef}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant

  // Expected: C0 = ECB(P0 ^ IV) = 1eca870ffea114b7fd6cf363c30b96b1, then the
  // 4-byte tail is de ad be ef XOR ECB(IV)[0:4] (= 07 fe ef 74) = d9 53 51 9b.
  const char *s_Expected{"1eca870ffea114b7fd6cf363c30b96b1d953519b"};
  std::vector<unsigned char> s_Ct;
  size_t s_Clen{AesEncryptCbcCts(s_Key, sizeof(s_Key), s_Iv, s_Plaintext, sizeof(s_Plaintext), s_Ct)};
  ASSERT_EQ(s_Clen, sizeof(s_Plaintext));
  EXPECT_TRUE(Expect(s_Ct, s_Expected));

  // Decryption must recover the original plaintext.
  std::vector<unsigned char> s_Pt;
  size_t s_Plen{AesDecryptCbcCts(s_Key, sizeof(s_Key), s_Iv, s_Ct.data(), s_Clen, s_Pt)};
  ASSERT_EQ(s_Plen, sizeof(s_Plaintext));
  EXPECT_EQ(0, std::memcmp(s_Pt.data(), s_Plaintext, s_Plen));
}

// @brief Comprehensive invalid-argument coverage for both encrypt and decrypt
//        sides of AES-CBC-CTS.
TEST(Crypto, AesCbcCts_InvalidArgs) {
  const unsigned char s_Key[c_Aes128KeySizeBytes_]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const unsigned char s_Iv[0x10]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  unsigned char s_Data[32]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  std::vector<unsigned char> s_Out;

  EXPECT_EQ(0u, AesEncryptCbcCts(nullptr, c_Aes128KeySizeBytes_, s_Iv, s_Data, sizeof(s_Data), s_Out));
  EXPECT_EQ(0u, AesEncryptCbcCts(s_Key, 0, s_Iv, s_Data, sizeof(s_Data), s_Out));
  EXPECT_EQ(0u, AesEncryptCbcCts(s_Key, 3, s_Iv, s_Data, sizeof(s_Data), s_Out));
  EXPECT_EQ(0u, AesEncryptCbcCts(s_Key, c_Aes128KeySizeBytes_, nullptr, s_Data, sizeof(s_Data), s_Out));
  EXPECT_EQ(0u, AesEncryptCbcCts(s_Key, c_Aes128KeySizeBytes_, s_Iv, nullptr, sizeof(s_Data), s_Out));
  EXPECT_EQ(0u, AesEncryptCbcCts(s_Key, c_Aes128KeySizeBytes_, s_Iv, s_Data, 0, s_Out));

  std::vector<unsigned char> s_Buf(64);
  const unsigned char *s_In{s_Buf.data() + 3};
  EXPECT_EQ(0u, AesEncryptCbcCts(s_Key, c_Aes128KeySizeBytes_, s_Iv, s_In, 4, s_Buf));

  // Decrypt side
  EXPECT_EQ(0u, AesDecryptCbcCts(nullptr, c_Aes128KeySizeBytes_, s_Iv, s_Data, sizeof(s_Data), s_Out));
  EXPECT_EQ(0u, AesDecryptCbcCts(s_Key, 0, s_Iv, s_Data, sizeof(s_Data), s_Out));
  EXPECT_EQ(0u, AesDecryptCbcCts(s_Key, 3, s_Iv, s_Data, sizeof(s_Data), s_Out));
  EXPECT_EQ(0u, AesDecryptCbcCts(s_Key, c_Aes128KeySizeBytes_, nullptr, s_Data, sizeof(s_Data), s_Out));
  EXPECT_EQ(0u, AesDecryptCbcCts(s_Key, c_Aes128KeySizeBytes_, s_Iv, nullptr, sizeof(s_Data), s_Out));
  EXPECT_EQ(0u, AesDecryptCbcCts(s_Key, c_Aes128KeySizeBytes_, s_Iv, s_Data, 0, s_Out));
  EXPECT_EQ(0u, AesDecryptCbcCts(s_Key, c_Aes128KeySizeBytes_, s_Iv, s_In, 4, s_Buf));
}

// ============================================================================
// Invalid-argument tests for hash/MAC functions
// ============================================================================

// @brief @c Sha256 null data, zero length, and overlapping buffers.
TEST(Crypto, Sha256_InvalidArgs) {
  std::vector<unsigned char> s_Out;
  const unsigned char s_Dummy[4]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  EXPECT_FALSE(Sha256(nullptr, 1, s_Out));
  EXPECT_FALSE(Sha256(s_Dummy, 0, s_Out));

  std::vector<unsigned char> s_Buf(16);
  const unsigned char *s_In{s_Buf.data() + 2};
  EXPECT_FALSE(Sha256(s_In, 4, s_Buf));
}

// @brief @c HmacSha1 null key/data, zero lengths, and overlapping buffers.
TEST(Crypto, HmacSha1_InvalidArgs) {
  std::vector<unsigned char> s_Out;
  const unsigned char s_Dummy[4]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  EXPECT_FALSE(HmacSha1(nullptr, 4, s_Dummy, 4, s_Out));
  EXPECT_FALSE(HmacSha1(s_Dummy, 0, s_Dummy, 4, s_Out));
  EXPECT_FALSE(HmacSha1(s_Dummy, 4, nullptr, 4, s_Out));
  EXPECT_FALSE(HmacSha1(s_Dummy, 4, s_Dummy, 0, s_Out));

  std::vector<unsigned char> s_Buf(16);
  const unsigned char *s_In{s_Buf.data() + 5};
  EXPECT_FALSE(HmacSha1(s_In, 4, s_In, 4, s_Buf));
}

// @brief @c HmacSha256 null key/data, zero lengths, and overlapping buffers.
TEST(Crypto, HmacSha256_InvalidArgs) {
  std::vector<unsigned char> s_Out;
  const unsigned char s_Dummy[4]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  EXPECT_FALSE(HmacSha256(nullptr, 4, s_Dummy, 4, s_Out));
  EXPECT_FALSE(HmacSha256(s_Dummy, 0, s_Dummy, 4, s_Out));
  EXPECT_FALSE(HmacSha256(s_Dummy, 4, nullptr, 4, s_Out));
  EXPECT_FALSE(HmacSha256(s_Dummy, 4, s_Dummy, 0, s_Out));

  std::vector<unsigned char> s_Buf(16);
  const unsigned char *s_In{s_Buf.data() + 5};
  EXPECT_FALSE(HmacSha256(s_In, 4, s_In, 4, s_Buf));
}

// @brief @c Cmac null key/data, zero lengths, unsupported key size, and
//        overlapping buffers.
TEST(Crypto, Cmac_InvalidArgs) {
  std::vector<unsigned char> s_Out;
  const unsigned char s_Dummy[4]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  EXPECT_FALSE(Cmac(nullptr, 16, s_Dummy, 4, s_Out));
  EXPECT_FALSE(Cmac(s_Dummy, 0, s_Dummy, 4, s_Out));
  EXPECT_FALSE(Cmac(s_Dummy, 16, nullptr, 4, s_Out));
  EXPECT_FALSE(Cmac(s_Dummy, 16, s_Dummy, 0, s_Out));
  // Unrecognised key length should hit the "else" branch
  EXPECT_FALSE(Cmac(s_Dummy, 3, s_Dummy, 4, s_Out));

  std::vector<unsigned char> s_Buf(16);
  const unsigned char *s_In{s_Buf.data() + 5};
  EXPECT_FALSE(Cmac(s_In, 16, s_In, 4, s_Buf));
}

// ============================================================================
// Streaming APIs - streamed vs one-shot equivalence
// ============================================================================

// @brief @c AesEcbStream: stream-encrypt in chunks then one-shot decrypt, and
//        one-shot encrypt then stream-decrypt; both must round-trip. Uses
//        block-aligned input with padding disabled.
TEST(Crypto, AesEcbStream_RoundTrip) {
  unsigned char s_Key[0x10]{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const unsigned char s_Plaintext[0x30]{0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const std::vector<unsigned char> s_Expected{s_Plaintext, s_Plaintext + sizeof(s_Plaintext)};

  // Stream-encrypt in uneven chunks (EVP buffers partial blocks internally),
  // then one-shot decrypt
  AesEcbStream s_Enc(s_Key, sizeof(s_Key), nullptr, true, 0);
  ASSERT_TRUE(s_Enc.IsValid());
  std::vector<unsigned char> s_Ct;
  EXPECT_TRUE(s_Enc.Update(s_Plaintext, 5, s_Ct));
  EXPECT_TRUE(s_Enc.Update(s_Plaintext + 5, 27, s_Ct));
  EXPECT_TRUE(s_Enc.Update(s_Plaintext + 32, sizeof(s_Plaintext) - 32, s_Ct));
  ASSERT_TRUE(s_Enc.Final(s_Ct));
  ASSERT_EQ(s_Ct.size(), sizeof(s_Plaintext));
  std::vector<unsigned char> s_Pt;
  ASSERT_EQ(sizeof(s_Plaintext), AesDecryptEcb(s_Key, sizeof(s_Key), s_Ct.data(), s_Ct.size(), s_Pt, 0));
  EXPECT_EQ(s_Pt, s_Expected);

  // One-shot encrypt, then stream-decrypt in chunks
  std::vector<unsigned char> s_Ct2;
  ASSERT_EQ(sizeof(s_Plaintext), AesEncryptEcb(s_Key, sizeof(s_Key), s_Plaintext, sizeof(s_Plaintext), s_Ct2, 0));
  EXPECT_EQ(s_Ct, s_Ct2);
  AesEcbStream s_Dec(s_Key, sizeof(s_Key), nullptr, false, 0);
  ASSERT_TRUE(s_Dec.IsValid());
  std::vector<unsigned char> s_Pt2;
  EXPECT_TRUE(s_Dec.Update(s_Ct2.data(), 16, s_Pt2));
  EXPECT_TRUE(s_Dec.Update(s_Ct2.data() + 16, s_Ct2.size() - 16, s_Pt2));
  ASSERT_TRUE(s_Dec.Final(s_Pt2));
  EXPECT_EQ(s_Pt2, s_Expected);
}

// @brief @c AesCbcStream: stream-encrypt in chunks then one-shot decrypt, and
//        one-shot encrypt then stream-decrypt; both must round-trip. Uses a
//        non-block-aligned input with PKCS#7 padding enabled.
TEST(Crypto, AesCbcStream_RoundTrip) {
  unsigned char s_Key[0x10]{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  unsigned char s_Iv[0x10]{0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const unsigned char s_Plaintext[]{"The quick brown fox jumps over the lazy dog"};
  const size_t s_Len{sizeof(s_Plaintext) - 1};
  const std::vector<unsigned char> s_Expected{s_Plaintext, s_Plaintext + s_Len};

  // Stream-encrypt in uneven chunks, then one-shot decrypt
  AesCbcStream s_Enc(s_Key, sizeof(s_Key), s_Iv, true, 1);
  ASSERT_TRUE(s_Enc.IsValid());
  std::vector<unsigned char> s_Ct;
  EXPECT_TRUE(s_Enc.Update(s_Plaintext, 7, s_Ct));
  EXPECT_TRUE(s_Enc.Update(s_Plaintext + 7, 20, s_Ct));
  EXPECT_TRUE(s_Enc.Update(s_Plaintext + 27, s_Len - 27, s_Ct));
  ASSERT_TRUE(s_Enc.Final(s_Ct));
  std::vector<unsigned char> s_Pt;
  ASSERT_EQ(s_Len, AesDecryptCbc(s_Key, sizeof(s_Key), s_Iv, s_Ct.data(), s_Ct.size(), s_Pt, 1));
  EXPECT_EQ(s_Pt, s_Expected);

  // One-shot encrypt, then stream-decrypt in chunks; CBC is deterministic, so
  // the streamed ciphertext must equal the one-shot ciphertext
  std::vector<unsigned char> s_Ct2;
  ASSERT_GT(AesEncryptCbc(s_Key, sizeof(s_Key), s_Iv, s_Plaintext, s_Len, s_Ct2, 1), size_t{0});
  EXPECT_EQ(s_Ct, s_Ct2);
  AesCbcStream s_Dec(s_Key, sizeof(s_Key), s_Iv, false, 1);
  ASSERT_TRUE(s_Dec.IsValid());
  std::vector<unsigned char> s_Pt2;
  EXPECT_TRUE(s_Dec.Update(s_Ct2.data(), 9, s_Pt2));
  EXPECT_TRUE(s_Dec.Update(s_Ct2.data() + 9, s_Ct2.size() - 9, s_Pt2));
  ASSERT_TRUE(s_Dec.Final(s_Pt2));
  EXPECT_EQ(s_Pt2, s_Expected);
}

// @brief @c AesXtsStream: a single whole-buffer Update() matches the one-shot
//        functions exactly. Chunked Update() calls treat each chunk as an
//        independent sector (OpenSSL restarts the tweak from the IV per
//        call), so each chunk round-trips individually against the one-shot
//        API instead. The key buffer is double width (two 128-bit sub-keys)
//        with the sub-key length passed, mirroring the one-shot XTS
//        convention.
TEST(Crypto, AesXtsStream_RoundTrip) {
  unsigned char s_Key[0x20]{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  unsigned char s_Iv[0x10]{0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const unsigned char s_Plaintext[0x30]{0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const std::vector<unsigned char> s_Expected{s_Plaintext, s_Plaintext + sizeof(s_Plaintext)};

  // Whole buffer in a single Update: identical to the one-shot result, and
  // the one-shot decrypt recovers the plaintext
  AesXtsStream s_Enc(s_Key, c_Aes128KeySizeBytes_, s_Iv, true, 0);
  ASSERT_TRUE(s_Enc.IsValid());
  std::vector<unsigned char> s_Ct;
  EXPECT_TRUE(s_Enc.Update(s_Plaintext, sizeof(s_Plaintext), s_Ct));
  ASSERT_TRUE(s_Enc.Final(s_Ct));
  std::vector<unsigned char> s_Ct2;
  ASSERT_EQ(sizeof(s_Plaintext), AesEncryptXts(s_Key, c_Aes128KeySizeBytes_, s_Iv, s_Plaintext, sizeof(s_Plaintext), s_Ct2, 0));
  EXPECT_EQ(s_Ct, s_Ct2);
  std::vector<unsigned char> s_Pt;
  ASSERT_EQ(sizeof(s_Plaintext), AesDecryptXts(s_Key, c_Aes128KeySizeBytes_, s_Iv, s_Ct.data(), s_Ct.size(), s_Pt, 0));
  EXPECT_EQ(s_Pt, s_Expected);

  // One-shot encrypt, then stream-decrypt in a single Update
  AesXtsStream s_Dec(s_Key, c_Aes128KeySizeBytes_, s_Iv, false, 0);
  ASSERT_TRUE(s_Dec.IsValid());
  std::vector<unsigned char> s_Pt2;
  EXPECT_TRUE(s_Dec.Update(s_Ct2.data(), s_Ct2.size(), s_Pt2));
  ASSERT_TRUE(s_Dec.Final(s_Pt2));
  EXPECT_EQ(s_Pt2, s_Expected);

  // Chunked Updates: each chunk is an independent sector with the same tweak,
  // so each chunk one-shot-decrypts back to its own plaintext block
  AesXtsStream s_EncChunks(s_Key, c_Aes128KeySizeBytes_, s_Iv, true, 0);
  ASSERT_TRUE(s_EncChunks.IsValid());
  std::vector<unsigned char> s_CtChunks;
  EXPECT_TRUE(s_EncChunks.Update(s_Plaintext, 16, s_CtChunks));
  EXPECT_TRUE(s_EncChunks.Update(s_Plaintext + 16, 16, s_CtChunks));
  EXPECT_TRUE(s_EncChunks.Update(s_Plaintext + 32, sizeof(s_Plaintext) - 32, s_CtChunks));
  ASSERT_TRUE(s_EncChunks.Final(s_CtChunks));
  ASSERT_EQ(s_CtChunks.size(), sizeof(s_Plaintext));
  for (size_t i{0}; i < sizeof(s_Plaintext); i += 16) {
    std::vector<unsigned char> s_ChunkPt;
    ASSERT_EQ(size_t{16}, AesDecryptXts(s_Key, c_Aes128KeySizeBytes_, s_Iv, s_CtChunks.data() + i, 16, s_ChunkPt, 0));
    EXPECT_EQ(0, std::memcmp(s_ChunkPt.data(), s_Plaintext + i, 16));
  }
}

// @brief @c AesCbcCtsStream: streamed encryption/decryption in arbitrary chunk
//        splits must produce byte-identical results to the one-shot @c
//        AesEncryptCbcCts/@c AesDecryptCbcCts for both directions. Sizes
//        17-31 pin the "exactly one full block" quirk (tail keystream derived
//        from the original IV), and the split {whole} covers a single Update.
TEST(Crypto, AesCbcCtsStream_MatchesOneShot) {
  const unsigned char s_Key[c_Aes128KeySizeBytes_]{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const unsigned char s_Iv[0x10]{0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};                   // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const size_t s_Sizes[]{1, 15, 16, 17, 24, 31, 32, 33, 47, 48, 63, 64, 100, 1024};
  const size_t s_Chunks[]{1, 7, 16, 31, 0}; // 0 = whole buffer in a single Update

  std::vector<unsigned char> s_Plaintext(1024);
  for (size_t i{0}; i < s_Plaintext.size(); i++) {
    s_Plaintext[i] = static_cast<unsigned char>(i * 0x31 + 0x07);
  }

  for (const size_t l_Size : s_Sizes) {
    std::vector<unsigned char> s_CtOneShot;
    ASSERT_EQ(l_Size, AesEncryptCbcCts(s_Key, sizeof(s_Key), s_Iv, s_Plaintext.data(), l_Size, s_CtOneShot));
    std::vector<unsigned char> s_PtOneShot;
    ASSERT_EQ(l_Size, AesDecryptCbcCts(s_Key, sizeof(s_Key), s_Iv, s_CtOneShot.data(), l_Size, s_PtOneShot));
    ASSERT_EQ(0, std::memcmp(s_PtOneShot.data(), s_Plaintext.data(), l_Size));

    for (const size_t l_Chunk : s_Chunks) {
      const size_t s_Step{l_Chunk == 0 ? l_Size : l_Chunk};

      // Streamed encryption must equal the one-shot ciphertext
      AesCbcCtsStream s_Enc(s_Key, sizeof(s_Key), s_Iv, true);
      ASSERT_TRUE(s_Enc.IsValid());
      std::vector<unsigned char> s_Ct;
      for (size_t i{0}; i < l_Size; i += s_Step) {
        const size_t s_N{(l_Size - i < s_Step) ? l_Size - i : s_Step};
        ASSERT_TRUE(s_Enc.Update(s_Plaintext.data() + i, s_N, s_Ct));
      }
      ASSERT_TRUE(s_Enc.Final(s_Ct));
      EXPECT_EQ(s_Ct, s_CtOneShot);

      // Streamed decryption must recover the plaintext
      AesCbcCtsStream s_Dec(s_Key, sizeof(s_Key), s_Iv, false);
      ASSERT_TRUE(s_Dec.IsValid());
      std::vector<unsigned char> s_Pt;
      for (size_t i{0}; i < l_Size; i += s_Step) {
        const size_t s_N{(l_Size - i < s_Step) ? l_Size - i : s_Step};
        ASSERT_TRUE(s_Dec.Update(s_CtOneShot.data() + i, s_N, s_Pt));
      }
      ASSERT_TRUE(s_Dec.Final(s_Pt));
      ASSERT_EQ(s_Pt.size(), l_Size);
      EXPECT_EQ(0, std::memcmp(s_Pt.data(), s_Plaintext.data(), l_Size));

      // Final() consumes the context
      EXPECT_FALSE(s_Enc.IsValid());
      EXPECT_FALSE(s_Enc.Update(s_Plaintext.data(), 1, s_Ct));
      EXPECT_FALSE(s_Enc.Final(s_Ct));
      EXPECT_FALSE(s_Dec.IsValid());
      EXPECT_FALSE(s_Dec.Update(s_CtOneShot.data(), 1, s_Pt));
      EXPECT_FALSE(s_Dec.Final(s_Pt));
    }
  }
}

// @brief @c Sha256Stream fed in three chunks must match the one-shot @c
//        Sha256 of the concatenation, and Final() must consume the context.
TEST(Crypto, Sha256Stream_MatchesOneShot) {
  const unsigned char s_Data[]{"The quick brown fox jumps over the lazy dog"};
  const size_t s_Len{sizeof(s_Data) - 1};

  Sha256Stream s_Stream;
  ASSERT_TRUE(s_Stream.IsValid());
  EXPECT_TRUE(s_Stream.Update(s_Data, 10));
  // A zero-length chunk is a no-op
  EXPECT_TRUE(s_Stream.Update(s_Data, 0));
  EXPECT_TRUE(s_Stream.Update(s_Data + 10, 20));
  EXPECT_TRUE(s_Stream.Update(s_Data + 30, s_Len - 30));
  // NULL data is rejected
  EXPECT_FALSE(s_Stream.Update(nullptr, 1));

  std::vector<unsigned char> s_Streamed;
  ASSERT_TRUE(s_Stream.Final(s_Streamed));
  EXPECT_EQ(s_Streamed, ComputeSha256(s_Data, s_Len));

  // The context is consumed: IsValid(), a second Final(), and Update() all fail
  EXPECT_FALSE(s_Stream.IsValid());
  EXPECT_FALSE(s_Stream.Final(s_Streamed));
  EXPECT_FALSE(s_Stream.Update(s_Data, 1));
}

// @brief @c HmacSha1Stream fed in chunks must match one-shot @c HmacSha1.
TEST(Crypto, HmacSha1Stream_MatchesOneShot) {
  const unsigned char s_Key[]{"stream key"};
  const unsigned char s_Data[]{"The quick brown fox jumps over the lazy dog"};
  const size_t s_Len{sizeof(s_Data) - 1};

  HmacSha1Stream s_Stream(s_Key, static_cast<int32_t>(sizeof(s_Key) - 1));
  ASSERT_TRUE(s_Stream.IsValid());
  EXPECT_TRUE(s_Stream.Update(s_Data, 7));
  EXPECT_TRUE(s_Stream.Update(s_Data + 7, 19));
  EXPECT_TRUE(s_Stream.Update(s_Data + 26, s_Len - 26));

  std::vector<unsigned char> s_Streamed;
  ASSERT_TRUE(s_Stream.Final(s_Streamed));
  EXPECT_EQ(s_Streamed, ComputeHmac1(s_Key, static_cast<int32_t>(sizeof(s_Key) - 1), s_Data, s_Len));

  EXPECT_FALSE(s_Stream.IsValid());
  EXPECT_FALSE(s_Stream.Final(s_Streamed));
  EXPECT_FALSE(s_Stream.Update(s_Data, 1));
}

// @brief @c HmacSha256Stream fed in chunks must match one-shot @c HmacSha256.
TEST(Crypto, HmacSha256Stream_MatchesOneShot) {
  const unsigned char s_Key[]{"stream key"};
  const unsigned char s_Data[]{"The quick brown fox jumps over the lazy dog"};
  const size_t s_Len{sizeof(s_Data) - 1};

  HmacSha256Stream s_Stream(s_Key, static_cast<int32_t>(sizeof(s_Key) - 1));
  ASSERT_TRUE(s_Stream.IsValid());
  EXPECT_TRUE(s_Stream.Update(s_Data, 1));
  EXPECT_TRUE(s_Stream.Update(s_Data + 1, 41));
  EXPECT_TRUE(s_Stream.Update(s_Data + 42, s_Len - 42));

  std::vector<unsigned char> s_Streamed;
  ASSERT_TRUE(s_Stream.Final(s_Streamed));
  EXPECT_EQ(s_Streamed, ComputeHmac256(s_Key, static_cast<int32_t>(sizeof(s_Key) - 1), s_Data, s_Len));

  EXPECT_FALSE(s_Stream.IsValid());
  EXPECT_FALSE(s_Stream.Final(s_Streamed));
  EXPECT_FALSE(s_Stream.Update(s_Data, 1));
}

// @brief @c CmacStream fed in chunks must match one-shot @c Cmac.
TEST(Crypto, CmacStream_MatchesOneShot) {
  const unsigned char s_Key[0x10]{0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const unsigned char s_Data[]{"The quick brown fox jumps over the lazy dog"};
  const size_t s_Len{sizeof(s_Data) - 1};

  CmacStream s_Stream(s_Key, static_cast<int32_t>(sizeof(s_Key)));
  ASSERT_TRUE(s_Stream.IsValid());
  EXPECT_TRUE(s_Stream.Update(s_Data, 16));
  EXPECT_TRUE(s_Stream.Update(s_Data + 16, 3));
  EXPECT_TRUE(s_Stream.Update(s_Data + 19, s_Len - 19));

  std::vector<unsigned char> s_Streamed;
  ASSERT_TRUE(s_Stream.Final(s_Streamed));
  EXPECT_EQ(s_Streamed, ComputeCmac(s_Key, static_cast<int32_t>(sizeof(s_Key)), s_Data, s_Len));

  EXPECT_FALSE(s_Stream.IsValid());
  EXPECT_FALSE(s_Stream.Final(s_Streamed));
  EXPECT_FALSE(s_Stream.Update(s_Data, 1));
}

// ============================================================================
// Streaming APIs - invalid arguments and construction failures
// ============================================================================

// @brief Invalid constructor arguments must produce an unusable stream whose
//        Update()/Final() fail gracefully.
TEST(Crypto, Stream_InvalidArgs) {
  const unsigned char s_Key[0x10]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const unsigned char s_Iv[0x10]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const unsigned char s_Data[0x20]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  std::vector<unsigned char> s_Out;

  // NULL key/zero key length for the MAC streams
  HmacSha1Stream s_Hmac1Null(nullptr, 4);
  EXPECT_FALSE(s_Hmac1Null.IsValid());
  EXPECT_FALSE(s_Hmac1Null.Update(s_Data, 1));
  EXPECT_FALSE(s_Hmac1Null.Final(s_Out));
  HmacSha256Stream s_Hmac256Zero(s_Key, 0);
  EXPECT_FALSE(s_Hmac256Zero.IsValid());
  EXPECT_FALSE(s_Hmac256Zero.Update(s_Data, 1));
  EXPECT_FALSE(s_Hmac256Zero.Final(s_Out));
  // Unsupported CMAC key length
  CmacStream s_CmacBad(s_Key, 3);
  EXPECT_FALSE(s_CmacBad.IsValid());
  EXPECT_FALSE(s_CmacBad.Update(s_Data, 1));
  EXPECT_FALSE(s_CmacBad.Final(s_Out));

  // Bad key length, NULL IV, and invalid padding for the cipher streams
  AesEcbStream s_EcbBadKey(s_Key, 3, nullptr, true, 0);
  EXPECT_FALSE(s_EcbBadKey.IsValid());
  AesCbcStream s_CbcBadKey(s_Key, 3, s_Iv, true, 0);
  EXPECT_FALSE(s_CbcBadKey.IsValid());
  EXPECT_FALSE(s_CbcBadKey.Update(s_Data, sizeof(s_Data), s_Out));
  EXPECT_FALSE(s_CbcBadKey.Final(s_Out));
  AesCbcStream s_CbcNullIv(s_Key, sizeof(s_Key), nullptr, true, 0);
  EXPECT_FALSE(s_CbcNullIv.IsValid());
  AesCbcStream s_CbcBadPadding(s_Key, sizeof(s_Key), s_Iv, true, 42);
  EXPECT_FALSE(s_CbcBadPadding.IsValid());
  // XTS has no 192-bit variant
  AesXtsStream s_XtsBadKey(s_Key, c_Aes192KeySizeBytes_, s_Iv, true, 0);
  EXPECT_FALSE(s_XtsBadKey.IsValid());
  AesXtsStream s_XtsNullIv(s_Key, c_Aes128KeySizeBytes_, nullptr, true, 0);
  EXPECT_FALSE(s_XtsNullIv.IsValid());

  // NULL key, zero/unsupported key length, and NULL IV for CBC-CTS
  AesCbcCtsStream s_CtsNullKey(nullptr, sizeof(s_Key), s_Iv, true);
  EXPECT_FALSE(s_CtsNullKey.IsValid());
  AesCbcCtsStream s_CtsZeroKey(s_Key, 0, s_Iv, true);
  EXPECT_FALSE(s_CtsZeroKey.IsValid());
  AesCbcCtsStream s_CtsBadKey(s_Key, 3, s_Iv, true);
  EXPECT_FALSE(s_CtsBadKey.IsValid());
  EXPECT_FALSE(s_CtsBadKey.Update(s_Data, sizeof(s_Data), s_Out));
  EXPECT_FALSE(s_CtsBadKey.Final(s_Out));
  AesCbcCtsStream s_CtsNullIv(s_Key, sizeof(s_Key), nullptr, true);
  EXPECT_FALSE(s_CtsNullIv.IsValid());

  // Overlapping input/output buffers are rejected by cipher Update
  AesCbcStream s_Cbc(s_Key, sizeof(s_Key), s_Iv, true, 0);
  ASSERT_TRUE(s_Cbc.IsValid());
  std::vector<unsigned char> s_Buf(64);
  const unsigned char *s_In{s_Buf.data() + 5};
  EXPECT_FALSE(s_Cbc.Update(s_In, 4, s_Buf));

  // NULL data and overlap are rejected, a zero-length chunk is a no-op
  AesCbcCtsStream s_Cts(s_Key, sizeof(s_Key), s_Iv, false);
  ASSERT_TRUE(s_Cts.IsValid());
  EXPECT_FALSE(s_Cts.Update(nullptr, 1, s_Out));
  EXPECT_FALSE(s_Cts.Update(s_In, 4, s_Buf));
  EXPECT_TRUE(s_Cts.Update(s_Data, 0, s_Out));
}

// @brief OpenSSL allocation failures injected via the mock must produce an
//        unusable stream. The NiceMock defaults every unstubbed call to
//        nullptr/0, so each constructor hits its failure path.
TEST(Crypto, Stream_AllocFailures) {
  const unsigned char s_Key[0x10]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant
  const unsigned char s_Iv[0x10]{0}; // Flawfinder: ignore - Fixed-size test/crypto buffer, length is a compile-time constant

  testing::NiceMock<MockOpenSsl> s_Mock;
  SetOpenSsl(&s_Mock);

  // EVP_CIPHER_CTX_new fails
  AesEcbStream s_Ecb(s_Key, sizeof(s_Key), nullptr, true, 0);
  EXPECT_FALSE(s_Ecb.IsValid());
  AesCbcStream s_Cbc(s_Key, sizeof(s_Key), s_Iv, true, 0);
  EXPECT_FALSE(s_Cbc.IsValid());
  AesXtsStream s_Xts(s_Key, c_Aes128KeySizeBytes_, s_Iv, true, 0);
  EXPECT_FALSE(s_Xts.IsValid());
  AesCbcCtsStream s_Cts(s_Key, sizeof(s_Key), s_Iv, true);
  EXPECT_FALSE(s_Cts.IsValid());
  // EVP_MD_CTX_new fails
  Sha256Stream s_Sha;
  EXPECT_FALSE(s_Sha.IsValid());
  // EVP_MAC_fetch fails
  HmacSha256Stream s_Hmac(s_Key, sizeof(s_Key));
  EXPECT_FALSE(s_Hmac.IsValid());
  CmacStream s_Cmac(s_Key, sizeof(s_Key));
  EXPECT_FALSE(s_Cmac.IsValid());

  SetOpenSsl(nullptr);
}

TEST(Crypto, AlignmentBoundaries) {
  EXPECT_EQ(0, AlignUp(0));
  EXPECT_EQ(0, AlignDown(15));
  EXPECT_EQ(16, AlignUp(16));
  EXPECT_EQ(16, AlignDown(17));
  EXPECT_EQ(32, AlignUp(17, 32));
  EXPECT_EQ(0, AlignUp(16, 0));
  EXPECT_EQ(0, AlignDown(16, 3));
  EXPECT_EQ(0, AlignUp(std::numeric_limits<int>::max()));
  EXPECT_EQ(0u, AlignUp(std::numeric_limits<size_t>::max()));
}

TEST(Crypto, AesKnownAnswers) {
  const std::vector<unsigned char> s_Zero(16);
  std::vector<unsigned char> s_Out;
  ASSERT_EQ(16u, AesEncryptEcb(s_Zero.data(), 16, s_Zero.data(), 16, s_Out));
  EXPECT_EQ("66e94bd4ef8a2c3b884cfa59ca342b2e", ToHex(s_Out));

  // OpenSSL enc -aes-128-cbc with a zero key, IV and one zero block.
  ASSERT_EQ(32u, AesEncryptCbc(s_Zero.data(), 16, s_Zero.data(), s_Zero.data(), 16, s_Out, 1));
  EXPECT_EQ("66e94bd4ef8a2c3b884cfa59ca342b2e9434dec2d00fdac765f00c0c11628cd1", ToHex(s_Out));
}

TEST(Crypto, AesPaddingBoundaries) {
  for (size_t l_KeyLen : {16u, 24u, 32u}) {
    const std::vector<unsigned char> s_Key(l_KeyLen, 0x53);
    const std::vector<unsigned char> s_Iv(16, 0x12);
    for (size_t l_Len : {1u, 15u, 16u, 17u, 31u, 32u, 33u}) {
      const std::vector<unsigned char> s_Input(l_Len, 0x37);
      const size_t s_Padded{(l_Len / 16 + 1) * 16};
      std::vector<unsigned char> s_Ct;
      std::vector<unsigned char> s_Pt;
      ASSERT_EQ(s_Padded, AesEncryptEcb(s_Key.data(), l_KeyLen, s_Input.data(), l_Len, s_Ct, 1));
      ASSERT_EQ(l_Len, AesDecryptEcb(s_Key.data(), l_KeyLen, s_Ct.data(), s_Ct.size(), s_Pt, 1));
      EXPECT_EQ(s_Input, s_Pt);
      ASSERT_EQ(s_Padded, AesEncryptCbc(s_Key.data(), l_KeyLen, s_Iv.data(), s_Input.data(), l_Len, s_Ct, 1));
      ASSERT_EQ(l_Len, AesDecryptCbc(s_Key.data(), l_KeyLen, s_Iv.data(), s_Ct.data(), s_Ct.size(), s_Pt, 1));
      EXPECT_EQ(s_Input, s_Pt);
    }
  }
}

TEST(Crypto, AesRejectsIncompleteBlocksAndBadPadding) {
  const std::vector<unsigned char> s_Zero(16);
  std::vector<unsigned char> s_Out{1};
  EXPECT_EQ(0u, AesEncryptCbc(s_Zero.data(), 16, s_Zero.data(), s_Zero.data(), 15, s_Out));
  EXPECT_TRUE(s_Out.empty());
  std::vector<unsigned char> s_Ct;
  ASSERT_EQ(16u, AesEncryptEcb(s_Zero.data(), 16, s_Zero.data(), 16, s_Ct));
  // A zero last byte can never be a PKCS#7 padding length.
  EXPECT_EQ(0u, AesDecryptEcb(s_Zero.data(), 16, s_Ct.data(), 16, s_Out, 1));
  EXPECT_TRUE(s_Out.empty());
  AesCbcStream s_Stream{s_Zero.data(), 16, s_Zero.data(), false, 1};
  s_Out.push_back(42);
  ASSERT_TRUE(s_Stream.Update(s_Ct.data(), 16, s_Out));
  EXPECT_FALSE(s_Stream.Final(s_Out));
  EXPECT_FALSE(s_Stream.IsValid());
  EXPECT_EQ(std::vector<unsigned char>{42}, s_Out);
}

TEST(Crypto, AesCbcCtsTailAtEverySplit) {
  // For zero data the successive CBC blocks are E(0), E(E(0)), ...
  // The single-block exception reuses E(0) for the partial block.
  const std::vector<unsigned char> s_Zero(48);
  for (size_t l_Len : {7u, 23u, 39u, 48u}) {
    std::vector<unsigned char> s_Ct;
    ASSERT_EQ(l_Len, AesEncryptCbcCts(s_Zero.data(), 16, s_Zero.data(), s_Zero.data(), l_Len, s_Ct));
    const std::string s_Expected{l_Len == 23 ? "66e94bd4ef8a2c3b884cfa59ca342b2e66e94bd4ef8a2c" : "66e94bd4ef8a2c3b884cfa59ca342b2ef795bd4a52e29ed713d313fa20e98dbca10cf66d0fddf3405370b4bf8df5bfb3"};
    ASSERT_EQ(s_Expected.substr(0, 2 * l_Len), ToHex(s_Ct));
    for (size_t l_Split{0}; l_Split <= l_Len; ++l_Split) {
      AesCbcCtsStream s_Enc{s_Zero.data(), 16, s_Zero.data(), true};
      AesCbcCtsStream s_Dec{s_Zero.data(), 16, s_Zero.data(), false};
      std::vector<unsigned char> s_Out;
      ASSERT_TRUE(s_Enc.Update(s_Zero.data(), l_Split, s_Out));
      ASSERT_TRUE(s_Enc.Update(s_Zero.data() + l_Split, l_Len - l_Split, s_Out));
      ASSERT_TRUE(s_Enc.Final(s_Out));
      EXPECT_EQ(s_Ct, s_Out);
      s_Out.clear();
      ASSERT_TRUE(s_Dec.Update(s_Ct.data(), l_Split, s_Out));
      ASSERT_TRUE(s_Dec.Update(s_Ct.data() + l_Split, l_Len - l_Split, s_Out));
      ASSERT_TRUE(s_Dec.Final(s_Out));
      EXPECT_EQ(std::vector<unsigned char>(l_Len), s_Out);
    }
  }
}

TEST(Crypto, XtsDataUnitLengths) {
  std::vector<unsigned char> s_Key(32);
  s_Key[16] = 1;
  const std::vector<unsigned char> s_Data(31, 0x36);
  std::vector<unsigned char> s_Ct{42};
  EXPECT_EQ(0u, AesEncryptXts(s_Key.data(), 16, s_Data.data(), s_Data.data(), 15, s_Ct));
  EXPECT_TRUE(s_Ct.empty());
  ASSERT_EQ(31u, AesEncryptXts(s_Key.data(), 16, s_Data.data(), s_Data.data(), 31, s_Ct));
  std::vector<unsigned char> s_Pt;
  ASSERT_EQ(31u, AesDecryptXts(s_Key.data(), 16, s_Data.data(), s_Ct.data(), 31, s_Pt));
  EXPECT_EQ(s_Data, s_Pt);
}

TEST(Crypto, OneShotConsumesKeyAndIvBeforeOutputResize) {
  const std::vector<unsigned char> s_Data(32, 0x35);
  std::vector<unsigned char> s_Out{s_Data};
  std::vector<unsigned char> s_Expected;
  ASSERT_EQ(48u, AesEncryptCbc(s_Data.data(), 16, s_Data.data() + 16, s_Data.data(), 32, s_Expected, 1));
  ASSERT_EQ(48u, AesEncryptCbc(s_Out.data(), 16, s_Out.data() + 16, s_Data.data(), 32, s_Out, 1));
  EXPECT_EQ(s_Expected, s_Out);
  s_Out = s_Data;
  ASSERT_TRUE(HmacSha256(s_Data.data(), 32, s_Data.data(), 32, s_Expected));
  ASSERT_TRUE(HmacSha256(s_Out.data(), 32, s_Data.data(), 32, s_Out));
  EXPECT_EQ(s_Expected, s_Out);
}

TEST(Crypto, OversizedLengthsRejectedBeforeAccess) {
  const size_t s_Large{static_cast<size_t>(std::numeric_limits<int>::max()) + 1};
  const std::vector<unsigned char> s_Data(16);
  const auto *s_In{s_Data.data()};
  std::vector<unsigned char> s_Out;
  EXPECT_FALSE(RsaPkcs1V15Verify(s_In, s_Large, s_In, 1, s_In, 1, s_In, 1));
  EXPECT_FALSE(RsaPkcs1V15Sign(s_In, 1, s_In, 1, s_In, s_Large, s_In, 1, s_Out, 1));
  EXPECT_FALSE(RsaPublicEncrypt(s_In, 1, s_In, s_Large, s_In, 1, s_Out, 1));
  EXPECT_FALSE(RsaPrivateDecrypt(s_In, 1, s_In, 1, s_In, s_Large, s_In, 1, s_Out, 1));
  EXPECT_EQ(0u, AesEncryptEcb(s_In, 16, s_In, s_Large, s_Out, 1));
  EXPECT_EQ(0u, AesDecryptCbcCts(s_In, 16, s_In, s_In, s_Large, s_Out));
  EXPECT_FALSE(RandomBytes(s_Large, s_Out));
  EXPECT_TRUE(s_Out.empty());
}

TEST(Crypto, EmptyStreamKnownAnswers) {
  std::vector<unsigned char> s_Out;
  const std::vector<unsigned char> s_Zero(16);
  Sha256Stream s_Sha;
  ASSERT_TRUE(s_Sha.Final(s_Out));
  EXPECT_EQ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", ToHex(s_Out));
  CmacStream s_Cmac{s_Zero.data(), 16};
  ASSERT_TRUE(s_Cmac.Final(s_Out));
  EXPECT_EQ("4387c14b46ef7e176dceefa862d72ff9", ToHex(s_Out));
}

TEST(Crypto, StreamBackendFailuresInvalidateContexts) {
  const std::vector<unsigned char> s_Data(16);
  AesEcbStream s_Ecb{s_Data.data(), 16, nullptr, true, 0};
  Sha256Stream s_Sha;
  CmacStream s_Cmac{s_Data.data(), 16};
  ASSERT_TRUE(s_Ecb.IsValid());
  ASSERT_TRUE(s_Sha.IsValid());
  ASSERT_TRUE(s_Cmac.IsValid());
  testing::NiceMock<MockOpenSsl> s_Mock;
  EXPECT_CALL(s_Mock, EvpEncryptUpdate(testing::_, testing::_, testing::_, testing::_, testing::_)).WillOnce(testing::Return(0));
  EXPECT_CALL(s_Mock, EvpDigestUpdate(testing::_, testing::_, testing::_)).WillOnce(testing::Return(0));
  EXPECT_CALL(s_Mock, EvpMacUpdate(testing::_, testing::_, testing::_)).WillOnce(testing::Return(0));
  EXPECT_CALL(s_Mock, RandBytes(testing::_, 16)).WillOnce(testing::Return(0));
  std::vector<unsigned char> s_Out{42};
  SetOpenSsl(&s_Mock);
  EXPECT_FALSE(s_Ecb.Update(s_Data.data(), 16, s_Out));
  EXPECT_EQ(std::vector<unsigned char>{42}, s_Out);
  EXPECT_FALSE(s_Sha.Update(s_Data.data(), 16));
  EXPECT_FALSE(s_Cmac.Update(s_Data.data(), 16));
  EXPECT_FALSE(RandomBytes(16, s_Out));
  SetOpenSsl(nullptr);
  EXPECT_TRUE(s_Out.empty());
  EXPECT_FALSE(s_Ecb.IsValid());
  EXPECT_FALSE(s_Sha.IsValid());
  EXPECT_FALSE(s_Cmac.IsValid());
}

TEST(Crypto, InvalidBackendOutputLengths) {
  const std::vector<unsigned char> s_Data(16);
  AesCbcStream s_Cbc{s_Data.data(), 16, s_Data.data(), true, 1};
  Sha256Stream s_Sha;
  HmacSha256Stream s_Mac{s_Data.data(), 16};
  testing::NiceMock<MockOpenSsl> s_Mock;
  EXPECT_CALL(s_Mock, EvpEncryptFinalEx(testing::_, testing::_, testing::_)).WillOnce([](EVP_CIPHER_CTX *, unsigned char *, int *p_Len) {*p_Len=-1;return 1; });
  EXPECT_CALL(s_Mock, EvpDigestFinalEx(testing::_, testing::_, testing::_)).WillOnce([](EVP_MD_CTX *, unsigned char *, unsigned int *p_Len) {*p_Len=31;return 1; });
  EXPECT_CALL(s_Mock, EvpMacFinal(testing::_, testing::_, testing::_, testing::_)).WillOnce([](EVP_MAC_CTX *, unsigned char *, size_t *p_Len, size_t) {*p_Len=33;return 1; });
  std::vector<unsigned char> s_Out{42};
  SetOpenSsl(&s_Mock);
  EXPECT_FALSE(s_Cbc.Final(s_Out));
  EXPECT_EQ(std::vector<unsigned char>{42}, s_Out);
  EXPECT_FALSE(s_Sha.Final(s_Out));
  EXPECT_TRUE(s_Out.empty());
  EXPECT_FALSE(s_Mac.Final(s_Out));
  SetOpenSsl(nullptr);
  EXPECT_TRUE(s_Out.empty());
}
