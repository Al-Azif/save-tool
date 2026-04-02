/*
 * File: crypto.h
 *
 * Summary:
 *     Unified cryptographic API built on OpenSSL 3.x EVP primitives.
 *
 * Description:
 *     Exposes the project's cryptographic surface: RSA PKCS#1 v1.5 signature
 *     verification and raw public-key encryption, AES in ECB/CBC/XTS/CBC-CTS
 *     modes, SHA-256 digest, HMAC (SHA-1 and SHA-256), and AES-CMAC. All calls
 *     go through an abstract OpenSslApi interface for testability.
 *
 * Responsibilities:
 *     - RSA signature verification and encryption
 *     - AES symmetric encryption/decryption
 *     - SHA-256 digest computation
 *     - HMAC and CMAC computation
 *     - OpenSslApi abstraction for unit testing
 *
 * Notes:
 *     Uses OpenSSL 3.x EVP API exclusively. Output is written to caller-
 *     supplied vectors. All symmetric cipher functions return bytes written on
 *     success or 0 on failure.
 */

#ifndef CRYPTO_H_
#define CRYPTO_H_

#include <cstddef> // size_t
#include <cstdint> // int32_t
#include <vector>  // std::vector

#include <openssl/rsa.h> // RSA_NO_PADDING

// ============================================================================
// OpenSSL API abstraction for Google Mock
// ============================================================================
//
// We expose a thin virtual interface that encapsulates every OpenSSL call the
// crypto layer uses. Production code instantiates a "real" object whose
// methods simply forward to the corresponding OpenSSL symbols. Unit tests can
// install a `MockOpenSsl` implementation (see `crypto_test.cc` below) that
// uses Google Mock to simulate failures and verify call patterns. This keeps
// the production code clean and avoids large blocks of pointer declarations.
//
// Callers invoke `GetOpenSsl()->Foo(...)`.

#include <openssl/evp.h>         // EVP_CIPHER_CTX_new/free, EVP_EncryptInit_ex, EVP_DecryptFinal_ex, EVP_DigestInit_ex, EVP_PKEY_new, EVP_MAC_fetch, EVP_DigestVerifyInit, etc.
#include <openssl/param_build.h> // OSSL_PARAM_BLD_new, OSSL_PARAM_BLD_push_BN, OSSL_PARAM_BLD_to_param
#include <openssl/types.h>       // BIGNUM, ENGINE, EVP_CIPHER_CTX, EVP_MAC, EVP_MAC_CTX, EVP_MD, EVP_MD_CTX, EVP_PKEY, EVP_PKEY_CTX, OSSL_LIB_CTX, OSSL_PARAM, OSSL_PARAM_BLD

// Abstract interface for the subset of OpenSSL the project exercises.
class OpenSslApi {
public:
  virtual ~OpenSslApi() = default;

  // Object allocation
  virtual BIGNUM *BnBin2bn(const unsigned char *s, int len, BIGNUM *ret) = 0;
  virtual EVP_MD_CTX *EvpMdCtxNew() = 0;
  virtual EVP_PKEY *EvpPkeyNew() = 0;
  virtual BIGNUM *BnNew() = 0;
  virtual OSSL_PARAM_BLD *OsslParamBldNew() = 0;
  virtual EVP_PKEY_CTX *EvpPkeyCtxNewFromName(OSSL_LIB_CTX *ctx, const char *name, const char *propq) = 0;
  virtual EVP_PKEY_CTX *EvpPkeyCtxNew(EVP_PKEY *pkey, ENGINE *e) = 0;
  virtual EVP_CIPHER_CTX *EvpCipherCtxNew() = 0;
  virtual EVP_MAC *EvpMacFetch(OSSL_LIB_CTX *ctx, const char *name, const char *propq) = 0;

  // Key construction
  virtual int OsslParamBldPushBn(OSSL_PARAM_BLD *, const char *, const BIGNUM *) = 0;
  virtual OSSL_PARAM *OsslParamBldToParam(OSSL_PARAM_BLD *) = 0;
  virtual int EvpPkeyFromdataInit(EVP_PKEY_CTX *) = 0;
  virtual int EvpPkeyFromdata(EVP_PKEY_CTX *, EVP_PKEY **, int, OSSL_PARAM *) = 0;

  // Digests
  virtual int EvpDigestInitEx(EVP_MD_CTX *, const EVP_MD *, ENGINE *) = 0;
  virtual int EvpDigestUpdate(EVP_MD_CTX *, const void *, size_t) = 0;
  virtual int EvpDigestFinalEx(EVP_MD_CTX *, unsigned char *, unsigned int *) = 0;

  // Symmetric cipher
  virtual int EvpCipherCtxSetPadding(EVP_CIPHER_CTX *, int) = 0;
  virtual int EvpEncryptInitEx(EVP_CIPHER_CTX *, const EVP_CIPHER *, ENGINE *, const unsigned char *, const unsigned char *) = 0;
  virtual int EvpEncryptUpdate(EVP_CIPHER_CTX *, unsigned char *, int *, const unsigned char *, int) = 0;
  virtual int EvpEncryptFinalEx(EVP_CIPHER_CTX *, unsigned char *, int *) = 0;
  virtual int EvpDecryptInitEx(EVP_CIPHER_CTX *, const EVP_CIPHER *, ENGINE *, const unsigned char *, const unsigned char *) = 0;
  virtual int EvpDecryptUpdate(EVP_CIPHER_CTX *, unsigned char *, int *, const unsigned char *, int) = 0;
  virtual int EvpDecryptFinalEx(EVP_CIPHER_CTX *, unsigned char *, int *) = 0;

  // Signature verification
  virtual int EvpDigestVerifyInit(EVP_MD_CTX *, EVP_PKEY_CTX **, const EVP_MD *, ENGINE *, EVP_PKEY *) = 0;
  virtual int EvpDigestVerifyUpdate(EVP_MD_CTX *, const void *, size_t) = 0;
  virtual int EvpDigestVerifyFinal(EVP_MD_CTX *, const unsigned char *, size_t) = 0;

  // MAC
  virtual EVP_MAC_CTX *EvpMacCtxNew(EVP_MAC *mac) = 0;
  virtual int EvpMacInit(EVP_MAC_CTX *, const unsigned char *, size_t, const OSSL_PARAM *) = 0;
  virtual int EvpMacUpdate(EVP_MAC_CTX *, const unsigned char *, size_t) = 0;
  virtual int EvpMacFinal(EVP_MAC_CTX *, unsigned char *, size_t *, size_t) = 0;
};

// ============================================================================
// Concrete production implementation that forwards to real OpenSSL symbols.
// Defined in `crypto.cc` but declared here so tests can instantiate it.
// ============================================================================
class RealOpenSsl : public OpenSslApi {
public:
  BIGNUM *BnBin2bn(const unsigned char *s, int len, BIGNUM *ret) override {
    return ::BN_bin2bn(s, len, ret);
  }
  EVP_MD_CTX *EvpMdCtxNew() override {
    return ::EVP_MD_CTX_new();
  }
  EVP_PKEY *EvpPkeyNew() override {
    return ::EVP_PKEY_new();
  }
  BIGNUM *BnNew() override {
    return ::BN_new();
  }
  OSSL_PARAM_BLD *OsslParamBldNew() override {
    return ::OSSL_PARAM_BLD_new();
  }
  EVP_PKEY_CTX *EvpPkeyCtxNewFromName(OSSL_LIB_CTX *ctx, const char *name, const char *propq) override {
    return ::EVP_PKEY_CTX_new_from_name(ctx, name, propq);
  }
  EVP_PKEY_CTX *EvpPkeyCtxNew(EVP_PKEY *pkey, ENGINE *e) override {
    return ::EVP_PKEY_CTX_new(pkey, e);
  }
  EVP_CIPHER_CTX *EvpCipherCtxNew() override {
    return ::EVP_CIPHER_CTX_new();
  }
  EVP_MAC *EvpMacFetch(OSSL_LIB_CTX *ctx, const char *name, const char *propq) override {
    return ::EVP_MAC_fetch(ctx, name, propq);
  }

  int OsslParamBldPushBn(OSSL_PARAM_BLD *bld, const char *n, const BIGNUM *bn) override {
    return ::OSSL_PARAM_BLD_push_BN(bld, n, bn);
  }
  OSSL_PARAM *OsslParamBldToParam(OSSL_PARAM_BLD *bld) override {
    return ::OSSL_PARAM_BLD_to_param(bld);
  }
  int EvpPkeyFromdataInit(EVP_PKEY_CTX *ctx) override {
    return ::EVP_PKEY_fromdata_init(ctx);
  }
  int EvpPkeyFromdata(EVP_PKEY_CTX *ctx, EVP_PKEY **pkey, int type, OSSL_PARAM *params) override {
    return ::EVP_PKEY_fromdata(ctx, pkey, type, params);
  }

  int EvpDigestInitEx(EVP_MD_CTX *ctx, const EVP_MD *md, ENGINE *e) override {
    return ::EVP_DigestInit_ex(ctx, md, e);
  }
  int EvpDigestUpdate(EVP_MD_CTX *ctx, const void *d, size_t n) override {
    return ::EVP_DigestUpdate(ctx, d, n);
  }
  int EvpDigestFinalEx(EVP_MD_CTX *ctx, unsigned char *md, unsigned int *s) override {
    return ::EVP_DigestFinal_ex(ctx, md, s);
  }

  int EvpCipherCtxSetPadding(EVP_CIPHER_CTX *ctx, int p) override {
    return ::EVP_CIPHER_CTX_set_padding(ctx, p);
  }
  int EvpEncryptInitEx(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *c, ENGINE *e, const unsigned char *k, const unsigned char *iv) override {
    return ::EVP_EncryptInit_ex(ctx, c, e, k, iv);
  }
  int EvpEncryptUpdate(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl, const unsigned char *in, int inl) override {
    return ::EVP_EncryptUpdate(ctx, out, outl, in, inl);
  }
  int EvpEncryptFinalEx(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl) override {
    return ::EVP_EncryptFinal_ex(ctx, out, outl);
  }
  int EvpDecryptInitEx(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *c, ENGINE *e, const unsigned char *k, const unsigned char *iv) override {
    return ::EVP_DecryptInit_ex(ctx, c, e, k, iv);
  }
  int EvpDecryptUpdate(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl, const unsigned char *in, int inl) override {
    return ::EVP_DecryptUpdate(ctx, out, outl, in, inl);
  }
  int EvpDecryptFinalEx(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl) override {
    return ::EVP_DecryptFinal_ex(ctx, out, outl);
  }

  int EvpDigestVerifyInit(EVP_MD_CTX *ctx, EVP_PKEY_CTX **pctx, const EVP_MD *md, ENGINE *e, EVP_PKEY *pkey) override {
    return ::EVP_DigestVerifyInit(ctx, pctx, md, e, pkey);
  }
  int EvpDigestVerifyUpdate(EVP_MD_CTX *ctx, const void *d, size_t n) override {
    return ::EVP_DigestVerifyUpdate(ctx, d, n);
  }
  int EvpDigestVerifyFinal(EVP_MD_CTX *ctx, const unsigned char *sig, size_t siglen) override {
    return ::EVP_DigestVerifyFinal(ctx, sig, siglen);
  }

  EVP_MAC_CTX *EvpMacCtxNew(EVP_MAC *mac) override {
    return ::EVP_MAC_CTX_new(mac);
  }
  int EvpMacInit(EVP_MAC_CTX *ctx, const unsigned char *key, size_t klen, const OSSL_PARAM *params) override {
    return ::EVP_MAC_init(ctx, key, klen, params);
  }
  int EvpMacUpdate(EVP_MAC_CTX *ctx, const unsigned char *d, size_t n) override {
    return ::EVP_MAC_update(ctx, d, n);
  }
  int EvpMacFinal(EVP_MAC_CTX *ctx, unsigned char *out, size_t *outl, size_t olen) override {
    return ::EVP_MAC_final(ctx, out, outl, olen);
  }
};

OpenSslApi *GetOpenSsl();

// Installs a custom OpenSSL API implementation (used by tests). Passing
// nullptr resets to the real implementation.
void SetOpenSsl(OpenSslApi *p_Api);

// ============================================================================
// AES Key Size Constants
// ============================================================================

/** @brief AES-128 key size in bytes (16). */
constexpr size_t c_Aes128KeySizeBytes_{0x10};

/** @brief AES-192 key size in bytes (24). */
constexpr size_t c_Aes192KeySizeBytes_{0x18};

/** @brief AES-256 key size in bytes (32). */
constexpr size_t c_Aes256KeySizeBytes_{0x20};

// ============================================================================
// Alignment helpers
// ============================================================================

/*
 * @brief Rounds @p x up to the next multiple of @p align.
 *
 * Aligns offsets and sizes to a power-of-two boundary such as the AES block
 * size (16 bytes) or a filesystem's native block size.
 *
 * @tparam I  Integral type (defaults to size_t).
 * @param x
 *     Value to align.
 * @param align
 *     Alignment (must be a power of two). Defaults to 16 (one AES block).
 * @return The smallest value >= @p x that is a multiple of @p align.
 *
 * @warning Undefined behaviour if @p align is not a power of two.
 */
template <typename I = size_t>
inline I align_up(I x, I align = 16);

/*
 * @brief Rounds @p x down to the previous multiple of @p align.
 *
 * @tparam I  Integral type (defaults to size_t).
 * @param x
 *     Value to align.
 * @param align
 *     Alignment (must be a power of two). Defaults to 16.
 * @return The largest value <= @p x that is a multiple of @p align.
 *
 * @warning Undefined behaviour if @p align is not a power of two.
 */
template <typename I = size_t>
inline I align_down(I x, I align = 16);

// ============================================================================
// RSA
// ============================================================================

// namespace crypto {

/*
 * @brief Verifies an RSA PKCS#1 v1.5 signature over a SHA-256 digest.
 *
 * Constructs an RSA public key from the raw modulus and exponent, then
 * verifies @p p_Signature against @p p_Input using SHA-256 as the digest
 * algorithm.
 *
 * @param p_Modulus
 *     Big-endian modulus (n).
 * @param p_ModulusLen
 *     Length of the modulus in bytes.
 * @param p_PublicExponent
 *     Big-endian public exponent (e).
 * @param p_PublicExponentLen
 *     Length of the exponent in bytes.
 * @param p_Input
 *     Data that was signed.
 * @param p_InputLen
 *     Length of @p p_Input in bytes.
 * @param p_Signature
 *     Signature to verify.
 * @param p_SignatureLen
 *     Length of @p p_Signature in bytes.
 * @return true if the signature is valid, false otherwise.
 */
bool RsaPkcs1V15Verify(const unsigned char *p_Modulus, size_t p_ModulusLen, const unsigned char *p_PublicExponent, size_t p_PublicExponentLen, const unsigned char *p_Input, size_t p_InputLen, const unsigned char *p_Signature, size_t p_SignatureLen);

/*
 * @brief Encrypts data with an RSA public key (raw / no-padding by default).
 *
 * The no-padding mode (RSA_NO_PADDING) performs a raw RSA public-key
 * operation. Callers that need PKCS#1 v1.5 or OAEP can pass a different @p
 * p_Padding.
 *
 * @param p_Modulus
 *     Big-endian modulus (n).
 * @param p_ModulusLen
 *     Length of the modulus in bytes.
 * @param p_PublicExponent
 *     Big-endian public exponent (e).
 * @param p_PublicExponentLen
 *     Length of the exponent in bytes.
 * @param p_Input
 *     Plaintext to encrypt.
 * @param p_InputLen
 *     Length of @p p_Input in bytes. Must be <= modulus
 *     size minus padding overhead.
 * @param[out] p_Output
 *     Ciphertext written here (resized to p_OutputLen).
 * @param p_OutputLen
 *     Expected output size (normally == modulus size).
 * @param p_Padding
 *     OpenSSL padding mode (default RSA_NO_PADDING).
 * @return true on success.
 */
bool RsaPublicEncrypt(const unsigned char *p_Modulus, size_t p_ModulusLen, const unsigned char *p_PublicExponent, size_t p_PublicExponentLen, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output, size_t p_OutputLen, int32_t p_Padding = RSA_NO_PADDING);

// ============================================================================
// AES symmetric ciphers
// ============================================================================

/*
 * @brief AES-ECB encryption (no IV).
 *
 * ECB encrypts each 16-byte block independently with no chaining or
 * initialisation vector.
 *
 * @param p_Key
 *     Encryption key (16, 24, or 32 bytes).
 * @param p_KeyLen
 *     Key length in bytes.
 * @param p_Input
 *     Plaintext.
 * @param p_InputLen
 *     Plaintext length (must be a multiple of 16 unless padding is enabled).
 * @param[out] p_Output
 *     Ciphertext written here.
 * @param p_Padding
 *     0 = no padding (default), 1 = PKCS#7.
 * @return Number of bytes written to @p p_Output, or 0 on failure.
 */
size_t AesEncryptEcb(const unsigned char *p_Key, size_t p_KeyLen, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output, int32_t p_Padding = 0);

/*
 * @brief AES-ECB decryption.
 * @copydetails AesEncryptEcb
 */
size_t AesDecryptEcb(const unsigned char *p_Key, size_t p_KeyLen, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output, int32_t p_Padding = 0);

/*
 * @brief AES-CBC encryption (with IV).
 *
 * CBC chains each plaintext block with the previous ciphertext block using an
 * initialisation vector. The IV is consumed but not modified; a fresh copy is
 * made internally by OpenSSL.
 *
 * @param p_Key
 *     Encryption key.
 * @param p_KeyLen
 *     Key length in bytes.
 * @param p_Iv
 *     Initialisation vector (16 bytes, one AES block).
 * @param p_Input
 *     Plaintext.
 * @param p_InputLen
 *     Plaintext length.
 * @param[out] p_Output
 *     Ciphertext written here.
 * @param p_Padding
 *     0 = no padding (default), 1 = PKCS#7.
 * @return Number of bytes written, or 0 on failure.
 */
size_t AesEncryptCbc(const unsigned char *p_Key, size_t p_KeyLen, const unsigned char *p_Iv, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output, int32_t p_Padding = 0);

/*
 * @brief AES-CBC decryption.
 * @copydetails AesEncryptCbc
 */
size_t AesDecryptCbc(const unsigned char *p_Key, size_t p_KeyLen, const unsigned char *p_Iv, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output, int32_t p_Padding = 0);

/*
 * @brief AES-XTS encryption (double-width key, tweak-based).
 *
 * XTS is designed for storage-level / block-level encryption. The key must be
 * double the normal AES key size (e.g. 32 bytes for AES-128-XTS) because XTS
 * uses two independent sub-keys internally.
 *
 * @param p_Key
 *     Encryption key (double width: 32 or 64 bytes).
 * @param p_KeyLen
 *     Key length in bytes.
 * @param p_Iv
 *     Tweak / sector number (16 bytes).
 * @param p_Input
 *     Plaintext.
 * @param p_InputLen
 *     Plaintext length.
 * @param[out] p_Output
 *     Ciphertext written here.
 * @param p_Padding
 *     Reserved (must be 0 for XTS).
 * @return Number of bytes written, or 0 on failure.
 */
size_t AesEncryptXts(const unsigned char *p_Key, size_t p_KeyLen, const unsigned char *p_Iv, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output, int32_t p_Padding = 0);

/*
 * @brief AES-XTS decryption.
 * @copydetails AesEncryptXts
 */
size_t AesDecryptXts(const unsigned char *p_Key, size_t p_KeyLen, const unsigned char *p_Iv, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output, int32_t p_Padding = 0);

/*
 * @brief AES-CBC with Ciphertext Stealing (CBC-CTS / CS3) encryption.
 *
 * CBC-CTS encrypts data so that the ciphertext is exactly the same length as
 * the plaintext, even when the plaintext is not a multiple of the block size.
 * "Ciphertext stealing" swaps the last two cipher blocks to achieve this
 * property.
 *
 * Our implementation uses the OpenSSL 3.x "AES-128-CBC-CTS" (CS3 variant)
 * cipher. Unlike normal CBC, padding is never applied.
 *
 * @param p_Key
 *     Encryption key.
 * @param p_KeyLen
 *     Key length in bytes.
 * @param p_Iv
 *     Initialisation vector (16 bytes).
 * @param p_Input
 *     Plaintext.
 * @param p_InputLen
 *     Plaintext length (must be >= 16).
 * @param[out] p_Output
 *     Ciphertext (same length as plaintext).
 * @return Number of bytes written, or 0 on failure.
 */
size_t AesEncryptCbcCts(const unsigned char *p_Key, size_t p_KeyLen, const unsigned char *p_Iv, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output);

/*
 * @brief AES-CBC-CTS decryption.
 * @copydetails AesEncryptCbcCts
 */
size_t AesDecryptCbcCts(const unsigned char *p_Key, size_t p_KeyLen, const unsigned char *p_Iv, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output);

// ============================================================================
// Hashes and MACs
// ============================================================================

/*
 * @brief Computes a SHA-256 message digest.
 *
 * @param p_Input
 *     Data to hash.
 * @param p_InputLen
 *     Length in bytes.
 * @param[out] p_Output
 *     32-byte hash written here.
 * @return true on success.
 */
bool Sha256(const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output);

/*
 * @brief Computes HMAC-SHA-1.
 *
 * HMAC-SHA-1 produces a 20-byte message authentication code using SHA-1 as the
 * underlying hash function.
 *
 * @param p_Key
 *     HMAC key.
 * @param p_KeyLen
 *     Key length in bytes.
 * @param p_Input
 *     Data to authenticate.
 * @param p_InputLen
 *     Data length in bytes.
 * @param[out] p_Output
 *     20-byte HMAC tag written here.
 * @return true on success.
 */
bool HmacSha1(const unsigned char *p_Key, int32_t p_KeyLen, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output);

/*
 * @brief Computes HMAC-SHA-256.
 *
 * HMAC-SHA-256 produces a 32-byte message authentication code using SHA-256 as
 * the underlying hash function.
 *
 * @param p_Key
 *     HMAC key.
 * @param p_KeyLen
 *     Key length in bytes.
 * @param p_Input
 *     Data to authenticate.
 * @param p_InputLen
 *     Data length in bytes.
 * @param[out] p_Output
 *     32-byte HMAC tag written here.
 * @return true on success.
 */
bool HmacSha256(const unsigned char *p_Key, int32_t p_KeyLen, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output);

/*
 * @brief Computes AES-CMAC (also known as OMAC1).
 *
 * CMAC (NIST SP 800-38B / RFC 4493) is a cipher-based MAC that operates on AES
 * in CBC mode internally and produces a 16-byte tag.
 *
 * @param p_Key
 *     CMAC key.
 * @param p_KeyLen
 *     Key length in bytes.
 * @param p_Input
 *     Data to authenticate.
 * @param p_InputLen
 *     Data length in bytes.
 * @param[out] p_Output
 *     16-byte CMAC tag written here.
 * @return true on success.
 */
bool Cmac(const unsigned char *p_Key, int32_t p_KeyLen, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output);

// } // namespace crypto

#endif // CRYPTO_H_
