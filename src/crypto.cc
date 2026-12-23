/*
 * File: crypto.cc
 *
 * Summary:
 *     Cryptographic primitive implementations backed by OpenSSL 3.x.
 *
 * Description:
 *     Thin, defensively-coded wrappers around the OpenSSL EVP API. Each
 *     argument is validated, every OpenSSL call is checked, and every resource
 *     is released on every code path. Uses goto-based cleanup for manual
 *     resource management. All OpenSSL calls go through the OpenSslApi
 *     abstraction for testability.
 *
 * Responsibilities:
 *     - RSA signature signing/verification and encryption/decryption
 *     - AES-ECB/CBC/XTS/CBC-CTS encrypt and decrypt
 *     - SHA-256 hash computation
 *     - HMAC-SHA-1 and HMAC-SHA-256 computation
 *     - AES-CMAC computation
 *     - Streaming (incremental) cipher/digest/MAC classes
 *     - Buffer overlap detection
 *
 * Notes:
 *     Key-size validation is done before delegating to OpenSSL for clearer
 *     error messages. Buffer overlap checks prevent invalidation when input
 *     points into the output vector's storage.
 */

// Self
#include "crypto.h"

// C

// C++
#include <algorithm> // std::copy, std::max
#include <atomic>    // std::atomic, std::memory_order_acquire, std::memory_order_relaxed, std::memory_order_release
#include <cstddef>   // size_t
#include <cstdint>   // int32_t, INT32_MAX, uint32_t, uint64_t
#include <limits>    // std::numeric_limits
#include <vector>    // std::vector

// Other libraries
#include <glog/logging.h>        // LOG
#include <openssl/aes.h>         // AES_BLOCK_SIZE
#include <openssl/bn.h>          // BN_bin2bn, BN_free, BN_new
#include <openssl/evp.h>         // EVP_CIPHER_CTX_free, EVP_CIPHER_CTX_new, EVP_DecryptFinal_ex, EVP_DecryptInit_ex, EVP_DecryptUpdate, EVP_DigestFinal_ex, EVP_DigestInit_ex, EVP_DigestSignFinal, EVP_DigestSignInit, EVP_DigestSignUpdate, EVP_DigestUpdate, EVP_DigestVerifyFinal, EVP_DigestVerifyInit, EVP_DigestVerifyUpdate, EVP_EncryptFinal_ex, EVP_EncryptInit_ex, EVP_EncryptUpdate, EVP_MAC_CTX_free, EVP_MAC_CTX_new, EVP_MAC_fetch, EVP_MAC_final, EVP_MAC_free, EVP_MAC_init, EVP_MAC_update, EVP_MD_CTX_free, EVP_MD_CTX_new, EVP_PKEY_CTX_free, EVP_PKEY_CTX_new, EVP_PKEY_CTX_new_from_name, EVP_PKEY_CTX_set_rsa_padding, EVP_PKEY_KEYPAIR, EVP_PKEY_decrypt, EVP_PKEY_decrypt_init, EVP_PKEY_encrypt, EVP_PKEY_encrypt_init, EVP_PKEY_free, EVP_PKEY_fromdata, EVP_PKEY_fromdata_init, EVP_PKEY_get_bits, EVP_PKEY_new, EVP_aes_128_cbc, EVP_aes_128_ecb, EVP_aes_128_xts, EVP_aes_192_cbc, EVP_aes_192_ecb, EVP_aes_256_cbc, EVP_aes_256_ecb, EVP_aes_256_xts, EVP_sha256, OSSL_PARAM_construct_end, OSSL_PARAM_construct_utf8_string
#include <openssl/param_build.h> // OSSL_PARAM_BLD_free, OSSL_PARAM_BLD_new, OSSL_PARAM_BLD_push_BN, OSSL_PARAM_BLD_to_param, OSSL_PARAM_free
#include <openssl/rsa.h>         // RSA_NO_PADDING, RSA_PKCS1_OAEP_PADDING, RSA_PKCS1_PADDING
#include <openssl/sha.h>         // SHA_DIGEST_LENGTH, SHA256_DIGEST_LENGTH

// Banned
#include "../external/banned/banned.h"

// ============================================================================
// OpenSSL API implementation and global accessor
// ============================================================================
//
// The `OpenSslApi` interface declared in `crypto.h` mirrors the set of OpenSSL
// functions used by this module. A `RealOpenSsl` object simply forwards each
// method to the corresponding symbol; unit tests install a mock instance via
// `SetOpenSsl` to simulate failures.

// Concrete production implementation.
static std::atomic<OpenSslApi *> g_OpenSsl{nullptr};

OpenSslApi *GetOpenSsl() {
  OpenSslApi *s_Api{g_OpenSsl.load(std::memory_order_acquire)};
  if (s_Api == nullptr) {
    static RealOpenSsl s_Real; // magic-static; initialised exactly once, thread-safe by C++11
    OpenSslApi *s_Expected{nullptr};
    g_OpenSsl.compare_exchange_strong(s_Expected, &s_Real, std::memory_order_release, std::memory_order_relaxed);
    s_Api = g_OpenSsl.load(std::memory_order_acquire);
  }
  return s_Api;
}

void SetOpenSsl(OpenSslApi *p_Api) {
  g_OpenSsl.store(p_Api, std::memory_order_release);
}

// ============================================================================
// Internal helpers
// ============================================================================

static bool BuffersOverlap(const unsigned char *p_In, size_t p_InLen, const std::vector<unsigned char> &p_Out) {
  return p_In != nullptr && !p_Out.empty() && p_In < p_Out.data() + p_Out.size() && p_In + p_InLen > p_Out.data();
}

/*
 * @brief Rounds @p p_X up to the nearest multiple of @p p_Align.
 *
 * Uses bitwise masking, so @p p_Align **must** be a power of two. This is
 * always the case in practice (AES_BLOCK_SIZE == 16). The `std::max` clamp
 * ensures the result is never less than @p p_Align, which avoids a degenerate
 * zero result when @p p_X is zero.
 */
template <typename I>
inline I AlignUp(I p_X, I p_Align) {
  I s_Y{std::max(p_X, p_Align)};
  return (s_Y + (p_Align - 1)) & ~(p_Align - 1);
}

/*
 * @brief Rounds @p p_X down to the nearest multiple of @p p_Align.
 *
 * Same power-of-two requirement as AlignUp().
 */
template <typename I>
inline I AlignDown(I p_X, I p_Align) {
  I s_Y{std::max(p_X, p_Align)};
  return s_Y & ~(p_Align - 1);
}

// ============================================================================
// RSA operations
// ============================================================================

/*
 * @brief Produces an RSA PKCS#1 v1.5 signature over @p p_Input.
 *
 * Key construction follows the same OSSL_PARAM_BLD flow as
 * RsaPkcs1V15Verify(), except that the private exponent (d) is pushed as a
 * real BIGNUM instead of nullptr so that the resulting EVP_PKEY can perform
 * private-key operations.
 *
 * Signing uses the digest-less (raw) EVP_DigestSign* path: passing nullptr
 * for the digest tells OpenSSL to treat @p p_Input as the exact payload to be
 * wrapped in a PKCS#1 v1.5 block. This is the inverse of RsaPkcs1V15Verify(),
 * so the caller is responsible for hashing the data beforehand if needed.
 *
 * The output vector is pre-allocated to @p p_OutputLen bytes (normally the
 * modulus size). After EVP_DigestSignFinal writes the signature, the vector
 * is resized to the actual signature length.
 *
 * @param p_Modulus
 *     Raw big-endian modulus bytes (n).
 * @param p_ModulusLen
 *     Length of the modulus in bytes.
 * @param p_PublicExponent
 *     Raw big-endian public exponent bytes (e).
 * @param p_PublicExponentLen
 *     Length of the public exponent in bytes.
 * @param p_PrivateExponent
 *     Raw big-endian private exponent bytes (d).
 * @param p_PrivateExponentLen
 *     Length of the private exponent in bytes.
 * @param p_Input
 *     Data to sign.
 * @param p_InputLen
 *     Length of the data to sign.
 * @param p_Output
 *     [out] Receives the signature.
 * @param p_OutputLen
 *     Expected signature length (normally the modulus size).
 * @return true on success.
 */
bool RsaPkcs1V15Sign(const unsigned char *p_Modulus, size_t p_ModulusLen, const unsigned char *p_PublicExponent, size_t p_PublicExponentLen, const unsigned char *p_PrivateExponent, size_t p_PrivateExponentLen, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output, size_t p_OutputLen) {
  // --- Argument validation --------------------------------------------------
  // All arguments are validated individually so that the log output pinpoints
  // exactly which parameter is wrong.
  bool s_ArgError{false};

  if (p_Modulus == nullptr) {
    LOG(ERROR) << "Modulus data is NULL";
    s_ArgError = true;
  }
  if (p_ModulusLen == 0) {
    LOG(ERROR) << "Modulus length is zero";
    s_ArgError = true;
  }
  if (p_PublicExponent == nullptr) {
    LOG(ERROR) << "Public Exponent data is NULL";
    s_ArgError = true;
  }
  if (p_PublicExponentLen == 0) {
    LOG(ERROR) << "Public Exponent length is zero";
    s_ArgError = true;
  }
  if (p_PrivateExponent == nullptr) {
    LOG(ERROR) << "Private Exponent data is NULL";
    s_ArgError = true;
  }
  if (p_PrivateExponentLen == 0) {
    LOG(ERROR) << "Private Exponent length is zero";
    s_ArgError = true;
  }
  if (p_Input == nullptr) {
    LOG(ERROR) << "Input data is NULL";
    s_ArgError = true;
  }
  if (p_InputLen == 0) {
    LOG(ERROR) << "Input length is zero";
    s_ArgError = true;
  }
  if (p_OutputLen == 0) {
    LOG(ERROR) << "Output length is zero";
    s_ArgError = true;
  }
  // Pre-resize overlap check (input may alias existing vector storage).
  if (BuffersOverlap(p_Input, p_InputLen, p_Output)) {
    LOG(ERROR) << "Input and output buffers overlap";
    return false;
  }

  // Clear any existing vector contents before the early return on argument
  // error; capacity is retained so retry loops do not reallocate.
  p_Output.clear();

  if (s_ArgError) {
    return false;
  }

  // --- Resource allocation --------------------------------------------------
  EVP_PKEY_CTX *s_Ctx{nullptr};
  EVP_MD_CTX *s_MdCtx{GetOpenSsl()->EvpMdCtxNew()};
  EVP_PKEY *s_Pkey{GetOpenSsl()->EvpPkeyNew()};
  BIGNUM *s_BnModulus{GetOpenSsl()->BnNew()};
  BIGNUM *s_BnPublicExponent{GetOpenSsl()->BnNew()};
  BIGNUM *s_BnPrivateExponent{GetOpenSsl()->BnNew()};
  OSSL_PARAM_BLD *s_ParamsBuild{GetOpenSsl()->OsslParamBldNew()};
  OSSL_PARAM *s_Params{nullptr};
  size_t s_SignatureLen{p_OutputLen};
  p_Output.resize(p_OutputLen, '\0');
  // Post-resize overlap check: the allocator may have returned a block that
  // now overlaps the input pointer.
  if (BuffersOverlap(p_Input, p_InputLen, p_Output)) {
    LOG(ERROR) << "Input and output buffers overlap";
    return false;
  }

  if (s_MdCtx == nullptr) {
    LOG(ERROR) << "EVP_MD_CTX_new";
    goto fail;
  }
  if (s_Pkey == nullptr) {
    LOG(ERROR) << "EVP_PKEY_new";
    goto fail;
  }
  if (s_BnModulus == nullptr) {
    LOG(ERROR) << "BN_new";
    goto fail;
  }
  if (s_BnPublicExponent == nullptr) {
    LOG(ERROR) << "BN_new";
    goto fail;
  }
  if (s_BnPrivateExponent == nullptr) {
    LOG(ERROR) << "BN_new";
    goto fail;
  }
  if (s_ParamsBuild == nullptr) {
    LOG(ERROR) << "OSSL_PARAM_BLD_new";
    goto fail;
  }

  // --- Convert raw bytes -> BIGNUMs -----------------------------------------
  if (GetOpenSsl()->BnBin2bn(p_Modulus, static_cast<int>(p_ModulusLen), s_BnModulus) == nullptr) {
    LOG(ERROR) << "BN_bin2bn failed for modulus";
    goto fail;
  }
  if (GetOpenSsl()->BnBin2bn(p_PublicExponent, static_cast<int>(p_PublicExponentLen), s_BnPublicExponent) == nullptr) {
    LOG(ERROR) << "BN_bin2bn failed for public exponent";
    goto fail;
  }
  if (GetOpenSsl()->BnBin2bn(p_PrivateExponent, static_cast<int>(p_PrivateExponentLen), s_BnPrivateExponent) == nullptr) {
    LOG(ERROR) << "BN_bin2bn failed for private exponent";
    goto fail;
  }

  // --- Build OSSL_PARAM array for the RSA key -------------------------------
  if (GetOpenSsl()->OsslParamBldPushBn(s_ParamsBuild, "n", s_BnModulus) != 1) {
    LOG(ERROR) << "OSSL_PARAM_BLD_push_BN";
    goto fail;
  }
  if (GetOpenSsl()->OsslParamBldPushBn(s_ParamsBuild, "e", s_BnPublicExponent) != 1) {
    LOG(ERROR) << "OSSL_PARAM_BLD_push_BN";
    goto fail;
  }
  if (GetOpenSsl()->OsslParamBldPushBn(s_ParamsBuild, "d", s_BnPrivateExponent) != 1) {
    LOG(ERROR) << "OSSL_PARAM_BLD_push_BN";
    goto fail;
  }
  s_Params = GetOpenSsl()->OsslParamBldToParam(s_ParamsBuild);
  if (s_Params == nullptr) {
    LOG(ERROR) << "OSSL_PARAM_BLD_to_param";
    goto fail;
  }

  // BIGNUMs and the builder are no longer needed - the data has been copied
  // into the OSSL_PARAM array.
  OSSL_PARAM_BLD_free(s_ParamsBuild);
  s_ParamsBuild = nullptr;
  BN_free(s_BnModulus);
  s_BnModulus = nullptr;
  BN_free(s_BnPublicExponent);
  s_BnPublicExponent = nullptr;
  BN_free(s_BnPrivateExponent);
  s_BnPrivateExponent = nullptr;

  // --- Construct the EVP_PKEY from the OSSL_PARAM array ---------------------
  s_Ctx = GetOpenSsl()->EvpPkeyCtxNewFromName(nullptr, "RSA", nullptr);

  if (GetOpenSsl()->EvpPkeyFromdataInit(s_Ctx) != 1) {
    LOG(ERROR) << "EVP_PKEY_fromdata_init";
    goto fail;
  }

  if (GetOpenSsl()->EvpPkeyFromdata(s_Ctx, &s_Pkey, EVP_PKEY_KEYPAIR, s_Params) != 1) {
    LOG(ERROR) << "EVP_PKEY_fromdata";
    goto fail;
  }

  OSSL_PARAM_free(s_Params);
  s_Params = nullptr;

  // --- Produce the signature ------------------------------------------------
  // Passing nullptr for the digest tells OpenSSL to perform a raw (digest-
  // less) signature - the caller is responsible for hashing the data
  // beforehand if needed.
  if (GetOpenSsl()->EvpDigestSignInit(s_MdCtx, nullptr, nullptr, nullptr, s_Pkey) != 1) {
    LOG(ERROR) << "EVP_DigestSignInit";
    goto fail;
  }

  if (GetOpenSsl()->EvpDigestSignUpdate(s_MdCtx, p_Input, p_InputLen) != 1) {
    LOG(ERROR) << "EVP_DigestSignUpdate";
    goto fail;
  }

  if (GetOpenSsl()->EvpDigestSignFinal(s_MdCtx, p_Output.data(), &s_SignatureLen) != 1) {
    LOG(ERROR) << "EVP_DigestSignFinal";
    goto fail;
  }

  // --- Success cleanup ------------------------------------------------------
  EVP_MD_CTX_free(s_MdCtx);
  s_MdCtx = nullptr;
  EVP_PKEY_CTX_free(s_Ctx);
  s_Ctx = nullptr;
  EVP_PKEY_free(s_Pkey);
  s_Pkey = nullptr;

  // Trim the output vector to the actual signature length.
  p_Output.resize(s_SignatureLen);

  return true;

fail:
  // --- Failure cleanup ------------------------------------------------------
  std::vector<unsigned char>().swap(p_Output);

  BN_free(s_BnModulus);
  s_BnModulus = nullptr;
  BN_free(s_BnPublicExponent);
  s_BnPublicExponent = nullptr;
  BN_free(s_BnPrivateExponent);
  s_BnPrivateExponent = nullptr;

  EVP_MD_CTX_free(s_MdCtx);
  s_MdCtx = nullptr;
  EVP_PKEY_CTX_free(s_Ctx);
  s_Ctx = nullptr;

  EVP_PKEY_free(s_Pkey);
  s_Pkey = nullptr;
  OSSL_PARAM_free(s_Params);
  s_Params = nullptr;

  if (s_ParamsBuild != nullptr) {
    OSSL_PARAM_BLD_free(s_ParamsBuild);
    s_ParamsBuild = nullptr;
  }

  return false;
}

/*
 * @brief Verifies an RSA PKCS#1 v1.5 signature over @p p_Input.
 *
 * Constructs an RSA public key from raw modulus and exponent byte arrays using
 * the OpenSSL 3.x OSSL_PARAM_BLD API, then performs digest-less (raw)
 * verification via EVP_DigestVerify*.
 *
 * The `d` (private exponent) parameter is pushed as `nullptr` into the param
 * builder because EVP_PKEY_fromdata with EVP_PKEY_KEYPAIR still requires the
 * parameter to be present - OpenSSL treats a NULL BIGNUM as "public-key only".
 * This is the documented way to construct a public key via the param-builder
 * path.
 *
 * @param p_Modulus
 *     Raw big-endian modulus bytes (n).
 * @param p_ModulusLen
 *     Length of the modulus in bytes.
 * @param p_PublicExponent
 *     Raw big-endian public exponent bytes (e).
 * @param p_PublicExponentLen
 *     Length of the public exponent in bytes.
 * @param p_Input
 *     Data that was signed.
 * @param p_InputLen
 *     Length of the signed data.
 * @param p_Signature
 *     Signature bytes to verify.
 * @param p_SignatureLen
 *     Length of the signature.
 * @return true if the signature is valid.
 */
bool RsaPkcs1V15Verify(const unsigned char *p_Modulus, size_t p_ModulusLen, const unsigned char *p_PublicExponent, size_t p_PublicExponentLen, const unsigned char *p_Input, size_t p_InputLen, const unsigned char *p_Signature, size_t p_SignatureLen) {
  // --- Argument validation --------------------------------------------------
  // All arguments are validated individually so that the log output pinpoints
  // exactly which parameter is wrong.
  bool s_ArgError{false};

  if (p_Modulus == nullptr) {
    LOG(ERROR) << "Modulus data is NULL";
    s_ArgError = true;
  }
  if (p_ModulusLen == 0) {
    LOG(ERROR) << "Modulus length is zero";
    s_ArgError = true;
  }
  if (p_PublicExponent == nullptr) {
    LOG(ERROR) << "Public Exponent data is NULL";
    s_ArgError = true;
  }
  if (p_PublicExponentLen == 0) {
    LOG(ERROR) << "Public Exponent length is zero";
    s_ArgError = true;
  }
  if (p_Input == nullptr) {
    LOG(ERROR) << "Input data is NULL";
    s_ArgError = true;
  }
  if (p_InputLen == 0) {
    LOG(ERROR) << "Input length is zero";
    s_ArgError = true;
  }
  if (p_Signature == nullptr) {
    LOG(ERROR) << "Signature data is NULL";
    s_ArgError = true;
  }
  if (p_SignatureLen == 0) {
    LOG(ERROR) << "Signature length is zero";
    s_ArgError = true;
  }

  if (s_ArgError) {
    return false;
  }

  // --- Resource allocation --------------------------------------------------
  EVP_PKEY_CTX *s_Ctx{nullptr};
  EVP_MD_CTX *s_MdCtx{GetOpenSsl()->EvpMdCtxNew()};
  EVP_PKEY *s_Pkey{GetOpenSsl()->EvpPkeyNew()};
  BIGNUM *s_BnModulus{GetOpenSsl()->BnNew()};
  BIGNUM *s_BnPublicExponent{GetOpenSsl()->BnNew()};
  OSSL_PARAM_BLD *s_ParamsBuild{GetOpenSsl()->OsslParamBldNew()};
  OSSL_PARAM *s_Params{nullptr};

  if (s_MdCtx == nullptr) {
    LOG(ERROR) << "EVP_MD_CTX_new";
    goto fail;
  }
  if (s_Pkey == nullptr) {
    LOG(ERROR) << "EVP_PKEY_new";
    goto fail;
  }
  if (s_BnModulus == nullptr) {
    LOG(ERROR) << "BN_new";
    goto fail;
  }
  if (s_BnPublicExponent == nullptr) {
    LOG(ERROR) << "BN_new";
    goto fail;
  }
  if (s_ParamsBuild == nullptr) {
    LOG(ERROR) << "OSSL_PARAM_BLD_new";
    goto fail;
  }

  // --- Convert raw bytes -> BIGNUMs -----------------------------------------
  if (GetOpenSsl()->BnBin2bn(p_Modulus, static_cast<int>(p_ModulusLen), s_BnModulus) == nullptr) {
    LOG(ERROR) << "BN_bin2bn failed for modulus";
    goto fail;
  }
  if (GetOpenSsl()->BnBin2bn(p_PublicExponent, static_cast<int>(p_PublicExponentLen), s_BnPublicExponent) == nullptr) {
    LOG(ERROR) << "BN_bin2bn failed for public exponent";
    goto fail;
  }

  // --- Build OSSL_PARAM array for the RSA key -------------------------------
  if (GetOpenSsl()->OsslParamBldPushBn(s_ParamsBuild, "n", s_BnModulus) != 1) {
    LOG(ERROR) << "OSSL_PARAM_BLD_push_BN";
    goto fail;
  }
  if (GetOpenSsl()->OsslParamBldPushBn(s_ParamsBuild, "e", s_BnPublicExponent) != 1) {
    LOG(ERROR) << "OSSL_PARAM_BLD_push_BN";
    goto fail;
  }
  // Push a NULL private exponent - required by the builder even for public-
  // key-only usage.
  if (GetOpenSsl()->OsslParamBldPushBn(s_ParamsBuild, "d", nullptr) != 1) {
    LOG(ERROR) << "OSSL_PARAM_BLD_push_BN";
    goto fail;
  }
  s_Params = GetOpenSsl()->OsslParamBldToParam(s_ParamsBuild);
  if (s_Params == nullptr) {
    LOG(ERROR) << "OSSL_PARAM_BLD_to_param";
    goto fail;
  }

  // BIGNUMs and the builder are no longer needed - the data has been copied
  // into the OSSL_PARAM array.
  OSSL_PARAM_BLD_free(s_ParamsBuild);
  s_ParamsBuild = nullptr;
  BN_free(s_BnModulus);
  s_BnModulus = nullptr;
  BN_free(s_BnPublicExponent);
  s_BnPublicExponent = nullptr;

  // --- Construct the EVP_PKEY from the OSSL_PARAM array ---------------------
  s_Ctx = GetOpenSsl()->EvpPkeyCtxNewFromName(nullptr, "RSA", nullptr);

  if (GetOpenSsl()->EvpPkeyFromdataInit(s_Ctx) != 1) {
    LOG(ERROR) << "EVP_PKEY_fromdata_init";
    goto fail;
  }

  if (GetOpenSsl()->EvpPkeyFromdata(s_Ctx, &s_Pkey, EVP_PKEY_KEYPAIR, s_Params) != 1) {
    LOG(ERROR) << "EVP_PKEY_fromdata";
    goto fail;
  }

  // --- Verify the signature -------------------------------------------------
  // Passing nullptr for the digest tells OpenSSL to perform a raw (digest-
  // less) verification - the caller is responsible for hashing the data
  // beforehand if needed.
  if (GetOpenSsl()->EvpDigestVerifyInit(s_MdCtx, nullptr, nullptr, nullptr, s_Pkey) != 1) {
    LOG(ERROR) << "EVP_DigestVerifyInit";
    goto fail;
  }

  if (GetOpenSsl()->EvpDigestVerifyUpdate(s_MdCtx, p_Input, p_InputLen) != 1) {
    LOG(ERROR) << "EVP_DigestVerifyUpdate";
    goto fail;
  }

  if (GetOpenSsl()->EvpDigestVerifyFinal(s_MdCtx, p_Signature, p_SignatureLen) != 1) {
    LOG(ERROR) << "EVP_DigestVerifyFinal";
    goto fail;
  }

  // --- Success cleanup ------------------------------------------------------
  OSSL_PARAM_free(s_Params);
  EVP_MD_CTX_free(s_MdCtx);
  s_MdCtx = nullptr;
  EVP_PKEY_CTX_free(s_Ctx);
  s_Ctx = nullptr;
  EVP_PKEY_free(s_Pkey);
  s_Pkey = nullptr;

  return true;

fail:
  // --- Failure cleanup ------------------------------------------------------
  BN_free(s_BnModulus);
  s_BnModulus = nullptr;
  BN_free(s_BnPublicExponent);
  s_BnPublicExponent = nullptr;

  EVP_MD_CTX_free(s_MdCtx);
  s_MdCtx = nullptr;
  EVP_PKEY_CTX_free(s_Ctx);
  s_Ctx = nullptr;

  EVP_PKEY_free(s_Pkey);
  s_Pkey = nullptr;
  OSSL_PARAM_free(s_Params);
  OSSL_PARAM_BLD_free(s_ParamsBuild);

  return false;
}

/*
 * @brief Encrypts data with an RSA public key.
 *
 * Key construction follows the same OSSL_PARAM_BLD flow as
 * RsaPkcs1V15Verify().
 * The caller selects the padding mode:
 *   - RSA_PKCS1_PADDING      - PKCS#1 v1.5.
 *   - RSA_NO_PADDING         - Raw RSA (input must be exactly key-size).
 *   - RSA_PKCS1_OAEP_PADDING - OAEP (preferred for new protocols).
 *
 * The output vector is pre-allocated to @p p_OutputLen bytes. After
 * EVP_PKEY_encrypt writes the ciphertext, the vector is resized to the actual
 * ciphertext length (which may be shorter if OAEP or PKCS#1 padding is in
 * use).
 *
 * @param p_Modulus
 *     Raw big-endian modulus (n).
 * @param p_ModulusLen
 *     Length of the modulus.
 * @param p_PublicExponent
 *     Raw big-endian public exponent (e).
 * @param p_PublicExponentLen
 *     Length of the public exponent.
 * @param p_Input
 *     Plaintext to encrypt.
 * @param p_InputLen
 *     Length of plaintext.
 * @param p_Output
 *     [out] Receives the ciphertext.
 * @param p_OutputLen
 *     Expected ciphertext length (usually key-size).
 * @param p_Padding
 *     RSA padding mode (RSA_PKCS1_PADDING, etc.).
 * @return true on success.
 */
bool RsaPublicEncrypt(const unsigned char *p_Modulus, size_t p_ModulusLen, const unsigned char *p_PublicExponent, size_t p_PublicExponentLen, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output, size_t p_OutputLen, int32_t p_Padding) {
  bool s_ArgError{false};

  if (p_Modulus == nullptr) {
    LOG(ERROR) << "Modulus data is NULL";
    s_ArgError = true;
  }
  if (p_ModulusLen == 0) {
    LOG(ERROR) << "Modulus length is zero";
    s_ArgError = true;
  }
  if (p_PublicExponent == nullptr) {
    LOG(ERROR) << "Public Exponent data is NULL";
    s_ArgError = true;
  }
  if (p_PublicExponentLen == 0) {
    LOG(ERROR) << "Public Exponent length is zero";
    s_ArgError = true;
  }
  if (p_Input == nullptr) {
    LOG(ERROR) << "Input data is NULL";
    s_ArgError = true;
  }
  if (p_InputLen == 0) {
    LOG(ERROR) << "Input length is zero";
    s_ArgError = true;
  }
  if (p_OutputLen == 0) {
    LOG(ERROR) << "Output length is zero";
    s_ArgError = true;
  }
  // Only the three padding modes relevant to encryption are accepted. Other
  // padding modes (X9.31, PSS, TLS) are signature-only or decryption-only and
  // would cause EVP_PKEY_encrypt to fail.
  if (p_Padding != RSA_PKCS1_PADDING && p_Padding != RSA_NO_PADDING && p_Padding != RSA_PKCS1_OAEP_PADDING) {
    LOG(ERROR) << "Invalid padding option";
    s_ArgError = true;
  }
  // Pre-resize overlap check (input may alias existing vector storage).
  if (BuffersOverlap(p_Input, p_InputLen, p_Output)) {
    LOG(ERROR) << "Input and output buffers overlap";
    return false;
  }

  // Clear any existing vector contents before the early return on argument
  // error; capacity is retained so retry loops do not reallocate.
  p_Output.clear();

  if (s_ArgError) {
    return false;
  }

  // --- Resource allocation --------------------------------------------------
  EVP_PKEY_CTX *s_Ctx{nullptr};
  EVP_PKEY_CTX *s_EncCtx{nullptr};
  EVP_PKEY *s_Pkey{GetOpenSsl()->EvpPkeyNew()};
  BIGNUM *s_BnModulus{GetOpenSsl()->BnNew()};
  BIGNUM *s_BnPublicExponent{GetOpenSsl()->BnNew()};
  OSSL_PARAM_BLD *s_ParamsBuild{GetOpenSsl()->OsslParamBldNew()};
  OSSL_PARAM *s_Params{nullptr};
  p_Output.resize(p_OutputLen, '\0');
  // Post-resize overlap check: the allocator may have returned a block that
  // now overlaps the input pointer.
  if (BuffersOverlap(p_Input, p_InputLen, p_Output)) {
    LOG(ERROR) << "Input and output buffers overlap";
    return false;
  }

  if (s_Pkey == nullptr) {
    LOG(ERROR) << "EVP_PKEY_new";
    goto fail;
  }
  if (s_BnModulus == nullptr) {
    LOG(ERROR) << "BN_new";
    goto fail;
  }
  if (s_BnPublicExponent == nullptr) {
    LOG(ERROR) << "BN_new";
    goto fail;
  }
  if (s_ParamsBuild == nullptr) {
    LOG(ERROR) << "OSSL_PARAM_BLD_new";
    goto fail;
  }

  // --- Convert raw bytes -> BIGNUMs -----------------------------------------
  if (GetOpenSsl()->BnBin2bn(p_Modulus, static_cast<int>(p_ModulusLen), s_BnModulus) == nullptr) {
    LOG(ERROR) << "BN_bin2bn failed for modulus";
    goto fail;
  }
  if (GetOpenSsl()->BnBin2bn(p_PublicExponent, static_cast<int>(p_PublicExponentLen), s_BnPublicExponent) == nullptr) {
    LOG(ERROR) << "BN_bin2bn failed for public exponent";
    goto fail;
  }

  // --- Build OSSL_PARAM array -----------------------------------------------
  if (GetOpenSsl()->OsslParamBldPushBn(s_ParamsBuild, "n", s_BnModulus) != 1) {
    LOG(ERROR) << "OSSL_PARAM_BLD_push_BN";
    goto fail;
  }
  if (GetOpenSsl()->OsslParamBldPushBn(s_ParamsBuild, "e", s_BnPublicExponent) != 1) {
    LOG(ERROR) << "OSSL_PARAM_BLD_push_BN";
    goto fail;
  }
  if (GetOpenSsl()->OsslParamBldPushBn(s_ParamsBuild, "d", nullptr) != 1) {
    LOG(ERROR) << "OSSL_PARAM_BLD_push_BN";
    goto fail;
  }
  s_Params = GetOpenSsl()->OsslParamBldToParam(s_ParamsBuild);
  if (s_Params == nullptr) {
    LOG(ERROR) << "OSSL_PARAM_BLD_to_param";
    goto fail;
  }

  OSSL_PARAM_BLD_free(s_ParamsBuild);
  s_ParamsBuild = nullptr;
  BN_free(s_BnModulus);
  s_BnModulus = nullptr;
  BN_free(s_BnPublicExponent);
  s_BnPublicExponent = nullptr;

  // --- Construct the EVP_PKEY -----------------------------------------------
  s_Ctx = GetOpenSsl()->EvpPkeyCtxNewFromName(nullptr, "RSA", nullptr);

  if (GetOpenSsl()->EvpPkeyFromdataInit(s_Ctx) != 1) {
    LOG(ERROR) << "EVP_PKEY_fromdata_init";
    goto fail;
  }

  if (GetOpenSsl()->EvpPkeyFromdata(s_Ctx, &s_Pkey, EVP_PKEY_KEYPAIR, s_Params) != 1) {
    LOG(ERROR) << "EVP_PKEY_fromdata";
    goto fail;
  }

  OSSL_PARAM_free(s_Params);
  s_Params = nullptr;

  // For RSA_NO_PADDING the input must be exactly the key size in bytes. Padded
  // modes (PKCS#1, OAEP) accept shorter inputs, so the check is skipped for
  // those. EVP_PKEY_get_bits returns -1 on error.
  if (p_Padding == RSA_NO_PADDING) {
    const int s_KeyBits{GetOpenSsl()->EvpPkeyGetBits(s_Pkey)};
    if (s_KeyBits <= 0) {
      LOG(ERROR) << "EVP_PKEY_get_bits";
      goto fail;
    }
    const size_t s_KeyBytes{(static_cast<size_t>(s_KeyBits) + 7) / 8};
    if (s_KeyBytes != p_InputLen) {
      LOG(ERROR) << "Input length does not match RSA key size";
      goto fail;
    }
  }

  // --- Perform the encryption -----------------------------------------------
  s_EncCtx = GetOpenSsl()->EvpPkeyCtxNew(s_Pkey, nullptr);
  if (s_EncCtx == nullptr) {
    LOG(ERROR) << "EVP_PKEY_CTX_new";
    goto fail;
  }

  if (GetOpenSsl()->EvpPkeyEncryptInit(s_EncCtx) != 1) {
    LOG(ERROR) << "EVP_PKEY_encrypt_init";
    goto fail;
  }

  if (GetOpenSsl()->EvpPkeyCtxSetRsaPadding(s_EncCtx, p_Padding) != 1) {
    LOG(ERROR) << "EVP_PKEY_CTX_set_rsa_padding";
    goto fail;
  }

  if (GetOpenSsl()->EvpPkeyEncrypt(s_EncCtx, p_Output.data(), &p_OutputLen, p_Input, p_InputLen) != 1) {
    LOG(ERROR) << "EVP_PKEY_encrypt";
    goto fail;
  }

  // --- Success cleanup ------------------------------------------------------
  EVP_PKEY_CTX_free(s_EncCtx);
  s_EncCtx = nullptr;
  EVP_PKEY_CTX_free(s_Ctx);
  s_Ctx = nullptr;
  EVP_PKEY_free(s_Pkey);
  s_Pkey = nullptr;

  // Trim the output vector to the actual ciphertext length.
  p_Output.resize(p_OutputLen);

  return true;

fail:
  // --- Failure cleanup ------------------------------------------------------
  std::vector<unsigned char>().swap(p_Output);

  OSSL_PARAM_free(s_Params);
  s_Params = nullptr;

  BN_free(s_BnModulus);
  s_BnModulus = nullptr;
  BN_free(s_BnPublicExponent);
  s_BnPublicExponent = nullptr;

  EVP_PKEY_CTX_free(s_EncCtx);
  s_EncCtx = nullptr;
  EVP_PKEY_CTX_free(s_Ctx);
  s_Ctx = nullptr;

  EVP_PKEY_free(s_Pkey);
  s_Pkey = nullptr;

  if (s_ParamsBuild != nullptr) {
    OSSL_PARAM_BLD_free(s_ParamsBuild);
    s_ParamsBuild = nullptr;
  }

  return false;
}

/*
 * @brief Decrypts data with an RSA private key.
 *
 * Key construction follows the same OSSL_PARAM_BLD flow as
 * RsaPublicEncrypt(), except that the private exponent (d) is pushed as a
 * real BIGNUM instead of nullptr so that the resulting EVP_PKEY can perform
 * private-key operations.
 * The caller selects the padding mode:
 *   - RSA_PKCS1_PADDING      - PKCS#1 v1.5.
 *   - RSA_NO_PADDING         - Raw RSA (input must be exactly key-size).
 *   - RSA_PKCS1_OAEP_PADDING - OAEP.
 *
 * The output vector is pre-allocated to @p p_OutputLen bytes (normally the
 * modulus size). After EVP_PKEY_decrypt writes the plaintext, the vector is
 * resized to the actual plaintext length.
 *
 * @param p_Modulus
 *     Raw big-endian modulus (n).
 * @param p_ModulusLen
 *     Length of the modulus.
 * @param p_PublicExponent
 *     Raw big-endian public exponent (e).
 * @param p_PublicExponentLen
 *     Length of the public exponent.
 * @param p_PrivateExponent
 *     Raw big-endian private exponent (d).
 * @param p_PrivateExponentLen
 *     Length of the private exponent.
 * @param p_Input
 *     Ciphertext to decrypt.
 * @param p_InputLen
 *     Length of ciphertext.
 * @param p_Output
 *     [out] Receives the plaintext.
 * @param p_OutputLen
 *     Expected plaintext buffer length (usually key-size).
 * @param p_Padding
 *     RSA padding mode (RSA_PKCS1_PADDING, etc.).
 * @return true on success.
 */
bool RsaPrivateDecrypt(const unsigned char *p_Modulus, size_t p_ModulusLen, const unsigned char *p_PublicExponent, size_t p_PublicExponentLen, const unsigned char *p_PrivateExponent, size_t p_PrivateExponentLen, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output, size_t p_OutputLen, int32_t p_Padding) {
  bool s_ArgError{false};

  if (p_Modulus == nullptr) {
    LOG(ERROR) << "Modulus data is NULL";
    s_ArgError = true;
  }
  if (p_ModulusLen == 0) {
    LOG(ERROR) << "Modulus length is zero";
    s_ArgError = true;
  }
  if (p_PublicExponent == nullptr) {
    LOG(ERROR) << "Public Exponent data is NULL";
    s_ArgError = true;
  }
  if (p_PublicExponentLen == 0) {
    LOG(ERROR) << "Public Exponent length is zero";
    s_ArgError = true;
  }
  if (p_PrivateExponent == nullptr) {
    LOG(ERROR) << "Private Exponent data is NULL";
    s_ArgError = true;
  }
  if (p_PrivateExponentLen == 0) {
    LOG(ERROR) << "Private Exponent length is zero";
    s_ArgError = true;
  }
  if (p_Input == nullptr) {
    LOG(ERROR) << "Input data is NULL";
    s_ArgError = true;
  }
  if (p_InputLen == 0) {
    LOG(ERROR) << "Input length is zero";
    s_ArgError = true;
  }
  if (p_OutputLen == 0) {
    LOG(ERROR) << "Output length is zero";
    s_ArgError = true;
  }
  // Only the three padding modes relevant to decryption are accepted. Other
  // padding modes (X9.31, PSS, TLS) are signature-only and would cause
  // EVP_PKEY_decrypt to fail.
  if (p_Padding != RSA_PKCS1_PADDING && p_Padding != RSA_NO_PADDING && p_Padding != RSA_PKCS1_OAEP_PADDING) {
    LOG(ERROR) << "Invalid padding option";
    s_ArgError = true;
  }
  // Pre-resize overlap check (input may alias existing vector storage).
  if (BuffersOverlap(p_Input, p_InputLen, p_Output)) {
    LOG(ERROR) << "Input and output buffers overlap";
    return false;
  }

  // Clear any existing vector contents before the early return on argument
  // error; capacity is retained so retry loops do not reallocate.
  p_Output.clear();

  if (s_ArgError) {
    return false;
  }

  // --- Resource allocation --------------------------------------------------
  EVP_PKEY_CTX *s_Ctx{nullptr};
  EVP_PKEY_CTX *s_DecCtx{nullptr};
  EVP_PKEY *s_Pkey{GetOpenSsl()->EvpPkeyNew()};
  BIGNUM *s_BnModulus{GetOpenSsl()->BnNew()};
  BIGNUM *s_BnPublicExponent{GetOpenSsl()->BnNew()};
  BIGNUM *s_BnPrivateExponent{GetOpenSsl()->BnNew()};
  OSSL_PARAM_BLD *s_ParamsBuild{GetOpenSsl()->OsslParamBldNew()};
  OSSL_PARAM *s_Params{nullptr};
  p_Output.resize(p_OutputLen, '\0');
  // Post-resize overlap check: the allocator may have returned a block that
  // now overlaps the input pointer.
  if (BuffersOverlap(p_Input, p_InputLen, p_Output)) {
    LOG(ERROR) << "Input and output buffers overlap";
    return false;
  }

  if (s_Pkey == nullptr) {
    LOG(ERROR) << "EVP_PKEY_new";
    goto fail;
  }
  if (s_BnModulus == nullptr) {
    LOG(ERROR) << "BN_new";
    goto fail;
  }
  if (s_BnPublicExponent == nullptr) {
    LOG(ERROR) << "BN_new";
    goto fail;
  }
  if (s_BnPrivateExponent == nullptr) {
    LOG(ERROR) << "BN_new";
    goto fail;
  }
  if (s_ParamsBuild == nullptr) {
    LOG(ERROR) << "OSSL_PARAM_BLD_new";
    goto fail;
  }

  // --- Convert raw bytes -> BIGNUMs -----------------------------------------
  if (GetOpenSsl()->BnBin2bn(p_Modulus, static_cast<int>(p_ModulusLen), s_BnModulus) == nullptr) {
    LOG(ERROR) << "BN_bin2bn failed for modulus";
    goto fail;
  }
  if (GetOpenSsl()->BnBin2bn(p_PublicExponent, static_cast<int>(p_PublicExponentLen), s_BnPublicExponent) == nullptr) {
    LOG(ERROR) << "BN_bin2bn failed for public exponent";
    goto fail;
  }
  if (GetOpenSsl()->BnBin2bn(p_PrivateExponent, static_cast<int>(p_PrivateExponentLen), s_BnPrivateExponent) == nullptr) {
    LOG(ERROR) << "BN_bin2bn failed for private exponent";
    goto fail;
  }

  // --- Build OSSL_PARAM array -----------------------------------------------
  if (GetOpenSsl()->OsslParamBldPushBn(s_ParamsBuild, "n", s_BnModulus) != 1) {
    LOG(ERROR) << "OSSL_PARAM_BLD_push_BN";
    goto fail;
  }
  if (GetOpenSsl()->OsslParamBldPushBn(s_ParamsBuild, "e", s_BnPublicExponent) != 1) {
    LOG(ERROR) << "OSSL_PARAM_BLD_push_BN";
    goto fail;
  }
  if (GetOpenSsl()->OsslParamBldPushBn(s_ParamsBuild, "d", s_BnPrivateExponent) != 1) {
    LOG(ERROR) << "OSSL_PARAM_BLD_push_BN";
    goto fail;
  }
  s_Params = GetOpenSsl()->OsslParamBldToParam(s_ParamsBuild);
  if (s_Params == nullptr) {
    LOG(ERROR) << "OSSL_PARAM_BLD_to_param";
    goto fail;
  }

  OSSL_PARAM_BLD_free(s_ParamsBuild);
  s_ParamsBuild = nullptr;
  BN_free(s_BnModulus);
  s_BnModulus = nullptr;
  BN_free(s_BnPublicExponent);
  s_BnPublicExponent = nullptr;
  BN_free(s_BnPrivateExponent);
  s_BnPrivateExponent = nullptr;

  // --- Construct the EVP_PKEY -----------------------------------------------
  s_Ctx = GetOpenSsl()->EvpPkeyCtxNewFromName(nullptr, "RSA", nullptr);

  if (GetOpenSsl()->EvpPkeyFromdataInit(s_Ctx) != 1) {
    LOG(ERROR) << "EVP_PKEY_fromdata_init";
    goto fail;
  }

  if (GetOpenSsl()->EvpPkeyFromdata(s_Ctx, &s_Pkey, EVP_PKEY_KEYPAIR, s_Params) != 1) {
    LOG(ERROR) << "EVP_PKEY_fromdata";
    goto fail;
  }

  OSSL_PARAM_free(s_Params);
  s_Params = nullptr;

  // For RSA_NO_PADDING the input must be exactly the key size in bytes. Padded
  // modes (PKCS#1, OAEP) accept shorter inputs, so the check is skipped for
  // those. EVP_PKEY_get_bits returns -1 on error.
  if (p_Padding == RSA_NO_PADDING) {
    const int s_KeyBits{GetOpenSsl()->EvpPkeyGetBits(s_Pkey)};
    if (s_KeyBits <= 0) {
      LOG(ERROR) << "EVP_PKEY_get_bits";
      goto fail;
    }
    const size_t s_KeyBytes{(static_cast<size_t>(s_KeyBits) + 7) / 8};
    if (s_KeyBytes != p_InputLen) {
      LOG(ERROR) << "Input length does not match RSA key size";
      goto fail;
    }
  }

  // --- Perform the decryption -----------------------------------------------
  s_DecCtx = GetOpenSsl()->EvpPkeyCtxNew(s_Pkey, nullptr);
  if (s_DecCtx == nullptr) {
    LOG(ERROR) << "EVP_PKEY_CTX_new";
    goto fail;
  }

  if (GetOpenSsl()->EvpPkeyDecryptInit(s_DecCtx) != 1) {
    LOG(ERROR) << "EVP_PKEY_decrypt_init";
    goto fail;
  }

  if (GetOpenSsl()->EvpPkeyCtxSetRsaPadding(s_DecCtx, p_Padding) != 1) {
    LOG(ERROR) << "EVP_PKEY_CTX_set_rsa_padding";
    goto fail;
  }

  if (GetOpenSsl()->EvpPkeyDecrypt(s_DecCtx, p_Output.data(), &p_OutputLen, p_Input, p_InputLen) != 1) {
    LOG(ERROR) << "EVP_PKEY_decrypt";
    goto fail;
  }

  // --- Success cleanup ------------------------------------------------------
  EVP_PKEY_CTX_free(s_DecCtx);
  s_DecCtx = nullptr;
  EVP_PKEY_CTX_free(s_Ctx);
  s_Ctx = nullptr;
  EVP_PKEY_free(s_Pkey);
  s_Pkey = nullptr;

  // Trim the output vector to the actual plaintext length.
  p_Output.resize(p_OutputLen);

  return true;

fail:
  // --- Failure cleanup ------------------------------------------------------
  std::vector<unsigned char>().swap(p_Output);

  OSSL_PARAM_free(s_Params);
  s_Params = nullptr;

  BN_free(s_BnModulus);
  s_BnModulus = nullptr;
  BN_free(s_BnPublicExponent);
  s_BnPublicExponent = nullptr;
  BN_free(s_BnPrivateExponent);
  s_BnPrivateExponent = nullptr;

  EVP_PKEY_CTX_free(s_DecCtx);
  s_DecCtx = nullptr;
  EVP_PKEY_CTX_free(s_Ctx);
  s_Ctx = nullptr;

  EVP_PKEY_free(s_Pkey);
  s_Pkey = nullptr;

  if (s_ParamsBuild != nullptr) {
    OSSL_PARAM_BLD_free(s_ParamsBuild);
    s_ParamsBuild = nullptr;
  }

  return false;
}

// ============================================================================
// AES-ECB
// ============================================================================

/*
 * @brief Encrypts data using AES in ECB mode.
 *
 * ECB processes each 16-byte block independently. It is deterministic
 * (identical blocks produce identical ciphertext) and does not use an
 * initialisation vector or block chaining.
 *
 * @param p_Key
 *     AES key (16, 24, or 32 bytes).
 * @param p_KeyLen
 *     Key length selector.
 * @param p_Input
 *     Plaintext (length must be a multiple of 16 when padding is disabled).
 * @param p_InputLen
 *     Input length in bytes.
 * @param p_Output
 *     [out] Ciphertext.
 * @param p_Padding
 *     0 = no padding, 1 = PKCS#7 padding.
 * @return Number of ciphertext bytes produced, or 0 on failure.
 */
size_t AesEncryptEcb(const unsigned char *p_Key, size_t p_KeyLen, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output, int32_t p_Padding) {
  bool s_ArgError{false};

  if (p_Key == nullptr) {
    LOG(ERROR) << "Key data is NULL";
    s_ArgError = true;
  }
  if (p_KeyLen == 0) {
    LOG(ERROR) << "Key length is zero";
    s_ArgError = true;
  }
  if (p_KeyLen != c_Aes128KeySizeBytes_ && p_KeyLen != c_Aes192KeySizeBytes_ && p_KeyLen != c_Aes256KeySizeBytes_) {
    LOG(ERROR) << "Key length is invalid";
    s_ArgError = true;
  }
  if (p_Input == nullptr) {
    LOG(ERROR) << "Input data is NULL";
    s_ArgError = true;
  }
  if (p_InputLen == 0) {
    LOG(ERROR) << "Input length is zero";
    s_ArgError = true;
  }
  if (p_Padding != 0 && p_Padding != 1) {
    LOG(ERROR) << "Invalid padding option";
    s_ArgError = true;
  }
  if (BuffersOverlap(p_Input, p_InputLen, p_Output)) {
    LOG(ERROR) << "Input and output buffers overlap";
    return 0;
  }

  // Capacity is retained so retry loops do not reallocate.
  p_Output.clear();

  if (s_ArgError) {
    return 0;
  }

  EVP_CIPHER_CTX *s_Ctx{GetOpenSsl()->EvpCipherCtxNew()};
  int32_t s_Len{0};
  int32_t s_CiphertextLen{0};
  // Pre-allocate to the block-aligned input size. This is the maximum possible
  // ciphertext length without padding; with padding an additional block may be
  // produced, but EVP_EncryptFinal_ex handles that internally and we resize
  // afterwards.
  size_t s_Expected{AlignUp(p_InputLen, static_cast<size_t>(AES_BLOCK_SIZE))};
  p_Output.resize(s_Expected);
  if (BuffersOverlap(p_Input, p_InputLen, p_Output)) {
    LOG(ERROR) << "Input and output buffers overlap";
    return 0;
  }

  // Select the cipher variant based on key length.
  const EVP_CIPHER *s_Cipher{nullptr};
  if (p_KeyLen == c_Aes128KeySizeBytes_) {
    s_Cipher = EVP_aes_128_ecb();
  } else if (p_KeyLen == c_Aes192KeySizeBytes_) {
    s_Cipher = EVP_aes_192_ecb();
  } else if (p_KeyLen == c_Aes256KeySizeBytes_) {
    s_Cipher = EVP_aes_256_ecb();
  } else {
    LOG(ERROR) << "Unknown key size";
    goto fail;
  }

  if (s_Ctx == nullptr) {
    LOG(ERROR) << "EVP_CIPHER_CTX_new";
    goto fail;
  }

  // ECB does not use an IV - pass nullptr for the IV parameter.
  if (GetOpenSsl()->EvpEncryptInitEx(s_Ctx, s_Cipher, nullptr, p_Key, nullptr) != 1) {
    LOG(ERROR) << "EVP_EncryptInit_ex";
    goto fail;
  }

  if (GetOpenSsl()->EvpCipherCtxSetPadding(s_Ctx, p_Padding) != 1) {
    LOG(ERROR) << "EVP_CIPHER_CTX_set_padding";
    goto fail;
  }

  if (GetOpenSsl()->EvpEncryptUpdate(s_Ctx, p_Output.data(), &s_Len, p_Input, p_InputLen) != 1) {
    LOG(ERROR) << "EVP_EncryptUpdate";
    goto fail;
  }
  s_CiphertextLen = s_Len;

  // Finalise - this may produce an additional PKCS#7 padding block.
  if (GetOpenSsl()->EvpEncryptFinalEx(s_Ctx, p_Output.data() + s_Len, &s_Len) != 1) {
    LOG(ERROR) << "EVP_EncryptFinal_ex";
    goto fail;
  }
  s_CiphertextLen += s_Len;

  EVP_CIPHER_CTX_free(s_Ctx);
  s_Ctx = nullptr;

  if (s_CiphertextLen < 0) {
    goto fail;
  }

  p_Output.resize(s_CiphertextLen);
  return s_CiphertextLen;

fail:
  std::vector<unsigned char>().swap(p_Output);

  EVP_CIPHER_CTX_free(s_Ctx);
  s_Ctx = nullptr;

  return 0;
}

/*
 * @brief Decrypts AES-ECB ciphertext.
 *
 * Symmetric counterpart to AesEncryptEcb(). See that function for design
 * notes.
 *
 * @param p_Key
 *     AES key.
 * @param p_KeyLen
 *     Key length (16, 24, or 32 bytes).
 * @param p_Input
 *     Ciphertext.
 * @param p_InputLen
 *     Ciphertext length.
 * @param p_Output
 *     [out] Plaintext.
 * @param p_Padding
 *     0 = no padding, 1 = PKCS#7 padding.
 * @return Number of plaintext bytes, or 0 on failure.
 */
size_t AesDecryptEcb(const unsigned char *p_Key, size_t p_KeyLen, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output, int32_t p_Padding) {
  bool s_ArgError{false};

  if (p_Key == nullptr) {
    LOG(ERROR) << "Key data is NULL";
    s_ArgError = true;
  }
  if (p_KeyLen == 0) {
    LOG(ERROR) << "Key length is zero";
    s_ArgError = true;
  }
  if (p_KeyLen != c_Aes128KeySizeBytes_ && p_KeyLen != c_Aes192KeySizeBytes_ && p_KeyLen != c_Aes256KeySizeBytes_) {
    LOG(ERROR) << "Key length is invalid";
    s_ArgError = true;
  }
  if (p_Input == nullptr) {
    LOG(ERROR) << "Input data is NULL";
    s_ArgError = true;
  }
  if (p_InputLen == 0) {
    LOG(ERROR) << "Input length is zero";
    s_ArgError = true;
  }
  if (p_Padding != 0 && p_Padding != 1) {
    LOG(ERROR) << "Invalid padding option";
    s_ArgError = true;
  }
  if (BuffersOverlap(p_Input, p_InputLen, p_Output)) {
    LOG(ERROR) << "Input and output buffers overlap";
    return 0;
  }

  // Capacity is retained so retry loops do not reallocate.
  p_Output.clear();

  if (s_ArgError) {
    return 0;
  }

  EVP_CIPHER_CTX *s_Ctx{GetOpenSsl()->EvpCipherCtxNew()};
  int32_t s_Len{0};
  int32_t s_PlaintextLen{0};
  size_t s_Expected{AlignUp(p_InputLen, static_cast<size_t>(AES_BLOCK_SIZE))};
  p_Output.resize(s_Expected);
  if (BuffersOverlap(p_Input, p_InputLen, p_Output)) {
    LOG(ERROR) << "Input and output buffers overlap";
    return 0;
  }

  const EVP_CIPHER *s_Cipher{nullptr};
  if (p_KeyLen == c_Aes128KeySizeBytes_) {
    s_Cipher = EVP_aes_128_ecb();
  } else if (p_KeyLen == c_Aes192KeySizeBytes_) {
    s_Cipher = EVP_aes_192_ecb();
  } else if (p_KeyLen == c_Aes256KeySizeBytes_) {
    s_Cipher = EVP_aes_256_ecb();
  } else {
    LOG(ERROR) << "Unknown key size";
    goto fail;
  }

  if (s_Ctx == nullptr) {
    LOG(ERROR) << "EVP_CIPHER_CTX_new";
    goto fail;
  }

  if (GetOpenSsl()->EvpDecryptInitEx(s_Ctx, s_Cipher, nullptr, p_Key, nullptr) != 1) {
    LOG(ERROR) << "EVP_DecryptInit_ex";
    goto fail;
  }

  if (GetOpenSsl()->EvpCipherCtxSetPadding(s_Ctx, p_Padding) != 1) {
    LOG(ERROR) << "EVP_CIPHER_CTX_set_padding";
    goto fail;
  }

  if (GetOpenSsl()->EvpDecryptUpdate(s_Ctx, p_Output.data(), &s_Len, p_Input, p_InputLen) != 1) {
    LOG(ERROR) << "EVP_DecryptUpdate";
    goto fail;
  }
  s_PlaintextLen = s_Len;

  if (GetOpenSsl()->EvpDecryptFinalEx(s_Ctx, p_Output.data() + s_Len, &s_Len) != 1) {
    LOG(ERROR) << "EVP_DecryptFinal_ex";
    goto fail;
  }
  s_PlaintextLen += s_Len;

  EVP_CIPHER_CTX_free(s_Ctx);
  s_Ctx = nullptr;

  if (s_PlaintextLen < 0) {
    goto fail;
  }

  p_Output.resize(s_PlaintextLen);
  return s_PlaintextLen;

fail:
  std::vector<unsigned char>().swap(p_Output);

  EVP_CIPHER_CTX_free(s_Ctx);
  s_Ctx = nullptr;

  return 0;
}

// ============================================================================
// AES-CBC
// ============================================================================

/*
 * @brief Encrypts data using AES in CBC mode.
 *
 * CBC chains each block to the previous ciphertext block via XOR, requiring an
 * initialisation vector (IV) of AES_BLOCK_SIZE (16) bytes. The IV does not
 * need to be secret but must be unique per encryption with the same key.
 *
 * @param p_Key
 *     AES key.
 * @param p_KeyLen
 *     Key length (16, 24, or 32 bytes).
 * @param p_Iv
 *     Initialisation vector (16 bytes).
 * @param p_Input
 *     Plaintext.
 * @param p_InputLen
 *     Input length.
 * @param p_Output
 *     [out] Ciphertext.
 * @param p_Padding
 *     0 = no padding, 1 = PKCS#7 padding.
 * @return Number of ciphertext bytes, or 0 on failure.
 */
size_t AesEncryptCbc(const unsigned char *p_Key, size_t p_KeyLen, const unsigned char *p_Iv, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output, int32_t p_Padding) {
  bool s_ArgError{false};

  if (p_Key == nullptr) {
    LOG(ERROR) << "Key data is NULL";
    s_ArgError = true;
  }
  if (p_KeyLen == 0) {
    LOG(ERROR) << "Key length is zero";
    s_ArgError = true;
  }
  if (p_KeyLen != c_Aes128KeySizeBytes_ && p_KeyLen != c_Aes192KeySizeBytes_ && p_KeyLen != c_Aes256KeySizeBytes_) {
    LOG(ERROR) << "Key length is invalid";
    s_ArgError = true;
  }
  if (p_Iv == nullptr) {
    LOG(ERROR) << "IV is NULL";
    s_ArgError = true;
  }
  if (p_Input == nullptr) {
    LOG(ERROR) << "Input data is NULL";
    s_ArgError = true;
  }
  if (p_InputLen == 0) {
    LOG(ERROR) << "Input length is zero";
    s_ArgError = true;
  }
  if (p_Padding != 0 && p_Padding != 1) {
    LOG(ERROR) << "Invalid padding option";
    s_ArgError = true;
  }
  if (BuffersOverlap(p_Input, p_InputLen, p_Output)) {
    LOG(ERROR) << "Input and output buffers overlap";
    return 0;
  }

  // Capacity is retained so retry loops do not reallocate.
  p_Output.clear();

  if (s_ArgError) {
    return 0;
  }

  EVP_CIPHER_CTX *s_Ctx{GetOpenSsl()->EvpCipherCtxNew()};
  int32_t s_Len{0};
  int32_t s_CiphertextLen{0};
  size_t s_Expected{AlignUp(p_InputLen, static_cast<size_t>(AES_BLOCK_SIZE))};
  p_Output.resize(s_Expected);
  if (BuffersOverlap(p_Input, p_InputLen, p_Output)) {
    LOG(ERROR) << "Input and output buffers overlap";
    return 0;
  }

  const EVP_CIPHER *s_Cipher{nullptr};
  if (p_KeyLen == c_Aes128KeySizeBytes_) {
    s_Cipher = EVP_aes_128_cbc();
  } else if (p_KeyLen == c_Aes192KeySizeBytes_) {
    s_Cipher = EVP_aes_192_cbc();
  } else if (p_KeyLen == c_Aes256KeySizeBytes_) {
    s_Cipher = EVP_aes_256_cbc();
  } else {
    LOG(ERROR) << "Unknown key size";
    goto fail;
  }

  if (s_Ctx == nullptr) {
    LOG(ERROR) << "EVP_CIPHER_CTX_new";
    goto fail;
  }

  if (GetOpenSsl()->EvpEncryptInitEx(s_Ctx, s_Cipher, nullptr, p_Key, p_Iv) != 1) {
    LOG(ERROR) << "EVP_EncryptInit_ex";
    goto fail;
  }

  if (GetOpenSsl()->EvpCipherCtxSetPadding(s_Ctx, p_Padding) != 1) {
    LOG(ERROR) << "EVP_CIPHER_CTX_set_padding";
    goto fail;
  }

  if (GetOpenSsl()->EvpEncryptUpdate(s_Ctx, p_Output.data(), &s_Len, p_Input, p_InputLen) != 1) {
    LOG(ERROR) << "EVP_EncryptUpdate";
    goto fail;
  }
  s_CiphertextLen = s_Len;

  if (GetOpenSsl()->EvpEncryptFinalEx(s_Ctx, p_Output.data() + s_Len, &s_Len) != 1) {
    LOG(ERROR) << "EVP_EncryptFinal_ex";
    goto fail;
  }
  s_CiphertextLen += s_Len;

  EVP_CIPHER_CTX_free(s_Ctx);
  s_Ctx = nullptr;

  if (s_CiphertextLen < 0) {
    goto fail;
  }
  p_Output.resize(s_CiphertextLen);

  return s_CiphertextLen;

fail:
  std::vector<unsigned char>().swap(p_Output);

  EVP_CIPHER_CTX_free(s_Ctx);
  s_Ctx = nullptr;

  return 0;
}

/*
 * @brief Decrypts AES-CBC ciphertext.
 *
 * Symmetric counterpart to AesEncryptCbc().
 *
 * @param p_Key
 *     AES key.
 * @param p_KeyLen
 *     Key length (16, 24, or 32 bytes).
 * @param p_Iv
 *     Initialisation vector (16 bytes).
 * @param p_Input
 *     Ciphertext.
 * @param p_InputLen
 *     Ciphertext length.
 * @param p_Output
 *     [out] Plaintext.
 * @param p_Padding
 *     0 = no padding, 1 = PKCS#7 padding.
 * @return Number of plaintext bytes, or 0 on failure.
 */
size_t AesDecryptCbc(const unsigned char *p_Key, size_t p_KeyLen, const unsigned char *p_Iv, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output, int32_t p_Padding) {
  bool s_ArgError{false};

  if (p_Key == nullptr) {
    LOG(ERROR) << "Key data is NULL";
    s_ArgError = true;
  }
  if (p_KeyLen == 0) {
    LOG(ERROR) << "Key length is zero";
    s_ArgError = true;
  }
  if (p_KeyLen != c_Aes128KeySizeBytes_ && p_KeyLen != c_Aes192KeySizeBytes_ && p_KeyLen != c_Aes256KeySizeBytes_) {
    LOG(ERROR) << "Key length is invalid";
    s_ArgError = true;
  }
  if (p_Iv == nullptr) {
    LOG(ERROR) << "IV is NULL";
    s_ArgError = true;
  }
  if (p_Input == nullptr) {
    LOG(ERROR) << "Input data is NULL";
    s_ArgError = true;
  }
  if (p_InputLen == 0) {
    LOG(ERROR) << "Input length is zero";
    s_ArgError = true;
  }
  if (p_Padding != 0 && p_Padding != 1) {
    LOG(ERROR) << "Invalid padding option";
    s_ArgError = true;
  }
  if (BuffersOverlap(p_Input, p_InputLen, p_Output)) {
    LOG(ERROR) << "Input and output buffers overlap";
    return 0;
  }

  // Capacity is retained so retry loops do not reallocate.
  p_Output.clear();

  if (s_ArgError) {
    return 0;
  }

  EVP_CIPHER_CTX *s_Ctx{GetOpenSsl()->EvpCipherCtxNew()};
  int32_t s_Len{0};
  int32_t s_PlaintextLen{0};
  size_t s_Expected{AlignUp(p_InputLen, static_cast<size_t>(AES_BLOCK_SIZE))};
  p_Output.resize(s_Expected);
  if (BuffersOverlap(p_Input, p_InputLen, p_Output)) {
    LOG(ERROR) << "Input and output buffers overlap";
    return 0;
  }

  const EVP_CIPHER *s_Cipher{nullptr};
  if (p_KeyLen == c_Aes128KeySizeBytes_) {
    s_Cipher = EVP_aes_128_cbc();
  } else if (p_KeyLen == c_Aes192KeySizeBytes_) {
    s_Cipher = EVP_aes_192_cbc();
  } else if (p_KeyLen == c_Aes256KeySizeBytes_) {
    s_Cipher = EVP_aes_256_cbc();
  } else {
    LOG(ERROR) << "Unknown key size";
    goto fail;
  }

  if (s_Ctx == nullptr) {
    LOG(ERROR) << "EVP_CIPHER_CTX_new";
    goto fail;
  }

  if (GetOpenSsl()->EvpDecryptInitEx(s_Ctx, s_Cipher, nullptr, p_Key, p_Iv) != 1) {
    LOG(ERROR) << "EVP_DecryptInit_ex";
    goto fail;
  }

  if (GetOpenSsl()->EvpCipherCtxSetPadding(s_Ctx, p_Padding) != 1) {
    LOG(ERROR) << "EVP_CIPHER_CTX_set_padding";
    goto fail;
  }

  if (GetOpenSsl()->EvpDecryptUpdate(s_Ctx, p_Output.data(), &s_Len, p_Input, p_InputLen) != 1) {
    LOG(ERROR) << "EVP_DecryptUpdate";
    goto fail;
  }
  s_PlaintextLen = s_Len;

  if (GetOpenSsl()->EvpDecryptFinalEx(s_Ctx, p_Output.data() + s_Len, &s_Len) != 1) {
    LOG(ERROR) << "EVP_DecryptFinal_ex";
    goto fail;
  }
  s_PlaintextLen += s_Len;

  EVP_CIPHER_CTX_free(s_Ctx);
  s_Ctx = nullptr;

  if (s_PlaintextLen < 0) {
    goto fail;
  }

  p_Output.resize(s_PlaintextLen);
  return s_PlaintextLen;

fail:
  std::vector<unsigned char>().swap(p_Output);

  EVP_CIPHER_CTX_free(s_Ctx);
  s_Ctx = nullptr;

  return 0;
}

// ============================================================================
// AES-XTS
// ============================================================================

/*
 * @brief Encrypts data using AES in XTS mode.
 *
 * XTS (XEX-based Tweaked-codebook with ciphertext Stealing) is designed for
 * storage-level encryption of individual blocks or sectors.
 *
 * XTS only supports 128-bit and 256-bit keys. The actual key material is twice
 * the AES key size (two independent sub-keys), but the constant names
 * (`c_Aes128KeySizeBytes_`, `c_Aes256KeySizeBytes_`) refer to the sub-key size
 * for clarity.
 *
 * @param p_Key
 *     AES-XTS key (32 or 64 bytes - two sub-keys).
 * @param p_KeyLen
 *     Sub-key length (16 or 32 bytes).
 * @param p_Iv
 *     Tweak value (16 bytes).
 * @param p_Input
 *     Plaintext.
 * @param p_InputLen
 *     Input length.
 * @param p_Output
 *     [out] Ciphertext.
 * @param p_Padding
 *     0 = no padding, 1 = PKCS#7 padding.
 * @return Number of ciphertext bytes, or 0 on failure.
 */
size_t AesEncryptXts(const unsigned char *p_Key, size_t p_KeyLen, const unsigned char *p_Iv, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output, int32_t p_Padding) {
  bool s_ArgError{false};

  if (p_Key == nullptr) {
    LOG(ERROR) << "Key data is NULL";
    s_ArgError = true;
  }
  if (p_KeyLen == 0) {
    LOG(ERROR) << "Key length is zero";
    s_ArgError = true;
  }
  // XTS supports only 128 and 256-bit sub-keys (no 192-bit variant).
  if (p_KeyLen != c_Aes128KeySizeBytes_ && p_KeyLen != c_Aes256KeySizeBytes_) {
    LOG(ERROR) << "Key length is invalid";
    s_ArgError = true;
  }
  if (p_Iv == nullptr) {
    LOG(ERROR) << "IV is NULL";
    s_ArgError = true;
  }
  if (p_Input == nullptr) {
    LOG(ERROR) << "Input data is NULL";
    s_ArgError = true;
  }
  if (p_InputLen == 0) {
    LOG(ERROR) << "Input length is zero";
    s_ArgError = true;
  }
  if (p_Padding != 0 && p_Padding != 1) {
    LOG(ERROR) << "Invalid padding option";
    s_ArgError = true;
  }
  if (BuffersOverlap(p_Input, p_InputLen, p_Output)) {
    LOG(ERROR) << "Input and output buffers overlap";
    return 0;
  }

  if (s_ArgError) {
    return 0;
  }

  EVP_CIPHER_CTX *s_Ctx{GetOpenSsl()->EvpCipherCtxNew()};
  int32_t s_Len{0};
  int32_t s_CiphertextLen{0};
  size_t s_Expected{AlignUp(p_InputLen, static_cast<size_t>(AES_BLOCK_SIZE))};
  // Capacity is retained so retry loops do not reallocate.
  p_Output.clear();
  p_Output.resize(s_Expected);
  if (BuffersOverlap(p_Input, p_InputLen, p_Output)) {
    LOG(ERROR) << "Input and output buffers overlap";
    return 0;
  }

  const EVP_CIPHER *s_Cipher{nullptr};
  if (p_KeyLen == c_Aes128KeySizeBytes_) {
    s_Cipher = EVP_aes_128_xts();
  } else if (p_KeyLen == c_Aes256KeySizeBytes_) {
    s_Cipher = EVP_aes_256_xts();
  } else {
    LOG(ERROR) << "Unknown key size";
    goto fail;
  }

  if (s_Ctx == nullptr) {
    LOG(ERROR) << "EVP_CIPHER_CTX_new";
    goto fail;
  }

  if (GetOpenSsl()->EvpEncryptInitEx(s_Ctx, s_Cipher, nullptr, p_Key, p_Iv) != 1) {
    LOG(ERROR) << "EVP_EncryptInit_ex";
    goto fail;
  }

  if (GetOpenSsl()->EvpCipherCtxSetPadding(s_Ctx, p_Padding) != 1) {
    LOG(ERROR) << "EVP_CIPHER_CTX_set_padding";
    goto fail;
  }

  if (GetOpenSsl()->EvpEncryptUpdate(s_Ctx, p_Output.data(), &s_Len, p_Input, p_InputLen) != 1) {
    LOG(ERROR) << "EVP_EncryptUpdate";
    goto fail;
  }
  s_CiphertextLen = s_Len;

  if (GetOpenSsl()->EvpEncryptFinalEx(s_Ctx, p_Output.data() + s_Len, &s_Len) != 1) {
    LOG(ERROR) << "EVP_EncryptFinal_ex";
    goto fail;
  }
  s_CiphertextLen += s_Len;

  EVP_CIPHER_CTX_free(s_Ctx);
  s_Ctx = nullptr;

  if (s_CiphertextLen < 0) {
    goto fail;
  }
  p_Output.resize(s_CiphertextLen);

  return s_CiphertextLen;

fail:
  std::vector<unsigned char>().swap(p_Output);

  EVP_CIPHER_CTX_free(s_Ctx);
  s_Ctx = nullptr;

  return 0;
}

/*
 * @brief Decrypts AES-XTS ciphertext.
 *
 * Symmetric counterpart to AesEncryptXts().
 *
 * @param p_Key
 *     AES-XTS key (32 or 64 bytes).
 * @param p_KeyLen
 *     Sub-key length (16 or 32 bytes).
 * @param p_Iv
 *     Tweak value (16 bytes).
 * @param p_Input
 *     Ciphertext.
 * @param p_InputLen
 *     Ciphertext length.
 * @param p_Output
 *     [out] Plaintext.
 * @param p_Padding
 *     0 = no padding, 1 = PKCS#7 padding.
 * @return Number of plaintext bytes, or 0 on failure.
 */
size_t AesDecryptXts(const unsigned char *p_Key, size_t p_KeyLen, const unsigned char *p_Iv, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output, int32_t p_Padding) {
  bool s_ArgError{false};

  if (p_Key == nullptr) {
    LOG(ERROR) << "Key data is NULL";
    s_ArgError = true;
  }
  if (p_KeyLen == 0) {
    LOG(ERROR) << "Key length is zero";
    s_ArgError = true;
  }
  if (p_KeyLen != c_Aes128KeySizeBytes_ && p_KeyLen != c_Aes256KeySizeBytes_) {
    LOG(ERROR) << "Key length is invalid";
    s_ArgError = true;
  }
  if (p_Iv == nullptr) {
    LOG(ERROR) << "IV is NULL";
    s_ArgError = true;
  }
  if (p_Input == nullptr) {
    LOG(ERROR) << "Input data is NULL";
    s_ArgError = true;
  }
  if (p_InputLen == 0) {
    LOG(ERROR) << "Input length is zero";
    s_ArgError = true;
  }
  if (p_Padding != 0 && p_Padding != 1) {
    LOG(ERROR) << "Invalid padding option";
    s_ArgError = true;
  }
  if (BuffersOverlap(p_Input, p_InputLen, p_Output)) {
    LOG(ERROR) << "Input and output buffers overlap";
    return 0;
  }

  // Capacity is retained so retry loops do not reallocate.
  p_Output.clear();

  if (s_ArgError) {
    return 0;
  }

  EVP_CIPHER_CTX *s_Ctx{GetOpenSsl()->EvpCipherCtxNew()};
  int32_t s_Len{0};
  int32_t s_PlaintextLen{0};
  size_t s_Expected{AlignUp(p_InputLen, static_cast<size_t>(AES_BLOCK_SIZE))};
  p_Output.resize(s_Expected);
  if (BuffersOverlap(p_Input, p_InputLen, p_Output)) {
    LOG(ERROR) << "Input and output buffers overlap";
    return 0;
  }

  const EVP_CIPHER *s_Cipher{nullptr};
  if (p_KeyLen == c_Aes128KeySizeBytes_) {
    s_Cipher = EVP_aes_128_xts();
  } else if (p_KeyLen == c_Aes256KeySizeBytes_) {
    s_Cipher = EVP_aes_256_xts();
  } else {
    LOG(ERROR) << "Unknown key size";
    goto fail;
  }

  if (s_Ctx == nullptr) {
    LOG(ERROR) << "EVP_CIPHER_CTX_new";
    goto fail;
  }

  if (GetOpenSsl()->EvpDecryptInitEx(s_Ctx, s_Cipher, nullptr, p_Key, p_Iv) != 1) {
    LOG(ERROR) << "EVP_DecryptInit_ex";
    goto fail;
  }

  if (GetOpenSsl()->EvpCipherCtxSetPadding(s_Ctx, p_Padding) != 1) {
    LOG(ERROR) << "EVP_CIPHER_CTX_set_padding";
    goto fail;
  }

  if (GetOpenSsl()->EvpDecryptUpdate(s_Ctx, p_Output.data(), &s_Len, p_Input, p_InputLen) != 1) {
    LOG(ERROR) << "EVP_DecryptUpdate";
    goto fail;
  }
  s_PlaintextLen = s_Len;

  if (GetOpenSsl()->EvpDecryptFinalEx(s_Ctx, p_Output.data() + s_Len, &s_Len) != 1) {
    LOG(ERROR) << "EVP_DecryptFinal_ex";
    goto fail;
  }
  s_PlaintextLen += s_Len;

  EVP_CIPHER_CTX_free(s_Ctx);
  s_Ctx = nullptr;

  if (s_PlaintextLen < 0) {
    goto fail;
  }

  p_Output.resize(s_PlaintextLen);
  return s_PlaintextLen;

fail:
  std::vector<unsigned char>().swap(p_Output);

  EVP_CIPHER_CTX_free(s_Ctx);
  s_Ctx = nullptr;

  return 0;
}

// Returns the AES-ECB cipher variant matching the key length, or nullptr if
// the key length is invalid. Used by the CBC-CTS block loops.
static const EVP_CIPHER *GetAesEcbCipher(size_t p_KeyLen) {
  if (p_KeyLen == c_Aes128KeySizeBytes_) {
    return EVP_aes_128_ecb();
  }
  if (p_KeyLen == c_Aes192KeySizeBytes_) {
    return EVP_aes_192_ecb();
  }
  if (p_KeyLen == c_Aes256KeySizeBytes_) {
    return EVP_aes_256_ecb();
  }
  return nullptr;
}

// ============================================================================
// AES-CBC-CTS (manual implementation)
// ============================================================================

/*
 * @brief Encrypts data using AES in CBC mode with Ciphertext Stealing.
 *
 * CBC-CTS handles plaintext that is not a multiple of the block size by
 * "stealing" bytes from the previous ciphertext block rather than adding
 * padding bytes. This preserves the exact input length - the ciphertext is the
 * same size as the plaintext.
 *
 * OpenSSL does not natively expose CBC-CTS, so this function implements it
 * manually by:
 *   1. Encrypting all full blocks in CBC mode using AesEncryptEcb() for the
 *      XOR + ECB-encrypt step.
 *   2. For the partial trailing block, encrypting the current IV (which
 *      carries the chain state) in ECB mode and XOR-ing the result byte-by-
 *      byte with the trailing plaintext.
 *
 * The per-block XOR is done explicitly instead of calling AesEncryptCbc()
 * because we need the intermediate ciphertext blocks to maintain the chaining
 * state.
 *
 * @param p_Key
 *     AES key.
 * @param p_KeyLen
 *     Key length (16, 24, or 32 bytes).
 * @param p_Iv
 *     Initialisation vector (16 bytes).
 * @param p_Input
 *     Plaintext of arbitrary length.
 * @param p_InputLen
 *     Input length.
 * @param p_Output
 *     [out] Ciphertext (same length as input).
 * @return Number of ciphertext bytes, or 0 on failure.
 */
size_t AesEncryptCbcCts(const unsigned char *p_Key, size_t p_KeyLen, const unsigned char *p_Iv, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output) {
  bool s_ArgError{false};

  if (p_Key == nullptr) {
    LOG(ERROR) << "Key data is NULL";
    s_ArgError = true;
  }
  if (p_KeyLen == 0) {
    LOG(ERROR) << "Key length is zero";
    s_ArgError = true;
  }
  if (p_KeyLen != c_Aes128KeySizeBytes_ && p_KeyLen != c_Aes192KeySizeBytes_ && p_KeyLen != c_Aes256KeySizeBytes_) {
    LOG(ERROR) << "Unknown key size";
    s_ArgError = true;
  }
  if (p_Iv == nullptr) {
    LOG(ERROR) << "IV is NULL";
    s_ArgError = true;
  }
  if (p_Input == nullptr) {
    LOG(ERROR) << "Input data is NULL";
    s_ArgError = true;
  }
  if (p_InputLen == 0) {
    LOG(ERROR) << "Input length is zero";
    s_ArgError = true;
  }
  if (BuffersOverlap(p_Input, p_InputLen, p_Output)) {
    LOG(ERROR) << "Input and output buffers overlap";
    return 0;
  }

  // Capacity is retained so retry loops do not reallocate.
  p_Output.clear();

  if (s_ArgError) {
    return 0;
  }

  // Output is the same size as input (no padding expansion).
  p_Output.resize(p_InputLen);
  if (BuffersOverlap(p_Input, p_InputLen, p_Output)) {
    LOG(ERROR) << "Input and output buffers overlap";
    return 0;
  }

  // Temporary buffers for the ECB output and the chaining IV.
  std::vector<unsigned char> s_TempBlock(AES_BLOCK_SIZE);
  unsigned char s_TempIv[AES_BLOCK_SIZE]{0}; // Flawfinder: ignore - Fixed-size, AES_BLOCK_SIZE is constant (16 bytes)
  std::copy(p_Iv, p_Iv + AES_BLOCK_SIZE, s_TempIv);

  size_t s_InOffset{0};
  size_t s_OutOffset{0};

  // --- Full-block CBC loop --------------------------------------------------
  // For each full 16-byte block: XOR with the chaining IV, encrypt via ECB,
  // store the ciphertext, and update the chaining IV to the new ciphertext.
  // A single ECB context is reused for all blocks.
  EVP_CIPHER_CTX *s_Ctx{GetOpenSsl()->EvpCipherCtxNew()};
  const EVP_CIPHER *s_Cipher{GetAesEcbCipher(p_KeyLen)};
  if (s_Ctx == nullptr || s_Cipher == nullptr || GetOpenSsl()->EvpEncryptInitEx(s_Ctx, s_Cipher, nullptr, p_Key, nullptr) != 1 || GetOpenSsl()->EvpCipherCtxSetPadding(s_Ctx, 0) != 1) {
    LOG(ERROR) << "EVP encrypt init failed";
    EVP_CIPHER_CTX_free(s_Ctx);
    goto fail;
  }

  while (s_InOffset + AES_BLOCK_SIZE <= p_InputLen) {
    unsigned char s_InputBlock[AES_BLOCK_SIZE]{0}; // Flawfinder: ignore - Fixed-size, AES_BLOCK_SIZE is constant (16 bytes)
    for (size_t i{0}; i < AES_BLOCK_SIZE; ++i) {
      s_InputBlock[i] = p_Input[s_InOffset + i] ^ s_TempIv[i];
    }
    int32_t s_Len{0};
    if (GetOpenSsl()->EvpEncryptUpdate(s_Ctx, p_Output.data() + s_OutOffset, &s_Len, s_InputBlock, AES_BLOCK_SIZE) != 1 || s_Len != AES_BLOCK_SIZE) {
      LOG(ERROR) << "Error encrypting data";
      EVP_CIPHER_CTX_free(s_Ctx);
      goto fail;
    }
    std::copy(p_Output.begin() + s_OutOffset, p_Output.begin() + s_OutOffset + AES_BLOCK_SIZE, s_TempIv);
    s_InOffset += AES_BLOCK_SIZE;
    s_OutOffset += AES_BLOCK_SIZE;
  }

  EVP_CIPHER_CTX_free(s_Ctx);
  s_Ctx = nullptr;

  // --- Partial trailing block (Ciphertext stealing) -------------------------
  // Encrypt the chaining IV in ECB mode and XOR byte-by-byte with the
  // remaining plaintext. This produces a ciphertext fragment that is exactly
  // as long as the leftover plaintext.
  if (s_InOffset < p_InputLen) {
    const unsigned char *s_TailIv{(s_InOffset == AES_BLOCK_SIZE) ? p_Iv : s_TempIv};
    if (AesEncryptEcb(p_Key, p_KeyLen, s_TailIv, AES_BLOCK_SIZE, s_TempBlock, 0) != AES_BLOCK_SIZE) {
      LOG(ERROR) << "Error encrypting data";
      goto fail;
    }

    for (size_t i{0}; i < p_InputLen - s_InOffset; ++i) {
      p_Output[s_OutOffset + i] = p_Input[s_InOffset + i] ^ s_TempBlock[i];
    }
  }

  return p_Output.size();

fail:
  std::vector<unsigned char>().swap(p_Output);

  return 0;
}

/*
 * @brief Decrypts AES-CBC-CTS ciphertext.
 *
 * The decryption counterpart to AesEncryptCbcCts(). Full blocks are decrypted
 * via ECB and XOR-ed with the chaining IV. The partial trailing block is
 * recovered by encrypting (not decrypting!) the chaining IV in ECB mode and
 * XOR-ing with the ciphertext - the same stream-cipher-like operation used in
 * encryption.
 *
 * Note: the trailing-block path intentionally calls AesEncryptEcb(), not
 * AesDecryptEcb(). This is correct for CBC-CTS because the "stealing" step is
 * a simple XOR against the ECB-encrypted IV, and AES-ECB encryption is the
 * forward transformation needed to produce the keystream bytes.
 *
 * @param p_Key
 *     AES key.
 * @param p_KeyLen
 *     Key length (16, 24, or 32 bytes).
 * @param p_Iv
 *     Initialisation vector (16 bytes).
 * @param p_Input
 *     Ciphertext.
 * @param p_InputLen
 *     Ciphertext length (same as plaintext length).
 * @param p_Output
 *     [out] Plaintext.
 * @return Number of plaintext bytes, or 0 on failure.
 */
size_t AesDecryptCbcCts(const unsigned char *p_Key, size_t p_KeyLen, const unsigned char *p_Iv, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output) {
  bool s_ArgError{false};

  if (p_Key == nullptr) {
    LOG(ERROR) << "Key data is NULL";
    s_ArgError = true;
  }
  if (p_KeyLen == 0) {
    LOG(ERROR) << "Key length is zero";
    s_ArgError = true;
  }
  if (p_KeyLen != c_Aes128KeySizeBytes_ && p_KeyLen != c_Aes192KeySizeBytes_ && p_KeyLen != c_Aes256KeySizeBytes_) {
    LOG(ERROR) << "Unknown key size";
    s_ArgError = true;
  }
  if (p_Iv == nullptr) {
    LOG(ERROR) << "IV is NULL";
    s_ArgError = true;
  }
  if (p_Input == nullptr) {
    LOG(ERROR) << "Input data is NULL";
    s_ArgError = true;
  }
  if (p_InputLen == 0) {
    LOG(ERROR) << "Input length is zero";
    s_ArgError = true;
  }
  if (BuffersOverlap(p_Input, p_InputLen, p_Output)) {
    LOG(ERROR) << "Input and output buffers overlap";
    return 0;
  }

  // Capacity is retained so retry loops do not reallocate.
  p_Output.clear();

  if (s_ArgError) {
    return 0;
  }

  p_Output.resize(p_InputLen);
  if (BuffersOverlap(p_Input, p_InputLen, p_Output)) {
    LOG(ERROR) << "Input and output buffers overlap";
    return 0;
  }

  std::vector<unsigned char> s_TempBlock(AES_BLOCK_SIZE);
  unsigned char s_TempIv[AES_BLOCK_SIZE]{0}; // Flawfinder: ignore - Fixed-size, AES_BLOCK_SIZE is constant (16 bytes)
  std::copy(p_Iv, p_Iv + AES_BLOCK_SIZE, s_TempIv);

  size_t s_InOffset{0};
  size_t s_OutOffset{0};

  // --- Full-block CBC decryption --------------------------------------------
  // ECB-decrypt each block, then XOR with the chaining IV. The chaining IV for
  // the next block is the *ciphertext* of the current block (before XOR),
  // matching standard CBC semantics. A single ECB context is reused for all
  // blocks.
  EVP_CIPHER_CTX *s_Ctx{GetOpenSsl()->EvpCipherCtxNew()};
  const EVP_CIPHER *s_Cipher{GetAesEcbCipher(p_KeyLen)};
  if (s_Ctx == nullptr || s_Cipher == nullptr || GetOpenSsl()->EvpDecryptInitEx(s_Ctx, s_Cipher, nullptr, p_Key, nullptr) != 1 || GetOpenSsl()->EvpCipherCtxSetPadding(s_Ctx, 0) != 1) {
    LOG(ERROR) << "EVP decrypt init failed";
    EVP_CIPHER_CTX_free(s_Ctx);
    goto fail;
  }

  while (s_InOffset + AES_BLOCK_SIZE <= p_InputLen) {
    unsigned char s_PlainBlock[AES_BLOCK_SIZE]; // Flawfinder: ignore - Fixed-size, AES_BLOCK_SIZE is constant (16 bytes)
    int32_t s_Len{0};
    if (GetOpenSsl()->EvpDecryptUpdate(s_Ctx, s_PlainBlock, &s_Len, p_Input + s_InOffset, AES_BLOCK_SIZE) != 1 || s_Len != AES_BLOCK_SIZE) {
      LOG(ERROR) << "Error decrypting data";
      EVP_CIPHER_CTX_free(s_Ctx);
      goto fail;
    }
    for (size_t i{0}; i < AES_BLOCK_SIZE; ++i) {
      p_Output[s_OutOffset + i] = s_PlainBlock[i] ^ s_TempIv[i];
    }
    // Save the ciphertext block as the next chaining IV.
    std::copy(p_Input + s_InOffset, p_Input + s_InOffset + AES_BLOCK_SIZE, s_TempIv);
    s_InOffset += AES_BLOCK_SIZE;
    s_OutOffset += AES_BLOCK_SIZE;
  }

  EVP_CIPHER_CTX_free(s_Ctx);
  s_Ctx = nullptr;

  // --- Partial trailing block -----------------------------------------------
  // See the Doxygen note above for why AesEncryptEcb is called here instead of
  // AesDecryptEcb.
  if (s_InOffset < p_InputLen) {
    const unsigned char *s_TailIv{(s_InOffset == AES_BLOCK_SIZE) ? p_Iv : s_TempIv};
    if (AesEncryptEcb(p_Key, p_KeyLen, s_TailIv, AES_BLOCK_SIZE, s_TempBlock, 0) != AES_BLOCK_SIZE) {
      LOG(ERROR) << "Error encrypting data";
      goto fail;
    }

    for (size_t i{0}; i < p_InputLen - s_InOffset; ++i) {
      p_Output[s_OutOffset + i] = p_Input[s_InOffset + i] ^ s_TempBlock[i];
    }
  }

  return p_Output.size();

fail:
  std::vector<unsigned char>().swap(p_Output);

  return 0;
}

// ============================================================================
// SHA-256
// ============================================================================

/*
 * @brief Computes a SHA-256 digest of the input data.
 *
 * The output vector is resized to SHA256_DIGEST_LENGTH (32) bytes.
 *
 * @param p_Input
 *     Data to hash.
 * @param p_InputLen
 *     Length of the data.
 * @param p_Output
 *     [out] 32-byte digest.
 * @return true on success.
 */
bool Sha256(const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output) {
  bool s_ArgError{false};

  if (p_Input == nullptr) {
    LOG(ERROR) << "Input data is NULL";
    s_ArgError = true;
  }
  if (p_InputLen == 0) {
    LOG(ERROR) << "Input length is zero";
    s_ArgError = true;
  }
  if (p_Input != nullptr && !p_Output.empty() && p_Input < p_Output.data() + p_Output.size() && p_Input + p_InputLen > p_Output.data()) {
    LOG(ERROR) << "Input and output buffers overlap";
    return false;
  }

  // Capacity is retained so retry loops do not reallocate.
  p_Output.clear();

  if (s_ArgError) {
    return false;
  }

  EVP_MD_CTX *s_Ctx{GetOpenSsl()->EvpMdCtxNew()};
  unsigned int s_DigestLen{SHA256_DIGEST_LENGTH};
  p_Output.resize(s_DigestLen, '\0');

  if (s_Ctx == nullptr) {
    LOG(ERROR) << "EVP_MD_CTX_new";
    goto fail;
  }

  if (GetOpenSsl()->EvpDigestInitEx(s_Ctx, EVP_sha256(), nullptr) != 1) {
    LOG(ERROR) << "EVP_DigestInit_ex";
    goto fail;
  }

  if (GetOpenSsl()->EvpDigestUpdate(s_Ctx, p_Input, p_InputLen) != 1) {
    LOG(ERROR) << "EVP_DigestUpdate";
    goto fail;
  }

  if (GetOpenSsl()->EvpDigestFinalEx(s_Ctx, p_Output.data(), &s_DigestLen) != 1) {
    LOG(ERROR) << "EVP_DigestFinal_ex";
    goto fail;
  }

  EVP_MD_CTX_free(s_Ctx);
  s_Ctx = nullptr;

  return true;

fail:
  std::vector<unsigned char>().swap(p_Output);

  EVP_MD_CTX_free(s_Ctx);
  s_Ctx = nullptr;

  return false;
}

// ============================================================================
// HMAC
// ============================================================================

/*
 * @brief Computes an HMAC-SHA1 over the input data.
 *
 * The output is SHA_DIGEST_LENGTH (20) bytes.
 *
 * HMAC-SHA1 produces a 20-byte message authentication code using SHA-1 as the
 * underlying hash function.
 *
 * @param p_Key
 *     MAC key.
 * @param p_KeyLen
 *     Key length (any positive value; HMAC handles key derivation internally).
 * @param p_Input
 *     Data to authenticate.
 * @param p_InputLen
 *     Length of the data.
 * @param p_Output
 *     [out] 20-byte MAC tag.
 * @return true on success.
 */
bool HmacSha1(const unsigned char *p_Key, int32_t p_KeyLen, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output) {
  bool s_ArgError{false};

  if (p_Key == nullptr) {
    LOG(ERROR) << "Input data is NULL";
    s_ArgError = true;
  }
  if (p_KeyLen <= 0) {
    LOG(ERROR) << "Input length is zero";
    s_ArgError = true;
  }
  if (p_Input == nullptr) {
    LOG(ERROR) << "Input data is NULL";
    s_ArgError = true;
  }
  if (p_InputLen == 0) {
    LOG(ERROR) << "Input length is zero";
    s_ArgError = true;
  }
  if (p_Input != nullptr && !p_Output.empty() && p_Input < p_Output.data() + p_Output.size() && p_Input + p_InputLen > p_Output.data()) {
    LOG(ERROR) << "Input and output buffers overlap";
    return false;
  }

  // Capacity is retained so retry loops do not reallocate.
  p_Output.clear();

  if (s_ArgError) {
    return false;
  }

  // Fetch the HMAC algorithm and create a context for it.
  EVP_MAC *s_Mac{GetOpenSsl()->EvpMacFetch(nullptr, "HMAC", nullptr)};
  EVP_MAC_CTX *s_Ctx{nullptr};
  size_t s_DigestLen{SHA_DIGEST_LENGTH};
  p_Output.resize(s_DigestLen, '\0');

  // Tell the MAC context to use SHA-1 as the underlying digest.
  OSSL_PARAM s_Params[2];
  s_Params[0] = OSSL_PARAM_construct_utf8_string("digest", const_cast<char *>("SHA1"), 0);
  s_Params[1] = OSSL_PARAM_construct_end();

  if (s_Mac == nullptr) {
    LOG(ERROR) << "EVP_MAC_fetch";
    goto fail;
  }

  s_Ctx = GetOpenSsl()->EvpMacCtxNew(s_Mac);
  // The MAC object is no longer needed after the context is created.
  EVP_MAC_free(s_Mac);
  if (s_Ctx == nullptr) {
    LOG(ERROR) << "EVP_MAC_CTX_new";
    goto fail;
  }

  if (GetOpenSsl()->EvpMacInit(s_Ctx, p_Key, p_KeyLen, s_Params) != 1) {
    LOG(ERROR) << "EVP_MAC_init";
    goto fail;
  }

  if (GetOpenSsl()->EvpMacUpdate(s_Ctx, p_Input, p_InputLen) != 1) {
    LOG(ERROR) << "EVP_MAC_update";
    goto fail;
  }

  if (GetOpenSsl()->EvpMacFinal(s_Ctx, p_Output.data(), &s_DigestLen, p_Output.size()) != 1) {
    LOG(ERROR) << "EVP_MAC_final";
    goto fail;
  }

  EVP_MAC_CTX_free(s_Ctx);
  return true;

fail:
  std::vector<unsigned char>().swap(p_Output);

  EVP_MAC_CTX_free(s_Ctx);
  s_Ctx = nullptr;

  return false;
}

/*
 * @brief Computes an HMAC-SHA256 over the input data.
 *
 * The output is SHA256_DIGEST_LENGTH (32) bytes.
 *
 * @param p_Key
 *     MAC key.
 * @param p_KeyLen
 *     Key length.
 * @param p_Input
 *     Data to authenticate.
 * @param p_InputLen
 *     Length of the data.
 * @param p_Output
 *     [out] 32-byte MAC tag.
 * @return true on success.
 */
bool HmacSha256(const unsigned char *p_Key, int32_t p_KeyLen, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output) {
  bool s_ArgError{false};

  if (p_Key == nullptr) {
    LOG(ERROR) << "Input data is NULL";
    s_ArgError = true;
  }
  if (p_KeyLen <= 0) {
    LOG(ERROR) << "Input length is zero";
    s_ArgError = true;
  }
  if (p_Input == nullptr) {
    LOG(ERROR) << "Input data is NULL";
    s_ArgError = true;
  }
  if (p_InputLen == 0) {
    LOG(ERROR) << "Input length is zero";
    s_ArgError = true;
  }
  if (p_Input != nullptr && !p_Output.empty() && p_Input < p_Output.data() + p_Output.size() && p_Input + p_InputLen > p_Output.data()) {
    LOG(ERROR) << "Input and output buffers overlap";
    return false;
  }

  // Capacity is retained so retry loops do not reallocate.
  p_Output.clear();

  if (s_ArgError) {
    return false;
  }

  EVP_MAC *s_Mac{GetOpenSsl()->EvpMacFetch(nullptr, "HMAC", nullptr)};
  EVP_MAC_CTX *s_Ctx{nullptr};
  size_t s_DigestLen{SHA256_DIGEST_LENGTH};
  p_Output.resize(s_DigestLen, '\0');

  // SHA-256 as the underlying digest for HMAC.
  OSSL_PARAM s_Params[2];
  s_Params[0] = OSSL_PARAM_construct_utf8_string("digest", const_cast<char *>("SHA256"), 0);
  s_Params[1] = OSSL_PARAM_construct_end();

  if (s_Mac == nullptr) {
    LOG(ERROR) << "EVP_MAC_fetch";
    goto fail;
  }

  s_Ctx = GetOpenSsl()->EvpMacCtxNew(s_Mac);
  EVP_MAC_free(s_Mac);
  if (s_Ctx == nullptr) {
    LOG(ERROR) << "EVP_MAC_CTX_new";
    goto fail;
  }

  if (GetOpenSsl()->EvpMacInit(s_Ctx, p_Key, p_KeyLen, s_Params) != 1) {
    LOG(ERROR) << "EVP_MAC_init";
    goto fail;
  }

  if (GetOpenSsl()->EvpMacUpdate(s_Ctx, p_Input, p_InputLen) != 1) {
    LOG(ERROR) << "EVP_MAC_update";
    goto fail;
  }

  if (GetOpenSsl()->EvpMacFinal(s_Ctx, p_Output.data(), &s_DigestLen, p_Output.size()) != 1) {
    LOG(ERROR) << "EVP_MAC_final";
    goto fail;
  }

  EVP_MAC_CTX_free(s_Ctx);
  return true;

fail:
  std::vector<unsigned char>().swap(p_Output);

  EVP_MAC_CTX_free(s_Ctx);
  s_Ctx = nullptr;

  return false;
}

// ============================================================================
// CMAC
// ============================================================================

/*
 * @brief Computes a CMAC (Cipher-based MAC) over the input data.
 *
 * CMAC is defined in NIST SP 800-38B / RFC 4493 and produces a fixed 16-byte
 * (0x10) tag regardless of key size. The underlying block cipher is selected
 * automatically based on the key length:
 *   - 16 bytes -> AES-128-CBC
 *   - 24 bytes -> AES-192-CBC
 *   - 32 bytes -> AES-256-CBC
 *
 * @param p_Key
 *     CMAC key.
 * @param p_KeyLen
 *     Key length (16, 24, or 32 bytes).
 * @param p_Input
 *     Data to authenticate.
 * @param p_InputLen
 *     Length of the data.
 * @param p_Output
 *     [out] 16-byte MAC tag.
 * @return true on success.
 */
bool Cmac(const unsigned char *p_Key, int32_t p_KeyLen, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output) {
  bool s_ArgError{false};

  if (p_Key == nullptr) {
    LOG(ERROR) << "Input data is NULL";
    s_ArgError = true;
  }
  if (p_KeyLen <= 0) {
    LOG(ERROR) << "Input length is zero";
    s_ArgError = true;
  }
  if (p_Input == nullptr) {
    LOG(ERROR) << "Input data is NULL";
    s_ArgError = true;
  }
  if (p_InputLen == 0) {
    LOG(ERROR) << "Input length is zero";
    s_ArgError = true;
  }
  if (p_Input != nullptr && !p_Output.empty() && p_Input < p_Output.data() + p_Output.size() && p_Input + p_InputLen > p_Output.data()) {
    LOG(ERROR) << "Input and output buffers overlap";
    return false;
  }

  // Capacity is retained so retry loops do not reallocate.
  p_Output.clear();

  if (s_ArgError) {
    return false;
  }

  EVP_MAC *s_Mac{GetOpenSsl()->EvpMacFetch(nullptr, "CMAC", nullptr)};
  EVP_MAC_CTX *s_Ctx{nullptr};
  size_t s_DigestLen{static_cast<size_t>(p_KeyLen)};
  // CMAC always produces a 16-byte tag (one AES block), per RFC 4493.
  p_Output.resize(0x10, '\0');

  // Select the underlying AES-CBC cipher based on key size.
  const char *s_CipherName{nullptr};
  if (p_KeyLen == c_Aes128KeySizeBytes_) {
    s_CipherName = "AES-128-CBC";
  } else if (p_KeyLen == c_Aes192KeySizeBytes_) {
    s_CipherName = "AES-192-CBC";
  } else if (p_KeyLen == c_Aes256KeySizeBytes_) {
    s_CipherName = "AES-256-CBC";
  }

  OSSL_PARAM s_Params[2];
  if (s_CipherName != nullptr) {
    s_Params[0] = OSSL_PARAM_construct_utf8_string("cipher", const_cast<char *>(s_CipherName), 0);
    s_Params[1] = OSSL_PARAM_construct_end();
  } else {
    // Unrecognised key length - construct an empty param array so that the
    // EVP_MAC_init call below will fail with a clear error rather than
    // crashing on uninitialised memory.
    s_Params[0] = OSSL_PARAM_construct_end();
  }

  if (s_Mac == nullptr) {
    LOG(ERROR) << "EVP_MAC_fetch";
    goto fail;
  }

  s_Ctx = GetOpenSsl()->EvpMacCtxNew(s_Mac);
  EVP_MAC_free(s_Mac);
  if (s_Ctx == nullptr) {
    LOG(ERROR) << "EVP_MAC_CTX_new";
    goto fail;
  }

  if (GetOpenSsl()->EvpMacInit(s_Ctx, p_Key, p_KeyLen, s_Params) != 1) {
    LOG(ERROR) << "EVP_MAC_init";
    goto fail;
  }

  if (GetOpenSsl()->EvpMacUpdate(s_Ctx, p_Input, p_InputLen) != 1) {
    LOG(ERROR) << "EVP_MAC_update";
    goto fail;
  }

  if (GetOpenSsl()->EvpMacFinal(s_Ctx, p_Output.data(), &s_DigestLen, p_Output.size()) != 1) {
    LOG(ERROR) << "EVP_MAC_final";
    goto fail;
  }

  EVP_MAC_CTX_free(s_Ctx);
  return true;

fail:
  std::vector<unsigned char>().swap(p_Output);

  EVP_MAC_CTX_free(s_Ctx);
  s_Ctx = nullptr;

  return false;
}

// ============================================================================
// Streaming APIs
// ============================================================================
//
// Incremental forms of the one-shot primitives above. Each constructor runs
// the same OpenSSL init sequence as its one-shot counterpart and stores the
// context as a member; Final() consumes (frees) it, and the destructor frees
// whatever is left. The anonymous-namespace helpers hold the shared EVP call
// sequences so the per-class code is reduced to argument selection.

namespace {

/*
 * @brief Validates the streaming AES-ECB arguments and selects the cipher.
 *
 * @return The cipher variant, or nullptr on invalid arguments (logged).
 */
const EVP_CIPHER *EcbStreamCipher(const unsigned char *p_Key, size_t p_KeyLen) {
  if (p_Key == nullptr) {
    LOG(ERROR) << "Key data is NULL";
    return nullptr;
  }
  if (p_KeyLen == 0) {
    LOG(ERROR) << "Key length is zero";
    return nullptr;
  }
  if (p_KeyLen == c_Aes128KeySizeBytes_) {
    return EVP_aes_128_ecb();
  }
  if (p_KeyLen == c_Aes192KeySizeBytes_) {
    return EVP_aes_192_ecb();
  }
  if (p_KeyLen == c_Aes256KeySizeBytes_) {
    return EVP_aes_256_ecb();
  }
  LOG(ERROR) << "Key length is invalid";
  return nullptr;
}

/*
 * @brief Validates the streaming AES-CBC arguments and selects the cipher.
 *
 * @return The cipher variant, or nullptr on invalid arguments (logged).
 */
const EVP_CIPHER *CbcStreamCipher(const unsigned char *p_Key, size_t p_KeyLen, const unsigned char *p_Iv) {
  if (p_Key == nullptr) {
    LOG(ERROR) << "Key data is NULL";
    return nullptr;
  }
  if (p_KeyLen == 0) {
    LOG(ERROR) << "Key length is zero";
    return nullptr;
  }
  if (p_KeyLen != c_Aes128KeySizeBytes_ && p_KeyLen != c_Aes192KeySizeBytes_ && p_KeyLen != c_Aes256KeySizeBytes_) {
    LOG(ERROR) << "Key length is invalid";
    return nullptr;
  }
  if (p_Iv == nullptr) {
    LOG(ERROR) << "IV is NULL";
    return nullptr;
  }
  if (p_KeyLen == c_Aes128KeySizeBytes_) {
    return EVP_aes_128_cbc();
  }
  if (p_KeyLen == c_Aes192KeySizeBytes_) {
    return EVP_aes_192_cbc();
  }
  return EVP_aes_256_cbc();
}

/*
 * @brief Validates the streaming AES-XTS arguments and selects the cipher.
 *
 * XTS supports only 128 and 256-bit sub-keys (no 192-bit variant).
 *
 * @return The cipher variant, or nullptr on invalid arguments (logged).
 */
const EVP_CIPHER *XtsStreamCipher(const unsigned char *p_Key, size_t p_KeyLen, const unsigned char *p_Iv) {
  if (p_Key == nullptr) {
    LOG(ERROR) << "Key data is NULL";
    return nullptr;
  }
  if (p_KeyLen == 0) {
    LOG(ERROR) << "Key length is zero";
    return nullptr;
  }
  if (p_KeyLen != c_Aes128KeySizeBytes_ && p_KeyLen != c_Aes256KeySizeBytes_) {
    LOG(ERROR) << "Key length is invalid";
    return nullptr;
  }
  if (p_Iv == nullptr) {
    LOG(ERROR) << "IV is NULL";
    return nullptr;
  }
  if (p_KeyLen == c_Aes128KeySizeBytes_) {
    return EVP_aes_128_xts();
  }
  return EVP_aes_256_xts();
}

/*
 * @brief Creates and initializes an EVP cipher context for a streaming cipher.
 *
 * A NULL @p p_Cipher means the mode-specific selector already rejected (and
 * logged) the arguments.
 *
 * @return The initialized context, or nullptr on failure (logged).
 */
EVP_CIPHER_CTX *CipherStreamInit(const EVP_CIPHER *p_Cipher, const unsigned char *p_Key, const unsigned char *p_Iv, bool p_Encrypt, int32_t p_Padding) {
  if (p_Cipher == nullptr) {
    return nullptr;
  }
  if (p_Padding != 0 && p_Padding != 1) {
    LOG(ERROR) << "Invalid padding option";
    return nullptr;
  }

  EVP_CIPHER_CTX *s_Ctx{GetOpenSsl()->EvpCipherCtxNew()};
  if (s_Ctx == nullptr) {
    LOG(ERROR) << "EVP_CIPHER_CTX_new";
    return nullptr;
  }

  const int s_Init{p_Encrypt ? GetOpenSsl()->EvpEncryptInitEx(s_Ctx, p_Cipher, nullptr, p_Key, p_Iv) : GetOpenSsl()->EvpDecryptInitEx(s_Ctx, p_Cipher, nullptr, p_Key, p_Iv)};
  if (s_Init != 1) {
    LOG(ERROR) << (p_Encrypt ? "EVP_EncryptInit_ex" : "EVP_DecryptInit_ex");
    EVP_CIPHER_CTX_free(s_Ctx);
    return nullptr;
  }

  if (GetOpenSsl()->EvpCipherCtxSetPadding(s_Ctx, p_Padding) != 1) {
    LOG(ERROR) << "EVP_CIPHER_CTX_set_padding";
    EVP_CIPHER_CTX_free(s_Ctx);
    return nullptr;
  }

  return s_Ctx;
}

/*
 * @brief Processes a chunk through a streaming cipher, appending the result.
 *
 * A zero-length chunk is a no-op.
 *
 * @return true on success.
 */
bool CipherStreamUpdate(EVP_CIPHER_CTX *p_Ctx, bool p_Encrypt, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output) {
  if (p_Ctx == nullptr) {
    LOG(ERROR) << "Cipher stream is not initialized or was already finalized";
    return false;
  }
  if (p_Input == nullptr) {
    LOG(ERROR) << "Input data is NULL";
    return false;
  }
  if (p_InputLen == 0) {
    return true;
  }
  if (p_InputLen > static_cast<size_t>(INT32_MAX)) {
    // EVP cipher calls take the input length as an int
    LOG(ERROR) << "Input length is too large";
    return false;
  }
  if (BuffersOverlap(p_Input, p_InputLen, p_Output)) {
    LOG(ERROR) << "Input and output buffers overlap";
    return false;
  }

  // EVP cipher Update can write up to one block beyond the input length
  const size_t s_Offset{p_Output.size()};
  p_Output.resize(s_Offset + p_InputLen + AES_BLOCK_SIZE);
  if (BuffersOverlap(p_Input, p_InputLen, p_Output)) {
    LOG(ERROR) << "Input and output buffers overlap";
    p_Output.resize(s_Offset);
    return false;
  }

  int s_Len{0};
  const int s_Result{p_Encrypt ? GetOpenSsl()->EvpEncryptUpdate(p_Ctx, p_Output.data() + s_Offset, &s_Len, p_Input, static_cast<int>(p_InputLen)) : GetOpenSsl()->EvpDecryptUpdate(p_Ctx, p_Output.data() + s_Offset, &s_Len, p_Input, static_cast<int>(p_InputLen))};
  if (s_Result != 1) {
    LOG(ERROR) << (p_Encrypt ? "EVP_EncryptUpdate" : "EVP_DecryptUpdate");
    p_Output.resize(s_Offset);
    return false;
  }

  p_Output.resize(s_Offset + static_cast<size_t>(s_Len));
  return true;
}

/*
 * @brief Appends the final block(s) of a streaming cipher, consuming (freeing)
 *        the context.
 *
 * @return true on success.
 */
bool CipherStreamFinal(EVP_CIPHER_CTX *&p_Ctx, bool p_Encrypt, std::vector<unsigned char> &p_Output) {
  if (p_Ctx == nullptr) {
    LOG(ERROR) << "Cipher stream is not initialized or was already finalized";
    return false;
  }

  const size_t s_Offset{p_Output.size()};
  p_Output.resize(s_Offset + AES_BLOCK_SIZE);
  int s_Len{0};
  const int s_Result{p_Encrypt ? GetOpenSsl()->EvpEncryptFinalEx(p_Ctx, p_Output.data() + s_Offset, &s_Len) : GetOpenSsl()->EvpDecryptFinalEx(p_Ctx, p_Output.data() + s_Offset, &s_Len)};
  EVP_CIPHER_CTX_free(p_Ctx);
  p_Ctx = nullptr;
  if (s_Result != 1) {
    LOG(ERROR) << (p_Encrypt ? "EVP_EncryptFinal_ex" : "EVP_DecryptFinal_ex");
    p_Output.resize(s_Offset);
    return false;
  }

  p_Output.resize(s_Offset + static_cast<size_t>(s_Len));
  return true;
}

/*
 * @brief Creates and initializes an EVP_MAC context for a streaming MAC.
 *
 * @param p_MacName
 *     EVP_MAC algorithm to fetch ("HMAC" or "CMAC").
 * @param p_ParamName
 *     Algorithm parameter name ("digest" for HMAC, "cipher" for CMAC).
 * @param p_ParamValue
 *     Algorithm parameter value (e.g. "SHA256", "AES-128-CBC"); NULL when the
 *     key length matched no known variant.
 * @param p_Key
 *     MAC key.
 * @param p_KeyLen
 *     Key length in bytes.
 * @return The initialized context, or nullptr on failure (logged).
 */
EVP_MAC_CTX *MacStreamInit(const char *p_MacName, const char *p_ParamName, const char *p_ParamValue, const unsigned char *p_Key, int32_t p_KeyLen) {
  if (p_Key == nullptr) {
    LOG(ERROR) << "Input data is NULL";
    return nullptr;
  }
  if (p_KeyLen <= 0) {
    LOG(ERROR) << "Input length is zero";
    return nullptr;
  }
  if (p_ParamValue == nullptr) {
    // The caller derives the digest/cipher name from the key length, so a
    // NULL value means the key length is not supported
    LOG(ERROR) << "Key length is invalid";
    return nullptr;
  }

  EVP_MAC *s_Mac{GetOpenSsl()->EvpMacFetch(nullptr, p_MacName, nullptr)};
  if (s_Mac == nullptr) {
    LOG(ERROR) << "EVP_MAC_fetch";
    return nullptr;
  }
  EVP_MAC_CTX *s_Ctx{GetOpenSsl()->EvpMacCtxNew(s_Mac)};
  // The MAC object is no longer needed after the context is created.
  EVP_MAC_free(s_Mac);
  if (s_Ctx == nullptr) {
    LOG(ERROR) << "EVP_MAC_CTX_new";
    return nullptr;
  }

  OSSL_PARAM s_Params[2];
  s_Params[0] = OSSL_PARAM_construct_utf8_string(p_ParamName, const_cast<char *>(p_ParamValue), 0);
  s_Params[1] = OSSL_PARAM_construct_end();
  if (GetOpenSsl()->EvpMacInit(s_Ctx, p_Key, static_cast<size_t>(p_KeyLen), s_Params) != 1) {
    LOG(ERROR) << "EVP_MAC_init";
    EVP_MAC_CTX_free(s_Ctx);
    return nullptr;
  }

  return s_Ctx;
}

/*
 * @brief Feeds a chunk into a streaming MAC context.
 *
 * A zero-length chunk is a no-op.
 *
 * @return true on success; false on an invalid/consumed context or NULL data.
 */
bool MacStreamUpdate(EVP_MAC_CTX *p_Ctx, const unsigned char *p_Data, size_t p_Len) {
  if (p_Ctx == nullptr) {
    LOG(ERROR) << "MAC stream is not initialized or was already finalized";
    return false;
  }
  if (p_Data == nullptr) {
    LOG(ERROR) << "Input data is NULL";
    return false;
  }
  if (p_Len == 0) {
    return true;
  }
  if (GetOpenSsl()->EvpMacUpdate(p_Ctx, p_Data, p_Len) != 1) {
    LOG(ERROR) << "EVP_MAC_update";
    return false;
  }
  return true;
}

/*
 * @brief Finalizes a streaming MAC, consuming (freeing) the context.
 *
 * @param p_Ctx
 *     Context pointer, NULLed out on return.
 * @param p_OutputSize
 *     Expected tag size in bytes.
 * @param p_Output
 *     [out] Tag (previous contents are discarded).
 * @return true on success.
 */
bool MacStreamFinal(EVP_MAC_CTX *&p_Ctx, size_t p_OutputSize, std::vector<unsigned char> &p_Output) {
  std::vector<unsigned char>().swap(p_Output);

  if (p_Ctx == nullptr) {
    LOG(ERROR) << "MAC stream is not initialized or was already finalized";
    return false;
  }

  p_Output.resize(p_OutputSize, '\0');
  size_t s_MacLen{p_OutputSize};
  const int s_Result{GetOpenSsl()->EvpMacFinal(p_Ctx, p_Output.data(), &s_MacLen, p_Output.size())};
  EVP_MAC_CTX_free(p_Ctx);
  p_Ctx = nullptr;
  if (s_Result != 1) {
    LOG(ERROR) << "EVP_MAC_final";
    std::vector<unsigned char>().swap(p_Output);
    return false;
  }

  p_Output.resize(s_MacLen);
  return true;
}

} // namespace

// ----------------------------------------------------------------------------
// AesEcbStream
// ----------------------------------------------------------------------------

AesEcbStream::AesEcbStream(const unsigned char *p_Key, size_t p_KeyLen, const unsigned char * /* p_Iv */, bool p_Encrypt, int32_t p_Padding) : m_Ctx{CipherStreamInit(EcbStreamCipher(p_Key, p_KeyLen), p_Key, nullptr, p_Encrypt, p_Padding)}, m_Encrypt{p_Encrypt} {
}

AesEcbStream::~AesEcbStream() {
  EVP_CIPHER_CTX_free(m_Ctx);
}

bool AesEcbStream::IsValid() const {
  return m_Ctx != nullptr;
}

bool AesEcbStream::Update(const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output) {
  return CipherStreamUpdate(m_Ctx, m_Encrypt, p_Input, p_InputLen, p_Output);
}

bool AesEcbStream::Final(std::vector<unsigned char> &p_Output) {
  return CipherStreamFinal(m_Ctx, m_Encrypt, p_Output);
}

// ----------------------------------------------------------------------------
// AesCbcStream
// ----------------------------------------------------------------------------

AesCbcStream::AesCbcStream(const unsigned char *p_Key, size_t p_KeyLen, const unsigned char *p_Iv, bool p_Encrypt, int32_t p_Padding) : m_Ctx{CipherStreamInit(CbcStreamCipher(p_Key, p_KeyLen, p_Iv), p_Key, p_Iv, p_Encrypt, p_Padding)}, m_Encrypt{p_Encrypt} {
}

AesCbcStream::~AesCbcStream() {
  EVP_CIPHER_CTX_free(m_Ctx);
}

bool AesCbcStream::IsValid() const {
  return m_Ctx != nullptr;
}

bool AesCbcStream::Update(const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output) {
  return CipherStreamUpdate(m_Ctx, m_Encrypt, p_Input, p_InputLen, p_Output);
}

bool AesCbcStream::Final(std::vector<unsigned char> &p_Output) {
  return CipherStreamFinal(m_Ctx, m_Encrypt, p_Output);
}

// ----------------------------------------------------------------------------
// AesXtsStream
// ----------------------------------------------------------------------------

AesXtsStream::AesXtsStream(const unsigned char *p_Key, size_t p_KeyLen, const unsigned char *p_Iv, bool p_Encrypt, int32_t p_Padding) : m_Ctx{CipherStreamInit(XtsStreamCipher(p_Key, p_KeyLen, p_Iv), p_Key, p_Iv, p_Encrypt, p_Padding)}, m_Encrypt{p_Encrypt} {
}

AesXtsStream::~AesXtsStream() {
  EVP_CIPHER_CTX_free(m_Ctx);
}

bool AesXtsStream::IsValid() const {
  return m_Ctx != nullptr;
}

bool AesXtsStream::Update(const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output) {
  return CipherStreamUpdate(m_Ctx, m_Encrypt, p_Input, p_InputLen, p_Output);
}

bool AesXtsStream::Final(std::vector<unsigned char> &p_Output) {
  return CipherStreamFinal(m_Ctx, m_Encrypt, p_Output);
}

// ----------------------------------------------------------------------------
// AesCbcCtsStream
// ----------------------------------------------------------------------------

AesCbcCtsStream::AesCbcCtsStream(const unsigned char *p_Key, size_t p_KeyLen, const unsigned char *p_Iv, bool p_Encrypt) : m_Encrypt{p_Encrypt} {
  bool s_ArgError{false};

  if (p_Key == nullptr) {
    LOG(ERROR) << "Key data is NULL";
    s_ArgError = true;
  }
  if (p_KeyLen == 0) {
    LOG(ERROR) << "Key length is zero";
    s_ArgError = true;
  }
  if (p_KeyLen != c_Aes128KeySizeBytes_ && p_KeyLen != c_Aes192KeySizeBytes_ && p_KeyLen != c_Aes256KeySizeBytes_) {
    LOG(ERROR) << "Unknown key size";
    s_ArgError = true;
  }
  if (p_Iv == nullptr) {
    LOG(ERROR) << "IV is NULL";
    s_ArgError = true;
  }
  if (s_ArgError) {
    return;
  }

  // A single ECB context (padding off) is reused for all blocks, mirroring
  // the one-shot CBC-CTS functions.
  m_Ctx = GetOpenSsl()->EvpCipherCtxNew();
  const EVP_CIPHER *s_Cipher{GetAesEcbCipher(p_KeyLen)};
  bool s_InitFailed{m_Ctx == nullptr || s_Cipher == nullptr};
  if (!s_InitFailed) {
    const int s_Init{p_Encrypt ? GetOpenSsl()->EvpEncryptInitEx(m_Ctx, s_Cipher, nullptr, p_Key, nullptr) : GetOpenSsl()->EvpDecryptInitEx(m_Ctx, s_Cipher, nullptr, p_Key, nullptr)};
    s_InitFailed = s_Init != 1 || GetOpenSsl()->EvpCipherCtxSetPadding(m_Ctx, 0) != 1;
  }
  if (s_InitFailed) {
    LOG(ERROR) << (p_Encrypt ? "EVP encrypt init failed" : "EVP decrypt init failed");
    EVP_CIPHER_CTX_free(m_Ctx);
    m_Ctx = nullptr;
    return;
  }

  m_Key.assign(p_Key, p_Key + p_KeyLen);
  m_Iv.assign(p_Iv, p_Iv + AES_BLOCK_SIZE);
  m_ChainingIv.assign(p_Iv, p_Iv + AES_BLOCK_SIZE);
}

AesCbcCtsStream::~AesCbcCtsStream() {
  EVP_CIPHER_CTX_free(m_Ctx);
}

bool AesCbcCtsStream::IsValid() const {
  return m_Ctx != nullptr;
}

bool AesCbcCtsStream::ProcessBlock(const unsigned char *p_Input, unsigned char *p_Output) {
  int32_t s_Len{0};
  if (m_Encrypt) {
    // XOR with the chaining IV, then ECB-encrypt; the new ciphertext is the
    // next chaining IV.
    unsigned char s_InputBlock[AES_BLOCK_SIZE]{0}; // Flawfinder: ignore - Fixed-size, AES_BLOCK_SIZE is constant (16 bytes)
    for (size_t i{0}; i < AES_BLOCK_SIZE; i++) {
      s_InputBlock[i] = p_Input[i] ^ m_ChainingIv[i];
    }
    if (GetOpenSsl()->EvpEncryptUpdate(m_Ctx, p_Output, &s_Len, s_InputBlock, AES_BLOCK_SIZE) != 1 || s_Len != AES_BLOCK_SIZE) {
      LOG(ERROR) << "Error encrypting data";
      return false;
    }
    std::copy(p_Output, p_Output + AES_BLOCK_SIZE, m_ChainingIv.begin());
  } else {
    // ECB-decrypt, then XOR with the chaining IV; the consumed ciphertext
    // block becomes the next chaining IV, saved only after the XOR has read
    // the previous one.
    unsigned char s_PlainBlock[AES_BLOCK_SIZE]; // Flawfinder: ignore - Fixed-size, AES_BLOCK_SIZE is constant (16 bytes)
    if (GetOpenSsl()->EvpDecryptUpdate(m_Ctx, s_PlainBlock, &s_Len, p_Input, AES_BLOCK_SIZE) != 1 || s_Len != AES_BLOCK_SIZE) {
      LOG(ERROR) << "Error decrypting data";
      return false;
    }
    for (size_t i{0}; i < AES_BLOCK_SIZE; i++) {
      p_Output[i] = s_PlainBlock[i] ^ m_ChainingIv[i];
    }
    std::copy(p_Input, p_Input + AES_BLOCK_SIZE, m_ChainingIv.begin());
  }
  m_FullBlocks++;
  return true;
}

bool AesCbcCtsStream::Update(const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output) {
  if (m_Ctx == nullptr) {
    LOG(ERROR) << "Cipher stream is not initialized or was already finalized";
    return false;
  }
  if (p_Input == nullptr) {
    LOG(ERROR) << "Input data is NULL";
    return false;
  }
  if (p_InputLen == 0) {
    return true;
  }
  if (BuffersOverlap(p_Input, p_InputLen, p_Output)) {
    LOG(ERROR) << "Input and output buffers overlap";
    return false;
  }

  // Every complete block across the buffered remainder plus this chunk is
  // emitted immediately; only the sub-block tail stays buffered.
  const size_t s_TotalLen{m_Pending.size() + p_InputLen};
  const size_t s_FullLen{s_TotalLen - (s_TotalLen % AES_BLOCK_SIZE)};
  const size_t s_OutOffset{p_Output.size()};
  p_Output.resize(s_OutOffset + s_FullLen);
  if (BuffersOverlap(p_Input, p_InputLen, p_Output)) {
    LOG(ERROR) << "Input and output buffers overlap";
    p_Output.resize(s_OutOffset);
    return false;
  }

  size_t s_InOffset{0};
  size_t s_Out{s_OutOffset};

  // Top up the buffered remainder to a full block first
  if (!m_Pending.empty()) {
    const size_t s_Take{(AES_BLOCK_SIZE - m_Pending.size() < p_InputLen) ? (AES_BLOCK_SIZE - m_Pending.size()) : p_InputLen};
    m_Pending.insert(m_Pending.end(), p_Input, p_Input + s_Take);
    s_InOffset += s_Take;
    if (m_Pending.size() == AES_BLOCK_SIZE) {
      if (!ProcessBlock(m_Pending.data(), p_Output.data() + s_Out)) {
        p_Output.resize(s_OutOffset);
        return false;
      }
      s_Out += AES_BLOCK_SIZE;
      std::vector<unsigned char>().swap(m_Pending);
    }
  }

  while (s_InOffset + AES_BLOCK_SIZE <= p_InputLen) {
    if (!ProcessBlock(p_Input + s_InOffset, p_Output.data() + s_Out)) {
      p_Output.resize(s_OutOffset);
      return false;
    }
    s_InOffset += AES_BLOCK_SIZE;
    s_Out += AES_BLOCK_SIZE;
  }

  if (s_InOffset < p_InputLen) {
    m_Pending.insert(m_Pending.end(), p_Input + s_InOffset, p_Input + p_InputLen);
  }

  return true;
}

bool AesCbcCtsStream::Final(std::vector<unsigned char> &p_Output) {
  if (m_Ctx == nullptr) {
    LOG(ERROR) << "Cipher stream is not initialized or was already finalized";
    return false;
  }

  // The context is consumed even when no tail remains
  EVP_CIPHER_CTX_free(m_Ctx);
  m_Ctx = nullptr;

  if (m_Pending.empty()) {
    return true;
  }

  // Ciphertext stealing: the tail keystream is the ECB *encryption* of the
  // chaining IV in both directions (see the AesDecryptCbcCts Doxygen note for
  // why encryption is the forward transformation here). The
  // `m_FullBlocks == 1` quirk selects the original IV instead of the first
  // ciphertext block, replicating the one-shot functions exactly.
  const unsigned char *s_TailIv{(m_FullBlocks == 1) ? m_Iv.data() : m_ChainingIv.data()};
  std::vector<unsigned char> s_TempBlock;
  if (AesEncryptEcb(m_Key.data(), m_Key.size(), s_TailIv, AES_BLOCK_SIZE, s_TempBlock, 0) != AES_BLOCK_SIZE) {
    LOG(ERROR) << "Error encrypting data";
    return false;
  }

  for (size_t i{0}; i < m_Pending.size(); i++) {
    p_Output.push_back(m_Pending[i] ^ s_TempBlock[i]);
  }

  return true;
}

// ----------------------------------------------------------------------------
// Sha256Stream
// ----------------------------------------------------------------------------

Sha256Stream::Sha256Stream() {
  m_Ctx = GetOpenSsl()->EvpMdCtxNew();
  if (m_Ctx == nullptr) {
    LOG(ERROR) << "EVP_MD_CTX_new";
    return;
  }
  if (GetOpenSsl()->EvpDigestInitEx(m_Ctx, EVP_sha256(), nullptr) != 1) {
    LOG(ERROR) << "EVP_DigestInit_ex";
    EVP_MD_CTX_free(m_Ctx);
    m_Ctx = nullptr;
  }
}

Sha256Stream::~Sha256Stream() {
  EVP_MD_CTX_free(m_Ctx);
}

bool Sha256Stream::IsValid() const {
  return m_Ctx != nullptr;
}

bool Sha256Stream::Update(const unsigned char *p_Data, size_t p_Len) {
  if (m_Ctx == nullptr) {
    LOG(ERROR) << "Digest stream is not initialized or was already finalized";
    return false;
  }
  if (p_Data == nullptr) {
    LOG(ERROR) << "Input data is NULL";
    return false;
  }
  if (p_Len == 0) {
    return true;
  }
  if (GetOpenSsl()->EvpDigestUpdate(m_Ctx, p_Data, p_Len) != 1) {
    LOG(ERROR) << "EVP_DigestUpdate";
    return false;
  }
  return true;
}

bool Sha256Stream::Final(std::vector<unsigned char> &p_Output) {
  std::vector<unsigned char>().swap(p_Output);

  if (m_Ctx == nullptr) {
    LOG(ERROR) << "Digest stream is not initialized or was already finalized";
    return false;
  }

  p_Output.resize(SHA256_DIGEST_LENGTH, '\0');
  unsigned int s_DigestLen{SHA256_DIGEST_LENGTH};
  const int s_Result{GetOpenSsl()->EvpDigestFinalEx(m_Ctx, p_Output.data(), &s_DigestLen)};
  EVP_MD_CTX_free(m_Ctx);
  m_Ctx = nullptr;
  if (s_Result != 1) {
    LOG(ERROR) << "EVP_DigestFinal_ex";
    std::vector<unsigned char>().swap(p_Output);
    return false;
  }

  p_Output.resize(s_DigestLen);
  return true;
}

// ----------------------------------------------------------------------------
// HmacSha1Stream
// ----------------------------------------------------------------------------

HmacSha1Stream::HmacSha1Stream(const unsigned char *p_Key, int32_t p_KeyLen) : m_Ctx{MacStreamInit("HMAC", "digest", "SHA1", p_Key, p_KeyLen)} {
}

HmacSha1Stream::~HmacSha1Stream() {
  EVP_MAC_CTX_free(m_Ctx);
}

bool HmacSha1Stream::IsValid() const {
  return m_Ctx != nullptr;
}

bool HmacSha1Stream::Update(const unsigned char *p_Data, size_t p_Len) {
  return MacStreamUpdate(m_Ctx, p_Data, p_Len);
}

bool HmacSha1Stream::Final(std::vector<unsigned char> &p_Output) {
  return MacStreamFinal(m_Ctx, SHA_DIGEST_LENGTH, p_Output);
}

// ----------------------------------------------------------------------------
// HmacSha256Stream
// ----------------------------------------------------------------------------

HmacSha256Stream::HmacSha256Stream(const unsigned char *p_Key, int32_t p_KeyLen) : m_Ctx{MacStreamInit("HMAC", "digest", "SHA256", p_Key, p_KeyLen)} {
}

HmacSha256Stream::~HmacSha256Stream() {
  EVP_MAC_CTX_free(m_Ctx);
}

bool HmacSha256Stream::IsValid() const {
  return m_Ctx != nullptr;
}

bool HmacSha256Stream::Update(const unsigned char *p_Data, size_t p_Len) {
  return MacStreamUpdate(m_Ctx, p_Data, p_Len);
}

bool HmacSha256Stream::Final(std::vector<unsigned char> &p_Output) {
  return MacStreamFinal(m_Ctx, SHA256_DIGEST_LENGTH, p_Output);
}

// ----------------------------------------------------------------------------
// CmacStream
// ----------------------------------------------------------------------------

CmacStream::CmacStream(const unsigned char *p_Key, int32_t p_KeyLen) {
  const char *s_CipherName{nullptr};
  if (p_KeyLen == static_cast<int32_t>(c_Aes128KeySizeBytes_)) {
    s_CipherName = "AES-128-CBC";
  } else if (p_KeyLen == static_cast<int32_t>(c_Aes192KeySizeBytes_)) {
    s_CipherName = "AES-192-CBC";
  } else if (p_KeyLen == static_cast<int32_t>(c_Aes256KeySizeBytes_)) {
    s_CipherName = "AES-256-CBC";
  }
  // A NULL cipher name means the key length is unsupported; MacStreamInit logs it
  m_Ctx = MacStreamInit("CMAC", "cipher", s_CipherName, p_Key, p_KeyLen);
}

CmacStream::~CmacStream() {
  EVP_MAC_CTX_free(m_Ctx);
}

bool CmacStream::IsValid() const {
  return m_Ctx != nullptr;
}

bool CmacStream::Update(const unsigned char *p_Data, size_t p_Len) {
  return MacStreamUpdate(m_Ctx, p_Data, p_Len);
}

bool CmacStream::Final(std::vector<unsigned char> &p_Output) {
  // CMAC always produces a 16-byte tag (one AES block), per RFC 4493
  return MacStreamFinal(m_Ctx, 0x10, p_Output);
}

bool RandomBytes(size_t p_Len, std::vector<unsigned char> &p_Output) {
  std::vector<unsigned char>().swap(p_Output);
  if (p_Len > static_cast<size_t>(std::numeric_limits<int>::max())) {
    return false;
  }
  if (p_Len == 0) {
    return true;
  }
  p_Output.resize(p_Len, '\0');
  if (GetOpenSsl()->RandBytes(p_Output.data(), static_cast<int>(p_Len)) != 1) {
    LOG(ERROR) << "Failed to generate random bytes";
    std::vector<unsigned char>().swap(p_Output);
    return false;
  }
  return true;
}
