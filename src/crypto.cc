/*
 * File: crypto.cc
 *
 * Summary:
 *     Cryptographic primitive implementations backed by OpenSSL 3.x.
 *
 * Description:
 *     One-shot and streaming operations share the same EVP paths.
 *     Scoped owners release OpenSSL resources on early returns.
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
#include <algorithm> // std::copy, std::min
#include <array>     // std::array
#include <atomic>    // std::atomic, std::memory_order_acquire, std::memory_order_release
#include <cstddef>   // size_t
#include <cstdint>   // int32_t
#include <limits>    // std::numeric_limits
#include <memory>    // std::unique_ptr
#include <vector>    // std::vector

// Other libraries
#include <glog/logging.h>        // LOG
#include <openssl/aes.h>         // AES_BLOCK_SIZE
#include <openssl/bn.h>          // BN_clear_free
#include <openssl/evp.h>         // EVP_aes_128_cbc, EVP_aes_128_ecb, EVP_aes_128_xts, EVP_aes_192_cbc, EVP_aes_192_ecb, EVP_aes_256_cbc, EVP_aes_256_ecb, EVP_aes_256_xts, EVP_CIPHER_CTX_free, EVP_MAC_CTX_free, EVP_MAC_free, EVP_MD_CTX_free, EVP_PKEY_CTX_free, EVP_PKEY_free, EVP_PKEY_KEYPAIR, EVP_PKEY_PUBLIC_KEY, EVP_sha256
#include <openssl/param_build.h> // OSSL_PARAM_BLD_free
#include <openssl/params.h>      // OSSL_PARAM_construct_end, OSSL_PARAM_construct_utf8_string, OSSL_PARAM_free
#include <openssl/rsa.h>         // RSA_NO_PADDING, RSA_PKCS1_OAEP_PADDING, RSA_PKCS1_PADDING
#include <openssl/sha.h>         // SHA256_DIGEST_LENGTH, SHA_DIGEST_LENGTH
#include <openssl/types.h>       // BIGNUM, EVP_CIPHER, EVP_CIPHER_CTX, EVP_MAC, EVP_MAC_CTX, EVP_MD_CTX, EVP_PKEY, EVP_PKEY_CTX, OSSL_PARAM, OSSL_PARAM_BLD

// This Project's
#include "common.h" // BuffersOverlap

// Banned
#include "banned.h"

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
  static RealOpenSsl s_Real;
  return s_Api == nullptr ? &s_Real : s_Api;
}

void SetOpenSsl(OpenSslApi *p_Api) {
  g_OpenSsl.store(p_Api, std::memory_order_release);
}

namespace {

constexpr size_t c_MaxInt_{std::numeric_limits<int>::max()};

struct RsaComponents {
  const unsigned char *m_Modulus;
  size_t m_ModulusLen;
  const unsigned char *m_PublicExponent;
  size_t m_PublicExponentLen;
  const unsigned char *m_PrivateExponent{nullptr};
  size_t m_PrivateExponentLen{0};

  bool IsValid(bool p_Private) const {
    if (!m_Modulus || !m_ModulusLen || m_ModulusLen > c_MaxInt_) {
      LOG(ERROR) << "Invalid RSA modulus or length";
      return false;
    }
    if (!m_PublicExponent || !m_PublicExponentLen || m_PublicExponentLen > c_MaxInt_) {
      LOG(ERROR) << "Invalid RSA public exponent or length";
      return false;
    }
    if (p_Private && (!m_PrivateExponent || !m_PrivateExponentLen || m_PrivateExponentLen > c_MaxInt_)) {
      LOG(ERROR) << "Invalid RSA private exponent or length";
      return false;
    }
    return true;
  }

  bool Overlaps(const std::vector<unsigned char> &p_Output) const {
    return BuffersOverlap(m_Modulus, m_ModulusLen, p_Output) || BuffersOverlap(m_PublicExponent, m_PublicExponentLen, p_Output) || (m_PrivateExponent && BuffersOverlap(m_PrivateExponent, m_PrivateExponentLen, p_Output));
  }
};

// The builder borrows each BIGNUM until OSSL_PARAM_BLD_to_param completes.
std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> ImportRsaKey(const RsaComponents &p_Key) {
  auto *s_Api{GetOpenSsl()};
  std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> s_Key{s_Api->EvpPkeyNew(), EVP_PKEY_free};
  if (!s_Key) {
    LOG(ERROR) << "EVP_PKEY_new";
    return s_Key;
  }
  std::unique_ptr<BIGNUM, decltype(&BN_clear_free)> s_N{s_Api->BnNew(), BN_clear_free};
  std::unique_ptr<BIGNUM, decltype(&BN_clear_free)> s_E{s_Api->BnNew(), BN_clear_free};
  std::unique_ptr<BIGNUM, decltype(&BN_clear_free)> s_D{p_Key.m_PrivateExponent ? s_Api->BnNew() : nullptr, BN_clear_free};
  std::unique_ptr<OSSL_PARAM_BLD, decltype(&OSSL_PARAM_BLD_free)> s_Builder{s_Api->OsslParamBldNew(), OSSL_PARAM_BLD_free};
  if (!s_Builder || !s_N || !s_E || (p_Key.m_PrivateExponent && !s_D)) {
    LOG(ERROR) << "Failed to allocate RSA parameters";
    return {nullptr, EVP_PKEY_free};
  }
  const auto s_Add = [&](const char *p_Name, const unsigned char *p_Bytes, size_t p_Len, BIGNUM *p_Number) { return s_Api->BnBin2bn(p_Bytes, static_cast<int>(p_Len), p_Number) && s_Api->OsslParamBldPushBn(s_Builder.get(), p_Name, p_Number) == 1; };
  if (!s_Add("n", p_Key.m_Modulus, p_Key.m_ModulusLen, s_N.get()) || !s_Add("e", p_Key.m_PublicExponent, p_Key.m_PublicExponentLen, s_E.get()) || (s_D && !s_Add("d", p_Key.m_PrivateExponent, p_Key.m_PrivateExponentLen, s_D.get()))) {
    LOG(ERROR) << "Failed to convert RSA parameters";
    return {nullptr, EVP_PKEY_free};
  }
  std::unique_ptr<OSSL_PARAM, decltype(&OSSL_PARAM_free)> s_Params{s_Api->OsslParamBldToParam(s_Builder.get()), OSSL_PARAM_free};
  std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> s_Ctx{s_Api->EvpPkeyCtxNewFromName(nullptr, "RSA", nullptr), EVP_PKEY_CTX_free};
  if (!s_Params || !s_Ctx || s_Api->EvpPkeyFromdataInit(s_Ctx.get()) != 1) {
    LOG(ERROR) << "Failed to initialize RSA key import";
    return {nullptr, EVP_PKEY_free};
  }
  EVP_PKEY *s_Raw{s_Key.release()};
  const int s_Result{s_Api->EvpPkeyFromdata(s_Ctx.get(), &s_Raw, s_D ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY, s_Params.get())};
  s_Key.reset(s_Raw);
  if (s_Result != 1 || !s_Key) {
    LOG(ERROR) << "EVP_PKEY_fromdata";
    s_Key.reset();
  }
  return s_Key;
}

bool ValidateRsaOutput(const RsaComponents &p_Key, bool p_Private, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output, size_t p_OutputLen) {
  if (!p_Key.IsValid(p_Private) || !p_Input || !p_InputLen || !p_OutputLen) {
    LOG(ERROR) << "Invalid RSA input or output length";
    p_Output.clear();
    return false;
  }
  if (p_Key.Overlaps(p_Output) || BuffersOverlap(p_Input, p_InputLen, p_Output)) {
    LOG(ERROR) << "RSA input and output buffers overlap";
    return false;
  }
  p_Output.clear();
  return true;
}

bool RsaCrypt(const RsaComponents &p_Key, bool p_Encrypt, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output, size_t p_OutputLen, int32_t p_Padding) {
  if (!ValidateRsaOutput(p_Key, !p_Encrypt, p_Input, p_InputLen, p_Output, p_OutputLen)) {
    return false;
  }
  if (p_Padding != RSA_PKCS1_PADDING && p_Padding != RSA_NO_PADDING && p_Padding != RSA_PKCS1_OAEP_PADDING) {
    LOG(ERROR) << "Invalid RSA padding option";
    return false;
  }
  auto s_Key{ImportRsaKey(p_Key)};
  if (!s_Key) {
    return false;
  }
  auto *s_Api{GetOpenSsl()};
  if (p_Padding == RSA_NO_PADDING) {
    const int s_Bits{s_Api->EvpPkeyGetBits(s_Key.get())};
    if (s_Bits <= 0 || (static_cast<size_t>(s_Bits) + 7) / 8 != p_InputLen) {
      LOG(ERROR) << "Input length does not match RSA key size";
      return false;
    }
  }
  std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> s_Ctx{s_Api->EvpPkeyCtxNew(s_Key.get(), nullptr), EVP_PKEY_CTX_free};
  if (!s_Ctx || (p_Encrypt ? s_Api->EvpPkeyEncryptInit(s_Ctx.get()) : s_Api->EvpPkeyDecryptInit(s_Ctx.get())) != 1 || s_Api->EvpPkeyCtxSetRsaPadding(s_Ctx.get(), p_Padding) != 1) {
    LOG(ERROR) << "Failed to initialize RSA operation or set padding";
    return false;
  }
  size_t s_Len{std::min(p_OutputLen, p_Key.m_ModulusLen)};
  p_Output.resize(s_Len);
  const int s_Result{p_Encrypt ? s_Api->EvpPkeyEncrypt(s_Ctx.get(), p_Output.data(), &s_Len, p_Input, p_InputLen) : s_Api->EvpPkeyDecrypt(s_Ctx.get(), p_Output.data(), &s_Len, p_Input, p_InputLen)};
  if (s_Result != 1 || s_Len > p_Output.size() || (p_Encrypt && !s_Len)) {
    LOG(ERROR) << (p_Encrypt ? "EVP_PKEY_encrypt" : "EVP_PKEY_decrypt");
    p_Output.clear();
    return false;
  }
  p_Output.resize(s_Len);
  return true;
}

} // namespace

bool RsaPkcs1V15Sign(const unsigned char *p_Modulus, size_t p_ModulusLen, const unsigned char *p_PublicExponent, size_t p_PublicExponentLen, const unsigned char *p_PrivateExponent, size_t p_PrivateExponentLen, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output, size_t p_OutputLen) {
  const RsaComponents s_Parts{p_Modulus, p_ModulusLen, p_PublicExponent, p_PublicExponentLen, p_PrivateExponent, p_PrivateExponentLen};
  if (!ValidateRsaOutput(s_Parts, true, p_Input, p_InputLen, p_Output, p_OutputLen)) {
    return false;
  }
  auto s_Key{ImportRsaKey(s_Parts)};
  if (!s_Key) {
    return false;
  }
  auto *s_Api{GetOpenSsl()};
  std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> s_Ctx{s_Api->EvpMdCtxNew(), EVP_MD_CTX_free};
  if (!s_Ctx || s_Api->EvpDigestSignInit(s_Ctx.get(), nullptr, EVP_sha256(), nullptr, s_Key.get()) != 1 || s_Api->EvpDigestSignUpdate(s_Ctx.get(), p_Input, p_InputLen) != 1) {
    LOG(ERROR) << "Failed to initialize or update RSA signature";
    return false;
  }
  size_t s_Len{std::min(p_OutputLen, p_ModulusLen)};
  p_Output.resize(s_Len);
  if (s_Api->EvpDigestSignFinal(s_Ctx.get(), p_Output.data(), &s_Len) != 1 || !s_Len || s_Len > p_Output.size()) {
    LOG(ERROR) << "EVP_DigestSignFinal";
    p_Output.clear();
    return false;
  }
  p_Output.resize(s_Len);
  return true;
}

bool RsaPkcs1V15Verify(const unsigned char *p_Modulus, size_t p_ModulusLen, const unsigned char *p_PublicExponent, size_t p_PublicExponentLen, const unsigned char *p_Input, size_t p_InputLen, const unsigned char *p_Signature, size_t p_SignatureLen) {
  const RsaComponents s_Parts{p_Modulus, p_ModulusLen, p_PublicExponent, p_PublicExponentLen};
  if (!s_Parts.IsValid(false) || !p_Input || !p_InputLen || !p_Signature || !p_SignatureLen) {
    LOG(ERROR) << "Invalid RSA verification input";
    return false;
  }
  auto s_Key{ImportRsaKey(s_Parts)};
  if (!s_Key) {
    return false;
  }
  auto *s_Api{GetOpenSsl()};
  std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> s_Ctx{s_Api->EvpMdCtxNew(), EVP_MD_CTX_free};
  if (!s_Ctx || s_Api->EvpDigestVerifyInit(s_Ctx.get(), nullptr, EVP_sha256(), nullptr, s_Key.get()) != 1 || s_Api->EvpDigestVerifyUpdate(s_Ctx.get(), p_Input, p_InputLen) != 1) {
    LOG(ERROR) << "Failed to initialize or update RSA verification";
    return false;
  }
  if (s_Api->EvpDigestVerifyFinal(s_Ctx.get(), p_Signature, p_SignatureLen) != 1) {
    LOG(ERROR) << "EVP_DigestVerifyFinal";
    return false;
  }
  return true;
}

bool RsaPublicEncrypt(const unsigned char *p_Modulus, size_t p_ModulusLen, const unsigned char *p_PublicExponent, size_t p_PublicExponentLen, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output, size_t p_OutputLen, int32_t p_Padding) {
  return RsaCrypt({p_Modulus, p_ModulusLen, p_PublicExponent, p_PublicExponentLen}, true, p_Input, p_InputLen, p_Output, p_OutputLen, p_Padding);
}

bool RsaPrivateDecrypt(const unsigned char *p_Modulus, size_t p_ModulusLen, const unsigned char *p_PublicExponent, size_t p_PublicExponentLen, const unsigned char *p_PrivateExponent, size_t p_PrivateExponentLen, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output, size_t p_OutputLen, int32_t p_Padding) {
  return RsaCrypt({p_Modulus, p_ModulusLen, p_PublicExponent, p_PublicExponentLen, p_PrivateExponent, p_PrivateExponentLen}, false, p_Input, p_InputLen, p_Output, p_OutputLen, p_Padding);
}

// One-shot operations consume key and IV bytes in the stream constructor,
// before any resize can invalidate pointers into the destination.
namespace {

template <typename Stream>
size_t RunCipher(Stream &&p_Stream, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output) {
  if (!p_Input || !p_InputLen || p_InputLen > c_MaxInt_ - AES_BLOCK_SIZE) {
    LOG(ERROR) << "Invalid AES input or length";
    p_Output.clear();
    return 0;
  }
  if (BuffersOverlap(p_Input, p_InputLen, p_Output)) {
    LOG(ERROR) << "Input and output buffers overlap";
    return 0;
  }
  p_Output.clear();
  if (!p_Stream.IsValid() || !p_Stream.Update(p_Input, p_InputLen, p_Output) || !p_Stream.Final(p_Output)) {
    p_Output.clear();
    return 0;
  }
  return p_Output.size();
}

template <typename Stream>
bool RunDigest(Stream &&p_Stream, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output) {
  if (BuffersOverlap(p_Input, p_InputLen, p_Output)) {
    LOG(ERROR) << "Input and output buffers overlap";
    return false;
  }
  p_Output.clear();
  if (!p_Input || !p_InputLen) {
    LOG(ERROR) << "Missing digest or MAC input";
    return false;
  }
  return p_Stream.IsValid() && p_Stream.Update(p_Input, p_InputLen) && p_Stream.Final(p_Output);
}

} // namespace

size_t AesEncryptEcb(const unsigned char *p_Key, size_t p_KeyLen, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output, int32_t p_Padding) {
  return RunCipher(AesEcbStream{p_Key, p_KeyLen, nullptr, true, p_Padding}, p_Input, p_InputLen, p_Output);
}

size_t AesDecryptEcb(const unsigned char *p_Key, size_t p_KeyLen, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output, int32_t p_Padding) {
  return RunCipher(AesEcbStream{p_Key, p_KeyLen, nullptr, false, p_Padding}, p_Input, p_InputLen, p_Output);
}

size_t AesEncryptCbc(const unsigned char *p_Key, size_t p_KeyLen, const unsigned char *p_Iv, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output, int32_t p_Padding) {
  return RunCipher(AesCbcStream{p_Key, p_KeyLen, p_Iv, true, p_Padding}, p_Input, p_InputLen, p_Output);
}

size_t AesDecryptCbc(const unsigned char *p_Key, size_t p_KeyLen, const unsigned char *p_Iv, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output, int32_t p_Padding) {
  return RunCipher(AesCbcStream{p_Key, p_KeyLen, p_Iv, false, p_Padding}, p_Input, p_InputLen, p_Output);
}

size_t AesEncryptXts(const unsigned char *p_Key, size_t p_KeyLen, const unsigned char *p_Iv, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output, int32_t p_Padding) {
  return RunCipher(AesXtsStream{p_Key, p_KeyLen, p_Iv, true, p_Padding}, p_Input, p_InputLen, p_Output);
}

size_t AesDecryptXts(const unsigned char *p_Key, size_t p_KeyLen, const unsigned char *p_Iv, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output, int32_t p_Padding) {
  return RunCipher(AesXtsStream{p_Key, p_KeyLen, p_Iv, false, p_Padding}, p_Input, p_InputLen, p_Output);
}

size_t AesEncryptCbcCts(const unsigned char *p_Key, size_t p_KeyLen, const unsigned char *p_Iv, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output) {
  return RunCipher(AesCbcCtsStream{p_Key, p_KeyLen, p_Iv, true}, p_Input, p_InputLen, p_Output);
}

size_t AesDecryptCbcCts(const unsigned char *p_Key, size_t p_KeyLen, const unsigned char *p_Iv, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output) {
  return RunCipher(AesCbcCtsStream{p_Key, p_KeyLen, p_Iv, false}, p_Input, p_InputLen, p_Output);
}

bool Sha256(const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output) {
  return RunDigest(Sha256Stream{}, p_Input, p_InputLen, p_Output);
}

bool HmacSha1(const unsigned char *p_Key, int32_t p_KeyLen, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output) {
  return RunDigest(HmacSha1Stream{p_Key, p_KeyLen}, p_Input, p_InputLen, p_Output);
}

bool HmacSha256(const unsigned char *p_Key, int32_t p_KeyLen, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output) {
  return RunDigest(HmacSha256Stream{p_Key, p_KeyLen}, p_Input, p_InputLen, p_Output);
}

bool Cmac(const unsigned char *p_Key, int32_t p_KeyLen, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output) {
  return RunDigest(CmacStream{p_Key, p_KeyLen}, p_Input, p_InputLen, p_Output);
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
bool CipherStreamUpdate(EVP_CIPHER_CTX *&p_Ctx, bool p_Encrypt, const unsigned char *p_Input, size_t p_InputLen, std::vector<unsigned char> &p_Output, bool p_Xts = false) {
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
  if (p_InputLen > c_MaxInt_ - AES_BLOCK_SIZE) {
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
  // EVP may emit a buffered block on update. XTS emits exactly one
  // data unit, so a preallocated sector buffer never needs extra space.
  const size_t s_Capacity{p_InputLen + (p_Xts ? 0 : AES_BLOCK_SIZE)};
  if (s_Capacity > p_Output.max_size() - s_Offset) {
    LOG(ERROR) << "Cipher output exceeds vector limit";
    return false;
  }
  p_Output.resize(s_Offset + s_Capacity);
  int s_Len{0};
  const int s_Result{p_Encrypt ? GetOpenSsl()->EvpEncryptUpdate(p_Ctx, p_Output.data() + s_Offset, &s_Len, p_Input, static_cast<int>(p_InputLen)) : GetOpenSsl()->EvpDecryptUpdate(p_Ctx, p_Output.data() + s_Offset, &s_Len, p_Input, static_cast<int>(p_InputLen))};
  if (s_Result != 1 || s_Len < 0 || static_cast<size_t>(s_Len) > s_Capacity || (p_Xts && static_cast<size_t>(s_Len) != p_InputLen)) {
    EVP_CIPHER_CTX_free(p_Ctx);
    p_Ctx = nullptr;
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

  // PKCS#7 adds a complete block for aligned plaintext. Stage it separately
  // so failure never appends partial output or reallocates an XTS sector.
  std::array<unsigned char, AES_BLOCK_SIZE> s_Block{};
  int s_Len{0};
  const int s_Result{p_Encrypt ? GetOpenSsl()->EvpEncryptFinalEx(p_Ctx, s_Block.data(), &s_Len) : GetOpenSsl()->EvpDecryptFinalEx(p_Ctx, s_Block.data(), &s_Len)};
  EVP_CIPHER_CTX_free(p_Ctx);
  p_Ctx = nullptr;
  if (s_Result != 1 || s_Len < 0 || s_Len > AES_BLOCK_SIZE || static_cast<size_t>(s_Len) > p_Output.max_size() - p_Output.size()) {
    LOG(ERROR) << (p_Encrypt ? "EVP_EncryptFinal_ex" : "EVP_DecryptFinal_ex");
    return false;
  }
  if (s_Len) {
    p_Output.insert(p_Output.end(), s_Block.begin(), s_Block.begin() + s_Len);
  }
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
bool MacStreamUpdate(EVP_MAC_CTX *&p_Ctx, const unsigned char *p_Data, size_t p_Len) {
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
    EVP_MAC_CTX_free(p_Ctx);
    p_Ctx = nullptr;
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
  p_Output.clear();

  if (p_Ctx == nullptr) {
    LOG(ERROR) << "MAC stream is not initialized or was already finalized";
    return false;
  }

  p_Output.resize(p_OutputSize, '\0');
  size_t s_MacLen{0};
  const int s_Result{GetOpenSsl()->EvpMacFinal(p_Ctx, p_Output.data(), &s_MacLen, p_Output.size())};
  EVP_MAC_CTX_free(p_Ctx);
  p_Ctx = nullptr;
  if (s_Result != 1 || s_MacLen != p_OutputSize) {
    LOG(ERROR) << "EVP_MAC_final";
    p_Output.clear();
    return false;
  }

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
  if (p_InputLen && (p_InputLen < AES_BLOCK_SIZE || p_InputLen > (1u << 20) * AES_BLOCK_SIZE)) {
    LOG(ERROR) << "XTS data unit must contain 1 to 2^20 blocks";
    return false;
  }
  return CipherStreamUpdate(m_Ctx, m_Encrypt, p_Input, p_InputLen, p_Output, true);
}

bool AesXtsStream::Final(std::vector<unsigned char> &p_Output) {
  return CipherStreamFinal(m_Ctx, m_Encrypt, p_Output);
}

// ----------------------------------------------------------------------------
// AesCbcCtsStream
// ----------------------------------------------------------------------------

AesCbcCtsStream::AesCbcCtsStream(const unsigned char *p_Key, size_t p_KeyLen, const unsigned char *p_Iv, bool p_Encrypt) : m_Encrypt{p_Encrypt} {
  const EVP_CIPHER *s_Cipher{CbcStreamCipher(p_Key, p_KeyLen, p_Iv)};
  if (!s_Cipher) {
    return;
  }
  m_Key.assign(p_Key, p_Key + p_KeyLen);
  m_TailIv.assign(p_Iv, p_Iv + AES_BLOCK_SIZE);
  m_Pending.reserve(AES_BLOCK_SIZE);
  m_Ctx = CipherStreamInit(s_Cipher, p_Key, p_Iv, p_Encrypt, 0);
}

AesCbcCtsStream::~AesCbcCtsStream() {
  EVP_CIPHER_CTX_free(m_Ctx);
}

bool AesCbcCtsStream::IsValid() const {
  return m_Ctx != nullptr;
}

bool AesCbcCtsStream::ProcessBlocks(const unsigned char *p_Input, size_t p_Len, unsigned char *p_Output) {
  int s_Len{0};
  const int s_Result{m_Encrypt ? GetOpenSsl()->EvpEncryptUpdate(m_Ctx, p_Output, &s_Len, p_Input, static_cast<int>(p_Len)) : GetOpenSsl()->EvpDecryptUpdate(m_Ctx, p_Output, &s_Len, p_Input, static_cast<int>(p_Len))};
  if (s_Result != 1 || s_Len != static_cast<int>(p_Len)) {
    LOG(ERROR) << "Failed to process complete CBC blocks";
    EVP_CIPHER_CTX_free(m_Ctx);
    m_Ctx = nullptr;
    return false;
  }
  // The format uses the original IV for a tail following zero or one
  // complete block. Only the second and later blocks replace it.
  if (m_HasBlock || p_Len > AES_BLOCK_SIZE) {
    const auto *s_End{(m_Encrypt ? p_Output : p_Input) + p_Len};
    std::copy(s_End - AES_BLOCK_SIZE, s_End, m_TailIv.begin());
  }
  m_HasBlock = true;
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
  if (p_InputLen > c_MaxInt_ - AES_BLOCK_SIZE) {
    LOG(ERROR) << "CBC input length is too large";
    return false;
  }
  if (BuffersOverlap(p_Input, p_InputLen, p_Output)) {
    LOG(ERROR) << "Input and output buffers overlap";
    return false;
  }

  // Every complete block across the buffered remainder plus this chunk is
  // emitted immediately; only the sub-block tail stays buffered.
  const size_t s_TotalLen{m_Pending.size() + p_InputLen};
  const size_t s_FullLen{AlignDown<size_t>(s_TotalLen, AES_BLOCK_SIZE)};
  const size_t s_OutOffset{p_Output.size()};
  if (s_FullLen > p_Output.max_size() - s_OutOffset) {
    LOG(ERROR) << "CBC output exceeds vector limit";
    return false;
  }
  p_Output.resize(s_OutOffset + s_FullLen);
  size_t s_InOffset{0};
  size_t s_Out{s_OutOffset};

  // Top up the buffered remainder to a full block first
  if (!m_Pending.empty()) {
    const size_t s_Take{std::min(AES_BLOCK_SIZE - m_Pending.size(), p_InputLen)};
    m_Pending.insert(m_Pending.end(), p_Input, p_Input + s_Take);
    s_InOffset += s_Take;
    if (m_Pending.size() == AES_BLOCK_SIZE) {
      if (!ProcessBlocks(m_Pending.data(), AES_BLOCK_SIZE, p_Output.data() + s_Out)) {
        p_Output.resize(s_OutOffset);
        return false;
      }
      s_Out += AES_BLOCK_SIZE;
      m_Pending.clear();
    }
  }

  const size_t s_Bulk{AlignDown<size_t>(p_InputLen - s_InOffset, AES_BLOCK_SIZE)};
  if (s_Bulk && !ProcessBlocks(p_Input + s_InOffset, s_Bulk, p_Output.data() + s_Out)) {
    p_Output.resize(s_OutOffset);
    return false;
  }
  s_InOffset += s_Bulk;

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
  if (m_Pending.size() > p_Output.max_size() - p_Output.size()) {
    LOG(ERROR) << "CBC tail exceeds vector limit";
    return false;
  }
  std::vector<unsigned char> s_TempBlock;
  if (AesEncryptEcb(m_Key.data(), m_Key.size(), m_TailIv.data(), AES_BLOCK_SIZE, s_TempBlock, 0) != AES_BLOCK_SIZE) {
    LOG(ERROR) << "Error encrypting data";
    return false;
  }

  for (size_t l_Index{0}; l_Index < m_Pending.size(); ++l_Index) {
    p_Output.push_back(m_Pending[l_Index] ^ s_TempBlock[l_Index]);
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
    EVP_MD_CTX_free(m_Ctx);
    m_Ctx = nullptr;
    return false;
  }
  return true;
}

bool Sha256Stream::Final(std::vector<unsigned char> &p_Output) {
  p_Output.clear();

  if (m_Ctx == nullptr) {
    LOG(ERROR) << "Digest stream is not initialized or was already finalized";
    return false;
  }

  p_Output.resize(SHA256_DIGEST_LENGTH, '\0');
  unsigned int s_DigestLen{0};
  const int s_Result{GetOpenSsl()->EvpDigestFinalEx(m_Ctx, p_Output.data(), &s_DigestLen)};
  EVP_MD_CTX_free(m_Ctx);
  m_Ctx = nullptr;
  if (s_Result != 1 || s_DigestLen != SHA256_DIGEST_LENGTH) {
    LOG(ERROR) << "EVP_DigestFinal_ex";
    p_Output.clear();
    return false;
  }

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
  return MacStreamFinal(m_Ctx, AES_BLOCK_SIZE, p_Output);
}

bool RandomBytes(size_t p_Len, std::vector<unsigned char> &p_Output) {
  p_Output.clear();
  if (p_Len > static_cast<size_t>(std::numeric_limits<int>::max())) {
    return false;
  }
  if (p_Len == 0) {
    return true;
  }
  p_Output.resize(p_Len, '\0');
  if (GetOpenSsl()->RandBytes(p_Output.data(), static_cast<int>(p_Len)) != 1) {
    LOG(ERROR) << "Failed to generate random bytes";
    p_Output.clear();
    return false;
  }
  return true;
}
