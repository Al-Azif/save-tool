/*
 * File: sealed_key_test.cc
 *
 * Wire format, authentication, buffer ownership and keystore regression tests.
 */

// Self
#include "sealed_key.h"

// C

// C++
#include <cstddef> // size_t
#include <cstdint> // UINT16_MAX, UINT32_MAX, uint32_t
#include <memory>  // std::atomic_load, std::atomic_store, std::shared_ptr
#include <numeric> // std::iota
#include <string>  // std::string, std::to_string
#include <vector>  // std::vector

// Other libraries
#include "nlohmann/json.hpp" // nlohmann::json
#include <gtest/gtest.h>     // ASSERT_EQ, ASSERT_TRUE, EXPECT_EQ, EXPECT_FALSE, EXPECT_TRUE, TEST_F, testing::Test

// This Project's
#include "key_store.h" // key_store::g_KeyStore, key_store::LoadKeyStoreFromBuffer

// Banned
#include "banned.h"

namespace {

// Fixed synthetic record produced independently with the OpenSSL enc command
// and Python hmac.digest. The keyset spans both bytes. No project serializer
// or crypto wrapper is used to derive the expected bytes.
// clang-format off
const std::vector<unsigned char> c_Record_{
  0x70, 0x66, 0x73, 0x53, 0x4B, 0x4B, 0x65, 0x79, 0x02, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
  0x66, 0xE9, 0x4B, 0xD4, 0xEF, 0x8A, 0x2C, 0x3B, 0x88, 0x4C, 0xFA, 0x59, 0xCA, 0x34, 0x2B, 0x2E,
  0x70, 0xFC, 0xC2, 0x94, 0xB8, 0x73, 0x09, 0x29, 0x44, 0x28, 0x72, 0xF8, 0x66, 0x4E, 0xC9, 0x85,
  0xB1, 0x39, 0x65, 0xA4, 0x6D, 0x70, 0x61, 0x0E, 0xDE, 0x3E, 0x68, 0x50, 0xB5, 0x63, 0x53, 0xF0,
  0x1E, 0xEC, 0x40, 0xA3, 0x00, 0xD5, 0xDA, 0x1C, 0xB4, 0x0D, 0x4F, 0x82, 0x7F, 0x0D, 0xDF, 0x91
};
// clang-format on
constexpr uint32_t c_Keyset_{258};

class SealedKey : public testing::Test {
protected:
  std::shared_ptr<nlohmann::json> m_Previous{std::atomic_load(&key_store::g_KeyStore)};
  std::vector<unsigned char> m_Key;
  std::vector<unsigned char> m_Iv;

  static bool Load(const nlohmann::json &p_Keys) {
    const std::string s_Json{p_Keys.dump()};
    return key_store::LoadKeyStoreFromBuffer(reinterpret_cast<const unsigned char *>(s_Json.data()), s_Json.size());
  }

  static nlohmann::json TestStore(uint32_t p_Keyset = c_Keyset_, size_t p_AesSize = 16) {
    std::string s_Sign(64, '0');
    for (size_t i{1}; i < s_Sign.size(); i += 2) {
      s_Sign[i] = '1';
    }
    nlohmann::json s_Keys;
    const std::string s_Name{std::to_string(p_Keyset)};
    s_Keys["PS4"]["SEALED_KEY"]["KEY_ENC_KEY"][s_Name] = std::string(p_AesSize * 2, '0');
    s_Keys["PS4"]["SEALED_KEY"]["KEY_SIGN_KEY"][s_Name] = s_Sign;
    return s_Keys;
  }

  void SetUp() override {
    m_Key.resize(32);
    m_Iv.resize(16);
    std::iota(m_Key.begin(), m_Key.end(), 0);
    std::iota(m_Iv.begin(), m_Iv.end(), 0);
    ASSERT_TRUE(Load(TestStore()));
  }
  void TearDown() override {
    std::atomic_store(&key_store::g_KeyStore, m_Previous);
  }
};

TEST_F(SealedKey, EncryptMatchesIndependentRecord) {
  std::vector<unsigned char> s_Output;
  ASSERT_TRUE(sealed_key::Encrypt(m_Key.data(), m_Key.size(), m_Iv.data(), m_Iv.size(), c_Keyset_, s_Output));
  EXPECT_EQ(s_Output, c_Record_);
}

TEST_F(SealedKey, DecryptUnalignedIndependentRecord) {
  std::vector<unsigned char> s_Input{0};
  s_Input.insert(s_Input.end(), c_Record_.begin(), c_Record_.end());
  std::vector<unsigned char> s_Output;
  ASSERT_TRUE(sealed_key::Decrypt(s_Input.data() + 1, c_Record_.size(), s_Output));
  EXPECT_EQ(s_Output, m_Key);
}

TEST_F(SealedKey, KeysetBoundaries) {
  for (const uint32_t l_Index : {0U, 65535U}) {
    ASSERT_TRUE(Load(TestStore(l_Index)));
    std::vector<unsigned char> s_Record, s_Output;
    ASSERT_TRUE(sealed_key::Encrypt(m_Key.data(), m_Key.size(), m_Iv.data(), l_Index, s_Record));
    ASSERT_EQ(s_Record.size(), 96U);
    EXPECT_EQ(s_Record[8], l_Index & 0xFF);
    EXPECT_EQ(s_Record[9], l_Index >> 8);
    ASSERT_TRUE(sealed_key::Decrypt(s_Record.data(), s_Record.size(), s_Output));
    EXPECT_EQ(s_Output, m_Key);
  }
}

TEST_F(SealedKey, RejectsUnrepresentableKeysetEvenWhenConfigured) {
  for (const uint32_t l_Index : {UINT16_MAX + 1U, UINT32_MAX}) {
    ASSERT_TRUE(Load(TestStore(l_Index)));
    std::vector<unsigned char> s_Output{1};
    EXPECT_FALSE(sealed_key::Encrypt(m_Key.data(), m_Key.size(), m_Iv.data(), l_Index, s_Output));
    EXPECT_TRUE(s_Output.empty());
  }
}

TEST_F(SealedKey, SizeAndNullChecks) {
  std::vector<unsigned char> s_Output{1};
  EXPECT_FALSE(sealed_key::IsSealedKey(nullptr, 96));
  EXPECT_FALSE(sealed_key::Decrypt(nullptr, 96, s_Output));
  EXPECT_TRUE(s_Output.empty());
  for (size_t i{0}; i < 96; ++i) {
    EXPECT_FALSE(sealed_key::IsSealedKey(c_Record_.data(), i));
    EXPECT_FALSE(sealed_key::Decrypt(c_Record_.data(), i, s_Output));
  }
  std::vector<unsigned char> s_Long{c_Record_};
  s_Long.push_back(0);
  EXPECT_FALSE(sealed_key::IsSealedKey(s_Long.data(), s_Long.size()));
  EXPECT_FALSE(sealed_key::Decrypt(s_Long.data(), s_Long.size(), s_Output));
}

TEST_F(SealedKey, RejectsEverySingleByteChange) {
  ASSERT_TRUE(sealed_key::IsSealedKey(c_Record_.data(), 96));
  std::vector<unsigned char> s_Input{c_Record_};
  for (size_t i{0}; i < s_Input.size(); ++i) {
    s_Input[i] ^= 1;
    const bool s_StructuralError{i < 8 || (i >= 10 && i < 16)};
    EXPECT_EQ(sealed_key::IsSealedKey(s_Input.data(), s_Input.size()), !s_StructuralError) << i;
    std::vector<unsigned char> s_Output{1};
    EXPECT_FALSE(sealed_key::Decrypt(s_Input.data(), s_Input.size(), s_Output)) << i;
    EXPECT_TRUE(s_Output.empty()) << i;
    s_Input[i] ^= 1;
  }
}

TEST_F(SealedKey, RejectsInvalidKeyAndIv) {
  std::vector<unsigned char> s_Output{1};
  EXPECT_FALSE(sealed_key::Encrypt(nullptr, 32, m_Iv.data(), 16, c_Keyset_, s_Output));
  EXPECT_TRUE(s_Output.empty());
  EXPECT_FALSE(sealed_key::Encrypt(m_Key.data(), 32, nullptr, 16, c_Keyset_, s_Output));
  for (size_t l_Size : {0U, 15U, 17U, 31U, 33U}) {
    EXPECT_FALSE(sealed_key::Encrypt(m_Key.data(), l_Size, m_Iv.data(), 16, c_Keyset_, s_Output));
    EXPECT_FALSE(sealed_key::Encrypt(m_Key.data(), 32, m_Iv.data(), l_Size, c_Keyset_, s_Output));
  }
}

TEST_F(SealedKey, RejectsOverlappingKeyAndIvBeforeClearingOutput) {
  std::vector<unsigned char> s_Output(64, 7);
  const std::vector<unsigned char> s_Original{s_Output};
  EXPECT_FALSE(sealed_key::Encrypt(s_Output.data() + 8, 32, m_Iv.data(), 16, c_Keyset_, s_Output));
  EXPECT_EQ(s_Output, s_Original);
  EXPECT_FALSE(sealed_key::Encrypt(m_Key.data(), 32, s_Output.data() + 4, c_Keyset_, s_Output));
  EXPECT_EQ(s_Output, s_Original);
}

TEST_F(SealedKey, RejectsOverlappingRecordBeforeClearingOutput) {
  std::vector<unsigned char> s_Output{c_Record_};
  EXPECT_FALSE(sealed_key::Decrypt(s_Output.data(), s_Output.size(), s_Output));
  EXPECT_EQ(s_Output, c_Record_);
  s_Output.insert(s_Output.begin(), 0);
  EXPECT_FALSE(sealed_key::Decrypt(s_Output.data() + 1, 96, s_Output));
  EXPECT_EQ(s_Output.size(), 97U);
}

TEST_F(SealedKey, MissingKeysNeverProduceOutput) {
  for (const auto *l_Name : {"KEY_ENC_KEY", "KEY_SIGN_KEY"}) {
    // Default-init + assign: brace-init from a single json value invokes the
    // initializer_list ctor on some compilers, wrapping the value in an array
    nlohmann::json s_Store{};
    s_Store = TestStore();
    s_Store["PS4"]["SEALED_KEY"].erase(l_Name);
    ASSERT_TRUE(Load(s_Store));
    std::vector<unsigned char> s_Output{1};
    EXPECT_FALSE(sealed_key::Decrypt(c_Record_.data(), 96, s_Output));
    EXPECT_TRUE(s_Output.empty());
    EXPECT_FALSE(sealed_key::Encrypt(m_Key.data(), 32, m_Iv.data(), c_Keyset_, s_Output));
    EXPECT_TRUE(s_Output.empty());
  }
}

TEST_F(SealedKey, RejectsOtherAesWidths) {
  for (size_t l_Size : {0U, 1U, 15U, 17U, 24U, 32U}) {
    ASSERT_TRUE(Load(TestStore(c_Keyset_, l_Size)));
    std::vector<unsigned char> s_Output;
    EXPECT_FALSE(sealed_key::Encrypt(m_Key.data(), 32, m_Iv.data(), c_Keyset_, s_Output));
    EXPECT_FALSE(sealed_key::Decrypt(c_Record_.data(), 96, s_Output));
    EXPECT_TRUE(s_Output.empty());
  }
}

TEST_F(SealedKey, IncorrectSigningKey) {
  // Default-init + assign: brace-init from a single json value invokes the
  // initializer_list ctor on some compilers, wrapping the value in an array
  nlohmann::json s_Store{};
  s_Store = TestStore();
  s_Store["PS4"]["SEALED_KEY"]["KEY_SIGN_KEY"]["258"] = std::string(64, '2');
  ASSERT_TRUE(Load(s_Store));
  std::vector<unsigned char> s_Output{1};
  EXPECT_FALSE(sealed_key::Decrypt(c_Record_.data(), 96, s_Output));
  EXPECT_TRUE(s_Output.empty());
}

TEST_F(SealedKey, ArrayKeyStoreRoundTrip) {
  nlohmann::json s_Store;
  s_Store["PS4"]["SEALED_KEY"]["KEY_ENC_KEY"] = {std::string(32, '0')};
  s_Store["PS4"]["SEALED_KEY"]["KEY_SIGN_KEY"] = {std::string(32, '1')};
  ASSERT_TRUE(Load(s_Store));
  std::vector<unsigned char> s_Record, s_Output;
  ASSERT_TRUE(sealed_key::Encrypt(m_Key.data(), 32, m_Iv.data(), 0, s_Record));
  ASSERT_TRUE(sealed_key::Decrypt(s_Record.data(), s_Record.size(), s_Output));
  EXPECT_EQ(s_Output, m_Key);
}
} // namespace
