/*
 * File: key_store_fallback_test.cc
 *
 * Portability tests for the common ASCII decoder. Redefining a standard
 * feature macro in just this translation unit could select two different
 * inline definitions in one program.
 */

// Self
#include "key_store.h"

// C

// C++
#include <cstddef>     // size_t
#include <stdexcept>   // std::invalid_argument
#include <string>      // std::string
#include <string_view> // std::string_view, std::string_view::npos
#include <vector>      // std::vector

// Other libraries
#include <gtest/gtest.h> // EXPECT_EQ, EXPECT_THROW, TEST

// This Project's

// Banned
#include "banned.h"

TEST(KeyStoreUtilsFallback, HexStringToBytesValid) {
  constexpr std::string_view c_High_{"0123456789ABCDEF"};
  constexpr std::string_view c_Low_{"0123456789abcdef"};
  std::string s_Hex;
  std::vector<unsigned char> s_Expected;
  for (size_t i{0}; i < 256; ++i) {
    s_Hex += c_High_[i >> 4];
    s_Hex += c_Low_[i & 15];
    s_Expected.push_back(static_cast<unsigned char>(i));
  }
  EXPECT_EQ(key_store::key_store_utils::HexStringToBytes(s_Hex), s_Expected);
}

TEST(KeyStoreUtilsFallback, HexStringToBytesInvalid) {
  EXPECT_THROW(key_store::key_store_utils::HexStringToBytes(""), std::invalid_argument);
  EXPECT_THROW(key_store::key_store_utils::HexStringToBytes("0"), std::invalid_argument);
  EXPECT_THROW(key_store::key_store_utils::HexStringToBytes("zz"), std::invalid_argument);
  EXPECT_THROW(key_store::key_store_utils::HexStringToBytes("0xff"), std::invalid_argument);
}

TEST(KeyStoreUtilsFallback, OnlyAsciiHexDigitsInEitherPosition) {
  constexpr std::string_view c_Valid_{"0123456789abcdefABCDEF"};
  for (size_t i{0}; i < 256; ++i) {
    const char s_Byte{static_cast<char>(i)};
    const bool s_Valid{c_Valid_.find(s_Byte) != std::string_view::npos};
    EXPECT_EQ(key_store::key_store_utils::IsHexDigit(s_Byte), s_Valid);
    if (!s_Valid) {
      EXPECT_THROW(key_store::key_store_utils::HexStringToBytes(std::string(1, s_Byte) + '0'), std::invalid_argument);
      EXPECT_THROW(key_store::key_store_utils::HexStringToBytes('0' + std::string(1, s_Byte)), std::invalid_argument);
    }
  }
}
