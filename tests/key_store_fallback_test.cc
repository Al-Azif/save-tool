/*
 * File: key_store_fallback_test.cc
 *
 * Summary:
 *     Unit tests for HexStringToBytes fallback path.
 *
 * Description:
 *     Forces the non-charconv implementation by zeroing the feature-test
 *     macro.
 */

// Force the fallback path regardless of compiler support
#undef __cpp_lib_to_chars
#define __cpp_lib_to_chars 0

// Self
#include "key_store.h"

// C

// C++
#include <charconv>  // __cpp_lib_to_chars
#include <cstdint>   // uint8_t
#include <stdexcept> // std::invalid_argument
#include <vector>    // std::vector

// Other libraries
#include <gtest/gtest.h> // ASSERT_EQ, EXPECT_EQ, EXPECT_THROW, TEST

// This Project's

// Banned
#include "banned.h"

using namespace key_store;

TEST(KeyStoreUtilsFallback, HexStringToBytesValid) {
  std::vector<uint8_t> s_V{key_store_utils::HexStringToBytes("0a1B")};
  ASSERT_EQ(s_V.size(), 2);
  EXPECT_EQ(s_V[0], 0x0a);
  EXPECT_EQ(s_V[1], 0x1b);
}

TEST(KeyStoreUtilsFallback, HexStringToBytesInvalid) {
  EXPECT_THROW(key_store_utils::HexStringToBytes(""), std::invalid_argument);
  EXPECT_THROW(key_store_utils::HexStringToBytes("0"), std::invalid_argument);
  EXPECT_THROW(key_store_utils::HexStringToBytes("zz"), std::invalid_argument);
}
