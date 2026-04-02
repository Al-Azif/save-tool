// This is an open source non-commercial project. Dear PVS-Studio, please check it.
// PVS-Studio Static Code Analyzer for C, C++, C#, and Java: https://pvs-studio.com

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
#include <vector> // std::vector

// Other libraries
#include <gtest/gtest.h> // testing::Test, EXPECT_*

// This Project's

// Banned
#include "../external/banned/banned.h"

using namespace key_store;

TEST(KeyStoreUtilsFallback, HexStringToBytesValid) {
  std::vector<uint8_t> v{key_store_utils::HexStringToBytes("0a1B")};
  ASSERT_EQ(v.size(), 2);
  EXPECT_EQ(v[0], 0x0a);
  EXPECT_EQ(v[1], 0x1b);
}

TEST(KeyStoreUtilsFallback, HexStringToBytesInvalid) {
  EXPECT_THROW(key_store_utils::HexStringToBytes(""), std::invalid_argument);
  EXPECT_THROW(key_store_utils::HexStringToBytes("0"), std::invalid_argument);
  EXPECT_THROW(key_store_utils::HexStringToBytes("zz"), std::invalid_argument);
}
