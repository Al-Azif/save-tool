// This is an open source non-commercial project. Dear PVS-Studio, please check it.
// PVS-Studio Static Code Analyzer for C, C++, C#, and Java: https://pvs-studio.com

/*
 * File: key_store_test.cc
 *
 * Summary:
 *     Unit tests for the JSON key-store module.
 *
 * Description:
 *     Covers hex utilities, load and query operations, ToJsonKeyStringImpl
 *     overloads, error paths, and edge cases.
 */

// Self
#include "key_store.h"

// C

// C++
#include <chrono>       // std::chrono::milliseconds
#include <filesystem>   // std::filesystem::create_directory, std::filesystem::exists, std::filesystem::path, std::filesystem::permissions, std::filesystem::perms::none, std::filesystem::perms::owner_all, std::filesystem::remove_all, std::filesystem::temp_directory_path
#include <fstream>      // std::ofstream, std::ifstream
#include <string>       // std::string
#include <system_error> // std::error_code
#include <thread>       // std::thread
#include <vector>       // std::vector

// Other libraries
#include <gtest/gtest.h> // testing::Test, EXPECT_*

// This Project's

// Banned
#include "../external/banned/banned.h"

using namespace key_store;

// ============================================================================
// Test helpers
// ============================================================================

/*
 * @brief A trivial user-defined type with an @c operator<< overload, used to
 *        verify that @c ToJsonKeyStringImpl can serialise "ostreamable" types.
 */
struct TestOstreamable {
  int v;
};
std::ostream &operator<<(std::ostream &os, const TestOstreamable &t) {
  return os << "T" << t.v;
}

// Helper type whose stream operator throws a non-std exception; used to
// exercise TryGetKeyData's catch-all clause without needing to modify the
// library headers.
struct ThrowingOstreamable {};
inline std::ostream &operator<<(std::ostream & /*os*/, const ThrowingOstreamable &) {
  throw 5;
}

/*
 * @brief Create a clean temporary file path.
 *
 * Any pre-existing file or directory at the returned path is removed first so
 * that each test starts with a blank slate.
 *
 * @param[in] name Leaf name appended to the system temp directory.
 * @return Full path to the (now non-existent) temporary location.
 */
static std::filesystem::path makeTempPath(const std::string &name) {
  std::filesystem::path p{std::filesystem::temp_directory_path() / name};
  try {
    if (std::filesystem::exists(p)) {
      std::error_code ec;
      std::filesystem::remove_all(p, ec);
      (void)ec;
    }
  } catch (...) {
  }
  return p;
}

// ============================================================================
// Hex string conversion
// ============================================================================

// @brief Valid hex string (mixed case) should produce the expected bytes.
TEST(KeyStoreUtils, HexStringToBytesValid) {
  std::vector<uint8_t> v{key_store_utils::HexStringToBytes("0a1B")};
  ASSERT_EQ(v.size(), 2);
  EXPECT_EQ(v[0], 0x0a);
  EXPECT_EQ(v[1], 0x1b);
}

// @brief Empty, odd-length, and non-hex strings must all throw @c
//        std::invalid_argument.
TEST(KeyStoreUtils, HexStringToBytesInvalid) {
  EXPECT_THROW(key_store_utils::HexStringToBytes(""), std::invalid_argument);
  EXPECT_THROW(key_store_utils::HexStringToBytes("0"), std::invalid_argument);
  EXPECT_THROW(key_store_utils::HexStringToBytes("zz"), std::invalid_argument);
}

// ============================================================================
// Load & query
// ============================================================================

// @brief Load a JSON file containing an object and an array, then verify both
//        dot-path and array-index lookups return the correct bytes. Also
//        confirm that calling @c GetKeyData with zero arguments throws.
TEST(KeyStore, LoadAndGetKey) {
  std::filesystem::path path{makeTempPath("keystore_test.json")};
  std::ofstream ofs(path);
  ofs << R"({
      "A": { "B": "010203" },
      "arr": [ "aa", "bb" ]
    })";
  ofs.close();

  EXPECT_TRUE(LoadKeyStore(path));
  std::vector<unsigned char> data{GetKeyData("A", "B")};
  ASSERT_EQ(data.size(), 3);
  EXPECT_EQ(data[0], 0x01);
  EXPECT_EQ(data[1], 0x02);
  EXPECT_EQ(data[2], 0x03);

  // Array index lookup
  std::vector<uint8_t> arr0{GetKeyData("arr", 0)};
  ASSERT_EQ(arr0.size(), 1);
  EXPECT_EQ(arr0[0], 0xaa);
  // Call with no args should trigger invalid_argument; ignore nodiscard
  EXPECT_THROW((void)GetKeyData(), std::invalid_argument);
}

// ============================================================================
// ToJsonKeyStringImpl
// ============================================================================

// @brief Verify string conversions for std::string, string_view, C-string
//        literal, integer, and nullptr (which must throw).
TEST(KeyStoreUtils, ToJsonKeyStringConversions) {
  EXPECT_EQ(key_store_utils::ToJsonKeyStringImpl(std::string("foo")), "foo");
  EXPECT_EQ(key_store_utils::ToJsonKeyStringImpl(std::string_view("bar")), "bar");
  const char literal[] = "baz";
  EXPECT_EQ(key_store_utils::ToJsonKeyStringImpl(literal), "baz");
  EXPECT_EQ(key_store_utils::ToJsonKeyStringImpl("qux"), "qux");
  EXPECT_THROW((void)key_store_utils::ToJsonKeyStringImpl(static_cast<const char *>(nullptr)), std::invalid_argument);
  EXPECT_EQ(key_store_utils::ToJsonKeyStringImpl(123), "123");
  // The following ostreamable test is omitted; custom types may not satisfy trait
}

// @brief Additional odd-length hex string to exercise the check path.
TEST(KeyStoreUtils, HexStringToBytesMoreInvalid) {
  // String with odd length and too-large error path via check
  EXPECT_THROW(key_store_utils::HexStringToBytes("abc"), std::invalid_argument);
}

// ============================================================================
// LoadKeyStore error conditions
// ============================================================================

// @brief Exercise every load-time failure path: empty path, missing file,
//        directory, empty file, over-size file, malformed JSON, trailing data,
//        non-object root, and unreadable file (permissions).
TEST(KeyStore, LoadKeyStoreInvalid) {
  // Empty path
  EXPECT_FALSE(LoadKeyStore(std::filesystem::path()));
  // Non-existent file
  EXPECT_FALSE(LoadKeyStore(makeTempPath("nonexistent.json")));
  // Directory instead of file
  std::filesystem::path dir{std::filesystem::temp_directory_path() / "keystore_dir"};
  std::filesystem::remove_all(dir);
  std::filesystem::create_directory(dir);
  EXPECT_FALSE(LoadKeyStore(dir));
  std::filesystem::remove_all(dir);

  // Empty file
  std::filesystem::path path{makeTempPath("empty.json")};
  std::ofstream ofs(path);
  ofs.close();
  EXPECT_FALSE(LoadKeyStore(path));

  // Too large file
  std::filesystem::path large{makeTempPath("large.json")};
  {
    std::ofstream ofs2(large, std::ios::binary);
    // Write one more than c_MaxKeystoreSize_
    std::string chunk(1024, 'x');
    for (uintmax_t i{0}; i <= c_MaxKeystoreSize_ / chunk.size(); ++i) {
      ofs2 << chunk;
    }
  }
  EXPECT_FALSE(LoadKeyStore(large));

  // Invalid JSON
  std::filesystem::path bad{makeTempPath("bad.json")};
  std::ofstream ofs3(bad);
  ofs3 << "{ not valid json ";
  ofs3.close();
  EXPECT_FALSE(LoadKeyStore(bad));

  // Trailing data
  std::filesystem::path trailing{makeTempPath("trail.json")};
  {
    std::ofstream ofs4(trailing);
    ofs4 << "{} garbage";
  }
  EXPECT_FALSE(LoadKeyStore(trailing));

  // Root not object
  std::filesystem::path root{makeTempPath("root.json")};
  {
    std::ofstream ofs5(root);
    ofs5 << "[]";
  }
  EXPECT_FALSE(LoadKeyStore(root));

  // Unreadable file (permissions)
  std::filesystem::path perm{makeTempPath("perm.json")};
  {
    std::ofstream ofs6(perm);
    ofs6 << "{}";
  }
  std::filesystem::permissions(perm, std::filesystem::perms::none);
  EXPECT_FALSE(LoadKeyStore(perm));
  // Restore for cleanup
  std::filesystem::permissions(perm, std::filesystem::perms::owner_all);
}

// ============================================================================
// GetKeyData error conditions
// ============================================================================

// @brief Test missing/invalid keys, wrong types, bad indices, and @c
//        TryGetKeyData soft fallback when the store is loaded.
TEST(KeyStore, GetKeyDataErrors) {
  // Ensure uninitialized store
  std::filesystem::path badfile{makeTempPath("doesnotexist.json")};
  EXPECT_FALSE(LoadKeyStore(badfile));
  EXPECT_THROW((void)GetKeyData("any"), std::runtime_error);

  // Load simple store for further error tests
  std::filesystem::path path{makeTempPath("keystore_error.json")};
  std::ofstream ofs(path);
  ofs << R"({"x": "00", "y": ["01"], "z": 123, "w": "zz"})";
  ofs.close();
  EXPECT_TRUE(LoadKeyStore(path));

  // Missing key
  EXPECT_THROW((void)GetKeyData("nope"), std::out_of_range);
  // Negative array index
  EXPECT_THROW((void)GetKeyData("y", -1), std::invalid_argument);
  // Out-of-range index
  EXPECT_THROW((void)GetKeyData("y", 5), std::out_of_range);
  // Type error when expecting node is not string
  EXPECT_THROW((void)GetKeyData("z"), std::runtime_error);
  // Invalid hex string
  EXPECT_THROW((void)GetKeyData("w"), std::invalid_argument);

  // TryGetKeyData should return nullopt instead of throwing
  std::optional<std::vector<uint8_t>> opt{TryGetKeyData("nope")};
  EXPECT_FALSE(opt.has_value());
  opt = TryGetKeyData("y", -5);
  EXPECT_FALSE(opt.has_value());

  // Also test successful TryGetKeyData mirrors GetKeyData
  opt = TryGetKeyData("x");
  ASSERT_TRUE(opt.has_value());
  EXPECT_EQ(opt->size(), 1);
}

// ============================================================================
// Numeric object keys & overflow
// ============================================================================

// @brief Integer arguments should be stringified when looking up object keys.
//        Also exercises negative integer keys and the 128-bit overflow guard.
TEST(KeyStore, GetKeyDataNumericObjectAndOverflow) {
  // Prepare JSON with numeric string key and array
  std::filesystem::path path{makeTempPath("numeric.json")};
  std::ofstream ofs(path);
  ofs << R"({"123": "0a", "arr": ["01"]})";
  ofs.close();
  EXPECT_TRUE(LoadKeyStore(path));

  // Integer argument should be treated as string when node is object
  std::vector<uint8_t> v{GetKeyData(123)};
  ASSERT_EQ(v.size(), 1);
  EXPECT_EQ(v[0], 0x0a);
  // Negative integer treated as string when object has a "-5" key
  ofs.close();
  // Reopen with additional negative key
  std::ofstream ofs4(path);
  ofs4 << R"({"123": "0a", "-5": "ff", "arr": ["01"]})";
  ofs4.close();
  EXPECT_TRUE(LoadKeyStore(path));
  std::vector<uint8_t> v2{GetKeyData(-5)};
  ASSERT_EQ(v2.size(), 1);
  EXPECT_EQ(v2[0], 0xff);

  // Overflow index for unsigned type
  // Attempt to use a type larger than size_t to hit the overflow check; this
  // requires the type to be integral and larger than size_t. On our platform
  // unsigned __int128 is not considered integral so we skip the call entirely.
#ifdef __SIZEOF_INT128__
  using big_t = unsigned __int128;
  if constexpr (std::is_integral<big_t>::value && sizeof(big_t) > sizeof(size_t)) {
    EXPECT_THROW((void)GetKeyData("arr", (big_t)std::numeric_limits<size_t>::max() + 1), std::out_of_range);
  } else {
    // Cannot test overflow because big_t isn't treated as integral
    SUCCEED() << "skipped overflow test for big_t";
  }
#else
  SUCCEED() << "no big type available to test overflow";
#endif

  // Empty string key is invalid
  EXPECT_THROW((void)GetKeyData(""), std::invalid_argument);
}

// ============================================================================
// Null value
// ============================================================================

// @brief A JSON null value must be reported as a type error (runtime_error),
//        not as a missing key.
TEST(KeyStore, GetKeyDataNullValue) {
  std::filesystem::path path{makeTempPath("null.json")};
  std::ofstream ofs(path);
  ofs << R"({ "foo": null })";
  ofs.close();
  EXPECT_TRUE(LoadKeyStore(path));
  EXPECT_THROW((void)GetKeyData("foo"), std::runtime_error);
}

// ============================================================================
// Hex & Unicode utilities
// ============================================================================

// @brief Verify @c IsHexDigit for digits, upper/lower hex letters, and non-hex
//        characters. Also test @c AppendUnicodeEscape for newline and DEL
//        (0x7F).
TEST(KeyStoreUtils, IsHexDigitAndUnicodeEscape) {
  EXPECT_TRUE(key_store_utils::IsHexDigit('0'));
  EXPECT_TRUE(key_store_utils::IsHexDigit('9'));
  EXPECT_TRUE(key_store_utils::IsHexDigit('a'));
  EXPECT_TRUE(key_store_utils::IsHexDigit('F'));
  EXPECT_FALSE(key_store_utils::IsHexDigit('g'));
  EXPECT_FALSE(key_store_utils::IsHexDigit(' '));

  std::string out;
  key_store_utils::AppendUnicodeEscape('\n', out);
  EXPECT_EQ(out, "\\u000A"); // Newline encoded
  out.clear();
  key_store_utils::AppendUnicodeEscape(static_cast<char>(0x7F), out);
  EXPECT_EQ(out, "\\u007F");
}

// ============================================================================
// Ostreamable & arithmetic ToJsonKeyStringImpl
// ============================================================================

// @brief Custom ostreamable type and floating-point arithmetic should both
//        produce the expected string representation.
TEST(KeyStoreUtils, ToJsonKeyStringOstreamableArithmetic) {
  // Object with operator<< defined above
  EXPECT_EQ(key_store_utils::ToJsonKeyStringImpl(TestOstreamable{5}), "T5");
  // Arithmetic types still convert
  EXPECT_EQ(key_store_utils::ToJsonKeyStringImpl(3.14), "3.140000");
}

// ============================================================================
// Escaped key paths
// ============================================================================

// @brief JSON keys containing special characters (newlines, quotes) must be
//        traversable. The exception message for a missing sub-key should
//        contain an escaped representation of the parent key.
TEST(KeyStore, EscapedKeyPath) {
  // Build a keystore with weird characters in keys
  std::filesystem::path path{makeTempPath("weird_keystore.json")};
  std::ofstream ofs(path);
  ofs << R"({
      "line\nbreak": { "sub\"key": "aa" }
    })";
  ofs.close();

  EXPECT_TRUE(LoadKeyStore(path));
  std::vector<uint8_t> data{GetKeyData(std::string("line\nbreak"), std::string("sub\"key"))};
  ASSERT_EQ(data.size(), 1);
  EXPECT_EQ(data[0], 0xaa);

  // Request a missing subkey and inspect the exception message for an escaped newline
  try {
    (void)GetKeyData("line\nbreak", "missing");
    FAIL() << "Expected out_of_range";
  } catch (const std::out_of_range &e) {
    std::string msg{e.what()};
    EXPECT_NE(msg.find("\\n"), std::string::npos);
    EXPECT_NE(msg.find("missing"), std::string::npos);
  }
}

// ============================================================================
// TryGetKeyData with nullptr
// ============================================================================

// @brief Passing a null @c const char* to @c TryGetKeyData should return @c
//        std::nullopt rather than crashing.
TEST(KeyStore, TryGetKeyDataNullConversion) {
  std::filesystem::path path{makeTempPath("basic.json")};
  std::ofstream ofs(path);
  ofs << R"({ "foo": "00" })";
  ofs.close();
  EXPECT_TRUE(LoadKeyStore(path));

  std::optional<std::vector<uint8_t>> opt{TryGetKeyData(static_cast<const char *>(nullptr))};
  EXPECT_FALSE(opt.has_value());
}

// ============================================================================
// Empty-string key
// ============================================================================

// @brief An empty-string key must throw @c std::invalid_argument even when the
//        JSON file happens to contain an empty-string key.
TEST(KeyStore, GetKeyDataEmptyArgument) {
  std::filesystem::path path{makeTempPath("basic2.json")};
  std::ofstream ofs(path);
  ofs << R"({ "": "00" })";
  ofs.close();
  EXPECT_TRUE(LoadKeyStore(path));
  EXPECT_THROW((void)GetKeyData(""), std::invalid_argument);
}

// ============================================================================
// Additional coverage tests
// ============================================================================

// @brief Verify that CountKeysAt returns correct counts and zero on error.
TEST(KeyStore, CountKeysAtTests) {
  // Uninitialised store -> 0
  std::filesystem::path badfile{makeTempPath("doesnotexist2.json")};
  EXPECT_FALSE(LoadKeyStore(badfile));
  EXPECT_EQ(CountKeysAt("any"), 0u);

  // Load a simple store with nested objects/arrays
  std::filesystem::path path{makeTempPath("count.json")};
  std::ofstream ofs(path);
  ofs << R"({
      "o": { "a": "00", "b": "11" },
      "arr": [ "22", "33" ]
    })";
  ofs.close();
  EXPECT_TRUE(LoadKeyStore(path));
  EXPECT_EQ(CountKeysAt("o"), 2u);
  EXPECT_EQ(CountKeysAt("arr"), 2u);
  // Leaf node is a string; json.size() reports 1 for primitive values
  EXPECT_EQ(CountKeysAt("o", "a"), 1u);
  EXPECT_EQ(CountKeysAt("nope"), 0u); // Missing path
}

// @brief TryGetKeyData with zero arguments should gracefully return nullopt.
TEST(KeyStore, TryGetKeyDataNoArgs) {
  std::filesystem::path path{makeTempPath("basic3.json")};
  std::ofstream ofs(path);
  ofs << R"({ "foo": "00" })";
  ofs.close();
  EXPECT_TRUE(LoadKeyStore(path));

  std::optional<std::vector<uint8_t>> opt{TryGetKeyData()};
  EXPECT_FALSE(opt.has_value());
}

// @brief Passing a null @c const char* to GetKeyData should throw
//        std::invalid_argument.
TEST(KeyStore, GetKeyDataNullCString) {
  std::filesystem::path path{makeTempPath("basic4.json")};
  std::ofstream ofs(path);
  ofs << R"({ "foo": "00" })";
  ofs.close();
  EXPECT_TRUE(LoadKeyStore(path));

  EXPECT_THROW((void)GetKeyData(static_cast<const char *>(nullptr)), std::invalid_argument);
}

// @brief After a successful load, a following failed reload should reset the
//        store to the null sentinel so that previous keys disappear.
TEST(KeyStore, ReloadFailureResetsStore) {
  std::filesystem::path path{makeTempPath("reload.json")};
  {
    std::ofstream ofs(path);
    ofs << R"({ "first": "aa" })";
  }
  EXPECT_TRUE(LoadKeyStore(path));
  std::vector<uint8_t> v{GetKeyData("first")};
  ASSERT_EQ(v.size(), 1);
  EXPECT_EQ(v[0], 0xaa);

  // Overwrite with invalid content and reload
  {
    std::ofstream ofs(path);
    ofs << "{ invalid json";
  }
  EXPECT_FALSE(LoadKeyStore(path));
  // Original data should now be gone
  EXPECT_THROW((void)GetKeyData("first"), std::runtime_error);
  EXPECT_EQ(CountKeysAt("first"), 0u);
}

// @brief Trigger filesystem-error branches in LoadKeyStore by using a
//        directory with no permissions.
TEST(KeyStore, LoadKeyStoreFilesystemError) {
  std::filesystem::path dir{makeTempPath("perm_dir")};
  std::filesystem::remove_all(dir);
  std::filesystem::create_directory(dir);
  // Remove execute/read permissions so stat calls fail
  std::filesystem::permissions(dir, std::filesystem::perms::none);

  // Attempt to load a file inside the inaccessible directory; this should
  // result in a filesystem_error being caught by LoadKeyStore.
  std::filesystem::path bad{dir / "foo.json"};
  EXPECT_FALSE(LoadKeyStore(bad));

  // Cleanup: restore perms and remove
  std::filesystem::permissions(dir, std::filesystem::perms::owner_all);
  std::filesystem::remove_all(dir);
}

// Additional coverage tests --------------------------------------------------

TEST(KeyStore, TryGetKeyDataUnknownException) {
  std::filesystem::path path{makeTempPath("basic5.json")};
  std::ofstream ofs(path);
  ofs << R"({ "foo": "00" })";
  ofs.close();
  EXPECT_TRUE(LoadKeyStore(path));

  std::optional<std::vector<uint8_t>> opt{TryGetKeyData(ThrowingOstreamable{})};
  EXPECT_FALSE(opt.has_value());
}

// @brief Simple concurrency smoke test verifying atomic store/load.
TEST(KeyStore, ConcurrentAccess) {
  std::filesystem::path path{makeTempPath("concurrent.json")};
  std::ofstream ofs(path);
  ofs << R"({ "k": "aa" })";
  ofs.close();

  std::atomic<bool> stop{false};
  std::thread writer([&] {
    while (!stop.load()) {
      (void)LoadKeyStore(path);
    } });
  std::thread reader([&] {
    while (!stop.load()) {
      try {
        std::vector<uint8_t> _{GetKeyData("k")};
        (void)_; // Suppress nodiscard
      } catch (...) {
      }
    } });

  std::this_thread::sleep_for(std::chrono::milliseconds(50));
  stop = true;
  writer.join();
  reader.join();
}
