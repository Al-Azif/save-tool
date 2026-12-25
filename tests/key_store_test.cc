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
#include <atomic>       // std::atomic
#include <chrono>       // std::chrono::milliseconds
#include <cstddef>      // size_t
#include <cstdint>      // uint8_t, uintmax_t
#include <filesystem>   // std::filesystem::create_directory, std::filesystem::exists, std::filesystem::path, std::filesystem::permissions, std::filesystem::perms::none, std::filesystem::perms::owner_all, std::filesystem::remove_all, std::filesystem::temp_directory_path
#include <fstream>      // std::ofstream
#include <ios>          // std::ios::binary
#include <limits>       // std::numeric_limits
#include <optional>     // std::optional
#include <ostream>      // std::ostream
#include <stdexcept>    // std::invalid_argument, std::out_of_range, std::runtime_error
#include <string>       // std::string, std::string::npos
#include <string_view>  // std::string_view
#include <system_error> // std::error_code
#include <thread>       // std::this_thread::sleep_for, std::thread
#include <type_traits>  // std::is_integral
#include <vector>       // std::vector

// Other libraries
#include <gtest/gtest.h> // ASSERT_EQ, ASSERT_TRUE, EXPECT_EQ, EXPECT_FALSE, EXPECT_NE, EXPECT_THROW, EXPECT_TRUE, FAIL, SUCCEED, TEST

// This Project's

// Banned
#include "banned.h"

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
std::ostream &operator<<(std::ostream &p_Os, const TestOstreamable &p_T) {
  return p_Os << "T" << p_T.v;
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
 * @param[in] p_Name Leaf name appended to the system temp directory.
 * @return Full path to the (now non-existent) temporary location.
 */
static std::filesystem::path MakeTempPath(const std::string &p_Name) {
  std::filesystem::path s_Path{std::filesystem::temp_directory_path() / p_Name};
  try {
    if (std::filesystem::exists(s_Path)) {
      std::error_code s_ErrorCode;
      std::filesystem::remove_all(s_Path, s_ErrorCode);
      (void)s_ErrorCode;
    }
  } catch (...) {
  }
  return s_Path;
}

// ============================================================================
// Hex string conversion
// ============================================================================

// @brief Valid hex string (mixed case) should produce the expected bytes.
TEST(KeyStoreUtils, HexStringToBytesValid) {
  std::vector<uint8_t> s_V{key_store_utils::HexStringToBytes("0a1B")};
  ASSERT_EQ(s_V.size(), 2);
  EXPECT_EQ(s_V[0], 0x0a);
  EXPECT_EQ(s_V[1], 0x1b);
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
  std::filesystem::path s_Path{MakeTempPath("keystore_test.json")};
  std::ofstream s_Ofs(s_Path);
  s_Ofs << R"({
      "A": { "B": "010203" },
      "arr": [ "aa", "bb" ]
    })";
  s_Ofs.close();

  EXPECT_TRUE(LoadKeyStore(s_Path));
  std::vector<unsigned char> s_Data{GetKeyData("A", "B")};
  ASSERT_EQ(s_Data.size(), 3);
  EXPECT_EQ(s_Data[0], 0x01);
  EXPECT_EQ(s_Data[1], 0x02);
  EXPECT_EQ(s_Data[2], 0x03);

  // Array index lookup
  std::vector<uint8_t> s_Arr0{GetKeyData("arr", 0)};
  ASSERT_EQ(s_Arr0.size(), 1);
  EXPECT_EQ(s_Arr0[0], 0xaa);
  // Call with no args should trigger invalid_argument; ignore nodiscard
  EXPECT_THROW((void)GetKeyData(), std::invalid_argument);
}

// @brief LoadKeyStoreFromBuffer publishes the same object as a file load and
//        rejects NULL, empty, oversize, non-object, and malformed input.
TEST(KeyStore, LoadKeyStoreFromBuffer) {
  const std::string s_Json{R"({"A":{"B":"010203"}})"};
  EXPECT_TRUE(LoadKeyStoreFromBuffer(reinterpret_cast<const unsigned char *>(s_Json.data()), s_Json.size()));
  EXPECT_TRUE(IsKeyStoreLoaded());
  std::vector<unsigned char> s_Data{GetKeyData("A", "B")};
  ASSERT_EQ(s_Data.size(), 3);
  EXPECT_EQ(s_Data[0], 0x01);
  EXPECT_EQ(s_Data[1], 0x02);
  EXPECT_EQ(s_Data[2], 0x03);

  EXPECT_FALSE(LoadKeyStoreFromBuffer(nullptr, s_Json.size()));
  EXPECT_FALSE(IsKeyStoreLoaded());

  EXPECT_FALSE(LoadKeyStoreFromBuffer(reinterpret_cast<const unsigned char *>(s_Json.data()), 0));
  EXPECT_FALSE(IsKeyStoreLoaded());

  const std::string s_Array{"[1]"};
  EXPECT_FALSE(LoadKeyStoreFromBuffer(reinterpret_cast<const unsigned char *>(s_Array.data()), s_Array.size()));
  EXPECT_FALSE(IsKeyStoreLoaded());

  const std::string s_Bad{"{ not json"};
  EXPECT_FALSE(LoadKeyStoreFromBuffer(reinterpret_cast<const unsigned char *>(s_Bad.data()), s_Bad.size()));
  EXPECT_FALSE(IsKeyStoreLoaded());

  std::string s_Large(static_cast<size_t>(c_MaxKeyStoreSize_) + 1, 'x');
  EXPECT_FALSE(LoadKeyStoreFromBuffer(reinterpret_cast<const unsigned char *>(s_Large.data()), s_Large.size()));
  EXPECT_FALSE(IsKeyStoreLoaded());
}

// ============================================================================
// ToJsonKeyStringImpl
// ============================================================================

// @brief Verify string conversions for std::string, string_view, C-string
//        literal, integer, and nullptr (which must throw).
TEST(KeyStoreUtils, ToJsonKeyStringConversions) {
  EXPECT_EQ(key_store_utils::ToJsonKeyStringImpl(std::string("foo")), "foo");
  EXPECT_EQ(key_store_utils::ToJsonKeyStringImpl(std::string_view("bar")), "bar");
  const char c_Literal_[] = "baz";
  EXPECT_EQ(key_store_utils::ToJsonKeyStringImpl(c_Literal_), "baz");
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
  EXPECT_FALSE(LoadKeyStore(MakeTempPath("nonexistent.json")));
  // Directory instead of file
  std::filesystem::path s_Dir{std::filesystem::temp_directory_path() / "keystore_dir"};
  std::filesystem::remove_all(s_Dir);
  std::filesystem::create_directory(s_Dir);
  EXPECT_FALSE(LoadKeyStore(s_Dir));
  std::filesystem::remove_all(s_Dir);

  // Empty file
  std::filesystem::path s_Path{MakeTempPath("empty.json")};
  std::ofstream s_Ofs(s_Path);
  s_Ofs.close();
  EXPECT_FALSE(LoadKeyStore(s_Path));

  // Too large file
  std::filesystem::path s_Large{MakeTempPath("large.json")};
  {
    std::ofstream s_Ofs2(s_Large, std::ios::binary);
    // Write one more than c_MaxKeyStoreSize_
    std::string c_Chunk_(1024, 'x');
    for (uintmax_t i{0}; i <= c_MaxKeyStoreSize_ / c_Chunk_.size(); ++i) {
      s_Ofs2 << c_Chunk_;
    }
  }
  EXPECT_FALSE(LoadKeyStore(s_Large));

  // Invalid JSON
  std::filesystem::path s_Bad{MakeTempPath("bad.json")};
  std::ofstream s_Ofs3(s_Bad);
  s_Ofs3 << "{ not valid json ";
  s_Ofs3.close();
  EXPECT_FALSE(LoadKeyStore(s_Bad));

  // Trailing data
  std::filesystem::path s_Trailing{MakeTempPath("trail.json")};
  {
    std::ofstream s_Ofs4(s_Trailing);
    s_Ofs4 << "{} garbage";
  }
  EXPECT_FALSE(LoadKeyStore(s_Trailing));

  // Root not object
  std::filesystem::path s_Root{MakeTempPath("root.json")};
  {
    std::ofstream s_Ofs5(s_Root);
    s_Ofs5 << "[]";
  }
  EXPECT_FALSE(LoadKeyStore(s_Root));

  // Unreadable file (permissions)
  std::filesystem::path s_Perm{MakeTempPath("perm.json")};
  {
    std::ofstream s_Ofs6(s_Perm);
    s_Ofs6 << "{}";
  }
  std::filesystem::permissions(s_Perm, std::filesystem::perms::none);
  EXPECT_FALSE(LoadKeyStore(s_Perm));
  // Restore for cleanup
  std::filesystem::permissions(s_Perm, std::filesystem::perms::owner_all);
}

// ============================================================================
// GetKeyData error conditions
// ============================================================================

// @brief Test missing/invalid keys, wrong types, bad indices, and @c
//        TryGetKeyData soft fallback when the store is loaded.
TEST(KeyStore, GetKeyDataErrors) {
  // Ensure uninitialized store
  std::filesystem::path s_BadFile{MakeTempPath("doesnotexist.json")};
  EXPECT_FALSE(LoadKeyStore(s_BadFile));
  EXPECT_THROW((void)GetKeyData("any"), std::runtime_error);

  // Load simple store for further error tests
  std::filesystem::path s_Path{MakeTempPath("keystore_error.json")};
  std::ofstream s_Ofs(s_Path);
  s_Ofs << R"({"x": "00", "y": ["01"], "z": 123, "w": "zz"})";
  s_Ofs.close();
  EXPECT_TRUE(LoadKeyStore(s_Path));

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
  std::optional<std::vector<uint8_t>> s_Opt{TryGetKeyData("nope")};
  EXPECT_FALSE(s_Opt.has_value());
  s_Opt = TryGetKeyData("y", -5);
  EXPECT_FALSE(s_Opt.has_value());

  // Also test successful TryGetKeyData mirrors GetKeyData
  s_Opt = TryGetKeyData("x");
  ASSERT_TRUE(s_Opt.has_value());
  EXPECT_EQ(s_Opt->size(), 1);
}

// ============================================================================
// Numeric object keys & overflow
// ============================================================================

// @brief Integer arguments should be stringified when looking up object keys.
//        Also exercises negative integer keys and the 128-bit overflow guard.
TEST(KeyStore, GetKeyDataNumericObjectAndOverflow) {
  // Prepare JSON with numeric string key and array
  std::filesystem::path s_Path{MakeTempPath("numeric.json")};
  std::ofstream s_Ofs(s_Path);
  s_Ofs << R"({"123": "0a", "arr": ["01"]})";
  s_Ofs.close();
  EXPECT_TRUE(LoadKeyStore(s_Path));

  // Integer argument should be treated as string when node is object
  std::vector<uint8_t> s_V{GetKeyData(123)};
  ASSERT_EQ(s_V.size(), 1);
  EXPECT_EQ(s_V[0], 0x0a);
  // Negative integer treated as string when object has a "-5" key
  s_Ofs.close();
  // Reopen with additional negative key
  std::ofstream s_Ofs4(s_Path);
  s_Ofs4 << R"({"123": "0a", "-5": "ff", "arr": ["01"]})";
  s_Ofs4.close();
  EXPECT_TRUE(LoadKeyStore(s_Path));
  std::vector<uint8_t> s_V2{GetKeyData(-5)};
  ASSERT_EQ(s_V2.size(), 1);
  EXPECT_EQ(s_V2[0], 0xff);

  // Overflow index for unsigned type
  // Attempt to use a type larger than size_t to hit the overflow check; this
  // requires the type to be integral and larger than size_t. On our platform
  // unsigned __int128 is not considered integral so we skip the call entirely.
#ifdef __SIZEOF_INT128__
  // __extension__ silences GCC's -Wpedantic error on the non-standard __int128
  __extension__ using BigT = unsigned __int128;
  if constexpr (std::is_integral<BigT>::value && sizeof(BigT) > sizeof(size_t)) {
    EXPECT_THROW((void)GetKeyData("arr", (BigT)std::numeric_limits<size_t>::max() + 1), std::out_of_range);
  } else {
    // Cannot test overflow because BigT isn't treated as integral
    SUCCEED() << "skipped overflow test for BigT";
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
  std::filesystem::path s_Path{MakeTempPath("null.json")};
  std::ofstream s_Ofs(s_Path);
  s_Ofs << R"({ "foo": null })";
  s_Ofs.close();
  EXPECT_TRUE(LoadKeyStore(s_Path));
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

  std::string s_Out;
  key_store_utils::AppendUnicodeEscape('\n', s_Out);
  EXPECT_EQ(s_Out, "\\u000A"); // Newline encoded
  s_Out.clear();
  key_store_utils::AppendUnicodeEscape(static_cast<char>(0x7F), s_Out);
  EXPECT_EQ(s_Out, "\\u007F");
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
  std::filesystem::path s_Path{MakeTempPath("weird_keystore.json")};
  std::ofstream s_Ofs(s_Path);
  s_Ofs << R"({
      "line\nbreak": { "sub\"key": "aa" }
    })";
  s_Ofs.close();

  EXPECT_TRUE(LoadKeyStore(s_Path));
  std::vector<uint8_t> s_Data{GetKeyData(std::string("line\nbreak"), std::string("sub\"key"))};
  ASSERT_EQ(s_Data.size(), 1);
  EXPECT_EQ(s_Data[0], 0xaa);

  // Request a missing subkey and inspect the exception message for an escaped newline
  try {
    (void)GetKeyData("line\nbreak", "missing");
    FAIL() << "Expected out_of_range";
  } catch (const std::out_of_range &e) {
    std::string s_Msg{e.what()};
    EXPECT_NE(s_Msg.find("\\n"), std::string::npos);
    EXPECT_NE(s_Msg.find("missing"), std::string::npos);
  }
}

// ============================================================================
// TryGetKeyData with nullptr
// ============================================================================

// @brief Passing a null @c const char* to @c TryGetKeyData should return @c
//        std::nullopt rather than crashing.
TEST(KeyStore, TryGetKeyDataNullConversion) {
  std::filesystem::path s_Path{MakeTempPath("basic.json")};
  std::ofstream s_Ofs(s_Path);
  s_Ofs << R"({ "foo": "00" })";
  s_Ofs.close();
  EXPECT_TRUE(LoadKeyStore(s_Path));

  std::optional<std::vector<uint8_t>> s_Opt{TryGetKeyData(static_cast<const char *>(nullptr))};
  EXPECT_FALSE(s_Opt.has_value());
}

// ============================================================================
// Empty-string key
// ============================================================================

// @brief An empty-string key must throw @c std::invalid_argument even when the
//        JSON file happens to contain an empty-string key.
TEST(KeyStore, GetKeyDataEmptyArgument) {
  std::filesystem::path s_Path{MakeTempPath("basic2.json")};
  std::ofstream s_Ofs(s_Path);
  s_Ofs << R"({ "": "00" })";
  s_Ofs.close();
  EXPECT_TRUE(LoadKeyStore(s_Path));
  EXPECT_THROW((void)GetKeyData(""), std::invalid_argument);
}

// ============================================================================
// Additional coverage tests
// ============================================================================

// @brief Verify that CountKeysAt returns correct counts and zero on error.
TEST(KeyStore, CountKeysAtTests) {
  // Uninitialised store -> 0
  std::filesystem::path s_BadFile{MakeTempPath("doesnotexist2.json")};
  EXPECT_FALSE(LoadKeyStore(s_BadFile));
  EXPECT_EQ(CountKeysAt("any"), 0u);

  // Load a simple store with nested objects/arrays
  std::filesystem::path s_Path{MakeTempPath("count.json")};
  std::ofstream s_Ofs(s_Path);
  s_Ofs << R"({
      "o": { "a": "00", "b": "11" },
      "arr": [ "22", "33" ]
    })";
  s_Ofs.close();
  EXPECT_TRUE(LoadKeyStore(s_Path));
  EXPECT_EQ(CountKeysAt("o"), 2u);
  EXPECT_EQ(CountKeysAt("arr"), 2u);
  // Leaf node is a string; json.size() reports 1 for primitive values
  EXPECT_EQ(CountKeysAt("o", "a"), 1u);
  EXPECT_EQ(CountKeysAt("nope"), 0u); // Missing path
}

// @brief TryGetKeyData with zero arguments should gracefully return nullopt.
TEST(KeyStore, TryGetKeyDataNoArgs) {
  std::filesystem::path s_Path{MakeTempPath("basic3.json")};
  std::ofstream s_Ofs(s_Path);
  s_Ofs << R"({ "foo": "00" })";
  s_Ofs.close();
  EXPECT_TRUE(LoadKeyStore(s_Path));

  std::optional<std::vector<uint8_t>> s_Opt{TryGetKeyData()};
  EXPECT_FALSE(s_Opt.has_value());
}

// @brief Passing a null @c const char* to GetKeyData should throw
//        std::invalid_argument.
TEST(KeyStore, GetKeyDataNullCString) {
  std::filesystem::path s_Path{MakeTempPath("basic4.json")};
  std::ofstream s_Ofs(s_Path);
  s_Ofs << R"({ "foo": "00" })";
  s_Ofs.close();
  EXPECT_TRUE(LoadKeyStore(s_Path));

  EXPECT_THROW((void)GetKeyData(static_cast<const char *>(nullptr)), std::invalid_argument);
}

// @brief After a successful load, a following failed reload should reset the
//        store to the null sentinel so that previous keys disappear.
TEST(KeyStore, ReloadFailureResetsStore) {
  std::filesystem::path s_Path{MakeTempPath("reload.json")};
  {
    std::ofstream s_Ofs(s_Path);
    s_Ofs << R"({ "first": "aa" })";
  }
  EXPECT_TRUE(LoadKeyStore(s_Path));
  std::vector<uint8_t> s_V{GetKeyData("first")};
  ASSERT_EQ(s_V.size(), 1);
  EXPECT_EQ(s_V[0], 0xaa);

  // Overwrite with invalid content and reload
  {
    std::ofstream s_Ofs(s_Path);
    s_Ofs << "{ invalid json";
  }
  EXPECT_FALSE(LoadKeyStore(s_Path));
  // Original data should now be gone
  EXPECT_THROW((void)GetKeyData("first"), std::runtime_error);
  EXPECT_EQ(CountKeysAt("first"), 0u);
}

// @brief Trigger filesystem-error branches in LoadKeyStore by using a
//        directory with no permissions.
TEST(KeyStore, LoadKeyStoreFilesystemError) {
  std::filesystem::path s_Dir{MakeTempPath("perm_dir")};
  std::filesystem::remove_all(s_Dir);
  std::filesystem::create_directory(s_Dir);
  // Remove execute/read permissions so stat calls fail
  std::filesystem::permissions(s_Dir, std::filesystem::perms::none);

  // Attempt to load a file inside the inaccessible directory; this should
  // result in a filesystem_error being caught by LoadKeyStore.
  std::filesystem::path s_Bad{s_Dir / "foo.json"};
  EXPECT_FALSE(LoadKeyStore(s_Bad));

  // Cleanup: restore perms and remove
  std::filesystem::permissions(s_Dir, std::filesystem::perms::owner_all);
  std::filesystem::remove_all(s_Dir);
}

// Additional coverage tests --------------------------------------------------

TEST(KeyStore, TryGetKeyDataUnknownException) {
  std::filesystem::path s_Path{MakeTempPath("basic5.json")};
  std::ofstream s_Ofs(s_Path);
  s_Ofs << R"({ "foo": "00" })";
  s_Ofs.close();
  EXPECT_TRUE(LoadKeyStore(s_Path));

  std::optional<std::vector<uint8_t>> s_Opt{TryGetKeyData(ThrowingOstreamable{})};
  EXPECT_FALSE(s_Opt.has_value());
}

// @brief Simple concurrency smoke test verifying atomic store/load.
TEST(KeyStore, ConcurrentAccess) {
  std::filesystem::path s_Path{MakeTempPath("concurrent.json")};
  std::ofstream s_Ofs(s_Path);
  s_Ofs << R"({ "k": "aa" })";
  s_Ofs.close();

  std::atomic<bool> s_Stop{false};
  std::thread s_Writer([&] {
    while (!s_Stop.load()) {
      (void)LoadKeyStore(s_Path);
    } });
  std::thread s_Reader([&] {
    while (!s_Stop.load()) {
      try {
        std::vector<uint8_t> s_Unused{GetKeyData("k")};
        (void)s_Unused; // Suppress nodiscard
      } catch (...) {
      }
    } });

  std::this_thread::sleep_for(std::chrono::milliseconds(50));
  s_Stop = true;
  s_Writer.join();
  s_Reader.join();
}
