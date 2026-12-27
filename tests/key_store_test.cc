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
#include <cstddef>      // size_t
#include <cstdint>      // uint32_t, uint8_t, uintmax_t
#include <filesystem>   // std::filesystem::create_directory, std::filesystem::create_symlink, std::filesystem::path, std::filesystem::permissions, std::filesystem::perms::none, std::filesystem::perms::owner_all, std::filesystem::remove_all, std::filesystem::temp_directory_path
#include <fstream>      // std::ofstream
#include <ios>          // std::ios::binary
#include <limits>       // std::numeric_limits
#include <memory>       // std::atomic_load, std::atomic_store, std::shared_ptr
#include <optional>     // std::optional
#include <ostream>      // std::ostream
#include <stdexcept>    // std::invalid_argument, std::out_of_range, std::runtime_error
#include <string>       // std::string, std::string::npos, std::to_string
#include <string_view>  // std::string_view
#include <system_error> // std::error_code
#include <thread>       // std::this_thread::yield, std::thread
#include <vector>       // std::vector

// Other libraries
#include "nlohmann/json.hpp" // nlohmann::json
#include <gtest/gtest.h>     // ASSERT_EQ, ASSERT_TRUE, EXPECT_EQ, EXPECT_FALSE, EXPECT_NE, EXPECT_THROW, EXPECT_TRUE, FAIL, TEST, TEST_F, testing::Test

// This Project's

// Banned
#include "banned.h"

namespace {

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

bool LoadText(std::string_view p_Text) {
  return key_store::LoadKeyStoreFromBuffer(reinterpret_cast<const unsigned char *>(p_Text.data()), p_Text.size());
}

// Atomically claim a private directory. Never remove an existing temp path
// just because it has the same name as a test input.
class KeyStore : public testing::Test {
  std::shared_ptr<nlohmann::json> m_Previous{std::atomic_load(&key_store::g_KeyStore)};
  std::filesystem::path m_Dir;

protected:
  void SetUp() override {
    const auto s_Base{std::filesystem::temp_directory_path()};
    for (size_t i{0}; i < 1024; ++i) {
      const auto s_Dir{s_Base / ("key-store-test-" + std::to_string(i))};
      std::error_code s_Error;
      if (std::filesystem::create_directory(s_Dir, s_Error)) {
        m_Dir = s_Dir;
        return;
      }
    }
    FAIL() << "Cannot allocate temporary test directory";
  }

  void TearDown() override {
    std::atomic_store(&key_store::g_KeyStore, m_Previous);
    if (!m_Dir.empty()) {
      std::error_code s_Error;
      std::filesystem::remove_all(m_Dir, s_Error);
      EXPECT_FALSE(s_Error);
    }
  }

  std::filesystem::path MakeTempPath(const std::string &p_Name) const {
    return m_Dir / p_Name;
  }
};

// ============================================================================
// Hex string conversion
// ============================================================================

// @brief Valid hex string (mixed case) should produce the expected bytes.
TEST(KeyStoreUtils, HexStringToBytesValid) {
  std::vector<uint8_t> s_V{key_store::key_store_utils::HexStringToBytes("0a1B")};
  ASSERT_EQ(s_V.size(), 2);
  EXPECT_EQ(s_V[0], 0x0a);
  EXPECT_EQ(s_V[1], 0x1b);
}

// @brief Empty, odd-length, and non-hex strings must all throw @c
//        std::invalid_argument.
TEST(KeyStoreUtils, HexStringToBytesInvalid) {
  EXPECT_THROW(key_store::key_store_utils::HexStringToBytes(""), std::invalid_argument);
  EXPECT_THROW(key_store::key_store_utils::HexStringToBytes("0"), std::invalid_argument);
  EXPECT_THROW(key_store::key_store_utils::HexStringToBytes("zz"), std::invalid_argument);
}

// ============================================================================
// Load & query
// ============================================================================

// @brief Load a JSON file containing an object and an array, then verify both
//        dot-path and array-index lookups return the correct bytes. Also
//        confirm that calling @c GetKeyData with zero arguments throws.
TEST_F(KeyStore, LoadAndGetKey) {
  std::filesystem::path s_Path{MakeTempPath("keystore_test.json")};
  std::ofstream s_Ofs(s_Path);
  s_Ofs << R"({
      "A": { "B": "010203" },
      "arr": [ "aa", "bb" ]
    })";
  s_Ofs.close();

  EXPECT_TRUE(key_store::LoadKeyStore(s_Path));
  std::vector<unsigned char> s_Data{key_store::GetKeyData("A", "B")};
  ASSERT_EQ(s_Data.size(), 3);
  EXPECT_EQ(s_Data[0], 0x01);
  EXPECT_EQ(s_Data[1], 0x02);
  EXPECT_EQ(s_Data[2], 0x03);

  // Array index lookup
  std::vector<uint8_t> s_Arr0{key_store::GetKeyData("arr", 0)};
  ASSERT_EQ(s_Arr0.size(), 1);
  EXPECT_EQ(s_Arr0[0], 0xaa);
  // Call with no args should trigger invalid_argument; ignore nodiscard
  EXPECT_THROW((void)key_store::GetKeyData(), std::invalid_argument);
}

// @brief LoadKeyStoreFromBuffer publishes the same object as a file load and
//        rejects NULL, empty, oversize, non-object, and malformed input.
TEST_F(KeyStore, LoadKeyStoreFromBuffer) {
  const std::string s_Json{R"({"A":{"B":"010203"}})"};
  EXPECT_TRUE(key_store::LoadKeyStoreFromBuffer(reinterpret_cast<const unsigned char *>(s_Json.data()), s_Json.size()));
  EXPECT_TRUE(key_store::IsKeyStoreLoaded());
  std::vector<unsigned char> s_Data{key_store::GetKeyData("A", "B")};
  ASSERT_EQ(s_Data.size(), 3);
  EXPECT_EQ(s_Data[0], 0x01);
  EXPECT_EQ(s_Data[1], 0x02);
  EXPECT_EQ(s_Data[2], 0x03);

  EXPECT_FALSE(key_store::LoadKeyStoreFromBuffer(nullptr, s_Json.size()));
  EXPECT_FALSE(key_store::IsKeyStoreLoaded());

  EXPECT_FALSE(key_store::LoadKeyStoreFromBuffer(reinterpret_cast<const unsigned char *>(s_Json.data()), 0));
  EXPECT_FALSE(key_store::IsKeyStoreLoaded());

  const std::string s_Array{"[1]"};
  EXPECT_FALSE(key_store::LoadKeyStoreFromBuffer(reinterpret_cast<const unsigned char *>(s_Array.data()), s_Array.size()));
  EXPECT_FALSE(key_store::IsKeyStoreLoaded());

  const std::string s_Bad{"{ not json"};
  EXPECT_FALSE(key_store::LoadKeyStoreFromBuffer(reinterpret_cast<const unsigned char *>(s_Bad.data()), s_Bad.size()));
  EXPECT_FALSE(key_store::IsKeyStoreLoaded());

  std::string s_Large(static_cast<size_t>(key_store::c_MaxKeyStoreSize_) + 1, 'x');
  EXPECT_FALSE(key_store::LoadKeyStoreFromBuffer(reinterpret_cast<const unsigned char *>(s_Large.data()), s_Large.size()));
  EXPECT_FALSE(key_store::IsKeyStoreLoaded());
}

// ============================================================================
// ToJsonKeyStringImpl
// ============================================================================

// @brief Verify string conversions for std::string, string_view, C-string
//        literal, integer, and nullptr (which must throw).
TEST(KeyStoreUtils, ToJsonKeyStringConversions) {
  EXPECT_EQ(key_store::key_store_utils::ToJsonKeyStringImpl(std::string("foo")), "foo");
  EXPECT_EQ(key_store::key_store_utils::ToJsonKeyStringImpl(std::string_view("bar")), "bar");
  constexpr char c_Literal_[]{"baz"}; // Flawfinder: ignore - Fixed string literal, the array extent includes the terminator.
  EXPECT_EQ(key_store::key_store_utils::ToJsonKeyStringImpl(c_Literal_), "baz");
  EXPECT_EQ(key_store::key_store_utils::ToJsonKeyStringImpl("qux"), "qux");
  EXPECT_THROW((void)key_store::key_store_utils::ToJsonKeyStringImpl(static_cast<const char *>(nullptr)), std::invalid_argument);
  EXPECT_EQ(key_store::key_store_utils::ToJsonKeyStringImpl(123), "123");
}

// @brief Additional odd-length hex string to exercise the check path.
TEST(KeyStoreUtils, HexStringToBytesMoreInvalid) {
  // String with odd length and too-large error path via check
  EXPECT_THROW(key_store::key_store_utils::HexStringToBytes("abc"), std::invalid_argument);
}

// ============================================================================
// LoadKeyStore error conditions
// ============================================================================

// @brief Exercise every load-time failure path: empty path, missing file,
//        directory, empty file, over-size file, malformed JSON, trailing data,
//        non-object root, and unreadable file (permissions).
TEST_F(KeyStore, LoadKeyStoreInvalid) {
  // Empty path
  EXPECT_FALSE(key_store::LoadKeyStore(std::filesystem::path()));
  // Non-existent file
  EXPECT_FALSE(key_store::LoadKeyStore(MakeTempPath("nonexistent.json")));
  // Directory instead of file
  std::filesystem::path s_Dir{MakeTempPath("keystore_dir")};
  std::filesystem::create_directory(s_Dir);
  EXPECT_FALSE(key_store::LoadKeyStore(s_Dir));

  // Empty file
  std::filesystem::path s_Path{MakeTempPath("empty.json")};
  std::ofstream s_Ofs(s_Path);
  s_Ofs.close();
  EXPECT_FALSE(key_store::LoadKeyStore(s_Path));

  // Too large file
  std::filesystem::path s_Large{MakeTempPath("large.json")};
  {
    std::ofstream s_Ofs2(s_Large, std::ios::binary);
    // Write one more than key_store::c_MaxKeyStoreSize_
    std::string c_Chunk_(1024, 'x');
    for (uintmax_t i{0}; i <= key_store::c_MaxKeyStoreSize_ / c_Chunk_.size(); ++i) {
      s_Ofs2 << c_Chunk_;
    }
  }
  EXPECT_FALSE(key_store::LoadKeyStore(s_Large));

  // Invalid JSON
  std::filesystem::path s_Bad{MakeTempPath("bad.json")};
  std::ofstream s_Ofs3(s_Bad);
  s_Ofs3 << "{ not valid json ";
  s_Ofs3.close();
  EXPECT_FALSE(key_store::LoadKeyStore(s_Bad));

  // Trailing data
  std::filesystem::path s_Trailing{MakeTempPath("trail.json")};
  {
    std::ofstream s_Ofs4(s_Trailing);
    s_Ofs4 << "{} garbage";
  }
  EXPECT_FALSE(key_store::LoadKeyStore(s_Trailing));

  // Root not object
  std::filesystem::path s_Root{MakeTempPath("root.json")};
  {
    std::ofstream s_Ofs5(s_Root);
    s_Ofs5 << "[]";
  }
  EXPECT_FALSE(key_store::LoadKeyStore(s_Root));

  // Unreadable file (permissions)
  std::filesystem::path s_Perm{MakeTempPath("perm.json")};
  {
    std::ofstream s_Ofs6(s_Perm);
    s_Ofs6 << "{}";
  }
  std::filesystem::permissions(s_Perm, std::filesystem::perms::none);
  EXPECT_FALSE(key_store::LoadKeyStore(s_Perm));
  // Restore for cleanup
  std::filesystem::permissions(s_Perm, std::filesystem::perms::owner_all);
}

// ============================================================================
// GetKeyData error conditions
// ============================================================================

// @brief Test missing/invalid keys, wrong types, bad indices, and @c
//        TryGetKeyData soft fallback when the store is loaded.
TEST_F(KeyStore, GetKeyDataErrors) {
  // Ensure uninitialized store
  std::filesystem::path s_BadFile{MakeTempPath("doesnotexist.json")};
  EXPECT_FALSE(key_store::LoadKeyStore(s_BadFile));
  EXPECT_THROW((void)key_store::GetKeyData("any"), std::runtime_error);

  // Load simple store for further error tests
  std::filesystem::path s_Path{MakeTempPath("keystore_error.json")};
  std::ofstream s_Ofs(s_Path);
  s_Ofs << R"({"x": "00", "y": ["01"], "z": 123, "w": "zz"})";
  s_Ofs.close();
  EXPECT_TRUE(key_store::LoadKeyStore(s_Path));

  // Missing key
  EXPECT_THROW((void)key_store::GetKeyData("nope"), std::out_of_range);
  // Negative array index
  EXPECT_THROW((void)key_store::GetKeyData("y", -1), std::invalid_argument);
  // Out-of-range index
  EXPECT_THROW((void)key_store::GetKeyData("y", 5), std::out_of_range);
  // Type error when expecting node is not string
  EXPECT_THROW((void)key_store::GetKeyData("z"), std::runtime_error);
  // Invalid hex string
  EXPECT_THROW((void)key_store::GetKeyData("w"), std::invalid_argument);

  // TryGetKeyData should return nullopt instead of throwing
  std::optional<std::vector<uint8_t>> s_Opt{key_store::TryGetKeyData("nope")};
  EXPECT_FALSE(s_Opt.has_value());
  s_Opt = key_store::TryGetKeyData("y", -5);
  EXPECT_FALSE(s_Opt.has_value());

  // Also test successful TryGetKeyData mirrors GetKeyData
  s_Opt = key_store::TryGetKeyData("x");
  ASSERT_TRUE(s_Opt.has_value());
  EXPECT_EQ(s_Opt->size(), 1);
}

// ============================================================================
// Numeric object keys & overflow
// ============================================================================

// @brief Integer arguments should be stringified when looking up object keys.
//        Also exercises negative integer keys and the maximum portable index.
TEST_F(KeyStore, GetKeyDataNumericObjectAndOverflow) {
  // Prepare JSON with numeric string key and array
  std::filesystem::path s_Path{MakeTempPath("numeric.json")};
  std::ofstream s_Ofs(s_Path);
  s_Ofs << R"({"123": "0a", "arr": ["01"]})";
  s_Ofs.close();
  EXPECT_TRUE(key_store::LoadKeyStore(s_Path));

  // Integer argument should be treated as string when node is object
  std::vector<uint8_t> s_V{key_store::GetKeyData(123)};
  ASSERT_EQ(s_V.size(), 1);
  EXPECT_EQ(s_V[0], 0x0a);
  // Negative integer treated as string when object has a "-5" key
  s_Ofs.close();
  // Reopen with additional negative key
  std::ofstream s_Ofs4(s_Path);
  s_Ofs4 << R"({"123": "0a", "-5": "ff", "arr": ["01"]})";
  s_Ofs4.close();
  EXPECT_TRUE(key_store::LoadKeyStore(s_Path));
  std::vector<uint8_t> s_V2{key_store::GetKeyData(-5)};
  ASSERT_EQ(s_V2.size(), 1);
  EXPECT_EQ(s_V2[0], 0xff);

  EXPECT_THROW((void)key_store::GetKeyData("arr", std::numeric_limits<uintmax_t>::max()), std::out_of_range);

  // Empty string key is invalid
  EXPECT_THROW((void)key_store::GetKeyData(""), std::invalid_argument);
}

// ============================================================================
// Null value
// ============================================================================

// @brief A JSON null value must be reported as a type error (runtime_error),
//        not as a missing key.
TEST_F(KeyStore, GetKeyDataNullValue) {
  std::filesystem::path s_Path{MakeTempPath("null.json")};
  std::ofstream s_Ofs(s_Path);
  s_Ofs << R"({ "foo": null })";
  s_Ofs.close();
  EXPECT_TRUE(key_store::LoadKeyStore(s_Path));
  EXPECT_THROW((void)key_store::GetKeyData("foo"), std::runtime_error);
}

// ============================================================================
// Hex & Unicode utilities
// ============================================================================

// @brief Verify @c IsHexDigit for digits, upper/lower hex letters, and non-hex
//        characters. Also test @c AppendUnicodeEscape for newline and DEL
//        (0x7F).
TEST(KeyStoreUtils, IsHexDigitAndUnicodeEscape) {
  EXPECT_TRUE(key_store::key_store_utils::IsHexDigit('0'));
  EXPECT_TRUE(key_store::key_store_utils::IsHexDigit('9'));
  EXPECT_TRUE(key_store::key_store_utils::IsHexDigit('a'));
  EXPECT_TRUE(key_store::key_store_utils::IsHexDigit('F'));
  EXPECT_FALSE(key_store::key_store_utils::IsHexDigit('g'));
  EXPECT_FALSE(key_store::key_store_utils::IsHexDigit(' '));

  std::string s_Out;
  key_store::key_store_utils::AppendUnicodeEscape('\n', s_Out);
  EXPECT_EQ(s_Out, "\\u000A"); // Newline encoded
  s_Out.clear();
  key_store::key_store_utils::AppendUnicodeEscape(static_cast<char>(0x7F), s_Out);
  EXPECT_EQ(s_Out, "\\u007F");
}

// ============================================================================
// Ostreamable & arithmetic ToJsonKeyStringImpl
// ============================================================================

// @brief Custom ostreamable type and floating-point arithmetic should both
//        produce the expected string representation.
TEST(KeyStoreUtils, ToJsonKeyStringOstreamableArithmetic) {
  // Object with operator<< defined above
  EXPECT_EQ(key_store::key_store_utils::ToJsonKeyStringImpl(TestOstreamable{5}), "T5");
  // Arithmetic types still convert
  EXPECT_EQ(key_store::key_store_utils::ToJsonKeyStringImpl(3.14), "3.140000");
}

// ============================================================================
// Escaped key paths
// ============================================================================

// @brief JSON keys containing special characters (newlines, quotes) must be
//        traversable. The exception message for a missing sub-key should
//        contain an escaped representation of the parent key.
TEST_F(KeyStore, EscapedKeyPath) {
  // Build a keystore with weird characters in keys
  std::filesystem::path s_Path{MakeTempPath("weird_keystore.json")};
  std::ofstream s_Ofs(s_Path);
  s_Ofs << R"({
      "line\nbreak": { "sub\"key": "aa" }
    })";
  s_Ofs.close();

  EXPECT_TRUE(key_store::LoadKeyStore(s_Path));
  std::vector<uint8_t> s_Data{key_store::GetKeyData(std::string("line\nbreak"), std::string("sub\"key"))};
  ASSERT_EQ(s_Data.size(), 1);
  EXPECT_EQ(s_Data[0], 0xaa);

  // Request a missing subkey and inspect the exception message for an escaped newline
  try {
    (void)key_store::GetKeyData("line\nbreak", "missing");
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
TEST_F(KeyStore, TryGetKeyDataNullConversion) {
  std::filesystem::path s_Path{MakeTempPath("basic.json")};
  std::ofstream s_Ofs(s_Path);
  s_Ofs << R"({ "foo": "00" })";
  s_Ofs.close();
  EXPECT_TRUE(key_store::LoadKeyStore(s_Path));

  std::optional<std::vector<uint8_t>> s_Opt{key_store::TryGetKeyData(static_cast<const char *>(nullptr))};
  EXPECT_FALSE(s_Opt.has_value());
}

// ============================================================================
// Empty-string key
// ============================================================================

// @brief An empty-string key must throw @c std::invalid_argument even when the
//        JSON file happens to contain an empty-string key.
TEST_F(KeyStore, GetKeyDataEmptyArgument) {
  std::filesystem::path s_Path{MakeTempPath("basic2.json")};
  std::ofstream s_Ofs(s_Path);
  s_Ofs << R"({ "": "00" })";
  s_Ofs.close();
  EXPECT_TRUE(key_store::LoadKeyStore(s_Path));
  EXPECT_THROW((void)key_store::GetKeyData(""), std::invalid_argument);
}

// ============================================================================
// Additional coverage tests
// ============================================================================

// @brief Verify that CountKeysAt returns correct counts and zero on error.
TEST_F(KeyStore, CountKeysAtTests) {
  // Uninitialised store -> 0
  std::filesystem::path s_BadFile{MakeTempPath("doesnotexist2.json")};
  EXPECT_FALSE(key_store::LoadKeyStore(s_BadFile));
  EXPECT_EQ(key_store::CountKeysAt("any"), 0u);

  // Load a simple store with nested objects/arrays
  std::filesystem::path s_Path{MakeTempPath("count.json")};
  std::ofstream s_Ofs(s_Path);
  s_Ofs << R"({
      "o": { "a": "00", "b": "11" },
      "arr": [ "22", "33" ]
    })";
  s_Ofs.close();
  EXPECT_TRUE(key_store::LoadKeyStore(s_Path));
  EXPECT_EQ(key_store::CountKeysAt("o"), 2u);
  EXPECT_EQ(key_store::CountKeysAt("arr"), 2u);
  // Leaf node is a string; json.size() reports 1 for primitive values
  EXPECT_EQ(key_store::CountKeysAt("o", "a"), 1u);
  EXPECT_EQ(key_store::CountKeysAt("nope"), 0u); // Missing path
}

// @brief TryGetKeyData with zero arguments should gracefully return nullopt.
TEST_F(KeyStore, TryGetKeyDataNoArgs) {
  std::filesystem::path s_Path{MakeTempPath("basic3.json")};
  std::ofstream s_Ofs(s_Path);
  s_Ofs << R"({ "foo": "00" })";
  s_Ofs.close();
  EXPECT_TRUE(key_store::LoadKeyStore(s_Path));

  std::optional<std::vector<uint8_t>> s_Opt{key_store::TryGetKeyData()};
  EXPECT_FALSE(s_Opt.has_value());
}

// @brief Passing a null @c const char* to GetKeyData should throw
//        std::invalid_argument.
TEST_F(KeyStore, GetKeyDataNullCString) {
  std::filesystem::path s_Path{MakeTempPath("basic4.json")};
  std::ofstream s_Ofs(s_Path);
  s_Ofs << R"({ "foo": "00" })";
  s_Ofs.close();
  EXPECT_TRUE(key_store::LoadKeyStore(s_Path));

  EXPECT_THROW((void)key_store::GetKeyData(static_cast<const char *>(nullptr)), std::invalid_argument);
}

// @brief After a successful load, a following failed reload should reset the
//        store to the null sentinel so that previous keys disappear.
TEST_F(KeyStore, ReloadFailureResetsStore) {
  std::filesystem::path s_Path{MakeTempPath("reload.json")};
  {
    std::ofstream s_Ofs(s_Path);
    s_Ofs << R"({ "first": "aa" })";
  }
  EXPECT_TRUE(key_store::LoadKeyStore(s_Path));
  std::vector<uint8_t> s_V{key_store::GetKeyData("first")};
  ASSERT_EQ(s_V.size(), 1);
  EXPECT_EQ(s_V[0], 0xaa);

  // Overwrite with invalid content and reload
  {
    std::ofstream s_Ofs(s_Path);
    s_Ofs << "{ invalid json";
  }
  EXPECT_FALSE(key_store::LoadKeyStore(s_Path));
  // Original data should now be gone
  EXPECT_THROW((void)key_store::GetKeyData("first"), std::runtime_error);
  EXPECT_EQ(key_store::CountKeysAt("first"), 0u);
}

// @brief Trigger filesystem-error branches in LoadKeyStore by using a
//        directory with no permissions.
TEST_F(KeyStore, LoadKeyStoreFilesystemError) {
  std::filesystem::path s_Dir{MakeTempPath("perm_dir")};
  std::filesystem::create_directory(s_Dir);
  // Remove execute/read permissions so stat calls fail
  std::filesystem::permissions(s_Dir, std::filesystem::perms::none);

  // Attempt to load a file inside the inaccessible directory; this should
  // result in a filesystem_error being caught by LoadKeyStore.
  std::filesystem::path s_Bad{s_Dir / "foo.json"};
  EXPECT_FALSE(key_store::LoadKeyStore(s_Bad));

  // Restore permissions for fixture cleanup.
  std::filesystem::permissions(s_Dir, std::filesystem::perms::owner_all);
}

// Additional coverage tests --------------------------------------------------

TEST_F(KeyStore, TryGetKeyDataUnknownException) {
  std::filesystem::path s_Path{MakeTempPath("basic5.json")};
  std::ofstream s_Ofs(s_Path);
  s_Ofs << R"({ "foo": "00" })";
  s_Ofs.close();
  EXPECT_TRUE(key_store::LoadKeyStore(s_Path));

  std::optional<std::vector<uint8_t>> s_Opt{key_store::TryGetKeyData(ThrowingOstreamable{})};
  EXPECT_FALSE(s_Opt.has_value());
}

TEST_F(KeyStore, ConcurrentAccess) {
  constexpr std::string_view c_First_{R"({"k":["aabb"]})"};
  constexpr std::string_view c_Second_{R"({"k":["ccdd"]})"};
  ASSERT_TRUE(LoadText(c_First_));
  const auto s_Previous{std::atomic_load(&key_store::g_KeyStore)};
  std::atomic<bool> s_Ready{false};
  std::atomic<bool> s_Done{false};
  std::atomic<bool> s_Error{false};
  std::thread s_Reader{[&] {
    const std::vector<unsigned char> s_First{0xAA,0xBB},s_Second{0xCC,0xDD};
    do {
      const auto s_Value{key_store::TryGetKeyData("k",0)};
      if (!s_Value || (*s_Value!=s_First && *s_Value!=s_Second)) {
        s_Error=true;
      }
      s_Ready=true;
    } while (!s_Done.load()); }};
  while (!s_Ready.load()) {
    std::this_thread::yield();
  }
  for (size_t i{0}; i < 200; ++i) {
    EXPECT_TRUE(LoadText(i % 2 ? c_Second_ : c_First_));
  }
  s_Done = true;
  s_Reader.join();
  EXPECT_FALSE(s_Error.load());
  EXPECT_EQ(s_Previous->at("k").at(0), "aabb");
  EXPECT_EQ(key_store::GetKeyData("k", 0), (std::vector<unsigned char>{0xCC, 0xDD}));
}

TEST_F(KeyStore, FileAndMemoryRejectAmbiguousDocuments) {
  const auto s_File{MakeTempPath("document.json")};
  const std::vector<std::string> s_Invalid{R"({"a":"11","a":"22"})", R"({"outer":[{"a":"11","\u0061":"22"}]})", std::string("{}\0{}", 5), std::string("{}\0", 3), "{}{}", "{} // trailing comment", "{\"x\":\"\xFF\"}", "{\"x\":1e9999}", "null", "[]", "{\"a\":}"};
  for (const auto &l_Json : s_Invalid) {
    ASSERT_TRUE(LoadText(R"({"previous":"01"})"));
    EXPECT_FALSE(LoadText(l_Json));
    EXPECT_FALSE(key_store::IsKeyStoreLoaded());
    ASSERT_TRUE(LoadText(R"({"previous":"01"})"));
    std::ofstream s_Stream(s_File, std::ios::binary);
    s_Stream << l_Json;
    s_Stream.close();
    ASSERT_TRUE(s_Stream.good());
    EXPECT_FALSE(key_store::LoadKeyStore(s_File));
    EXPECT_FALSE(key_store::IsKeyStoreLoaded());
    EXPECT_EQ(key_store::CountKeysAt("previous"), 0U);
  }
}

TEST_F(KeyStore, ExactLimitAndTrailingWhitespace) {
  std::string s_Json{R"({"A":"ff"})"};
  s_Json.resize(key_store::c_MaxKeyStoreSize_, ' ');
  ASSERT_TRUE(LoadText(s_Json));
  const auto s_File{MakeTempPath("limit.json")};
  ASSERT_TRUE((std::ofstream(s_File, std::ios::binary) << s_Json).good());
  ASSERT_TRUE(key_store::LoadKeyStore(s_File));
  EXPECT_EQ(key_store::GetKeyData("A"), std::vector<unsigned char>{255});
  s_Json.push_back(' ');
  EXPECT_FALSE(LoadText(s_Json));
  ASSERT_TRUE((std::ofstream(s_File, std::ios::binary) << s_Json).good());
  EXPECT_FALSE(key_store::LoadKeyStore(s_File));
}

TEST_F(KeyStore, RejectsAliasedPaths) {
  const auto s_File{MakeTempPath("actual.json")};
  ASSERT_TRUE((std::ofstream(s_File) << "{}").good());
  ASSERT_TRUE(key_store::LoadKeyStore(s_File));
  EXPECT_FALSE(key_store::LoadKeyStore(s_File.string() + '\0' + "other"));
  EXPECT_FALSE(key_store::IsKeyStoreLoaded());
#if !defined(_WIN32)
  const auto s_Link{MakeTempPath("link.json")};
  std::filesystem::create_symlink(s_File, s_Link);
  EXPECT_FALSE(key_store::LoadKeyStore(s_Link));
#endif
}

TEST_F(KeyStore, VersionEnumerationUsesTheLookupPath) {
  ASSERT_TRUE(LoadText(R"({"groups":[{"1":"ff"},{"5":"05","0":"00","1":"01","04":"aa","-2":"ab","2x":"ab","4294967295":"fe","4294967296":"ee"}]})"));
  EXPECT_EQ(key_store::CountKeysAt("groups", 1), 8U);
  EXPECT_EQ(key_store::GetKeyVersionsAt("groups", 1), (std::vector<uint32_t>{0, 1, 5, std::numeric_limits<uint32_t>::max()}));
  EXPECT_EQ(key_store::GetKeyVersionsAt("groups", 0), std::vector<uint32_t>{1});
  EXPECT_EQ(key_store::GetKeyData("groups", 1, 5), std::vector<unsigned char>{5});
  EXPECT_EQ(key_store::GetKeyData("groups", 1, "04"), std::vector<unsigned char>{0xAA});
  EXPECT_TRUE(key_store::GetKeyVersionsAt("groups", -1).empty());
  EXPECT_TRUE(key_store::GetKeyVersionsAt("groups", 2).empty());
  EXPECT_EQ(key_store::CountKeysAt("groups", "1"), 0U);
  EXPECT_EQ(key_store::CountKeysAt("groups", 1, 5), 1U);
}

TEST_F(KeyStore, BoundedAndEscapedNames) {
  ASSERT_TRUE(LoadText(R"({"ab":"01","a\u0000b":"02","a":"03"})"));
  constexpr char c_Raw_[]{'a', 'b'}; // Flawfinder: ignore - Nonterminated test array passed by reference with its exact extent.
  EXPECT_EQ(key_store::GetKeyData(c_Raw_), std::vector<unsigned char>{1});
  EXPECT_EQ(key_store::GetKeyData("a\0b"), std::vector<unsigned char>{2});
  EXPECT_EQ(key_store::GetKeyData(std::string_view("abc", 2)), std::vector<unsigned char>{1});
  EXPECT_THROW((void)key_store::GetKeyData(nullptr), std::invalid_argument);
}

TEST_F(KeyStore, ErrorsDoNotEchoMalformedValues) {
  ASSERT_TRUE(LoadText(R"({"odd":"1234z","even":"1234zz"})"));
  for (const auto *l_Key : {"odd", "even"}) {
    try {
      (void)key_store::GetKeyData(l_Key);
      FAIL() << "Expected invalid hex";
    } catch (const std::invalid_argument &e) {
      const std::string s_Message{e.what()};
      EXPECT_NE(s_Message.find(l_Key), std::string::npos);
      EXPECT_EQ(s_Message.find("1234"), std::string::npos);
    }
  }
}

} // namespace
