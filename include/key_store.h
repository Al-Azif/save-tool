/*
 * File: key_store.h
 *
 * Summary:
 *     Thread-safe JSON key store for loading and looking up cryptographic
 *     keys.
 *
 * Description:
 *     Provides the mechanism by which all cryptographic key material enters
 *     the application. Keys are stored as hex-encoded strings organised under
 *     top-level `PS4` and `PS5` sections by category and path. The CLI loads
 *     them from a JSON file (`keys.json`);
 *     the GUI decrypts an OS-config vault into memory and publishes the same
 *     JSON via LoadKeyStoreFromBuffer. At startup the document is parsed
 *     once, and individual keys are retrieved at decrypt/encrypt time via a
 *     variadic-template path lookup. Thread safety is achieved through
 *     atomic shared_ptr operations, allowing concurrent reads.
 *
 * Responsibilities:
 *     - Loading and validating key-store JSON (file or in-memory buffer)
 *     - Variadic template key-path lookup (GetKeyData)
 *     - Hex-string-to-bytes conversion (HexStringToBytes)
 *
 * Notes:
 *     Key-store file size is capped at 1 MB (c_MaxKeyStoreSize_). Lookup
 *     templates are defined inline in this header so that every translation
 *     unit can instantiate them without link-time resolution.
 */

#ifndef KEY_STORE_H_
#define KEY_STORE_H_

#include <algorithm>    // std::sort
#include <array>        // std::array
#include <charconv>     // std::from_chars
#include <cstddef>      // size_t
#include <cstdint>      // uint16_t, uint32_t, uintmax_t
#include <exception>    // std::exception
#include <filesystem>   // std::filesystem::path
#include <limits>       // std::numeric_limits
#include <memory>       // std::atomic_load, std::shared_ptr
#include <mutex>        // std::mutex
#include <optional>     // std::nullopt, std::optional
#include <ostream>      // std::ostream
#include <sstream>      // std::ostringstream
#include <stdexcept>    // std::invalid_argument, std::out_of_range, std::runtime_error
#include <string>       // std::string, std::to_string
#include <string_view>  // std::string_view
#include <system_error> // std::errc
#include <type_traits>  // std::extent_v, std::false_type, std::is_arithmetic_v, std::is_array_v, std::is_convertible_v, std::is_integral_v, std::is_same_v, std::is_signed_v, std::true_type, std::void_t
#include <utility>      // std::declval, std::forward
#include <vector>       // std::vector

#include <glog/logging.h>    // LOG
#include "nlohmann/json.hpp" // nlohmann::json

namespace key_store {

// ============================================================================
// Global state
// ============================================================================

/*
 * @brief Maximum allowed key-store file size in bytes (1 MB).
 *
 * Rejecting anything larger is a simple safety net against accidentally
 * pointing the loader at a large binary file by mistake.
 */
constexpr uintmax_t c_MaxKeyStoreSize_{1024ULL * 1024ULL};

/*
 * @brief Shared pointer to the loaded key-store JSON object.
 *
 * Published via `std::atomic_store` in `LoadKeyStore()` /
 * `LoadKeyStoreFromBuffer()` and consumed via `std::atomic_load` in
 * `GetKeyData()`. This enables concurrent reads from multiple
 * reader threads while writes (key reloads) remain serialised by
 * @ref g_KeyStoreLoadMutex.
 *
 * The pointer starts as a JSON `null` sentinel; calling any lookup function
 * before `LoadKeyStore()`/`LoadKeyStoreFromBuffer()` will throw
 * `std::runtime_error`.
 */
extern std::shared_ptr<nlohmann::json> g_KeyStore;

/*
 * @brief Mutex that serialises `LoadKeyStore()`/`LoadKeyStoreFromBuffer()`
 *        calls.
 *
 * Single lookups use an atomic snapshot. Callers needing a consistent
 * pair of separate lookups can also acquire this mutex across both.
 */
extern std::mutex g_KeyStoreLoadMutex;

// ============================================================================
// Loading
// ============================================================================

/*
 * @brief Loads the key store from a JSON file on disk.
 *
 * Performs the following validation sequence before accepting the file:
 *   1. Path must not be empty.
 *   2. File must exist.
 *   3. Path must point to a regular file (not a directory/symlink).
 *   4. File size must be > 0 and <= c_MaxKeyStoreSize_.
 *   5. File must be readable by the current process.
 *   6. Content must be a single JSON object with unique member names.
 *      Raw NUL bytes are invalid. Hex values are checked on lookup.
 *
 * On success, the parsed JSON object is published to @ref g_KeyStore via
 * `std::atomic_store` and becomes immediately visible to all reader threads.
 *
 * @param p_Path  Filesystem path to the JSON key file (typically `keys.json`).
 * @return true if the key store was loaded and parsed successfully.
 *
 * @note Thread-safe: concurrent calls are serialised by @ref g_KeyStoreLoadMutex.
 */
[[nodiscard]] bool LoadKeyStore(const std::filesystem::path &p_Path) noexcept;

/*
 * @brief Loads the key store from a JSON document already in memory.
 *
 * Applies the same parse and root-type rules as LoadKeyStore() (non-empty,
 * <= c_MaxKeyStoreSize_, valid JSON object) without reading a file. Used by
 * the GUI after decrypting the on-disk vault so plaintext keys never need to
 * sit on the filesystem.
 *
 * On any failure the store is reset to a JSON `null` sentinel.
 *
 * @param p_Data  Pointer to the JSON bytes.
 * @param p_Len   Length of @p p_Data in bytes.
 * @return true if the buffer was parsed and published successfully.
 *
 * @note Thread-safe: concurrent calls are serialised by @ref g_KeyStoreLoadMutex.
 */
[[nodiscard]] bool LoadKeyStoreFromBuffer(const unsigned char *p_Data, size_t p_Len) noexcept;

/*
 * @brief Returns true if a non-null key store has been published.
 *
 * False before the first successful load and after any failed reload that
 * reset the store to the null sentinel.
 */
[[nodiscard]] bool IsKeyStoreLoaded() noexcept;

// ============================================================================
// Utility helpers (key_store_utils namespace)
// ============================================================================

/*
 * @namespace key_store_utils
 * @brief Internal helpers for hex conversion, JSON-key stringification, and
 *        SFINAE traits used by the public lookup templates.
 *
 * Nothing in this namespace is intended for direct use by callers outside the
 * key-store module; it is exposed in the header only because the template
 * functions in key_store:: need it at every instantiation site.
 */
namespace key_store_utils {

/*
 * @brief Returns true if @p p_Char is a hexadecimal digit (0-9, a-f, A-F).
 *
 * Accept only ASCII hexadecimal digits.
 */
[[nodiscard]] constexpr bool IsHexDigit(char p_Char) noexcept {
  return (p_Char >= '0' && p_Char <= '9') || (p_Char >= 'a' && p_Char <= 'f') || (p_Char >= 'A' && p_Char <= 'F');
}

/*
 * @brief Appends a `\uXXXX` Unicode escape sequence for @p p_Char.
 *
 * Used when building escaped JSON key strings for diagnostic/error messages;
 * control characters and DEL are escaped so that log output remains readable.
 *
 * @param p_Char    Character to escape.
 * @param p_Output  String to which the six-character escape is appended.
 */
inline void AppendUnicodeEscape(char p_Char, std::string &p_Output) {
  static constexpr char s_HexDigits[]{"0123456789ABCDEF"};
  const uint16_t s_ByteValue{static_cast<unsigned char>(p_Char)};
  p_Output += "\\u";
  p_Output += s_HexDigits[((s_ByteValue >> 12) & 0xF)];
  p_Output += s_HexDigits[((s_ByteValue >> 8) & 0xF)];
  p_Output += s_HexDigits[((s_ByteValue >> 4) & 0xF)];
  p_Output += s_HexDigits[s_ByteValue & 0xF];
}

/*
 * @brief Builds an escaped copy of @p p_Key for safe inclusion in log/error
 *        messages.
 *
 * Control characters and backslashes are escaped so that the resulting path
 * string never breaks JSON or terminal formatting.
 */
inline std::string EscapeJsonKey(const std::string &p_Key) {
  std::string s_Escaped;
  s_Escaped.reserve(p_Key.size());
  for (char s_Char : p_Key) {
    switch (s_Char) {
    case '\\':
      s_Escaped += "\\\\";
      break;
    case '"':
      s_Escaped += "\\\"";
      break;
    case '\n':
      s_Escaped += "\\n";
      break;
    case '\r':
      s_Escaped += "\\r";
      break;
    case '\t':
      s_Escaped += "\\t";
      break;
    default:
      if (static_cast<unsigned char>(s_Char) < 0x20 || s_Char == 0x7F) {
        AppendUnicodeEscape(s_Char, s_Escaped);
      } else {
        s_Escaped += s_Char;
      }
    }
  }
  return s_Escaped;
}

// A single ASCII decoder keeps hex handling identical on all C++17 platforms.
// Never include malformed key bytes in an exception or log.
constexpr unsigned int HexValue(char p_Char) noexcept {
  if (p_Char >= '0' && p_Char <= '9') {
    return p_Char - '0';
  }
  if (p_Char >= 'A' && p_Char <= 'F') {
    return p_Char - 'A' + 10;
  }
  if (p_Char >= 'a' && p_Char <= 'f') {
    return p_Char - 'a' + 10;
  }
  return 16;
}

inline std::vector<unsigned char> HexStringToBytes(const std::string &p_HexKeyString) {
  if (p_HexKeyString.empty() || p_HexKeyString.size() % 2) {
    throw std::invalid_argument("Expected a nonempty even-length hex string");
  }
  std::vector<unsigned char> s_Bytes(p_HexKeyString.size() / 2);
  for (size_t i{0}; i < s_Bytes.size(); ++i) {
    const auto s_High{HexValue(p_HexKeyString[2 * i])};
    const auto s_Low{HexValue(p_HexKeyString[2 * i + 1])};
    if ((s_High | s_Low) > 15) {
      throw std::invalid_argument("Invalid hex digit at offset " + std::to_string(2 * i + (s_High <= 15)));
    }
    s_Bytes[i] = static_cast<unsigned char>((s_High << 4) | s_Low);
  }
  return s_Bytes;
}

template <typename T, typename = void>
struct is_ostreamable : std::false_type {};

template <typename T>
struct is_ostreamable<T, std::void_t<decltype(std::declval<std::ostream &>() << std::declval<const T &>())>> : std::true_type {};

// Check arrays before pointer decay. A bounded name may contain an embedded
// NUL or have no trailing terminator at all.
template <typename T>
[[nodiscard]] inline std::string ToJsonKeyStringImpl(const T &p_Value) {
  if constexpr (std::is_same_v<T, std::string> || std::is_same_v<T, std::string_view>) {
    return std::string(p_Value);
  } else if constexpr (std::is_convertible_v<const T &, const char *>) {
    if constexpr (std::is_array_v<T>) {
      constexpr size_t c_Length_{std::extent_v<T>};
      return std::string(p_Value, c_Length_ - (p_Value[c_Length_ - 1] == '\0'));
    } else {
      const char *s_Text{p_Value};
      if (!s_Text) {
        throw std::invalid_argument("Null key name");
      }
      return std::string(s_Text);
    }
  } else if constexpr (std::is_arithmetic_v<T>) {
    return std::to_string(p_Value);
  } else {
    static_assert(is_ostreamable<T>::value, "Unsupported JSON key type");
    std::ostringstream s_Stream;
    s_Stream << p_Value;
    if (!s_Stream) {
      throw std::invalid_argument("Cannot format key name");
    }
    return s_Stream.str();
  }
}

// Keep the snapshot alive until the caller has consumed the leaf. Store path
// components on the stack and format an escaped path only for diagnostics.
template <size_t N>
class Lookup {
  struct Segment {
    std::string name;
    size_t index{};
    bool is_index{};
  };
  std::shared_ptr<const nlohmann::json> m_Store{std::atomic_load(&g_KeyStore)};
  const nlohmann::json *m_Node{m_Store.get()};
  std::array<Segment, N> m_Path{};
  size_t m_Size{};

  template <typename T>
  void Step(const T &p_Arg) {
    if constexpr (std::is_integral_v<T>) {
      if (m_Node->is_array()) {
        if constexpr (std::is_signed_v<T>) {
          if (p_Arg < 0) {
            throw std::invalid_argument("Negative array index at " + Path());
          }
        }
        if constexpr (sizeof(T) > sizeof(size_t)) {
          if (p_Arg > std::numeric_limits<size_t>::max()) {
            throw std::out_of_range("Array index too large at " + Path());
          }
        }
        auto &s_Segment{m_Path[m_Size++]};
        s_Segment.is_index = true;
        s_Segment.index = static_cast<size_t>(p_Arg);
        if (s_Segment.index >= m_Node->size()) {
          throw std::out_of_range("Index out of range at " + Path());
        }
        m_Node = &m_Node->at(s_Segment.index);
        return;
      }
    }
    auto &s_Key{m_Path[m_Size].name};
    try {
      s_Key = ToJsonKeyStringImpl(p_Arg);
    } catch (const std::exception &) {
      throw std::invalid_argument("Unable to convert key name at " + Path());
    }
    if (s_Key.empty()) {
      throw std::invalid_argument("Empty key name at " + Path());
    }
    if (!m_Node->is_object()) {
      throw std::runtime_error("Expected an object at " + Path());
    }
    ++m_Size;
    const auto s_It{m_Node->find(s_Key)};
    if (s_It == m_Node->end()) {
      throw std::out_of_range("Missing key at " + Path());
    }
    m_Node = &*s_It;
  }

public:
  template <typename... Args>
  explicit Lookup(const Args &...p_Args) {
    static_assert(sizeof...(Args) == N);
    if (!m_Node || m_Node->is_null()) {
      throw std::runtime_error("Key store is not loaded");
    }
    (Step(p_Args), ...);
  }

  const nlohmann::json &Node() const {
    return *m_Node;
  }

  std::string Path() const {
    std::string s_Path{"g_KeyStore"};
    for (size_t i{0}; i < m_Size; ++i) {
      const auto &s_Segment{m_Path[i]};
      if (s_Segment.is_index) {
        s_Path += "[" + std::to_string(s_Segment.index) + "]";
      } else {
        s_Path += "[\"" + EscapeJsonKey(s_Segment.name) + "\"]";
      }
    }
    return s_Path;
  }
};

} // namespace key_store_utils

/*
 * @brief Looks up a key in the key store by path and returns its raw bytes.
 *
 * Traverses the JSON tree using each argument as a successive key (for
 * objects) or index (for arrays), then interprets the leaf value as a hex-
 * encoded byte string and converts it to a `std::vector<unsigned char>`.
 *
 * **Error reporting**
 * Every exception carries a human-readable JSON path that shows exactly how
 * far the traversal got before failing. Special characters in key names are
 * escaped so that the path is always valid to copy-paste into a debugger.
 *
 * **Integer-key ambiguity resolution**
 * When an integer argument is supplied and the current JSON node is an array,
 * the integer is used as an array index. If the node is an object the integer
 * is stringified and used as an object key. This dual behaviour exists because
 * certain key-store files use string keys like `"0"`, `"1"`, `"2"` that look
 * like array indices but are actually object members.
 *
 * @tparam Args  Pack of key-path argument types (strings, integers, etc.).
 * @param  p_Args  One or more keys/indices describing the path into the JSON
 *                 tree.
 * @return Raw byte vector decoded from the hex string at the leaf.
 *
 * @throws std::invalid_argument   No arguments, empty key, or hex decode
 *                                 error.
 * @throws std::out_of_range       Key/index does not exist in the JSON tree.
 * @throws std::runtime_error      Key store not initialised, JSON type
 *                                 mismatch, or null leaf.
 */
template <typename... Args>
[[nodiscard]] inline std::vector<unsigned char> GetKeyData(Args &&...p_Args) {
  if constexpr (sizeof...(Args) == 0) {
    throw std::invalid_argument("Expected at least one key path component");
  } else {
    const key_store_utils::Lookup<sizeof...(Args)> s_Lookup{p_Args...};
    const auto &s_Node{s_Lookup.Node()};
    if (!s_Node.is_string()) {
      throw std::runtime_error("Expected a hex string at " + s_Lookup.Path());
    }
    try {
      return key_store_utils::HexStringToBytes(s_Node.template get_ref<const std::string &>());
    } catch (const std::invalid_argument &e) {
      throw std::invalid_argument(s_Lookup.Path() + ": " + e.what());
    }
  }
}

/** Return an empty optional on any lookup failure. Never convert arguments twice. */
template <typename... Args>
[[nodiscard]] inline std::optional<std::vector<unsigned char>> TryGetKeyData(Args &&...p_Args) noexcept {
  try {
    return GetKeyData(std::forward<Args>(p_Args)...);
  } catch (const std::exception &e) {
    LOG(ERROR) << "Key lookup failed: " << e.what();
  } catch (...) {
    LOG(ERROR) << "Unknown key lookup error";
  }
  return std::nullopt;
}

/*
 * @brief Return the JSON size at the specified path.
 *
 * Traverses the key store following the supplied path arguments (identical
 * semantics to `GetKeyData`), then returns `nlohmann::json::size()` on the
 * node that was reached. Returns 0 if the key store is uninitialised, the path
 * does not exist, or any other error occurs.
 *
 * Typical uses:
 *   - How many SD key slots are configured?
 *       `CountKeysAt("PS4", "SAVE_DATA", "CONTENT_KEY")`
 *   - How many sealed-key ENC slots?
 *       `CountKeysAt("PS4", "SEALED_KEY", "KEY_ENC_KEY")`
 *
 * @tparam Args  Pack of path-argument types (strings, integers, etc.).
 * @param  p_Args  One or more keys describing the path into the JSON tree.
 * @return Number of children of the target node, or 0 on any error.
 */
template <typename... Args>
[[nodiscard]] inline size_t CountKeysAt(Args &&...p_Args) noexcept {
  try {
    const key_store_utils::Lookup<sizeof...(Args)> s_Lookup{p_Args...};
    return s_Lookup.Node().size();
  } catch (...) {
    return 0;
  }
}

/*
 * @brief Returns the sorted list of integer version numbers present at the
 *        given path in the key store.
 *
 * Traverses the key store following the supplied path arguments (identical
 * semantics to `CountKeysAt`), then iterates over the object's keys, parses
 * each as a `uint32_t`, and returns them sorted ascending.  Noncanonical decimal names or
 * unparseable keys are silently skipped.
 *
 * This is preferred over `CountKeysAt` when the actual version numbers matter,
 * e.g. when validating a caller-supplied version or populating a UI dropdown.
 * Using the count alone is incorrect when key slots are non-contiguous
 * (e.g. versions 1, 4, 5 would report a count of 3, misleadingly implying
 * that versions 2 and 3 are also valid).
 *
 * Typical uses:
 *   - Which SD content-key versions are configured?
 *       `GetKeyVersionsAt("PS4", "SAVE_DATA", "CONTENT_KEY")`  -> e.g. {1, 4, 5}
 *   - Which sealed-key ENC versions are available?
 *       `GetKeyVersionsAt("PS4", "SEALED_KEY", "KEY_ENC_KEY")` -> e.g. {1, 2}
 *
 * @tparam Args  Pack of path-argument types (strings, integers, etc.).
 * @param  p_Args  One or more keys describing the path into the JSON tree.
 * @return Sorted vector of available version numbers, or empty on any error.
 */
template <typename... Args>
[[nodiscard]] inline std::vector<uint32_t> GetKeyVersionsAt(Args &&...p_Args) noexcept {
  try {
    const key_store_utils::Lookup<sizeof...(Args)> s_Lookup{p_Args...};
    const auto &s_Node{s_Lookup.Node()};
    if (!s_Node.is_object()) {
      return {};
    }
    std::vector<uint32_t> s_Versions;
    for (auto l_It{s_Node.begin()}; l_It != s_Node.end(); ++l_It) {
      const auto &s_Name{l_It.key()};
      // Only enumerate names that can be addressed by the integer lookup API.
      if (s_Name.empty() || (s_Name.size() > 1 && s_Name.front() == '0')) {
        continue;
      }
      uint32_t s_Version{};
      const auto *s_End{s_Name.data() + s_Name.size()};
      const auto s_Result{std::from_chars(s_Name.data(), s_End, s_Version)};
      if (s_Result.ec == std::errc{} && s_Result.ptr == s_End) {
        s_Versions.push_back(s_Version);
      }
    }
    std::sort(s_Versions.begin(), s_Versions.end());
    return s_Versions;
  } catch (...) {
    return {};
  }
}

} // namespace key_store

#endif // KEY_STORE_H_
