/*
 * File: key_store.h
 *
 * Summary:
 *     Thread-safe JSON key store for loading and looking up cryptographic
 *     keys.
 *
 * Description:
 *     Provides the mechanism by which all cryptographic key material enters
 *     the application. Keys are stored as hex-encoded strings organised by
 *     category and path. The CLI loads them from a JSON file (`keys.json`);
 *     the GUI decrypts an OS-config vault into memory and publishes the same
 *     JSON via LoadKeyStoreFromBuffer. At startup the document is parsed
 *     once, and individual keys are retrieved at decrypt/encrypt time via a
 *     variadic-template path lookup. Thread safety is achieved through
 *     atomic shared_ptr operations, allowing lock-free concurrent reads.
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
#include <charconv>     // __cpp_lib_to_chars, std::from_chars, std::from_chars_result
#include <cstddef>      // size_t
#include <cstdint>      // uint16_t, uint32_t, uintmax_t
#include <exception>    // std::exception
#include <filesystem>   // std::filesystem::path
#include <ios>          // std::hex
#include <limits>       // std::numeric_limits
#include <memory>       // std::atomic_load, std::shared_ptr
#include <mutex>        // std::mutex
#include <optional>     // std::nullopt, std::optional
#include <ostream>      // std::ostream
#include <sstream>      // std::istringstream, std::ostringstream, std::stringstream
#include <stdexcept>    // std::invalid_argument, std::out_of_range, std::runtime_error
#include <string>       // std::string, std::string::size_type, std::to_string
#include <string_view>  // std::string_view
#include <system_error> // std::errc
#include <type_traits>  // std::decay_t, std::enable_if, std::enable_if_t, std::false_type, std::is_arithmetic, std::is_integral, std::is_signed, std::make_unsigned, std::true_type, std::void_t
#include <utility>      // std::declval, std::forward, std::pair
#include <vector>       // std::vector

#include <glog/logging.h> // LOG

#include "nlohmann/json.hpp" // nlohmann::json, nlohmann::json::out_of_range, nlohmann::json::type_error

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
 * `GetKeyData()`. This enables lock-free concurrent reads from multiple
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
 * Only write operations (i.e. loading/reloading the JSON document) acquire
 * this mutex. Read operations are lock-free because they go through
 * `std::atomic_load` on the `shared_ptr`.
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
 *   6. Content must parse as valid JSON.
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
 * Used by the `std::from_chars` fallback path in `HexStringToBytes()` for
 * toolchains that do not yet support base-16 `from_chars`.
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
inline void AppendUnicodeEscape(char p_Char, std::string &p_Output) noexcept {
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
  s_Escaped.reserve(p_Key.length() * 6); // Worst case: every char -> \uXXXX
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

/*
 * @brief Converts a hex-encoded string to a byte vector.
 *
 * Every value leaf in the key-store JSON file is a hex string (e.g.
 * `"DEADBEEF"`). This function parses that representation into the raw byte
 * array that the crypto layer expects.
 *
 * Two parsing back-ends are compiled depending on toolchain support:
 *   - **Primary**: `std::from_chars` with base 16 (requires
 *     `__cpp_lib_to_chars >= 201611L`). This is the fastest path.
 *   - **Fallback**: Manual `IsHexDigit` check + `std::istringstream` with
 *     `std::hex`. Slower but universally available.
 *
 * @param p_HexKeyString  Even-length string of hex digits (no "0x" prefix).
 * @return Vector of bytes.
 * @throws std::invalid_argument  If the string is empty, has odd length,
 *                                contains non-hex characters, or is
 *                                unreasonably large.
 */
inline std::vector<unsigned char> HexStringToBytes(const std::string &p_HexKeyString) {
  if (p_HexKeyString.empty()) {
    throw std::invalid_argument("Hex string for key must not be empty.");
  }
  if (p_HexKeyString.length() % 2 != 0) {
    std::ostringstream s_OutputStringStream;
    s_OutputStringStream << "Hex string for key must have an even number of characters. String: " << p_HexKeyString;
    throw std::invalid_argument(s_OutputStringStream.str());
  }

  // Guard against a hypothetical string so large that dividing its length by 2
  // would overflow size_t on the subsequent reserve() call. While reserve()
  // itself would throw std::bad_alloc, catching it here lets us produce a more
  // specific error message about the hex string.
  if (p_HexKeyString.length() > (std::string::size_type(std::numeric_limits<size_t>::max() / 2))) {
    throw std::invalid_argument("Hex string for key is too large.");
  }

  std::vector<unsigned char> s_Bytes;
  s_Bytes.reserve(p_HexKeyString.length() / 2);
  const std::string_view s_HexKeyView{p_HexKeyString};
  for (std::string::size_type i{0}; i < p_HexKeyString.length(); i += 2) {
    unsigned int s_HexByte{0};
    const std::string_view s_BytePair{s_HexKeyView.substr(i, 2)};

    // Prefer std::from_chars when the standard library supports base-16. Some
    // C++17 implementations (notably older libstdc++) advertise <charconv> but
    // only support base-10 integers; the feature-test macro guards against
    // that.
#if defined(__cpp_lib_to_chars) && (__cpp_lib_to_chars >= 201611L)
    std::from_chars_result s_Result{std::from_chars(s_BytePair.data(), s_BytePair.data() + s_BytePair.length(), s_HexByte, 16)};
    if (s_Result.ec != std::errc() || s_Result.ptr != s_BytePair.data() + s_BytePair.length() || s_HexByte > 0xFF) {
      std::ostringstream s_OutputStringStream;
      s_OutputStringStream << "Invalid hex character or value out of range in key string at position " << i << ". Substring: " << std::string(s_BytePair) << ". Full string: " << p_HexKeyString;
      throw std::invalid_argument(s_OutputStringStream.str());
    }
#else
    // Fallback: validate each nibble manually, then parse via istringstream.
    if (!IsHexDigit(s_BytePair[0]) || !IsHexDigit(s_BytePair[1])) {
      std::ostringstream s_OutputStringStream;
      s_OutputStringStream << "Invalid hex character '" << s_BytePair[0] << "' or '" << s_BytePair[1] << "' in key string at position " << i << ". Substring: " << std::string(s_BytePair) << ". Full string: " << p_HexKeyString;
      throw std::invalid_argument(s_OutputStringStream.str());
    }
    unsigned int s_HexByteTmp{0};
    std::istringstream s_InputStringStream{std::string(s_BytePair)};
    s_InputStringStream >> std::hex >> s_HexByteTmp;
    if (s_InputStringStream.fail() || !s_InputStringStream.eof() || s_HexByteTmp > 0xFF) {
      std::ostringstream s_OutputStringStream;
      s_OutputStringStream << "Invalid hex value or out of range in key string at position " << i << ". Substring: " << std::string(s_BytePair) << ". Full string: " << p_HexKeyString;
      throw std::invalid_argument(s_OutputStringStream.str());
    }
    s_HexByte = s_HexByteTmp;
#endif
    s_Bytes.push_back(static_cast<unsigned char>(s_HexByte));
  }
  return s_Bytes;
}

// ============================================================================
// ToJsonKeyStringImpl overloads
// ============================================================================
//
// Each overload converts one possible key-path argument type into the
// `std::string` that nlohmann::json expects for object-key lookup. The
// overload set is intentionally exhaustive: if a caller passes a type that
// none of the overloads match, the deleted catch-all template produces a clear
// compile-time error rather than a cryptic SFINAE failure.

/*
 * @brief Identity conversion for `std::string` values.
 * @param p_Value  String to return as-is.
 * @return A copy of @p p_Value.
 */
[[nodiscard]] inline std::string ToJsonKeyStringImpl(const std::string &p_Value) noexcept {
  return p_Value;
}

/*
 * @brief Converts a `std::string_view` to `std::string`.
 * @param p_Value  View to copy.
 * @return Owning string copy of @p p_Value.
 */
[[nodiscard]] inline std::string ToJsonKeyStringImpl(std::string_view p_Value) noexcept {
  return std::string(p_Value);
}

/*
 * @brief Converts a C-string (`const char*`) to `std::string`.
 * @param p_Value  Pointer to a null-terminated character sequence.
 * @return Owning string copy.
 * @throws std::invalid_argument if @p p_Value is nullptr.
 */
[[nodiscard]] inline std::string ToJsonKeyStringImpl(const char *p_Value) {
  if (!p_Value) {
    throw std::invalid_argument("Null pointer passed to ToJsonKeyStringImpl(const char*)");
  }
  return std::string(p_Value);
}

/*
 * @brief Converts a fixed-size character array (e.g. a string literal) to
          `std::string`.
 *
 * The null terminator is excluded if present (as it would be for string
 * literals).
 *
 * @tparam N  Array size (deduced automatically).
 * @param  p_Value  Character array.
 * @return Owning string copy (without trailing '\0').
 */
template <size_t N>
[[nodiscard]] inline std::string ToJsonKeyStringImpl(const char (&p_Value)[N]) noexcept {
  static_assert(N > 0, "Zero-sized array not allowed");
  return std::string(p_Value, p_Value[N - 1] == '\0' ? N - 1 : N);
}

/*
 * @brief Converts any arithmetic type (int, size_t, double, ...) to `std::string`.
 *
 * This handles the common case of integer array indices being used as JSON
 * object keys (e.g. `GetKeyData("HEADER_MODULUS_TABLE", 0)` where "0" is a
 * string key in the JSON, not a true array index).
 *
 * @tparam T  Arithmetic type (deduced).
 * @param  p_Value  Value to stringify.
 * @return `std::to_string(p_Value)`; extended-width integers (e.g. `unsigned
 *         __int128`, where `std::to_string` has no usable overload) are
 *         converted to decimal manually.
 */
template <typename T>
[[nodiscard]] inline typename std::enable_if<std::is_arithmetic<T>::value, std::string>::type ToJsonKeyStringImpl(const T &p_Value) {
  if constexpr (std::is_integral<T>::value && sizeof(T) > sizeof(unsigned long long)) {
    // Extended-width integers (e.g. unsigned __int128): std::to_string has no
    // overload for them and the standard overload set makes the call ambiguous
    // under libc++ (macOS), so convert to decimal manually
    using U = typename std::make_unsigned<T>::type;
    U s_Remaining{static_cast<U>(p_Value)};
    bool s_Negative{false};
    if constexpr (std::is_signed<T>::value) {
      if (p_Value < 0) {
        s_Negative = true;
        s_Remaining = U{0} - s_Remaining; // Unsigned wraparound yields the magnitude, correct even for the minimum value
      }
    }
    std::string s_Result;
    do {
      s_Result.insert(s_Result.begin(), static_cast<char>('0' + s_Remaining % 10));
      s_Remaining /= 10;
    } while (s_Remaining != 0);
    if (s_Negative) {
      s_Result.insert(s_Result.begin(), '-');
    }
    return s_Result;
  } else {
    return std::to_string(p_Value);
  }
}

/*
 * @brief SFINAE trait: detects whether `T` supports `operator<<(std::ostream&, T)`.
 *
 * Used to gate the "streamable" overload of `ToJsonKeyStringImpl` so that non-
 * streamable types fall through to the deleted catch-all.
 *
 * @tparam T  Type to inspect.
 */
template <typename T, typename = void>
struct is_ostreamable : std::false_type {};

/** @brief Partial specialisation: `T` is ostreamable. */
template <typename T>
struct is_ostreamable<T, std::void_t<decltype(std::declval<std::ostream &>() << std::declval<const T &>())>> : std::true_type {};

/*
 * @brief Converts any non-arithmetic, ostreamable type to `std::string` via
 *        `operator<<`.
 *
 * This covers user-defined types that provide a stream insertion operator but
 * are not plain numbers.
 *
 * @tparam T  Type with `operator<<`.
 * @param  p_Value  Value to stringify.
 * @return The string that would be produced by streaming @p p_Value.
 */
template <typename T>
[[nodiscard]] inline std::enable_if_t<!std::is_arithmetic<T>::value && is_ostreamable<T>::value, std::string> ToJsonKeyStringImpl(const T &p_Value) {
  std::stringstream s_StringStream;
  s_StringStream << p_Value;
  return s_StringStream.str();
}

/*
 * @brief Deleted catch-all: produces a compile error for types that cannot be
 *        converted to a JSON key string.
 *
 * Without this deleted overload, passing an unsupported type would result in
 * an opaque SFINAE error deep inside the template machinery. The explicit
 * deletion provides a much clearer diagnostic.
 *
 * @tparam T  A type that is neither arithmetic nor ostreamable.
 */
template <typename T>
inline std::enable_if_t<!std::is_arithmetic<T>::value && !is_ostreamable<T>::value, std::string> ToJsonKeyStringImpl(const T &) = delete;

} // namespace key_store_utils

// ============================================================================
// Key lookup - GetKeyData/TryGetKeyData
// ============================================================================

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
  if (sizeof...(p_Args) == 0) {
    throw std::invalid_argument("GetKeyData: At least one key path argument must be provided.");
  }

  // Lock-free read: atomically load the shared_ptr so that concurrent readers
  // never observe a partially-written pointer during a reload.
  std::shared_ptr<nlohmann::json> s_KeyStore{std::atomic_load(&key_store::g_KeyStore)};
  if (!s_KeyStore || s_KeyStore->is_null()) {
    throw std::runtime_error("g_KeyStore is not initialized. Call LoadKeyStore() first.");
  }

  const nlohmann::json *s_CurrentNode{s_KeyStore.get()};

  // The bracketed path used in exception messages is recorded as raw segments
  // and only formatted (with JSON escaping applied to key segments) when an
  // exception is actually thrown, so the success path performs no string work
  std::vector<std::pair<bool, std::string>> s_PathSegments; // {is array index, raw segment text}
  const auto s_BuildPathForErrorMsg{[&s_PathSegments]() {
    std::string s_Path{"g_KeyStore"};
    for (const std::pair<bool, std::string> &l_Segment : s_PathSegments) {
      if (l_Segment.first) {
        s_Path += "[" + l_Segment.second + "]";
      } else {
        s_Path += "[\"" + key_store_utils::EscapeJsonKey(l_Segment.second) + "\"]";
      }
    }
    return s_Path; }};

  try {
    // Fold expression: processes each argument in order, descending one level
    // of the JSON tree with every step.
    auto s_Update{[&](auto &&p_Arg) {
      using ArgT = std::decay_t<decltype(p_Arg)>;

      // --- Integer argument -> try array index first, fall back to object key ---
      if constexpr (std::is_integral<ArgT>::value) {
        if (s_CurrentNode->is_array()) {
          if constexpr (std::is_signed<ArgT>::value) {
            if (p_Arg < 0) {
              std::ostringstream s_OutputStringStream;
              s_OutputStringStream << "Negative array index at JSON path: " << s_BuildPathForErrorMsg();
              throw std::invalid_argument(s_OutputStringStream.str());
            }
            // Guard against the (theoretical) case where the signed value
            // exceeds the range of size_t after the sign check above.
            if (static_cast<typename std::make_unsigned<ArgT>::type>(p_Arg) > std::numeric_limits<size_t>::max()) {
              std::ostringstream s_OutputStringStream;
              s_OutputStringStream << "Array index too large at JSON path: " << s_BuildPathForErrorMsg();
              throw std::out_of_range(s_OutputStringStream.str());
            }
            const size_t s_Index{static_cast<size_t>(p_Arg)};
            s_CurrentNode = &s_CurrentNode->at(s_Index);
            s_PathSegments.push_back({true, std::to_string(s_Index)});
            return;
          } else {
            // For unsigned types wider than size_t, check for overflow.
            if constexpr (sizeof(ArgT) > sizeof(size_t)) {
              if (p_Arg > std::numeric_limits<size_t>::max()) {
                std::ostringstream s_OutputStringStream;
                s_OutputStringStream << "Array index too large at JSON path: " << s_BuildPathForErrorMsg();
                throw std::out_of_range(s_OutputStringStream.str());
              }
            }
            const size_t s_Index{static_cast<size_t>(p_Arg)};
            s_CurrentNode = &s_CurrentNode->at(s_Index);
            s_PathSegments.push_back({true, std::to_string(s_Index)});
            return;
          }
        }
        // Node is an object, not an array - fall through to the string-key
        // path below so that the integer is stringified (e.g. 0 -> "0").
      }

      // --- String/stringifiable argument -> object-key lookup -------------
      std::string s_JsonKey;
      try {
        s_JsonKey = key_store_utils::ToJsonKeyStringImpl(std::forward<decltype(p_Arg)>(p_Arg));
      } catch (const std::exception &e) {
        std::ostringstream s_OutputStringStream;
        s_OutputStringStream << "Failed to convert key path argument to string at JSON path: " << s_BuildPathForErrorMsg() << ". Error: " << e.what();
        throw std::invalid_argument(s_OutputStringStream.str());
      }
      if (s_JsonKey.empty()) {
        std::ostringstream s_OutputStringStream;
        s_OutputStringStream << "Empty key encountered at JSON path: " << s_BuildPathForErrorMsg();
        throw std::invalid_argument(s_OutputStringStream.str());
      }

      s_CurrentNode = &s_CurrentNode->at(s_JsonKey);
      s_PathSegments.push_back({false, s_JsonKey});

      if (s_CurrentNode->is_null()) {
        std::ostringstream s_OutputStringStream;
        s_OutputStringStream << "Encountered null value at JSON path: " << s_BuildPathForErrorMsg();
        throw std::runtime_error(s_OutputStringStream.str());
      } }};
    (s_Update(std::forward<Args>(p_Args)), ...);
  } catch (const nlohmann::json::out_of_range &e) {
    std::ostringstream s_OutputStringStream;
    s_OutputStringStream << "Key path not found: " << s_BuildPathForErrorMsg() << ". JSON out_of_range: " << e.what();
    throw std::out_of_range(s_OutputStringStream.str());
  } catch (const nlohmann::json::type_error &e) {
    std::ostringstream s_OutputStringStream;
    s_OutputStringStream << "Type error while traversing key path: " << s_BuildPathForErrorMsg() << ". JSON type_error: " << e.what();
    throw std::runtime_error(s_OutputStringStream.str());
  }

  // --- Leaf extraction: the final node must be a hex string -----------------
  std::string s_KeyString;
  try {
    s_KeyString = s_CurrentNode->get<std::string>();
  } catch (const nlohmann::json::type_error &e) {
    std::ostringstream s_OutputStringStream;
    s_OutputStringStream << "Final node at path " << s_BuildPathForErrorMsg() << " is not a string. JSON type_error: " << e.what();
    throw std::runtime_error(s_OutputStringStream.str());
  }

  try {
    return key_store_utils::HexStringToBytes(s_KeyString);
  } catch (const std::invalid_argument &e) {
    std::ostringstream s_OutputStringStream;
    s_OutputStringStream << "Invalid hex string at path " << s_BuildPathForErrorMsg() << ": " << e.what();
    throw std::invalid_argument(s_OutputStringStream.str());
  }
}

/*
 * @brief Non-throwing variant of GetKeyData - returns `std::nullopt` on any
 *        error instead of propagating an exception.
 *
 * This wrapper exists for call sites that want to probe for a key's existence
 * without requiring a try/catch. On failure the exception message is logged
 * at ERROR level along with the reconstructed key path.
 *
 * @tparam Args  Pack of key-path argument types.
 * @param  p_Args  Key path arguments (forwarded to GetKeyData).
 * @return `std::optional` containing the byte vector, or `std::nullopt`.
 */
template <typename... Args>
[[nodiscard]] inline std::optional<std::vector<unsigned char>> TryGetKeyData(Args &&...p_Args) noexcept {
  // Build the key-path string lazily (only materialised on error).
  auto s_BuildKeyPathString{[&]() -> std::string {
    constexpr std::string_view c_Separator_{" -> "};
    std::ostringstream s_KeyPathStream;
    s_KeyPathStream << "Key path: ";

    auto s_BuildKeyPath{[&](auto &&p_Arg) {
      try {
        s_KeyPathStream << key_store_utils::ToJsonKeyStringImpl(std::forward<decltype(p_Arg)>(p_Arg)) << c_Separator_;
      } catch (...) {
        s_KeyPathStream << "<unconvertible>" << c_Separator_;
      }
    }};
    (s_BuildKeyPath(std::forward<Args>(p_Args)), ...);
    std::string s_KeyPathStr{s_KeyPathStream.str()};

    // Strip the trailing separator for cleaner log output.
    if (sizeof...(p_Args) > 0 && s_KeyPathStr.size() >= c_Separator_.size()) {
      s_KeyPathStr.erase(s_KeyPathStr.size() - c_Separator_.size());
    }
    return s_KeyPathStr; }};

  try {
    return GetKeyData(std::forward<Args>(p_Args)...);
  } catch (const std::exception &e) {
    LOG(ERROR) << "TryGetKeyData exception: " << e.what() << " | " << s_BuildKeyPathString();
    return std::nullopt;
  } catch (...) {
    LOG(ERROR) << "TryGetKeyData caught unknown exception | " << s_BuildKeyPathString();
    return std::nullopt;
  }
}

/*
 * @brief Returns the number of keys/elements in the JSON node at the given
          path.
 *
 * Traverses the key store following the supplied path arguments (identical
 * semantics to `GetKeyData`), then returns `nlohmann::json::size()` on the
 * node that was reached. Returns 0 if the key store is uninitialised, the path
 * does not exist, or any other error occurs.
 *
 * Typical uses:
 *   - How many SD key slots are configured?
 *       `CountKeysAt("SAVE_DATA", "CONTENT_KEY")`
 *   - How many sealed-key ENC slots?
 *       `CountKeysAt("SEALED_KEY", "KEY_ENC_KEY")`
 *
 * @tparam Args  Pack of path-argument types (strings, integers, etc.).
 * @param  p_Args  One or more keys describing the path into the JSON tree.
 * @return Number of children of the target node, or 0 on any error.
 */
template <typename... Args>
[[nodiscard]] inline size_t CountKeysAt(Args &&...p_Args) noexcept {
  std::shared_ptr<nlohmann::json> s_KeyStore{std::atomic_load(&key_store::g_KeyStore)};
  if (!s_KeyStore || s_KeyStore->is_null()) {
    return 0;
  }
  const nlohmann::json *s_CurrentNode{s_KeyStore.get()};
  try {
    auto s_Update{[&](auto &&p_Arg) {
      const std::string s_Key{key_store_utils::ToJsonKeyStringImpl(std::forward<decltype(p_Arg)>(p_Arg))};
      s_CurrentNode = &s_CurrentNode->at(s_Key); }};
    (s_Update(std::forward<Args>(p_Args)), ...);
    return s_CurrentNode->size();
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
 * each as a `uint32_t`, and returns them sorted ascending.  Non-integer or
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
 *       `GetKeyVersionsAt("SAVE_DATA", "CONTENT_KEY")`  -> e.g. {1, 4, 5}
 *   - Which sealed-key ENC versions are available?
 *       `GetKeyVersionsAt("SEALED_KEY", "KEY_ENC_KEY")` -> e.g. {1, 2}
 *
 * @tparam Args  Pack of path-argument types (strings, integers, etc.).
 * @param  p_Args  One or more keys describing the path into the JSON tree.
 * @return Sorted vector of available version numbers, or empty on any error.
 */
template <typename... Args>
[[nodiscard]] inline std::vector<uint32_t> GetKeyVersionsAt(Args &&...p_Args) noexcept {
  std::shared_ptr<nlohmann::json> s_KeyStore{std::atomic_load(&key_store::g_KeyStore)};
  if (!s_KeyStore || s_KeyStore->is_null()) {
    return {};
  }
  const nlohmann::json *s_CurrentNode{s_KeyStore.get()};
  try {
    auto s_Update{[&](auto &&p_Arg) {
      const std::string s_Key{key_store_utils::ToJsonKeyStringImpl(std::forward<decltype(p_Arg)>(p_Arg))};
      s_CurrentNode = &s_CurrentNode->at(s_Key); }};
    (s_Update(std::forward<Args>(p_Args)), ...);
    if (!s_CurrentNode->is_object()) {
      return {};
    }
    std::vector<uint32_t> s_Versions;
    for (auto l_It{s_CurrentNode->begin()}; l_It != s_CurrentNode->end(); ++l_It) {
      const std::string &s_KeyStr{l_It.key()};
      uint32_t s_Ver{};
      const auto [s_Ptr, s_Ec]{std::from_chars(s_KeyStr.data(), s_KeyStr.data() + s_KeyStr.size(), s_Ver)};
      if (s_Ec == std::errc{} && s_Ptr == s_KeyStr.data() + s_KeyStr.size()) {
        s_Versions.push_back(s_Ver);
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
