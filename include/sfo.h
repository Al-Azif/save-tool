/*
 * File: sfo.h
 *
 * Summary:
 *     System File Object (SFO / param.sfo) parser and writer.
 *
 * Description:
 *     param.sfo is a key-value metadata file used by every PS4 save to store
 *     the game title, title ID, account ID, and other per-save information.
 *     This module provides a complete read/modify/write cycle for SFO files,
 *     plus special handling for the PUBTOOLINFO key -- a comma-delimited
 *     sub-format embedded inside one of the SFO values.
 *
 * Responsibilities:
 *     - SFO parsing (Read)
 *     - Value accessors (GetKeys, GetValue, etc.)
 *     - PUBTOOLINFO handling (ReadPubtoolData, etc.)
 *     - Mutation operations (AddData, RemoveKey, etc.)
 *     - Serialisation (Write)
 *
 * Notes:
 *     Sort order matters for PS4 compatibility. CompareSfoData defines the
 *     canonical ordering the console expects; Write() sorts entries
 *     accordingly.
 */

#ifndef SFO_H_
#define SFO_H_

#include <cstddef> // offsetof, size_t
#include <cstdint> // uint16_t, uint32_t
#include <string>  // std::string
#include <vector>  // std::vector

namespace sfo {

// ============================================================================
// Magic constant
// ============================================================================

/*
 * @brief The 4-byte SFO file magic (`\x00PSF`).
 */
const char c_SfoMagic_[0x4]{'\x00', '\x50', '\x53', '\x46'}; // Flawfinder: ignore - Fixed-size magic constant, buffer overflow not possible

// ============================================================================
// Structures
// ============================================================================

/*
 * @brief On-disk SFO file header (20 bytes).
 *
 * Sits at byte offset 0 of every param.sfo file. Fields are little-endian.
 */
struct SfoHeader {
  uint32_t magic{};             /**< File magic (`\x00PSF` -> 0x46535000 LE). */
  uint32_t version{};           /**< Format version (typically 0x00000101). */
  uint32_t key_table_offset{};  /**< Byte offset from file start to the key-string table. */
  uint32_t data_table_offset{}; /**< Byte offset from file start to the value-data table. */
  uint32_t num_entries{};       /**< Number of key-value entries. */
};

static_assert(sizeof(SfoHeader) == 0x14);
static_assert(offsetof(SfoHeader, magic) == 0);
static_assert(offsetof(SfoHeader, version) == 4);
static_assert(offsetof(SfoHeader, key_table_offset) == 8);
static_assert(offsetof(SfoHeader, data_table_offset) == 12);
static_assert(offsetof(SfoHeader, num_entries) == 16);

/*
 * @brief Decoded little-endian fields of one 16-byte index record.
 */
struct RawSfoData {
  uint16_t key_offset{};  /**< Offset into the key table for this entry's key name. */
  uint16_t format{};      /**< Value format (0x0004 = binary, 0x0204 = UTF-8, 0x0404 = integer). */
  uint32_t length{};      /**< Actual length of the value data in bytes. */
  uint32_t max_length{};  /**< Maximum allocated length for the value (>= length). */
  uint32_t data_offset{}; /**< Offset into the data table for this entry's value. */
};

static_assert(sizeof(RawSfoData) == 0x10);
static_assert(offsetof(RawSfoData, key_offset) == 0);
static_assert(offsetof(RawSfoData, format) == 2);
static_assert(offsetof(RawSfoData, length) == 4);
static_assert(offsetof(RawSfoData, max_length) == 8);
static_assert(offsetof(RawSfoData, data_offset) == 12);

/*
 * @brief Materialised SFO key-value entry.
 *
 * Offsets describe the source file. Write recomputes them after sorting.
 */
struct SfoData {
  std::string key_name;            /**< Key name (e.g. "TITLE", "TITLE_ID"). */
  uint16_t key_offset{};           /**< Original offset in the key table. */
  uint16_t format{};               /**< Value format code. */
  uint32_t length{};               /**< Actual value length in bytes. */
  uint32_t max_length{};           /**< Allocated value length. */
  uint32_t data_offset{};          /**< Original offset in the data table. */
  std::vector<unsigned char> data; /**< Value data (includes the final NUL for text). */
};

/*
 * @brief A single key=value pair parsed from the `PUBTOOLINFO` SFO value.
 *
 * PUBTOOLINFO is a comma-delimited list of `key=value` pairs stored as a
 * UTF-8 string in the SFO data table. This struct represents one such pair
 * after parsing.
 */
struct SfoPubtoolInfoIndex {
  std::string key_name; /**< PUBTOOLINFO key (e.g. "c_date", "sdk_ver"). */
  std::string value;    /**< PUBTOOLINFO value (always a string). */
};

// Validate a complete SFO without copying payloads. Read clears output on failure.
// Versions 1.00 and 1.01 are accepted. A legacy text length excluding the
// trailing NUL is normalized if the terminator fits inside the reservation.
bool IsSfo(const unsigned char *p_Input, size_t p_InputLen);
bool Read(const unsigned char *p_Input, size_t p_InputLen, std::vector<SfoData> &p_Output);

// Missing keys return zero or an empty value. Text values include the NUL.
std::vector<std::string> GetKeys(const std::vector<SfoData> &p_Data);
uint16_t GetFormat(const std::string &p_Key, const std::vector<SfoData> &p_Data);
uint32_t GetLength(const std::string &p_Key, const std::vector<SfoData> &p_Data);
uint32_t GetMaxLength(const std::string &p_Key, const std::vector<SfoData> &p_Data);
std::vector<unsigned char> GetValue(const std::string &p_Key, const std::vector<SfoData> &p_Data);

// Formats are "special" (binary), "integer" (four little-endian bytes) and "utf-8".
// BuildData adds an omitted text terminator, extending an exact-fit reservation by
// one byte when both lengths excluded the NUL. Invalid input returns an empty key.
SfoData BuildData(const std::string &p_KeyName, const std::string &p_Format, uint32_t p_Length, uint32_t p_MaxLength, const std::vector<unsigned char> &p_Data);

// Return an edited copy. Invalid replacements leave the original entries intact.
std::vector<SfoData> RemoveKey(const std::string &p_RemoveKey, const std::vector<SfoData> &p_Current);
std::vector<SfoData> AddData(const SfoData &p_Add, const std::vector<SfoData> &p_Current);

// Parse comma-separated key=value pairs. Malformed or absent fields return an empty list.
std::vector<SfoPubtoolInfoIndex> ReadPubtoolData(const std::vector<SfoData> &p_Data);
std::vector<std::string> GetPubtoolKeys(const std::vector<SfoPubtoolInfoIndex> &p_Data);
std::string GetPubtoolValue(const std::string &p_Key, const std::vector<SfoPubtoolInfoIndex> &p_Data);
SfoPubtoolInfoIndex BuildPubtoolData(const std::string &p_Key, const std::string &p_Value);
std::vector<SfoData> AddPubtoolData(const SfoPubtoolInfoIndex &p_Add, const std::vector<SfoData> &p_Current);
std::vector<SfoData> RemovePubtoolKey(const std::string &p_RemoveKey, const std::vector<SfoData> &p_Current);

bool CompareSfoData(const SfoData &p_Data1, const SfoData &p_Data2);

// Write version 1.01 in key order. Return false on validation or I/O failure.
// Replace regular files atomically and reject symlinks and nonregular destinations.
bool Write(const std::vector<SfoData> &p_Data, const std::string &p_Path);

} // namespace sfo

#endif // SFO_H_
