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
 *     plus special handling for the PUBTOOLINFO key -- a semicolon-delimited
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

#include <cstddef> // size_t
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
  uint32_t magic;             /**< File magic (`\x00PSF` -> 0x00505346 LE). */
  uint32_t version;           /**< Format version (typically 0x00000101). */
  uint32_t key_table_offset;  /**< Byte offset from file start to the key-string table. */
  uint32_t data_table_offset; /**< Byte offset from file start to the value-data table. */
  uint32_t num_entries;       /**< Number of key-value entries. */
};

/*
 * @brief Raw index-table entry read directly from the SFO file.
 *
 * The on-disk layout exactly matches this struct (all fields are LE 16/32-bit
 * integers with natural alignment), so callers can `reinterpret_cast` a
 * pointer into the input buffer to read entries without any byte swapping on
 * little-endian hosts.
 *
 * This struct is the "raw view" - key names and value data live elsewhere in
 * the file and are resolved in a second pass (see `SfoData`).
 */
struct RawSfoData {
  uint16_t key_offset;  /**< Offset into the key table for this entry's key name. */
  uint16_t format;      /**< Value format (0x0204 = UTF-8 string, 0x0404 = binary). */
  uint32_t length;      /**< Actual length of the value data in bytes. */
  uint32_t max_length;  /**< Maximum allocated length for the value (>= length). */
  uint32_t data_offset; /**< Offset into the data table for this entry's value. */
};

/*
 * @brief Materialised SFO key-value entry.
 *
 * Created by the second parsing pass from a `RawSfoData` entry. Contains the
 * resolved key name (as a std::string) and a copy of the value data. All high-
 * level operations (get / add / remove / write) use this type.
 */
struct SfoData {
  std::string key_name;            /**< Key name (e.g. "TITLE", "TITLE_ID"). */
  uint16_t key_offset;             /**< Original offset in the key table (preserved for round-trip fidelity). */
  uint16_t format;                 /**< Value format code. */
  uint32_t length;                 /**< Actual value length in bytes. */
  uint32_t max_length;             /**< Allocated value length (padded for alignment). */
  uint32_t data_offset;            /**< Original offset in the data table. */
  std::vector<unsigned char> data; /**< Value data (may include trailing NULs for strings). */
};

/*
 * @brief A single key=value pair parsed from the `PUBTOOLINFO` SFO value.
 *
 * PUBTOOLINFO is a semicolon-delimited list of `key,value` pairs stored as a
 * UTF-8 string in the SFO data table. This struct represents one such pair
 * after parsing.
 */
struct SfoPubtoolInfoIndex {
  std::string key_name; /**< PUBTOOLINFO key (e.g. "c_date", "sdk_ver"). */
  std::string value;    /**< PUBTOOLINFO value (always a string). */
};

// ============================================================================
// Validation
// ============================================================================

/*
 * @brief Returns true if @p p_Input begins with the SFO file magic.
 *
 * @param p_Input     Pointer to the candidate data.
 * @param p_InputLen  Data size in bytes.
 * @return true if the first 4 bytes match `c_SfoMagic_`.
 */
bool IsSfo(const unsigned char *p_Input, size_t p_InputLen);

// ============================================================================
// Parsing
// ============================================================================

/*
 * @brief Parses an SFO file from a raw byte buffer.
 *
 * Validates the header, reads the index table, resolves key names and value
 * data, and populates @p p_Output with one `SfoData` per entry.
 *
 * @param p_Input     Pointer to the SFO file data.
 * @param p_InputLen  Size of the SFO data in bytes.
 * @param[out] p_Output  Receives the parsed entries.
 * @return true on success (valid magic, consistent lengths).
 */
bool Read(const unsigned char *p_Input, size_t p_InputLen, std::vector<SfoData> &p_Output);

// ============================================================================
// Accessors
// ============================================================================

/*
 * @brief Returns the list of all key names in @p p_Data.
 */
std::vector<std::string> GetKeys(const std::vector<SfoData> &p_Data);

/*
 * @brief Returns the format code for the entry with key @p p_Key, or 0 if not
          found.
 */
uint16_t GetFormat(const std::string &p_Key, const std::vector<SfoData> &p_Data);

/*
 * @brief Returns the actual data length for the entry with key @p p_Key, or 0
          if not found.
 */
uint32_t GetLength(const std::string &p_Key, const std::vector<SfoData> &p_Data);

/*
 * @brief Returns the max (allocated) data length for the entry with key @p
          p_Key, or 0 if not found.
 */
uint32_t GetMaxLength(const std::string &p_Key, const std::vector<SfoData> &p_Data);

/*
 * @brief Returns the raw value data for the entry with key @p p_Key, or an
          empty vector if not found.
 */
std::vector<unsigned char> GetValue(const std::string &p_Key, const std::vector<SfoData> &p_Data);

// ============================================================================
// PUBTOOLINFO helpers
// ============================================================================

/*
 * @brief Parses the `PUBTOOLINFO` SFO value into individual key=value pairs.
 *
 * If the SFO data does not contain a `PUBTOOLINFO` entry, returns an empty
 * vector.
 */
std::vector<SfoPubtoolInfoIndex> ReadPubtoolData(const std::vector<SfoData> &p_Data);

/*
 * @brief Returns the list of keys present in the PUBTOOLINFO data.
 */
std::vector<std::string> GetPubtoolKeys(const std::vector<SfoPubtoolInfoIndex> &p_Data);

/*
 * @brief Returns the value associated with @p p_Key in the PUBTOOLINFO data,
 *        or an empty string if not found.
 */
std::string GetPubtoolValue(const std::string &p_Key, const std::vector<SfoPubtoolInfoIndex> &p_Data);

// ============================================================================
// Mutation (immutable-collection style)
// ============================================================================

/*
 * @brief Constructs an `SfoData` entry from individual fields.
 *
 * @param p_KeyName    Key name.
 * @param p_Format     Format string (currently unused - format is inferred).
 * @param p_Length     Actual value length.
 * @param p_MaxLength  Max allocated length.
 * @param p_Data       Value data.
 * @return A fully initialised `SfoData` entry.
 */
SfoData BuildData(const std::string &p_KeyName, const std::string &p_Format, uint32_t p_Length, uint32_t p_MaxLength, const std::vector<unsigned char> &p_Data);

/*
 * @brief Constructs an `SfoPubtoolInfoIndex` entry.
 */
SfoPubtoolInfoIndex BuildPubtoolData(const std::string &p_Key, const std::string &p_Value);

/*
 * @brief Returns a new SFO data vector with @p p_Add inserted or replacing the
 *        entry with the same key name.
 */
std::vector<SfoData> AddData(const SfoData &p_Add, const std::vector<SfoData> &p_Current);

/*
 * @brief Returns a new SFO data vector with @p p_Add inserted into (or
 *        replacing the corresponding entry in) the `PUBTOOLINFO` value.
 */
std::vector<SfoData> AddPubtoolData(const SfoPubtoolInfoIndex &p_Add, const std::vector<SfoData> &p_Current);

/*
 * @brief Returns a new SFO data vector with the entry named @p p_RemoveKey
 *        removed.
 */
std::vector<SfoData> RemoveKey(const std::string &p_RemoveKey, const std::vector<SfoData> &p_Current);

/*
 * @brief Returns a new SFO data vector with the `PUBTOOLINFO` sub-key @p
          p_RemoveKey removed.
 */
std::vector<SfoData> RemovePubtoolKey(const std::string &p_RemoveKey, const std::vector<SfoData> &p_Current);

// ============================================================================
// Comparison & serialisation
// ============================================================================

/*
 * @brief Comparison function for sorting SFO entries in the canonical order
          expected by the PS4.
 *
 * Used by `Write()` to ensure the output is byte-for-byte comparable to a
 * console-generated `param.sfo`.
 */
bool CompareSfoData(const SfoData &p_Data1, const SfoData &p_Data2);

/*
 * @brief Serialises the SFO data to a file at @p p_Path.
 *
 * The entries are sorted via `CompareSfoData` before writing so that the
 * output matches the PS4's canonical ordering.
 */
void Write(const std::vector<SfoData> &p_Data, const std::string &p_Path);

} // namespace sfo

#endif // SFO_H_
