// This is an open source non-commercial project. Dear PVS-Studio, please check it.
// PVS-Studio Static Code Analyzer for C, C++, C#, and Java: https://pvs-studio.com

/*
 * File: sfo.cc
 *
 * Summary:
 *     Parser and serialiser for the SFO (param.sfo) format.
 *
 * Description:
 *     Implements reading, modifying, and writing SFO key-value files used to
 *     store metadata for saves and other content. Handles PUBTOOLINFO as a
 *     nested comma-separated sub-format. Sorted output matches the canonical
 *     ordering for binary compatibility.
 *
 * Responsibilities:
 *     - SFO magic validation (IsSfo)
 *     - SFO parsing (Read)
 *     - Value accessors (GetKeys, GetValue, etc.)
 *     - PUBTOOLINFO parsing and mutation
 *     - SFO data mutation (AddData, RemoveKey)
 *     - SFO serialisation (Write)
 *
 * Notes:
 *     Key table is padded to 4-byte alignment. Most functions LOG(ERROR) on
 *     failure rather than throwing. GetValue returns empty vector if key is
 *     not found.
 */

// Self
#include "sfo.h"

// C

// C++
#include <algorithm>     // std::all_of, std::any_of, std::copy, std::copy_if, std::copy_n, std::find_if, std::sort, std::transform
#include <cctype>        // std::isspace
#include <cstdint>       // uint16_t, uint32_t, uint64_t
#include <cstring>       // std::memchr
#include <filesystem>    // std::filesystem::exists, std::filesystem::is_regular_file, std::filesystem::path
#include <fstream>       // std::ifstream, std::ofstream
#include <ios>           // std::ios::binary, std::ios::out, std::ios::trunc
#include <iterator>      // std::back_inserter
#include <string>        // std::string
#include <unordered_set> // std::unordered_set
#include <utility>       // std::move
#include <vector>        // std::vector

// Other libraries
#include <glog/logging.h> // LOG

// This Project's
#include "common.h" // CheckMagic

// Banned
#include "../external/banned/banned.h"

namespace sfo {

// ============================================================================
// Validation
// ============================================================================

/*
 * @brief Validates that a buffer contains a well-formed SFO file.
 *
 * Checks performed (in order):
 *   1. Buffer is large enough for the magic bytes.
 *   2. Magic matches `c_SfoMagic_` ("\\x00PSF").
 *   3. Buffer is large enough for a full SfoHeader.
 *   4. Key-table and data-table offsets are within the buffer.
 *   5. The index entry array does not extend beyond the buffer.
 *   6. For each entry, `max_length >= length`.
 *   7. Expected total file size (data offset + sum of max_lengths) matches the
 *      actual buffer length.
 *
 * @param[in] p_Input    Raw SFO data.
 * @param[in] p_InputLen Length of @p p_Input.
 *
 * @return true if all checks pass.
 */
bool IsSfo(const unsigned char *p_Input, size_t p_InputLen) {
  if (p_InputLen < sizeof(c_SfoMagic_)) {
    LOG(ERROR) << "Invalid size";
    return false;
  }

  if (!CheckMagic(p_Input, c_SfoMagic_, sizeof(c_SfoMagic_))) {
    LOG(ERROR) << "Invalid magic";
    return false;
  }

  if (p_InputLen < sizeof(SfoHeader)) {
    LOG(ERROR) << "Invalid size";
    return false;
  }

  const SfoHeader *s_Header{reinterpret_cast<const SfoHeader *>(p_Input)};
  if (s_Header->key_table_offset > p_InputLen || s_Header->data_table_offset > p_InputLen) {
    LOG(ERROR) << "Header table offsets out of bounds";
    return false;
  }

  // Verify that the full index-entry array fits within the buffer.
  uint64_t s_IndexEnd{sizeof(SfoHeader) + (uint64_t)s_Header->num_entries * sizeof(RawSfoData)};
  if (s_IndexEnd > p_InputLen) {
    LOG(ERROR) << "Index entries extend beyond buffer";
    return false;
  }

  // Compute the expected total file size by summing all max_length values.
  uint64_t s_ExpectedLen{s_Header->data_table_offset};
  const unsigned char *s_Cursor{p_Input + sizeof(SfoHeader)};
  for (uint32_t i{0}; i < s_Header->num_entries; ++i) {
    const RawSfoData *s_Raw{reinterpret_cast<const RawSfoData *>(s_Cursor)};
    if (s_Raw->max_length < s_Raw->length) {
      LOG(ERROR) << "Invalid entry: max_length < length";
      return false;
    }
    s_ExpectedLen += s_Raw->max_length;
    s_Cursor += sizeof(RawSfoData);
  }

  if (p_InputLen != s_ExpectedLen) {
    LOG(ERROR) << "File size (" << p_InputLen << ") does not match expected (" << s_ExpectedLen << ")";
    return false;
  }

  return true;
}

// ============================================================================
// Reading / parsing
// ============================================================================

/*
 * @brief Parses an SFO buffer into a vector of SfoData entries.
 *
 * Each entry contains the resolved key name (NUL-terminated string from the
 * key table) and the raw value bytes (from the data table, truncated to
 * `length` - padding bytes are not included).
 *
 * @param[in]  p_Input    Raw SFO data.
 * @param[in]  p_InputLen Length of @p p_Input.
 * @param[out] p_Output   Parsed entries (cleared first).
 *
 * @return true on success.
 */
bool Read(const unsigned char *p_Input, size_t p_InputLen, std::vector<SfoData> &p_Output) {
  bool s_ArgError{false};

  if (p_Input == nullptr) {
    LOG(ERROR) << "Input data is NULL";
    s_ArgError = true;
  }
  if (p_InputLen == 0) {
    LOG(ERROR) << "Input length is zero";
    s_ArgError = true;
  }
  if (p_InputLen < sizeof(SfoHeader)) {
    LOG(ERROR) << "Input length is too small for header";
    s_ArgError = true;
  }

  std::vector<SfoData>().swap(p_Output);

  if (s_ArgError) {
    return false;
  }

  if (!IsSfo(p_Input, p_InputLen)) {
    LOG(ERROR) << "File is not a valid SFO!";
    return false;
  }

  const SfoHeader *s_Header{reinterpret_cast<const SfoHeader *>(p_Input)};

  const unsigned char *s_Base{p_Input};
  const unsigned char *s_Cursor{s_Base + sizeof(SfoHeader)};
  size_t s_Remaining{p_InputLen - sizeof(SfoHeader)};

  // --- Pass 1: Collect raw index entries ------------------------------------
  std::vector<RawSfoData> s_RawEntries;
  s_RawEntries.reserve(s_Header->num_entries);

  // Reserve output vector as well to avoid repeated reallocations
  p_Output.reserve(s_Header->num_entries);

  for (size_t i{0}; i < s_Header->num_entries; ++i) {
    if (s_Remaining < sizeof(RawSfoData)) {
      LOG(ERROR) << "Unexpected end of buffer while reading entry index";
      return false;
    }

    const RawSfoData *s_RawPtr{reinterpret_cast<const RawSfoData *>(s_Cursor)};
    s_RawEntries.push_back(*s_RawPtr);

    s_Cursor += sizeof(RawSfoData);
    s_Remaining -= sizeof(RawSfoData);
  }

  // Sanity check: max_length must be >= length for every entry.
  if (std::any_of(s_RawEntries.begin(), s_RawEntries.end(), [](const RawSfoData &raw) { return raw.max_length < raw.length; })) {
    LOG(ERROR) << "Entry max_length smaller than length";
    return false;
  }

  // --- Pass 2: Resolve key names and copy value data ------------------------
  for (const sfo::RawSfoData &l_Raw : s_RawEntries) {
    SfoData s_Entry;
    s_Entry.key_offset = l_Raw.key_offset;
    s_Entry.format = l_Raw.format;
    s_Entry.length = l_Raw.length;
    s_Entry.max_length = l_Raw.max_length;
    s_Entry.data_offset = l_Raw.data_offset;

    // Resolve key name from the key table.
    uint32_t s_KeyPos{s_Header->key_table_offset + s_Entry.key_offset};
    if (s_KeyPos >= p_InputLen) {
      LOG(ERROR) << "Key offset out of bounds";
      return false;
    }
    const unsigned char *s_StrStart{s_Base + s_KeyPos};
    const unsigned char *s_StrEnd{reinterpret_cast<const unsigned char *>(memchr(s_StrStart, '\0', p_InputLen - s_KeyPos))};
    if (!s_StrEnd) {
      LOG(ERROR) << "Key name not terminated";
      return false;
    }
    s_Entry.key_name.assign(reinterpret_cast<const char *>(s_StrStart), s_StrEnd - s_StrStart);

    // Copy value data (only `length` bytes, not the full `max_length`).
    uint32_t s_DataPos{s_Header->data_table_offset + s_Entry.data_offset};
    if (s_DataPos + s_Entry.length > p_InputLen) {
      LOG(ERROR) << "Data offset/length out of bounds";
      return false;
    }
    s_Entry.data.assign(s_Base + s_DataPos, s_Base + s_DataPos + s_Entry.length);

    p_Output.push_back(std::move(s_Entry));
  }

  return true;
}

// ============================================================================
// Key / value accessors
// ============================================================================

// Helper that finds a top-level entry by name.
static std::vector<SfoData>::const_iterator FindEntry(const std::vector<SfoData> &p_Data, const std::string &p_Key) {
  return std::find_if(p_Data.begin(), p_Data.end(), [&](const SfoData &p_Entry) { return p_Entry.key_name == p_Key; });
}

// @brief Returns the list of key names from parsed SFO data.
std::vector<std::string> GetKeys(const std::vector<SfoData> &p_Data) {
  std::vector<std::string> s_Keys;
  s_Keys.reserve(p_Data.size());
  std::transform(p_Data.begin(), p_Data.end(), std::back_inserter(s_Keys), [](const SfoData &p_Entry) { return p_Entry.key_name; });

  return s_Keys;
}

/*
 * @brief Returns the format tag for a key (0x0004, 0x0204, or 0x0404).
 *
 * @return The format tag, or 0 if the key is not found.
 */
uint16_t GetFormat(const std::string &p_Key, const std::vector<SfoData> &p_Data) {
  std::vector<sfo::SfoData>::const_iterator s_Iterator{FindEntry(p_Data, p_Key)};
  if (s_Iterator != p_Data.end()) {
    return s_Iterator->format;
  }
  LOG(ERROR) << "Could not find key";

  return 0;
}

/*
 * @brief Returns the actual data length for a key.
 *
 * @return The length, or 0 if the key is not found.
 */
uint32_t GetLength(const std::string &p_Key, const std::vector<SfoData> &p_Data) {
  std::vector<sfo::SfoData>::const_iterator s_Iterator{FindEntry(p_Data, p_Key)};
  if (s_Iterator != p_Data.end()) {
    return s_Iterator->length;
  }
  LOG(ERROR) << "Could not find key";

  return 0;
}

/*
 * @brief Returns the maximum (padded) data length for a key.
 *
 * @return The max_length, or 0 if the key is not found.
 */
uint32_t GetMaxLength(const std::string &p_Key, const std::vector<SfoData> &p_Data) {
  std::vector<sfo::SfoData>::const_iterator s_Iterator{FindEntry(p_Data, p_Key)};
  if (s_Iterator != p_Data.end()) {
    return s_Iterator->max_length;
  }
  LOG(ERROR) << "Could not find key";

  return 0;
}

/*
 * @brief Returns the raw value bytes for a key.
 *
 * @return Byte vector of length `entry.length`, or empty if the key is not
 *         found.
 */
std::vector<unsigned char> GetValue(const std::string &p_Key, const std::vector<SfoData> &p_Data) {
  std::vector<sfo::SfoData>::const_iterator s_Iterator{FindEntry(p_Data, p_Key)};
  if (s_Iterator != p_Data.end()) {
    // Copy only the valid range of data bytes.
    return std::vector<unsigned char>(s_Iterator->data.begin(), s_Iterator->data.begin() + s_Iterator->length);
  }
  LOG(ERROR) << "Could not find key";

  return {};
}

// ============================================================================
// PUBTOOLINFO sub-key helpers
// ============================================================================

/*
 * @brief Parses the PUBTOOLINFO SFO entry into individual key=value pairs.
 *
 * PUBTOOLINFO is stored as a single comma-separated UTF-8 string with entries
 * like `c_date=2023-01-01,sdk_ver=09508001`. This function splits the string
 * and returns a vector of SfoPubtoolInfoIndex.
 *
 * @return Empty vector if PUBTOOLINFO is not present.
 */
std::vector<SfoPubtoolInfoIndex> ReadPubtoolData(const std::vector<SfoData> &p_Data) {
  std::vector<SfoPubtoolInfoIndex> s_PubtoolData;
  std::vector<sfo::SfoData>::const_iterator s_Iterator{FindEntry(p_Data, "PUBTOOLINFO")};
  if (s_Iterator == p_Data.end()) {
    return s_PubtoolData;
  }

  std::vector<unsigned char> s_Buffer{GetValue("PUBTOOLINFO", p_Data)};
  std::string s_Str(s_Buffer.begin(), s_Buffer.end());

  size_t l_Start{0};
  while (l_Start < s_Str.size()) {
    size_t s_Comma{s_Str.find(',', l_Start)};
    size_t s_Len{(s_Comma == std::string::npos) ? s_Str.size() - l_Start : s_Comma - l_Start};
    std::string s_Pair{s_Str.substr(l_Start, s_Len)};
    size_t s_Equals{s_Pair.find('=')};

    if (s_Equals != std::string::npos) {
      SfoPubtoolInfoIndex s_Temp;
      s_Temp.key_name = s_Pair.substr(0, s_Equals);
      s_Temp.value = s_Pair.substr(s_Equals + 1);
      s_PubtoolData.push_back(s_Temp);
    }

    if (s_Comma == std::string::npos) {
      break;
    }
    l_Start = s_Comma + 1;
  }

  return s_PubtoolData;
}

// @brief Returns the list of sub-key names within PUBTOOLINFO.
std::vector<std::string> GetPubtoolKeys(const std::vector<SfoPubtoolInfoIndex> &p_Data) {
  std::vector<std::string> s_Keys;
  s_Keys.reserve(p_Data.size());
  std::transform(p_Data.begin(), p_Data.end(), std::back_inserter(s_Keys), [](const SfoPubtoolInfoIndex &p_Entry) { return p_Entry.key_name; });

  return s_Keys;
}

/*
 * @brief Returns the value for a PUBTOOLINFO sub-key.
 *
 * @return The value string, or empty if the sub-key is not found.
 */
std::string GetPubtoolValue(const std::string &p_Key, const std::vector<SfoPubtoolInfoIndex> &p_Data) {
  std::vector<sfo::SfoPubtoolInfoIndex>::const_iterator s_Iterator{std::find_if(p_Data.begin(), p_Data.end(), [&](const SfoPubtoolInfoIndex &p_Entry) { return p_Entry.key_name == p_Key; })};
  if (s_Iterator != p_Data.end()) {
    return s_Iterator->value;
  }
  LOG(ERROR) << "Could not find key";

  return {};
}

// ============================================================================
// Entry construction helpers
// ============================================================================

/*
 * @brief Constructs an SfoData entry from individual fields.
 *
 * @param p_KeyName   SFO key name (e.g. "TITLE_ID").
 * @param p_Format    Format string: "special", "utf-8", or "integer".
 * @param p_Length    Actual data length.
 * @param p_MaxLength Maximum (padded) length.
 * @param p_Data      Raw value bytes.
 *
 * @note key_offset and data_offset are set to 0; they are recomputed during
 *       Write().
 */
SfoData BuildData(const std::string &p_KeyName, const std::string &p_Format, uint32_t p_Length, uint32_t p_MaxLength, const std::vector<unsigned char> &p_Data) {
  SfoData s_NewData;
  s_NewData.key_name = p_KeyName;
  s_NewData.key_offset = 0;
  s_NewData.data_offset = 0;
  if (p_Format == "special") {
    s_NewData.format = 0x0004;
  } else if (p_Format == "utf-8") {
    s_NewData.format = 0x0204;
  } else if (p_Format == "integer") {
    s_NewData.format = 0x0404;
  } else {
    LOG(ERROR) << "Unknown SFO format type!";
  }
  if (p_Length > p_MaxLength) {
    LOG(ERROR) << "Input `length` of SFO entry must be <= input `max_length`!";
  }
  s_NewData.length = p_Length;
  s_NewData.max_length = p_MaxLength;
  if (p_Data.size() > p_Length) {
    LOG(ERROR) << "Input SFO data is larger than the `length`";
  }
  s_NewData.data = p_Data;

  return s_NewData;
}

// @brief Constructs a PUBTOOLINFO sub-key entry.
SfoPubtoolInfoIndex BuildPubtoolData(const std::string &p_Key, const std::string &p_Value) {
  SfoPubtoolInfoIndex s_NewData;
  s_NewData.key_name = p_Key;
  s_NewData.value = p_Value;

  return s_NewData;
}

// ============================================================================
// Add / remove operations
// ============================================================================

/*
 * @brief Adds (or replaces) a top-level SFO entry.
 *
 * If an entry with the same key name already exists, it is removed first. The
 * new entry is appended at the end; ordering is restored during Write().
 *
 * @return A new vector containing the updated entries.
 */
std::vector<SfoData> AddData(const SfoData &p_Add, const std::vector<SfoData> &p_Current) {
  if (p_Add.format != 0x0004 && p_Add.format != 0x0204 && p_Add.format != 0x0404) {
    LOG(ERROR) << "Unknown SFO format type!";
  }
  if (p_Add.length > p_Add.max_length) {
    LOG(ERROR) << "Input `length` of SFO entry must be <= input `max_length`!";
  }
  if (p_Add.data.size() > p_Add.length) {
    LOG(ERROR) << "Input SFO data is larger than the `length`";
  }
  std::vector<SfoData> s_NewData{RemoveKey(p_Add.key_name, p_Current)};
  s_NewData.push_back(p_Add);

  return s_NewData;
}

/*
 * @brief Adds or replaces a PUBTOOLINFO sub-key.
 *
 * Re-serialises the entire PUBTOOLINFO CSV string:
 *   1. Removes any existing sub-key with the same name.
 *   2. Adds the new sub-key.
 *   3. Rebuilds the CSV and writes it back as a "PUBTOOLINFO" SFO entry.
 *
 * @return A new vector containing the updated SFO entries.
 */
std::vector<SfoData> AddPubtoolData(const SfoPubtoolInfoIndex &p_Add, const std::vector<SfoData> &p_Current) {
  // Remove any existing entry with the same sub-key, then parse whatever
  // PUBTOOLINFO remains.
  std::vector<SfoData> s_NewData{RemovePubtoolKey(p_Add.key_name, p_Current)};
  std::vector<SfoPubtoolInfoIndex> s_PubtoolData{ReadPubtoolData(s_NewData)};

  // Insert the new/updated sub-key.
  s_PubtoolData.push_back(p_Add);

  // Rebuild the PUBTOOLINFO CSV string.
  std::vector<unsigned char> s_NewValue;
  for (const sfo::SfoPubtoolInfoIndex &l_Entry : s_PubtoolData) {
    std::copy(l_Entry.key_name.begin(), l_Entry.key_name.end(), std::back_inserter(s_NewValue));
    s_NewValue.push_back('=');
    std::copy(l_Entry.value.begin(), l_Entry.value.end(), std::back_inserter(s_NewValue));
    s_NewValue.push_back(',');
  }
  // Remove trailing comma.
  if (!s_NewValue.empty()) {
    s_NewValue.pop_back();
  }
  if (s_NewValue.size() > 0x200) {
    LOG(ERROR) << "New PUBTOOLINFO key is too large (> 0x200)!";
  }
  SfoData s_NewEntry{BuildData("PUBTOOLINFO", "utf-8", s_NewValue.size(), 0x200, s_NewValue)};
  s_NewData = AddData(s_NewEntry, s_NewData);

  return s_NewData;
}

/*
 * @brief Removes a top-level SFO key.
 *
 * @return A new vector with the specified key omitted.
 */
std::vector<SfoData> RemoveKey(const std::string &p_RemoveKey, const std::vector<SfoData> &p_Current) {
  std::vector<SfoData> s_NewData;
  std::copy_if(p_Current.begin(), p_Current.end(), std::back_inserter(s_NewData), [&](const SfoData &p_Entry) { return p_Entry.key_name != p_RemoveKey; });
  return s_NewData;
}

/*
 * @brief Removes a PUBTOOLINFO sub-key.
 *
 * Parses the PUBTOOLINFO CSV, removes the specified sub-key, rebuilds the CSV,
 * and re-inserts the PUBTOOLINFO SFO entry.
 *
 * @return A new vector with the PUBTOOLINFO entry updated.
 */
std::vector<SfoData> RemovePubtoolKey(const std::string &p_RemoveKey, const std::vector<SfoData> &p_Current) {
  if (FindEntry(p_Current, "PUBTOOLINFO") == p_Current.end()) {
    return p_Current;
  }
  std::vector<SfoPubtoolInfoIndex> s_PubtoolData{ReadPubtoolData(p_Current)};
  std::vector<SfoPubtoolInfoIndex> s_NewPubtoolData;
  std::copy_if(s_PubtoolData.begin(), s_PubtoolData.end(), std::back_inserter(s_NewPubtoolData), [&](const SfoPubtoolInfoIndex &p_Idx) { return p_Idx.key_name != p_RemoveKey; });

  // Rebuild the CSV.
  std::vector<unsigned char> s_NewValue;
  for (const sfo::SfoPubtoolInfoIndex &l_Entry : s_NewPubtoolData) {
    std::copy(l_Entry.key_name.begin(), l_Entry.key_name.end(), std::back_inserter(s_NewValue));
    s_NewValue.push_back('=');
    std::copy(l_Entry.value.begin(), l_Entry.value.end(), std::back_inserter(s_NewValue));
    s_NewValue.push_back(',');
  }
  if (!s_NewValue.empty()) {
    s_NewValue.pop_back();
  }

  // If removing the last sub-key, drop the entire PUBTOOLINFO entry rather
  // than leaving an empty placeholder.
  if (s_NewValue.empty()) {
    return RemoveKey("PUBTOOLINFO", p_Current);
  }

  if (s_NewValue.size() > 0x200) {
    LOG(ERROR) << "New PUBTOOLINFO key is too large (> 0x200)!";
  }
  SfoData s_NewEntry{BuildData("PUBTOOLINFO", "utf-8", s_NewValue.size(), 0x200, s_NewValue)};
  std::vector<SfoData> new_data{AddData(s_NewEntry, p_Current)};

  return new_data;
}

// ============================================================================
// Writing / serialisation
// ============================================================================

/*
 * @brief Comparator for sorting SFO entries by key name.
 *
 * Used by Write() to produce alphabetically-ordered output consistent with the
 * PS4 firmware's ordering.
 */
bool CompareSfoData(const SfoData &p_Data1, const SfoData &p_Data2) {
  return (p_Data1.key_name.compare(p_Data2.key_name) < 0);
}

/*
 * @brief Serialises a set of SfoData entries to an SFO file on disk.
 *
 * Steps:
 *   1. Validate all entries (format, length, data size, no duplicate keys).
 *   2. Sort entries by key name (case-sensitive lexicographic).
 *   3. Compute key and data table offsets.
 *   4. Build the header with correct table offsets and entry count.
 *   5. Write header -> index entries -> key table (4-byte aligned) -> data
 *      table.
 *
 * @param[in] p_Data Vector of SFO entries to write.
 * @param[in] p_Path Output file path.
 *
 * @note Overwrites the file if it already exists.
 */
void Write(const std::vector<SfoData> &p_Data, const std::string &p_Path) {
  if (p_Path.empty() || std::all_of(p_Path.begin(), p_Path.end(), [](char c) { return std::isspace(c); })) {
    LOG(ERROR) << "Empty path argument!";
    return;
  }

  std::filesystem::path s_OutputPath(p_Path);
  if (std::filesystem::exists(s_OutputPath) && !std::filesystem::is_regular_file(s_OutputPath)) {
    LOG(ERROR) << "Output path exists, but is not a file!";
    return;
  }

  std::ofstream s_OutputFile(s_OutputPath, std::ios::out | std::ios::trunc | std::ios::binary);
  if (!s_OutputFile || !s_OutputFile.good()) {
    s_OutputFile.close();
    LOG(ERROR) << ("Cannot open output file: " + p_Path);
    return;
  }

  // --- Validate: no duplicate key names -------------------------------------
  {
    // Use a hash set to detect duplicates in O(n) time rather than quadratic
    // nested loops. Sorting later already orders entries, but a pre-check
    // prevents confusing logs when upstream data is invalid.
    std::unordered_set<std::string> s_Seen;
    for (const sfo::SfoData &l_Entry : p_Data) {
      if (!s_Seen.insert(l_Entry.key_name).second) {
        LOG(ERROR) << "Duplicate key name found in SFO!";
      }
    }
  }

  // --- Validate and copy entries, clearing stale offsets --------------------
  std::vector<SfoData> s_NewData;
  s_NewData.reserve(p_Data.size());
  for (const sfo::SfoData &l_Entry : p_Data) {
    if (l_Entry.format != 0x0004 && l_Entry.format != 0x0204 && l_Entry.format != 0x0404) {
      s_OutputFile.close();
      LOG(ERROR) << "Unknown SFO format type!";
      return;
    }
    if (l_Entry.length > l_Entry.max_length) {
      s_OutputFile.close();
      LOG(ERROR) << "Input `length` of SFO entry must be <= input `max_length`!";
      return;
    }
    if (l_Entry.data.size() > l_Entry.length) {
      s_OutputFile.close();
      LOG(ERROR) << "Input SFO data is larger than the `length";
      return;
    }
    // Copy and clear offsets - they will be recomputed below.
    sfo::SfoData l_Copy{l_Entry};
    l_Copy.key_offset = 0;
    l_Copy.data_offset = 0;
    s_NewData.push_back(std::move(l_Copy));
  }

  // --- Sort entries by key name (matches PS4 firmware ordering) -------------
  std::sort(s_NewData.begin(), s_NewData.end(), CompareSfoData);

  // --- Compute key_offset and data_offset for each entry --------------------
  uint32_t s_TotalKeyOffset{0};
  uint32_t s_TotalDataOffset{0};

  for (sfo::SfoData &l_Entry : s_NewData) {
    if (s_TotalKeyOffset > UINT16_MAX) {
      LOG(ERROR) << "Key table offset overflow (too many/large keys)";
    }
    l_Entry.key_offset = static_cast<uint16_t>(s_TotalKeyOffset);
    // +1 for the NULL terminator.
    s_TotalKeyOffset += static_cast<uint32_t>(l_Entry.key_name.size()) + 1;

    l_Entry.data_offset = s_TotalDataOffset;
    if (s_TotalDataOffset > UINT32_MAX - l_Entry.max_length) {
      LOG(ERROR) << "Data table offset overflow (too many/large entries)";
    }
    s_TotalDataOffset += l_Entry.max_length;
  }

  // Pad key table length to a 4-byte boundary.
  while (s_TotalKeyOffset % 0x4 != 0) {
    s_TotalKeyOffset++;
  }

  // --- Build the SFO header -------------------------------------------------
  SfoHeader s_Header;
  static_assert(sizeof(s_Header.magic) == sizeof(c_SfoMagic_), "magic size mismatch");
  std::copy_n(c_SfoMagic_, sizeof(s_Header.magic), reinterpret_cast<char *>(&s_Header.magic));
  s_Header.version = 0x00000101;

  uint64_t s_KeyTableOffU{static_cast<uint64_t>(s_NewData.size()) * 0x10 + sizeof(s_Header)};
  if (s_KeyTableOffU > UINT32_MAX) {
    LOG(ERROR) << "Header key_table_offset overflow";
  }
  s_Header.key_table_offset = static_cast<uint32_t>(s_KeyTableOffU);

  uint64_t s_DataTableOffU{static_cast<uint64_t>(s_Header.key_table_offset) + s_TotalKeyOffset};
  if (s_DataTableOffU > UINT32_MAX) {
    LOG(ERROR) << "Header data_table_offset overflow";
  }
  s_Header.data_table_offset = static_cast<uint32_t>(s_DataTableOffU);

  s_Header.num_entries = s_NewData.size();

  // --- Serialise directly to the output file, avoiding any temporary
  // buffers. Layout:
  //   header | index entries | key table | data table

  // Header.
  s_OutputFile.write(reinterpret_cast<const char *>(&s_Header), sizeof(s_Header));
  if (!s_OutputFile) {
    LOG(ERROR) << "I/O error writing header";
    s_OutputFile.close();
    return;
  }

  // Index entries (one RawSfoData per SFO key).
  for (const sfo::SfoData &l_Entry : s_NewData) {
    s_OutputFile.write(reinterpret_cast<const char *>(&l_Entry.key_offset), sizeof(l_Entry.key_offset));
    s_OutputFile.write(reinterpret_cast<const char *>(&l_Entry.format), sizeof(l_Entry.format));
    s_OutputFile.write(reinterpret_cast<const char *>(&l_Entry.length), sizeof(l_Entry.length));
    s_OutputFile.write(reinterpret_cast<const char *>(&l_Entry.max_length), sizeof(l_Entry.max_length));
    s_OutputFile.write(reinterpret_cast<const char *>(&l_Entry.data_offset), sizeof(l_Entry.data_offset));
  }
  if (!s_OutputFile) {
    LOG(ERROR) << "I/O error writing index entries";
    s_OutputFile.close();
    return;
  }

  // Key table: write each NUL-terminated key string, then pad to 4-byte
  // alignment. We keep track of how many key bytes we've written so we can pad
  // the remainder (s_TotalKeyOffset includes the padding).
  size_t s_KeyBytesWritten{0};
  std::string p_PadBuffer;
  for (const sfo::SfoData &l_Entry : s_NewData) {
    if (!l_Entry.key_name.empty()) {
      s_OutputFile.write(l_Entry.key_name.data(), l_Entry.key_name.size());
    }
    char s_Zero{'\0'};
    s_OutputFile.write(&s_Zero, 1);
    s_KeyBytesWritten += l_Entry.key_name.size() + 1;
  }
  if (s_KeyBytesWritten < s_TotalKeyOffset) {
    size_t s_Pad{static_cast<size_t>(s_TotalKeyOffset) - s_KeyBytesWritten};
    p_PadBuffer.assign(s_Pad, '\0');
    s_OutputFile.write(p_PadBuffer.data(), p_PadBuffer.size());
  }
  if (!s_OutputFile) {
    LOG(ERROR) << "I/O error writing key table";
    s_OutputFile.close();
    return;
  }

  // Data table: for each entry write its data bytes then pad to max_length.
  for (const sfo::SfoData &l_Entry : s_NewData) {
    if (!l_Entry.data.empty()) {
      s_OutputFile.write(reinterpret_cast<const char *>(l_Entry.data.data()), l_Entry.length);
    }
    size_t s_Padding{static_cast<size_t>(l_Entry.max_length) - static_cast<size_t>(l_Entry.length)};
    if (s_Padding) {
      p_PadBuffer.assign(s_Padding, '\0');
      s_OutputFile.write(p_PadBuffer.data(), p_PadBuffer.size());
    }
  }
  if (!s_OutputFile) {
    LOG(ERROR) << "I/O error writing data table";
    s_OutputFile.close();
    return;
  }

  s_OutputFile.close();
}

} // namespace sfo
