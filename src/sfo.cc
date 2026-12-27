// Self
#include "sfo.h"

// C
#include <stdio.h>     // fdopen, fileno, fseeko
#include <stdlib.h>    // mkstemp
#include <sys/stat.h>  // fchmod, lstat, S_ISREG, stat
#include <sys/types.h> // off_t
#include <unistd.h>    // close, ftruncate

// C++
#include <algorithm>     // std::all_of, std::copy_if, std::find_if, std::max, std::sort, std::transform
#include <cctype>        // std::isspace
#include <cerrno>        // ENOENT, errno
#include <cstddef>       // offsetof, size_t
#include <cstdint>       // UINT16_MAX, uint16_t, UINT32_MAX, uint32_t, uint64_t
#include <cstdio>        // EOF, SEEK_SET, std::fclose, std::fflush, std::FILE, std::fputc, std::fwrite, std::remove, std::rename
#include <cstring>       // std::memchr
#include <filesystem>    // std::filesystem::path
#include <iterator>      // std::back_inserter, std::prev
#include <map>           // std::map
#include <string>        // std::string, std::string::npos
#include <string_view>   // std::string_view, std::string_view::npos
#include <unordered_set> // std::unordered_set
#include <utility>       // std::move
#include <vector>        // std::vector

// Other libraries
#include <glog/logging.h> // LOG, PLOG

// This Project's
#include "common.h" // CheckDirectoryPath, CheckMagic

// Banned
#include "../external/banned/banned.h"

namespace sfo {
namespace {

constexpr size_t c_HeaderSize_{sizeof(SfoHeader)};
constexpr size_t c_IndexSize_{sizeof(RawSfoData)};
constexpr uint16_t c_Binary_{0x0004};
constexpr uint16_t c_Text_{0x0204};
constexpr uint16_t c_Integer_{0x0404};
constexpr uint32_t c_LegacyVersion_{0x0100};
constexpr uint32_t c_Version_{0x0101};
constexpr uint32_t c_PubtoolCapacity_{0x200};
// Each distinct nonempty key takes at least two bytes, including its terminator.
constexpr size_t c_MaxEntries_{UINT16_MAX / 2 + 1};

uint16_t Read16(const unsigned char *p_Bytes) {
  return static_cast<uint16_t>(p_Bytes[0] | (p_Bytes[1] << 8));
}

uint32_t Read32(const unsigned char *p_Bytes) {
  return Read16(p_Bytes) | (static_cast<uint32_t>(Read16(p_Bytes + 2)) << 16);
}

bool ValidText(const unsigned char *p_Data, size_t p_Size) {
  // Restrict the first continuation byte to exclude overlong encodings, surrogate code points and values beyond U+10FFFF.
  for (size_t i{0}; i < p_Size;) {
    const unsigned char s_Lead{p_Data[i++]};
    if (s_Lead == 0) {
      return false;
    }
    if (s_Lead < 0x80) {
      continue;
    }
    if (s_Lead < 0xC2 || s_Lead > 0xF4) {
      return false;
    }
    const size_t s_Count{s_Lead < 0xE0 ? 1U : s_Lead < 0xF0 ? 2U : 3U};
    if (s_Count > p_Size - i || (s_Lead == 0xE0 && p_Data[i] < 0xA0) || (s_Lead == 0xED && p_Data[i] >= 0xA0) || (s_Lead == 0xF0 && p_Data[i] < 0x90) || (s_Lead == 0xF4 && p_Data[i] >= 0x90)) {
      return false;
    }
    for (size_t j{0}; j < s_Count; ++j) {
      if ((p_Data[i++] & 0xC0) != 0x80) {
        return false;
      }
    }
  }
  return true;
}

bool ValidValue(uint16_t p_Format, uint32_t p_Length, uint32_t p_Capacity, const unsigned char *p_Value) {
  if (p_Length > p_Capacity) {
    return false;
  }
  switch (p_Format) {
  case c_Binary_:
    return true;
  case c_Integer_:
    return p_Length == 4 && p_Capacity == 4;
  case c_Text_:
    return p_Length != 0 && p_Value[p_Length - 1] == 0 && ValidText(p_Value, p_Length - 1);
  default:
    return false;
  }
}

bool ValidEntry(const SfoData &p_Entry) {
  return !p_Entry.key_name.empty() && p_Entry.key_name.find('\0') == std::string::npos && p_Entry.data.size() == p_Entry.length && ValidValue(p_Entry.format, p_Entry.length, p_Entry.max_length, p_Entry.data.data());
}

bool Parse(const unsigned char *p_Input, size_t p_Size, std::vector<SfoData> *p_Output) {
  if (!p_Input || p_Size < c_HeaderSize_ || !CheckMagic(p_Input, c_SfoMagic_, sizeof(c_SfoMagic_))) {
    return false;
  }
  const uint32_t s_Version{Read32(p_Input + offsetof(SfoHeader, version))};
  const size_t s_Keys{Read32(p_Input + offsetof(SfoHeader, key_table_offset))};
  const size_t s_Data{Read32(p_Input + offsetof(SfoHeader, data_table_offset))};
  const size_t s_Count{Read32(p_Input + offsetof(SfoHeader, num_entries))};
  if ((s_Version != c_LegacyVersion_ && s_Version != c_Version_) || s_Count > c_MaxEntries_ || s_Keys < c_HeaderSize_ + s_Count * c_IndexSize_ || s_Data < s_Keys || s_Data > p_Size) {
    return false;
  }

  std::unordered_set<std::string_view> s_Names;
  std::map<size_t, size_t> s_Ranges;
  size_t s_End{s_Data};
  if (p_Output) {
    p_Output->reserve(s_Count);
  }
  for (size_t i{0}; i < s_Count; ++i) {
    const auto *s_Index{p_Input + c_HeaderSize_ + i * c_IndexSize_};
    const uint16_t s_KeyOffset{Read16(s_Index)};
    const uint16_t s_Format{Read16(s_Index + offsetof(RawSfoData, format))};
    uint32_t s_Length{Read32(s_Index + offsetof(RawSfoData, length))};
    const uint32_t s_Capacity{Read32(s_Index + offsetof(RawSfoData, max_length))};
    const uint32_t s_Offset{Read32(s_Index + offsetof(RawSfoData, data_offset))};
    if (s_KeyOffset >= s_Data - s_Keys || s_Offset > p_Size - s_Data || s_Length > s_Capacity) {
      return false;
    }
    const auto *s_Key{reinterpret_cast<const char *>(p_Input + s_Keys + s_KeyOffset)};
    if (*s_Key == '\0' || (s_KeyOffset && s_Key[-1] != '\0')) {
      return false;
    }
    const auto *s_Nul{static_cast<const char *>(std::memchr(s_Key, 0, s_Data - s_Keys - s_KeyOffset))};
    if (!s_Nul || !s_Names.emplace(s_Key, static_cast<size_t>(s_Nul - s_Key)).second) {
      return false;
    }

    // Reservations can appear out of index order. Check both neighbors before touching the payload, including the unused part of each reservation.
    const size_t s_Start{s_Data + s_Offset};
    if (s_Start % 4 != 0 || s_Capacity > p_Size - s_Start) {
      return false;
    }
    if (s_Capacity) {
      const auto s_Next{s_Ranges.lower_bound(s_Start)};
      if ((s_Next != s_Ranges.end() && s_Next->first < s_Start + s_Capacity) || (s_Next != s_Ranges.begin() && std::prev(s_Next)->second > s_Start)) {
        return false;
      }
      s_Ranges.emplace_hint(s_Next, s_Start, s_Start + s_Capacity);
    }
    s_End = std::max(s_End, s_Start + s_Capacity);
    const auto *s_Value{p_Input + s_Start};
    // Older save-tool files counted only the text bytes. Accept a terminator directly after them only when it belongs to this reservation.
    if (s_Format == c_Text_ && s_Length < s_Capacity && (!s_Length || s_Value[s_Length - 1] != 0) && s_Value[s_Length] == 0) {
      ++s_Length;
    }
    if (!ValidValue(s_Format, s_Length, s_Capacity, s_Value)) {
      return false;
    }
    if (p_Output) {
      p_Output->push_back({std::string(s_Key, s_Nul), s_KeyOffset, s_Format, s_Length, s_Capacity, s_Offset, {s_Value, s_Value + s_Length}});
    }
  }
  return s_End == p_Size;
}

template <typename Entry>
auto FindEntry(const std::vector<Entry> &p_Data, const std::string &p_Key) {
  return std::find_if(p_Data.begin(), p_Data.end(), [&](const Entry &p_Entry) { return p_Entry.key_name == p_Key; });
}

template <typename Entry>
std::vector<std::string> Keys(const std::vector<Entry> &p_Data) {
  std::vector<std::string> s_Keys;
  s_Keys.reserve(p_Data.size());
  std::transform(p_Data.begin(), p_Data.end(), std::back_inserter(s_Keys), [](const Entry &p_Entry) { return p_Entry.key_name; });
  return s_Keys;
}

} // namespace

bool IsSfo(const unsigned char *p_Input, size_t p_InputLen) {
  return Parse(p_Input, p_InputLen, nullptr);
}

bool Read(const unsigned char *p_Input, size_t p_InputLen, std::vector<SfoData> &p_Output) {
  std::vector<SfoData> s_Result;
  if (!Parse(p_Input, p_InputLen, &s_Result)) {
    LOG(ERROR) << "Invalid SFO header, index or value data";
    p_Output.clear();
    return false;
  }
  p_Output = std::move(s_Result);
  return true;
}

std::vector<std::string> GetKeys(const std::vector<SfoData> &p_Data) {
  return Keys(p_Data);
}

uint16_t GetFormat(const std::string &p_Key, const std::vector<SfoData> &p_Data) {
  const auto s_Iterator{FindEntry(p_Data, p_Key)};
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
  const auto s_Iterator{FindEntry(p_Data, p_Key)};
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
  const auto s_Iterator{FindEntry(p_Data, p_Key)};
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
  const auto s_Entry{FindEntry(p_Data, p_Key)};
  if (s_Entry == p_Data.end() || s_Entry->length > s_Entry->data.size()) {
    LOG(ERROR) << "Missing or truncated SFO value for " << p_Key;
    return {};
  }
  return {s_Entry->data.begin(), s_Entry->data.begin() + s_Entry->length};
}

SfoData BuildData(const std::string &p_KeyName, const std::string &p_Format, uint32_t p_Length, uint32_t p_MaxLength, const std::vector<unsigned char> &p_Data) {
  SfoData s_Entry{p_KeyName, 0, 0, p_Length, p_MaxLength, 0, p_Data};
  if (p_Format == "special") {
    s_Entry.format = c_Binary_;
  } else if (p_Format == "integer") {
    s_Entry.format = c_Integer_;
  } else if (p_Format == "utf-8") {
    s_Entry.format = c_Text_;
    if ((p_Data.empty() || p_Data.back() != 0) && p_Data.size() < UINT32_MAX && p_Length <= p_MaxLength && (p_Length == p_Data.size() || p_Length == p_Data.size() + 1)) {
      s_Entry.data.push_back(0);
      s_Entry.length = static_cast<uint32_t>(s_Entry.data.size());
      // Legacy callers pass the byte count of the unterminated string for both sizes.
      s_Entry.max_length = std::max(s_Entry.length, p_MaxLength);
    }
  }
  if (!ValidEntry(s_Entry)) {
    LOG(ERROR) << "Invalid SFO entry " << p_KeyName << " (format " << p_Format << ", length " << p_Length << ", capacity " << p_MaxLength << ", supplied " << p_Data.size() << " bytes)";
    return {};
  }
  return s_Entry;
}

std::vector<SfoData> RemoveKey(const std::string &p_RemoveKey, const std::vector<SfoData> &p_Current) {
  std::vector<SfoData> s_Result;
  s_Result.reserve(p_Current.size());
  std::copy_if(p_Current.begin(), p_Current.end(), std::back_inserter(s_Result), [&](const SfoData &p_Entry) { return p_Entry.key_name != p_RemoveKey; });
  return s_Result;
}

std::vector<SfoData> AddData(const SfoData &p_Add, const std::vector<SfoData> &p_Current) {
  if (!ValidEntry(p_Add)) {
    LOG(ERROR) << "Invalid SFO replacement entry";
    return p_Current;
  }
  auto s_Result{RemoveKey(p_Add.key_name, p_Current)};
  s_Result.push_back(p_Add);
  return s_Result;
}

namespace {

bool ParsePubtool(const SfoData &p_Entry, std::vector<SfoPubtoolInfoIndex> &p_Result) {
  if (p_Entry.format != c_Text_ || !ValidEntry(p_Entry)) {
    return false;
  }
  std::string_view s_Text{reinterpret_cast<const char *>(p_Entry.data.data()), p_Entry.data.size() - 1};
  std::unordered_set<std::string_view> s_Names;
  while (!s_Text.empty()) {
    const auto s_Comma{s_Text.find(',')};
    const auto s_Field{s_Text.substr(0, s_Comma)};
    const auto s_Equals{s_Field.find('=')};
    if (s_Equals == 0 || s_Equals == std::string_view::npos || !s_Names.insert(s_Field.substr(0, s_Equals)).second) {
      return false;
    }
    p_Result.push_back({std::string(s_Field.substr(0, s_Equals)), std::string(s_Field.substr(s_Equals + 1))});
    if (s_Comma == std::string_view::npos) {
      break;
    }
    s_Text.remove_prefix(s_Comma + 1);
  }
  return true;
}

std::vector<SfoData> EditPubtool(const std::string &p_Key, const std::string *p_Value, const std::vector<SfoData> &p_Current) {
  const auto s_Entry{FindEntry(p_Current, "PUBTOOLINFO")};
  std::vector<SfoPubtoolInfoIndex> s_Fields;
  if (s_Entry != p_Current.end() && !ParsePubtool(*s_Entry, s_Fields)) {
    LOG(ERROR) << "Cannot edit malformed PUBTOOLINFO";
    return p_Current;
  }
  if (p_Key.empty() || p_Key.find_first_of(",=") != std::string::npos || (p_Value && p_Value->find(',') != std::string::npos)) {
    LOG(ERROR) << "Invalid PUBTOOLINFO field";
    return p_Current;
  }
  const auto s_Old{FindEntry(s_Fields, p_Key)};
  if (s_Old != s_Fields.end()) {
    s_Fields.erase(s_Old);
  } else if (!p_Value) {
    return p_Current;
  }
  if (p_Value) {
    s_Fields.push_back({p_Key, *p_Value});
  }
  if (s_Fields.empty()) {
    return RemoveKey("PUBTOOLINFO", p_Current);
  }
  const uint32_t s_Capacity{s_Entry == p_Current.end() ? c_PubtoolCapacity_ : s_Entry->max_length};
  std::vector<unsigned char> s_Bytes;
  for (const auto &l_Field : s_Fields) {
    if (!s_Bytes.empty()) {
      s_Bytes.push_back(',');
    }
    s_Bytes.insert(s_Bytes.end(), l_Field.key_name.begin(), l_Field.key_name.end());
    s_Bytes.push_back('=');
    s_Bytes.insert(s_Bytes.end(), l_Field.value.begin(), l_Field.value.end());
  }
  if (s_Bytes.size() >= s_Capacity) {
    LOG(ERROR) << "PUBTOOLINFO exceeds its reserved space";
    return p_Current;
  }
  s_Bytes.push_back(0);
  return AddData({"PUBTOOLINFO", 0, c_Text_, static_cast<uint32_t>(s_Bytes.size()), s_Capacity, 0, std::move(s_Bytes)}, p_Current);
}

} // namespace

std::vector<SfoPubtoolInfoIndex> ReadPubtoolData(const std::vector<SfoData> &p_Data) {
  std::vector<SfoPubtoolInfoIndex> s_Result;
  const auto s_Entry{FindEntry(p_Data, "PUBTOOLINFO")};
  if (s_Entry != p_Data.end() && !ParsePubtool(*s_Entry, s_Result)) {
    LOG(ERROR) << "Malformed PUBTOOLINFO";
    return {};
  }
  return s_Result;
}

std::vector<std::string> GetPubtoolKeys(const std::vector<SfoPubtoolInfoIndex> &p_Data) {
  return Keys(p_Data);
}

std::string GetPubtoolValue(const std::string &p_Key, const std::vector<SfoPubtoolInfoIndex> &p_Data) {
  const auto s_Entry{FindEntry(p_Data, p_Key)};
  return s_Entry == p_Data.end() ? std::string{} : s_Entry->value;
}

SfoPubtoolInfoIndex BuildPubtoolData(const std::string &p_Key, const std::string &p_Value) {
  return {p_Key, p_Value};
}

std::vector<SfoData> AddPubtoolData(const SfoPubtoolInfoIndex &p_Add, const std::vector<SfoData> &p_Current) {
  return EditPubtool(p_Add.key_name, &p_Add.value, p_Current);
}

std::vector<SfoData> RemovePubtoolKey(const std::string &p_RemoveKey, const std::vector<SfoData> &p_Current) {
  return EditPubtool(p_RemoveKey, nullptr, p_Current);
}

bool CompareSfoData(const SfoData &p_Data1, const SfoData &p_Data2) {
  return p_Data1.key_name < p_Data2.key_name;
}

namespace {

uint64_t Align4(uint64_t p_Size) {
  return (p_Size + 3) & ~uint64_t{3};
}

bool Put16(std::FILE *p_File, uint16_t p_Value) {
  return std::fputc(p_Value & 0xFF, p_File) != EOF && std::fputc(p_Value >> 8, p_File) != EOF;
}

bool Put32(std::FILE *p_File, uint32_t p_Value) {
  return Put16(p_File, static_cast<uint16_t>(p_Value)) && Put16(p_File, static_cast<uint16_t>(p_Value >> 16));
}

bool Serialize(std::FILE *p_File, const std::vector<const SfoData *> &p_Entries, uint32_t p_Keys, uint32_t p_Data, uint32_t p_Size) {
  if (std::fwrite(c_SfoMagic_, 1, sizeof(c_SfoMagic_), p_File) != sizeof(c_SfoMagic_) || !Put32(p_File, c_Version_) || !Put32(p_File, p_Keys) || !Put32(p_File, p_Data) || !Put32(p_File, static_cast<uint32_t>(p_Entries.size()))) {
    return false;
  }
  uint32_t s_KeyOffset{0};
  uint32_t s_Offset{0};
  for (const auto *l_Entry : p_Entries) {
    s_Offset = static_cast<uint32_t>(Align4(s_Offset));
    if (!Put16(p_File, static_cast<uint16_t>(s_KeyOffset)) || !Put16(p_File, l_Entry->format) || !Put32(p_File, l_Entry->length) || !Put32(p_File, l_Entry->max_length) || !Put32(p_File, s_Offset)) {
      return false;
    }
    s_KeyOffset += static_cast<uint32_t>(l_Entry->key_name.size() + 1);
    s_Offset += l_Entry->max_length;
  }
  for (const auto *l_Entry : p_Entries) {
    const size_t s_Size{l_Entry->key_name.size() + 1};
    if (std::fwrite(l_Entry->key_name.c_str(), 1, s_Size, p_File) != s_Size) {
      return false;
    }
  }
  // The new file starts empty. Seeking over gaps and extending the final reservation provides zero padding without allocating a capacity-sized buffer.
  uint64_t s_Position{p_Data};
  for (const auto *l_Entry : p_Entries) {
    s_Position = Align4(s_Position);
    if (l_Entry->length && (fseeko(p_File, static_cast<off_t>(s_Position), SEEK_SET) != 0 || std::fwrite(l_Entry->data.data(), 1, l_Entry->length, p_File) != l_Entry->length)) {
      return false;
    }
    s_Position += l_Entry->max_length;
  }
  return std::fflush(p_File) == 0 && ftruncate(fileno(p_File), p_Size) == 0;
}

} // namespace

bool Write(const std::vector<SfoData> &p_Data, const std::string &p_Path) {
  if (p_Data.size() > c_MaxEntries_ || p_Path.find('\0') != std::string::npos || std::all_of(p_Path.begin(), p_Path.end(), [](unsigned char p_Char) { return std::isspace(p_Char); })) {
    LOG(ERROR) << "Invalid SFO output path or entry count";
    return false;
  }

  std::vector<const SfoData *> s_Entries;
  s_Entries.reserve(p_Data.size());
  std::transform(p_Data.begin(), p_Data.end(), std::back_inserter(s_Entries), [](const SfoData &p_Entry) { return &p_Entry; });
  std::sort(s_Entries.begin(), s_Entries.end(), [](const auto *p_Left, const auto *p_Right) { return CompareSfoData(*p_Left, *p_Right); });

  const uint64_t s_Keys{c_HeaderSize_ + c_IndexSize_ * s_Entries.size()};
  uint64_t s_KeyBytes{0};
  uint64_t s_DataBytes{0};
  const SfoData *s_Previous{nullptr};
  for (const auto *l_Entry : s_Entries) {
    if (!ValidEntry(*l_Entry) || (s_Previous && s_Previous->key_name == l_Entry->key_name) || s_KeyBytes > UINT16_MAX || l_Entry->key_name.size() >= UINT32_MAX) {
      LOG(ERROR) << "Invalid or duplicate SFO entry or unrepresentable key offset";
      return false;
    }
    s_Previous = l_Entry;
    s_KeyBytes += l_Entry->key_name.size() + 1;
    s_DataBytes = Align4(s_DataBytes) + l_Entry->max_length;
  }
  const uint64_t s_Data{Align4(s_Keys + s_KeyBytes)};
  const uint64_t s_Size{s_Data + s_DataBytes};
  if (s_Size > UINT32_MAX) {
    LOG(ERROR) << "SFO file exceeds 32-bit offsets";
    return false;
  }

  const auto parent = std::filesystem::path(p_Path).parent_path();
  if (!parent.empty() && !CheckDirectoryPath(parent)) {
    return false;
  }
  struct stat s_Status{};
  const bool s_Exists{lstat(p_Path.c_str(), &s_Status) == 0};
  if ((s_Exists && !S_ISREG(s_Status.st_mode)) || (!s_Exists && errno != ENOENT)) {
    LOG(ERROR) << "Invalid SFO destination";
    return false;
  }
  std::string s_Temporary{(parent / ".sfo-XXXXXX").string()};
  const int s_Fd{mkstemp(s_Temporary.data())}; // Flawfinder: ignore - POSIX mkstemp creates an exclusive file with mode 0600 and we retain its descriptor.
  if (s_Fd < 0) {
    PLOG(ERROR) << "Cannot create temporary SFO";
    return false;
  }
  std::FILE *s_File{fdopen(s_Fd, "wb")};
  bool s_Ok{false};
  if (s_File) {
    s_Ok = Serialize(s_File, s_Entries, static_cast<uint32_t>(s_Keys), static_cast<uint32_t>(s_Data), static_cast<uint32_t>(s_Size)) && (!s_Exists || fchmod(s_Fd, s_Status.st_mode & 0777) == 0);
    if (std::fclose(s_File) != 0) {
      s_Ok = false;
    }
  } else if (close(s_Fd) != 0) {
    PLOG(ERROR) << "Cannot close temporary SFO";
  }
  if (!s_Ok || std::rename(s_Temporary.c_str(), p_Path.c_str()) != 0) {
    PLOG(ERROR) << "Cannot finish SFO output";
    if (std::remove(s_Temporary.c_str()) != 0) {
      PLOG(ERROR) << "Cannot remove temporary SFO";
    }
    return false;
  }
  return true;
}

} // namespace sfo
