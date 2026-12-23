// This is an open source non-commercial project. Dear PVS-Studio, please check it.
// PVS-Studio Static Code Analyzer for C, C++, C#, and Java: https://pvs-studio.com

/*
 * File: pfs.cc
 *
 * Summary:
 *     PFS implementation for reading, extracting, and repacking save-data
 *     images.
 *
 * Description:
 *     Implements block I/O with AES-128-XTS encryption, inode and block-
 *     pointer tree traversal, directory entry parsing, file extraction to
 *     disk, repacking modified files back into PFS images, block signing for
 *     signed images, and creation of new PFS images from directory trees.
 *
 * Responsibilities:
 *     - Block read/write with XTS encryption
 *     - Inode access and block list resolution
 *     - PFSC decompression support
 *     - Directory entry parsing and traversal
 *     - File extraction and repacking
 *     - PFS image creation from scratch
 *     - Block signing for signed images
 *
 * Notes:
 *     The entire PFS image is held in memory via MappedBuffer. No new block
 *     allocation is performed during repack; files must fit in their existing
 *     block assignments. Path-traversal protection is applied to all extracted
 *     entries.
 */

// Self
#include "pfs.h"

// C

// C++
#include <algorithm>  // std::any_of, std::find, std::find_if, std::max, std::min, std::sort
#include <climits>    // CHAR_BIT
#include <cstddef>    // size_t
#include <cstdint>    // uint8_t, uint16_t, uint32_t, uint64_t
#include <cstring>    // std::memcmp, std::memmove, std::memset
#include <ctime>      // std::time
#include <filesystem> // std::filesystem::create_directories, std::filesystem::directory_iterator, std::filesystem::exists, std::filesystem::file_size, std::filesystem::is_directory, std::filesystem::path, std::filesystem::relative, std::filesystem::weakly_canonical
#include <fstream>    // std::ifstream, std::ofstream
#include <functional> // std::function
#include <ios>        // std::ios::binary, std::ios::in, std::ios::out, std::ios::trunc, std::streamsize
#include <map>        // std::map
#include <string>     // std::string
#include <utility>    // std::move
#include <vector>     // std::vector

// Other libraries
#include <glog/logging.h> // LOG, VLOG

// This Project's
#include "common.h" // Hex, HexDump, UNUSED
#include "crypto.h" // AesDecryptXts, AesEncryptXts

// Banned
#include "../external/banned/banned.h"

// @brief Convenience macro - element count for a C-style array.
#define COUNT_OF(x) (sizeof(x) / sizeof(x[0]))

namespace pfs {

// ============================================================================
// Generic helpers
// ============================================================================

/*
 * @brief Returns floor(log2(@p n)) using the compiler's count-leading-zeros
 *        intrinsic.
 *
 * Used to convert block sizes (which are always powers of two) to bit-shift
 * counts. Returns 0 for @p n == 0 to avoid undefined behaviour from
 * `__builtin_clzll(0)`.
 *
 * @note Only GCC / Clang are supported. MSVC would need `_BitScanReverse64`.
 */
unsigned int ilog2_64(uint64_t n) {
  if (n == 0) {
    return 0u;
  }

#if defined(__GNUC__) || defined(__clang__)
  // 63 - leading zeros gives the index of the highest set bit.
  return 63u - static_cast<unsigned int>(__builtin_clzll(n));
#else
#error Unsupported compiler.
#endif
}

// ============================================================================
// Block I/O
// ============================================================================

/*
 * @brief Reads @p p_BlockCount basic blocks starting at @p p_BlockNo into @p
 *        p_Data, decrypting them in-place if the image is encrypted.
 *
 * Block numbers are translated to byte offsets via the context's
 * `basic_block_size_shift`. If the image is encrypted, each
 * `encdec_sector_size`-aligned sector within the read range is decrypted
 * independently using AES-128-XTS. The tweak (IV) for each sector is the
 * little-endian representation of the sector number, zero-padded to 128 bits.
 *
 * The combined XTS key is formed by concatenating `enc_data_key` and
 * `enc_tweak_key`. OpenSSL's XTS implementation reads both sub-keys from a
 * single contiguous buffer; the `key_len` argument selects the cipher variant
 * (AES-128-XTS vs AES-256-XTS) while OpenSSL internally reads 2x that many
 * bytes from the key pointer.
 *
 * @param p_Ctx        PFS context (image data + encryption keys).
 * @param p_BlockNo    First block to read.
 * @param p_Data       [out] Destination buffer (must hold at least
 *                     p_BlockCount x basic_block_size bytes).
 * @param p_BlockCount Number of blocks to read.
 * @return true on success.
 */
bool PfsReadBlocks(pfs_context &p_Ctx, uint64_t p_BlockNo, unsigned char *p_Data, uint64_t p_BlockCount) {
  uint64_t s_Offset{p_BlockNo << p_Ctx.basic_block_size_shift};
  uint64_t s_DataSize{p_BlockCount << p_Ctx.basic_block_size_shift};

  if (s_Offset + s_DataSize > p_Ctx.data.size()) {
    LOG(ERROR) << "PFS read out of bounds: offset=" << Hex(s_Offset) << " size=" << Hex(s_DataSize) << " total=" << Hex(p_Ctx.data.size());
    return false;
  }

  // Copy raw (potentially encrypted) data into the caller's buffer.
  std::memmove(p_Data, p_Ctx.data.data() + s_Offset, s_DataSize);

  if (p_Ctx.is_encrypted) {
    // Decrypt using AES-XTS, one sector at a time.
    uint64_t s_SectorSize{p_Ctx.encdec_sector_size};
    uint64_t s_SectorStart{s_Offset >> p_Ctx.encdec_sector_size_shift};

    for (uint64_t l_Pos{0}; l_Pos < s_DataSize; l_Pos += s_SectorSize) {
      uint64_t s_SectorNo{s_SectorStart + (l_Pos / s_SectorSize)};
      uint64_t s_CurSize{std::min(s_SectorSize, s_DataSize - l_Pos)};

      // Build the 128-bit IV from the sector number (little-endian).
      unsigned char s_Iv[0x10]; // Flawfinder: ignore - Fixed-size IV buffer
      std::memset(s_Iv, 0, sizeof(s_Iv));
      for (size_t i{0}; i < sizeof(s_SectorNo); i++) {
        s_Iv[i] = static_cast<unsigned char>((s_SectorNo >> (i * 8)) & 0xFF);
      }

      // Reuse the pre-built XTS key and scratch buffer from the context. Pass
      // half the combined key length so AesDecryptXts selects the correct
      // cipher variant.
      if (AesDecryptXts(p_Ctx.xts_key.data(), p_Ctx.xts_key.size() / 2, s_Iv, p_Data + l_Pos, s_CurSize, p_Ctx.sector_scratch) != s_CurSize) {
        LOG(ERROR) << "XTS decryption failed at sector " << s_SectorNo;
        return false;
      }
      std::memmove(p_Data + l_Pos, p_Ctx.sector_scratch.data(), s_CurSize);
    }
  }

  return true;
}

// ============================================================================
// Block-address arithmetic
// ============================================================================

// @brief Converts a block number to a byte offset.
uint64_t PfsBlockNoToOffset(const pfs_context &p_Ctx, uint64_t p_BlockNo) {
  return p_BlockNo << p_Ctx.basic_block_size_shift;
}

// @brief Returns the byte offset within the block that contains @p p_Offset.
uint64_t PfsOffsetInBlock(const pfs_context &p_Ctx, uint64_t p_Offset) {
  return p_Offset & p_Ctx.basic_block_qmask;
}

// @brief Converts a byte offset to the block number that contains it.
uint64_t PfsOffsetToBlockNo(const pfs_context &p_Ctx, uint64_t p_Offset) {
  return p_Offset >> p_Ctx.basic_block_size_shift;
}

// @brief Rounds @p p_Size up to the nearest block boundary.
uint64_t PfsBlockRoundUp(const pfs_context &p_Ctx, uint64_t p_Size) {
  return (p_Size + p_Ctx.basic_block_qmask) & p_Ctx.basic_block_mask;
}

/*
 * @brief Returns the usable data size for logical block @p p_Lbn of a file
 *        whose total size is @p p_Size.
 *
 * For all blocks except the last one, this is the full basic_block_size.
 * For the final block it is the rounded-up remainder.
 */
uint64_t PfsLbnToSize(const pfs_context &p_Ctx, uint64_t p_Size, uint64_t p_Lbn) {
  if (p_Lbn >= PFS_DIRECT_BLOCK_MAX_COUNT || p_Size >= PfsBlockNoToOffset(p_Ctx, p_Lbn + 1)) {
    return p_Ctx.basic_block_size;
  }
  return PfsBlockRoundUp(p_Ctx, PfsOffsetInBlock(p_Ctx, p_Size));
}

// ============================================================================
// Dinode operations
// ============================================================================

/*
 * @brief Returns true if @p p_Dinode is the super-root dinode (bitwise
 *        comparison against the header's copy).
 */
bool PfsIsSuperRootDinode(const pfs_context &p_Ctx, const pfs_dinode *p_Dinode) {
  return std::memcmp(&p_Ctx.header->super_root_dinode, p_Dinode, sizeof(*p_Dinode)) == 0;
}

/*
 * @brief Resolves the physical block number for logical block @p
 *        p_BlockCounter of the super-root inode's block list.
 *
 * Handles two layouts:
 *   - **Contiguous mode** (header flag 0x10 set and image is unsigned): the
 *     first direct_blocks entry is the base block number; all subsequent
 *     blocks are sequential.
 *   - **Indexed mode** (default): block numbers are read from the
 *     direct_blocks array. Indirect blocks are not yet supported here.
 *
 * @param p_Ctx          PFS context.
 * @param p_Dinode       Dinode to query (expected to be the super-root).
 * @param p_BlockCounter Logical block index.
 * @param p_BlockNo      [out] Physical block number.
 * @return true on success.
 */
bool PfsGetBlockNoSino(pfs_context &p_Ctx, const pfs_dinode *p_Dinode, uint64_t p_BlockCounter, uint64_t *p_BlockNo) {
  uint64_t s_MaxBlockCount{0};

  switch (p_Ctx.format) {
  case PFS_FORMAT_32:
    s_MaxBlockCount = p_Ctx.header->super_root_dinode.di32.block_count;
    break;
  case PFS_FORMAT_64:
    s_MaxBlockCount = p_Ctx.header->super_root_dinode.di64.block_count;
    break;
  case PFS_FORMAT_32_SIGNED:
    s_MaxBlockCount = p_Ctx.header->super_root_dinode.sdi32.block_count;
    break;
  case PFS_FORMAT_64_SIGNED:
    s_MaxBlockCount = p_Ctx.header->super_root_dinode.sdi64.block_count;
    break;
  }

  if (s_MaxBlockCount < p_BlockCounter + 1) {
    LOG(ERROR) << "Block counter exceeds max block count: " << p_BlockCounter + 1 << "/" << s_MaxBlockCount;
    return false;
  }

  uint32_t s_Flags{p_Ctx.header->super_root_dinode.flags};
  if ((s_Flags & 0x10) != 0 && !p_Ctx.is_signed) {
    // Contiguous-blocks mode: blocks are laid out sequentially starting from
    // the first direct_blocks entry.
    if (PfsIsSuperRootDinode(p_Ctx, p_Dinode)) {
      *p_BlockNo = p_Dinode->sdi64.direct_blocks[0].block_no;
    } else if (p_Ctx.format == PFS_FORMAT_64) {
      *p_BlockNo = p_Dinode->di64.direct_blocks[0].block_no;
    } else {
      *p_BlockNo = p_Dinode->di32.direct_blocks[0].block_no;
    }
    *p_BlockNo += p_BlockCounter;
    return true;
  }

  if (p_BlockCounter + 1 > PFS_DIRECT_BLOCK_MAX_COUNT) {
    // Indirect block lookup for the super-root dinode. The super-root always
    // uses sdi64 format, so indirect_blocks[0] holds the block number of a
    // level-0 indirect block containing pfs_sblock64 entries.
    uint64_t s_IndBlockNo{p_Dinode->sdi64.indirect_blocks[0].block_no};
    if (s_IndBlockNo == 0) {
      LOG(ERROR) << "No indirect block for super-root dinode, but block " << p_BlockCounter << " required";
      return false;
    }

    // Read the indirect block (this may decrypt it).
    if (!PfsReadBlocks(p_Ctx, s_IndBlockNo, p_Ctx.indirect_scratch_0.data(), 1)) {
      LOG(ERROR) << "Unable to read super-root indirect block " << s_IndBlockNo;
      return false;
    }

    // The entries in the indirect block use the image's format-specific entry
    // type, even though the super_root_dinode header uses sdi64.
    uint64_t s_OverflowIdx{p_BlockCounter - PFS_DIRECT_BLOCK_MAX_COUNT};
    switch (p_Ctx.format) {
    case PFS_FORMAT_32:
      *p_BlockNo = reinterpret_cast<const pfs_block32 *>(p_Ctx.indirect_scratch_0.data())[s_OverflowIdx].block_no;
      break;
    case PFS_FORMAT_32_SIGNED:
      *p_BlockNo = reinterpret_cast<const pfs_sblock32 *>(p_Ctx.indirect_scratch_0.data())[s_OverflowIdx].block_no;
      break;
    case PFS_FORMAT_64:
      *p_BlockNo = reinterpret_cast<const pfs_block64 *>(p_Ctx.indirect_scratch_0.data())[s_OverflowIdx].block_no;
      break;
    case PFS_FORMAT_64_SIGNED:
      *p_BlockNo = reinterpret_cast<const pfs_sblock64 *>(p_Ctx.indirect_scratch_0.data())[s_OverflowIdx].block_no;
      break;
    }
    return true;
  }

  // Direct block lookup - the super-root always uses sdi64 format.
  *p_BlockNo = p_Dinode->sdi64.direct_blocks[p_BlockCounter].block_no;
  return true;
}

/*
 * @brief Reads the on-disk dinode for inode number @p p_Ino.
 *
 * Dinodes are packed into blocks managed by the super-root inode. The inode
 * number is split into a block index (which block in the super-root's block
 * list) and an offset within that block.
 */
bool PfsGetDinode(pfs_context &p_Ctx, uint32_t p_Ino, pfs_dinode *p_Dinode) {
  size_t s_Idx1{p_Ino / p_Ctx.inodes_per_block};
  size_t s_Idx2{p_Ino % p_Ctx.inodes_per_block};

  uint64_t s_BlockNo{0};
  if (!PfsGetBlockNoSino(p_Ctx, &p_Ctx.header->super_root_dinode, s_Idx1, &s_BlockNo)) {
    LOG(ERROR) << "Unable to get block number for inode " << p_Ino;
    return false;
  }

  size_t s_DinodeOffset{s_Idx2 * p_Ctx.dinode_struct_size};

  if (!PfsReadBlocks(p_Ctx, s_BlockNo, p_Ctx.dinode_scratch.data(), 1)) {
    LOG(ERROR) << "Unable to read dinode block " << s_BlockNo;
    return false;
  }

  std::memmove(p_Dinode, p_Ctx.dinode_scratch.data() + s_DinodeOffset, p_Ctx.dinode_struct_size);
  return true;
}

// ============================================================================
// Block-list construction
// ============================================================================

/*
 * @brief Builds the complete list of physical block numbers for a dinode.
 *
 * The block-list is built in three stages:
 *   1. **Direct blocks** - up to PFS_DIRECT_BLOCK_MAX_COUNT entries read
 *      directly from the dinode. A sentinel value (0xFFFFFFFF for 32-bit,
 *      0xFFFFFFFFFFFFFFFF for 64-bit) indicates that the remaining direct
 *      blocks are contiguous starting from the last explicit entry.
 *   2. **Level-0 indirect blocks** - a single indirect block whose entries are
 *      physical block numbers.
 *   3. **Level-1 indirect blocks** - a block of pointers to level-0 indirect
 *      blocks (i.e. doubly-indirect addressing).
 *
 * At each level the function checks whether enough blocks have been
 * accumulated to cover the file's `size` field and returns early if so.
 *
 * The super-root dinode always uses the sdi64 (signed 64-bit) struct variant
 * regardless of the image's overall PFS format.
 *
 * @param p_Ctx       PFS context.
 * @param p_Dinode    Dinode whose block list is requested.
 * @param p_BlockList [out] Ordered list of physical block numbers.
 * @return true on success.
 */
bool PfsGetBlockList(pfs_context &p_Ctx, const pfs_dinode *p_Dinode, std::vector<uint64_t> &p_BlockList) {
  p_BlockList.clear();

  bool s_IsSuperRoot{PfsIsSuperRootDinode(p_Ctx, p_Dinode)};
  // The super-root dinode always uses the signed-64 layout.
  pfs_format s_DbFormat{s_IsSuperRoot ? PFS_FORMAT_64_SIGNED : p_Ctx.format};
  pfs_format s_IbFormat{p_Ctx.format};

  uint64_t s_RealSize{p_Dinode->size};
  uint64_t s_NeededBlockCount{0};
  uint64_t s_ContigBlockCount{0};
  uint64_t s_ProcessedSize{0};

  // --- Stage 1: direct blocks -----------------------------------------------
  switch (s_DbFormat) {
  case PFS_FORMAT_32:
    s_NeededBlockCount = p_Dinode->di32.block_count;
    for (size_t i{0}; i < PFS_DIRECT_BLOCK_MAX_COUNT; ++i) {
      uint64_t s_BNo{p_Dinode->di32.direct_blocks[i].block_no};
      if (s_BNo == 0xFFFFFFFF) {
        // Sentinel: remaining blocks are contiguous.
        s_ContigBlockCount = s_NeededBlockCount - i;
        break;
      }
      p_BlockList.push_back(s_BNo);
      s_ProcessedSize += PfsLbnToSize(p_Ctx, s_RealSize, p_BlockList.size() - 1);
      if (s_ProcessedSize >= s_RealSize) {
        return true;
      }
    }
    break;
  case PFS_FORMAT_64:
    s_NeededBlockCount = p_Dinode->di64.block_count;
    for (size_t i{0}; i < PFS_DIRECT_BLOCK_MAX_COUNT; ++i) {
      uint64_t s_BNo{p_Dinode->di64.direct_blocks[i].block_no};
      if (s_BNo == 0xFFFFFFFFFFFFFFFF) {
        s_ContigBlockCount = s_NeededBlockCount - i;
        break;
      }
      p_BlockList.push_back(s_BNo);
      s_ProcessedSize += PfsLbnToSize(p_Ctx, s_RealSize, p_BlockList.size() - 1);
      if (s_ProcessedSize >= s_RealSize) {
        return true;
      }
    }
    break;
  case PFS_FORMAT_32_SIGNED:
    s_NeededBlockCount = p_Dinode->sdi32.block_count;
    for (size_t i{0}; i < PFS_DIRECT_BLOCK_MAX_COUNT; ++i) {
      uint64_t s_BNo{p_Dinode->sdi32.direct_blocks[i].block_no};
      if (s_BNo == 0xFFFFFFFF) {
        s_ContigBlockCount = s_NeededBlockCount - i;
        break;
      }
      p_BlockList.push_back(s_BNo);
      s_ProcessedSize += PfsLbnToSize(p_Ctx, s_RealSize, p_BlockList.size() - 1);
      if (s_ProcessedSize >= s_RealSize) {
        return true;
      }
    }
    break;
  case PFS_FORMAT_64_SIGNED:
    s_NeededBlockCount = p_Dinode->sdi64.block_count;
    for (size_t i{0}; i < PFS_DIRECT_BLOCK_MAX_COUNT; ++i) {
      uint64_t s_BNo{p_Dinode->sdi64.direct_blocks[i].block_no};
      if (s_BNo == 0xFFFFFFFFFFFFFFFF) {
        s_ContigBlockCount = s_NeededBlockCount - i;
        break;
      }
      p_BlockList.push_back(s_BNo);
      s_ProcessedSize += PfsLbnToSize(p_Ctx, s_RealSize, p_BlockList.size() - 1);
      if (s_ProcessedSize >= s_RealSize) {
        return true;
      }
    }
    break;
  }

  // Handle the contiguous-blocks optimisation: when a sentinel entry is
  // encountered, the remaining blocks are sequential starting from the last
  // explicit block number.
  if (s_ContigBlockCount > 0 && !p_BlockList.empty()) {
    for (uint64_t j{0}; j < s_ContigBlockCount; ++j) {
      p_BlockList.push_back(p_BlockList.back() + 1);
      s_ProcessedSize += PfsLbnToSize(p_Ctx, s_RealSize, p_BlockList.size() - 1);
      if (s_ProcessedSize >= s_RealSize) {
        return true;
      }
    }
  }

  // --- Stage 2: level-0 indirect block (single indirection) -----------------
  uint64_t s_IndirectBlockNo{0};
  switch (s_DbFormat) {
  case PFS_FORMAT_32:
    s_IndirectBlockNo = p_Dinode->di32.indirect_blocks[0].block_no;
    break;
  case PFS_FORMAT_64:
    s_IndirectBlockNo = p_Dinode->di64.indirect_blocks[0].block_no;
    break;
  case PFS_FORMAT_32_SIGNED:
    s_IndirectBlockNo = p_Dinode->sdi32.indirect_blocks[0].block_no;
    break;
  case PFS_FORMAT_64_SIGNED:
    s_IndirectBlockNo = p_Dinode->sdi64.indirect_blocks[0].block_no;
    break;
  }

  if (s_IndirectBlockNo != 0 && s_ProcessedSize < s_RealSize) {
    if (!PfsReadBlocks(p_Ctx, s_IndirectBlockNo, p_Ctx.indirect_scratch_0.data(), 1)) {
      LOG(ERROR) << "Unable to read indirect block " << s_IndirectBlockNo;
      return false;
    }

    for (size_t j{0}; j < p_Ctx.indirect_ptrs_per_block; ++j) {
      uint64_t s_BNo{0};
      switch (s_IbFormat) {
      case PFS_FORMAT_32:
        s_BNo = reinterpret_cast<pfs_block32 *>(p_Ctx.indirect_scratch_0.data())[j].block_no;
        break;
      case PFS_FORMAT_64:
        s_BNo = reinterpret_cast<pfs_block64 *>(p_Ctx.indirect_scratch_0.data())[j].block_no;
        break;
      case PFS_FORMAT_32_SIGNED:
        s_BNo = reinterpret_cast<pfs_sblock32 *>(p_Ctx.indirect_scratch_0.data())[j].block_no;
        break;
      case PFS_FORMAT_64_SIGNED:
        s_BNo = reinterpret_cast<pfs_sblock64 *>(p_Ctx.indirect_scratch_0.data())[j].block_no;
        break;
      }
      p_BlockList.push_back(s_BNo);
      s_ProcessedSize += PfsLbnToSize(p_Ctx, s_RealSize, p_BlockList.size() - 1);
      if (s_ProcessedSize >= s_RealSize) {
        return true;
      }
    }
  }

  // --- Stage 3: level-1 indirect block (double indirection) -----------------
  switch (s_DbFormat) {
  case PFS_FORMAT_32:
    s_IndirectBlockNo = p_Dinode->di32.indirect_blocks[1].block_no;
    break;
  case PFS_FORMAT_64:
    s_IndirectBlockNo = p_Dinode->di64.indirect_blocks[1].block_no;
    break;
  case PFS_FORMAT_32_SIGNED:
    s_IndirectBlockNo = p_Dinode->sdi32.indirect_blocks[1].block_no;
    break;
  case PFS_FORMAT_64_SIGNED:
    s_IndirectBlockNo = p_Dinode->sdi64.indirect_blocks[1].block_no;
    break;
  }

  if (s_IndirectBlockNo != 0 && s_ProcessedSize < s_RealSize) {
    // Read the level-1 indirect block (contains pointers to level-0 blocks).
    if (!PfsReadBlocks(p_Ctx, s_IndirectBlockNo, p_Ctx.indirect_scratch_1.data(), 1)) {
      LOG(ERROR) << "Unable to read level 1 indirect block " << s_IndirectBlockNo;
      return false;
    }

    for (size_t j{0}; j < p_Ctx.indirect_ptrs_per_block && s_ProcessedSize < s_RealSize; ++j) {
      uint64_t s_SubBlockNo{0};
      switch (s_IbFormat) {
      case PFS_FORMAT_32:
        s_SubBlockNo = reinterpret_cast<pfs_block32 *>(p_Ctx.indirect_scratch_1.data())[j].block_no;
        break;
      case PFS_FORMAT_64:
        s_SubBlockNo = reinterpret_cast<pfs_block64 *>(p_Ctx.indirect_scratch_1.data())[j].block_no;
        break;
      case PFS_FORMAT_32_SIGNED:
        s_SubBlockNo = reinterpret_cast<pfs_sblock32 *>(p_Ctx.indirect_scratch_1.data())[j].block_no;
        break;
      case PFS_FORMAT_64_SIGNED:
        s_SubBlockNo = reinterpret_cast<pfs_sblock64 *>(p_Ctx.indirect_scratch_1.data())[j].block_no;
        break;
      }

      // Read the level-0 indirect block pointed to by this entry.
      if (!PfsReadBlocks(p_Ctx, s_SubBlockNo, p_Ctx.indirect_scratch_0.data(), 1)) {
        LOG(ERROR) << "Unable to read level 0 indirect block " << s_SubBlockNo;
        return false;
      }

      for (size_t k{0}; k < p_Ctx.indirect_ptrs_per_block; ++k) {
        uint64_t s_BNo{0};
        switch (s_IbFormat) {
        case PFS_FORMAT_32:
          s_BNo = reinterpret_cast<pfs_block32 *>(p_Ctx.indirect_scratch_0.data())[k].block_no;
          break;
        case PFS_FORMAT_64:
          s_BNo = reinterpret_cast<pfs_block64 *>(p_Ctx.indirect_scratch_0.data())[k].block_no;
          break;
        case PFS_FORMAT_32_SIGNED:
          s_BNo = reinterpret_cast<pfs_sblock32 *>(p_Ctx.indirect_scratch_0.data())[k].block_no;
          break;
        case PFS_FORMAT_64_SIGNED:
          s_BNo = reinterpret_cast<pfs_sblock64 *>(p_Ctx.indirect_scratch_0.data())[k].block_no;
          break;
        }
        p_BlockList.push_back(s_BNo);
        s_ProcessedSize += PfsLbnToSize(p_Ctx, s_RealSize, p_BlockList.size() - 1);
        if (s_ProcessedSize >= s_RealSize) {
          return true;
        }
      }
    }
  }

  return true;
}

// ============================================================================
// File reading
// ============================================================================

/*
 * @brief Reads raw (uncompressed) file data from the block list.
 *
 * Translates the byte-level offset and size into block reads, handling partial
 * first/last blocks and cross-block boundaries. When the read starts in the
 * middle of a block, two consecutive blocks are read into a temporary buffer
 * so that the requested byte range can be copied out contiguously.
 *
 * @param p_Ctx       PFS context.
 * @param p_BlockList Pre-computed block list for the file.
 * @param p_FileSize  Total file size (used for last-block size computation).
 * @param p_Offset    Byte offset within the file.
 * @param p_Data      [out] Destination buffer.
 * @param p_DataSize  Number of bytes to read.
 * @return true on success.
 */
bool PfsFileReadRaw(pfs_context &p_Ctx, const std::vector<uint64_t> &p_BlockList, uint64_t p_FileSize, uint64_t p_Offset, unsigned char *p_Data, uint64_t p_DataSize) {
  uint64_t s_StartBlock{PfsOffsetToBlockNo(p_Ctx, p_Offset)};
  uint64_t s_StartOffset{PfsOffsetInBlock(p_Ctx, p_Offset)};
  uint64_t s_BlockCount{PfsOffsetToBlockNo(p_Ctx, (p_DataSize + p_Ctx.basic_block_qmask) & p_Ctx.basic_block_mask)};
  uint64_t s_EndBlock{s_StartBlock + s_BlockCount};
  uint64_t s_ProcessedSize{0};

  if (s_BlockCount > p_BlockList.size()) {
    LOG(ERROR) << "Block count exceeds block list size: " << s_BlockCount << " > " << p_BlockList.size();
    return false;
  }

  // Temporary buffer large enough for two consecutive blocks (needed when the
  // read starts at a non-zero offset within a block). Uses the pre-allocated
  // file_read_scratch from pfs_context.

  for (uint64_t i{s_StartBlock}; i < s_EndBlock; ++i) {
    uint64_t s_CurSize{PfsLbnToSize(p_Ctx, p_FileSize, i)};
    if (s_ProcessedSize + s_CurSize > p_DataSize) {
      s_CurSize = p_DataSize - s_ProcessedSize;
    }

    // Read one block (or two if the start offset is non-zero and a subsequent
    // block exists).
    unsigned int s_ReadBlockCount{(s_StartOffset > 0 && (i + 1) < p_BlockList.size()) ? 2U : 1U};
    if (!PfsReadBlocks(p_Ctx, p_BlockList[i], p_Ctx.file_read_scratch.data(), s_ReadBlockCount)) {
      LOG(ERROR) << "Unable to read block " << p_BlockList[i];
      return false;
    }

    std::memmove(p_Data + s_ProcessedSize, p_Ctx.file_read_scratch.data() + s_StartOffset, s_CurSize);
    s_ProcessedSize += s_CurSize;
  }

  return true;
}

/*
 * @brief Reads file data, handling both raw and PFSC-compressed files.
 *
 * For uncompressed files, delegates directly to PfsFileReadRaw().
 *
 * For PFSC-compressed files:
 *   1. Reads the PFSC header from block 0.
 *   2. Reads the block-offset table that maps compressed-block indices to byte
 *      offsets within the file.
 *   3. For each compressed block that overlaps the requested range, reads the
 *      compressed data. If the compressed size equals the block size the block
 *      is stored uncompressed; otherwise zlib decompression would be applied
 *      (currently stubbed).
 *
 * @param p_Ctx       PFS context.
 * @param p_Dinode    Dinode of the file being read (needed for flags).
 * @param p_BlockList Block list for the file.
 * @param p_FileSize  File size.
 * @param p_Offset    Byte offset to start reading from.
 * @param p_Data      [out] Destination buffer.
 * @param p_DataSize  Number of bytes to read.
 * @return true on success.
 */
bool PfsFileRead(pfs_context &p_Ctx, const pfs_dinode *p_Dinode, const std::vector<uint64_t> &p_BlockList, uint64_t p_FileSize, uint64_t p_Offset, unsigned char *p_Data, uint64_t p_DataSize) {
  if (p_Offset + p_DataSize > p_FileSize) {
    LOG(ERROR) << "Read beyond file size: offset=" << Hex(p_Offset) << " size=" << Hex(p_DataSize) << " file_size=" << Hex(p_FileSize);
    return false;
  }

  uint32_t s_Flags{p_Dinode->flags};

  if (!(s_Flags & PFS_FILE_COMPRESSED)) {
    return PfsFileReadRaw(p_Ctx, p_BlockList, p_FileSize, p_Offset, p_Data, p_DataSize);
  }

  // --- PFSC (compressed) path -----------------------------------------------

  // Read block 0 to obtain the PFSC header.
  std::vector<unsigned char> s_TmpBlock(p_Ctx.basic_block_size, '\0');
  if (!PfsReadBlocks(p_Ctx, p_BlockList[0], s_TmpBlock.data(), 1)) {
    LOG(ERROR) << "Unable to read PFSC header block";
    return false;
  }

  pfsc_header *s_PfscHdr{reinterpret_cast<pfsc_header *>(s_TmpBlock.data())};
  if (s_PfscHdr->magic != PFSC_MAGIC) {
    LOG(ERROR) << "Invalid PFSC magic: " << Hex(s_PfscHdr->magic);
    return false;
  }

  uint64_t s_RoundedFileSize{s_PfscHdr->rounded_file_size};
  uint64_t s_BlockTableOffset{s_PfscHdr->block_table_offset};
  uint32_t s_CmpBlockSize{s_PfscHdr->block_size};
  int s_CmpBlockSizeShift{static_cast<int>(ilog2_64(s_CmpBlockSize))};
  uint64_t s_CmpBlockCount{s_RoundedFileSize / s_CmpBlockSize + 1};

  // Read the block-offset table (one uint64_t per compressed block).
  std::vector<uint64_t> s_BlockOffsets(s_CmpBlockCount);
  if (!PfsFileReadRaw(p_Ctx, p_BlockList, p_Dinode->size, s_BlockTableOffset, reinterpret_cast<unsigned char *>(s_BlockOffsets.data()), s_CmpBlockCount * sizeof(uint64_t))) {
    LOG(ERROR) << "Unable to read PFSC block offset table";
    return false;
  }

  // Determine which compressed blocks overlap the requested byte range.
  uint64_t s_StartBlock{p_Offset >> s_CmpBlockSizeShift};
  uint64_t s_NumBlocks{((p_DataSize + s_CmpBlockSize - 1) >> s_CmpBlockSizeShift)};
  uint64_t s_EndBlock{s_StartBlock + s_NumBlocks};
  uint64_t s_StartOffset{p_Offset & (s_CmpBlockSize - 1)};
  uint64_t s_ProcessedSize{0};

  std::vector<unsigned char> s_WorkIn(PFSC_WORK_DATA_SIZE / 2, '\0');
  std::vector<unsigned char> s_WorkOut(PFSC_WORK_DATA_SIZE / 2, '\0');

  for (uint64_t i{s_StartBlock}; i < s_EndBlock; ++i) {
    if (!PfsFileReadRaw(p_Ctx, p_BlockList, p_Dinode->size, s_BlockOffsets[i], s_WorkIn.data(), s_CmpBlockSize)) {
      LOG(ERROR) << "Unable to read compressed block " << i;
      return false;
    }

    uint64_t s_CompressedSize{s_BlockOffsets[i + 1] - s_BlockOffsets[i]};
    uint64_t s_CurSize{(i + 1 < s_EndBlock) ? (s_CmpBlockSize - s_StartOffset) : (p_DataSize - s_ProcessedSize)};

    if (s_CompressedSize == s_CmpBlockSize) {
      // Block is stored uncompressed - direct copy.
      std::memmove(p_Data + s_ProcessedSize, s_WorkIn.data() + s_StartOffset, s_CurSize);
    } else {
      uint64_t s_DecompressedSize{(i + 1) < (s_RoundedFileSize / s_CmpBlockSize) ? s_CmpBlockSize : (s_RoundedFileSize - (s_RoundedFileSize / s_CmpBlockSize - 1) * s_CmpBlockSize)};

      if (s_DecompressedSize < s_CompressedSize) {
        // Stored uncompressed despite different sizes.
        std::memmove(p_Data + s_ProcessedSize, s_WorkIn.data() + s_StartOffset, s_CurSize);
      } else {
        // TODO: Add zlib decompression support.
        LOG(ERROR) << "PFSC zlib decompression not yet implemented";
        return false;
      }
    }

    s_ProcessedSize += s_CurSize;
    s_StartOffset = 0;
  }

  return true;
}

// ============================================================================
// Path-safety validation
// ============================================================================

/*
 * @brief Ensures that @p relPath will not escape @p outputDir via directory
 *        traversal.
 *
 * Runs three checks:
 *   1. Rejects any path component that is "." or "..".
 *   2. Rejects path components containing explicit separator characters.
 *   3. Canonicalises both the output directory and the combined path and
 *      verifies that the latter is a strict descendant of the former.
 *
 * Uses `std::filesystem::weakly_canonical` so that paths to files that do not
 * yet exist (the normal case during extraction) are handled correctly.
 *
 * @param p_OutputDir    Base output directory.
 * @param p_RelPath      Relative path from PFS directory entries.
 * @param p_OutFullPath  [out] Receives the combined (non-canonical) path on
 *                       success; may be nullptr.
 * @return true if the path is safe to use.
 */
static bool IsPathSafe(const std::filesystem::path &p_OutputDir, const std::filesystem::path &p_RelPath, std::filesystem::path *p_OutFullPath) {
  // Check each component individually using an algorithm to satisfy style
  // guidelines. We treat any invalid part as cause for rejection.
  bool s_Invalid = std::any_of(p_RelPath.begin(), p_RelPath.end(), [](const auto &p_Part) {
    if (p_Part == ".." || p_Part == ".") {
      return true;
    }
    // Reject names that embed separators (should never happen with real PFS
    // images, but guards against crafted ones).
    std::string s_Str{p_Part.string()};
    return s_Str.find('/') != std::string::npos || s_Str.find('\\') != std::string::npos; });
  if (s_Invalid) {
    return false;
  }

  std::filesystem::path s_Full{p_OutputDir / p_RelPath};
  std::filesystem::path s_FullAbs{std::filesystem::weakly_canonical(s_Full)};
  std::filesystem::path s_OutAbs{std::filesystem::weakly_canonical(p_OutputDir)};

  std::string s_FullStr{s_FullAbs.string()};
  std::string s_OutStr{s_OutAbs.string()};

  // s_FullStr must start with s_OutStr and be followed by a separator (or be
  // equal, for the root directory case).
  if (s_FullStr.size() < s_OutStr.size() || s_FullStr.compare(0, s_OutStr.size(), s_OutStr) != 0 || (s_FullStr.size() > s_OutStr.size() && s_FullStr[s_OutStr.size()] != std::filesystem::path::preferred_separator)) {
    return false;
  }

  if (p_OutFullPath) {
    *p_OutFullPath = s_Full;
  }

  return true;
}

// ============================================================================
// Directory parsing
// ============================================================================

/*
 * @brief Parses a directory's raw entry data, invoking @p p_Callback for each
 *        entry.
 *
 * PFS directory entries are variable-length records packed tightly. Each entry
 * contains an inode number, an entry type, a name length, and the name itself.
 * A zero inode or zero entry_size terminates the list.
 *
 * @param p_Ctx      PFS context (currently unused but forwarded to the
 *                   callback).
 * @param p_Data     Raw directory data.
 * @param p_DataSize Length of the data buffer.
 * @param p_Callback Invoked for each entry. Return false to stop.
 * @return Number of entries parsed.
 */
size_t PfsParseDirEntries(pfs_context &p_Ctx, const unsigned char *p_Data, uint64_t p_DataSize, PfsDirEntryCb p_Callback) {
  UNUSED(p_Ctx);

  if (p_DataSize <= PFS_MIN_DIR_ENTRY_SIZE) {
    return 0;
  }

  const unsigned char *s_Ptr{p_Data};
  const unsigned char *s_EndPtr{p_Data + p_DataSize};
  size_t s_Count{0};

  while (s_Ptr + PFS_MIN_DIR_ENTRY_SIZE < s_EndPtr) {
    const pfs_dir_entry *s_Entry{reinterpret_cast<const pfs_dir_entry *>(s_Ptr)};

    // Terminate on zero entry_size (padding / end of directory data).
    // Note: ino==0 is NOT a sentinel - the super root directory is inode 0, so
    // ".." entries in the user-root validly reference ino 0.
    if (s_Entry->entry_size == 0) {
      break;
    }

    ++s_Count;

    if (p_Callback) {
      std::string s_Name(s_Entry->name, s_Entry->name_size);
      bool s_Continue{p_Callback(p_Ctx, s_Entry->ino, static_cast<pfs_entry_type>(s_Entry->type), s_Name)};
      if (!s_Continue) {
        break;
      }
    }

    s_Ptr += s_Entry->entry_size;
    if (s_Ptr + PFS_MIN_DIR_ENTRY_SIZE >= s_EndPtr) {
      break;
    }
  }

  return s_Count;
}

// ============================================================================
// Super-root directory parsing
// ============================================================================

/*
 * @brief Locates the "uroot" (user root) directory within the super-root.
 *
 * The PFS super-root is a special directory that contains internal filesystem
 * structures (bitmaps, collision tables, etc.) and exactly one user-visible
 * directory named "uroot". This function reads the super-root directory data,
 * iterates its entries, and records the inode number of "uroot" in
 * `p_Ctx.user_root_dir_ino`.
 *
 * @return true if the user root was found.
 */
bool PfsParseSuperRootDirectory(pfs_context &p_Ctx) {
  pfs_dinode s_Dinode;
  std::memset(&s_Dinode, 0, sizeof(s_Dinode));

  if (!PfsGetDinode(p_Ctx, p_Ctx.super_root_dir_ino, &s_Dinode)) {
    LOG(ERROR) << "Unable to get super root dir dinode";
    return false;
  }

  std::vector<uint64_t> s_BlockList;
  if (!PfsGetBlockList(p_Ctx, &s_Dinode, s_BlockList)) {
    LOG(ERROR) << "Unable to get block list for super root dir";
    return false;
  }

  uint64_t s_FileSize{s_Dinode.size};
  std::vector<unsigned char> s_Data(s_FileSize, '\0');
  if (!PfsFileRead(p_Ctx, &s_Dinode, s_BlockList, s_FileSize, 0, s_Data.data(), s_FileSize)) {
    LOG(ERROR) << "Unable to read super root directory data";
    return false;
  }

  PfsParseDirEntries(p_Ctx, s_Data.data(), s_FileSize, [](pfs_context &p_Ctx, uint32_t p_Ino, pfs_entry_type p_Type, const std::string &p_Name) -> bool {
    UNUSED(p_Type);

    if (p_Name == "uroot") {
      p_Ctx.user_root_dir_ino = p_Ino;
      LOG(INFO) << "Found user root dir inode: " << p_Ino;
    } else if (p_Name == "blk_bitmap" || p_Name == "ino_bitmap" || p_Name == "block_addr_table" || p_Name == "flat_path_table" || p_Name == "collision_resolver") {
      // Internal filesystem metadata entries - log at verbose level only.
      VLOG(2) << "Found super root entry: " << p_Name << " (ino=" << p_Ino << ")";
    }

    return true; });

  if (p_Ctx.user_root_dir_ino == 0) {
    LOG(ERROR) << "User root directory inode not found in super root";
    return false;
  }

  return true;
}

// ============================================================================
// File extraction (PFS -> disk)
// ============================================================================

/*
 * @brief Extracts a single file from the PFS image to disk.
 *
 * Reads the file in PFS_CHUNK_SIZE (64 KiB) increments to limit peak memory
 * usage, although for save files this is largely academic. Compressed files
 * use `size_uncompressed` for the output size.
 *
 * @param p_Ctx        PFS context.
 * @param p_Ino        Inode number of the file.
 * @param p_OutputPath Destination path on the host filesystem.
 * @return true on success.
 */
bool PfsExtractFile(pfs_context &p_Ctx, uint32_t p_Ino, const std::string &p_OutputPath) {
  pfs_dinode s_Dinode;
  std::memset(&s_Dinode, 0, sizeof(s_Dinode));

  if (!PfsGetDinode(p_Ctx, p_Ino, &s_Dinode)) {
    LOG(ERROR) << "Unable to get dinode for ino " << p_Ino;
    return false;
  }

  std::vector<uint64_t> s_BlockList;
  if (!PfsGetBlockList(p_Ctx, &s_Dinode, s_BlockList)) {
    LOG(ERROR) << "Unable to get block list for ino " << p_Ino;
    return false;
  }

  uint64_t s_FileSize{0};
  if (s_Dinode.flags & PFS_FILE_COMPRESSED) {
    s_FileSize = s_Dinode.size_uncompressed;
  } else {
    s_FileSize = s_Dinode.size;
  }

  // Write the file in chunks.
  std::ofstream s_OutFile(p_OutputPath, std::ios::out | std::ios::binary | std::ios::trunc);
  if (!s_OutFile.good()) {
    LOG(ERROR) << "Unable to create output file: " << p_OutputPath;
    return false;
  }

  std::vector<unsigned char> s_Chunk(PFS_CHUNK_SIZE, '\0');
  uint64_t s_Offset{0};
  uint64_t s_SizeLeft{s_FileSize};

  while (s_SizeLeft != 0) {
    uint64_t s_CurSize{std::min(static_cast<uint64_t>(PFS_CHUNK_SIZE), s_SizeLeft)};

    if (!PfsFileRead(p_Ctx, &s_Dinode, s_BlockList, s_FileSize, s_Offset, s_Chunk.data(), s_CurSize)) {
      LOG(ERROR) << "Unable to read file data at offset " << Hex(s_Offset);
      s_OutFile.close();
      return false;
    }

    s_OutFile.write(reinterpret_cast<const char *>(s_Chunk.data()), s_CurSize);
    if (!s_OutFile.good()) {
      LOG(ERROR) << "Unable to write output file at offset " << Hex(s_Offset);
      s_OutFile.close();
      return false;
    }

    s_Offset += s_CurSize;
    s_SizeLeft -= s_CurSize;
  }

  s_OutFile.close();
  return true;
}

/*
 * @brief Processes a single directory entry for extraction.
 *
 * Skips "." and ".." entries, validates the path via IsPathSafe(), and
 * dispatches to either PfsUnpackDirectory() (for directories) or
 * PfsExtractFile() (for files).
 *
 * Entries with path-separator characters in their names are rejected as a
 * defense against directory-traversal attacks.
 *
 * @return true on success (or if the entry was intentionally skipped).
 */
bool PfsUnpackEntry(pfs_context &p_Ctx, uint32_t p_Ino, pfs_entry_type p_Type, const std::string &p_Name, const std::string &p_ParentDir, const std::string &p_OutputDir) {
  if (p_Name == "." || p_Name == "..") {
    return true;
  }

  // Reject names that embed path separators.
  if (p_Name.find('/') != std::string::npos || p_Name.find('\\') != std::string::npos) {
    LOG(ERROR) << "Skipping entry with invalid name: " << p_Name;
    return true;
  }

  std::string s_RelPath{p_ParentDir.empty() ? p_Name : p_ParentDir + "/" + p_Name};
  std::filesystem::path s_FullPathPath;
  if (!IsPathSafe(p_OutputDir, s_RelPath, &s_FullPathPath)) {
    LOG(ERROR) << "Entry would escape output directory, skipping: " << s_RelPath;
    return true;
  }
  std::string s_FullPath{s_FullPathPath.string()};

  if (p_Type == PFS_ENTRY_DIRECTORY) {
    LOG(INFO) << "Extracting directory: " << s_RelPath << "/";
    std::filesystem::create_directories(s_FullPath);
    return PfsUnpackDirectory(p_Ctx, p_Ino, s_RelPath, p_OutputDir);
  } else if (p_Type == PFS_ENTRY_FILE) {
    LOG(INFO) << "Extracting file: " << s_RelPath;

    // Ensure parent directories exist.
    std::filesystem::path s_ParentPath{std::filesystem::path(s_FullPath).parent_path()};
    if (!s_ParentPath.empty()) {
      std::filesystem::create_directories(s_ParentPath);
    }

    return PfsExtractFile(p_Ctx, p_Ino, s_FullPath);
  }

  return true;
}

/*
 * @brief Recursively extracts a directory and all its children.
 *
 * Reads the directory's data, parses its entries, and calls PfsUnpackEntry()
 * for each child. Failures on individual entries are logged but do not abort
 * the traversal - this maximises the number of files recovered from a
 * partially-corrupt image.
 */
bool PfsUnpackDirectory(pfs_context &p_Ctx, uint32_t p_Ino, const std::string &p_ParentDir, const std::string &p_OutputDir) {
  pfs_dinode s_Dinode;
  std::memset(&s_Dinode, 0, sizeof(s_Dinode));

  if (!PfsGetDinode(p_Ctx, p_Ino, &s_Dinode)) {
    LOG(ERROR) << "Unable to get dinode for directory ino " << p_Ino;
    return false;
  }

  std::vector<uint64_t> s_BlockList;
  if (!PfsGetBlockList(p_Ctx, &s_Dinode, s_BlockList)) {
    LOG(ERROR) << "Unable to get block list for directory ino " << p_Ino;
    return false;
  }

  uint64_t s_FileSize{s_Dinode.size};
  std::vector<unsigned char> s_Data(s_FileSize, '\0');
  if (!PfsFileRead(p_Ctx, &s_Dinode, s_BlockList, s_FileSize, 0, s_Data.data(), s_FileSize)) {
    LOG(ERROR) << "Unable to read directory data for ino " << p_Ino;
    return false;
  }

  std::string s_ParentDir{p_ParentDir};
  std::string s_OutputDir{p_OutputDir};

  PfsParseDirEntries(p_Ctx, s_Data.data(), s_FileSize, [&s_ParentDir, &s_OutputDir](pfs_context &p_Ctx, uint32_t p_Ino, pfs_entry_type p_Type, const std::string &p_Name) -> bool {
    if (!PfsUnpackEntry(p_Ctx, p_Ino, p_Type, p_Name, s_ParentDir, s_OutputDir)) {
      LOG(WARNING) << "Failed to extract: " << p_Name;
    }
    return true; // Continue regardless of individual failures.
  });

  return true;
}

/*
 * @brief Extracts the entire user-root directory tree to @p p_OutputDir.
 *
 * Entry point for the extraction pipeline. Creates the output directory and
 * delegates to PfsUnpackDirectory() starting from the user-root inode.
 */
bool PfsUnpackAll(pfs_context &p_Ctx, const std::string &p_OutputDir) {
  LOG(INFO) << "Extracting PFS to: " << p_OutputDir;
  std::filesystem::create_directories(p_OutputDir);
  return PfsUnpackDirectory(p_Ctx, p_Ctx.user_root_dir_ino, "", p_OutputDir);
}

// ============================================================================
// Block writing (encryption handled transparently)
// ============================================================================

/*
 * @brief Writes @p p_BlockCount basic blocks into the in-memory PFS image,
 *        encrypting them if the image is encrypted.
 *
 * The encryption path mirrors PfsReadBlocks(): each encdec-sector-sized chunk
 * is encrypted independently via AES-128-XTS before being written to the
 * context's data buffer. Unencrypted images receive a simple memory copy.
 *
 * @param p_Ctx        PFS context.
 * @param p_BlockNo    First block to write.
 * @param p_Data       Source data (plaintext).
 * @param p_BlockCount Number of blocks.
 * @return true on success.
 */
bool PfsWriteBlocks(pfs_context &p_Ctx, uint64_t p_BlockNo, const unsigned char *p_Data, uint64_t p_BlockCount) {
  uint64_t s_Offset{p_BlockNo << p_Ctx.basic_block_size_shift};
  uint64_t s_DataSize{p_BlockCount << p_Ctx.basic_block_size_shift};

  if (s_Offset + s_DataSize > p_Ctx.data.size()) {
    LOG(ERROR) << "PFS write out of bounds: offset=" << Hex(s_Offset) << " size=" << Hex(s_DataSize) << " total=" << Hex(p_Ctx.data.size());
    return false;
  }

  if (p_Ctx.is_encrypted) {
    // Encrypt using AES-XTS, sector by sector.
    uint64_t s_SectorSize{p_Ctx.encdec_sector_size};
    uint64_t s_SectorStart{s_Offset >> p_Ctx.encdec_sector_size_shift};

    for (uint64_t l_Pos{0}; l_Pos < s_DataSize; l_Pos += s_SectorSize) {
      uint64_t s_SectorNo{s_SectorStart + (l_Pos / s_SectorSize)};
      uint64_t s_CurSize{std::min(s_SectorSize, s_DataSize - l_Pos)};

      unsigned char s_Iv[0x10]; // Flawfinder: ignore - Fixed-size IV buffer
      std::memset(s_Iv, 0, sizeof(s_Iv));
      for (size_t i{0}; i < sizeof(s_SectorNo); i++) {
        s_Iv[i] = static_cast<unsigned char>((s_SectorNo >> (i * 8)) & 0xFF);
      }

      // Reuse the pre-built XTS key and scratch buffer from the context.
      if (AesEncryptXts(p_Ctx.xts_key.data(), p_Ctx.xts_key.size() / 2, s_Iv, p_Data + l_Pos, s_CurSize, p_Ctx.sector_scratch) != s_CurSize) {
        LOG(ERROR) << "XTS encryption failed at sector " << s_SectorNo;
        return false;
      }
      std::memmove(p_Ctx.data.data() + s_Offset + l_Pos, p_Ctx.sector_scratch.data(), s_CurSize);
    }
  } else {
    // Unencrypted - straight copy.
    std::memmove(p_Ctx.data.data() + s_Offset, p_Data, s_DataSize);
  }

  return true;
}

// ============================================================================
// File packing (disk -> PFS image)
// ============================================================================

/*
 * @brief Packs a single file from disk back into the PFS image.
 *
 * Reads the replacement file and writes it block-by-block into the pre-
 * allocated blocks. If the new file is larger than the allocated space, the
 * operation fails - no new block allocation is performed.
 *
 * When the file size has changed, the dinode's `size` field is updated in-
 * place via a read-modify-write of the dinode block. Blocks beyond the end of
 * the new file are zero-filled to avoid leaking stale data.
 *
 * Compressed files cannot be repacked (the PFSC format would need to be
 * regenerated).
 *
 * @param p_Ctx       PFS context.
 * @param p_Ino       Inode number of the file.
 * @param p_InputPath Path to the replacement file on disk.
 * @return true on success.
 */
bool PfsPackFile(pfs_context &p_Ctx, uint32_t p_Ino, const std::string &p_InputPath) {
  pfs_dinode s_Dinode;
  std::memset(&s_Dinode, 0, sizeof(s_Dinode));

  if (!PfsGetDinode(p_Ctx, p_Ino, &s_Dinode)) {
    LOG(ERROR) << "Unable to get dinode for ino " << p_Ino;
    return false;
  }

  if (s_Dinode.flags & PFS_FILE_COMPRESSED) {
    LOG(ERROR) << "Packing compressed files is not supported: " << p_InputPath;
    return false;
  }

  std::vector<uint64_t> s_BlockList;
  if (!PfsGetBlockList(p_Ctx, &s_Dinode, s_BlockList)) {
    LOG(ERROR) << "Unable to get block list for ino " << p_Ino;
    return false;
  }

  uint64_t s_OrigFileSize{s_Dinode.size};
  uint64_t s_AllocatedSize{s_BlockList.size() << p_Ctx.basic_block_size_shift};

  std::ifstream s_InFile(p_InputPath, std::ios::in | std::ios::binary);
  if (!s_InFile.good()) {
    LOG(ERROR) << "Unable to open input file: " << p_InputPath;
    return false;
  }
  uint64_t s_NewFileSize{std::filesystem::file_size(p_InputPath)};

  // Reject files that exceed the pre-allocated block space.
  if (s_NewFileSize > s_AllocatedSize) {
    LOG(ERROR) << "New file is too large for allocated blocks";
    LOG(ERROR) << "  File: " << p_InputPath;
    LOG(ERROR) << "  Allocated: " << s_AllocatedSize << " bytes (" << s_BlockList.size() << " blocks)";
    LOG(ERROR) << "  New size:  " << s_NewFileSize << " bytes";
    s_InFile.close();
    return false;
  }

  // --- Update the dinode if the file size changed ---------------------------
  if (s_NewFileSize != s_OrigFileSize) {
    LOG(WARNING) << "File size changed: " << p_InputPath;
    LOG(WARNING) << "  Original: " << s_OrigFileSize << " bytes";
    LOG(WARNING) << "  New:      " << s_NewFileSize << " bytes";

    // Read-modify-write the dinode block to update the size field.
    size_t s_Idx1{p_Ino / p_Ctx.inodes_per_block};
    size_t s_Idx2{p_Ino % p_Ctx.inodes_per_block};

    uint64_t s_DinodeBlockNo{0};
    if (!PfsGetBlockNoSino(p_Ctx, &p_Ctx.header->super_root_dinode, s_Idx1, &s_DinodeBlockNo)) {
      LOG(ERROR) << "Unable to get block number for dinode " << p_Ino;
      s_InFile.close();
      return false;
    }

    std::vector<unsigned char> s_DinodeBlock(p_Ctx.basic_block_size, '\0');
    if (!PfsReadBlocks(p_Ctx, s_DinodeBlockNo, s_DinodeBlock.data(), 1)) {
      LOG(ERROR) << "Unable to read dinode block for update";
      s_InFile.close();
      return false;
    }

    // Patch the size field within the block's copy of the dinode.
    pfs_dinode *s_DinodeInBlock{reinterpret_cast<pfs_dinode *>(s_DinodeBlock.data() + s_Idx2 * p_Ctx.dinode_struct_size)};
    s_DinodeInBlock->size = s_NewFileSize;

    // Write the modified dinode block back (re-encrypts if needed).
    if (!PfsWriteBlocks(p_Ctx, s_DinodeBlockNo, s_DinodeBlock.data(), 1)) {
      LOG(ERROR) << "Unable to write updated dinode block";
      s_InFile.close();
      return false;
    }
  }

  // --- Write file data block by block ---------------------------------------
  // Blocks beyond the end of the new file are zero-filled.
  std::vector<unsigned char> s_Block(p_Ctx.basic_block_size, '\0');
  uint64_t s_SizeLeft{s_NewFileSize};

  for (size_t i{0}; i < s_BlockList.size(); ++i) {
    std::memset(s_Block.data(), '\0', s_Block.size());
    uint64_t s_CurSize{std::min(static_cast<uint64_t>(p_Ctx.basic_block_size), s_SizeLeft)};

    if (s_CurSize > 0) {
      if (!s_InFile.read(reinterpret_cast<char *>(s_Block.data()), s_CurSize).good() && !s_InFile.eof()) { // Flawfinder: ignore - s_Block size is at least p_Ctx.basic_block_size, s_CurSize never exceeds that
        LOG(ERROR) << "Unable to read input file data at block " << i;
        s_InFile.close();
        return false;
      }
    }

    if (!PfsWriteBlocks(p_Ctx, s_BlockList[i], s_Block.data(), 1)) {
      LOG(ERROR) << "Unable to write block " << s_BlockList[i];
      s_InFile.close();
      return false;
    }

    if (s_SizeLeft >= static_cast<uint64_t>(p_Ctx.basic_block_size)) {
      s_SizeLeft -= p_Ctx.basic_block_size;
    } else {
      s_SizeLeft = 0;
    }
  }

  s_InFile.close();
  return true;
}

/*
 * @brief Processes a single directory entry for packing.
 *
 * Mirrors PfsUnpackEntry() but in the reverse direction: reads files from disk
 * and writes them into the PFS image. Missing files on disk are silently
 * skipped (the original PFS data is preserved).
 */
bool PfsPackEntry(pfs_context &p_Ctx, uint32_t p_Ino, pfs_entry_type p_Type, const std::string &p_Name, const std::string &p_ParentDir, const std::string &p_InputDir) {
  if (p_Name == "." || p_Name == "..") {
    return true;
  }

  std::string s_RelPath{p_ParentDir.empty() ? p_Name : p_ParentDir + "/" + p_Name};
  std::string s_FullPath{p_InputDir + "/" + s_RelPath};

  if (p_Type == PFS_ENTRY_DIRECTORY) {
    if (!std::filesystem::exists(s_FullPath)) {
      LOG(WARNING) << "Directory not found in input, skipping: " << s_RelPath;
      return true;
    }
    LOG(INFO) << "Packing directory: " << s_RelPath << "/";
    return PfsPackDirectory(p_Ctx, p_Ino, s_RelPath, p_InputDir);
  } else if (p_Type == PFS_ENTRY_FILE) {
    if (!std::filesystem::exists(s_FullPath)) {
      LOG(WARNING) << "File not found in input, keeping original: " << s_RelPath;
      return true;
    }
    LOG(INFO) << "Packing file: " << s_RelPath;
    return PfsPackFile(p_Ctx, p_Ino, s_FullPath);
  }

  return true;
}

/*
 * @brief Recursively packs a directory from disk into the PFS image.
 *
 * Reads the PFS directory structure (not the on-disk directory listing) and
 * for each entry, attempts to find a corresponding file/directory in @p
 * p_InputDir. This preserves the PFS directory structure exactly - new files
 * that exist on disk but not in the PFS are ignored.
 */
bool PfsPackDirectory(pfs_context &p_Ctx, uint32_t p_Ino, const std::string &p_ParentDir, const std::string &p_InputDir) {
  pfs_dinode s_Dinode;
  std::memset(&s_Dinode, 0, sizeof(s_Dinode));

  if (!PfsGetDinode(p_Ctx, p_Ino, &s_Dinode)) {
    LOG(ERROR) << "Unable to get dinode for directory ino " << p_Ino;
    return false;
  }

  std::vector<uint64_t> s_BlockList;
  if (!PfsGetBlockList(p_Ctx, &s_Dinode, s_BlockList)) {
    LOG(ERROR) << "Unable to get block list for directory ino " << p_Ino;
    return false;
  }

  uint64_t s_FileSize{s_Dinode.size};
  std::vector<unsigned char> s_Data(s_FileSize, '\0');
  if (!PfsFileRead(p_Ctx, &s_Dinode, s_BlockList, s_FileSize, 0, s_Data.data(), s_FileSize)) {
    LOG(ERROR) << "Unable to read directory data for ino " << p_Ino;
    return false;
  }

  std::string s_ParentDir{p_ParentDir};
  std::string s_InputDir{p_InputDir};

  PfsParseDirEntries(p_Ctx, s_Data.data(), s_FileSize, [&s_ParentDir, &s_InputDir](pfs_context &p_Ctx, uint32_t p_Ino, pfs_entry_type p_Type, const std::string &p_Name) -> bool {
    if (!PfsPackEntry(p_Ctx, p_Ino, p_Type, p_Name, s_ParentDir, s_InputDir)) {
      LOG(WARNING) << "Failed to pack: " << p_Name;
    }
    return true; // Continue regardless of individual failures.
  });

  return true;
}

/*
 * @brief Computes and stores HMAC-SHA256 block digests for all signed inodes.
 *
 * Signed PFS formats (PFS_FORMAT_32_SIGNED, PFS_FORMAT_64_SIGNED) store a per-
 * block HMAC-SHA256 digest in each block-map entry (pfs_sblock32 /
 * pfs_sblock64). This function iterates over every allocated inode, computes
 * the HMAC of each referenced encrypted data block, and writes the digest into
 * the corresponding block-map slot. It then signs the inode-table blocks
 * themselves, storing their digests in the header's super_root_dinode and in
 * the indirect block at block 1 (if present).
 *
 * Must be called **after** all data blocks have been encrypted in-place and
 * **after** PfsPackAll has written final file content.
 *
 * @param p_Ctx  PFS context (must have is_encrypted and is_signed set).
 * @return true on success.
 */
bool PfsSignAllBlocks(pfs_context &p_Ctx) {
  if (!p_Ctx.is_signed) {
    return true; // Nothing to do for unsigned formats.
  }

  LOG(INFO) << "Signing PFS blocks...";

  // Helper: compute HMAC-SHA256 of a block's decrypted (plaintext) data.
  // The PS4 signs the plaintext content, not the encrypted ciphertext.
  auto ComputeBlockHmac = [&p_Ctx](uint64_t p_BlockNo, std::vector<unsigned char> &p_Digest) -> bool {
    std::vector<unsigned char> s_PlainBlock(p_Ctx.basic_block_size, 0);
    if (!PfsReadBlocks(p_Ctx, p_BlockNo, s_PlainBlock.data(), 1)) {
      LOG(ERROR) << "Block " << p_BlockNo << " out of range for HMAC";
      return false;
    }
    return HmacSha256(p_Ctx.sig_hmac_key.data(), static_cast<int32_t>(p_Ctx.sig_hmac_key.size()), s_PlainBlock.data(), p_Ctx.basic_block_size, p_Digest); };

  uint64_t s_DinodeCount{p_Ctx.header->dinode_count};

  // --- Pass 1: Sign data blocks referenced by each regular inode ------------
  // For each used inode, read its dinode, compute the HMAC of each data block
  // (and indirect block) it references, store the digest in the dinode's
  // block-map entries, and write the dinode back.
  //
  // Process inodes grouped by inode-table block to minimize I/O.
  uint64_t s_InodeBlockCount{p_Ctx.header->super_root_dinode.sdi64.block_count};

  for (uint64_t s_InoBlockIdx{0}; s_InoBlockIdx < s_InodeBlockCount; ++s_InoBlockIdx) {
    uint64_t s_InoBlockNo{0};
    if (!PfsGetBlockNoSino(p_Ctx, &p_Ctx.header->super_root_dinode, s_InoBlockIdx, &s_InoBlockNo)) {
      LOG(ERROR) << "Unable to get inode block number for index " << s_InoBlockIdx;
      return false;
    }

    // Read the entire inode block (decrypted).
    std::vector<unsigned char> s_InoBlock(p_Ctx.basic_block_size, 0);
    if (!PfsReadBlocks(p_Ctx, s_InoBlockNo, s_InoBlock.data(), 1)) {
      LOG(ERROR) << "Unable to read inode block " << s_InoBlockNo;
      return false;
    }

    bool s_BlockModified{false};

    for (uint64_t s_InoInBlock{0}; s_InoInBlock < p_Ctx.inodes_per_block; ++s_InoInBlock) {
      uint64_t s_Ino{s_InoBlockIdx * p_Ctx.inodes_per_block + s_InoInBlock};
      if (s_Ino >= s_DinodeCount) {
        break;
      }

      pfs_dinode *s_Dinode{reinterpret_cast<pfs_dinode *>(s_InoBlock.data() + s_InoInBlock * p_Ctx.dinode_struct_size)};

      // Skip unused inodes (mode == 0).
      if (s_Dinode->mode == 0) {
        continue;
      }

      // Get the block list for this inode.
      std::vector<uint64_t> s_BlockList;
      if (!PfsGetBlockList(p_Ctx, s_Dinode, s_BlockList)) {
        LOG(ERROR) << "Unable to get block list for ino " << s_Ino;
        return false;
      }

      // Compute HMAC for each direct block.
      size_t s_DirectCount{std::min(s_BlockList.size(), static_cast<size_t>(PFS_DIRECT_BLOCK_MAX_COUNT))};
      for (size_t i{0}; i < s_DirectCount; ++i) {
        std::vector<unsigned char> s_Hmac;
        if (!ComputeBlockHmac(s_BlockList[i], s_Hmac)) {
          LOG(ERROR) << "Failed to compute HMAC for block " << s_BlockList[i] << " (ino " << s_Ino << ")";
          return false;
        }

        switch (p_Ctx.format) {
        case PFS_FORMAT_32_SIGNED:
          std::memmove(s_Dinode->sdi32.direct_blocks[i].digest, s_Hmac.data(), PFS_HASH_SIZE);
          break;
        case PFS_FORMAT_64_SIGNED:
          std::memmove(s_Dinode->sdi64.direct_blocks[i].digest, s_Hmac.data(), PFS_HASH_SIZE);
          break;
        default:
          break;
        }
        s_BlockModified = true;
      }

      // Handle indirect blocks for large files.
      if (s_BlockList.size() > PFS_DIRECT_BLOCK_MAX_COUNT) {
        uint64_t s_TotalOverflow{s_BlockList.size() - PFS_DIRECT_BLOCK_MAX_COUNT};
        uint64_t s_PtrsPerBlock{p_Ctx.indirect_ptrs_per_block};

        // --- Level-0 indirect block (indirect_blocks[0]) --------------------
        uint64_t s_Ind0BlockNo{0};
        switch (p_Ctx.format) {
        case PFS_FORMAT_32_SIGNED:
          s_Ind0BlockNo = s_Dinode->sdi32.indirect_blocks[0].block_no;
          break;
        case PFS_FORMAT_64_SIGNED:
          s_Ind0BlockNo = s_Dinode->sdi64.indirect_blocks[0].block_no;
          break;
        default:
          break;
        }

        if (s_Ind0BlockNo != 0) {
          std::vector<unsigned char> s_IndBlock(p_Ctx.basic_block_size, 0);
          if (!PfsReadBlocks(p_Ctx, s_Ind0BlockNo, s_IndBlock.data(), 1)) {
            LOG(ERROR) << "Unable to read indirect block " << s_Ind0BlockNo;
            return false;
          }

          // Sign at most indirect_ptrs_per_block entries from the level-0 indirect block.
          uint64_t s_L0Count{std::min(s_TotalOverflow, s_PtrsPerBlock)};
          for (uint64_t j{0}; j < s_L0Count; ++j) {
            std::vector<unsigned char> s_Hmac;
            if (!ComputeBlockHmac(s_BlockList[PFS_DIRECT_BLOCK_MAX_COUNT + j], s_Hmac)) {
              LOG(ERROR) << "Failed to compute HMAC for overflow block " << s_BlockList[PFS_DIRECT_BLOCK_MAX_COUNT + j];
              return false;
            }
            switch (p_Ctx.format) {
            case PFS_FORMAT_32_SIGNED:
              std::memmove(reinterpret_cast<pfs_sblock32 *>(s_IndBlock.data())[j].digest, s_Hmac.data(), PFS_HASH_SIZE);
              break;
            case PFS_FORMAT_64_SIGNED:
              std::memmove(reinterpret_cast<pfs_sblock64 *>(s_IndBlock.data())[j].digest, s_Hmac.data(), PFS_HASH_SIZE);
              break;
            default:
              break;
            }
          }

          // Write the level-0 indirect block back (re-encrypts it).
          if (!PfsWriteBlocks(p_Ctx, s_Ind0BlockNo, s_IndBlock.data(), 1)) {
            LOG(ERROR) << "Failed to write signed indirect block " << s_Ind0BlockNo;
            return false;
          }

          // Compute the HMAC of the encrypted indirect block itself.
          std::vector<unsigned char> s_Ind0Hmac;
          if (!ComputeBlockHmac(s_Ind0BlockNo, s_Ind0Hmac)) {
            LOG(ERROR) << "Failed to compute HMAC for indirect block " << s_Ind0BlockNo;
            return false;
          }
          switch (p_Ctx.format) {
          case PFS_FORMAT_32_SIGNED:
            std::memmove(s_Dinode->sdi32.indirect_blocks[0].digest, s_Ind0Hmac.data(), PFS_HASH_SIZE);
            break;
          case PFS_FORMAT_64_SIGNED:
            std::memmove(s_Dinode->sdi64.indirect_blocks[0].digest, s_Ind0Hmac.data(), PFS_HASH_SIZE);
            break;
          default:
            break;
          }
          s_BlockModified = true;
        }

        // --- Level-1 indirect block (indirect_blocks[1]) --------------------
        // Needed when overflow entries exceed what fits in the level-0 block.
        if (s_TotalOverflow > s_PtrsPerBlock) {
          uint64_t s_Ind1BlockNo{0};
          switch (p_Ctx.format) {
          case PFS_FORMAT_32_SIGNED:
            s_Ind1BlockNo = s_Dinode->sdi32.indirect_blocks[1].block_no;
            break;
          case PFS_FORMAT_64_SIGNED:
            s_Ind1BlockNo = s_Dinode->sdi64.indirect_blocks[1].block_no;
            break;
          default:
            break;
          }

          if (s_Ind1BlockNo != 0) {
            std::vector<unsigned char> s_L1Block(p_Ctx.basic_block_size, 0);
            if (!PfsReadBlocks(p_Ctx, s_Ind1BlockNo, s_L1Block.data(), 1)) {
              LOG(ERROR) << "Unable to read level-1 indirect block " << s_Ind1BlockNo;
              return false;
            }

            uint64_t s_Remaining{s_TotalOverflow - s_PtrsPerBlock};
            uint64_t s_BlockListIdx{PFS_DIRECT_BLOCK_MAX_COUNT + s_PtrsPerBlock};

            // Iterate over the sub-block pointers in the level-1 indirect block.
            for (uint64_t sb{0}; sb < s_PtrsPerBlock && s_Remaining > 0; ++sb) {
              uint64_t s_SubBlockNo{0};
              switch (p_Ctx.format) {
              case PFS_FORMAT_32_SIGNED:
                s_SubBlockNo = reinterpret_cast<pfs_sblock32 *>(s_L1Block.data())[sb].block_no;
                break;
              case PFS_FORMAT_64_SIGNED:
                s_SubBlockNo = reinterpret_cast<pfs_sblock64 *>(s_L1Block.data())[sb].block_no;
                break;
              default:
                break;
              }
              if (s_SubBlockNo == 0) {
                break;
              }

              // Read the level-0 sub-block.
              std::vector<unsigned char> s_SubBlock(p_Ctx.basic_block_size, 0);
              if (!PfsReadBlocks(p_Ctx, s_SubBlockNo, s_SubBlock.data(), 1)) {
                LOG(ERROR) << "Unable to read level-0 sub-block " << s_SubBlockNo;
                return false;
              }

              uint64_t s_EntriesInSub{std::min(s_Remaining, s_PtrsPerBlock)};
              for (uint64_t j{0}; j < s_EntriesInSub; ++j) {
                std::vector<unsigned char> s_Hmac;
                if (!ComputeBlockHmac(s_BlockList[s_BlockListIdx + j], s_Hmac)) {
                  LOG(ERROR) << "Failed to compute HMAC for L1 overflow block " << s_BlockList[s_BlockListIdx + j];
                  return false;
                }
                switch (p_Ctx.format) {
                case PFS_FORMAT_32_SIGNED:
                  std::memmove(reinterpret_cast<pfs_sblock32 *>(s_SubBlock.data())[j].digest, s_Hmac.data(), PFS_HASH_SIZE);
                  break;
                case PFS_FORMAT_64_SIGNED:
                  std::memmove(reinterpret_cast<pfs_sblock64 *>(s_SubBlock.data())[j].digest, s_Hmac.data(), PFS_HASH_SIZE);
                  break;
                default:
                  break;
                }
              }

              // Write the level-0 sub-block back.
              if (!PfsWriteBlocks(p_Ctx, s_SubBlockNo, s_SubBlock.data(), 1)) {
                LOG(ERROR) << "Failed to write signed level-0 sub-block " << s_SubBlockNo;
                return false;
              }

              // Compute HMAC of the encrypted level-0 sub-block and store in L1.
              std::vector<unsigned char> s_SubHmac;
              if (!ComputeBlockHmac(s_SubBlockNo, s_SubHmac)) {
                LOG(ERROR) << "Failed to compute HMAC for level-0 sub-block " << s_SubBlockNo;
                return false;
              }
              switch (p_Ctx.format) {
              case PFS_FORMAT_32_SIGNED:
                std::memmove(reinterpret_cast<pfs_sblock32 *>(s_L1Block.data())[sb].digest, s_SubHmac.data(), PFS_HASH_SIZE);
                break;
              case PFS_FORMAT_64_SIGNED:
                std::memmove(reinterpret_cast<pfs_sblock64 *>(s_L1Block.data())[sb].digest, s_SubHmac.data(), PFS_HASH_SIZE);
                break;
              default:
                break;
              }

              s_BlockListIdx += s_EntriesInSub;
              s_Remaining -= s_EntriesInSub;
            }

            // Write the level-1 indirect block back.
            if (!PfsWriteBlocks(p_Ctx, s_Ind1BlockNo, s_L1Block.data(), 1)) {
              LOG(ERROR) << "Failed to write signed level-1 indirect block " << s_Ind1BlockNo;
              return false;
            }

            // Compute HMAC of the encrypted level-1 indirect block.
            std::vector<unsigned char> s_Ind1Hmac;
            if (!ComputeBlockHmac(s_Ind1BlockNo, s_Ind1Hmac)) {
              LOG(ERROR) << "Failed to compute HMAC for level-1 indirect block " << s_Ind1BlockNo;
              return false;
            }
            switch (p_Ctx.format) {
            case PFS_FORMAT_32_SIGNED:
              std::memmove(s_Dinode->sdi32.indirect_blocks[1].digest, s_Ind1Hmac.data(), PFS_HASH_SIZE);
              break;
            case PFS_FORMAT_64_SIGNED:
              std::memmove(s_Dinode->sdi64.indirect_blocks[1].digest, s_Ind1Hmac.data(), PFS_HASH_SIZE);
              break;
            default:
              break;
            }
            s_BlockModified = true;
          }
        }
      }
    }

    // Write the modified inode block back.
    if (s_BlockModified) {
      if (!PfsWriteBlocks(p_Ctx, s_InoBlockNo, s_InoBlock.data(), 1)) {
        LOG(ERROR) << "Failed to write signed inode block " << s_InoBlockNo;
        return false;
      }
    }
  }

  // --- Pass 2: Sign inode-table blocks and update super_root_dinode ---------
  // Now that all inode blocks have been written (with data-block digests),
  // their encrypted ciphertext is final. Compute the HMAC of each inode block
  // and store it in the header's super_root_dinode.

  // Direct inode blocks (first 12).
  for (uint64_t i{0}; i < std::min(s_InodeBlockCount, static_cast<uint64_t>(PFS_DIRECT_BLOCK_MAX_COUNT)); ++i) {
    uint64_t s_BlockNo{p_Ctx.header->super_root_dinode.sdi64.direct_blocks[i].block_no};
    std::vector<unsigned char> s_Hmac;
    if (!ComputeBlockHmac(s_BlockNo, s_Hmac)) {
      LOG(ERROR) << "Failed to compute HMAC for inode block " << s_BlockNo;
      return false;
    }
    std::memmove(p_Ctx.header->super_root_dinode.sdi64.direct_blocks[i].digest, s_Hmac.data(), PFS_HASH_SIZE);
  }

  // Overflow inode blocks (block 13+ via the indirect block at block 1).
  if (s_InodeBlockCount > PFS_DIRECT_BLOCK_MAX_COUNT) {
    uint64_t s_IndBlockNo{p_Ctx.header->super_root_dinode.sdi64.indirect_blocks[0].block_no};

    // Read the indirect block (decrypt).
    std::vector<unsigned char> s_IndBlock(p_Ctx.basic_block_size, 0);
    if (!PfsReadBlocks(p_Ctx, s_IndBlockNo, s_IndBlock.data(), 1)) {
      LOG(ERROR) << "Unable to read super-root indirect block for signing";
      return false;
    }

    uint64_t s_OverflowCount{s_InodeBlockCount - PFS_DIRECT_BLOCK_MAX_COUNT};
    for (uint64_t i{0}; i < s_OverflowCount; ++i) {
      uint64_t s_OvfBlockNo{0};
      unsigned char *s_DigestPtr{nullptr};
      switch (p_Ctx.format) {
      case PFS_FORMAT_32: {
        pfs_block32 *e{reinterpret_cast<pfs_block32 *>(s_IndBlock.data()) + i};
        s_OvfBlockNo = e->block_no;
        break;
      }
      case PFS_FORMAT_32_SIGNED: {
        pfs_sblock32 *e{reinterpret_cast<pfs_sblock32 *>(s_IndBlock.data()) + i};
        s_OvfBlockNo = e->block_no;
        s_DigestPtr = e->digest;
        break;
      }
      case PFS_FORMAT_64: {
        pfs_block64 *e{reinterpret_cast<pfs_block64 *>(s_IndBlock.data()) + i};
        s_OvfBlockNo = e->block_no;
        break;
      }
      case PFS_FORMAT_64_SIGNED: {
        pfs_sblock64 *e{reinterpret_cast<pfs_sblock64 *>(s_IndBlock.data()) + i};
        s_OvfBlockNo = e->block_no;
        s_DigestPtr = e->digest;
        break;
      }
      }
      std::vector<unsigned char> s_Hmac;
      if (!ComputeBlockHmac(s_OvfBlockNo, s_Hmac)) {
        LOG(ERROR) << "Failed to compute HMAC for overflow inode block " << s_OvfBlockNo;
        return false;
      }
      if (s_DigestPtr != nullptr) {
        std::memmove(s_DigestPtr, s_Hmac.data(), PFS_HASH_SIZE);
      }
    }

    // Write the indirect block back (re-encrypts).
    if (!PfsWriteBlocks(p_Ctx, s_IndBlockNo, s_IndBlock.data(), 1)) {
      LOG(ERROR) << "Failed to write signed super-root indirect block";
      return false;
    }

    // Compute the HMAC of the encrypted indirect block itself.
    std::vector<unsigned char> s_IndHmac;
    if (!ComputeBlockHmac(s_IndBlockNo, s_IndHmac)) {
      LOG(ERROR) << "Failed to compute HMAC for indirect block " << s_IndBlockNo;
      return false;
    }
    std::memmove(p_Ctx.header->super_root_dinode.sdi64.indirect_blocks[0].digest, s_IndHmac.data(), PFS_HASH_SIZE);
  }

  LOG(INFO) << "Block signing complete";
  return true;
}

/*
 * @brief Packs the entire user-root directory tree from @p p_InputDir into the
 *        PFS image.
 *
 * Entry point for the packing pipeline. Delegates to PfsPackDirectory()
 * starting from the user-root inode.
 */
bool PfsPackAll(pfs_context &p_Ctx, const std::string &p_InputDir) {
  LOG(INFO) << "Packing PFS from: " << p_InputDir;
  return PfsPackDirectory(p_Ctx, p_Ctx.user_root_dir_ino, "", p_InputDir);
}

// ============================================================================
// PFS image creation from scratch
// ============================================================================

/*
 * @brief Information about a single file or directory to include in a new PFS
 *        image.
 *
 * Populated during the input-directory scan and consumed by the image builder
 * to allocate inodes and data blocks.
 */
struct PfsNewEntry {
  std::string name;               /**< Filename (leaf only, not a path). */
  std::string full_path;          /**< Full host-filesystem path. */
  std::string rel_path;           /**< Relative path within the input directory. */
  bool is_dir;                    /**< True if this entry is a directory. */
  uint64_t file_size;             /**< File size in bytes (0 for directories). */
  uint32_t ino;                   /**< Assigned inode number. */
  uint32_t parent_ino;            /**< Inode number of the parent directory. */
  std::vector<uint32_t> children; /**< Inode numbers of children (dirs only). */
};

/*
 * @brief Recursively scans a directory and populates a flat list of PfsNewEntry.
 *
 * Inode numbers are assigned sequentially starting from @p p_NextIno. The
 * parent_ino of each entry is set to @p p_ParentIno.
 *
 * @param p_BasePath   Root of the scan (for computing relative paths).
 * @param p_Dir        Directory to scan.
 * @param p_ParentIno  Inode number of the parent directory.
 * @param p_ParentIdx  Index of the parent entry in @p p_Entries (for adding children).
 * @param p_NextIno    [in/out] Next available inode number.
 * @param p_Entries    [out] Flat list of all entries.
 * @return true on success.
 */
static bool ScanDirectory(const std::string &p_BasePath, const std::string &p_Dir, uint32_t p_ParentIno, size_t p_ParentIdx, uint32_t &p_NextIno, std::vector<PfsNewEntry> &p_Entries, const std::map<std::string, uint32_t> *p_InodeMap = nullptr, const std::map<std::string, std::vector<std::string>> *p_DirChildOrder = nullptr) {
  // Collect all entries from the directory.
  std::vector<std::filesystem::directory_entry> s_Sorted{std::filesystem::directory_iterator(p_Dir), std::filesystem::directory_iterator{}};

  if (p_InodeMap != nullptr && !p_InodeMap->empty()) {
    // Sort by the inode number from the map (entries not in the map go last).
    std::sort(s_Sorted.begin(), s_Sorted.end(), [&p_BasePath, &p_InodeMap](const std::filesystem::directory_entry &a, const std::filesystem::directory_entry &b) {
      std::string s_RelA{std::filesystem::relative(a.path(), p_BasePath).string()};
      std::string s_RelB{std::filesystem::relative(b.path(), p_BasePath).string()};
      auto itA{p_InodeMap->find(s_RelA)};
      auto itB{p_InodeMap->find(s_RelB)};
      uint32_t s_InoA{itA != p_InodeMap->end() ? itA->second : 0xFFFFFFFF};
      uint32_t s_InoB{itB != p_InodeMap->end() ? itB->second : 0xFFFFFFFF};
      return s_InoA < s_InoB; });
  } else {
    // Default: sort alphabetically for deterministic ordering.
    std::sort(s_Sorted.begin(), s_Sorted.end(), [](const std::filesystem::directory_entry &a, const std::filesystem::directory_entry &b) { return a.path().filename().string() < b.path().filename().string(); });
  }

  for (std::filesystem::directory_entry &e : s_Sorted) {
    PfsNewEntry s_Entry;
    s_Entry.name = e.path().filename().string();
    s_Entry.full_path = e.path().string();
    s_Entry.rel_path = std::filesystem::relative(e.path(), p_BasePath).string();
    s_Entry.is_dir = e.is_directory();
    s_Entry.file_size = s_Entry.is_dir ? 0 : static_cast<uint64_t>(e.file_size());

    // Use inode from the map if available, otherwise auto-assign.
    if (p_InodeMap != nullptr) {
      auto it{p_InodeMap->find(s_Entry.rel_path)};
      if (it != p_InodeMap->end()) {
        s_Entry.ino = it->second;
        // Keep p_NextIno ahead of the highest assigned inode.
        if (s_Entry.ino >= p_NextIno) {
          p_NextIno = s_Entry.ino + 1;
        }
      } else {
        s_Entry.ino = p_NextIno++;
      }
    } else {
      s_Entry.ino = p_NextIno++;
    }
    s_Entry.parent_ino = p_ParentIno;

    size_t s_MyIdx{p_Entries.size()};
    p_Entries[p_ParentIdx].children.push_back(s_Entry.ino);
    p_Entries.push_back(std::move(s_Entry));

    if (p_Entries[s_MyIdx].is_dir) {
      if (!ScanDirectory(p_BasePath, p_Entries[s_MyIdx].full_path, p_Entries[s_MyIdx].ino, s_MyIdx, p_NextIno, p_Entries, p_InodeMap, p_DirChildOrder)) {
        return false;
      }
    }
  }

  // If a directory child ordering map is provided, reorder children of the
  // current parent to match the specified order.
  if (p_DirChildOrder != nullptr && !p_DirChildOrder->empty()) {
    // Determine the parent's relative path for lookup.
    std::string s_ParentRelPath;
    if (p_ParentIdx < p_Entries.size()) {
      s_ParentRelPath = p_Entries[p_ParentIdx].rel_path;
    }
    auto it{p_DirChildOrder->find(s_ParentRelPath)};
    if (it != p_DirChildOrder->end()) {
      const std::vector<std::string> &s_Order{it->second};
      std::vector<uint32_t> &s_Children{p_Entries[p_ParentIdx].children};
      std::vector<uint32_t> s_Reordered;
      s_Reordered.reserve(s_Children.size());

      for (const std::string &s_Name : s_Order) {
        // Find the child inode with this name.
        for (uint32_t l_ChildIno : s_Children) {
          auto childIt{std::find_if(p_Entries.begin(), p_Entries.end(), [l_ChildIno](const PfsNewEntry &entry) { return entry.ino == l_ChildIno; })};
          if (childIt != p_Entries.end() && childIt->name == s_Name) {
            s_Reordered.push_back(l_ChildIno);
            break;
          }
        }
      }
      // Append any children not in the order list.
      for (uint32_t l_ChildIno : s_Children) {
        if (std::find(s_Reordered.begin(), s_Reordered.end(), l_ChildIno) == s_Reordered.end()) {
          s_Reordered.push_back(l_ChildIno);
        }
      }
      s_Children = std::move(s_Reordered);
    }
  }

  return true;
}

/*
 * @brief Serialises a single PFS directory entry into a buffer.
 *
 * The entry is padded to an 8-byte boundary as required by the PFS format.
 *
 * @param p_Ino       Inode number of the entry.
 * @param p_Type      Entry type (file, directory, ".", "..").
 * @param p_Name      Entry name (NULL terminator is appended).
 * @param[out] p_Out  Byte vector to append the serialised entry to.
 */
static void SerializeDirEntry(uint32_t p_Ino, pfs_entry_type p_Type, const std::string &p_Name, std::vector<unsigned char> &p_Out) {
  // Header: ino(4) + type(4) + name_size(4) + entry_size(4) = 16 bytes minimum
  uint32_t s_NameSize{static_cast<uint32_t>(p_Name.size())};
  // entry_size = header(16) + name_size + 1 (NUL) + padding to 8-byte boundary
  uint32_t s_RawSize{16 + s_NameSize + 1};
  uint32_t s_EntrySize{(s_RawSize + 7) & ~7u}; // Round up to 8-byte boundary

  size_t s_Off{p_Out.size()};
  p_Out.resize(s_Off + s_EntrySize, 0);

  unsigned char *s_Ptr{p_Out.data() + s_Off};
  std::memmove(s_Ptr + 0, &p_Ino, 4);
  uint32_t s_Type{static_cast<uint32_t>(p_Type)};
  std::memmove(s_Ptr + 4, &s_Type, 4);
  std::memmove(s_Ptr + 8, &s_NameSize, 4);
  std::memmove(s_Ptr + 12, &s_EntrySize, 4);
  std::memmove(s_Ptr + 16, p_Name.data(), s_NameSize);
  // NULL terminator and padding are already zero from the resize.
}

/*
 * @brief Builds the directory-entry data blob for a given directory.
 *
 * Includes "." and ".." entries followed by entries for each child.
 */
static std::vector<unsigned char> BuildDirEntryData(uint32_t p_SelfIno, uint32_t p_ParentIno, const std::vector<PfsNewEntry> &p_AllEntries, const std::vector<uint32_t> &p_ChildInos) {
  std::vector<unsigned char> s_Data;

  // The super-root directory (inode 0) does not contain "." and ".." entries.
  // PfsParseDirEntries treats ino==0 as a sentinel (end-of-entries), so a "."
  // entry with ino=0 would terminate parsing before "uroot" is reached.
  if (p_SelfIno != 0) {
    // "." entry
    SerializeDirEntry(p_SelfIno, PFS_ENTRY_THIS, ".", s_Data);
    // ".." entry
    SerializeDirEntry(p_ParentIno, PFS_ENTRY_PARENT, "..", s_Data);
  }

  // Child entries
  for (uint32_t l_ChildIno : p_ChildInos) {
    // Find the child entry by inode number using std::find_if rather than a
    // manual loop.
    std::vector<pfs::PfsNewEntry>::const_iterator it{std::find_if(p_AllEntries.begin(), p_AllEntries.end(), [l_ChildIno](const PfsNewEntry &e) { return e.ino == l_ChildIno; })};
    if (it != p_AllEntries.end()) {
      pfs_entry_type s_Type{it->is_dir ? PFS_ENTRY_DIRECTORY : PFS_ENTRY_FILE};
      SerializeDirEntry(it->ino, s_Type, it->name, s_Data);
    }
  }

  return s_Data;
}

/*
 * @brief Validates that @p p_BasicBlockSize is a supported power-of-two in
 *        [PFS_MIN_BLOCK_SIZE, PFS_MAX_BLOCK_SIZE].
 */
// Forward declaration of CreateImageFromEntries - shared core used by both
// PfsCreateImage overloads.
static bool CreateImageFromEntries(std::vector<PfsNewEntry> &s_Entries, uint32_t s_NextIno, const std::string &p_InputDir, uint32_t p_BasicBlockSize, size_t s_DinodeStructSize, size_t s_InodesPerBlock, pfs_format p_Format, bool p_IsEncrypted, bool p_IsSigned, uint32_t p_SdKeyVer, const std::vector<unsigned char> &p_CryptSeed, uint32_t p_NumBlocks, std::vector<unsigned char> &p_ImageData, const PfsBlockLayoutMap *p_BlockLayout, PfsImageLayout *p_Layout = nullptr);

static bool ValidateBasicBlockSize(uint32_t p_BasicBlockSize) {
  size_t s_TestBlockSize{PFS_MIN_BLOCK_SIZE};
  while (s_TestBlockSize <= PFS_MAX_BLOCK_SIZE) {
    if (s_TestBlockSize == p_BasicBlockSize) {
      return true;
    }
    s_TestBlockSize *= 2;
  }
  return false;
}

/*
 * @brief Returns the dinode struct size for @p p_Format, or 0 on error.
 */
static size_t DinodeStructSizeForFormat(pfs_format p_Format) {
  switch (p_Format) {
  case PFS_FORMAT_32:
    return PFS_DINODE_TOP_STRUCT_SIZE + PFS_DINODE32_STRUCT_SIZE;
  case PFS_FORMAT_32_SIGNED:
    return PFS_DINODE_TOP_STRUCT_SIZE + PFS_SDINODE32_STRUCT_SIZE;
  case PFS_FORMAT_64:
    return PFS_DINODE_TOP_STRUCT_SIZE + PFS_DINODE64_STRUCT_SIZE;
  case PFS_FORMAT_64_SIGNED:
    return PFS_DINODE_TOP_STRUCT_SIZE + PFS_SDINODE64_STRUCT_SIZE;
  default:
    return 0;
  }
}

/*
 * @brief Returns the block-pointer entry size for @p p_Format, or 0 on error.
 */
static size_t BlockInfoStructSizeForFormat(pfs_format p_Format) {
  switch (p_Format) {
  case PFS_FORMAT_32:
    return sizeof(pfs_block32);
  case PFS_FORMAT_32_SIGNED:
    return sizeof(pfs_sblock32);
  case PFS_FORMAT_64:
    return sizeof(pfs_block64);
  case PFS_FORMAT_64_SIGNED:
    return sizeof(pfs_sblock64);
  default:
    return 0;
  }
}

uint64_t PfsEstimateImageBlocks(const std::string &p_InputDir, uint32_t p_BasicBlockSize, pfs_format p_Format) {
  if (!ValidateBasicBlockSize(p_BasicBlockSize)) {
    LOG(ERROR) << "PfsEstimateImageBlocks: unsupported basic block size: " << Hex(p_BasicBlockSize);
    return 0;
  }

  if (!std::filesystem::is_directory(p_InputDir)) {
    LOG(ERROR) << "PfsEstimateImageBlocks: input directory does not exist: " << p_InputDir;
    return 0;
  }

  size_t s_DinodeStructSize{DinodeStructSizeForFormat(p_Format)};
  if (s_DinodeStructSize == 0) {
    LOG(ERROR) << "PfsEstimateImageBlocks: unsupported PFS format: " << static_cast<int>(p_Format);
    return 0;
  }
  size_t s_InodesPerBlock{p_BasicBlockSize / s_DinodeStructSize};
  if (s_InodesPerBlock == 0) {
    LOG(ERROR) << "PfsEstimateImageBlocks: block size too small for the chosen PFS format";
    return 0;
  }

  // Scan directory (same structure as PfsCreateImage).
  std::vector<PfsNewEntry> s_Entries;
  {
    PfsNewEntry s_SuperRoot;
    s_SuperRoot.name = "";
    s_SuperRoot.is_dir = true;
    s_SuperRoot.file_size = 0;
    s_SuperRoot.ino = 0;
    s_SuperRoot.parent_ino = 0;
    s_SuperRoot.children.push_back(1);
    s_Entries.push_back(std::move(s_SuperRoot));

    PfsNewEntry s_UserRoot;
    s_UserRoot.name = "uroot";
    s_UserRoot.full_path = p_InputDir;
    s_UserRoot.is_dir = true;
    s_UserRoot.file_size = 0;
    s_UserRoot.ino = 1;
    s_UserRoot.parent_ino = 1;
    s_Entries.push_back(std::move(s_UserRoot));
  }

  // Reserve system metadata inodes (same layout as PfsCreateImage).
  {
    PfsNewEntry s_BlkBitmap;
    s_BlkBitmap.name = "blk_bitmap";
    s_BlkBitmap.is_dir = false;
    s_BlkBitmap.file_size = 0;
    s_BlkBitmap.ino = 2;
    s_BlkBitmap.parent_ino = 0;
    s_Entries[0].children.push_back(2);
    s_Entries.push_back(std::move(s_BlkBitmap));

    PfsNewEntry s_BadBlkBitmap{};
    s_BadBlkBitmap.name = "badblk_bitmap";
    s_BadBlkBitmap.ino = 3;
    s_Entries[0].children.push_back(3);
    s_Entries.push_back(std::move(s_BadBlkBitmap));

    PfsNewEntry s_InoBitmap;
    s_InoBitmap.name = "ino_bitmap";
    s_InoBitmap.is_dir = false;
    s_InoBitmap.file_size = 0;
    s_InoBitmap.ino = 4;
    s_InoBitmap.parent_ino = 0;
    s_Entries[0].children.push_back(4);
    s_Entries.push_back(std::move(s_InoBitmap));

    PfsNewEntry s_BlockAddrTable;
    s_BlockAddrTable.name = "block_addr_table";
    s_BlockAddrTable.is_dir = false;
    s_BlockAddrTable.file_size = 0;
    s_BlockAddrTable.ino = 5;
    s_BlockAddrTable.parent_ino = 0;
    s_Entries[0].children.push_back(5);
    s_Entries.push_back(std::move(s_BlockAddrTable));
  }

  uint32_t s_NextIno{6}; // Start user inodes after system metadata
  if (!ScanDirectory(p_InputDir, p_InputDir, 1, 1, s_NextIno, s_Entries)) {
    LOG(ERROR) << "PfsEstimateImageBlocks: failed to scan input directory";
    return 0;
  }

  uint32_t s_TotalInodes{s_NextIno};
  // Apply the same minimum inode count as PfsCreateImage (save-data formats only).
  bool s_IsSaveFormat{p_Format == PFS_FORMAT_32_SIGNED || p_Format == PFS_FORMAT_64_SIGNED};
  if (s_IsSaveFormat && s_TotalInodes < PFS_SAVE_MIN_DINODE_COUNT) {
    s_TotalInodes = PFS_SAVE_MIN_DINODE_COUNT;
  }
  uint64_t s_InodeBlockCount{(s_TotalInodes + s_InodesPerBlock - 1) / s_InodesPerBlock};

  size_t s_BlockInfoStructSize{BlockInfoStructSizeForFormat(p_Format)};
  if (s_BlockInfoStructSize == 0) {
    return 0;
  }
  size_t s_PtrsPerIndirectBlock{p_BasicBlockSize / s_BlockInfoStructSize};

  // Compute data blocks + indirect blocks for each entry.
  uint64_t s_TotalDataBlocks{0};
  uint64_t s_IndirectBlocksNeeded{0};
  for (const PfsNewEntry &e : s_Entries) {
    uint64_t s_Size{0};
    if (e.is_dir) {
      std::vector<unsigned char> s_DirData{BuildDirEntryData(e.ino, e.parent_ino, s_Entries, e.children)};
      s_Size = s_DirData.size();
    } else {
      s_Size = e.file_size;
    }
    uint64_t s_BlockCount{(s_Size + p_BasicBlockSize - 1) / p_BasicBlockSize};
    if (s_BlockCount == 0) {
      s_BlockCount = 1;
    }
    s_TotalDataBlocks += s_BlockCount;
    if (s_BlockCount > PFS_DIRECT_BLOCK_MAX_COUNT) {
      uint64_t s_Overflow{s_BlockCount - PFS_DIRECT_BLOCK_MAX_COUNT};
      uint64_t s_Level0{(s_Overflow + s_PtrsPerIndirectBlock - 1) / s_PtrsPerIndirectBlock};
      if (s_Level0 == 1) {
        s_IndirectBlocksNeeded += 1;
      } else {
        s_IndirectBlocksNeeded += s_Level0 + 1;
      }
    }
  }
  s_TotalDataBlocks += s_IndirectBlocksNeeded;

  // Include the primary header, super-root indirect block and any backup.
  const bool s_HasBackup{p_Format == PFS_FORMAT_32_SIGNED && p_BasicBlockSize == 0x8000};
  return 2 + s_InodeBlockCount + s_TotalDataBlocks + s_HasBackup;
}

bool PfsCreateImage(const std::string &p_InputDir, uint32_t p_BasicBlockSize, pfs_format p_Format, bool p_IsEncrypted, bool p_IsSigned, uint32_t p_SdKeyVer, const std::vector<unsigned char> &p_CryptSeed, uint32_t p_NumBlocks, std::vector<unsigned char> &p_ImageData, PfsImageLayout *p_Layout) {
  // --- Validate basic block size --------------------------------------------
  if (!ValidateBasicBlockSize(p_BasicBlockSize)) {
    LOG(ERROR) << "Unsupported basic block size: " << Hex(p_BasicBlockSize);
    return false;
  }

  if (p_CryptSeed.size() != 16) {
    LOG(ERROR) << "Crypt seed must be 16 bytes, got " << p_CryptSeed.size();
    return false;
  }

  if (!std::filesystem::is_directory(p_InputDir)) {
    LOG(ERROR) << "Input directory does not exist: " << p_InputDir;
    return false;
  }

  // --- Determine dinode struct size based on format -------------------------
  size_t s_DinodeStructSize{DinodeStructSizeForFormat(p_Format)};
  if (s_DinodeStructSize == 0) {
    LOG(ERROR) << "Unsupported PFS format: " << static_cast<int>(p_Format);
    return false;
  }
  size_t s_InodesPerBlock{p_BasicBlockSize / s_DinodeStructSize};
  if (s_InodesPerBlock == 0) {
    LOG(ERROR) << "Block size too small for the chosen PFS format";
    return false;
  }

  // --- Scan the input directory ---------------------------------------------
  // Inode 0 = super-root dir, Inode 1 = uroot
  std::vector<PfsNewEntry> s_Entries;

  // Reserve inode 0 (super-root) and inode 1 (uroot).
  {
    PfsNewEntry s_SuperRoot;
    s_SuperRoot.name = "";
    s_SuperRoot.is_dir = true;
    s_SuperRoot.file_size = 0;
    s_SuperRoot.ino = 0;
    s_SuperRoot.parent_ino = 0;
    s_SuperRoot.children.push_back(1); // uroot
    s_Entries.push_back(std::move(s_SuperRoot));

    PfsNewEntry s_UserRoot;
    s_UserRoot.name = "uroot";
    s_UserRoot.full_path = p_InputDir;
    s_UserRoot.is_dir = true;
    s_UserRoot.file_size = 0;
    s_UserRoot.ino = 1;
    // The user root's ".." points to itself (ino 1) because it is the top of
    // the user-visible directory tree.
    s_UserRoot.parent_ino = 1;
    s_Entries.push_back(std::move(s_UserRoot));
  }

  // Reserve inodes for PFS system metadata entries. These must appear in the
  // super-root directory for the PS4 to accept the image on import. The PS4
  // kernel also allocates inode 3 as a duplicate of the block bitmap; it is
  // populated with the same data as inode 2 but is NOT added to any directory
  // listing.
  {
    PfsNewEntry s_BlkBitmap;
    s_BlkBitmap.name = "blk_bitmap";
    s_BlkBitmap.is_dir = false;
    s_BlkBitmap.file_size = 0; // Computed after layout is finalized
    s_BlkBitmap.ino = 2;
    s_BlkBitmap.parent_ino = 0;
    s_Entries[0].children.push_back(2);
    s_Entries.push_back(std::move(s_BlkBitmap));

    // Inode 3: badblk_bitmap - a duplicate of blk_bitmap with its own
    // directory entry in the super root. The PS4 kernel always creates this
    // entry at inode 3.
    PfsNewEntry s_BlkBitmapDup;
    s_BlkBitmapDup.name = "badblk_bitmap";
    s_BlkBitmapDup.is_dir = false;
    s_BlkBitmapDup.file_size = 0;
    s_BlkBitmapDup.ino = 3;
    s_BlkBitmapDup.parent_ino = 0;
    s_Entries[0].children.push_back(3);
    s_Entries.push_back(std::move(s_BlkBitmapDup));

    PfsNewEntry s_InoBitmap;
    s_InoBitmap.name = "ino_bitmap";
    s_InoBitmap.is_dir = false;
    s_InoBitmap.file_size = 0;
    s_InoBitmap.ino = 4;
    s_InoBitmap.parent_ino = 0;
    s_Entries[0].children.push_back(4);
    s_Entries.push_back(std::move(s_InoBitmap));

    PfsNewEntry s_BlockAddrTable;
    s_BlockAddrTable.name = "block_addr_table";
    s_BlockAddrTable.is_dir = false;
    s_BlockAddrTable.file_size = 0;
    s_BlockAddrTable.ino = 5;
    s_BlockAddrTable.parent_ino = 0;
    s_Entries[0].children.push_back(5);
    s_Entries.push_back(std::move(s_BlockAddrTable));
  }

  uint32_t s_NextIno{6}; // Start user inodes after system metadata
  if (!ScanDirectory(p_InputDir, p_InputDir, 1, 1, s_NextIno, s_Entries)) {
    LOG(ERROR) << "Failed to scan input directory";
    return false;
  }

  // Apply custom directory child ordering if provided by the caller through
  // the overloaded version. This is handled inside ScanDirectory when the maps
  // are passed.

  return CreateImageFromEntries(s_Entries, s_NextIno, p_InputDir, p_BasicBlockSize, s_DinodeStructSize, s_InodesPerBlock, p_Format, p_IsEncrypted, p_IsSigned, p_SdKeyVer, p_CryptSeed, p_NumBlocks, p_ImageData, nullptr, p_Layout);
}

/*
 * @brief Shared core implementation for PfsCreateImage. Builds the PFS image
 *        from a pre-populated list of PfsNewEntry entries.
 *
 * This function handles all geometry computation, buffer allocation, header
 * writing, inode table population, and data block writing. The entry list must
 * already include system entries (ino 0-5) and all user entries with their
 * inode numbers and children lists properly set.
 */
static bool CreateImageFromEntries(std::vector<PfsNewEntry> &s_Entries, uint32_t s_NextIno, const std::string &p_InputDir, uint32_t p_BasicBlockSize, size_t s_DinodeStructSize, size_t s_InodesPerBlock, pfs_format p_Format, bool p_IsEncrypted, bool p_IsSigned, uint32_t p_SdKeyVer, const std::vector<unsigned char> &p_CryptSeed, uint32_t p_NumBlocks, std::vector<unsigned char> &p_ImageData, const PfsBlockLayoutMap *p_BlockLayout, PfsImageLayout *p_Layout) {
  UNUSED(p_InputDir); // Files are read via PfsNewEntry::full_path.

  uint32_t s_TotalInodes{s_NextIno};

  // The PS4 save-data subsystem pre-allocates a minimum of 1024 inode slots.
  // Images with fewer inodes are rejected on import. Apply this floor so that
  // dinode_count matches what the PS4 kernel expects.
  // Reference: psdevwiki.com/ps4/PFS (ndinode at 0x30), LibOrbisPkg PFSBuilder.
  bool s_IsSaveFormat{p_Format == PFS_FORMAT_32_SIGNED || p_Format == PFS_FORMAT_64_SIGNED};
  if (s_IsSaveFormat && s_TotalInodes < PFS_SAVE_MIN_DINODE_COUNT) {
    s_TotalInodes = PFS_SAVE_MIN_DINODE_COUNT;
  }
  LOG(INFO) << "PFS create: " << s_TotalInodes << " inodes allocated (" << s_NextIno << " used)";

  // --- Compute geometry -----------------------------------------------------
  // Number of inode blocks needed to hold all inodes.
  uint64_t s_InodeBlockCount{(s_TotalInodes + s_InodesPerBlock - 1) / s_InodesPerBlock};

  // Determine the size of a single block-pointer entry for the chosen format.
  // This is needed to compute how many pointers fit in one indirect block.
  size_t s_BlockInfoStructSize{BlockInfoStructSizeForFormat(p_Format)};
  if (s_BlockInfoStructSize == 0) {
    LOG(ERROR) << "PFS create: unsupported format value " << p_Format;
    return false;
  }
  size_t s_PtrsPerIndirectBlock{p_BasicBlockSize / s_BlockInfoStructSize};

  // The PS4 kernel reserves 1 block between the header and the inode table for
  // the super_root_dinode's indirect block pointers. This block lives at
  // physical block 1 and is referenced from indirect_blocks[0] in the header's
  // super_root_dinode. The inode table then starts at block 2.
  uint32_t s_Nbackup{1};
  uint64_t s_FirstInodeBlock{2}; // Block 1 holds indirect pointers, independently of nbackup.
  uint64_t s_FirstDataBlock{s_FirstInodeBlock + s_InodeBlockCount};

  // --- Pre-size system metadata entries -------------------------------------
  // The metadata files' content depends on total_blocks, which we haven't
  // computed yet. Estimate a conservative upper bound so the DataBlockAlloc
  // loop allocates enough blocks. After the final layout is known, metadata
  // content is generated using the actual total_blocks and the allocation
  // sizes are corrected.
  {
    uint64_t s_PrelimDataBlocks{0};
    for (const PfsNewEntry &e : s_Entries) {
      uint64_t bc{1}; // At least 1 block per entry
      if (!e.is_dir && e.file_size > 0) {
        bc = (e.file_size + p_BasicBlockSize - 1) / p_BasicBlockSize;
      }
      s_PrelimDataBlocks += bc;
    }
    uint64_t s_PrelimTotal{s_FirstDataBlock + s_PrelimDataBlocks};
    // Apply the same minimum / padding that will be used later.
    s_PrelimTotal = std::max<uint64_t>(s_PrelimTotal, std::max<uint64_t>(96, static_cast<uint64_t>(p_NumBlocks)));
    // Add a generous margin to cover indirect blocks and growth.
    s_PrelimTotal += s_PrelimTotal / 8 + 16;

    bool s_Is64{p_Format == PFS_FORMAT_64 || p_Format == PFS_FORMAT_64_SIGNED};
    size_t s_BatEntrySize{s_Is64 ? 8u : 4u};
    for (PfsNewEntry &e : s_Entries) {
      if (e.ino == 2 || e.ino == 3) {
        // blk_bitmap and its duplicate (ino 3)
        e.file_size = (s_PrelimTotal + 7) / 8;
      } else if (e.ino == 4) {
        e.file_size = (static_cast<uint64_t>(s_TotalInodes) + 7) / 8;
      } else if (e.ino == 5) {
        e.file_size = s_PrelimTotal * s_BatEntrySize;
      }
    }
  }

  // Compute data blocks needed for directory entries and file content. We need
  // to build directory entry data for each directory to know its size. Entries
  // requiring more than PFS_DIRECT_BLOCK_MAX_COUNT data blocks must use
  // indirect blocks. A single level-0 block is sufficient for overflow up to
  // `ptrs_per_indirect_block`. Larger files can use a level-1 block (double
  // indirection) which points to multiple level-0 blocks. The following
  // structure records the block range for the entry as well as any indirect-
  // block numbers that are reserved later on.
  struct DataBlockAlloc {
    uint32_t ino;
    uint64_t size;                              // Data size in bytes
    uint64_t block_count;                       // Number of data blocks needed
    uint64_t first_block;                       // First data block number (set later)
    std::vector<uint64_t> indirect_blocks;      // level-0 blocks, followed by a level-1 block if present
    std::vector<unsigned char> dir_data;        // Cached directory entry data (directories only)
    std::vector<uint64_t> explicit_data_blocks; // When non-empty, data is written to these explicit block positions
    uint32_t parent_ino;                        // Parent directory inode (for BAT generation)
    bool is_dir;                                // True if this is a directory inode
  };
  std::vector<DataBlockAlloc> s_DataAllocs;

  for (pfs::PfsNewEntry &e : s_Entries) {
    if (e.is_dir) {
      // Build the directory entry data to compute its size; cache the result
      // so we don't have to rebuild it during the write pass.
      std::vector<unsigned char> s_DirData{BuildDirEntryData(e.ino, e.parent_ino, s_Entries, e.children)};
      uint64_t s_BlockCount{(s_DirData.size() + p_BasicBlockSize - 1) / p_BasicBlockSize};
      if (s_BlockCount == 0) {
        s_BlockCount = 1; // At least one block for an empty directory
      }
      // The PS4 kernel sets directory inode sizes to be block-aligned (i.e. a
      // whole number of blocks), not the raw entry data length.
      uint64_t s_Size{s_BlockCount * p_BasicBlockSize};
      s_DataAllocs.push_back(DataBlockAlloc{e.ino, s_Size, s_BlockCount, 0, {}, std::move(s_DirData), {}, e.parent_ino, true});
    } else {
      uint64_t s_Size{e.file_size};
      uint64_t s_BlockCount{(s_Size + p_BasicBlockSize - 1) / p_BasicBlockSize};
      if (s_BlockCount == 0) {
        s_BlockCount = 1; // At least one block for an empty file
      }
      s_DataAllocs.push_back(DataBlockAlloc{e.ino, s_Size, s_BlockCount, 0, {}, {}, {}, e.parent_ino, false});
    }
  }

  // Sort data block allocations to match the PS4 kernel's allocation order:
  //   1. System metadata files (ino 2, 3, 4, 5) in inode order
  //   2. Super root dir (ino 0)
  //   3. User root dir (ino 1)
  //   4. User entries (ino 6+) in inode order
  // When an explicit block layout is supplied, sorting is still performed so
  // that system metadata content generation (below) can find entries in the
  // expected order; the actual block assignment is taken from the layout map.
  std::sort(s_DataAllocs.begin(), s_DataAllocs.end(), [](const DataBlockAlloc &a, const DataBlockAlloc &b) {
    auto priority = [](uint32_t ino) -> int {
      if (ino >= 2 && ino <= 5)
        return 0; // System metadata first
      if (ino == 0)
        return 1; // Super root second
      if (ino == 1)
        return 2; // User root third
      return 3;   // User entries last
    };
    int pa{priority(a.ino)};
    int pb{priority(b.ino)};
    if (pa != pb)
      return pa < pb;
    return a.ino < b.ino; });

  // Validate that no entry exceeds the maximum capacity we can support with
  // the current implementation (double indirection at most). We still locate
  // the first offending allocation so we can report an inode number in the
  // error message.
  {
    uint64_t s_MaxSingle{PFS_DIRECT_BLOCK_MAX_COUNT + s_PtrsPerIndirectBlock};
    uint64_t s_MaxDouble{s_MaxSingle + s_PtrsPerIndirectBlock * s_PtrsPerIndirectBlock};
    std::vector<DataBlockAlloc>::iterator s_Bad{std::find_if(s_DataAllocs.begin(), s_DataAllocs.end(), [s_MaxDouble](const DataBlockAlloc &a) { return a.block_count > s_MaxDouble; })};
    if (s_Bad != s_DataAllocs.end()) {
      LOG(ERROR) << "Entry with inode " << s_Bad->ino << " requires " << s_Bad->block_count << " blocks (max " << s_MaxDouble << " supported with double indirection)";
      return false;
    }
  }

  // Total data blocks needed (including all indirect blocks required by
  // entries that overflow the direct block array). The calculation mirrors the
  // logic used later when the indirect blocks are assigned.
  uint64_t s_TotalDataBlocks{0};
  uint64_t s_IndirectBlocksNeeded{0};

  if (p_BlockLayout != nullptr) {
    // ---- Explicit block layout: assign from the provided map ---------------
    // Compute total blocks from the explicit layout. We need to find the
    // highest block number used by any inode to determine s_TotalBlocks.
    uint64_t s_MaxBlock{s_FirstDataBlock};
    for (DataBlockAlloc &a : s_DataAllocs) {
      auto it{p_BlockLayout->find(a.ino)};
      if (it != p_BlockLayout->end()) {
        const PfsExplicitBlockLayout &lay{it->second};
        a.explicit_data_blocks = lay.data_blocks;
        a.indirect_blocks = lay.indirect_blocks;
        a.first_block = lay.data_blocks.empty() ? 0 : lay.data_blocks.front();
        for (uint64_t b : lay.data_blocks) {
          if (b + 1 > s_MaxBlock)
            s_MaxBlock = b + 1;
        }
        for (uint64_t b : lay.indirect_blocks) {
          if (b + 1 > s_MaxBlock)
            s_MaxBlock = b + 1;
        }
        s_TotalDataBlocks += a.block_count;
        s_IndirectBlocksNeeded += lay.indirect_blocks.size();
      } else {
        // No explicit layout for this inode - it will get a contiguous
        // allocation starting after all explicit blocks. For now, just track
        // its block count.
        s_TotalDataBlocks += a.block_count;
        if (a.block_count > PFS_DIRECT_BLOCK_MAX_COUNT) {
          uint64_t overflow{a.block_count - PFS_DIRECT_BLOCK_MAX_COUNT};
          uint64_t level0{(overflow + s_PtrsPerIndirectBlock - 1) / s_PtrsPerIndirectBlock};
          s_IndirectBlocksNeeded += (level0 == 1) ? 1 : (level0 + 1);
        }
      }
    }
    s_TotalDataBlocks += s_IndirectBlocksNeeded;
  } else {
    // ---- Default: compute sequential block allocation ----------------------
    for (const DataBlockAlloc &a : s_DataAllocs) {
      s_TotalDataBlocks += a.block_count;
      if (a.block_count > PFS_DIRECT_BLOCK_MAX_COUNT) {
        uint64_t overflow{a.block_count - PFS_DIRECT_BLOCK_MAX_COUNT};
        uint64_t level0{(overflow + s_PtrsPerIndirectBlock - 1) / s_PtrsPerIndirectBlock};
        if (level0 == 1) {
          s_IndirectBlocksNeeded += 1;
        } else {
          s_IndirectBlocksNeeded += level0;
          s_IndirectBlocksNeeded += 1;
        }
      }
    }
    s_TotalDataBlocks += s_IndirectBlocksNeeded;
  }

  // Sequential layout before inserting the backup header:
  // Block 0:                                 Header block
  // Block 1:                                 Indirect block for super_root_dinode
  // Blocks 2 .. (1 + s_InodeBlockCount):     Inode table blocks
  // Blocks (2 + s_InodeBlockCount) .. N:     Data blocks + indirect blocks
  uint64_t s_TotalBlocks{s_FirstDataBlock + s_TotalDataBlocks};

  if (p_BlockLayout == nullptr) {
    // Assign data block ranges. Data blocks are laid out first; any indirect
    // blocks reserved for an entry are placed immediately afterwards. The
    // indirect_blocks vector in each allocation is populated with the physical
    // block numbers of those pointer blocks in order (all level-0 blocks
    // followed by a single level-1 block if double indirection is used).
    uint64_t s_CurDataBlock{s_FirstDataBlock};
    for (DataBlockAlloc &a : s_DataAllocs) {
      a.first_block = s_CurDataBlock;
      s_CurDataBlock += a.block_count;
      if (a.block_count > PFS_DIRECT_BLOCK_MAX_COUNT) {
        uint64_t overflow{a.block_count - PFS_DIRECT_BLOCK_MAX_COUNT};
        uint64_t level0{(overflow + s_PtrsPerIndirectBlock - 1) / s_PtrsPerIndirectBlock};
        if (level0 == 1) {
          // Allocate a single level-0 block
          a.indirect_blocks.push_back(s_CurDataBlock);
          ++s_CurDataBlock;
        } else {
          // Allocate the necessary level-0 blocks...
          for (uint64_t i{0}; i < level0; ++i) {
            a.indirect_blocks.push_back(s_CurDataBlock);
            ++s_CurDataBlock;
          }
          // ... and a level-1 block after them
          a.indirect_blocks.push_back(s_CurDataBlock);
          ++s_CurDataBlock;
        }
      }
    }
  }

  LOG(INFO) << "PFS create: inode blocks=" << s_InodeBlockCount << " data blocks=" << s_TotalDataBlocks << " total blocks=" << s_TotalBlocks;

  // Save the actual used block count before padding. The block bitmap should
  // only mark the actually-used blocks to match the PS4 kernel. When an
  // explicit block layout is provided, compute the used count from the highest
  // physical block referenced (there may be gap blocks that inflate the range
  // beyond the simple sum).
  uint64_t s_UsedBlocks{s_TotalBlocks};
  if (p_BlockLayout != nullptr) {
    uint64_t s_MaxBlock{0};
    for (const auto &[ino, layout] : *p_BlockLayout) {
      for (uint64_t blk : layout.data_blocks) {
        if (blk + 1 > s_MaxBlock)
          s_MaxBlock = blk + 1;
      }
      for (uint64_t blk : layout.indirect_blocks) {
        if (blk + 1 > s_MaxBlock)
          s_MaxBlock = blk + 1;
      }
    }
    if (s_MaxBlock > s_UsedBlocks) {
      LOG(INFO) << "PFS create: explicit layout extends used blocks from " << s_UsedBlocks << " to " << s_MaxBlock;
      s_UsedBlocks = s_MaxBlock;
      s_TotalBlocks = s_MaxBlock; // Also update total before padding
    }
  }

  // Apply caller-requested minimum block count. Hard floor is 96 blocks.
  {
    uint64_t s_MinBlocks{std::max<uint64_t>(96, static_cast<uint64_t>(p_NumBlocks))};
    if (s_TotalBlocks < s_MinBlocks) {
      LOG(INFO) << "PFS create: padding image from " << s_TotalBlocks << " to " << s_MinBlocks << " blocks (requested minimum)";
      s_TotalBlocks = s_MinBlocks;
    }
  }

  // Signed-32 saves with 32 KiB blocks use ceil(total / 2) + 15.
  uint64_t s_BackupBlock{0};
  if (p_BlockLayout == nullptr && p_Format == PFS_FORMAT_32_SIGNED && p_BasicBlockSize == 0x8000) {
    s_TotalBlocks = std::max(s_TotalBlocks, s_UsedBlocks + 1);
    s_BackupBlock = (s_TotalBlocks + 1) / 2 + 15;
    if (s_BackupBlock < s_FirstDataBlock) {
      LOG(ERROR) << "PFS backup overlaps inode table";
      return false;
    }
    if (s_UsedBlocks > s_BackupBlock) {
      // Shift only the suffix. A file straddling the hole uses the existing
      // non-contiguous writer and block address table machinery.
      for (DataBlockAlloc &a : s_DataAllocs) {
        if (a.first_block >= s_BackupBlock) {
          ++a.first_block;
        } else if (a.first_block + a.block_count > s_BackupBlock) {
          for (uint64_t b{a.first_block}; b < a.first_block + a.block_count; ++b) {
            a.explicit_data_blocks.push_back(b < s_BackupBlock ? b : b + 1);
          }
        }
        for (uint64_t &b : a.indirect_blocks) {
          if (b >= s_BackupBlock) {
            ++b;
          }
        }
      }
      ++s_UsedBlocks;
    }
  }
  if (p_Layout != nullptr) {
    *p_Layout = {s_UsedBlocks, s_BackupBlock};
  }

  // --- Generate PFS system metadata content ---------------------------------
  // The metadata files' content depends on the final block / inode counts,
  // which are now known. Each metadata file must fit in a single data block;
  // an error is raised if it does not.
  {
    // dinode_count is the number of pre-allocated inodes (with the
    // PFS_SAVE_MIN_DINODE_COUNT minimum applied), matching the PS4 kernel's
    // save-data allocation strategy.
    uint64_t s_DinodeCount{s_TotalInodes};

    // blk_bitmap: one bit per block. Only the actually-used blocks (before
    // padding) are marked as allocated. The bitmap must still be large enough
    // to cover the total (padded) block count. PS4 uses MSB-first bit
    // ordering: bit 7 = first block in each byte.
    size_t s_BlkBitmapSize{(static_cast<size_t>(s_TotalBlocks) + 7) / 8};
    std::vector<unsigned char> s_BlkBitmapData(s_BlkBitmapSize, 0);
    for (uint64_t i{0}; i < s_UsedBlocks; ++i) {
      s_BlkBitmapData[i / 8] |= static_cast<unsigned char>(1u << (7 - (i % 8)));
    }

    if (s_BackupBlock != 0) {
      s_BlkBitmapData[s_BackupBlock / 8] |= static_cast<unsigned char>(1u << (7 - (s_BackupBlock % 8)));
    }

    // badblk_bitmap: marks bad blocks. For a freshly-created save there are no
    // bad blocks, so the bitmap is all zeros.
    std::vector<unsigned char> s_BadBlkBitmapData(s_BlkBitmapSize, 0);

    // ino_bitmap: one bit per inode. Only actually-used inodes are marked
    // (s_NextIno inodes, not the full pre-allocated s_DinodeCount). PS4 uses
    // MSB-first bit ordering.
    size_t s_InoBitmapSize{(static_cast<size_t>(s_DinodeCount) + 7) / 8};
    std::vector<unsigned char> s_InoBitmapData(s_InoBitmapSize, 0);
    for (uint64_t i{0}; i < s_NextIno; ++i) {
      s_InoBitmapData[i / 8] |= static_cast<unsigned char>(1u << (7 - (i % 8)));
    }

    // block_addr_table: maps each block to the inode that owns it. Header,
    // super_root indirect, and inode table blocks (0..s_FirstDataBlock-1) have
    // entry value 0 (unowned). Each data block is mapped to either its owning
    // inode number (for direct blocks) or 0x80000000 | level0_indirect_block
    // (for blocks reached via indirect pointers). Indirect blocks themselves
    // are mapped to their owning inode number.
    bool s_Is64Bit{p_Format == PFS_FORMAT_64 || p_Format == PFS_FORMAT_64_SIGNED};
    size_t s_EntrySize{s_Is64Bit ? 8u : 4u};
    size_t s_BlockAddrTableSize{static_cast<size_t>(s_TotalBlocks) * s_EntrySize};
    std::vector<unsigned char> s_BlockAddrData(s_BlockAddrTableSize, 0);

    auto set_bat_entry = [&](uint64_t blk, uint32_t val32, uint64_t val64) {
      if (blk >= s_TotalBlocks) return;
      if (s_Is64Bit) {
        std::memmove(s_BlockAddrData.data() + blk * 8, &val64, 8);
      } else {
        std::memmove(s_BlockAddrData.data() + blk * 4, &val32, 4);
      } };

    for (const DataBlockAlloc &a : s_DataAllocs) {
      uint32_t s_DirectMax{static_cast<uint32_t>(std::min(a.block_count, static_cast<uint64_t>(PFS_DIRECT_BLOCK_MAX_COUNT)))};

      // The PS4 kernel attributes directory data blocks to the parent
      // directory in the BAT (the inode that "allocated" the block from its
      // free pool). File data blocks are attributed to the file itself. System
      // inodes (0-5) and uroot (ino 1) are always self-referencing.
      uint32_t s_BatOwner{a.ino};
      if (a.is_dir && a.ino > 5 && a.parent_ino > 0) {
        s_BatOwner = a.parent_ino;
      }

      if (!a.explicit_data_blocks.empty()) {
        // --- Explicit layout ------------------------------------------------
        // First 12 data blocks are direct -> BAT[blk] = owner
        for (uint32_t i{0}; i < s_DirectMax && i < a.explicit_data_blocks.size(); ++i) {
          set_bat_entry(a.explicit_data_blocks[i], s_BatOwner, static_cast<uint64_t>(s_BatOwner));
        }

        // Remaining data blocks are via indirect pointers.
        // Determine which level-0 indirect block points to each data block.
        if (a.explicit_data_blocks.size() > PFS_DIRECT_BLOCK_MAX_COUNT && !a.indirect_blocks.empty()) {
          size_t s_NumLevel0{a.indirect_blocks.size()};
          bool s_HasLevel1{s_NumLevel0 > 1};
          if (s_HasLevel1) {
            // Last indirect_blocks entry is the level-1 block.
            --s_NumLevel0;
          }
          // Assign each overflow data block to its owning level-0 indirect.
          size_t s_DataIdx{PFS_DIRECT_BLOCK_MAX_COUNT};
          for (size_t li{0}; li < s_NumLevel0 && s_DataIdx < a.explicit_data_blocks.size(); ++li) {
            uint64_t s_IndBlk{a.indirect_blocks[li]};
            uint32_t s_FlaggedVal32{static_cast<uint32_t>(0x80000000u | static_cast<uint32_t>(s_IndBlk))};
            uint64_t s_FlaggedVal64{0x8000000000000000ULL | s_IndBlk};
            for (size_t j{0}; j < s_PtrsPerIndirectBlock && s_DataIdx < a.explicit_data_blocks.size(); ++j) {
              set_bat_entry(a.explicit_data_blocks[s_DataIdx], s_FlaggedVal32, s_FlaggedVal64);
              ++s_DataIdx;
            }
          }
        }
      } else if (a.block_count > 0) {
        // --- Sequential layout ----------------------------------------------
        // Direct blocks: BAT[blk] = owner
        for (uint64_t b{a.first_block}; b < a.first_block + s_DirectMax; ++b) {
          set_bat_entry(b, s_BatOwner, static_cast<uint64_t>(s_BatOwner));
        }

        // Indirect blocks: overflow data blocks get flagged entries.
        if (a.block_count > PFS_DIRECT_BLOCK_MAX_COUNT && !a.indirect_blocks.empty()) {
          size_t s_NumLevel0{a.indirect_blocks.size()};
          bool s_HasLevel1{s_NumLevel0 > 1};
          if (s_HasLevel1)
            --s_NumLevel0;

          uint64_t s_CurDataBlk{a.first_block + PFS_DIRECT_BLOCK_MAX_COUNT};
          for (size_t li{0}; li < s_NumLevel0 && s_CurDataBlk < a.first_block + a.block_count; ++li) {
            uint64_t s_IndBlk{a.indirect_blocks[li]};
            uint32_t s_FlaggedVal32{static_cast<uint32_t>(0x80000000u | static_cast<uint32_t>(s_IndBlk))};
            uint64_t s_FlaggedVal64{0x8000000000000000ULL | s_IndBlk};
            for (size_t j{0}; j < s_PtrsPerIndirectBlock && s_CurDataBlk < a.first_block + a.block_count; ++j) {
              set_bat_entry(s_CurDataBlk, s_FlaggedVal32, s_FlaggedVal64);
              ++s_CurDataBlk;
            }
          }
        }
      }

      // Indirect blocks BAT entries:
      // - Blocks directly referenced by the inode (from inode.indirect_blocks[]):
      //   BAT[blk] = ino.
      // - Level-0 indirect blocks that are reached via a level-1 indirect:
      //   BAT[level0_blk] = 0x80000000 | level1_blk.
      if (!a.indirect_blocks.empty()) {
        size_t s_NumIndirect{a.indirect_blocks.size()};
        bool s_HasLevel1{s_NumIndirect > 1};

        if (s_HasLevel1) {
          // The last entry is the level-1 block - owned directly by the inode.
          uint64_t s_Level1Blk{a.indirect_blocks.back()};
          set_bat_entry(s_Level1Blk, a.ino, static_cast<uint64_t>(a.ino));

          // The first indirect block (indirect_blocks[0]) is the direct
          // level-0 indirect referenced by the inode: BAT = ino.
          set_bat_entry(a.indirect_blocks[0], a.ino, static_cast<uint64_t>(a.ino));

          // All other level-0 blocks (indices 1..n-2) are accessed via the
          // level-1 indirect: BAT = 0x80000000 | level1_blk.
          for (size_t i{1}; i + 1 < s_NumIndirect; ++i) {
            uint32_t s_FlagVal32{static_cast<uint32_t>(0x80000000u | static_cast<uint32_t>(s_Level1Blk))};
            uint64_t s_FlagVal64{0x8000000000000000ULL | s_Level1Blk};
            set_bat_entry(a.indirect_blocks[i], s_FlagVal32, s_FlagVal64);
          }
        } else {
          // Single indirection: just 1 level-0 block, owned by the inode.
          set_bat_entry(a.indirect_blocks[0], a.ino, static_cast<uint64_t>(a.ino));
        }
      }
    }

    // Store generated content in the corresponding DataBlockAlloc entries
    // (reusing the dir_data field for inline-generated data).
    for (DataBlockAlloc &a : s_DataAllocs) {
      if (a.ino == 2) {
        a.size = s_BlkBitmapSize;
        a.dir_data = s_BlkBitmapData; // copy (ino 3 also needs this data)
      } else if (a.ino == 3) {
        // Bad-block bitmap: all zeros (no bad blocks)
        a.size = s_BlkBitmapSize;
        a.dir_data = s_BadBlkBitmapData;
      } else if (a.ino == 4) {
        a.size = s_InoBitmapSize;
        a.dir_data = std::move(s_InoBitmapData);
      } else if (a.ino == 5) {
        a.size = s_BlockAddrTableSize;
        a.dir_data = std::move(s_BlockAddrData);
      }
    }
  }

  // --- Allocate the image buffer --------------------------------------------
  uint64_t s_ImageSize{s_TotalBlocks * p_BasicBlockSize};
  p_ImageData.assign(s_ImageSize, 0);

  // --- Populate the super-block header --------------------------------------
  pfs_header *s_Header{reinterpret_cast<pfs_header *>(p_ImageData.data())};

  s_Header->version = 1;
  // PFS magic: 0x0B2A330100000000 byte-swapped
  s_Header->magic = __builtin_bswap64(0x0B2A330100000000);
  // The PS4 kernel zeroes both id words in save-data images.
  s_Header->id[0] = 0;
  s_Header->id[1] = 0;
  s_Header->fmode = 0;
  s_Header->clean = 0;
  s_Header->read_only = 0;
  s_Header->rsv = 0;

  // Mode encodes the format bits plus PFS_MODE_UNK_ALWAYS_SET; the encrypted
  // flag is added later by Encrypt() after it encrypts all data blocks in-
  // place.
  uint16_t s_Mode{static_cast<uint16_t>(static_cast<uint16_t>(p_Format) | PFS_MODE_UNK_ALWAYS_SET)};
  (void)p_IsEncrypted; // Encrypted flag is deferred to Encrypt().
  (void)p_IsSigned;    // Signed flag is already encoded in the format value.
  s_Header->mode = s_Mode;
  s_Header->unk = 0;
  s_Header->basic_block_size = p_BasicBlockSize;
  s_Header->nbackup = s_Nbackup;
  s_Header->nblock = 1; // Per spec (psdevwiki, LibOrbisPkg) nblock is always 1.
  s_Header->dinode_count = s_TotalInodes;
  s_Header->data_block_count = s_TotalBlocks; // Total blocks including header
  s_Header->dinode_block_count = s_InodeBlockCount;
  s_Header->super_root_dir_ino = 0;
  s_Header->sd_key_ver = p_SdKeyVer;
  std::memmove(s_Header->crypt_seed, p_CryptSeed.data(), 16);

  // --- Set up the super_root_dinode in the header --------------------------
  // The super_root_dinode always uses signed-64bit format and its block map
  // points to the inode table blocks. The PS4 kernel sets mode=0 and
  // flags=PFS_INODE_FLAGS_SYSTEM for this special dinode, with zero
  // timestamps. Its size is the total size of all inode entries (not the total
  // size of the inode blocks).
  std::memset(&s_Header->super_root_dinode, 0, sizeof(s_Header->super_root_dinode));
  s_Header->super_root_dinode.mode = 0; // Not a regular dinode
  s_Header->super_root_dinode.link_count = 1;
  s_Header->super_root_dinode.flags = PFS_INODE_FLAGS_SYSTEM;
  s_Header->super_root_dinode.size = static_cast<uint64_t>(s_TotalInodes) * s_DinodeStructSize;
  // All timestamps remain zero (cleared by memset above).

  // The super_root_dinode always uses sdi64 format for its block map. Inode
  // table blocks are contiguous (blocks s_FirstInodeBlock .. s_FirstInodeBlock
  // + s_InodeBlockCount - 1). We populate the direct_blocks array for the
  // first 12 blocks, and if there are more than 12 inode blocks, we use an
  // indirect block at block 1 to hold pointers to the remaining inode blocks.
  s_Header->super_root_dinode.sdi64.block_count = s_InodeBlockCount;
  for (uint64_t i{0}; i < std::min(s_InodeBlockCount, static_cast<uint64_t>(PFS_DIRECT_BLOCK_MAX_COUNT)); ++i) {
    s_Header->super_root_dinode.sdi64.direct_blocks[i].block_no = s_FirstInodeBlock + i;
  }
  if (s_InodeBlockCount > PFS_DIRECT_BLOCK_MAX_COUNT) {
    // The indirect block lives at block 1.
    s_Header->super_root_dinode.sdi64.indirect_blocks[0].block_no = 1;

    // Write the indirect block content: it contains pfs_sblock64 entries for
    // each overflow inode block (blocks 14..N). This block will be written
    // after image allocation below.
  }

  // --- Write the super_root_dinode indirect block at block 1 ----------------
  // If there are more than 12 inode blocks, block 1 must contain entries for
  // the overflow inode block pointers. The entry format matches the image
  // format (e.g. pfs_sblock32 for FORMAT_32_SIGNED), even though the header's
  // super_root_dinode always uses sdi64.
  if (s_InodeBlockCount > PFS_DIRECT_BLOCK_MAX_COUNT) {
    uint64_t s_IndBlockOff{1 * p_BasicBlockSize};
    unsigned char *s_IndBuf{p_ImageData.data() + s_IndBlockOff};
    uint64_t s_OverflowCount{s_InodeBlockCount - PFS_DIRECT_BLOCK_MAX_COUNT};
    for (uint64_t i{0}; i < s_OverflowCount; ++i) {
      uint64_t s_BlockNo{s_FirstInodeBlock + PFS_DIRECT_BLOCK_MAX_COUNT + i};
      switch (p_Format) {
      case PFS_FORMAT_32:
        reinterpret_cast<pfs_block32 *>(s_IndBuf)[i].block_no = static_cast<uint32_t>(s_BlockNo);
        break;
      case PFS_FORMAT_32_SIGNED:
        reinterpret_cast<pfs_sblock32 *>(s_IndBuf)[i].block_no = static_cast<uint32_t>(s_BlockNo);
        break;
      case PFS_FORMAT_64:
        reinterpret_cast<pfs_block64 *>(s_IndBuf)[i].block_no = s_BlockNo;
        break;
      case PFS_FORMAT_64_SIGNED:
        reinterpret_cast<pfs_sblock64 *>(s_IndBuf)[i].block_no = s_BlockNo;
        break;
      }
      // Digest will be computed later by the signing step in Encrypt().
    }
  }

  // --- Write inodes into the inode table blocks -----------------------------
  for (const pfs::PfsNewEntry &e : s_Entries) {
    // Find the data allocation for this entry using std::find_if.
    std::vector<DataBlockAlloc>::iterator it{std::find_if(s_DataAllocs.begin(), s_DataAllocs.end(), [&e](const DataBlockAlloc &a) { return a.ino == e.ino; })};
    if (it == s_DataAllocs.end()) {
      LOG(ERROR) << "No data allocation found for inode " << e.ino;
      return false;
    }
    const DataBlockAlloc *s_Alloc{&*it};

    // Compute where this inode lives in the image.
    size_t s_InodeBlockIdx{e.ino / s_InodesPerBlock};
    size_t s_InodeWithinBlock{e.ino % s_InodesPerBlock};
    uint64_t s_InodeBlockOffset{(s_FirstInodeBlock + s_InodeBlockIdx) * p_BasicBlockSize};
    uint64_t s_InodeOffset{s_InodeBlockOffset + s_InodeWithinBlock * s_DinodeStructSize};

    if (s_InodeOffset + s_DinodeStructSize > s_ImageSize) {
      LOG(ERROR) << "Inode " << e.ino << " offset exceeds image size";
      return false;
    }

    pfs_dinode *s_Dinode{reinterpret_cast<pfs_dinode *>(p_ImageData.data() + s_InodeOffset)};
    std::memset(s_Dinode, 0, s_DinodeStructSize);

    // Determine whether this is a system inode (0-5) or a user inode (6+).
    bool s_IsSystem{e.ino <= 5};
    uint16_t s_PermBits{static_cast<uint16_t>(s_IsSystem ? 0777 : 0775)};

    if (e.is_dir) {
      s_Dinode->mode = PFS_FILE_TYPE_DIR | s_PermBits;
      // Super root (ino 0): link_count = 1 (PS4 convention).
      // Other directories: 2 (. and ..) + number of child directories.
      // For the user root (ino 1), ".." also points to itself (it is the top
      // of the user tree), adding an extra +1 hard link.
      if (e.ino == 0) {
        s_Dinode->link_count = 1;
      } else {
        uint16_t s_ChildDirs{2};
        // If ".." is a self-reference (parent_ino == self ino for root dirs)
        if (e.parent_ino == e.ino || (e.ino == 1 && e.parent_ino == 0)) {
          // The user-root's ".." points to itself (ino 1), not to the super-
          // root. The super root is not reachable from user space.
          ++s_ChildDirs;
        }
        for (uint32_t child_ino : e.children) {
          for (const PfsNewEntry &ce : s_Entries) {
            if (ce.ino == child_ino && ce.is_dir) {
              ++s_ChildDirs;
              break;
            }
          }
        }
        s_Dinode->link_count = s_ChildDirs;
      }
    } else {
      // The PS4 kernel assigns mode 0770 (0x1f8) to the keystone file and 0775
      // (0x1fd) to all other user files. // TODO: Does it?
      uint16_t s_FilePerms{s_PermBits};
      if (!s_IsSystem && e.name == "keystone") {
        s_FilePerms = 0770;
      }
      s_Dinode->mode = PFS_FILE_TYPE_REG | s_FilePerms;
      s_Dinode->link_count = 1;
    }

    s_Dinode->flags = s_IsSystem ? PFS_INODE_FLAGS_SYSTEM : PFS_INODE_FLAGS_USER;
    s_Dinode->size = s_Alloc->size;
    // System inodes (0-5) mirror size into size_uncompressed; user inodes
    // leave it at 0 (only meaningful for PFSC-compressed files).
    s_Dinode->size_uncompressed = s_IsSystem ? s_Alloc->size : 0;
    // The PS4 kernel sets all timestamps to zero for newly created saves.
    // They will be updated on first write.

    // Build a flat list of the data blocks belonging to this entry. When
    // explicit block layout is active, use the provided block list (which may
    // be non-contiguous). Otherwise, generate a sequential list.
    std::vector<uint64_t> s_BlockList;
    if (!s_Alloc->explicit_data_blocks.empty()) {
      s_BlockList = s_Alloc->explicit_data_blocks;
    } else {
      for (uint64_t b{0}; b < s_Alloc->block_count; ++b) {
        s_BlockList.push_back(s_Alloc->first_block + b);
      }
    }

    // Helper lambda for setting the block_count and direct fields. This
    // mirrors the initial portion of SetDinodeBlockMap but stops before
    // handling any indirection. We always call it regardless of whether
    // indirect blocks are required.
    auto set_basic_map = [&](pfs_dinode *d) {
      switch (p_Format) {
      case PFS_FORMAT_32:
        d->di32.block_count = static_cast<uint32_t>(s_BlockList.size());
        for (size_t i{0}; i < std::min(s_BlockList.size(), static_cast<size_t>(PFS_DIRECT_BLOCK_MAX_COUNT)); ++i) {
          d->di32.direct_blocks[i].block_no = static_cast<uint32_t>(s_BlockList[i]);
        }
        for (size_t i{s_BlockList.size()}; i < PFS_DIRECT_BLOCK_MAX_COUNT; ++i) {
          d->di32.direct_blocks[i].block_no = 0;
        }
        break;
      case PFS_FORMAT_32_SIGNED:
        d->sdi32.block_count = static_cast<uint32_t>(s_BlockList.size());
        for (size_t i{0}; i < std::min(s_BlockList.size(), static_cast<size_t>(PFS_DIRECT_BLOCK_MAX_COUNT)); ++i) {
          d->sdi32.direct_blocks[i].block_no = static_cast<uint32_t>(s_BlockList[i]);
        }
        for (size_t i{s_BlockList.size()}; i < PFS_DIRECT_BLOCK_MAX_COUNT; ++i) {
          d->sdi32.direct_blocks[i].block_no = 0;
        }
        break;
      case PFS_FORMAT_64:
        d->di64.block_count = static_cast<uint64_t>(s_BlockList.size());
        for (size_t i{0}; i < std::min(s_BlockList.size(), static_cast<size_t>(PFS_DIRECT_BLOCK_MAX_COUNT)); ++i) {
          d->di64.direct_blocks[i].block_no = s_BlockList[i];
        }
        for (size_t i{s_BlockList.size()}; i < PFS_DIRECT_BLOCK_MAX_COUNT; ++i) {
          d->di64.direct_blocks[i].block_no = 0;
        }
        break;
      case PFS_FORMAT_64_SIGNED:
        d->sdi64.block_count = static_cast<uint64_t>(s_BlockList.size());
        for (size_t i{0}; i < std::min(s_BlockList.size(), static_cast<size_t>(PFS_DIRECT_BLOCK_MAX_COUNT)); ++i) {
          d->sdi64.direct_blocks[i].block_no = s_BlockList[i];
        }
        for (size_t i{s_BlockList.size()}; i < PFS_DIRECT_BLOCK_MAX_COUNT; ++i) {
          d->sdi64.direct_blocks[i].block_no = 0;
        }
        break;
      } };

    set_basic_map(s_Dinode);

    // If no overflow past the direct entries, we're done.
    if (s_BlockList.size() <= PFS_DIRECT_BLOCK_MAX_COUNT) {
      continue;
    }

    // We have overflow blocks; compute how many pointers per indirect block
    // and how many level-0 blocks are required.
    uint64_t s_Overflow{s_BlockList.size() - PFS_DIRECT_BLOCK_MAX_COUNT};
    uint64_t s_Ptrs{s_PtrsPerIndirectBlock};
    uint64_t s_Level0_count{(s_Overflow + s_Ptrs - 1) / s_Ptrs};

    if (s_Level0_count == 1) {
      // Single-level indirection: reserve one block that holds all overflow
      // pointers (s_Overflow <= s_Ptrs by definition).
      uint64_t s_Ind_blk{s_Alloc->indirect_blocks[0]};
      uint64_t s_Ind_off{s_Ind_blk * p_BasicBlockSize};
      if (s_Ind_off + p_BasicBlockSize > s_ImageSize) {
        LOG(ERROR) << "Indirect block offset exceeds image size for inode " << e.ino;
        return false;
      }
      unsigned char *s_Buffer{p_ImageData.data() + s_Ind_off};
      // Image already zeroed; just fill in pointers
      for (uint64_t i{0}; i < s_Overflow; ++i) {
        uint64_t blkno{s_BlockList[PFS_DIRECT_BLOCK_MAX_COUNT + i]};
        switch (p_Format) {
        case PFS_FORMAT_32:
          reinterpret_cast<pfs::pfs_block32 *>(s_Buffer)[i].block_no = static_cast<uint32_t>(blkno);
          break;
        case PFS_FORMAT_32_SIGNED:
          reinterpret_cast<pfs::pfs_sblock32 *>(s_Buffer)[i].block_no = static_cast<uint32_t>(blkno);
          break;
        case PFS_FORMAT_64:
          reinterpret_cast<pfs::pfs_block64 *>(s_Buffer)[i].block_no = blkno;
          break;
        case PFS_FORMAT_64_SIGNED:
          reinterpret_cast<pfs::pfs_sblock64 *>(s_Buffer)[i].block_no = blkno;
          break;
        }
      }
      // Record pointer in dinode
      switch (p_Format) {
      case PFS_FORMAT_32:
        s_Dinode->di32.indirect_blocks[0].block_no = static_cast<uint32_t>(s_Ind_blk);
        break;
      case PFS_FORMAT_32_SIGNED:
        s_Dinode->sdi32.indirect_blocks[0].block_no = static_cast<uint32_t>(s_Ind_blk);
        break;
      case PFS_FORMAT_64:
        s_Dinode->di64.indirect_blocks[0].block_no = s_Ind_blk;
        break;
      case PFS_FORMAT_64_SIGNED:
        s_Dinode->sdi64.indirect_blocks[0].block_no = s_Ind_blk;
        break;
      }
    } else {
      // Double indirection. The last element of indirect_blocks is the level-1
      // block; the preceding entries are the level-0 blocks.
      uint64_t s_Level1_blk{s_Alloc->indirect_blocks.back()};
      std::vector<uint64_t> s_Level0_blks(s_Alloc->indirect_blocks.begin(), s_Alloc->indirect_blocks.end() - 1);

      // Write level0 blocks
      for (size_t li{0}; li < s_Level0_blks.size(); ++li) {
        uint64_t s_Blkno{s_Level0_blks[li]};
        uint64_t s_Off{s_Blkno * p_BasicBlockSize};
        if (s_Off + p_BasicBlockSize > s_ImageSize) {
          LOG(ERROR) << "Indirect block offset exceeds image size for inode " << e.ino;
          return false;
        }
        unsigned char *s_Buffer{p_ImageData.data() + s_Off};
        uint64_t s_Start{PFS_DIRECT_BLOCK_MAX_COUNT + li * s_Ptrs};
        uint64_t s_Count{std::min(s_Ptrs, static_cast<uint64_t>(s_BlockList.size()) - s_Start)};
        for (uint64_t j{0}; j < s_Count; ++j) {
          uint64_t s_Data_blk{s_BlockList[s_Start + j]};
          switch (p_Format) {
          case PFS_FORMAT_32:
            reinterpret_cast<pfs::pfs_block32 *>(s_Buffer)[j].block_no = static_cast<uint32_t>(s_Data_blk);
            break;
          case PFS_FORMAT_32_SIGNED:
            reinterpret_cast<pfs::pfs_sblock32 *>(s_Buffer)[j].block_no = static_cast<uint32_t>(s_Data_blk);
            break;
          case PFS_FORMAT_64:
            reinterpret_cast<pfs::pfs_block64 *>(s_Buffer)[j].block_no = s_Data_blk;
            break;
          case PFS_FORMAT_64_SIGNED:
            reinterpret_cast<pfs::pfs_sblock64 *>(s_Buffer)[j].block_no = s_Data_blk;
            break;
          }
        }
      }

      // Write level1 block pointers to the level0 sub-blocks. Only write
      // level-0 blocks that are NOT the first one (which is directly
      // referenced by inode.indirect_blocks[0]). The level-1 block holds
      // pointers to the overflow level-0 sub-blocks only.
      {
        uint64_t s_Off1{s_Level1_blk * p_BasicBlockSize};
        if (s_Off1 + p_BasicBlockSize > s_ImageSize) {
          LOG(ERROR) << "Indirect level-1 block offset exceeds image size for inode " << e.ino;
          return false;
        }
        unsigned char *s_Buffer1{p_ImageData.data() + s_Off1};
        for (size_t j{1}; j < s_Level0_blks.size(); ++j) {
          uint64_t s_Lb{s_Level0_blks[j]};
          switch (p_Format) {
          case PFS_FORMAT_32:
            reinterpret_cast<pfs::pfs_block32 *>(s_Buffer1)[j - 1].block_no = static_cast<uint32_t>(s_Lb);
            break;
          case PFS_FORMAT_32_SIGNED:
            reinterpret_cast<pfs::pfs_sblock32 *>(s_Buffer1)[j - 1].block_no = static_cast<uint32_t>(s_Lb);
            break;
          case PFS_FORMAT_64:
            reinterpret_cast<pfs::pfs_block64 *>(s_Buffer1)[j - 1].block_no = s_Lb;
            break;
          case PFS_FORMAT_64_SIGNED:
            reinterpret_cast<pfs::pfs_sblock64 *>(s_Buffer1)[j - 1].block_no = s_Lb;
            break;
          }
        }
      }

      // Record pointers in dinode
      switch (p_Format) {
      case PFS_FORMAT_32:
        s_Dinode->di32.indirect_blocks[0].block_no = static_cast<uint32_t>(s_Level0_blks[0]);
        s_Dinode->di32.indirect_blocks[1].block_no = static_cast<uint32_t>(s_Level1_blk);
        break;
      case PFS_FORMAT_32_SIGNED:
        s_Dinode->sdi32.indirect_blocks[0].block_no = static_cast<uint32_t>(s_Level0_blks[0]);
        s_Dinode->sdi32.indirect_blocks[1].block_no = static_cast<uint32_t>(s_Level1_blk);
        break;
      case PFS_FORMAT_64:
        s_Dinode->di64.indirect_blocks[0].block_no = s_Level0_blks[0];
        s_Dinode->di64.indirect_blocks[1].block_no = s_Level1_blk;
        break;
      case PFS_FORMAT_64_SIGNED:
        s_Dinode->sdi64.indirect_blocks[0].block_no = s_Level0_blks[0];
        s_Dinode->sdi64.indirect_blocks[1].block_no = s_Level1_blk;
        break;
      }
    }
  }

  // --- Write directory entry data into data blocks --------------------------
  for (const pfs::PfsNewEntry &e : s_Entries) {
    if (!e.is_dir) {
      continue;
    }

    // Find the data allocation for this directory with find_if.
    std::vector<DataBlockAlloc>::iterator it{std::find_if(s_DataAllocs.begin(), s_DataAllocs.end(), [&e](const DataBlockAlloc &a) { return a.ino == e.ino; })};
    if (it == s_DataAllocs.end()) {
      continue;
    }
    const DataBlockAlloc *s_Alloc{&*it};

    // Use the cached directory entry data from the size-computation pass.
    const std::vector<unsigned char> &s_DirData{s_Alloc->dir_data};
    for (size_t off{0}; off < s_DirData.size(); off += p_BasicBlockSize) {
      const size_t index{off / p_BasicBlockSize};
      if (!s_Alloc->explicit_data_blocks.empty() && index >= s_Alloc->explicit_data_blocks.size()) {
        return false;
      }
      const uint64_t block{s_Alloc->explicit_data_blocks.empty() ? s_Alloc->first_block + index : s_Alloc->explicit_data_blocks[index]};
      if (block >= s_TotalBlocks) {
        LOG(ERROR) << "Directory data for inode " << e.ino << " exceeds image size";
        return false;
      }
      std::memmove(p_ImageData.data() + block * p_BasicBlockSize, s_DirData.data() + off, std::min<size_t>(p_BasicBlockSize, s_DirData.size() - off));
    }
  }

  // --- Write file data into data blocks -------------------------------------
  for (const pfs::PfsNewEntry &e : s_Entries) {
    if (e.is_dir) {
      continue;
    }

    std::vector<DataBlockAlloc>::iterator it{std::find_if(s_DataAllocs.begin(), s_DataAllocs.end(), [&e](const DataBlockAlloc &a) { return a.ino == e.ino; })};
    const DataBlockAlloc *s_Alloc{(it != s_DataAllocs.end()) ? &*it : nullptr};
    if (!s_Alloc) {
      continue;
    }

    // Handle inline-generated data (system metadata entries such as
    // blk_bitmap, ino_bitmap, block_addr_table).
    if (!s_Alloc->dir_data.empty()) {
      uint64_t s_DataOffset{s_Alloc->first_block * p_BasicBlockSize};
      if (s_DataOffset + s_Alloc->dir_data.size() > s_ImageSize) {
        LOG(ERROR) << "Inline data for inode " << e.ino << " exceeds image size";
        return false;
      }
      std::memmove(p_ImageData.data() + s_DataOffset, s_Alloc->dir_data.data(), s_Alloc->dir_data.size());
      continue;
    }

    if (e.file_size == 0) {
      continue;
    }

    // When explicit (potentially non-contiguous) block layout is active, read
    // file data block-by-block and write each to its designated physical
    // position. Otherwise, write as a single contiguous blob.
    if (!s_Alloc->explicit_data_blocks.empty()) {
      std::ifstream s_InFile(e.full_path, std::ios::in | std::ios::binary);
      if (!s_InFile.good()) {
        LOG(ERROR) << "Unable to open input file: " << e.full_path;
        return false;
      }
      uint64_t s_Remaining{e.file_size};
      for (size_t bi{0}; bi < s_Alloc->explicit_data_blocks.size() && s_Remaining > 0; ++bi) {
        uint64_t s_BlkNo{s_Alloc->explicit_data_blocks[bi]};
        uint64_t s_BlkOff{s_BlkNo * p_BasicBlockSize};
        uint64_t s_ChunkSize{std::min(static_cast<uint64_t>(p_BasicBlockSize), s_Remaining)};
        if (s_BlkOff + s_ChunkSize > s_ImageSize) {
          LOG(ERROR) << "Explicit block " << s_BlkNo << " for " << e.rel_path << " exceeds image size";
          s_InFile.close();
          return false;
        }
        if (!s_InFile.read(reinterpret_cast<char *>(p_ImageData.data() + s_BlkOff), // Flawfinder: ignore - bounds checked above
                           static_cast<std::streamsize>(s_ChunkSize)).good() && !s_InFile.eof()) {
          LOG(ERROR) << "Unable to read file data: " << e.full_path;
          s_InFile.close();
          return false;
        }
        s_Remaining -= s_ChunkSize;
      }
      s_InFile.close();
      continue;
    }

    uint64_t s_DataOffset{s_Alloc->first_block * p_BasicBlockSize};
    if (s_DataOffset + e.file_size > s_ImageSize) {
      LOG(ERROR) << "File data for " << e.rel_path << " exceeds image size";
      return false;
    }

    std::ifstream s_InFile(e.full_path, std::ios::in | std::ios::binary);
    if (!s_InFile.good()) {
      LOG(ERROR) << "Unable to open input file: " << e.full_path;
      return false;
    }
    if (!s_InFile.read(reinterpret_cast<char *>(p_ImageData.data() + s_DataOffset), // Flawfinder: ignore - destination buffer is sized to hold the full PFS image, offset + file_size is bounds-checked above
                       static_cast<std::streamsize>(e.file_size)).good() && !s_InFile.eof()) {
      LOG(ERROR) << "Unable to read file data: " << e.full_path;
      s_InFile.close();
      return false;
    }
    s_InFile.close();
  }

  // --- header_hash is left zeroed; it will be computed by the signing step in save_data::Encrypt(). ---

  // Initialize the plaintext snapshot. Encrypt refreshes it after signing.
  if (s_BackupBlock != 0) {
    std::memmove(p_ImageData.data() + s_BackupBlock * p_BasicBlockSize, p_ImageData.data(), p_BasicBlockSize);
  }

  LOG(INFO) << "PFS image created: " << s_ImageSize << " bytes, " << s_TotalBlocks << " blocks";
  return true;
}

bool PfsCreateImage(const std::string &p_InputDir, uint32_t p_BasicBlockSize, pfs_format p_Format, bool p_IsEncrypted, bool p_IsSigned, uint32_t p_SdKeyVer, const std::vector<unsigned char> &p_CryptSeed, uint32_t p_NumBlocks, std::vector<unsigned char> &p_ImageData, const std::map<std::string, uint32_t> &p_InodeMap, const std::map<std::string, std::vector<std::string>> &p_DirChildOrder, const PfsBlockLayoutMap *p_BlockLayout) {
  // If all maps are empty/null, delegate to the base overload.
  if (p_InodeMap.empty() && p_DirChildOrder.empty() && p_BlockLayout == nullptr) {
    return PfsCreateImage(p_InputDir, p_BasicBlockSize, p_Format, p_IsEncrypted, p_IsSigned, p_SdKeyVer, p_CryptSeed, p_NumBlocks, p_ImageData);
  }

  // This overload is identical to the base PfsCreateImage except that
  // ScanDirectory receives the inode map and child-order maps for custom inode
  // assignment and directory entry ordering. The implementation duplicates the
  // base function body to avoid a large refactoring; a future cleanup should
  // extract the shared core into a helper.
  // TODO: Refactor to share implementation with base overload.

  if (!ValidateBasicBlockSize(p_BasicBlockSize)) {
    LOG(ERROR) << "Unsupported basic block size: " << Hex(p_BasicBlockSize);
    return false;
  }
  if (p_CryptSeed.size() != 16) {
    LOG(ERROR) << "Crypt seed must be 16 bytes, got " << p_CryptSeed.size();
    return false;
  }
  if (!std::filesystem::is_directory(p_InputDir)) {
    LOG(ERROR) << "Input directory does not exist: " << p_InputDir;
    return false;
  }

  size_t s_DinodeStructSize{DinodeStructSizeForFormat(p_Format)};
  if (s_DinodeStructSize == 0) {
    LOG(ERROR) << "Unsupported PFS format: " << static_cast<int>(p_Format);
    return false;
  }
  size_t s_InodesPerBlock{p_BasicBlockSize / s_DinodeStructSize};
  if (s_InodesPerBlock == 0) {
    LOG(ERROR) << "Block size too small for the chosen PFS format";
    return false;
  }

  // Build entries with custom inode map.
  std::vector<PfsNewEntry> s_Entries;
  {
    PfsNewEntry s_SuperRoot;
    s_SuperRoot.name = "";
    s_SuperRoot.is_dir = true;
    s_SuperRoot.file_size = 0;
    s_SuperRoot.ino = 0;
    s_SuperRoot.parent_ino = 0;
    s_SuperRoot.children.push_back(1);
    s_Entries.push_back(std::move(s_SuperRoot));

    PfsNewEntry s_UserRoot;
    s_UserRoot.name = "uroot";
    s_UserRoot.full_path = p_InputDir;
    s_UserRoot.is_dir = true;
    s_UserRoot.file_size = 0;
    s_UserRoot.ino = 1;
    s_UserRoot.parent_ino = 1;
    s_Entries.push_back(std::move(s_UserRoot));
  }
  {
    PfsNewEntry e;
    e.name = "blk_bitmap";
    e.is_dir = false;
    e.file_size = 0;
    e.ino = 2;
    e.parent_ino = 0;
    s_Entries[0].children.push_back(2);
    s_Entries.push_back(std::move(e));

    PfsNewEntry e2;
    e2.name = "badblk_bitmap";
    e2.is_dir = false;
    e2.file_size = 0;
    e2.ino = 3;
    e2.parent_ino = 0;
    s_Entries[0].children.push_back(3);
    s_Entries.push_back(std::move(e2));

    PfsNewEntry e3;
    e3.name = "ino_bitmap";
    e3.is_dir = false;
    e3.file_size = 0;
    e3.ino = 4;
    e3.parent_ino = 0;
    s_Entries[0].children.push_back(4);
    s_Entries.push_back(std::move(e3));

    PfsNewEntry e4;
    e4.name = "block_addr_table";
    e4.is_dir = false;
    e4.file_size = 0;
    e4.ino = 5;
    e4.parent_ino = 0;
    s_Entries[0].children.push_back(5);
    s_Entries.push_back(std::move(e4));
  }

  uint32_t s_NextIno{6};
  if (!ScanDirectory(p_InputDir, p_InputDir, 1, 1, s_NextIno, s_Entries, &p_InodeMap, &p_DirChildOrder)) {
    LOG(ERROR) << "Failed to scan input directory with custom inode map";
    return false;
  }

  return CreateImageFromEntries(s_Entries, s_NextIno, p_InputDir, p_BasicBlockSize, s_DinodeStructSize, s_InodesPerBlock, p_Format, p_IsEncrypted, p_IsSigned, p_SdKeyVer, p_CryptSeed, p_NumBlocks, p_ImageData, p_BlockLayout);
}

} // namespace pfs
