/*
 * File: pfs.h
 *
 * Summary:
 *     PFS (PlayStation File System) structures,
 *     constants, and API.
 *
 * Description:
 *     Declares on-disk structures for the encrypted and signed filesystem
 *     image format used to store save data. Includes super-block header, inode
 *     variants (32/64 x plain/signed), directory entries, PFSC compression
 *     headers, and the runtime pfs_context. Provides functions for reading,
 *     extracting, repacking, and creating PFS images.
 *
 * Responsibilities:
 *     - On-disk PFS structure definitions
 *     - Block I/O (read/write with XTS encryption)
 *     - Inode access and block list resolution
 *     - Directory entry parsing
 *     - File extraction and repacking
 *     - PFS image creation from scratch
 *     - Block signing for signed images
 *
 * Notes:
 *     Layout assertions check the exact binary layout. Macros are
 *     used for constants that serve as array sizes in these structs. The
 *     pfs_context is a mutable bag-of-state passed by reference to all PFS
 *     functions.
 */

#ifndef PFS_H_
#define PFS_H_

#include <cstddef>    // offsetof, size_t
#include <cstdint>    // int64_t, uint16_t, uint32_t, uint64_t, uint8_t
#include <functional> // std::function
#include <map>        // std::map
#include <string>     // std::string
#include <vector>     // std::vector

#include "mapped_buffer.h" // MappedBuffer

// ============================================================================
// Hash / block / size constants
// ============================================================================

/** @brief SHA-256 digest size in bytes. */
#define PFS_HASH_SIZE 0x20

/** @brief Maximum number of direct block pointers in an inode. */
#define PFS_DIRECT_BLOCK_MAX_COUNT 12

/** @brief Maximum number of indirect block pointer levels. */
#define PFS_INDIRECT_BLOCK_MAX_COUNT 5

// ============================================================================
// Block-size limits
// ============================================================================

/** @brief Smallest valid basic-block size (4 KiB). */
#define PFS_MIN_BLOCK_SIZE 0x1000

/** @brief Largest valid basic-block size (2 MiB). */
#define PFS_MAX_BLOCK_SIZE 0x200000

/*
 * @brief Minimum number of pre-allocated inodes for save-data PFS images.
 *
 * The PS4 save-data subsystem pre-allocates at least 1024 inode slots when
 * creating a save image. Images with fewer inodes are rejected on import.
 * LibOrbisPkg (reference implementation) sets dinode_count to the actual
 * allocated count; the minimum of 1024 is specific to save data.
 *
 * @see https://www.psdevwiki.com/ps4/PFS (ndinode field at offset 0x30)
 * @see https://github.com/OpenOrbis/LibOrbisPkg
 */
#define PFS_SAVE_MIN_DINODE_COUNT 1024

/*
 * @brief log₂ of the encryption / decryption sector size.
 *
 * The crypto layer processes PFS data in fixed 4 KiB sectors. Using a shift
 * constant avoids a runtime division in the hot path.
 */
#define PFS_ENCDEC_SECTOR_SIZE_SHIFT 12

/** @brief Encryption / decryption sector size (1 << 12 = 4096 bytes). */
#define PFS_ENCDEC_SECTOR_SIZE (1 << PFS_ENCDEC_SECTOR_SIZE_SHIFT)

// ============================================================================
// Directory-entry limits
// ============================================================================

// ============================================================================
// Inode flag constants
// ============================================================================

/*
 * @brief Inode flags applied to system metadata entries by the PS4 kernel.
 *
 * System inodes (super-root, user-root, blk_bitmap, ino_bitmap,
 * block_addr_table, and badblk_bitmap at ino 3) all carry this
 * value. The individual bit meanings are not fully documented; the constant is
 * reproduced here solely for layout compatibility.
 */
#define PFS_INODE_FLAGS_SYSTEM 0x0001001E

/*
 * @brief Inode flags applied to user-created entries by the PS4 kernel.
 *
 * User files and directories (ino 6+) use this value.
 */
#define PFS_INODE_FLAGS_USER 0x0002000C

/** @brief Minimum size of a serialised PFS directory entry (header only). */
#define PFS_MIN_DIR_ENTRY_SIZE 0x14

/** @brief Maximum length of a filename inside a directory entry. */
#define PFS_DIR_ENTRY_NAME_MAX_SIZE 16384

// ============================================================================
// Mode / flag bitmasks
// ============================================================================

/** @brief Mask to extract the 2-bit PFS format from the super-block mode field. */
#define PFS_MODE_FORMAT_MASK 0x03

/** @brief Mode-flag bit: inodes carry per-block signatures. */
#define PFS_MODE_SIGNED_FLAG 0x01

/** @brief Mode-flag bit: data blocks are AES-XTS-encrypted. */
#define PFS_MODE_ENCRYPTED_FLAG 0x04

/*
 * @brief Mode-flag bit: always set by the PS4 kernel in save-data images.
 *
 * Purpose unknown (LibOrbisPkg names it `UnknownFlagAlwaysSet`). Must be
 * present in created images for the PS4 to accept them on import.
 */
#define PFS_MODE_UNK_ALWAYS_SET 0x08

// ============================================================================
// Dinode struct sizes (for selecting the correct binary layout)
// ============================================================================

/** @brief Size of the common (top) portion of a `pfs_dinode`, before the union. */
#define PFS_DINODE_TOP_STRUCT_SIZE 0x60

/** @brief Size of the `pfs_dinode32` union variant. */
#define PFS_DINODE32_STRUCT_SIZE 0x48

/** @brief Size of the `pfs_dinode64` union variant. */
#define PFS_DINODE64_STRUCT_SIZE 0x90

/** @brief Size of the `pfs_sdinode32` (signed, 32-bit) union variant. */
#define PFS_SDINODE32_STRUCT_SIZE 0x268

/** @brief Size of the `pfs_sdinode64` (signed, 64-bit) union variant. */
#define PFS_SDINODE64_STRUCT_SIZE 0x2B0

// ============================================================================
// File-type masks (modelled after POSIX S_IFMT / S_ISDIR / S_ISREG)
// ============================================================================

/** @brief Mask for extracting the file-type bits from `pfs_dinode::mode`. */
#define PFS_FILE_TYPE_MASK 0170000

/** @brief File-type value: directory. */
#define PFS_FILE_TYPE_DIR 0040000

/** @brief File-type value: regular file. */
#define PFS_FILE_TYPE_REG 0100000

// ============================================================================
// Per-file flags
// ============================================================================

/** @brief File flag: payload is PFSC-compressed. */
#define PFS_FILE_COMPRESSED 0x01

/** @brief File flag: payload is individually encrypted (in addition to full-image encryption). */
#define PFS_FILE_ENCRYPTED 0x04

// ============================================================================
// PFSC (PFS Compressed) constants
// ============================================================================

/** @brief Big-endian magic number for a PFSC-compressed stream (`"PFSC"` -> 0x43534650 LE). */
#define PFSC_MAGIC 0x43534650

/** @brief Working-buffer size used during PFSC decompression (128 KiB). */
#define PFSC_WORK_DATA_SIZE (64 * 1024 * 2)

/*
 * @brief zlib window-bits parameter for PFSC decompression.
 *
 * A negative value tells zlib to use raw DEFLATE (no zlib header). The
 * magnitude (12) means a 4 KiB sliding window.
 */
#define PFSC_ZLIB_WINDOW_BITS 12

/** @brief Maximum chunk size for piecewise file I/O operations (16 KiB). */
#define PFS_CHUNK_SIZE 16384

// ============================================================================
// File-type query macros
// ============================================================================

/** @brief Returns non-zero if @p mode indicates a directory. */
#define PFS_IS_DIR(mode) (((mode) & PFS_FILE_TYPE_MASK) == PFS_FILE_TYPE_DIR)

/** @brief Returns non-zero if @p mode indicates a regular file. */
#define PFS_IS_REG(mode) (((mode) & PFS_FILE_TYPE_MASK) == PFS_FILE_TYPE_REG)

/** @brief Size of the Open-PSID field inside `sd_info_data` (16 bytes). */
#define KEYMGR_OPEN_PSID_SIZE 0x10

namespace pfs {

inline constexpr uint32_t c_SaveBlockSize_{32 * 1024};
inline constexpr uint32_t c_MinImageBlocks_{96};

// ============================================================================
// On-disk structures
// ============================================================================
//
// Each struct below mirrors the exact binary layout of the corresponding PFS
// on-disk record. Field widths, order, and alignment must not be altered.

// --- Block-number types (plain and signed variants, 32-bit and 64-bit) ------

/*
 * @brief 32-bit block reference (unsigned format).
 *
 * Used by `pfs_dinode32` in PFS_FORMAT_32 images.
 */
struct pfs_block32 {
  uint32_t block_no; /**< Zero-based block number within the PFS image. */
};

/*
 * @brief 64-bit block reference (unsigned format).
 *
 * Used by `pfs_dinode64` in PFS_FORMAT_64 images.
 */
struct pfs_block64 {
  uint64_t block_no; /**< Zero-based block number within the PFS image. */
};

/*
 * @brief 32-bit block reference with an HMAC-SHA-256 integrity digest (signed format).
 */
struct pfs_sblock32 {
  uint8_t digest[PFS_HASH_SIZE]; /**< HMAC-SHA-256 of the plaintext block. */
  uint32_t block_no;             /**< Zero-based block number. */
};

/*
 * @brief 64-bit block reference with an HMAC-SHA-256 integrity digest (signed format).
 */
struct pfs_sblock64 {
  uint8_t digest[PFS_HASH_SIZE]; /**< HMAC-SHA-256 of the plaintext block. */
  uint64_t block_no;             /**< Zero-based block number. */
};

// --- Dinode block-map variants ----------------------------------------------

/*
 * @brief 32-bit unsigned inode block map.
 *
 * Contains the block count and direct / indirect block pointers for a file or
 * directory in a PFS_FORMAT_32 image.
 */
struct pfs_dinode32 {
  uint32_t block_count;                                      /**< Number of data blocks allocated to this inode. */
  pfs_block32 direct_blocks[PFS_DIRECT_BLOCK_MAX_COUNT];     /**< Direct block references (first 12 blocks). */
  pfs_block32 indirect_blocks[PFS_INDIRECT_BLOCK_MAX_COUNT]; /**< Indirect block references (overflow). */
};

/*
 * @brief 64-bit unsigned inode block map.
 */
struct pfs_dinode64 {
  uint64_t block_count;                                      /**< Number of data blocks allocated. */
  pfs_block64 direct_blocks[PFS_DIRECT_BLOCK_MAX_COUNT];     /**< Direct block references. */
  pfs_block64 indirect_blocks[PFS_INDIRECT_BLOCK_MAX_COUNT]; /**< Indirect block references. */
};

/*
 * @brief 32-bit signed inode block map (includes per-block integrity digests).
 */
struct pfs_sdinode32 {
  uint32_t block_count;                                       /**< Number of data blocks allocated. */
  pfs_sblock32 direct_blocks[PFS_DIRECT_BLOCK_MAX_COUNT];     /**< Signed direct block references. */
  pfs_sblock32 indirect_blocks[PFS_INDIRECT_BLOCK_MAX_COUNT]; /**< Signed indirect block references. */
};

/*
 * @brief 64-bit signed inode block map (includes per-block integrity digests).
 */
struct pfs_sdinode64 {
  uint64_t block_count;                                       /**< Number of data blocks allocated. */
  pfs_sblock64 direct_blocks[PFS_DIRECT_BLOCK_MAX_COUNT];     /**< Signed direct block references. */
  pfs_sblock64 indirect_blocks[PFS_INDIRECT_BLOCK_MAX_COUNT]; /**< Signed indirect block references. */
};

// --- Master dinode structure ------------------------------------------------

/*
 * @brief On-disk inode for a PFS file or directory.
 *
 * The first `PFS_DINODE_TOP_STRUCT_SIZE` bytes are common across all four PFS
 * formats (mode, timestamps, sizes, ownership). The trailing union contains
 * the format-specific block map. At runtime, `pfs_context::format` tells us
 * which union member is active.
 *
 * Important invariant: `size` is the logical byte count of the file's payload.
 * For PFSC-compressed files, `size` is the compressed size and
 * `size_uncompressed` holds the original size.
 */
struct pfs_dinode {
  uint16_t mode;                  /**< File type (dir/reg) + permission bits. */
  uint16_t link_count;            /**< Hard-link count. */
  uint32_t flags;                 /**< Per-file flags (compressed, encrypted). */
  uint64_t size;                  /**< Logical file size in bytes. */
  uint64_t size_uncompressed;     /**< Uncompressed size (only meaningful for PFSC files). */
  uint64_t last_access_time;      /**< Last access timestamp (Unix epoch). */
  uint64_t last_modified_time;    /**< Last modification timestamp. */
  uint64_t last_change_time;      /**< Last inode-change timestamp. */
  uint64_t creation_time;         /**< Inode creation timestamp. */
  uint32_t last_modified_time_ns; /**< Nanosecond fraction of mtime. */
  uint32_t last_access_time_ns;   /**< Nanosecond fraction of atime. */
  uint32_t last_change_time_ns;   /**< Nanosecond fraction of ctime. */
  uint32_t creation_time_ns;      /**< Nanosecond fraction of btime. */
  uint32_t uid;                   /**< Owner user ID. */
  uint32_t gid;                   /**< Owner group ID. */
  uint64_t spare[0x02];           /**< Reserved / padding. */

  /** @brief Format-specific block map (exactly one member is active). */
  union {
    pfs_dinode32 di32;   /**< 32-bit unsigned block map (PFS_FORMAT_32). */
    pfs_dinode64 di64;   /**< 64-bit unsigned block map (PFS_FORMAT_64). */
    pfs_sdinode32 sdi32; /**< 32-bit signed block map (PFS_FORMAT_32_SIGNED). */
    pfs_sdinode64 sdi64; /**< 64-bit signed block map (PFS_FORMAT_64_SIGNED). */
  };
};

// --- Directory entry --------------------------------------------------------

/*
 * @brief On-disk directory entry.
 *
 * Each entry stores the inode number, type tag, name length, and the variable-
 * length filename. The name buffer is over-sized to accommodate the
 * theoretical maximum; in practice filenames are much shorter.
 */
struct pfs_dir_entry {
  uint32_t ino;                           /**< Inode number of the referenced file / directory. */
  uint32_t type;                          /**< Entry type (see @ref pfs_entry_type). */
  uint32_t name_size;                     /**< Length of the filename in bytes (excluding NUL). */
  uint32_t entry_size;                    /**< Total serialised size of this entry (header + name + padding). */
  char name[PFS_DIR_ENTRY_NAME_MAX_SIZE]; // Flawfinder: ignore - Size set by on-disk filesystem specification
                                          /**< Filename (NUL-terminated, may include padding bytes). */
};

// --- PFSC header (compressed file stream) -----------------------------------

/*
 * @brief Header for a PFSC-compressed data stream inside a PFS image.
 *
 * PFSC is a simple block-compression layer on top of PFS. Each file that has
 * the `PFS_FILE_COMPRESSED` flag set begins with this header, followed by a
 * table of per-block offsets and then zlib-compressed blocks.
 */
struct pfsc_header {
  uint32_t magic;              /**< 0x00: Must be PFSC_MAGIC. */
  uint32_t unk1;               /**< 0x04: Unknown / reserved. */
  uint32_t unk2;               /**< 0x08: Unknown / reserved. */
  uint32_t block_size;         /**< 0x0C: Uncompressed size of each block. */
  uint32_t alignment;          /**< 0x10: Alignment of compressed-data start. */
  uint32_t unk3;               /**< 0x14: Unknown / reserved. */
  uint64_t block_table_offset; /**< 0x18: Byte offset (from stream start) to the block-offset table. */
  uint64_t block_data_offset;  /**< 0x20: Byte offset (from stream start) to the first compressed block. */
  uint64_t rounded_file_size;  /**< 0x28: Original file size rounded up to block_size. */
};

// --- SD (Save Data) info block embedded in the PFS super-block --------------

/*
 * @brief Save-data metadata embedded in the PFS super-block.
 *
 * This structure lives at a fixed offset inside `pfs_header` and carries
 * console-specific identifiers (Open PSID, partial IDPS, etc.) that tie the
 * save to a particular user / device combination.
 *
 * Several fields are still under reverse-engineering and are represented as
 * opaque byte arrays.
 */
struct sd_info_data {
  uint8_t nonce[0x10];                             /**< Crypto nonce used during key derivation. */
  uint8_t open_psid_digest[KEYMGR_OPEN_PSID_SIZE]; /**< AES-CMAC of the console's Open PSID. */
  uint64_t game_paid;                              /**< Game title's paid (application identifier). */
  unsigned char reserved[0x08];                    // Flawfinder: ignore - Explicit padding for layout, not user data
                                                   /**< Explicit padding to reach documented offsets. */
                                                   // TODO: Confirm exact padding semantics once documentation improves.
  uint64_t shellui_paid;                           /**< Shell UI paid. */
  uint8_t partial_idps[0x04];                      /**< First 4 bytes of the console IDPS. */
  unsigned char unk[0x1A4];                        // Flawfinder: ignore - Explicit padding for layout, not user data
                                                   /**< Remaining unknown / reserved fields. */
                                                   // TODO: Map individual sub-fields once reverse-engineering progresses.
};

// --- PFS super-block header -------------------------------------------------

/*
 * @brief Master header for a PFS image (the "super-block").
 *
 * Sits at offset 0 of the PFS image and contains everything needed to
 * bootstrap the filesystem: format version, block sizes, inode counts, the
 * root directory's inline inode, the crypto seed, and an HMAC signature
 * covering the entire header.
 *
 * Field offsets are annotated in hex comments and must match the PS4's on-disk
 * layout exactly. Any mismatch will cause decryption or signature verification
 * to fail silently.
 */
struct pfs_header {
  uint64_t version;                        /**< 0x000: Filesystem format version. */
  uint64_t magic;                          /**< 0x008: Magic identifier. */
  uint32_t id[0x02];                       /**< 0x010: Unique filesystem ID (two 32-bit words). */
  uint8_t fmode;                           /**< 0x018: Filesystem mode (internal). */
  uint8_t clean;                           /**< 0x019: Clean-unmount flag. */
  uint8_t read_only;                       /**< 0x01A: Read-only flag. */
  uint8_t rsv;                             /**< 0x01B: Reserved. */
  uint16_t mode;                           /**< 0x01C: Encryption / signature mode flags. */
  uint16_t unk;                            /**< 0x01E: 2 bytes of padding (offsets do not match without this). */
                                           // TODO: Confirm whether this is truly padding or a meaningful field.
  uint32_t basic_block_size;               /**< 0x020: Size of a basic block in bytes. */
  uint32_t nbackup;                        /**< 0x024: Number of backup blocks. */
  uint64_t nblock;                         /**< 0x028: Set to one by the image builder. */
  uint64_t dinode_count;                   /**< 0x030: Number of inode slots. */
  uint64_t data_block_count;               /**< 0x038: Total image blocks including metadata and padding. */
  uint64_t dinode_block_count;             /**< 0x040: Number of inode blocks. */
  uint64_t super_root_dir_ino;             /**< 0x048: Inode number of the super-root directory. */
  pfs_dinode super_root_dinode;            /**< 0x050: Inline copy of the super-root directory inode. */
  uint32_t unk1;                           /**< 0x360: Unknown. */
  uint32_t unk2;                           /**< 0x364: Unknown. */
  uint32_t unk3;                           /**< 0x368: Unknown. */
  uint32_t sd_key_ver;                     /**< 0x36C: Save-data key version. */
  uint8_t crypt_seed[0x10];                /**< 0x370: Seed for deriving encryption / decryption keys. */
  uint8_t header_hash[PFS_HASH_SIZE];      /**< 0x380: HMAC-SHA-256(pfs_signing_key, header[0:0x5A0]) with header_hash, bottom_signature, and info_data zeroed. */
  sd_info_data info_data;                  /**< 0x3A0: Embedded save-data metadata (encrypted with HDR_DATA_KEY). */
  uint8_t bottom_signature[PFS_HASH_SIZE]; /**< 0x580: HMAC-SHA-256(HDR_SIG_KEY, header[0:0x580]). */
};

static_assert(sizeof(pfs_block32) == 4 && sizeof(pfs_block64) == 8);
static_assert(offsetof(pfs_sblock32, block_no) == PFS_HASH_SIZE);
static_assert(offsetof(pfs_sblock64, block_no) == PFS_HASH_SIZE);
static_assert(sizeof(pfs_dinode32) == PFS_DINODE32_STRUCT_SIZE);
static_assert(sizeof(pfs_dinode64) == PFS_DINODE64_STRUCT_SIZE);
static_assert(sizeof(pfs_sdinode32) == PFS_SDINODE32_STRUCT_SIZE);
static_assert(sizeof(pfs_sdinode64) == PFS_SDINODE64_STRUCT_SIZE);
static_assert(offsetof(pfs_dinode, size) == 0x08);
static_assert(offsetof(pfs_dinode, di32) == PFS_DINODE_TOP_STRUCT_SIZE);
static_assert(sizeof(pfsc_header) == 0x30);
static_assert(offsetof(pfsc_header, block_table_offset) == 0x18);
static_assert(sizeof(sd_info_data) == 0x1E0);
static_assert(offsetof(sd_info_data, open_psid_digest) == 0x10);
static_assert(offsetof(pfs_header, mode) == 0x1C);
static_assert(offsetof(pfs_header, basic_block_size) == 0x20);
static_assert(offsetof(pfs_header, data_block_count) == 0x38);
static_assert(offsetof(pfs_header, sd_key_ver) == 0x36C);
static_assert(offsetof(pfs_header, header_hash) == 0x380);
static_assert(offsetof(pfs_header, info_data) == 0x3A0);
static_assert(sizeof(pfs_header) == 0x5A0);
static_assert(offsetof(pfs_header, super_root_dinode) == 0x50);
static_assert(offsetof(pfs_header, crypt_seed) == 0x370);
static_assert(offsetof(pfs_header, bottom_signature) == 0x580);
static_assert(offsetof(pfs_dir_entry, name) == 0x10);
static_assert(sizeof(pfs_sblock32) == 36 && sizeof(pfs_sblock64) == 40);
static_assert(sizeof(pfs_dinode) == 0x310);

// ============================================================================
// Enumerations
// ============================================================================

// clang-format off

/*
 * @brief PFS inode format selector.
 *
 * Encoded in the low 2 bits of `pfs_header::mode & PFS_MODE_FORMAT_MASK`.
 * Determines which union variant of `pfs_dinode` is active for every inode in
 * the image.
 */
enum pfs_format {
  PFS_FORMAT_32 = 0,        /**< 32-bit block numbers, unsigned. */
  PFS_FORMAT_32_SIGNED = 1, /**< 32-bit block numbers, with per-block HMAC-SHA-256 digests. */
  PFS_FORMAT_64 = 2,        /**< 64-bit block numbers, unsigned. */
  PFS_FORMAT_64_SIGNED = 3, /**< 64-bit block numbers, with per-block HMAC-SHA-256 digests. */
};

/*
 * @brief Type tag for a PFS directory entry.
 *
 * These values appear in `pfs_dir_entry::type` and determine how the entry
 * should be interpreted during traversal.
 */
enum pfs_entry_type {
  PFS_ENTRY_NONE      = 0, /**< Not a valid entry. */
  PFS_ENTRY_FILE      = 2, /**< Regular file. */
  PFS_ENTRY_DIRECTORY = 3, /**< Sub-directory. */
  PFS_ENTRY_THIS      = 4, /**< Self-reference ("."). */
  PFS_ENTRY_PARENT    = 5, /**< Parent reference (".."). */
};

// clang-format on

// ============================================================================
// Runtime context
// ============================================================================

/*
 * @brief Mutable bag-of-state for all PFS operations on a single image.
 *
 * Callers populate this struct once (typically in `save_data::Decrypt` or
 * `save_data::Encrypt`) and then pass it by reference to every PFS function.
 *
 * We chose a plain struct over a class because:
 *   - All fields are set by a single initialiser and never change afterwards
 *     (except during encryption / repacking, where data blocks are modified in
 *     place).
 *   - Making every field private would add getters / setters without any
 *     safety benefit, since every caller is internal to the project.
 */
struct pfs_context {
  MappedBuffer &data; /**< Reference to the raw PFS image buffer (may be mmap'd or vector-backed). */
  pfs_header *header; /**< Pointer into @ref data at the super-block offset. */

  /** @name Block-size helpers (precomputed from `header->basic_block_size`). */
  /** @{ */
  size_t basic_block_size;    /**< Basic block size in bytes (copy of header field). */
  size_t basic_block_mask;    /**< Mask for the block-aligned byte offset. */
  size_t basic_block_qmask;   /**< Mask for the byte offset inside a block. */
  int basic_block_size_shift; /**< `log2(basic_block_size)` (for fast multiply / divide via shift). */
  /** @} */

  /** @name Encryption sector helpers. */
  /** @{ */
  size_t encdec_sector_size;    /**< Encryption sector size (always `PFS_ENCDEC_SECTOR_SIZE`). */
  int encdec_sector_size_shift; /**< `log2(encdec_sector_size)`. */
  /** @} */

  /** @name Format flags (derived from `header->mode`). */
  /** @{ */
  pfs_format format; /**< Active inode format (32/64, plain/signed). */
  bool is_signed;    /**< True if inodes carry per-block digests. */
  bool is_encrypted; /**< True if data blocks are AES-XTS encrypted. */
  /** @} */

  /** @name Inode geometry (precomputed from format + block size). */
  /** @{ */
  size_t dinode_struct_size;                                               /**< Size in bytes of one inode record (varies by format). */
  size_t block_info_struct_size;                                           /**< Size of a single block-reference entry (varies by format). */
  size_t inodes_per_block;                                                 /**< Number of inodes that fit in one basic block. */
  size_t indirect_ptrs_per_block;                                          /**< Number of block pointers per indirect block. */
  int64_t indirect_ptrs_per_block_for_level[PFS_INDIRECT_BLOCK_MAX_COUNT]; /**< Cumulative indirect-pointer fanout per level. */
  /** @} */

  /** @name Cryptographic key material (derived from `header->crypt_seed`). */
  /** @{ */
  std::vector<unsigned char> enc_tweak_key; /**< AES-XTS tweak key (second half of the XTS key pair). */
  std::vector<unsigned char> enc_data_key;  /**< AES-XTS data key (first half of the XTS key pair). */
  std::vector<unsigned char> sig_hmac_key;  /**< HMAC-SHA-256 signing key for header authentication. */
  /** @} */

  /* @name Pre-allocated crypto scratch buffers.
   *
   * Avoids per-sector heap allocation inside PfsReadBlocks / PfsWriteBlocks.
   * Populated once after the encryption keys are known; reused on every call.
   */
  /** @{ */
  std::vector<unsigned char> xts_key;         /**< Concatenated data_key || tweak_key (built once). */
  std::vector<unsigned char> sector_scratch;  /**< Reusable buffer sized to one encryption sector. */
  /** @} */

  /* @name Pre-allocated PFS scratch buffers.
   *
   * Avoids per-call heap allocations inside frequently called PFS helpers
   * (PfsGetDinode, PfsGetBlockList, PfsFileReadRaw). Populated once after
   * basic_block_size is known; reused on every call.
   */
  /** @{ */
  std::vector<unsigned char> dinode_scratch;     /**< Reusable buffer for PfsGetDinode (basic_block_size bytes). */
  std::vector<unsigned char> indirect_scratch_0; /**< Reusable buffer for indirect block reads (basic_block_size bytes). */
  std::vector<unsigned char> indirect_scratch_1; /**< Reusable buffer for level-1 indirect block reads (basic_block_size bytes). */
  std::vector<unsigned char> file_read_scratch;  /**< Block buffer shared by partial reads, packing and signing. */
  /** @} */

  /** @name Root directory inode numbers. */
  /** @{ */
  uint32_t super_root_dir_ino; /**< Inode number of the super-root directory (from the header). */
  uint32_t user_root_dir_ino;  /**< Inode number of the user-visible root directory (discovered at parse time). */
  /** @} */
  uint64_t block_limit{};                 /**< Exclusive block bound for this operation, zero uses the backing buffer. */
  uint64_t reserved_block{};              /**< Optional backup header excluded from data I/O. */
  std::vector<uint32_t> directory_stack{}; /**< Active inode path during recursive traversal. */
};

// ============================================================================
// Callback types
// ============================================================================

/*
 * @brief Callback signature for directory-entry enumeration.
 *
 * Invoked by `PfsParseDirEntries` for every entry in a directory. Return true
 * to continue enumeration, false to stop early.
 *
 * @param ctx   PFS context.
 * @param ino   Inode number of the entry.
 * @param type  Entry type (file, directory, ".", "..").
 * @param name  Entry name.
 */
using PfsDirEntryCb = std::function<bool(pfs_context &, uint32_t, pfs_entry_type, const std::string &)>;

// ============================================================================
// Public API
// ============================================================================

// ============================================================================
// Generic helpers
// ============================================================================

/*
 * @brief Computes floor(log₂(n)) for a 64-bit unsigned integer.
 *
 * Used to derive shift counts from power-of-two block sizes. Returns 0 for
 * n == 0 or n == 1.
 */
unsigned int ilog2_64(uint64_t n);

// ============================================================================
// Block I/O
// ============================================================================

/** Borrow an image. The buffer must outlive the context and keep its address. */
pfs_context PfsMakeContext(MappedBuffer &image);

/** Configure geometry and scratch storage after assigning the header and keys.
 * The image must contain whole blocks. Re-run after replacing the keys. */
bool PfsInitializeContext(pfs_context &p_Ctx);

/*
 * @brief Reads @p p_BlockCount basic blocks starting at @p p_BlockNo.
 *
 * Encrypted reads use AES-XTS with the little-endian sector number as the
 * tweak input and write plaintext to the caller's buffer.
 *
 * @param p_Ctx        PFS context (provides data buffer, keys, format).
 * @param p_BlockNo    First block to read (zero-based).
 * @param p_Data       Destination buffer (must be >= p_BlockCount * basic_block_size).
 * @param p_BlockCount Number of blocks to read.
 * @return true on success.
 */
bool PfsReadBlocks(pfs_context &p_Ctx, uint64_t p_BlockNo, unsigned char *p_Data, uint64_t p_BlockCount);

/*
 * @brief Converts a block number to a byte offset within the PFS image.
 */
uint64_t PfsBlockNoToOffset(const pfs_context &p_Ctx, uint64_t p_BlockNo);

/*
 * @brief Returns the byte offset within the block that contains @p p_Offset.
 */
uint64_t PfsOffsetInBlock(const pfs_context &p_Ctx, uint64_t p_Offset);

/*
 * @brief Returns the block number that contains byte offset @p p_Offset.
 */
uint64_t PfsOffsetToBlockNo(const pfs_context &p_Ctx, uint64_t p_Offset);

/*
 * @brief Rounds @p p_Size up to the nearest basic-block boundary.
 */
uint64_t PfsBlockRoundUp(const pfs_context &p_Ctx, uint64_t p_Size);

/*
 * @brief Returns the byte size of @p p_Lbn logical blocks, capped by @p p_Size.
 *
 * Used when the last extent of a file may be shorter than a full block.
 */
uint64_t PfsLbnToSize(const pfs_context &p_Ctx, uint64_t p_Size, uint64_t p_Lbn);

// ============================================================================
// Inode access
// ============================================================================

/*
 * @brief Returns true if @p p_Dinode is the super-root directory inode.
 *
 * The super-root is the internal PFS root; the user-visible root is one level
 * below.
 */
bool PfsIsSuperRootDinode(const pfs_context &p_Ctx, const pfs_dinode *p_Dinode);

/*
 * @brief Resolves the physical block number for a given logical block index
 *        within a signed inode.
 *
 * Walks the direct / indirect block map and returns the disk block number in
 * @p p_BlockNo. "Sino" = "signed inode"; this function handles both signed and
 * unsigned inode variants despite the name.
 *
 * @param[out] p_BlockNo  Receives the resolved physical block number.
 * @return true on success.
 */
bool PfsGetBlockNoSino(pfs_context &p_Ctx, const pfs_dinode *p_Dinode, uint64_t p_BlockCounter, uint64_t *p_BlockNo);

/*
 * @brief Reads the inode at index @p p_Ino into @p p_Dinode.
 *
 * The inode is read from the inode-block region of the image and, if the image
 * is encrypted, the data is decrypted as part of the block read.
 *
 * @param p_Ino     Zero-based inode index.
 * @param p_Dinode  Output buffer (caller-allocated, single `pfs_dinode`).
 * @return true on success.
 */
bool PfsGetDinode(pfs_context &p_Ctx, uint32_t p_Ino, pfs_dinode *p_Dinode);

// ============================================================================
// Block list materialisation
// ============================================================================

/*
 * @brief Resolves the physical blocks needed to read @p p_Dinode.
 *
 * A shortened file may have additional allocated blocks retained for repacking.
 * An empty file with storage returns its first block.
 *
 * Both direct and indirect block maps are traversed. The resulting @p
 * p_BlockList can be passed to `PfsFileRead` or `PfsFileReadRaw`.
 */
bool PfsGetBlockList(pfs_context &p_Ctx, const pfs_dinode *p_Dinode, std::vector<uint64_t> &p_BlockList);

// ============================================================================
// File reading
// ============================================================================

/*
 * @brief Reads raw (non-compressed) file data from a PFS block list.
 *
 * Does not handle PFSC decompression - use PfsFileRead for that. This function
 * is the low-level building block used by both PfsFileRead and the PFSC
 * decompressor.
 */
bool PfsFileReadRaw(pfs_context &p_Ctx, const std::vector<uint64_t> &p_BlockList, uint64_t p_FileSize, uint64_t p_Offset, unsigned char *p_Data, uint64_t p_DataSize);

/*
 * @brief Reads file data from a PFS image, handling PFSC decompression
 *        transparently when the inode has the `PFS_FILE_COMPRESSED` flag.
 *
 * For uncompressed files this delegates directly to PfsFileReadRaw. For PFSC
 * files it reads the PFSC header, identifies the compressed blocks that
 * overlap the requested range, decompresses them with zlib, and copies the
 * result into @p p_Data.
 */
bool PfsFileRead(pfs_context &p_Ctx, const pfs_dinode *p_Dinode, const std::vector<uint64_t> &p_BlockList, uint64_t p_FileSize, uint64_t p_Offset, unsigned char *p_Data, uint64_t p_DataSize);

// ============================================================================
// Directory parsing
// ============================================================================

/*
 * @brief Iterates over directory entries in a raw directory-data buffer.
 *
 * Invokes @p p_Callback for each valid entry. "." and ".." entries are
 * included. The callback can stop enumeration early by returning false.
 *
 * @return Number of entries successfully parsed.
 */
size_t PfsParseDirEntries(pfs_context &p_Ctx, const unsigned char *p_Data, uint64_t p_DataSize, PfsDirEntryCb p_Callback);

/*
 * @brief Parses the super-root directory to discover the user-root inode and
          populates `pfs_context::user_root_dir_ino`.
 */
bool PfsParseSuperRootDirectory(pfs_context &p_Ctx);

// ============================================================================
// Extraction (image -> filesystem)
// ============================================================================

/*
 * @brief Extracts a single file from the PFS image to disk.
 *
 * @param p_Ino         Inode number of the file to extract.
 * @param p_OutputPath  Destination path on the local filesystem.
 * @return true on success.
 */
bool PfsExtractFile(pfs_context &p_Ctx, uint32_t p_Ino, const std::string &p_OutputPath);

/*
 * @brief Extracts a single directory entry (file or directory) recursively.
 *
 * Dispatches to PfsExtractFile for files and PfsUnpackDirectory for
 * directories. "." and ".." entries are skipped.
 */
bool PfsUnpackEntry(pfs_context &p_Ctx, uint32_t p_Ino, pfs_entry_type p_Type, const std::string &p_Name, const std::string &p_ParentDir, const std::string &p_OutputDir);

/*
 * @brief Recursively extracts all entries in a directory.
 */
bool PfsUnpackDirectory(pfs_context &p_Ctx, uint32_t p_Ino, const std::string &p_ParentDir, const std::string &p_OutputDir);

/*
 * @brief Extracts the entire PFS image to @p p_OutputDir.
 *
 * Entry point for full save-data extraction. Parses the super-root, discovers
 * the user root, and recursively unpacks every file and directory.
 */
bool PfsUnpackAll(pfs_context &p_Ctx, const std::string &p_OutputDir);

// ============================================================================
// Writing / repacking (filesystem -> image)
// ============================================================================

/*
 * @brief Writes @p p_BlockCount basic blocks back into the PFS image.
 *
 * If the image is encrypted, blocks are re-encrypted with AES-XTS before being
 * written. This is the write counterpart of PfsReadBlocks.
 */
bool PfsWriteBlocks(pfs_context &p_Ctx, uint64_t p_BlockNo, const unsigned char *p_Data, uint64_t p_BlockCount);

/*
 * @brief Replaces a single file in the PFS image from a file on disk.
 *
 * Reads @p p_InputPath, writes the data into the inode's existing block map,
 * and updates `pfs_dinode::size` to reflect the new file length (the file must
 * not grow beyond the originally allocated block count).
 */
bool PfsPackFile(pfs_context &p_Ctx, uint32_t p_Ino, const std::string &p_InputPath);

/*
 * @brief Repacks a single directory entry (file or directory) recursively.
 */
bool PfsPackEntry(pfs_context &p_Ctx, uint32_t p_Ino, pfs_entry_type p_Type, const std::string &p_Name, const std::string &p_ParentDir, const std::string &p_InputDir);

/*
 * @brief Recursively repacks all entries in a directory.
 */
bool PfsPackDirectory(pfs_context &p_Ctx, uint32_t p_Ino, const std::string &p_ParentDir, const std::string &p_InputDir);

/*
 * @brief Repacks the entire PFS image from the directory tree at @p p_InputDir.
 *
 * Entry point for re-encryption. Mirrors the structure of PfsUnpackAll: walks
 * the original inode tree and replaces each file's data blocks with the
 * contents of the corresponding file on disk.
 */
bool PfsPackAll(pfs_context &p_Ctx, const std::string &p_InputDir);

/*
 * @brief Computes HMAC-SHA256 digests for all referenced blocks in a signed
 PFS image and stores them in the corresponding inode block-map entries and in
 the header's super_root_dinode.
 *
 * Call after packing, before encrypting a fresh image or directly on an
 * encrypted image. The context must reflect the current encryption mode.
 */
bool PfsSignAllBlocks(pfs_context &p_Ctx);

// ============================================================================
// Image creation (filesystem -> new PFS image from scratch)
// ============================================================================

/*
 * @brief Estimates the minimum number of PFS blocks required by the content of
          @p p_InputDir.
 *
 * Performs the same directory scan and geometry calculation as
 * PfsCreateImage() but skips the actual image allocation and population. The
 * returned count does NOT include any caller-imposed minimum (the hard floor
 * of 96) - that is the caller's responsibility.
 *
 * Use this before PfsCreateImage() when the caller needs to know the content-
 * driven block count in advance (e.g. to patch SAVEDATA_BLOCKS in the SFO
 * before the image is built, avoiding a double-build).
 *
 * @param p_InputDir        Directory containing the save-data files.
 * @param p_BasicBlockSize  Basic block size (power of two, validated).
 * @param p_Format          PFS inode format to use.
 * @return Minimum block count, or 0 on error.
 */
uint64_t PfsEstimateImageBlocks(const std::string &p_InputDir, uint32_t p_BasicBlockSize, pfs_format p_Format);

/** Allocation details for finalizing a freshly built sequential image. */
struct PfsImageLayout {
  /** Sequential signed-32 saves with 32 KiB blocks round odd counts up. */
  static constexpr uint64_t BackupBlock(uint64_t p_TotalBlocks) {
    return p_TotalBlocks / 2 + p_TotalBlocks % 2 + 15;
  }

  uint64_t used_block_count{0}; /**< End of allocated data, exclusive. Skip backup_block inside this range. */
  uint64_t backup_block{0};     /**< Reserved header block, or zero if absent. */
};

/*
 * @brief Creates a new PFS image from a directory tree on disk.
 *
 * Builds a complete PFS image from scratch by:
 *   1. Scanning the input directory to enumerate all files and directories.
 *   2. Computing the required image geometry (inode count, block count, inode-
 *      block count, data-block count).
 *   3. Allocating and zero-filling the image buffer.
 *   4. Populating the super-block header with the given parameters.
 *   5. Creating inodes for the super-root directory, user-root ("uroot"), and
 *      every file / sub-directory found in the input tree.
 *   6. Writing directory-entry data for each directory.
 *   7. Copying file content into allocated data blocks.
 *
 * The resulting image is NOT encrypted - it is a plaintext PFS image ready to
 * be encrypted by the save_data::Encrypt pipeline. The caller must set the
 * crypt_seed and encryption keys externally.
 *
 * @param p_InputDir         Directory containing the save-data files.
 * @param p_BasicBlockSize   Basic block size (must be a power of two in
 *                           [PFS_MIN_BLOCK_SIZE, PFS_MAX_BLOCK_SIZE]).
 * @param p_Format           PFS inode format to use.
 * @param p_IsEncrypted      Requested final encryption mode. Creation always emits plaintext.
 * @param p_IsSigned         Must agree with the signed bit of p_Format.
 * @param p_SdKeyVer         Save-data key version to write into the header.
 * @param p_CryptSeed        16-byte crypto seed for derivative key generation.
 * @param p_NumBlocks        Minimum number of PFS blocks in the output image.
 *                           0 means "auto" (use the computed minimum). The
 *                           hard floor is always 96 blocks; values below 96
 *                           are silently raised to 96.
 * @param[out] p_ImageData   Populated PFS image buffer on success.
 * @param[out] p_Layout      Optional allocation details for Encrypt().
 * @return true on success, false on any error.
 */
bool PfsCreateImage(const std::string &p_InputDir, uint32_t p_BasicBlockSize, pfs_format p_Format, bool p_IsEncrypted, bool p_IsSigned, uint32_t p_SdKeyVer, const std::vector<unsigned char> &p_CryptSeed, uint32_t p_NumBlocks, std::vector<unsigned char> &p_ImageData, PfsImageLayout *p_Layout = nullptr);

/*
 * @brief Overload that accepts custom inode assignments and directory
 *        entry ordering from the original PFS.
 *
 * @param p_InodeMap   Map of relative path (e.g. "sce_sys/param.sfo") to the
 *                     inode number it should receive. Paths are relative to
 *                     the user-root directory. Directories before files. If
 *                     empty, auto-assignment is used (alphabetical).
 * @param p_DirChildOrder  Map of directory relative path to ordered list of
 *                         child NAMES (not paths) in the desired directory
 *                         entry order. Empty string key = uroot. If empty,
 *                         children are listed in inode-number order.
 * @param p_BlockLayout    Optional map of inode number to explicit data-block
 *                         and indirect-block assignments. When provided, data
 *                         blocks are placed at the specified physical block
 *                         positions (which may be non-contiguous), and
 *                         indirect blocks are placed at the specified
 *                         positions. When null, contiguous allocation in inode
 *                         order is used.
 */

/*
 * @brief Explicit block layout for a single inode.
 *
 * Used by the PfsCreateImage overload that accepts a block layout map to
 * reproduce the exact physical block placement of an existing PFS image.
 */
struct PfsExplicitBlockLayout {
  std::vector<uint64_t> data_blocks;     /**< Data block numbers in logical access order. */
  std::vector<uint64_t> indirect_blocks; /**< Physical indirect block numbers [level-0..., level-1]. */
};

/** @brief Map of inode number to its explicit block layout. */
using PfsBlockLayoutMap = std::map<uint32_t, PfsExplicitBlockLayout>;

bool PfsCreateImage(const std::string &p_InputDir, uint32_t p_BasicBlockSize, pfs_format p_Format, bool p_IsEncrypted, bool p_IsSigned, uint32_t p_SdKeyVer, const std::vector<unsigned char> &p_CryptSeed, uint32_t p_NumBlocks, std::vector<unsigned char> &p_ImageData, const std::map<std::string, uint32_t> &p_InodeMap, const std::map<std::string, std::vector<std::string>> &p_DirChildOrder, const PfsBlockLayoutMap *p_BlockLayout = nullptr);

} // namespace pfs

#endif // PFS_H_
