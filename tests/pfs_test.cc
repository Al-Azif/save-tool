// This is an open source non-commercial project. Dear PVS-Studio, please check it.
// PVS-Studio Static Code Analyzer for C, C++, C#, and Java: https://pvs-studio.com

/*
 * File: pfs_test.cc
 *
 * Summary:
 *     Unit tests for the PFS filesystem layer.
 *
 * Description:
 *     Covers ilog2, offset/block conversion, block I/O, inode resolution,
 *     directory parsing, and path traversal protection.
 */

// Self
#include "pfs.h"

// C

// C++
#include <algorithm>  // std::min
#include <cstring>    // std::memcpy, std::memmove
#include <filesystem> // std::filesystem::create_directories, std::filesystem::exists, std::filesystem::path, std::filesystem::remove_all, std::filesystem::temp_directory_path
#include <fstream>    // std::ifstream, std::ofstream
#include <vector>     // std::vector

// Other libraries
#include <gtest/gtest.h> // testing macros

// This Project's
#include "mapped_buffer.h" // MappedBuffer

// Banned
// #include "../external/banned/banned.h"

// ============================================================================
// ilog2
// ============================================================================

// @brief Exhaustive test of @c ilog2_64 for powers of two across all 64 bit
//        positions, plus boundary values (0, 3, UINT64_MAX, etc.).
TEST(Pfs, Ilog2) {
  EXPECT_EQ(pfs::ilog2_64(0), 0u);
  EXPECT_EQ(pfs::ilog2_64(1), 0u);
  EXPECT_EQ(pfs::ilog2_64(2), 1u);
  EXPECT_EQ(pfs::ilog2_64(3), 1u);
  EXPECT_EQ(pfs::ilog2_64(0x1000), 12u);

  EXPECT_EQ(pfs::ilog2_64(UINT64_C(0xFFFFFFFFFFFFFFFF)), 63u);
  EXPECT_EQ(pfs::ilog2_64(UINT64_C(0x8000000000000000)), 63u);
  EXPECT_EQ(pfs::ilog2_64(UINT64_C(0x7FFFFFFFFFFFFFFF)), 62u);

  for (unsigned int shift{0}; shift < 64; ++shift) {
    uint64_t val{(shift == 63) ? (UINT64_C(1) << 63) : (UINT64_C(1) << shift)};
    EXPECT_EQ(pfs::ilog2_64(val), shift);
  }
}

// ============================================================================
// Test helpers
// ============================================================================

/*
 * @brief Build a minimal in-memory @c pfs_context for testing.
 *
 * The context references a static 0x10000-byte zero-filled buffer with a block
 * size of 4096 (shift 12). This is sufficient for the pure-logic helpers that
 * do not require real cryptographic material or a genuine PFS image.
 *
 * @return A @c pfs_context whose @c data member points to the static buffer.
 */
static pfs::pfs_context makeCtx() {
  static MappedBuffer dummy(std::vector<unsigned char>(0x10000, 0));
  static pfs::pfs_header dummy_hdr{};
  // Provide zeros for most fields; we will override the few we care about
  pfs::pfs_context ctx{
      dummy,              // data reference
      &dummy_hdr,         // header pointer
      0, 0, 0, 0,         // basic_block_size,mask,qmask,shift
      0, 0,               // encdec_sector_size, shift
      pfs::PFS_FORMAT_32, // format
      false, false,       // is_signed, is_encrypted
      0, 0, 0, 0,         // dinode_struct_size, block_info_struct_size, inodes_per_block, indirect_ptrs_per_block
      {0, 0, 0, 0, 0},    // indirect_ptrs_per_block_for_level
      {}, {}, {},         // enc_tweak_key, enc_data_key, sig_hmac_key
      {}, {},             // xts_key, sector_scratch
      {}, {}, {}, {},     // dinode_scratch, indirect_scratch_0, indirect_scratch_1, file_read_scratch
      0, 0                // super_root_dir_ino, user_root_dir_ino
  };
  ctx.basic_block_size_shift = 12; // Block size 4096
  ctx.basic_block_size = (1u << ctx.basic_block_size_shift);
  ctx.basic_block_qmask = (1 << 12) - 1;
  ctx.basic_block_mask = ~ctx.basic_block_qmask;

  // Pre-allocate PFS scratch buffers (mirrors save_data.cc initialisation).
  ctx.dinode_scratch.resize(ctx.basic_block_size);
  ctx.indirect_scratch_0.resize(ctx.basic_block_size);
  ctx.indirect_scratch_1.resize(ctx.basic_block_size);
  ctx.file_read_scratch.resize(ctx.basic_block_size * 2);

  return ctx;
}

// ============================================================================
// Offset / block-number conversions
// ============================================================================

// @brief Validate all offset <-> block-number conversion helpers against hand-
//        calculated values for the 4096-byte block size.
TEST(Pfs, OffsetConversions) {
  pfs::pfs_context ctx{makeCtx()};
  EXPECT_EQ(pfs::PfsBlockNoToOffset(ctx, 1), 0x1000);
  EXPECT_EQ(pfs::PfsOffsetInBlock(ctx, 0x1234), 0x234);
  EXPECT_EQ(pfs::PfsOffsetToBlockNo(ctx, 0x1234), 0x1);
  EXPECT_EQ(pfs::PfsBlockRoundUp(ctx, 0x1234), 0x2000);
  EXPECT_EQ(pfs::PfsLbnToSize(ctx, 0x1500, 1), 0x1000);
}

// ============================================================================
// Block I/O
// ============================================================================

/*
 * @brief Write content directly into the context's data buffer at a given
 *        block number.
 *
 * This bypasses @c PfsWriteBlocks so that the test can independently set up
 * known block content before reading it back through the public API.
 *
 * @param[in,out] ctx     PFS context whose @c data member is modified.
 * @param[in]     blockNo Zero-based block index.
 * @param[in]     buf     Data to copy (truncated to one block if larger).
 */
static void writeBlock(pfs::pfs_context &ctx, uint64_t blockNo, const std::vector<unsigned char> &buf) {
  size_t off{blockNo << ctx.basic_block_size_shift};
  ::memmove(ctx.data.data() + off, buf.data(), std::min(buf.size(), ctx.basic_block_size));
}

// @brief Write two blocks via @c PfsWriteBlocks, read them back with @c
//        PfsReadBlocks, and verify content. Also confirm that out-of-range
//        operations are rejected.
TEST(Pfs, ReadWriteBlocks) {
  pfs::pfs_context ctx{makeCtx()};
  // Data area initially zero
  std::vector<unsigned char> buf(ctx.basic_block_size * 2, 0xAA);
  // Write two blocks at block 1
  EXPECT_TRUE(pfs::PfsWriteBlocks(ctx, 1, buf.data(), 2));
  // Read back and verify contents
  std::vector<unsigned char> out(ctx.basic_block_size * 2);
  EXPECT_TRUE(pfs::PfsReadBlocks(ctx, 1, out.data(), 2));
  EXPECT_EQ(out, buf);
  // Attempt to read past end should fail
  EXPECT_FALSE(pfs::PfsReadBlocks(ctx, 1000, out.data(), 1));
  // Attempt to write past end should fail
  EXPECT_FALSE(pfs::PfsWriteBlocks(ctx, 1000, buf.data(), 1));
}

// ============================================================================
// Block-number resolution (signed / unsigned & contiguous modes)
// ============================================================================

// @brief Exercise @c PfsGetBlockNoSino for 64-bit format dinodes in normal
//        (indexed) mode and contiguous mode (flag 0x10).
TEST(Pfs, BlockNoSinoModes) {
  pfs::pfs_context ctx{makeCtx()};
  ctx.format = pfs::PFS_FORMAT_64;
  // Set max block count to 2 for super root dinode
  ctx.header->super_root_dinode.sdi64.block_count = 2;
  ctx.header->super_root_dinode.flags = 0; // Normal mode

  // Normal (non-contiguous) dinode uses sdi64 format
  pfs::pfs_dinode dinode1{};
  dinode1.sdi64.direct_blocks[0].block_no = 10;
  dinode1.sdi64.direct_blocks[1].block_no = 11;

  uint64_t out;
  EXPECT_TRUE(pfs::PfsGetBlockNoSino(ctx, &dinode1, 0, &out));
  EXPECT_EQ(out, 10);
  EXPECT_TRUE(pfs::PfsGetBlockNoSino(ctx, &dinode1, 1, &out));
  EXPECT_EQ(out, 11);
  // Counter exceeds max => failure
  EXPECT_FALSE(pfs::PfsGetBlockNoSino(ctx, &dinode1, 5, &out));

  // Contiguous mode: set flag bit 0x10 and non-signed
  ctx.header->super_root_dinode.flags = 0x10;
  ctx.is_signed = false;
  pfs::pfs_dinode dinode2{};
  dinode2.di64.direct_blocks[0].block_no = 20;
  // Counter must be within maxblockcount (2) to avoid early failure
  EXPECT_TRUE(pfs::PfsGetBlockNoSino(ctx, &dinode2, 1, &out));
  EXPECT_EQ(out, 20 + 1);
}

// ============================================================================
// Block-list construction
// ============================================================================

// @brief Build block lists from both indexed dinodes and a sentinel-triggered
//        contiguous layout.
TEST(Pfs, GetBlockListBasic) {
  pfs::pfs_context ctx{makeCtx()};
  ctx.format = pfs::PFS_FORMAT_64;
  pfs::pfs_dinode dinode{};
  dinode.size = ctx.basic_block_size * 3; // Three blocks of data
  dinode.di64.block_count = 3;
  dinode.di64.direct_blocks[0].block_no = 5;
  dinode.di64.direct_blocks[1].block_no = 6;
  dinode.di64.direct_blocks[2].block_no = 7;
  // Header super root is not equal so not treated specially
  std::vector<uint64_t> list;
  EXPECT_TRUE(pfs::PfsGetBlockList(ctx, &dinode, list));
  EXPECT_EQ(list.size(), 3);
  EXPECT_EQ(list[0], 5u);
  EXPECT_EQ(list[1], 6u);
  EXPECT_EQ(list[2], 7u);

  // Simulate sentinel for contiguous
  dinode.sdi64.direct_blocks[1].block_no = UINT64_C(0xFFFFFFFFFFFFFFFF);
  dinode.sdi64.block_count = 5;
  list.clear();
  EXPECT_TRUE(pfs::PfsGetBlockList(ctx, &dinode, list));
  // Expect first block 5 then 5+1,5+2,... to satisfy size
  EXPECT_GE(list.size(), 3u);
}

// ============================================================================
// Raw file read (spanning blocks)
// ============================================================================

// @brief Read a region that spans two blocks and verify the first byte is
//        correct. Also confirm that requesting more data than the block list
//        provides is rejected.
TEST(Pfs, FileReadRawAndError) {
  pfs::pfs_context ctx{makeCtx()};
  ctx.format = pfs::PFS_FORMAT_64;
  // Prepare three blocks of incremental bytes
  for (uint64_t b{0}; b < 3; ++b) {
    std::vector<unsigned char> block(ctx.basic_block_size);
    for (size_t i{0}; i < ctx.basic_block_size; ++i) {
      block[i] = static_cast<unsigned char>(b + i);
    }
    writeBlock(ctx, b, block);
  }
  std::vector<uint64_t> list = {0, 1, 2};
  std::vector<unsigned char> out(ctx.basic_block_size);
  // Read offset that spans blocks
  EXPECT_TRUE(pfs::PfsFileReadRaw(ctx, list, ctx.basic_block_size * 3, ctx.basic_block_size / 2, out.data(), ctx.basic_block_size));
  // Verify first byte matches expected
  EXPECT_EQ(out[0], static_cast<unsigned char>(0 + ctx.basic_block_size / 2));
  // Reading more than list length should fail
  EXPECT_FALSE(pfs::PfsFileReadRaw(ctx, list, ctx.basic_block_size * 3, 0, out.data(), ctx.basic_block_size * 4));
}

// ============================================================================
// Directory-entry parsing
// ============================================================================

// @brief Verify that returning @c false from the callback stops enumeration
//        after the first entry.
TEST(Pfs, ParseDirEntriesCallbackStop) {
  pfs::pfs_context ctx{makeCtx()};
  // Build a small directory buffer with two entries
  std::vector<unsigned char> buf(100, 0);
  // Helper for computing a realistic (small) entry_size value. The on-disk
  // struct contains a huge `name` array, so using `sizeof(pfs_dir_entry)` here
  // would produce a 16KiB+ size and overflow our tiny buffer. Instead we mimic
  // the filesystem packing rules: the minimum header length plus the name
  // bytes, rounded up to a 4-byte boundary.
  auto compute_entry_size = [](uint32_t name_len) {
    uint32_t sz = PFS_MIN_DIR_ENTRY_SIZE + name_len;
    sz = (sz + 3) & ~3u; // Align to 4
    return sz; };

  pfs::pfs_dir_entry *e1{reinterpret_cast<pfs::pfs_dir_entry *>(buf.data())};
  e1->ino = 1;
  e1->type = pfs::PFS_ENTRY_FILE;
  e1->name_size = 3;
  e1->entry_size = compute_entry_size(e1->name_size);
  ::memcpy(e1->name, "foo", 3);
  pfs::pfs_dir_entry *e2{reinterpret_cast<pfs::pfs_dir_entry *>(buf.data() + e1->entry_size)};
  e2->ino = 2;
  e2->type = pfs::PFS_ENTRY_FILE;
  e2->name_size = 3;
  e2->entry_size = compute_entry_size(e2->name_size);
  ::memcpy(e2->name, "bar", 3);

  int count{0};
  size_t got = pfs::PfsParseDirEntries(ctx, buf.data(), buf.size(), [&count](pfs::pfs_context & /*ctx*/, uint32_t /*ino*/, pfs::pfs_entry_type /*type*/, const std::string & /*name*/) {
    ++count;
    return false; // Stop after first entry
  });
  EXPECT_EQ(count, 1);
  EXPECT_EQ(got, 1);
}

// ============================================================================
// Path-traversal protection
// ============================================================================

// @brief @c PfsUnpackEntry must silently refuse to create files outside the
//        destination directory. Entries whose names contain "../" or an
//        embedded "/" are skipped rather than rejected with an error.
TEST(Pfs, UnpackEntryPathTraversalBlocked) {
  pfs::pfs_context ctx{makeCtx()};
  std::filesystem::path tmp{std::filesystem::temp_directory_path() / "pfs_traversal_test"};
  std::filesystem::remove_all(tmp);
  std::filesystem::create_directories(tmp);

  // Traversal sequence should be ignored and not create anything outside
  EXPECT_TRUE(pfs::PfsUnpackEntry(ctx, 0, pfs::PFS_ENTRY_FILE, "../etc/passwd", "", tmp.string()));
  EXPECT_FALSE(std::filesystem::exists(tmp / ".." / "etc" / "passwd"));

  // Embedded slash also rejected
  EXPECT_TRUE(pfs::PfsUnpackEntry(ctx, 0, pfs::PFS_ENTRY_FILE, "subdir/evil", "", tmp.string()));
  EXPECT_FALSE(std::filesystem::exists(tmp / "subdir"));

  std::filesystem::remove_all(tmp);
}

// ============================================================================
// Super-root identity
// ============================================================================

// @brief @c PfsIsSuperRootDinode should return @c true when the dinode byte
//        pattern matches the header's copy and @c false after modification.
TEST(Pfs, SuperRootDetect) {
  pfs::pfs_context ctx{makeCtx()};
  // Set super root dinode to some value and test is_superroot
  pfs::pfs_dinode local;
  ::memcpy(&local, ctx.header ? &ctx.header->super_root_dinode : nullptr, sizeof(local));
  EXPECT_TRUE(pfs::PfsIsSuperRootDinode(ctx, &local));
  local.size = 123;
  EXPECT_FALSE(pfs::PfsIsSuperRootDinode(ctx, &local));
}

// ============================================================================
// Image creation
// ============================================================================

// @brief Verify that PfsCreateImage can handle a file large enough to trigger
//        a doubly-indirect block allocation and that the resulting image can
//        be read back successfully.
TEST(Pfs, CreateImageDoubleIndirect) {
  namespace fs = std::filesystem;

  // Build a temporary directory with a single large file
  fs::path tmp{fs::temp_directory_path() / "pfs_create_test"};
  fs::remove_all(tmp);
  fs::create_directories(tmp);

  // Compute sizes to force overflow past a single indirect block. we use
  // 4096-byte blocks and the 32-bit format so ptrs_per_block is easy to
  // calculate.
  uint64_t bbsize{4096};
  uint64_t ptrs{bbsize / sizeof(pfs::pfs_block32)};
  uint64_t single_cap{PFS_DIRECT_BLOCK_MAX_COUNT + ptrs};
  uint64_t want_blocks{single_cap + 10}; // a little bigger than single
  uint64_t file_size{want_blocks * bbsize};

  fs::path infile{tmp / "bigfile"};
  std::ofstream out(infile, std::ios::binary);
  std::vector<unsigned char> zeros(bbsize, 0);
  for (uint64_t i{0}; i < file_size / bbsize; ++i) {
    out.write(reinterpret_cast<char *>(zeros.data()), zeros.size());
  }
  out.close();

  std::vector<unsigned char> img;
  std::vector<unsigned char> seed(16, 0);
  EXPECT_TRUE(pfs::PfsCreateImage(tmp.string(), static_cast<uint32_t>(bbsize), pfs::PFS_FORMAT_32, false, false, 0, seed, 0, img));

  // Build a context exactly as save_data controller does when loading an
  // image.
  MappedBuffer imgBuf(std::move(img));
  pfs::pfs_context ctx{imgBuf, reinterpret_cast<pfs::pfs_header *>(imgBuf.data()), 0, 0, 0, 0, 0, 0, pfs::PFS_FORMAT_32, false, false, 0, 0, 0, 0, {0, 0, 0, 0, 0}, {}, {}, {}, {}, {}, {}, {}, {}, {}, 0, 0};
  ctx.basic_block_size = bbsize;
  ctx.basic_block_mask = ~(ctx.basic_block_size - 1);
  ctx.basic_block_qmask = ~ctx.basic_block_mask;
  ctx.basic_block_size_shift = pfs::ilog2_64(ctx.basic_block_size);
  ctx.is_encrypted = false;
  ctx.is_signed = false;
  ctx.format = pfs::PFS_FORMAT_32;
  ctx.dinode_struct_size = PFS_DINODE_TOP_STRUCT_SIZE + PFS_DINODE32_STRUCT_SIZE;
  ctx.block_info_struct_size = sizeof(pfs::pfs_block32);
  ctx.indirect_ptrs_per_block = ctx.basic_block_size / ctx.block_info_struct_size;
  ctx.inodes_per_block = ctx.basic_block_size / ctx.dinode_struct_size;
  int64_t iptr{static_cast<int64_t>(ctx.indirect_ptrs_per_block)};
  for (size_t i{0}; i < PFS_INDIRECT_BLOCK_MAX_COUNT; ++i) {
    ctx.indirect_ptrs_per_block_for_level[i] = iptr;
    iptr *= ctx.indirect_ptrs_per_block;
  }
  ctx.super_root_dir_ino = static_cast<uint32_t>(ctx.header->super_root_dir_ino);
  ctx.user_root_dir_ino = 0;

  // Pre-allocate PFS scratch buffers (mirrors save_data.cc initialisation).
  ctx.dinode_scratch.resize(ctx.basic_block_size);
  ctx.indirect_scratch_0.resize(ctx.basic_block_size);
  ctx.indirect_scratch_1.resize(ctx.basic_block_size);
  ctx.file_read_scratch.resize(ctx.basic_block_size * 2);

  // Locate the user root inode
  ASSERT_TRUE(pfs::PfsParseSuperRootDirectory(ctx));

  // Read the directory contents to discover the inode of "bigfile"
  pfs::pfs_dinode urd;
  ASSERT_TRUE(pfs::PfsGetDinode(ctx, ctx.user_root_dir_ino, &urd));
  std::vector<uint64_t> blklist;
  ASSERT_TRUE(pfs::PfsGetBlockList(ctx, &urd, blklist));
  std::vector<unsigned char> dirdata(urd.size);
  ASSERT_TRUE(pfs::PfsFileRead(ctx, &urd, blklist, urd.size, 0, dirdata.data(), urd.size));
  uint32_t bigino{0};
  pfs::PfsParseDirEntries(ctx, dirdata.data(), dirdata.size(), [&](pfs::pfs_context &, uint32_t ino, pfs::pfs_entry_type, const std::string &name) {
    if (name == "bigfile") {
      bigino = ino;
      return false;
    }
    return true; });
  ASSERT_NE(bigino, 0u);

  // Verify the block list length matches what we asked for
  pfs::pfs_dinode filedinode;
  ASSERT_TRUE(pfs::PfsGetDinode(ctx, bigino, &filedinode));

  // Sanity-check that the dinode indirect pointers look reasonable
  uint64_t ptr0{0};
  uint64_t ptr1{0};
  switch (ctx.format) {
  case pfs::PFS_FORMAT_32:
    ptr0 = filedinode.di32.indirect_blocks[0].block_no;
    ptr1 = filedinode.di32.indirect_blocks[1].block_no;
    break;
  case pfs::PFS_FORMAT_64:
    ptr0 = filedinode.di64.indirect_blocks[0].block_no;
    ptr1 = filedinode.di64.indirect_blocks[1].block_no;
    break;
  case pfs::PFS_FORMAT_32_SIGNED:
    ptr0 = filedinode.sdi32.indirect_blocks[0].block_no;
    ptr1 = filedinode.sdi32.indirect_blocks[1].block_no;
    break;
  case pfs::PFS_FORMAT_64_SIGNED:
    ptr0 = filedinode.sdi64.indirect_blocks[0].block_no;
    ptr1 = filedinode.sdi64.indirect_blocks[1].block_no;
    break;
  }
  EXPECT_NE(ptr0, 0u);
  EXPECT_NE(ptr1, 0u);

  std::vector<uint64_t> fileblks;
  ASSERT_TRUE(pfs::PfsGetBlockList(ctx, &filedinode, fileblks));
  if (fileblks.size() != want_blocks) {
    std::cout << "unexpected block count: " << fileblks.size() << " vs " << want_blocks << "\n";
    std::cout << "first 20 blknos: ";
    for (size_t i{0}; i < fileblks.size() && i < 20; ++i) {
      std::cout << fileblks[i] << " ";
    }
    std::cout << "\n";
  }
  EXPECT_EQ(fileblks.size(), want_blocks);

  // Finally make sure we can unpack the file and the size is correct
  fs::path outdir{tmp / "out"};
  fs::create_directories(outdir);
  ASSERT_TRUE(pfs::PfsUnpackEntry(ctx, bigino, pfs::PFS_ENTRY_FILE, "bigfile", "", outdir.string()));
  EXPECT_TRUE(fs::exists(outdir / "bigfile"));
  EXPECT_EQ(fs::file_size(outdir / "bigfile"), file_size);

  fs::remove_all(tmp);
}

// @brief Creating an image with an entry larger than double-indirect capacity
//        should fail.
TEST(Pfs, CreateImageTooBig) {
  namespace fs = std::filesystem;
  fs::path tmp{fs::temp_directory_path() / "pfs_create_too_big"};
  fs::remove_all(tmp);
  fs::create_directories(tmp);

  uint64_t bbsize{4096};
  uint64_t ptrs{bbsize / sizeof(pfs::pfs_block32)};
  uint64_t max_single{PFS_DIRECT_BLOCK_MAX_COUNT + ptrs};
  uint64_t max_double{max_single + ptrs * ptrs};
  uint64_t want_blocks{max_double + 1}; // Just beyond double limit
  uint64_t file_size{want_blocks * bbsize};

  fs::path infile{tmp / "huge"};
  std::ofstream out(infile, std::ios::binary);
  std::vector<unsigned char> zeros(bbsize, 0);
  for (uint64_t i{0}; i < file_size / bbsize; ++i) {
    out.write(reinterpret_cast<char *>(zeros.data()), zeros.size());
  }
  out.close();

  std::vector<unsigned char> img;
  std::vector<unsigned char> seed(16, 0);
  EXPECT_FALSE(pfs::PfsCreateImage(tmp.string(), static_cast<uint32_t>(bbsize), pfs::PFS_FORMAT_32, false, false, 0, seed, 0, img));

  fs::remove_all(tmp);
}
