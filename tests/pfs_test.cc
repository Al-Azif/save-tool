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
#include <algorithm>    // std::min
#include <chrono>       // std::chrono::steady_clock::now
#include <cstddef>      // size_t
#include <cstdint>      // int64_t, uint32_t, UINT64_C, UINT64_MAX, uint64_t
#include <cstring>      // std::memmove, std::memset
#include <filesystem>   // std::filesystem::create_directories, std::filesystem::create_directory, std::filesystem::create_directory_symlink, std::filesystem::create_symlink, std::filesystem::exists, std::filesystem::file_size, std::filesystem::path, std::filesystem::remove_all, std::filesystem::resize_file, std::filesystem::temp_directory_path
#include <fstream>      // std::ifstream, std::ofstream
#include <ios>          // std::ios::binary
#include <iostream>     // std::cout
#include <string>       // std::string, std::to_string
#include <system_error> // std::error_code
#include <utility>      // std::move
#include <vector>       // std::vector

// Other libraries
#include <gtest/gtest.h> // ASSERT_EQ, ASSERT_NE, ASSERT_TRUE, EXPECT_EQ, EXPECT_FALSE, EXPECT_NE, EXPECT_TRUE, TEST

// This Project's
#include "mapped_buffer.h" // MappedBuffer

// Banned
#include "../external/banned/banned.h"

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
  dummy_hdr = {};
  std::memset(dummy.data(), 0, dummy.size());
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
  ctx.file_read_scratch.resize(ctx.basic_block_size);

  return ctx;
}

// ============================================================================
// Offset / block-number conversions
// ============================================================================

// @brief Validate all offset <-> block-number conversion helpers against hand-
//        calculated values for the 4096-byte block size.
TEST(Pfs, OffsetConversions) {
  auto ctx = makeCtx();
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
  std::memmove(ctx.data.data() + off, buf.data(), std::min(buf.size(), ctx.basic_block_size));
}

// @brief Write two blocks via @c PfsWriteBlocks, read them back with @c
//        PfsReadBlocks, and verify content. Also confirm that out-of-range
//        operations are rejected.
TEST(Pfs, ReadWriteBlocks) {
  auto ctx = makeCtx();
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
  auto ctx = makeCtx();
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
  auto ctx = makeCtx();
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
  dinode.di64.direct_blocks[1].block_no = UINT64_C(0xFFFFFFFFFFFFFFFF);
  dinode.di64.block_count = 5;
  list.clear();
  EXPECT_TRUE(pfs::PfsGetBlockList(ctx, &dinode, list));
  // Expect first block 5 then 5+1,5+2,... to satisfy size
  EXPECT_EQ(list, (std::vector<uint64_t>{5, 6, 7}));
}

// ============================================================================
// Raw file read (spanning blocks)
// ============================================================================

// @brief Read a region that spans two blocks and verify the first byte is
//        correct. Also confirm that requesting more data than the block list
//        provides is rejected.
TEST(Pfs, FileReadRawAndError) {
  auto ctx = makeCtx();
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
  auto ctx = makeCtx();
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
  std::memmove(e1->name, "foo", 3);
  pfs::pfs_dir_entry *e2{reinterpret_cast<pfs::pfs_dir_entry *>(buf.data() + e1->entry_size)};
  e2->ino = 2;
  e2->type = pfs::PFS_ENTRY_FILE;
  e2->name_size = 3;
  e2->entry_size = compute_entry_size(e2->name_size);
  std::memmove(e2->name, "bar", 3);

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

// Invalid names must propagate failure to the extraction caller.
TEST(Pfs, UnpackEntryPathTraversalBlocked) {
  auto ctx = makeCtx();
  std::filesystem::path tmp{std::filesystem::temp_directory_path() / "pfs_traversal_test"};
  std::filesystem::remove_all(tmp);
  std::filesystem::create_directories(tmp);

  EXPECT_FALSE(pfs::PfsUnpackEntry(ctx, 0, pfs::PFS_ENTRY_FILE, "../etc/passwd", "", tmp.string()));
  EXPECT_FALSE(std::filesystem::exists(tmp / ".." / "etc" / "passwd"));

  // Embedded slash also rejected
  EXPECT_FALSE(pfs::PfsUnpackEntry(ctx, 0, pfs::PFS_ENTRY_FILE, "subdir/evil", "", tmp.string()));
  EXPECT_FALSE(std::filesystem::exists(tmp / "subdir"));

  std::filesystem::remove_all(tmp);
}

// ============================================================================
// Super-root identity
// ============================================================================

// @brief @c PfsIsSuperRootDinode should return @c true when the dinode byte
//        pattern matches the header's copy and @c false after modification.
TEST(Pfs, SuperRootDetect) {
  auto ctx = makeCtx();
  // Set super root dinode to some value and test is_superroot
  ASSERT_NE(ctx.header, nullptr);
  pfs::pfs_dinode local{ctx.header->super_root_dinode};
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

  // Build a temporary directory with a single large file
  std::filesystem::path tmp{std::filesystem::temp_directory_path() / "pfs_create_test"};
  std::filesystem::remove_all(tmp);
  std::filesystem::create_directories(tmp);

  // Compute sizes to force overflow past a single indirect block. we use
  // 4096-byte blocks and the 32-bit format so ptrs_per_block is easy to
  // calculate.
  uint64_t bbsize{4096};
  uint64_t ptrs{bbsize / sizeof(pfs::pfs_block32)};
  uint64_t single_cap{PFS_DIRECT_BLOCK_MAX_COUNT + ptrs};
  uint64_t want_blocks{single_cap + 10}; // a little bigger than single
  uint64_t file_size{want_blocks * bbsize};

  std::filesystem::path infile{tmp / "bigfile"};
  ASSERT_TRUE(std::ofstream(infile, std::ios::binary).good());
  std::filesystem::resize_file(infile, file_size);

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
  ctx.file_read_scratch.resize(ctx.basic_block_size);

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
  std::filesystem::path outdir{tmp / "out"};
  std::filesystem::create_directories(outdir);
  ASSERT_TRUE(pfs::PfsUnpackEntry(ctx, bigino, pfs::PFS_ENTRY_FILE, "bigfile", "", outdir.string()));
  EXPECT_TRUE(std::filesystem::exists(outdir / "bigfile"));
  EXPECT_EQ(std::filesystem::file_size(outdir / "bigfile"), file_size);

  std::filesystem::remove_all(tmp);
}

// @brief Creating an image with an entry larger than double-indirect capacity
//        should fail.
TEST(Pfs, CreateImageTooBig) {
  std::filesystem::path tmp{std::filesystem::temp_directory_path() / "pfs_create_too_big"};
  std::filesystem::remove_all(tmp);
  std::filesystem::create_directories(tmp);

  uint64_t bbsize{4096};
  uint64_t ptrs{bbsize / sizeof(pfs::pfs_block32)};
  uint64_t max_single{PFS_DIRECT_BLOCK_MAX_COUNT + ptrs};
  uint64_t max_double{max_single + ptrs * ptrs};
  uint64_t want_blocks{max_double + 1}; // Just beyond double limit
  uint64_t file_size{want_blocks * bbsize};

  std::filesystem::path infile{tmp / "huge"};
  ASSERT_TRUE(std::ofstream(infile, std::ios::binary).good());
  std::filesystem::resize_file(infile, file_size);

  std::vector<unsigned char> img;
  std::vector<unsigned char> seed(16, 0);
  EXPECT_FALSE(pfs::PfsCreateImage(tmp.string(), static_cast<uint32_t>(bbsize), pfs::PFS_FORMAT_32, false, false, 0, seed, 0, img));

  std::filesystem::remove_all(tmp);
}

TEST(Pfs, FragmentedReadAndBounds) {
  auto ctx = makeCtx();
  const auto n = ctx.basic_block_size;
  std::memset(ctx.data.data() + 2 * n, 1, n);
  std::memset(ctx.data.data() + 3 * n, 2, n);
  std::memset(ctx.data.data() + 7 * n, 3, n);
  std::vector<unsigned char> out(5);
  ASSERT_TRUE(pfs::PfsFileReadRaw(ctx, {2, 7}, n + 3, n - 2, out.data(), 5));
  EXPECT_EQ(out, (std::vector<unsigned char>{1, 1, 3, 3, 3}));
  EXPECT_FALSE(pfs::PfsFileReadRaw(ctx, {2}, n + 3, n - 2, out.data(), 5));
  EXPECT_FALSE(pfs::PfsFileReadRaw(ctx, {2}, n, UINT64_MAX, out.data(), 2));
  EXPECT_TRUE(pfs::PfsFileReadRaw(ctx, {}, 0, 0, nullptr, 0));
  EXPECT_FALSE(pfs::PfsReadBlocks(ctx, UINT64_MAX, out.data(), 1));
  EXPECT_FALSE(pfs::PfsWriteBlocks(ctx, 0, out.data(), UINT64_MAX));
}

TEST(Pfs, DirectoryRecordBounds) {
  auto ctx = makeCtx();
  std::vector<unsigned char> bytes(24);
  const uint32_t fields[]{0, 5, 2, 24};
  std::memmove(bytes.data(), fields, 16);
  bytes[16] = bytes[17] = '.';
  EXPECT_EQ(pfs::PfsParseDirEntries(ctx, bytes.data(), bytes.size(), {}), 1u);
  for (auto pos : {4, 8, 12}) {
    auto bad = bytes;
    bad[pos] = 255;
    EXPECT_EQ(pfs::PfsParseDirEntries(ctx, bad.data(), bad.size(), {}), 0u);
  }
  EXPECT_EQ(pfs::PfsParseDirEntries(ctx, bytes.data(), 20, {}), 0u);
}

TEST(Pfs, CompressedAndStoredBlocks) {
  auto ctx = makeCtx();
  // A zlib stream for 4096 'A' bytes followed by a stored block.
  const unsigned char compressed[]{120, 156, 237, 193, 1, 13, 0, 0, 0, 194, 160, 108, 239, 95, 202, 30, 14, 40, 0, 0, 0, 224, 221, 0, 255, 173, 16, 61};
  auto *bytes = ctx.data.data() + 4096;
  pfs::pfsc_header header{};
  header.magic = PFSC_MAGIC;
  header.block_size = 4096;
  header.alignment = 4096;
  header.block_table_offset = 64;
  header.rounded_file_size = 8192;
  header.block_data_offset = 128;
  std::memmove(bytes, &header, sizeof(header));
  uint64_t offsets[]{128, 128 + sizeof(compressed), 128 + sizeof(compressed) + 4096};
  std::memmove(bytes + 64, offsets, sizeof(offsets));
  std::memmove(bytes + 128, compressed, sizeof(compressed));
  std::memset(bytes + offsets[1], 'B', 4096);
  pfs::pfs_dinode inode{};
  inode.flags = PFS_FILE_COMPRESSED;
  inode.size = offsets[2];
  std::vector<unsigned char> result(4);
  ASSERT_TRUE(pfs::PfsFileRead(ctx, &inode, {1, 2}, 8192, 4094, result.data(), 4));
  EXPECT_EQ(result, (std::vector<unsigned char>{'A', 'A', 'B', 'B'}));
  bytes[64 + 8] = 0;
  EXPECT_FALSE(pfs::PfsFileRead(ctx, &inode, {1, 2}, 8192, 4094, result.data(), 4));
}

namespace {
struct PfsTestDirectory {
  std::filesystem::path path;
  ~PfsTestDirectory() {
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
  }
};
} // namespace

TEST(Pfs, ValidatesStorageBeforeBlockAccess) {
  const auto dir = std::filesystem::temp_directory_path() / ("pfs-bounds-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
  ASSERT_TRUE(std::filesystem::create_directory(dir));
  const PfsTestDirectory cleanup{dir};
  constexpr size_t n{32768};
  std::vector<unsigned char> bytes;
  const auto build = [&](const std::string &path, bool sign) { return pfs::PfsCreateImage(path, n, pfs::PFS_FORMAT_32_SIGNED, true, sign, 2, std::vector<unsigned char>(16), 96, bytes); };
  EXPECT_FALSE(build(dir.string(), false));
  const auto invalid = dir.string() + '\0' + "suffix";
  EXPECT_FALSE(build(invalid, true));
  EXPECT_EQ(pfs::PfsEstimateImageBlocks(invalid, n, pfs::PFS_FORMAT_32_SIGNED), 0U);
  ASSERT_TRUE(build(dir.string(), true));
  bytes.resize(97 * n);
  MappedBuffer image(std::move(bytes));
  auto ctx = pfs::PfsMakeContext(image);
  ASSERT_TRUE(pfs::PfsInitializeContext(ctx));
  ASSERT_TRUE(pfs::PfsParseSuperRootDirectory(ctx));
  ++ctx.header->dinode_block_count;
  EXPECT_FALSE(pfs::PfsInitializeContext(ctx));
  EXPECT_FALSE(pfs::PfsReadBlocks(ctx, 1, image.data(), 1));
  EXPECT_EQ(ctx.user_root_dir_ino, 0U);
  --ctx.header->dinode_block_count;
  ctx.enc_data_key.assign(15, 1);
  ctx.enc_tweak_key.assign(17, 2);
  EXPECT_FALSE(pfs::PfsInitializeContext(ctx));
  ctx.enc_data_key.assign(16, 1);
  ctx.enc_tweak_key.assign(16, 2);
  ASSERT_TRUE(pfs::PfsInitializeContext(ctx));
  std::vector<unsigned char> block(2 * n, 1);
  EXPECT_FALSE(pfs::PfsReadBlocks(ctx, 95, block.data(), 2));
  EXPECT_FALSE(pfs::PfsWriteBlocks(ctx, 96, block.data(), 1));
  EXPECT_EQ(image.data()[96 * n], 0);
  ctx.reserved_block = 63;
  EXPECT_FALSE(pfs::PfsWriteBlocks(ctx, 62, block.data(), 2));
  EXPECT_TRUE(pfs::PfsReadBlocks(ctx, 64, block.data(), 1));
  ctx.sig_hmac_key.assign(31, 7);
  EXPECT_FALSE(pfs::PfsSignAllBlocks(ctx));
}

TEST(Pfs, RejectsMismatchedEntriesAndPreservesExistingFiles) {
  const auto dir = std::filesystem::temp_directory_path() / ("pfs-entry-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
  const auto input = dir / "input";
  ASSERT_TRUE(std::filesystem::create_directories(input));
  const PfsTestDirectory cleanup{dir};
  ASSERT_TRUE(std::ofstream(input / "file").put('x').good());
  std::vector<unsigned char> bytes;
  ASSERT_TRUE(pfs::PfsCreateImage(input.string(), 32768, pfs::PFS_FORMAT_32_SIGNED, true, true, 2, std::vector<unsigned char>(16), 96, bytes));
  MappedBuffer image(std::move(bytes));
  auto ctx = pfs::PfsMakeContext(image);
  ASSERT_TRUE(pfs::PfsInitializeContext(ctx));
  ASSERT_TRUE(pfs::PfsParseSuperRootDirectory(ctx));
  EXPECT_FALSE(pfs::PfsPackAll(ctx, (dir / "missing").string()));
  EXPECT_FALSE(pfs::PfsExtractFile(ctx, 1, (dir / "bad").string()));
  EXPECT_FALSE(pfs::PfsPackFile(ctx, 1, (input / "file").string()));
  EXPECT_FALSE(pfs::PfsUnpackEntry(ctx, 6, pfs::PFS_ENTRY_FILE, "..", "", dir.string()));
  EXPECT_FALSE(pfs::PfsPackEntry(ctx, 6, pfs::PFS_ENTRY_NONE, "file", "", input.string()));
  const auto out = dir / "out";
  ASSERT_TRUE(std::filesystem::create_directory(out));
  ASSERT_TRUE(pfs::PfsPackAll(ctx, out.string()));
  std::filesystem::create_directory_symlink(input, dir / "alias");
  EXPECT_FALSE(pfs::PfsUnpackAll(ctx, (dir / "alias").string()));
  EXPECT_FALSE(pfs::PfsPackAll(ctx, (dir / "alias").string()));
  std::filesystem::create_symlink(input / "file", out / "file");
  EXPECT_FALSE(pfs::PfsPackAll(ctx, out.string()));
  EXPECT_FALSE(pfs::PfsUnpackAll(ctx, out.string()));
  EXPECT_EQ(std::ifstream(input / "file").get(), 'x');

  // A decode failure after staging must leave the previous output intact.
  auto *inode = reinterpret_cast<pfs::pfs_dinode *>(image.data() + 2 * ctx.basic_block_size + 6 * ctx.dinode_struct_size);
  inode->flags |= PFS_FILE_COMPRESSED;
  inode->size_uncompressed = 10;
  ASSERT_TRUE(std::ofstream(dir / "file").put('y').good());
  EXPECT_FALSE(pfs::PfsUnpackAll(ctx, dir.string()));
  EXPECT_EQ(std::ifstream(dir / "file").get(), 'y');
  EXPECT_TRUE(ctx.directory_stack.empty());
}

TEST(Pfs, SaveLayoutOnDisk) {
  const auto dir = std::filesystem::temp_directory_path() / ("pfs-layout-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
  ASSERT_TRUE(std::filesystem::create_directory(dir));
  const PfsTestDirectory cleanup{dir};
  constexpr size_t n{32768};
  {
    std::ofstream file(dir / "payload", std::ios::binary);
    for (int i = 0; i < 40; ++i)
      file << std::string(n, static_cast<char>(i + 1));
  }
  std::vector<unsigned char> bytes;
  pfs::PfsImageLayout layout;
  ASSERT_TRUE(pfs::PfsCreateImage(dir.string(), n, pfs::PFS_FORMAT_32_SIGNED, true, true, 9, std::vector<unsigned char>(16), 96, bytes, &layout));
  ASSERT_EQ(bytes.size(), 96 * n);
  // Decode independently from the C++ structures used to emit the image.
  auto le = [&](size_t pos, size_t width = 8) {
    uint64_t value{0};
    for(size_t i=0;i<width;++i) value |= uint64_t{bytes.at(pos+i)} << (8*i);
    return value; };
  EXPECT_EQ(le(0), 1u);
  EXPECT_EQ(le(8), 20130315u);
  EXPECT_EQ(le(0x1c, 2), 9u);
  EXPECT_EQ(le(0x20, 4), n);
  EXPECT_EQ(le(0x24, 4), 1u);
  EXPECT_EQ(le(0x28), 1u);
  EXPECT_EQ(le(0x30), 1024u);
  EXPECT_EQ(le(0x38), 96u);
  EXPECT_EQ(le(0x40), 23u);
  EXPECT_EQ(le(0x50, 4), 65536u);
  EXPECT_EQ(le(0x54, 4), 65566u);
  EXPECT_EQ(le(0x58), 729088u);
  EXPECT_EQ(le(0xb0), 23u);
  EXPECT_EQ(le(0xd8), 2u);
  EXPECT_EQ(le(0x2b8), 1u);
  EXPECT_EQ(le(63 * n + 8), 20130315u);
  EXPECT_EQ(le(28 * n + 63 * 4, 4), 0u);
  EXPECT_EQ(le(28 * n + 64 * 4, 4), 0x80000048u);
  EXPECT_EQ(le(72 * n + 20 * 36 + 32, 4), 64u);
  EXPECT_EQ(bytes.at(25 * n + 9), 0x80u);
  MappedBuffer image(std::move(bytes));
  auto ctx = pfs::PfsMakeContext(image);
  ASSERT_TRUE(pfs::PfsInitializeContext(ctx));
  ASSERT_TRUE(pfs::PfsParseSuperRootDirectory(ctx));
  ASSERT_TRUE(pfs::PfsUnpackAll(ctx, (dir / "out").string()));
  std::ifstream input(dir / "out" / "payload", std::ios::binary);
  std::string block(n, 0);
  for (int i = 0; i < 40; ++i) {
    ASSERT_TRUE(input.read(block.data(), n)); // Flawfinder: ignore - The string has exactly n writable bytes.
    ASSERT_EQ(block, std::string(n, static_cast<char>(i + 1)));
  }
}

TEST(Pfs, ReusedSeedAndFragmentedDirectoryWindow) {
  const auto dir = std::filesystem::temp_directory_path() / ("pfs-window-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
  ASSERT_TRUE(std::filesystem::create_directory(dir));
  const PfsTestDirectory cleanup{dir};
  constexpr uint32_t n{32768};
  std::vector<unsigned char> bytes(16, 0x57);
  ASSERT_TRUE(pfs::PfsCreateImage(dir.string(), n, pfs::PFS_FORMAT_32_SIGNED, true, true, 2, bytes, 96, bytes));
  MappedBuffer image(std::move(bytes));
  auto ctx = pfs::PfsMakeContext(image);
  ASSERT_TRUE(pfs::PfsInitializeContext(ctx));
  for (auto b : ctx.header->crypt_seed) {
    EXPECT_EQ(b, 0x57);
  }

  ctx.sig_hmac_key.assign(32, 1);
  ctx.file_read_scratch.clear();
  EXPECT_FALSE(pfs::PfsSignAllBlocks(ctx));
  ASSERT_TRUE(pfs::PfsInitializeContext(ctx));
  ++ctx.indirect_ptrs_per_block;
  EXPECT_FALSE(pfs::PfsSignAllBlocks(ctx));
  ASSERT_TRUE(pfs::PfsInitializeContext(ctx));
  ASSERT_TRUE(pfs::PfsSignAllBlocks(ctx));

  // Put the uroot record across two nonadjacent blocks, splitting either
  // the fixed header or the name. The first record skips the padding.
  auto *root = reinterpret_cast<pfs::pfs_dinode *>(image.data() + 2 * n);
  root->size = uint64_t{2} * n;
  root->sdi32.block_count = 2;
  root->sdi32.direct_blocks[0].block_no = 80;
  root->sdi32.direct_blocks[1].block_no = 90;
  for (uint32_t split : {8u, 18u}) {
    std::vector<unsigned char> records(2 * n);
    const uint32_t first[]{0, pfs::PFS_ENTRY_THIS, 1, n - split};
    const uint32_t second[]{1, pfs::PFS_ENTRY_DIRECTORY, 5, 24};
    std::memmove(records.data(), first, sizeof(first));
    records[16] = '.';
    std::memmove(records.data() + n - split, second, sizeof(second));
    std::memmove(records.data() + n - split + sizeof(second), "uroot", 6);
    std::memmove(image.data() + 80 * n, records.data(), n);
    std::memmove(image.data() + 90 * n, records.data() + n, n);
    ASSERT_TRUE(pfs::PfsParseSuperRootDirectory(ctx));
    EXPECT_EQ(ctx.user_root_dir_ino, 1u);
    // A duplicate uroot must invalidate the entire lookup, including the first result.
    std::memmove(image.data() + 90 * n + 24 - split, records.data() + n - split, 24);
    EXPECT_FALSE(pfs::PfsParseSuperRootDirectory(ctx));
    EXPECT_EQ(ctx.user_root_dir_ino, 0U);
    std::memset(image.data() + 90 * n + 24 - split, 0, 24);
    image.data()[90 * n + 21 - split] = '!';
    EXPECT_FALSE(pfs::PfsParseSuperRootDirectory(ctx));
    EXPECT_TRUE(ctx.directory_stack.empty());
  }
}

TEST(Pfs, PartialDirectoryOrderKeepsNewFiles) {
  const auto dir = std::filesystem::temp_directory_path() / ("pfs-order-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
  ASSERT_TRUE(std::filesystem::create_directory(dir));
  const PfsTestDirectory cleanup{dir};
  for (const auto *name : {"a", "b", "c"}) {
    ASSERT_TRUE(std::ofstream(dir / name).put('x').good());
  }
  std::vector<unsigned char> bytes;
  ASSERT_TRUE(pfs::PfsCreateImage(dir.string(), 32768, pfs::PFS_FORMAT_32_SIGNED, false, true, 2, std::vector<unsigned char>(16), 96, bytes, {}, {{"", {"removed", "c"}}}, nullptr));
  MappedBuffer image(std::move(bytes));
  auto ctx = pfs::PfsMakeContext(image);
  ASSERT_TRUE(pfs::PfsInitializeContext(ctx));
  ASSERT_TRUE(pfs::PfsParseSuperRootDirectory(ctx));
  pfs::pfs_dinode root{};
  ASSERT_TRUE(pfs::PfsGetDinode(ctx, ctx.user_root_dir_ino, &root));
  std::vector<unsigned char> block(ctx.basic_block_size);
  ASSERT_TRUE(pfs::PfsReadBlocks(ctx, root.sdi32.direct_blocks[0].block_no, block.data(), 1));
  std::vector<std::string> names;
  pfs::PfsParseDirEntries(ctx, block.data(), block.size(), [&](pfs::pfs_context &, uint32_t, pfs::pfs_entry_type, const std::string &name) {
    names.push_back(name);
    return true; });
  EXPECT_EQ(names, (std::vector<std::string>{".", "..", "c", "a", "b"}));
}

TEST(Pfs, CustomLayoutAndDirectoryFailures) {
  const auto dir = std::filesystem::temp_directory_path() / ("pfs-custom-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
  ASSERT_TRUE(std::filesystem::create_directory(dir));
  const PfsTestDirectory cleanup{dir};
  constexpr size_t n{32768};
  std::filesystem::create_directory(dir / "nested");
  std::ofstream(dir / "nested" / "file", std::ios::binary).put('x');
  std::vector<unsigned char> bytes;
  for (auto format : {pfs::PFS_FORMAT_32, pfs::PFS_FORMAT_32_SIGNED, pfs::PFS_FORMAT_64, pfs::PFS_FORMAT_64_SIGNED}) {
    ASSERT_TRUE(pfs::PfsCreateImage(dir.string(), n, format, false, (format & 1) != 0, 2, std::vector<unsigned char>(16), 96, bytes));
    MappedBuffer image(std::move(bytes));
    auto ctx = pfs::PfsMakeContext(image);
    ASSERT_TRUE(pfs::PfsInitializeContext(ctx));
    ASSERT_TRUE(pfs::PfsParseSuperRootDirectory(ctx));
    EXPECT_TRUE(pfs::PfsPackAll(ctx, dir.string()));
    ctx.header->magic = 0;
    EXPECT_FALSE(pfs::PfsInitializeContext(ctx));
  }
  pfs::PfsBlockLayoutMap layout;
  auto build = [&]() { return pfs::PfsCreateImage(dir.string(), n, pfs::PFS_FORMAT_32_SIGNED, false, true, 2, std::vector<unsigned char>(16), 96, bytes, {{"nested", 9}, {"nested/file", 12}}, {}, &layout); };
  EXPECT_FALSE(pfs::PfsCreateImage(dir.string(), n, pfs::PFS_FORMAT_32_SIGNED, false, true, 2, std::vector<unsigned char>(16), 96, bytes, {}, {{"nested", {"file", "file"}}}, nullptr));
  layout[12].data_blocks = {1};
  EXPECT_FALSE(build());
  layout[12].data_blocks = {40};
  layout[9].data_blocks = {40};
  EXPECT_FALSE(build());
  layout.erase(9);
  ASSERT_TRUE(build());
  EXPECT_EQ(bytes.at(40 * n), 'x');
  MappedBuffer image(std::move(bytes));
  auto ctx = pfs::PfsMakeContext(image);
  ASSERT_TRUE(pfs::PfsInitializeContext(ctx));
  ASSERT_TRUE(pfs::PfsParseSuperRootDirectory(ctx));
  pfs::pfs_dinode bitmap{};
  ASSERT_TRUE(pfs::PfsGetDinode(ctx, 2, &bitmap));
  const auto *bits = ctx.data.data() + bitmap.sdi32.direct_blocks[0].block_no * n;
  EXPECT_EQ(bits[4], 0);
  EXPECT_EQ(bits[5] & 0x80, 0x80);
  std::filesystem::resize_file(dir / "nested" / "file", n + 1);
  EXPECT_FALSE(pfs::PfsPackAll(ctx, dir.string()));
  EXPECT_TRUE(ctx.directory_stack.empty());
  pfs::pfs_dinode root{};
  ASSERT_TRUE(pfs::PfsGetDinode(ctx, 1, &root));
  auto *firstChild = ctx.data.data() + root.sdi32.direct_blocks[0].block_no * n + 48;
  uint32_t self{1};
  std::memmove(firstChild, &self, sizeof(self));
  EXPECT_FALSE(pfs::PfsPackAll(ctx, dir.string()));
  EXPECT_TRUE(ctx.directory_stack.empty());
}

TEST(Pfs, AddressTableCapacityBoundary) {
  const auto dir = std::filesystem::temp_directory_path() / ("pfs-bat-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
  ASSERT_TRUE(std::filesystem::create_directory(dir));
  const PfsTestDirectory cleanup{dir};
  for (uint32_t total : {1024u, 1025u}) {
    std::vector<unsigned char> bytes;
    ASSERT_TRUE(pfs::PfsCreateImage(dir.string(), 4096, pfs::PFS_FORMAT_32, false, false, 0, std::vector<unsigned char>(16), total, bytes));
    MappedBuffer image(std::move(bytes));
    auto ctx = pfs::PfsMakeContext(image);
    ASSERT_TRUE(pfs::PfsInitializeContext(ctx));
    EXPECT_EQ(ctx.header->nbackup, 0u);
    pfs::pfs_dinode bat{};
    ASSERT_TRUE(pfs::PfsGetDinode(ctx, 5, &bat));
    EXPECT_EQ(bat.size, total * 4u);
    EXPECT_EQ(bat.di32.block_count, total == 1024 ? 1u : 2u);
  }
}
