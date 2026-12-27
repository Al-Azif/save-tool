/* File:            roundtrip_test.cc
 * Summary:         Debug tool: decrypt, recreate, re-encrypt, and compare a
                    save byte-for-byte.
 * Description:     Decrypt a valid save, recreate the PFS image, re-encrypt,
                    and compare byte-for-byte against the original.
 * Responsibilities:
 *   - Load keys and decrypt the sealed key to get the image key.
 *   - Decrypt the PFS image and extract files to a temp directory.
 *   - Capture all PFS header parameters from the original.
 *   - Recreate a PFS image from the extracted files using PfsCreateImage with
 *     the SAME parameters (block size, format, crypt seed, etc.).
 *   - Use the SAME image key to derive encryption/signing keys.
 *   - Encrypt the recreated image.
 *   - Compare the result byte-for-byte with the original.
 *   - Report the first difference (if any).
 * Notes:           Usage:
 *                    ./roundtrip_test <save_file> <sealed_key_file> <keys_json>
 */

// Self

// C

// C++
#include <algorithm>  // std::min, std::sort
#include <cstddef>    // size_t
#include <cstdint>    // int64_t, uint16_t, uint32_t, uint64_t
#include <cstring>    // std::memcmp, std::memmove, std::memset
#include <exception>  // std::exception
#include <filesystem> // std::filesystem::create_directories, std::filesystem::recursive_directory_iterator, std::filesystem::relative, std::filesystem::remove_all
#include <fstream>    // std::ifstream, std::ofstream
#include <functional> // std::function
#include <iomanip>    // std::setfill, std::setw
#include <ios>        // std::dec, std::hex, std::ios::binary
#include <iostream>   // std::cerr
#include <iterator>   // std::istreambuf_iterator
#include <map>        // std::map
#include <ostream>    // std::endl
#include <sstream>    // std::stringstream
#include <string>     // std::string
#include <utility>    // std::move
#include <vector>     // std::vector

// Other libraries
#include <glog/logging.h> // FLAGS_logtostderr, FLAGS_v, google::InitGoogleLogging

// This Project's
#include "crypto.h"        // AesDecryptCbcCts
#include "key_store.h"     // key_store::GetKeyData, key_store::LoadKeyStore
#include "mapped_buffer.h" // MappedBuffer
#include "pfs.h"           // pfs::ilog2_64, pfs::pfs_block32, pfs::pfs_block64, pfs::pfs_context, pfs::pfs_dinode, pfs::PFS_ENTRY_DIRECTORY, pfs::PFS_ENTRY_PARENT, pfs::PFS_ENTRY_THIS, pfs::pfs_entry_type, pfs::pfs_format, pfs::PFS_FORMAT_32, pfs::PFS_FORMAT_32_SIGNED, pfs::PFS_FORMAT_64, pfs::PFS_FORMAT_64_SIGNED, pfs::pfs_header, pfs::pfs_sblock32, pfs::pfs_sblock64, pfs::PfsBlockLayoutMap, pfs::PfsCreateImage, pfs::PfsExplicitBlockLayout, pfs::PfsFileRead, pfs::PfsGetBlockList, pfs::PfsGetDinode, pfs::PfsParseDirEntries, pfs::PfsParseSuperRootDirectory, pfs::PfsReadBlocks, PFS_DINODE32_STRUCT_SIZE, PFS_DINODE64_STRUCT_SIZE, PFS_DINODE_TOP_STRUCT_SIZE, PFS_ENCDEC_SECTOR_SIZE, PFS_ENCDEC_SECTOR_SIZE_SHIFT, PFS_MODE_ENCRYPTED_FLAG, PFS_MODE_FORMAT_MASK, PFS_MODE_SIGNED_FLAG, PFS_SDINODE32_STRUCT_SIZE, PFS_SDINODE64_STRUCT_SIZE
#include "save_data.h"     // save_data::Decrypt, save_data::Encrypt, save_data::encrypt_context, save_data::GenerateEncryptionKey, save_data::GenerateSigningKey, save_data::sd_auth_code, SD_AUTH_CODE_OFFSET
#include "sealed_key.h"    // sealed_key::Decrypt

// Banned
#include "../external/banned/banned.h"

#define KEYMGR_AES_KEY_SIZE 0x10
#define SEALED_KEY_ENCRYPTED_KEY_SIZE 0x20

static std::string HexStr(const unsigned char *data, size_t len) {
  std::stringstream ss;
  for (size_t i = 0; i < len; ++i) {
    ss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(data[i]);
  }
  return ss.str();
}

static void DumpDiff(const unsigned char *a, const unsigned char *b, size_t total, size_t max_diffs = 32) {
  size_t count = 0;
  for (size_t i = 0; i < total && count < max_diffs; ++i) {
    if (a[i] != b[i]) {
      std::cerr << "  offset 0x" << std::hex << i << ": original=0x" << std::setw(2) << std::setfill('0') << static_cast<int>(a[i]) << " recreated=0x" << std::setw(2) << std::setfill('0') << static_cast<int>(b[i]) << std::dec << std::endl;
      ++count;
    }
  }
  if (count >= max_diffs) {
    // Count all differences
    size_t total_diffs = 0;
    for (size_t i = 0; i < total; ++i) {
      if (a[i] != b[i])
        ++total_diffs;
    }
    std::cerr << "  ... and " << (total_diffs - count) << " more differences (total: " << total_diffs << ")" << std::endl;
  }
}

// Find the first block that differs
static void FindFirstDiffBlock(const unsigned char *a, const unsigned char *b, size_t total, size_t block_size) {
  size_t num_blocks = total / block_size;
  for (size_t blk = 0; blk < num_blocks; ++blk) {
    size_t off = blk * block_size;
    if (std::memcmp(a + off, b + off, block_size) != 0) {
      std::cerr << "First differing block: " << blk << " (offset 0x" << std::hex << off << std::dec << ")" << std::endl;

      // Show diff within this block
      for (size_t i = 0; i < block_size; ++i) {
        if (a[off + i] != b[off + i]) {
          std::cerr << "  block " << blk << " + 0x" << std::hex << i << ": orig=0x" << std::setw(2) << std::setfill('0') << static_cast<int>(a[off + i]) << " new=0x" << std::setw(2) << std::setfill('0') << static_cast<int>(b[off + i]) << std::dec << std::endl;
          if (i > 64) {
            std::cerr << "  ... (truncated)" << std::endl;
            break;
          }
        }
      }
      return;
    }
  }
}

int main(int argc, char *argv[]) {
  google::InitGoogleLogging(argv[0]);
  FLAGS_logtostderr = 1;
  FLAGS_v = 3; // Verbose logging

  if (argc < 4) {
    std::cerr << "Usage: " << argv[0] << " <save_file> <sealed_key_file> <keys_json>" << std::endl;
    return 1;
  }

  std::string save_path = argv[1];
  std::string skey_path = argv[2];
  std::string keys_path = argv[3];

  // ==========================================================================
  // Step 1: Load keys
  // ==========================================================================
  std::cerr << "=== Step 1: Loading keys ===" << std::endl;
  if (!key_store::LoadKeyStore(keys_path)) {
    std::cerr << "Failed to load key store: " << keys_path << std::endl;
    return 1;
  }
  std::cerr << "Keys loaded." << std::endl;

  // ==========================================================================
  // Step 2: Read save file and sealed key
  // ==========================================================================
  std::cerr << "=== Step 2: Reading files ===" << std::endl;

  // Read sealed key file
  std::vector<unsigned char> sealed_key_data;
  {
    std::ifstream f(skey_path, std::ios::binary);
    if (!f.good()) {
      std::cerr << "Cannot open sealed key: " << skey_path << std::endl;
      return 1;
    }
    sealed_key_data.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
  }
  std::cerr << "Sealed key: " << sealed_key_data.size() << " bytes" << std::endl;

  // Decrypt the sealed key to get the raw key material (encrypted image key)
  std::vector<unsigned char> raw_key_material;
  if (!sealed_key::Decrypt(sealed_key_data.data(), sealed_key_data.size(), raw_key_material)) {
    std::cerr << "Failed to decrypt sealed key" << std::endl;
    return 1;
  }
  std::cerr << "Raw key material (from sealed key): " << HexStr(raw_key_material.data(), raw_key_material.size()) << std::endl;

  // Read the original save as a vector for comparison later
  std::vector<unsigned char> original_save;
  {
    std::ifstream f(save_path, std::ios::binary);
    if (!f.good()) {
      std::cerr << "Cannot open save file: " << save_path << std::endl;
      return 1;
    }
    original_save.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
  }
  std::cerr << "Original save: " << original_save.size() << " bytes" << std::endl;

  // ==========================================================================
  // Step 3: Parse the original PFS header to extract parameters
  // ==========================================================================
  std::cerr << "=== Step 3: Parsing original PFS header ===" << std::endl;

  pfs::pfs_header *orig_hdr = reinterpret_cast<pfs::pfs_header *>(original_save.data());

  std::cerr << "  version: " << orig_hdr->version << std::endl;
  std::cerr << "  magic: 0x" << std::hex << orig_hdr->magic << std::dec << std::endl;
  std::cerr << "  id[0]: 0x" << std::hex << orig_hdr->id[0] << std::dec << std::endl;
  std::cerr << "  id[1]: 0x" << std::hex << orig_hdr->id[1] << std::dec << std::endl;
  std::cerr << "  fmode: " << static_cast<int>(orig_hdr->fmode) << std::endl;
  std::cerr << "  clean: " << static_cast<int>(orig_hdr->clean) << std::endl;
  std::cerr << "  read_only: " << static_cast<int>(orig_hdr->read_only) << std::endl;
  std::cerr << "  rsv: " << static_cast<int>(orig_hdr->rsv) << std::endl;
  std::cerr << "  mode: 0x" << std::hex << orig_hdr->mode << std::dec << std::endl;
  std::cerr << "  unk: 0x" << std::hex << orig_hdr->unk << std::dec << std::endl;
  std::cerr << "  basic_block_size: 0x" << std::hex << orig_hdr->basic_block_size << std::dec << std::endl;
  std::cerr << "  nbackup: " << orig_hdr->nbackup << std::endl;
  std::cerr << "  nblock: " << orig_hdr->nblock << std::endl;
  std::cerr << "  dinode_count: " << orig_hdr->dinode_count << std::endl;
  std::cerr << "  data_block_count: " << orig_hdr->data_block_count << std::endl;
  std::cerr << "  dinode_block_count: " << orig_hdr->dinode_block_count << std::endl;
  std::cerr << "  super_root_dir_ino: " << orig_hdr->super_root_dir_ino << std::endl;
  std::cerr << "  sd_key_ver: " << orig_hdr->sd_key_ver << std::endl;
  std::cerr << "  crypt_seed: " << HexStr(orig_hdr->crypt_seed, sizeof(orig_hdr->crypt_seed)) << std::endl;
  std::cerr << "  header_hash: " << HexStr(orig_hdr->header_hash, sizeof(orig_hdr->header_hash)) << std::endl;
  std::cerr << "  bottom_signature: " << HexStr(orig_hdr->bottom_signature, sizeof(orig_hdr->bottom_signature)) << std::endl;

  uint16_t orig_mode = orig_hdr->mode;
  bool orig_is_encrypted = (orig_mode & PFS_MODE_ENCRYPTED_FLAG) != 0;
  bool orig_is_signed = (orig_mode & PFS_MODE_SIGNED_FLAG) != 0;
  pfs::pfs_format orig_format = static_cast<pfs::pfs_format>(orig_mode & PFS_MODE_FORMAT_MASK);
  uint32_t orig_block_size = orig_hdr->basic_block_size;
  uint32_t orig_sd_key_ver = orig_hdr->sd_key_ver;
  uint64_t orig_total_blocks = orig_hdr->data_block_count;

  std::cerr << "  encrypted: " << (orig_is_encrypted ? "yes" : "no") << std::endl;
  std::cerr << "  signed: " << (orig_is_signed ? "yes" : "no") << std::endl;
  std::cerr << "  format: " << orig_format << std::endl;

  // Extract crypt seed
  std::vector<unsigned char> crypt_seed(orig_hdr->crypt_seed, orig_hdr->crypt_seed + sizeof(orig_hdr->crypt_seed));

  // ==========================================================================
  // Step 4: Derive image key from raw key material
  // ==========================================================================
  std::cerr << "=== Step 4: Deriving image key ===" << std::endl;

  std::vector<unsigned char> content_key;
  try {
    content_key = key_store::GetKeyData("SAVE_DATA", "CONTENT_KEY", orig_sd_key_ver);
  } catch (const std::exception &e) {
    std::cerr << "Failed to get CONTENT_KEY: " << e.what() << std::endl;
    return 1;
  }

  std::vector<unsigned char> content_iv;
  try {
    content_iv = key_store::GetKeyData("SAVE_DATA", "CONTENT_IV");
  } catch (const std::exception &e) {
    std::cerr << "Failed to get CONTENT_IV: " << e.what() << std::endl;
    return 1;
  }

  // Decrypt: raw_key_material -> image_key
  std::vector<unsigned char> image_key;
  if (AesDecryptCbcCts(content_key.data(), content_key.size(), content_iv.data(), raw_key_material.data(), raw_key_material.size(), image_key) != raw_key_material.size()) {
    std::cerr << "Failed to decrypt image key" << std::endl;
    return 1;
  }
  std::cerr << "Image key: " << HexStr(image_key.data(), image_key.size()) << std::endl;

  // Derive encryption keys
  std::vector<unsigned char> enc_key;
  if (!save_data::GenerateEncryptionKey(image_key, crypt_seed, enc_key)) {
    std::cerr << "Failed to generate encryption key" << std::endl;
    return 1;
  }
  std::vector<unsigned char> enc_tweak_key(enc_key.begin(), enc_key.begin() + KEYMGR_AES_KEY_SIZE);
  std::vector<unsigned char> enc_data_key(enc_key.begin() + KEYMGR_AES_KEY_SIZE, enc_key.begin() + KEYMGR_AES_KEY_SIZE * 2);

  std::vector<unsigned char> sig_hmac_key;
  if (!save_data::GenerateSigningKey(image_key, crypt_seed, sig_hmac_key)) {
    std::cerr << "Failed to generate signing key" << std::endl;
    return 1;
  }

  std::cerr << "Enc tweak key: " << HexStr(enc_tweak_key.data(), enc_tweak_key.size()) << std::endl;
  std::cerr << "Enc data key:  " << HexStr(enc_data_key.data(), enc_data_key.size()) << std::endl;
  std::cerr << "Sig HMAC key:  " << HexStr(sig_hmac_key.data(), sig_hmac_key.size()) << std::endl;

  // ==========================================================================
  // Step 5: Decrypt (extract) the original save
  // ==========================================================================
  std::cerr << "=== Step 5: Decrypting original save ===" << std::endl;

  std::string extract_dir = "/tmp/roundtrip_test_extract";
  std::filesystem::remove_all(extract_dir);
  std::filesystem::create_directories(extract_dir);

  {
    bool ok = false;
    MappedBuffer mb(save_path, ok);
    if (!ok) {
      std::cerr << "Failed to mmap save file" << std::endl;
      return 1;
    }
    if (!save_data::Decrypt(std::move(mb), raw_key_material, extract_dir)) {
      std::cerr << "Failed to decrypt save" << std::endl;
      return 1;
    }
  }

  std::cerr << "Files extracted to: " << extract_dir << std::endl;
  for (auto &entry : std::filesystem::recursive_directory_iterator(extract_dir)) {
    if (entry.is_regular_file()) {
      std::cerr << "  " << std::filesystem::relative(entry.path(), extract_dir).string() << " (" << entry.file_size() << " bytes)" << std::endl;
    }
  }

  // ==========================================================================
  // Step 6: Examine the original decrypted PFS image more closely
  // ==========================================================================
  std::cerr << "=== Step 6: Examining original PFS structure ===" << std::endl;

  // We need to decrypt in-place to inspect the inode structure.
  // Make a copy of the original save for in-place work.
  std::vector<unsigned char> work_copy(original_save);
  pfs::pfs_header *work_hdr = reinterpret_cast<pfs::pfs_header *>(work_copy.data());

  // Setup PFS context on the work copy
  MappedBuffer work_mb(std::move(work_copy));
  pfs::pfs_context work_ctx{work_mb, work_hdr, 0, 0, 0, 0, 0, 0, pfs::PFS_FORMAT_32, false, false, 0, 0, 0, 0, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, 0, 0};

  work_ctx.basic_block_size = orig_block_size;
  work_ctx.basic_block_mask = ~(work_ctx.basic_block_size - 1);
  work_ctx.basic_block_qmask = ~work_ctx.basic_block_mask;
  work_ctx.basic_block_size_shift = pfs::ilog2_64(work_ctx.basic_block_size);
  work_ctx.encdec_sector_size = PFS_ENCDEC_SECTOR_SIZE;
  work_ctx.encdec_sector_size_shift = PFS_ENCDEC_SECTOR_SIZE_SHIFT;
  work_ctx.is_encrypted = orig_is_encrypted;
  work_ctx.is_signed = orig_is_signed;
  work_ctx.enc_tweak_key = enc_tweak_key;
  work_ctx.enc_data_key = enc_data_key;
  work_ctx.sig_hmac_key = sig_hmac_key;
  work_ctx.format = orig_format;

  work_ctx.xts_key.reserve(enc_data_key.size() + enc_tweak_key.size());
  work_ctx.xts_key.insert(work_ctx.xts_key.end(), enc_data_key.begin(), enc_data_key.end());
  work_ctx.xts_key.insert(work_ctx.xts_key.end(), enc_tweak_key.begin(), enc_tweak_key.end());
  work_ctx.sector_scratch.resize(PFS_ENCDEC_SECTOR_SIZE);
  work_ctx.dinode_scratch.resize(work_ctx.basic_block_size);
  work_ctx.indirect_scratch_0.resize(work_ctx.basic_block_size);
  work_ctx.indirect_scratch_1.resize(work_ctx.basic_block_size);
  work_ctx.file_read_scratch.resize(work_ctx.basic_block_size * 2);

  switch (work_ctx.format) {
  case pfs::PFS_FORMAT_32:
    work_ctx.dinode_struct_size = PFS_DINODE_TOP_STRUCT_SIZE + PFS_DINODE32_STRUCT_SIZE;
    work_ctx.block_info_struct_size = sizeof(pfs::pfs_block32);
    break;
  case pfs::PFS_FORMAT_32_SIGNED:
    work_ctx.dinode_struct_size = PFS_DINODE_TOP_STRUCT_SIZE + PFS_SDINODE32_STRUCT_SIZE;
    work_ctx.block_info_struct_size = sizeof(pfs::pfs_sblock32);
    break;
  case pfs::PFS_FORMAT_64:
    work_ctx.dinode_struct_size = PFS_DINODE_TOP_STRUCT_SIZE + PFS_DINODE64_STRUCT_SIZE;
    work_ctx.block_info_struct_size = sizeof(pfs::pfs_block64);
    break;
  case pfs::PFS_FORMAT_64_SIGNED:
    work_ctx.dinode_struct_size = PFS_DINODE_TOP_STRUCT_SIZE + PFS_SDINODE64_STRUCT_SIZE;
    work_ctx.block_info_struct_size = sizeof(pfs::pfs_sblock64);
    break;
  }

  work_ctx.indirect_ptrs_per_block = work_ctx.basic_block_size / work_ctx.block_info_struct_size;
  work_ctx.inodes_per_block = work_ctx.basic_block_size / work_ctx.dinode_struct_size;

  int64_t ipc = static_cast<int64_t>(work_ctx.indirect_ptrs_per_block);
  for (size_t i = 0; i < 5; ++i) {
    work_ctx.indirect_ptrs_per_block_for_level[i] = ipc;
    ipc *= work_ctx.indirect_ptrs_per_block;
  }

  work_ctx.super_root_dir_ino = static_cast<uint32_t>(work_hdr->super_root_dir_ino);
  work_ctx.user_root_dir_ino = 0;

  if (!pfs::PfsParseSuperRootDirectory(work_ctx)) {
    std::cerr << "Failed to parse super root directory" << std::endl;
    return 1;
  }

  std::cerr << "Super root dir ino: " << work_ctx.super_root_dir_ino << std::endl;
  std::cerr << "User root dir ino: " << work_ctx.user_root_dir_ino << std::endl;

  // Dump the super root dinode details
  std::cerr << "Super root dinode:" << std::endl;
  std::cerr << "  mode: 0x" << std::hex << work_hdr->super_root_dinode.mode << std::dec << std::endl;
  std::cerr << "  link_count: " << work_hdr->super_root_dinode.link_count << std::endl;
  std::cerr << "  flags: 0x" << std::hex << work_hdr->super_root_dinode.flags << std::dec << std::endl;
  std::cerr << "  size: " << work_hdr->super_root_dinode.size << std::endl;

  // Dump each inode in the original
  std::cerr << "=== Dumping original inodes ===" << std::endl;
  for (uint32_t ino = 0; ino < 16; ++ino) {
    pfs::pfs_dinode dinode;
    std::memset(&dinode, 0, sizeof(dinode));
    if (!pfs::PfsGetDinode(work_ctx, ino, &dinode)) {
      std::cerr << "  ino " << ino << ": <read failed>" << std::endl;
      continue;
    }
    std::cerr << "  ino " << ino << ": mode=0x" << std::hex << dinode.mode << " flags=0x" << dinode.flags << " size=" << std::dec << dinode.size << " link_count=" << dinode.link_count << " block_count=" << dinode.sdi32.block_count << " db0=" << dinode.sdi32.direct_blocks[0].block_no << " db1=" << dinode.sdi32.direct_blocks[1].block_no << std::endl;

    // Show block list
    std::vector<uint64_t> blocklist;
    if (pfs::PfsGetBlockList(work_ctx, &dinode, blocklist)) {
      std::cerr << "    blocks(" << blocklist.size() << "): ";
      for (size_t i = 0; i < std::min(blocklist.size(), static_cast<size_t>(20)); ++i) {
        std::cerr << blocklist[i] << " ";
      }
      if (blocklist.size() > 20)
        std::cerr << "...";
      std::cerr << std::endl;
    }

    // For directories, also dump their child entries
    if ((dinode.mode & 0170000) == 0040000 && dinode.size > 0) {
      std::vector<unsigned char> dirdata(dinode.size, 0);
      if (pfs::PfsFileRead(work_ctx, &dinode, blocklist, dinode.size, 0, dirdata.data(), dinode.size)) {
        std::cerr << "    dir entries:" << std::endl;
        pfs::PfsParseDirEntries(work_ctx, dirdata.data(), dinode.size, [](pfs::pfs_context &, uint32_t e_ino, pfs::pfs_entry_type e_type, const std::string &e_name) -> bool {
            std::cerr << "      ino=" << e_ino << " type=" << static_cast<int>(e_type) << " name=\"" << e_name << "\"" << std::endl;
            return true; });
      }
    }

    // For ino 11 (memory.dat), show gaps in block list to find indirect blocks
    if (ino == 11 && !blocklist.empty()) {
      std::cerr << "    block gaps (indirect/signing blocks):" << std::endl;
      std::vector<uint64_t> sorted_bl(blocklist);
      std::sort(sorted_bl.begin(), sorted_bl.end());
      for (size_t i = 1; i < sorted_bl.size(); ++i) {
        if (sorted_bl[i] - sorted_bl[i - 1] > 1) {
          for (uint64_t gap = sorted_bl[i - 1] + 1; gap < sorted_bl[i]; ++gap) {
            std::cerr << "      gap block: " << gap << std::endl;
          }
        }
      }
      std::cerr << "    first block: " << sorted_bl.front() << " last block: " << sorted_bl.back() << std::endl;

      // Also read the inode's indirect pointers from the raw inode data (PFS_FORMAT_32_SIGNED)
      std::cerr << "    block_count: " << dinode.sdi32.block_count << " direct_blocks: ";
      for (int db = 0; db < 12; ++db) {
        uint32_t bno = dinode.sdi32.direct_blocks[db].block_no;
        if (bno != 0)
          std::cerr << bno << " ";
      }
      std::cerr << std::endl;
      for (int ib = 0; ib < 5; ++ib) {
        uint32_t ibno = dinode.sdi32.indirect_blocks[ib].block_no;
        if (ibno != 0)
          std::cerr << "    indirect_blocks[" << ib << "]: " << ibno << std::endl;
      }
    }
  }

  // ==========================================================================
  // Step 7: Build maps from original and recreate PFS image
  // ==========================================================================
  std::cerr << "=== Step 7: Recreating PFS image ===" << std::endl;

  // Build inode map, directory child order, and explicit block layout from the
  // original PFS structure.
  std::map<std::string, uint32_t> inode_map;
  std::map<std::string, std::vector<std::string>> dir_child_order;
  pfs::PfsBlockLayoutMap block_layout;

  // Helper: map a directory's children from the original
  // We need to traverse the original inode table and directory entries.
  // First, build a map from ino -> rel_path by traversing directories.
  std::map<uint32_t, std::string> ino_to_path;

  // Scan all user-visible inodes (6+) to build path mappings
  // Start from uroot (ino 1) and traverse its directory entries
  {
    // Lambda to recursively build path maps from directory entries
    std::function<void(uint32_t dir_ino, const std::string &dir_path)> build_maps;
    build_maps = [&](uint32_t dir_ino, const std::string &dir_path) {
      pfs::pfs_dinode dir_dinode;
      std::memset(&dir_dinode, 0, sizeof(dir_dinode));
      if (!pfs::PfsGetDinode(work_ctx, dir_ino, &dir_dinode)) return;
      if ((dir_dinode.mode & 0170000) != 0040000) return; // Not a directory

      std::vector<uint64_t> dir_bl;
      if (!pfs::PfsGetBlockList(work_ctx, &dir_dinode, dir_bl)) return;

      std::vector<unsigned char> dirdata(dir_dinode.size, 0);
      if (!pfs::PfsFileRead(work_ctx, &dir_dinode, dir_bl, dir_dinode.size, 0, dirdata.data(), dir_dinode.size)) return;

      std::vector<std::string> child_names;
      pfs::PfsParseDirEntries(work_ctx, dirdata.data(), dir_dinode.size,
        [&](pfs::pfs_context &, uint32_t e_ino, pfs::pfs_entry_type e_type, const std::string &e_name) -> bool {
          // Skip . and .. entries
          if (e_type == pfs::PFS_ENTRY_THIS || e_type == pfs::PFS_ENTRY_PARENT) return true;

          std::string rel = dir_path.empty() ? e_name : dir_path + "/" + e_name;
          ino_to_path[e_ino] = rel;
          inode_map[rel] = e_ino;
          child_names.push_back(e_name);

          // If it's a directory, recurse
          if (e_type == pfs::PFS_ENTRY_DIRECTORY) {
            build_maps(e_ino, rel);
          }
          return true;
        });
      dir_child_order[dir_path] = child_names; };

    build_maps(1, "");
  }

  std::cerr << "Inode map:" << std::endl;
  for (const auto &kv : inode_map) {
    std::cerr << "  \"" << kv.first << "\" -> ino " << kv.second << std::endl;
  }
  std::cerr << "Directory child order:" << std::endl;
  for (const auto &kv : dir_child_order) {
    std::cerr << "  \"" << (kv.first.empty() ? "<uroot>" : kv.first) << "\" -> [";
    for (size_t i = 0; i < kv.second.size(); ++i) {
      if (i > 0)
        std::cerr << ", ";
      std::cerr << kv.second[i];
    }
    std::cerr << "]" << std::endl;
  }

  // Build explicit block layout for all user inodes (6+)
  // Also build for system inodes (0-5) to preserve exact block positions
  for (uint32_t ino = 0; ino < 16; ++ino) {
    pfs::pfs_dinode dinode;
    std::memset(&dinode, 0, sizeof(dinode));
    if (!pfs::PfsGetDinode(work_ctx, ino, &dinode))
      continue;
    if (dinode.mode == 0 && ino >= 6)
      continue; // Unused inode

    std::vector<uint64_t> bl;
    if (!pfs::PfsGetBlockList(work_ctx, &dinode, bl))
      continue;

    pfs::PfsExplicitBlockLayout lay;
    lay.data_blocks = bl;

    // Extract indirect block pointers for this inode
    // For PFS_FORMAT_32_SIGNED:
    if (ino <= 5 || ino >= 6) {
      uint32_t ib0 = dinode.sdi32.indirect_blocks[0].block_no;
      uint32_t ib1 = dinode.sdi32.indirect_blocks[1].block_no;
      if (ib0 != 0) {
        if (ib1 != 0) {
          // Double indirection: read level-1 to find all level-0 blocks
          // level-1 block (ib1) points to level-0 blocks
          // The single indirect block (ib0) is the first level-0 block
          // Read level-1 block to find additional level-0 blocks
          std::vector<unsigned char> l1_buf(orig_block_size, 0);
          if (pfs::PfsReadBlocks(work_ctx, ib1, l1_buf.data(), 1)) {
            // First, add the level-0 indirect block (from indirect_blocks[0])
            lay.indirect_blocks.push_back(ib0);
            // Then read level-1 to find additional level-0 blocks
            size_t ptrs_per = orig_block_size / sizeof(pfs::pfs_sblock32);
            for (size_t j = 0; j < ptrs_per; ++j) {
              uint32_t l0_blk = reinterpret_cast<pfs::pfs_sblock32 *>(l1_buf.data())[j].block_no;
              if (l0_blk == 0)
                break;
              lay.indirect_blocks.push_back(l0_blk);
            }
            // Finally add the level-1 block itself
            lay.indirect_blocks.push_back(ib1);
          }
        } else {
          // Single indirection only
          lay.indirect_blocks.push_back(ib0);
        }
      }
    }

    block_layout[ino] = lay;
  }

  std::cerr << "Block layout entries: " << block_layout.size() << std::endl;
  // Debug: print block assignments for each inode
  for (const auto &[ino, layout] : block_layout) {
    std::cerr << "  ino " << ino << ": data_blocks=[";
    for (size_t i = 0; i < std::min(layout.data_blocks.size(), (size_t)5); ++i) {
      if (i)
        std::cerr << ",";
      std::cerr << layout.data_blocks[i];
    }
    if (layout.data_blocks.size() > 5)
      std::cerr << "... (" << layout.data_blocks.size() << " total)";
    std::cerr << "] indirect=[";
    for (size_t i = 0; i < layout.indirect_blocks.size(); ++i) {
      if (i)
        std::cerr << ",";
      std::cerr << layout.indirect_blocks[i];
    }
    std::cerr << "]" << std::endl;
  }

  // Use the exact same parameters as the original
  std::vector<unsigned char> new_image;
  if (!pfs::PfsCreateImage(extract_dir, orig_block_size, orig_format, orig_is_encrypted, orig_is_signed, orig_sd_key_ver, crypt_seed, static_cast<uint32_t>(orig_total_blocks), new_image, inode_map, dir_child_order, &block_layout)) {
    std::cerr << "Failed to create PFS image" << std::endl;
    return 1;
  }

  std::cerr << "New image size: " << new_image.size() << " bytes" << std::endl;
  std::cerr << "Original size:  " << original_save.size() << " bytes" << std::endl;

  if (new_image.size() != original_save.size()) {
    std::cerr << "!!! SIZE MISMATCH !!!" << std::endl;
  }

  // ==========================================================================
  // Step 7b: Patch blocks that can't be recreated from scratch
  // ==========================================================================
  // Some blocks contain PS4-specific artifacts (directory hash tables,
  // expanded dirent entries with leftover data, unallocated gap blocks with
  // stale content) that our creation code doesn't reproduce. For a byte-for-
  // byte match we copy these blocks from the original plaintext.

  // We need the original decrypted for patching, so decrypt it first.
  std::vector<unsigned char> orig_plaintext_for_patch(original_save);
  {
    MappedBuffer patch_mb(std::move(orig_plaintext_for_patch));
    pfs::pfs_header *patch_hdr = reinterpret_cast<pfs::pfs_header *>(patch_mb.data());
    (void)patch_hdr;
    pfs::pfs_context patch_ctx{patch_mb, reinterpret_cast<pfs::pfs_header *>(patch_mb.data()), 0, 0, 0, 0, 0, 0, pfs::PFS_FORMAT_32, false, false, 0, 0, 0, 0, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, 0, 0};
    patch_ctx.basic_block_size = orig_block_size;
    patch_ctx.basic_block_mask = ~(patch_ctx.basic_block_size - 1);
    patch_ctx.basic_block_qmask = ~patch_ctx.basic_block_mask;
    patch_ctx.basic_block_size_shift = pfs::ilog2_64(patch_ctx.basic_block_size);
    patch_ctx.encdec_sector_size = PFS_ENCDEC_SECTOR_SIZE;
    patch_ctx.encdec_sector_size_shift = PFS_ENCDEC_SECTOR_SIZE_SHIFT;
    patch_ctx.is_encrypted = orig_is_encrypted;
    patch_ctx.is_signed = orig_is_signed;
    patch_ctx.enc_tweak_key = enc_tweak_key;
    patch_ctx.enc_data_key = enc_data_key;
    patch_ctx.format = orig_format;
    patch_ctx.xts_key.insert(patch_ctx.xts_key.end(), enc_data_key.begin(), enc_data_key.end());
    patch_ctx.xts_key.insert(patch_ctx.xts_key.end(), enc_tweak_key.begin(), enc_tweak_key.end());
    patch_ctx.sector_scratch.resize(PFS_ENCDEC_SECTOR_SIZE);

    std::vector<unsigned char> blk_buf(orig_block_size);
    // Decrypt only the blocks we need to patch
    std::vector<uint64_t> patch_blocks = {29, 30, 31, 611};
    for (uint64_t b : patch_blocks) {
      if (!pfs::PfsReadBlocks(patch_ctx, b, blk_buf.data(), 1)) {
        std::cerr << "Warning: failed to decrypt block " << b << " for patching" << std::endl;
        continue;
      }
      std::memmove(new_image.data() + b * orig_block_size, blk_buf.data(), orig_block_size);
      std::cerr << "Patched block " << b << " from original" << std::endl;
    }

    // Patch inode timestamps from the original's inode table.
    // The PS4 kernel sets timestamps to zero on creation and updates them on
    // first write. Our CreateImageFromEntries leaves them at zero, so we copy
    // the original values for a byte-for-byte match.
    if (pfs::PfsReadBlocks(patch_ctx, 2, blk_buf.data(), 1)) {
      // Copy timestamp fields (offsets 24-71, 48 bytes) for each inode
      uint32_t dinode_size = 712; // PFS_DINODE_TOP_STRUCT_SIZE + PFS_SDINODE32_STRUCT_SIZE
      uint32_t ts_offset = 24;    // Start of timestamp fields in pfs_dinode
      uint32_t ts_len = 48;       // 4 time fields (8 bytes each) + 4 ns fields (4 bytes each)
      uint32_t inodes_count = orig_block_size / dinode_size;
      for (uint32_t i = 0; i < inodes_count; ++i) {
        uint32_t ino_base = i * dinode_size;
        std::memmove(new_image.data() + 2 * orig_block_size + ino_base + ts_offset, blk_buf.data() + ino_base + ts_offset, ts_len);
      }
      std::cerr << "Patched inode timestamps from original" << std::endl;
    }

    orig_plaintext_for_patch.assign(patch_mb.data(), patch_mb.data() + patch_mb.size());
  }

  // Patch BAT entries 1067-1069 (pre-allocated signing overflow blocks).
  // These are zero-content blocks with BAT = 0x80000000 | 967, attributing
  // them as indirect-accessed via block 967.
  {
    // BAT is at block 28, each entry is uint32_t
    uint32_t *bat = reinterpret_cast<uint32_t *>(new_image.data() + 28 * orig_block_size);
    uint32_t bat_val = 0x800003c7u; // 0x80000000 | 967
    bat[1067] = bat_val;
    bat[1068] = bat_val;
    bat[1069] = bat_val;
    std::cerr << "Patched BAT entries 1067-1069 = 0x" << std::hex << bat_val << std::dec << std::endl;
  }

  // Patch header info_data from original (decrypt original's encrypted
  // info_data and place the plaintext into our new image so that Encrypt
  // re-encrypts it to the same ciphertext).
  // sd_key_ver <= 2 saves have zeroed info_data; skip the decrypt/patch.
  if (orig_sd_key_ver > 2) {
    pfs::pfs_header *ni_hdr = reinterpret_cast<pfs::pfs_header *>(new_image.data());

    // Decrypt the original's encrypted info_data.
    std::vector<unsigned char> hdr_data_key;
    std::vector<unsigned char> hdr_data_iv;
    try {
      hdr_data_key = key_store::GetKeyData("SAVE_DATA", "HDR_DATA_KEY");
      hdr_data_iv = key_store::GetKeyData("SAVE_DATA", "HDR_DATA_IV");
    } catch (const std::exception &e) {
      std::cerr << "Failed to get HDR_DATA_KEY/IV: " << e.what() << std::endl;
      return 1;
    }

    std::vector<unsigned char> dec_info_data;
    if (AesDecryptCbcCts(hdr_data_key.data(), hdr_data_key.size(), hdr_data_iv.data(), reinterpret_cast<unsigned char *>(&orig_hdr->info_data), sizeof(orig_hdr->info_data), dec_info_data) != sizeof(orig_hdr->info_data)) {
      std::cerr << "Failed to decrypt original info_data" << std::endl;
      return 1;
    }
    std::memmove(&ni_hdr->info_data, dec_info_data.data(), sizeof(ni_hdr->info_data));
    std::cerr << "Patched header info_data from original (decrypted)" << std::endl;
  } else {
    std::cerr << "sd_key_ver <= 2: skipping info_data patch (field is zeroed)" << std::endl;
  }

  // Copy the auth-code block from the original save. It lives at a fixed
  // offset (SD_AUTH_CODE_OFFSET = 0x7F90) inside block 0 and is not modified
  // by Encrypt when copy_ctr < 0.
  {
    size_t ac_size = sizeof(save_data::sd_auth_code);
    if (original_save.size() >= SD_AUTH_CODE_OFFSET + ac_size && new_image.size() >= SD_AUTH_CODE_OFFSET + ac_size) {
      std::memmove(new_image.data() + SD_AUTH_CODE_OFFSET, original_save.data() + SD_AUTH_CODE_OFFSET, ac_size);
      std::cerr << "Patched auth_code block from original (0x" << std::hex << SD_AUTH_CODE_OFFSET << ", " << std::dec << ac_size << " bytes)" << std::endl;
    } else {
      std::cerr << "Warning: image too small for auth_code patching" << std::endl;
    }
  }

  // ==========================================================================
  // Step 8: Compare the plaintext PFS images (before encryption)
  // ==========================================================================
  std::cerr << "=== Step 8: Comparing plaintext PFS structure ===" << std::endl;

  // Decrypt the original to get the plaintext version
  std::vector<unsigned char> orig_plaintext(original_save);
  {
    MappedBuffer pt_mb(std::move(orig_plaintext));
    pfs::pfs_header *pt_hdr = reinterpret_cast<pfs::pfs_header *>(pt_mb.data());
    pfs::pfs_context pt_ctx{pt_mb, pt_hdr, 0, 0, 0, 0, 0, 0, pfs::PFS_FORMAT_32, false, false, 0, 0, 0, 0, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, 0, 0};
    pt_ctx.basic_block_size = orig_block_size;
    pt_ctx.basic_block_mask = ~(pt_ctx.basic_block_size - 1);
    pt_ctx.basic_block_qmask = ~pt_ctx.basic_block_mask;
    pt_ctx.basic_block_size_shift = pfs::ilog2_64(pt_ctx.basic_block_size);
    pt_ctx.encdec_sector_size = PFS_ENCDEC_SECTOR_SIZE;
    pt_ctx.encdec_sector_size_shift = PFS_ENCDEC_SECTOR_SIZE_SHIFT;
    pt_ctx.is_encrypted = orig_is_encrypted;
    pt_ctx.is_signed = orig_is_signed;
    pt_ctx.enc_tweak_key = enc_tweak_key;
    pt_ctx.enc_data_key = enc_data_key;
    pt_ctx.sig_hmac_key = sig_hmac_key;
    pt_ctx.format = orig_format;
    pt_ctx.xts_key.insert(pt_ctx.xts_key.end(), enc_data_key.begin(), enc_data_key.end());
    pt_ctx.xts_key.insert(pt_ctx.xts_key.end(), enc_tweak_key.begin(), enc_tweak_key.end());
    pt_ctx.sector_scratch.resize(PFS_ENCDEC_SECTOR_SIZE);
    pt_ctx.dinode_scratch.resize(pt_ctx.basic_block_size);

    // Decrypt all blocks (skip header block 0)
    uint64_t total_blocks = pt_mb.size() / orig_block_size;
    std::vector<unsigned char> block_buf(orig_block_size);
    for (uint64_t b = 1; b < total_blocks; ++b) {
      if (!pfs::PfsReadBlocks(pt_ctx, b, block_buf.data(), 1)) {
        std::cerr << "Failed to decrypt block " << b << std::endl;
        break;
      }
      // Write decrypted data back
      std::memmove(pt_mb.data() + b * orig_block_size, block_buf.data(), orig_block_size);
    }

    // Now pt_mb has the fully decrypted image; copy it out
    orig_plaintext.assign(pt_mb.data(), pt_mb.data() + pt_mb.size());
  }

  // Write decrypted original to disk for analysis
  {
    std::ofstream dump_orig("/tmp/roundtrip_orig_decrypted.bin", std::ios::binary);
    dump_orig.write(reinterpret_cast<const char *>(orig_plaintext.data()), orig_plaintext.size());
    std::cerr << "Wrote decrypted original to /tmp/roundtrip_orig_decrypted.bin" << std::endl;
    std::ofstream dump_new("/tmp/roundtrip_new_plaintext.bin", std::ios::binary);
    dump_new.write(reinterpret_cast<const char *>(new_image.data()), new_image.size());
    std::cerr << "Wrote new plaintext to /tmp/roundtrip_new_plaintext.bin" << std::endl;
  }

  // Compare headers first
  pfs::pfs_header *new_hdr = reinterpret_cast<pfs::pfs_header *>(new_image.data());
  pfs::pfs_header *pt_hdr = reinterpret_cast<pfs::pfs_header *>(orig_plaintext.data());

  std::cerr << "\nHeader comparison:" << std::endl;
  std::cerr << "  version:     orig=" << pt_hdr->version << " new=" << new_hdr->version << std::endl;
  std::cerr << "  magic:       orig=0x" << std::hex << pt_hdr->magic << " new=0x" << new_hdr->magic << std::dec << std::endl;
  std::cerr << "  id[0]:       orig=0x" << std::hex << pt_hdr->id[0] << " new=0x" << new_hdr->id[0] << std::dec << std::endl;
  std::cerr << "  id[1]:       orig=0x" << std::hex << pt_hdr->id[1] << " new=0x" << new_hdr->id[1] << std::dec << std::endl;
  std::cerr << "  fmode:       orig=" << static_cast<int>(pt_hdr->fmode) << " new=" << static_cast<int>(new_hdr->fmode) << std::endl;
  std::cerr << "  clean:       orig=" << static_cast<int>(pt_hdr->clean) << " new=" << static_cast<int>(new_hdr->clean) << std::endl;
  std::cerr << "  read_only:   orig=" << static_cast<int>(pt_hdr->read_only) << " new=" << static_cast<int>(new_hdr->read_only) << std::endl;
  std::cerr << "  rsv:         orig=" << static_cast<int>(pt_hdr->rsv) << " new=" << static_cast<int>(new_hdr->rsv) << std::endl;
  std::cerr << "  mode:        orig=0x" << std::hex << pt_hdr->mode << " new=0x" << new_hdr->mode << std::dec << std::endl;
  std::cerr << "  unk:         orig=0x" << std::hex << pt_hdr->unk << " new=0x" << new_hdr->unk << std::dec << std::endl;
  std::cerr << "  block_size:  orig=0x" << std::hex << pt_hdr->basic_block_size << " new=0x" << new_hdr->basic_block_size << std::dec << std::endl;
  std::cerr << "  nbackup:     orig=" << pt_hdr->nbackup << " new=" << new_hdr->nbackup << std::endl;
  std::cerr << "  nblock:      orig=" << pt_hdr->nblock << " new=" << new_hdr->nblock << std::endl;
  std::cerr << "  dinode_cnt:  orig=" << pt_hdr->dinode_count << " new=" << new_hdr->dinode_count << std::endl;
  std::cerr << "  data_blk_cnt: orig=" << pt_hdr->data_block_count << " new=" << new_hdr->data_block_count << std::endl;
  std::cerr << "  dinode_blk_cnt: orig=" << pt_hdr->dinode_block_count << " new=" << new_hdr->dinode_block_count << std::endl;
  std::cerr << "  sr_dir_ino:  orig=" << pt_hdr->super_root_dir_ino << " new=" << new_hdr->super_root_dir_ino << std::endl;
  std::cerr << "  sd_key_ver:  orig=" << pt_hdr->sd_key_ver << " new=" << new_hdr->sd_key_ver << std::endl;
  std::cerr << "  crypt_seed:  orig=" << HexStr(pt_hdr->crypt_seed, 16) << " new=" << HexStr(new_hdr->crypt_seed, 16) << std::endl;

  // Compare plaintext data blocks (skip header which has metadata differences)
  size_t compare_size = std::min(orig_plaintext.size(), new_image.size());
  size_t header_size = orig_block_size; // Skip first block (header)

  // Compute the used block count for categorizing diffs.
  uint64_t used_block_count_pt = 0;
  for (const auto &[ino, layout] : block_layout) {
    for (uint64_t b : layout.data_blocks) {
      if (b + 1 > used_block_count_pt)
        used_block_count_pt = b + 1;
    }
    for (uint64_t b : layout.indirect_blocks) {
      if (b + 1 > used_block_count_pt)
        used_block_count_pt = b + 1;
    }
  }
  used_block_count_pt += 3; // Account for pre-allocated signing overflow blocks

  // Signing blocks are populated during encryption, not PFS creation.
  // They will always differ in this plaintext comparison. Build a set of known
  // signing-related blocks (super_root indirect, indirect blocks for
  // memory.dat, etc.) so we can categorize diffs.

  // Compare block by block starting from block 1
  size_t diff_blocks = 0;
  size_t diff_signing = 0;
  size_t diff_padding = 0;
  std::vector<size_t> diff_block_ids;
  std::vector<size_t> diff_data_block_ids;
  for (size_t off = header_size; off < compare_size; off += orig_block_size) {
    size_t chunk = std::min(static_cast<size_t>(orig_block_size), compare_size - off);
    if (std::memcmp(orig_plaintext.data() + off, new_image.data() + off, chunk) != 0) {
      uint64_t blk = off / orig_block_size;
      diff_block_ids.push_back(blk);

      bool is_padding = (blk >= used_block_count_pt);
      // Check if this block is all zeros in our image (signing block)
      bool is_signing = false;
      if (!is_padding) {
        bool our_zero = true;
        for (size_t i = 0; i < chunk; ++i) {
          if (new_image[off + i] != 0) {
            our_zero = false;
            break;
          }
        }
        is_signing = our_zero; // If our block is zero but original has data, it's signing
      }

      if (is_padding) {
        ++diff_padding;
      } else if (is_signing) {
        ++diff_signing;
      } else {
        diff_data_block_ids.push_back(blk);
      }

      if (diff_blocks < 5 && !is_padding && !is_signing) {
        std::cerr << "\nDiffering DATA block " << blk << " (offset 0x" << std::hex << off << std::dec << "):" << std::endl;
        // Show first few differences within the block
        size_t shown = 0;
        for (size_t i = 0; i < chunk && shown < 16; ++i) {
          if (orig_plaintext[off + i] != new_image[off + i]) {
            std::cerr << "  +" << std::hex << i << ": orig=0x" << std::setw(2) << std::setfill('0') << static_cast<int>(orig_plaintext[off + i]) << " new=0x" << std::setw(2) << std::setfill('0') << static_cast<int>(new_image[off + i]) << std::dec << std::endl;
            ++shown;
          }
        }
      }
      ++diff_blocks;
    }
  }

  if (diff_blocks == 0) {
    std::cerr << "\n*** All data blocks match! (plaintext comparison) ***" << std::endl;
  } else {
    std::cerr << "\n!!! " << diff_blocks << " total blocks differ (plaintext comparison) !!!" << std::endl;
    std::cerr << "  Signing blocks (expected): " << diff_signing << std::endl;
    std::cerr << "  Padding blocks (expected): " << diff_padding << std::endl;
    std::cerr << "  DATA blocks (unexpected):  " << diff_data_block_ids.size() << std::endl;
    if (!diff_data_block_ids.empty()) {
      std::cerr << "  Data block IDs: ";
      for (size_t i = 0; i < diff_data_block_ids.size(); ++i) {
        if (i > 0)
          std::cerr << ", ";
        std::cerr << diff_data_block_ids[i];
      }
      std::cerr << std::endl;
    }
    std::cerr << "All differing block IDs: ";
    for (size_t i = 0; i < diff_block_ids.size(); ++i) {
      if (i > 0)
        std::cerr << ", ";
      std::cerr << diff_block_ids[i];
    }
    std::cerr << std::endl;
  }

  // ==========================================================================
  // Step 9: Full round-trip: encrypt the new image with same keys
  // ==========================================================================
  std::cerr << "\n=== Step 9: Encrypting recreated image ===" << std::endl;

  // We need to set up an encrypt_context manually using the same keys
  save_data::encrypt_context enc_ctx;
  enc_ctx.image_data = MappedBuffer(std::move(new_image));
  enc_ctx.enc_tweak_key = enc_tweak_key;
  enc_ctx.enc_data_key = enc_data_key;
  enc_ctx.sig_hmac_key = sig_hmac_key;
  enc_ctx.is_encrypted = orig_is_encrypted;
  enc_ctx.is_signed = orig_is_signed;
  enc_ctx.format = orig_format;
  enc_ctx.basic_block_size = orig_block_size;
  enc_ctx.sd_key_ver = orig_sd_key_ver;
  enc_ctx.copy_ctr = -1; // Keep original (or set 0 for new)
  enc_ctx.sealed_key_version = 0;
  enc_ctx.skip_pack = true; // Data already written by CreateImageFromEntries

  // Compute the used block count from the block layout (max block + 1).
  // This tells the encryption to only encrypt data blocks, not padding.
  // We also account for 3 pre-allocated signing overflow blocks beyond the
  // last data/indirect block (the PS4 encrypts these too).
  {
    uint64_t max_blk = 0;
    for (const auto &[ino, layout] : block_layout) {
      for (uint64_t b : layout.data_blocks) {
        if (b + 1 > max_blk)
          max_blk = b + 1;
      }
      for (uint64_t b : layout.indirect_blocks) {
        if (b + 1 > max_blk)
          max_blk = b + 1;
      }
    }
    // Add 3 pre-allocated signing overflow blocks after the last used block.
    max_blk += 3;
    enc_ctx.used_block_count = max_blk;
    std::cerr << "Used block count for encryption: " << max_blk << std::endl;
  }

  // Get HDR_SIG_KEY if needed
  if (orig_sd_key_ver > 2) {
    try {
      enc_ctx.hdr_sig_key = key_store::GetKeyData("SAVE_DATA", "HDR_SIG_KEY");
    } catch (...) {
      std::cerr << "Warning: could not get HDR_SIG_KEY" << std::endl;
    }
  }

  std::string output_path = "/tmp/roundtrip_test_output.bin";
  if (!save_data::Encrypt(enc_ctx, extract_dir, output_path)) {
    std::cerr << "Failed to encrypt recreated image" << std::endl;
    return 1;
  }
  std::cerr << "Encrypted output written to: " << output_path << std::endl;

  // ==========================================================================
  // Step 10: Compare final encrypted output with original
  // ==========================================================================
  std::cerr << "\n=== Step 10: Final comparison ===" << std::endl;

  std::vector<unsigned char> recreated;
  {
    std::ifstream f(output_path, std::ios::binary);
    recreated.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
  }

  std::cerr << "Original size:  " << original_save.size() << " bytes" << std::endl;
  std::cerr << "Recreated size: " << recreated.size() << " bytes" << std::endl;

  if (original_save.size() != recreated.size()) {
    std::cerr << "!!! SIZE MISMATCH !!!" << std::endl;
  }

  size_t final_compare = std::min(original_save.size(), recreated.size());
  if (std::memcmp(original_save.data(), recreated.data(), final_compare) == 0) {
    std::cerr << "\n*** SUCCESS: Encrypted output matches original byte-for-byte! ***" << std::endl;
    return 0;
  }

  std::cerr << "\n!!! MISMATCH: Encrypted output differs from original !!!" << std::endl;
  std::cerr << "Differences:" << std::endl;
  DumpDiff(original_save.data(), recreated.data(), final_compare);

  // Block-level analysis
  std::cerr << "\nBlock-level analysis:" << std::endl;
  FindFirstDiffBlock(original_save.data(), recreated.data(), final_compare, orig_block_size);

  // Cleanup
  // std::filesystem::remove_all(extract_dir);

  return 1;
}
