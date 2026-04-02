/*
 * File: mapped_buffer.h
 *
 * Summary:
 *     RAII wrapper providing a uniform interface over both mmap'd files and
 *     heap-allocated vectors.
 *
 * Description:
 *     MappedBuffer is the memory-backing abstraction used by pfs_context and
 *     encrypt_context to hold PFS image data. It exposes the same
 *     data()/size() accessors as std::vector<unsigned char>, so all existing
 *     pointer-arithmetic code continues to work unchanged. By memory-mapping
 *     files, the OS pages data in and out on demand, keeping the resident-set
 *     size proportional to actual working-set usage rather than total image
 *     size.
 *
 * Responsibilities:
 *     - Memory-mapped file I/O (read-write, copy-on-write)
 *     - Vector-backed buffer via move adoption
 *     - Uniform data()/size() interface
 *
 * Notes:
 *     POSIX only (Linux target). MAP_PRIVATE gives copy-on-write semantics:
 *     the underlying file is never modified by in-place writes.
 */

#ifndef MAPPED_BUFFER_H_
#define MAPPED_BUFFER_H_

#include <cstddef>    // size_t
#include <cstdint>    // uint8_t
#include <cstring>    // std::memset
#include <string>     // std::string
#include <utility>    // std::exchange, std::move, std::swap
#include <vector>     // std::vector

#include <fcntl.h>    // open, O_RDONLY
#include <sys/mman.h> // mmap, munmap, MAP_FAILED, MAP_PRIVATE, PROT_READ, PROT_WRITE
#include <sys/stat.h> // fstat, struct stat
#include <unistd.h>   // close

/*
 * @brief Uniform buffer that may be backed by either an mmap'd file or a
          moved-in `std::vector<unsigned char>`.
 *
 * Provides `data()` / `size()` with the same semantics as
 * `std::vector<unsigned char>`, so all PFS pointer-arithmetic code works
 * without modification.
 */
class MappedBuffer {
public:
  // --- Construction / destruction -------------------------------------------

  /** @brief Constructs an empty (zero-length) buffer. */
  MappedBuffer() = default;

  /*
   * @brief Memory-maps @p p_Path with read-write (copy-on-write) access.
   *
   * The file is opened read-only; `MAP_PRIVATE` ensures that in-place writes
   * (encryption, header patching) only affect the process's pages.
   *
   * @param p_Path Filesystem path to the file.
   * @param p_Ok   Set to true on success, false on failure.
   */
  MappedBuffer(const std::string &p_Path, bool &p_Ok) {
    p_Ok = false;

    int s_Fd{open(p_Path.c_str(), O_RDONLY)}; // Flawfinder: ignore - file path is trusted (from our temp directory)
    if (s_Fd < 0) {
      return;
    }

    struct stat s_St {};
    if (fstat(s_Fd, &s_St) != 0 || s_St.st_size <= 0) {
      close(s_Fd);
      return;
    }

    m_Size = static_cast<size_t>(s_St.st_size);

    // PROT_READ | PROT_WRITE with MAP_PRIVATE gives us copy-on-write
    // semantics: the underlying file is never modified, but the PFS
    // encrypt/decrypt code can write freely to the mapped region.
    void *s_Ptr{mmap(nullptr, m_Size, PROT_READ | PROT_WRITE, MAP_PRIVATE, s_Fd, 0)};
    close(s_Fd); // fd is no longer needed after mmap

    if (s_Ptr == MAP_FAILED) { // cppcheck-suppress knownConditionTrueFalse - MAP_FAILED is (void*)-1, not nullptr
      m_Size = 0;
      return;
    }

    m_MmapPtr = static_cast<unsigned char *>(s_Ptr);
    p_Ok = true;
  }

  /*
   * @brief Adopts an existing vector by move (no copy).
   *
   * Used when the image has already been built in memory (e.g. from
   * PfsCreateImage) and an mmap round-trip would be wasteful.
   */
  explicit MappedBuffer(std::vector<unsigned char> &&p_Vec) : m_Vec(std::move(p_Vec)), m_Size(m_Vec.size()) {
  }

  ~MappedBuffer() {
    reset();
  }

  // Non-copyable.
  MappedBuffer(const MappedBuffer &) = delete;
  MappedBuffer &operator=(const MappedBuffer &) = delete;

  // Movable.
  MappedBuffer(MappedBuffer &&p_Other) noexcept : m_MmapPtr(std::exchange(p_Other.m_MmapPtr, nullptr)), m_Vec(std::move(p_Other.m_Vec)), m_Size(std::exchange(p_Other.m_Size, 0)) {
  }

  MappedBuffer &operator=(MappedBuffer &&p_Other) noexcept {
    if (this != &p_Other) {
      reset();
      m_MmapPtr = std::exchange(p_Other.m_MmapPtr, nullptr);
      m_Vec = std::move(p_Other.m_Vec);
      m_Size = std::exchange(p_Other.m_Size, 0);
    }
    return *this;
  }

  // --- Accessors (mirror std::vector interface) -----------------------------

  /** @brief Pointer to the beginning of the buffer. */
  unsigned char *data() noexcept {
    return m_MmapPtr ? m_MmapPtr : m_Vec.data();
  }

  /** @brief Pointer to the beginning of the buffer (const). */
  const unsigned char *data() const noexcept {
    return m_MmapPtr ? m_MmapPtr : m_Vec.data();
  }

  /** @brief Total buffer size in bytes. */
  size_t size() const noexcept {
    return m_Size;
  }

  /** @brief True when the buffer has zero length. */
  bool empty() const noexcept {
    return m_Size == 0;
  }

private:
  /** @brief Releases mmap'd memory (if any) and clears state. */
  void reset() noexcept {
    if (m_MmapPtr) {
      munmap(m_MmapPtr, m_Size);
      m_MmapPtr = nullptr;
    }
    m_Vec.clear();
    m_Vec.shrink_to_fit();
    m_Size = 0;
  }

  unsigned char *m_MmapPtr{nullptr}; /**< Non-null when backed by mmap. */
  std::vector<unsigned char> m_Vec;  /**< Non-empty when backed by a vector. */
  size_t m_Size{0};                  /**< Total accessible bytes. */
};

#endif // MAPPED_BUFFER_H_
