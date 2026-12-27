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
 *     POSIX only (Linux target). MAP_PRIVATE keeps writes private. The source
 *     may be renamed or unlinked, but must not be modified or truncated in
 *     place while the mapping is in use.
 */

#ifndef MAPPED_BUFFER_H_
#define MAPPED_BUFFER_H_

#include <fcntl.h>    // open, O_CLOEXEC, O_NOCTTY, O_NONBLOCK, O_RDONLY
#include <sys/mman.h> // MAP_FAILED, MAP_PRIVATE, mmap, munmap, PROT_READ, PROT_WRITE
#include <sys/stat.h> // fstat, stat, S_ISREG
#include <unistd.h>   // close

#include <cstddef> // size_t, std::ptrdiff_t
#include <cstdint> // uintmax_t
#include <limits>  // std::numeric_limits
#include <string>  // std::string, std::string::npos
#include <utility> // std::exchange, std::move
#include <vector>  // std::vector

#include <glog/logging.h> // LOG, PLOG

/*
 * @brief Uniform buffer that may be backed by either an mmap'd file or a
 *        moved-in `std::vector<unsigned char>`.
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
   * @param p_Path Path to a nonempty regular file.
   * @param p_Ok   True on success. On failure the buffer remains empty.
   */
  MappedBuffer(const std::string &p_Path, bool &p_Ok) {
    p_Ok = false;

    if (p_Path.empty() || p_Path.find('\0') != std::string::npos) {
      LOG(ERROR) << "Invalid buffer path";
      return;
    }

    // Open without waiting for a FIFO writer. Validate the actual descriptor
    // so replacing the path between a separate stat and open cannot change it.
    const int s_Fd{open(p_Path.c_str(), O_RDONLY | O_CLOEXEC | O_NOCTTY | O_NONBLOCK)}; // Flawfinder: ignore - Read-only descriptor checked with fstat before mapping
    if (s_Fd < 0) {
      PLOG(ERROR) << "Cannot open buffer file " << p_Path;
      return;
    }

    struct stat s_St{};
    if (fstat(s_Fd, &s_St) != 0) {
      PLOG(ERROR) << "Cannot stat buffer file " << p_Path;
    } else if (!S_ISREG(s_St.st_mode) || s_St.st_size <= 0 || static_cast<uintmax_t>(s_St.st_size) > static_cast<uintmax_t>(std::numeric_limits<std::ptrdiff_t>::max())) {
      // PFS callers subtract pointers within the image, so the full range
      // must fit in ptrdiff_t as well as size_t.
      LOG(ERROR) << "Expected a nonempty regular file of addressable size: " << p_Path;
    } else {
      const size_t s_Size{static_cast<size_t>(s_St.st_size)};
      void *s_View{mmap(nullptr, s_Size, PROT_READ | PROT_WRITE, MAP_PRIVATE, s_Fd, 0)};
      if (s_View == MAP_FAILED) {
        PLOG(ERROR) << "Cannot map buffer file " << p_Path;
      } else if (s_View == nullptr) {
        // Address zero is not MAP_FAILED, but cannot represent usable data().
        Unmap(s_View, s_Size);
        LOG(ERROR) << "Buffer mapped at address zero";
      } else {
        m_MmapPtr = static_cast<unsigned char *>(s_View);
        m_Size = s_Size;
        p_Ok = true;
      }
    }
    if (close(s_Fd) != 0) {
      PLOG(ERROR) << "Cannot close buffer file " << p_Path;
    }
  }

  /*
   * @brief Adopts an existing vector by move (no copy).
   *
   * Used when the image has already been built in memory (e.g. from
   * PfsCreateImage) and an mmap round-trip would be wasteful.
   */
  explicit MappedBuffer(std::vector<unsigned char> &&p_Vec) noexcept : m_Vec{std::move(p_Vec)}, m_Size{m_Vec.size()} {
  }

  ~MappedBuffer() {
    if (m_MmapPtr) {
      Unmap(m_MmapPtr, m_Size);
    }
  }

  // Non-copyable.
  MappedBuffer(const MappedBuffer &) = delete;
  MappedBuffer &operator=(const MappedBuffer &) = delete;

  // Moves leave the source empty with a null data pointer. Self-move is a no-op.
  MappedBuffer(MappedBuffer &&p_Other) noexcept : m_MmapPtr{std::exchange(p_Other.m_MmapPtr, nullptr)}, m_Vec{std::move(p_Other.m_Vec)}, m_Size{std::exchange(p_Other.m_Size, 0)} {
  }

  MappedBuffer &operator=(MappedBuffer &&p_Other) noexcept {
    if (this != &p_Other) {
      if (m_MmapPtr) {
        Unmap(m_MmapPtr, m_Size);
      }
      m_MmapPtr = std::exchange(p_Other.m_MmapPtr, nullptr);
      m_Vec = std::move(p_Other.m_Vec);
      m_Size = std::exchange(p_Other.m_Size, 0);
    }
    return *this;
  }

  // --- Accessors (mirror std::vector interface) -----------------------------

  /** @brief Pointer to the beginning of the buffer, or nullptr when empty. */
  unsigned char *data() noexcept {
    return empty() ? nullptr : (m_MmapPtr ? m_MmapPtr : m_Vec.data());
  }

  /** @brief Pointer to the beginning of the buffer (const). */
  const unsigned char *data() const noexcept {
    return empty() ? nullptr : (m_MmapPtr ? m_MmapPtr : m_Vec.data());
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
  static void Unmap(void *p_View, size_t p_Size) noexcept {
    if (munmap(p_View, p_Size) != 0) {
      PLOG(ERROR) << "Cannot release mapped buffer";
    }
  }

  unsigned char *m_MmapPtr{nullptr}; /**< Non-null when backed by mmap. */
  std::vector<unsigned char> m_Vec;  /**< Non-empty when backed by a vector. */
  size_t m_Size{0};                  /**< Total accessible bytes. */
};

#endif // MAPPED_BUFFER_H_
