/*
 * File: save_data_controller.cc
 *
 * Summary:
 *     Drogon-based REST API controller for save-data operations.
 *
 * Description:
 *     Exposes HTTP endpoints for decrypting, re-encrypting, and inspecting
 *     save-data containers. Each long-running operation is dispatched to a
 *     background thread and tracked through a job-state map, allowing the
 * client to poll for status.
 *
 * Responsibilities:
 *     - POST /api/decrypt endpoint
 *     - POST /api/encrypt endpoint
 *     - GET /api/job/{id} status polling
 *     - GET /api/download/{id} result download
 *     - GET /api/download-file/{id} single file
 *     - GET /api/auth key validation
 *     - GET /api/health and /api/status
 *     - Job lifecycle management and cleanup
 *
 * Notes:
 *     Uses std::thread for background processing. Job TTL and periodic cleanup
 *     bound memory and disk usage. Authentication runs before multipart
 *     parsing to reject unauthenticated uploads early. Multiple path-safety
 *     layers provide defence in depth.
 */

// Self
#include "save_data_controller.h"

// C

// C++
#include <algorithm>    // std::all_of, std::copy, std::find, std::max, std::sort, std::transform
#include <atomic>       // std::atomic
#include <cctype>       // std::isxdigit, std::tolower
#include <chrono>       // std::chrono::duration_cast, std::chrono::minutes, std::chrono::nanoseconds, std::chrono::seconds, std::chrono::steady_clock::now, std::chrono::steady_clock::time_point
#include <cstddef>      // size_t
#include <cstdint>      // int64_t, uint16_t, uint32_t, uint64_t
#include <exception>    // std::exception
#include <filesystem>   // std::filesystem::canonical, std::filesystem::create_directories, std::filesystem::directory_iterator, std::filesystem::exists, std::filesystem::file_time_type, std::filesystem::file_time_type::clock::now, std::filesystem::is_directory, std::filesystem::is_regular_file, std::filesystem::last_write_time, std::filesystem::path, std::filesystem::path::iterator, std::filesystem::recursive_directory_iterator, std::filesystem::relative, std::filesystem::remove, std::filesystem::remove_all
#include <fstream>      // std::ifstream, std::ofstream
#include <functional>   // std::function
#include <iomanip>      // std::setfill, std::setw
#include <ios>          // std::hex, std::ios::binary, std::ios::out, std::ios::trunc, std::streamsize
#include <iterator>     // std::istreambuf_iterator, std::next
#include <memory>       // std::make_shared, std::shared_ptr
#include <mutex>        // std::lock_guard, std::mutex
#include <random>       // std::mt19937_64, std::random_device, std::uniform_int_distribution
#include <sstream>      // std::ostringstream
#include <stdexcept>    // std::invalid_argument
#include <string>       // std::stoul, std::stoull, std::string, std::string::npos, std::to_string
#include <string_view>  // std::string_view
#include <system_error> // std::error_code
#include <thread>       // std::thread
#include <utility>      // std::move
#include <vector>       // std::vector

// Other libraries
#include <drogon/HttpAppFramework.h> // drogon::app
#include <drogon/HttpRequest.h>      // drogon::HttpRequestPtr
#include <drogon/HttpResponse.h>     // drogon::HttpResponse::newFileResponse, drogon::HttpResponse::newHttpJsonResponse, drogon::HttpResponse::newHttpResponse, drogon::HttpResponsePtr
#include <drogon/HttpTypes.h>        // drogon::CT_CUSTOM, drogon::k400BadRequest, drogon::k401Unauthorized, drogon::k404NotFound, drogon::k500InternalServerError, drogon::k503ServiceUnavailable
#include <drogon/MultiPart.h>        // drogon::MultiPartParser
#include <gflags/gflags.h>           // DECLARE_int32, DECLARE_string
#include <glog/logging.h>            // LOG
#include <jsoncpp/json/json.h>       // Json::arrayValue, Json::Int64, Json::Reader, Json::UInt, Json::UInt64, Json::Value
#include <openssl/rand.h>            // RAND_bytes

// This Project's
#include "common.h"        // ExtractZipFileToDir, Hex, IsPathSafe, PackDirToZipFile
#include "key_store.h"     // key_store::GetKeyVersionsAt
#include "mapped_buffer.h" // MappedBuffer
#include "pfs.h"           // KEYMGR_OPEN_PSID_SIZE, pfs::pfs_format, pfs::PFS_FORMAT_32, pfs::PFS_FORMAT_32_SIGNED, pfs::PFS_FORMAT_64_SIGNED, pfs::pfs_header, pfs::PfsCreateImage, pfs::PfsEstimateImageBlocks, pfs::PfsImageLayout
#include "save_data.h"     // save_data::BuildEncryptContextFromParams, save_data::c_MinSaveSize_, save_data::CreateSealedKey, save_data::Decrypt, save_data::Encrypt, save_data::encrypt_context, save_data::VerifyOpenPsidDigest
#include "sealed_key.h"    // sealed_key::Decrypt, sealed_key::IsSealedKey, sealed_key::SealedKeyFile
#include "sfo.h"           // sfo::AddData, sfo::BuildData, sfo::GetFormat, sfo::GetLength, sfo::GetMaxLength, sfo::GetValue, sfo::Read, sfo::SfoData, sfo::Write

// Banned
#include "../external/banned/banned.h"

DECLARE_string(api_key);
DECLARE_int32(job_ttl_minutes);
DECLARE_int32(max_concurrent_jobs);
DECLARE_int32(max_upload_mb);

#ifndef APP_VERSION
#define APP_VERSION "unknown"
#endif

namespace api {

/*
 * @brief Global flag set whenever ParsedMultipart::parse() is invoked.
 *
 * Used exclusively by unit tests to confirm that authentication checks run
 * *before* the multipart parser. This prevents unauthenticated clients from
 * consuming bandwidth by uploading large payloads that would only be rejected
 * after parsing.
 */
static std::atomic<bool> g_multipartParsed{false};

// ============================================================================
// Lifecycle
// ============================================================================

/*
 * @brief Constructs the controller and starts the periodic job-cleanup timer.
 *
 * The cleanup timer fires every 5 minutes and calls cleanupExpiredJobs().
 */
SaveDataController::SaveDataController() {
  // Schedule expired-job cleanup every 5 minutes
  drogon::app().getLoop()->runEvery(std::chrono::minutes(5), [this]() { CleanupExpiredJobs(); });
  LOG(INFO) << "SaveDataController initialized (job TTL = " << FLAGS_job_ttl_minutes << " min)";
}

/*
 * @brief Signals worker threads to stop, then joins them.
 *
 * Sets the atomic `m_ShutdownRequested` flag so that running workers can
 * notice and exit early. Then locks `m_ThreadsMtx` and joins every thread in
 * `m_WorkerThreads`. Threads that have already finished will return from
 * `join()` immediately.
 */
SaveDataController::~SaveDataController() {
  m_ShutdownRequested.store(true);

  std::lock_guard<std::mutex> s_Lock(m_ThreadsMtx);
  size_t s_Count{m_WorkerThreads.size()};
  if (s_Count > 0) {
    LOG(INFO) << "Joining " << s_Count << " background worker thread(s)";
  }
  for (std::thread &l_Thread : m_WorkerThreads) {
    if (l_Thread.joinable()) {
      l_Thread.join();
    }
  }
  m_WorkerThreads.clear();
}

// ============================================================================
// Thread bookkeeping
// ============================================================================

/*
 * @brief Appends a background worker thread to the tracked list.
 *
 * All worker threads are joined on controller destruction to ensure clean
 * shutdown. Thread-safe (guarded by `m_ThreadsMtx`).
 */
void SaveDataController::AddWorkerThread(std::thread &&p_Thread) {
  std::lock_guard<std::mutex> s_Lock(m_ThreadsMtx);
  m_WorkerThreads.emplace_back(std::move(p_Thread));
}

// ============================================================================
// Job cleanup
// ============================================================================

/*
 * @brief Removes expired jobs and their temporary files from disk.
 *
 * Called periodically by the Drogon event-loop timer. Jobs whose completed_at
 * timestamp is older than FLAGS_job_ttl_minutes are erased from the map; their
 * result directories (or files) are deleted.
 *
 * Running jobs are never purged. If a running job has been active for more
 * than 2x the TTL, it is flagged for cancellation (via `cancel_requested`),
 * but left in the map so the worker thread can complete gracefully.
 *
 * Also sweeps Drogon's upload temp directory to remove stale uploads.
 */
void SaveDataController::CleanupExpiredJobs() {
  const std::chrono::steady_clock::time_point s_Now{std::chrono::steady_clock::now()};
  const std::chrono::minutes s_Ttl{std::chrono::minutes(FLAGS_job_ttl_minutes)};

  std::vector<std::string> s_ToRemove;
  std::vector<std::string> s_PathsToClean;

  {
    std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
    for (auto &[l_Id, l_Job] : m_Jobs) {
      if (l_Job->status != "running") {
        // Only clean completed/errored jobs past TTL.
        std::chrono::nanoseconds s_Elapsed{s_Now - l_Job->completed_at};
        if (s_Elapsed >= s_Ttl) {
          s_ToRemove.push_back(l_Id);
          if (!l_Job->result_path.empty()) {
            s_PathsToClean.push_back(l_Job->result_path);
          }
        }
      } else {
        // Don't purge active jobs. If a job has been running for over twice
        // the configured TTL, treat it as stuck and ask the worker to abort,
        // but leave the entry in the map so the associated temporary
        // directories stay around until the thread exits.
        std::chrono::nanoseconds s_Elapsed{s_Now - l_Job->created_at};
        if (s_Elapsed >= s_Ttl * 2) {
          LOG(WARNING) << "Job " << l_Id << " has been running for over " << std::chrono::duration_cast<std::chrono::minutes>(s_Ttl * 2).count() << " minutes; requesting cancellation";
          l_Job->cancel_requested.store(true);
        }
      }
    }
    for (std::string &l_Id : s_ToRemove) {
      m_Jobs.erase(l_Id);
    }
  }

  // Clean up temp files outside the lock to avoid holding the mutex while
  // performing potentially slow I/O.
  for (std::string &l_Path : s_PathsToClean) {
    std::error_code s_Ec;
    if (std::filesystem::is_directory(l_Path, s_Ec)) {
      std::filesystem::remove_all(l_Path, s_Ec);
      // Also remove the companion zip if it exists.
      std::string s_ZipPath{l_Path + ".zip"};
      if (std::filesystem::exists(s_ZipPath, s_Ec)) {
        std::filesystem::remove(s_ZipPath, s_Ec);
      }
    } else if (std::filesystem::is_regular_file(l_Path, s_Ec)) {
      // The parent work dir (e.g. /tmp/todo_name_job_xxx) may hold input/ too.
      std::filesystem::path s_ParentDir{std::filesystem::path(l_Path).parent_path()};
      if (s_ParentDir.string().rfind(TempJobDirPrefix(), 0) == 0) {
        std::filesystem::remove_all(s_ParentDir, s_Ec);
      } else {
        std::filesystem::remove(l_Path, s_Ec);
      }
    }
  }

  if (!s_ToRemove.empty()) {
    LOG(INFO) << "Cleaned up " << s_ToRemove.size() << " expired job(s)";
  }

  // Also clean stale Drogon upload temp files older than TTL.
  //
  // IMPORTANT: Drogon creates a "tmp/" subdirectory tree under the upload path
  // at startup (256 two-character subdirectories used by
  // HttpRequestImpl::createTmpFile() to cache large request bodies). We must
  // preserve this directory structure; deleting it causes subsequent uploads
  // that exceed max_memory_body_kb to fail with a CacheFile fopen ENOENT until
  // the server is restarted.
  //
  // Use recursive_directory_iterator and remove only stale regular files,
  // leaving all directories intact.
  {
    std::error_code s_Ec;
    const std::string s_UploadDir{TempUploadDir()};
    if (std::filesystem::is_directory(s_UploadDir, s_Ec)) {
      std::chrono::minutes s_CutoffDuration{std::chrono::minutes(FLAGS_job_ttl_minutes)};
      std::filesystem::file_time_type s_Cutoff{std::filesystem::file_time_type::clock::now() - s_CutoffDuration};
      for (auto &l_Entry : std::filesystem::recursive_directory_iterator(s_UploadDir, s_Ec)) {
        if (!l_Entry.is_regular_file(s_Ec)) {
          continue;
        }
        std::filesystem::file_time_type s_LastWrite{std::filesystem::last_write_time(l_Entry, s_Ec)};
        if (s_Ec) {
          continue;
        }
        if (s_LastWrite < s_Cutoff) {
          std::filesystem::remove(l_Entry.path(), s_Ec);
        }
      }
    }
  }
}

// ============================================================================
// Job management helpers
// ============================================================================

/*
 * @brief Returns the number of jobs currently in "running" state.
 *
 * Caller must hold `m_JobsMtx`.
 */
size_t SaveDataController::RunningJobCount() const {
  size_t s_Count{0};
  for (auto &[l_Id, l_Job] : m_Jobs) {
    if (l_Job->status == "running") {
      ++s_Count;
    }
  }

  return s_Count;
}

/*
 * @brief Returns the number of jobs in the "complete" state.
 *
 * Caller must hold `m_JobsMtx`.
 */
size_t SaveDataController::CompletedJobCount() const {
  size_t s_Count{0};
  for (auto &[l_Id, l_Job] : m_Jobs) {
    if (l_Job->status == "complete") {
      ++s_Count;
    }
  }

  return s_Count;
}

/*
 * @brief Returns the number of jobs in the "error" state.
 *
 * Caller must hold `m_JobsMtx`.
 */
size_t SaveDataController::FailedJobCount() const {
  size_t s_Count{0};
  for (auto &[l_Id, l_Job] : m_Jobs) {
    if (l_Job->status == "error") {
      ++s_Count;
    }
  }

  return s_Count;
}

/*
 * @brief Generates a 16-character lowercase hex job ID.
 *
 * Uses a static `std::mt19937_64` RNG seeded from `std::random_device`. The
 * RNG is protected by a static mutex so that concurrent job creation is safe.
 */
std::string SaveDataController::GenerateJobId() {
  static std::mutex s_RngMtx;
  static std::mt19937_64 s_Rng{std::random_device{}()};
  std::uniform_int_distribution<uint64_t> s_Dist;
  uint64_t s_Val;
  {
    std::lock_guard<std::mutex> s_Lock(s_RngMtx);
    s_Val = s_Dist(s_Rng);
  }
  std::ostringstream s_Oss;
  s_Oss << std::hex << std::setfill('0') << std::setw(16) << s_Val;

  return s_Oss.str();
}

// ============================================================================
// Hex encoding / decoding utilities
// ============================================================================

// @brief Encodes a byte vector as a lowercase hex string.
std::string SaveDataController::BytesToHex(const std::vector<unsigned char> &p_Data) {
  std::ostringstream s_Oss;
  for (unsigned char l_Char : p_Data) {
    s_Oss << std::hex << std::setfill('0') << std::setw(2) << static_cast<int>(l_Char);
  }

  return s_Oss.str();
}

/*
 * @brief Decodes a hex string to a byte vector.
 *
 * @throws std::invalid_argument if the string has odd length or contains non-
 *         hex characters.
 */
std::vector<unsigned char> SaveDataController::HexToBytes(const std::string &p_Hex) {
  if (p_Hex.size() % 2 != 0) {
    throw std::invalid_argument("hex string must have even length");
  }

  std::vector<unsigned char> s_Out;
  s_Out.reserve(p_Hex.size() / 2);
  for (size_t i{0}; i < p_Hex.size(); i += 2) {
    char s_Hi{p_Hex[i]};
    char s_Lo{p_Hex[i + 1]};
    if (!std::isxdigit(static_cast<unsigned char>(s_Hi)) || !std::isxdigit(static_cast<unsigned char>(s_Lo))) {
      throw std::invalid_argument("hex string contains non-hex character");
    }

    unsigned long s_Value{std::stoul(p_Hex.substr(i, 2), nullptr, 16)};
    s_Out.push_back(static_cast<unsigned char>(s_Value));
  }

  return s_Out;
}

/*
 * @brief Atomically reserves a job ID in the job map.
 *
 * Returns the generated ID on success, or an empty string if the concurrent-
 * job limit has been reached.
 */
std::string SaveDataController::ReserveJobId(const std::shared_ptr<JobState> &p_Job) {
  std::lock_guard<std::mutex> s_Lock(m_JobsMtx);

  if (RunningJobCount() >= static_cast<size_t>(FLAGS_max_concurrent_jobs)) {
    return std::string(); // Limit reached.
  }

  std::string s_Id;
  do {
    s_Id = GenerateJobId();
  } while (m_Jobs.find(s_Id) != m_Jobs.end());
  m_Jobs[s_Id] = p_Job;

  return s_Id;
}

// ============================================================================
// Request validation helpers
// ============================================================================

// @brief Builds a JSON error response body.
Json::Value SaveDataController::MakeError(const std::string &p_Msg) {
  Json::Value s_Json;
  s_Json["error"] = p_Msg;

  return s_Json;
}

// @brief Validates that a string is a hex-encoded value of a given length.
bool SaveDataController::ValidateHexString(const std::string &p_Hex, size_t p_Len) {
  if (p_Hex.size() != p_Len || !std::all_of(p_Hex.begin(), p_Hex.end(), [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); })) {
    return false;
  }

  return true;
}

/*
 * @brief Checks the X-Api-Key header against the configured API key.
 *
 * If authentication is disabled (empty FLAGS_api_key), always returns true. On
 * failure, populates @p p_Resp with a 401 Unauthorized response.
 */
bool SaveDataController::CheckAuth(const drogon::HttpRequestPtr &p_Req, drogon::HttpResponsePtr &p_Resp) {
  if (FLAGS_api_key.empty()) {
    return true; // Authentication disabled.
  }
  const std::string s_Value{p_Req->getHeader("X-Api-Key")};
  if (s_Value == FLAGS_api_key) {
    return true;
  }
  p_Resp = drogon::HttpResponse::newHttpResponse();
  p_Resp->setStatusCode(drogon::k401Unauthorized);
  p_Resp->setBody("Unauthorized");

  return false;
}

// @brief Returns whether the multipart parser has been invoked.
// @note  Used only by unit tests.
bool SaveDataController::MultipartParseOccurred() {
  return g_multipartParsed.load();
}

// @brief Resets the multipart-parsed flag.
// @note  Used only by unit tests.
void SaveDataController::MultipartParseReset() {
  g_multipartParsed.store(false);
}

/*
 * @brief Strips directory components and unsafe characters from a filename.
 *
 * Used to build a safe Content-Disposition header value. Removes quotes,
 * backslashes, CR, LF, and null bytes that could enable HTTP header injection.
 */
std::string SaveDataController::SanitizeFilenameForHeader(const std::string &p_Filename) {
  std::string s_Name{std::filesystem::path(p_Filename).filename().string()};
  std::string s_Out;

  s_Out.reserve(s_Name.size());
  for (char l_Char : s_Name) {
    if (l_Char == '"' || l_Char == '\\' || l_Char == '\r' || l_Char == '\n' || l_Char == '\0') {
      continue;
    }
    s_Out.push_back(l_Char);
  }

  if (s_Out.empty()) {
    s_Out = "download";
  }

  return s_Out;
}

// ============================================================================
// Logging
// ============================================================================

/*
 * @brief Appends a log entry to a job's log buffer.
 *
 * If the buffer exceeds `c_MaxLogEntries_` entries, the oldest entries are
 * dropped and `logs_cursor` is adjusted so that the `/status` poll continues
 * to deliver only new entries.
 */
void SaveDataController::AddLog(const std::string &p_JobId, const std::string &p_Message, const std::string &p_Level) {
  std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
  auto s_It{m_Jobs.find(p_JobId)};
  if (s_It == m_Jobs.end()) {
    return;
  }

  std::shared_ptr<api::JobState> &job{s_It->second};
  job->logs.push_back({p_Message, p_Level});

  if (job->logs.size() > api::c_MaxLogEntries_) {
    size_t s_Remove{job->logs.size() - api::c_MaxLogEntries_};
    job->logs.erase(job->logs.begin(), job->logs.begin() + s_Remove);
    if (job->logs_cursor <= s_Remove) {
      job->logs_cursor = 0;
    } else {
      job->logs_cursor -= s_Remove;
    }
  }
}

/*
 * @brief Retrieves a job by ID (case-insensitive lookup).
 *
 * Normalises the job ID to lowercase before searching the map.
 *
 * @return Shared pointer to the job state, or nullptr if not found.
 */
std::shared_ptr<JobState> SaveDataController::GetJob(const std::string &p_JobId) {
  std::string s_Lower{p_JobId};
  std::transform(s_Lower.begin(), s_Lower.end(), s_Lower.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });

  std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
  auto s_It{m_Jobs.find(s_Lower)};
  if (s_It != m_Jobs.end()) {
    return s_It->second;
  }

  return nullptr;
}

// ============================================================================
// Multipart form-data parser wrapper
// ============================================================================

/*
 * @brief Thin wrapper around Drogon's MultiPartParser that also sets the
 *        `g_multipartParsed` test flag.
 *
 * Provides convenience methods to extract named file fields and string
 * parameters from a parsed multipart request.
 */
struct ParsedMultipart {
  drogon::MultiPartParser m_Parser;
  bool m_Valid{false};

  // @brief Parses the multipart body from @p r_Req, setting the test flag.
  bool parse(const drogon::HttpRequestPtr &r_Req) {
    g_multipartParsed.store(true);
    m_Valid = (m_Parser.parse(r_Req) == 0);

    return m_Valid;
  }

  /*
   * @brief Retrieves a file field by name.
   * @return true if the field was found and @p out was populated.
   */
  bool getFile(const std::string &field, std::vector<unsigned char> &p_Out) const {
    auto s_Map{m_Parser.getFilesMap()};
    auto s_It{s_Map.find(field)};

    if (s_It == s_Map.end()) {
      return false;
    }
    std::string_view s_Body{s_It->second.fileContent()};
    p_Out.assign(reinterpret_cast<const unsigned char *>(s_Body.data()), reinterpret_cast<const unsigned char *>(s_Body.data()) + s_Body.size());

    return true;
  }

  /*
   * @brief Saves a file field directly to disk, avoiding an in-memory copy.
   *
   * Uses Drogon's HttpFile::saveAs() to write the uploaded file content
   * straight to @p p_Path. This is preferred over getFile() for large payloads
   * because it avoids allocating a std::vector copy of the entire file while
   * Drogon's internal buffer is still live.
   *
   * @param[in]  field   Multipart field name.
   * @param[in]  p_Path  Absolute destination path (must start with '/').
   * @param[out] p_Size  Set to the file's byte length on success.
   * @return true if the field was found and the file was written.
   */
  bool saveFile(const std::string &field, const std::string &p_Path, size_t &p_Size) const {
    auto s_Map{m_Parser.getFilesMap()};
    auto s_It{s_Map.find(field)};

    if (s_It == s_Map.end()) {
      return false;
    }

    p_Size = s_It->second.fileLength();

    return (s_It->second.saveAs(p_Path) == 0);
  }

  /*
   * @brief Checks whether a file field exists and returns its size.
   *
   * This avoids reading the file content into memory - useful for lightweight
   * validation before committing to a full save or copy.
   *
   * @param[in]  field   Multipart field name.
   * @param[out] p_Size  Set to the file's byte length on success.
   * @return true if the field was found.
   */
  bool hasFile(const std::string &field, size_t &p_Size) const {
    auto s_Map{m_Parser.getFilesMap()};
    auto s_It{s_Map.find(field)};

    if (s_It == s_Map.end()) {
      return false;
    }

    p_Size = s_It->second.fileLength();

    return true;
  }

  // @brief Retrieves a string parameter by name, or "" if absent.
  std::string getParam(const std::string &p_Name) const {
    auto &s_Params{m_Parser.getParameters()};
    auto s_It{s_Params.find(p_Name)};

    if (s_It != s_Params.end()) {
      return s_It->second;
    }

    return "";
  }
};

// ============================================================================
// Directory enumeration helper
// ============================================================================

/*
 * @brief Recursively enumerates all regular files under @p p_BasePath.
 *
 * Each entry records the file's relative path and its size. Used to build the
 * file list returned in the job-status response.
 */
static void EnumerateFiles(const std::string &p_BasePath, std::vector<JobState::FileEntry> &p_Out) {
  if (!std::filesystem::exists(p_BasePath)) {
    return;
  }

  for (auto &l_Entry : std::filesystem::recursive_directory_iterator(p_BasePath)) {
    if (l_Entry.is_regular_file()) {
      std::string s_Rel{std::filesystem::relative(l_Entry.path(), p_BasePath).string()};
      p_Out.push_back({s_Rel, static_cast<size_t>(l_Entry.file_size())});
    }
  }

  // After gathering all files, sort them to remove any dependence on the
  // directory iterator's order. The desired behaviour is the same as most
  // graphical file managers: directories (i.e. files whose relative path
  // contains a separator at the current level) appear before sibling files,
  // and everything is ordered alphabetically.
  //
  // Because the list is flat we don't explicitly represent directory entries,
  // so the comparison happens entirely on the relative path strings. We
  // perform a component-by-component comparison using std::filesystem::path
  // iterators. This naturally orders shorter paths (parents) before longer
  // ones and places entries from the same directory next to each other.
  auto cmp = [](const JobState::FileEntry &a, const JobState::FileEntry &b) {
    std::filesystem::path pa(a.name);
    std::filesystem::path pb(b.name);
    std::filesystem::path::iterator ita{pa.begin()};
    std::filesystem::path::iterator itb{pb.begin()};
    const std::filesystem::path::iterator enda{pa.end()};
    const std::filesystem::path::iterator endb{pb.end()};
    for (; ita != enda && itb != endb; ++ita, ++itb) {
      if (*ita != *itb) {
        // A component is a directory if it is not the last component of its
        // path (all entries are files, so the last component is the filename).
        // Directories sort before files at the same level.
        const bool a_is_dir{std::next(ita) != enda};
        const bool b_is_dir{std::next(itb) != endb};
        if (a_is_dir != b_is_dir) {
          return a_is_dir; // Directory before file
        }
        return ita->string() < itb->string();
      }
    }

    // All compared components were equal; shorter path comes first.
    return (ita == enda) && (itb != endb); };

  std::sort(p_Out.begin(), p_Out.end(), cmp);
}

// ============================================================================
// SFO metadata helpers
// ============================================================================

/*
 * @brief Reads ACCOUNT_ID from sce_sys/param.sfo under @p p_BasePath.
 *
 * @return Lowercase hex string, or empty if not found / unreadable.
 */
// ----------------------------------------------------------------------------
// SFO shared helpers (read param.sfo once, extract individual fields)
// ----------------------------------------------------------------------------

/*
 * @brief Reads and parses sce_sys/param.sfo under @p p_BasePath.
 *
 * @param p_BasePath Root of the unpacked save-data directory tree.
 * @param p_Data     Parsed entries are appended here on success.
 * @return True on success, false if the file is missing / unreadable.
 */
static bool ReadSfoFromDir(const std::string &p_BasePath, std::vector<sfo::SfoData> &p_Data) {
  std::error_code s_Ec;
  std::filesystem::path s_Candidate{std::filesystem::path(p_BasePath) / "sce_sys" / "param.sfo"};
  if (!std::filesystem::is_regular_file(s_Candidate, s_Ec)) {
    return false;
  }

  std::ifstream s_In(s_Candidate.string(), std::ios::binary);
  if (!s_In) {
    return false;
  }

  std::vector<unsigned char> s_Buffer((std::istreambuf_iterator<char>(s_In)), std::istreambuf_iterator<char>());
  return sfo::Read(s_Buffer.data(), s_Buffer.size(), p_Data);
}

/*
 * @brief Extracts a null-trimmed UTF-8 string value from parsed SFO data.
 *
 * @return The trimmed string, or empty if @p p_Key is not present.
 */
static std::string GetSfoString(const std::string &p_Key, const std::vector<sfo::SfoData> &p_Data) {
  std::vector<unsigned char> s_Value{sfo::GetValue(p_Key, p_Data)};
  if (s_Value.empty()) {
    return "";
  }

  std::string s_Str(s_Value.begin(), s_Value.end());
  size_t s_Pos{s_Str.find('\0')};
  if (s_Pos != std::string::npos) {
    s_Str.resize(s_Pos);
  }
  return s_Str;
}

/*
 * @brief Reads ACCOUNT_ID from parsed SFO data and returns it as a lowercase
 *        hex string.
 */
static std::string GetAccountIdHexFromSfo(const std::vector<sfo::SfoData> &p_Data) {
  std::vector<unsigned char> s_Acct{sfo::GetValue("ACCOUNT_ID", p_Data)};
  if (s_Acct.empty()) {
    return "";
  }
  std::ostringstream s_Oss;
  for (unsigned char l_Byte : s_Acct) {
    s_Oss << std::hex << std::setfill('0') << std::setw(2) << static_cast<int>(l_Byte);
  }
  return s_Oss.str();
}

/*
 * @brief Reads ACCOUNT_ID from sce_sys/param.sfo under @p p_BasePath.
 *
 * @return Lowercase hex string, or empty if not found / unreadable.
 */
std::string SaveDataController::GetAccountIdHexFromDir(const std::string &p_BasePath) {
  std::vector<sfo::SfoData> s_Data;
  if (!ReadSfoFromDir(p_BasePath, s_Data)) {
    return "";
  }
  return GetAccountIdHexFromSfo(s_Data);
}

/*
 * @brief Reads TITLE_ID from sce_sys/param.sfo under @p basePath.
 *
 * @return Null-trimmed string, or empty if not found / unreadable.
 */
std::string SaveDataController::GetTitleIdFromDir(const std::string &p_BasePath) {
  std::vector<sfo::SfoData> s_Data;
  if (!ReadSfoFromDir(p_BasePath, s_Data)) {
    return "";
  }
  return GetSfoString("TITLE_ID", s_Data);
}

/*
 * @brief Reads SAVEDATA_DIRECTORY from sce_sys/param.sfo under @p basePath.
 *
 * @return Null-trimmed string, or empty if not found / unreadable.
 */
std::string SaveDataController::GetSaveDataDirNameFromDir(const std::string &p_BasePath) {
  std::vector<sfo::SfoData> s_Data;
  if (!ReadSfoFromDir(p_BasePath, s_Data)) {
    return "";
  }
  return GetSfoString("SAVEDATA_DIRECTORY", s_Data);
}

/*
 * @brief Builds a sanitised base filename from SFO metadata.
 *
 * Combines ACCOUNT_ID, TITLE_ID, and SAVEDATA_DIRECTORY (if available)
 * separated by underscores. Falls back to @p fallback (default "save") if none
 * of the metadata is present. Used for the Content-Disposition header when
 * downloading results.
 */
std::string SaveDataController::GetBaseFilenameFromDir(const std::string &p_BasePath, const std::string &p_Fallback) {
  std::vector<sfo::SfoData> s_Data;
  ReadSfoFromDir(p_BasePath, s_Data); // Ok if this fails - getters return "".

  std::string s_AcctHex{GetAccountIdHexFromSfo(s_Data)};
  std::string s_Title{GetSfoString("TITLE_ID", s_Data)};
  std::string s_SaveDir{GetSfoString("SAVEDATA_DIRECTORY", s_Data)};

  std::vector<std::string> parts;
  if (!s_AcctHex.empty()) {
    parts.push_back(s_AcctHex);
  }
  if (!s_Title.empty()) {
    parts.push_back(s_Title);
  }
  if (!s_SaveDir.empty()) {
    parts.push_back(s_SaveDir);
  }
  if (parts.empty()) {
    parts.push_back(p_Fallback);
  }

  std::string s_Base;
  for (size_t i{0}; i < parts.size(); ++i) {
    if (i) {
      s_Base.push_back('_');
    }
    for (char l_Char : parts[i]) {
      // Replace path separators with underscores.
      if (l_Char == '/' || l_Char == '\\') {
        s_Base.push_back('_');
      } else {
        s_Base.push_back(l_Char);
      }
    }
  }

  return SanitizeFilenameForHeader(s_Base);
}

/*
 * @brief Reads MAINTITLE from sce_sys/param.sfo under @p basePath.
 *
 * @return Null-trimmed game title string, or empty if not found.
 */
std::string SaveDataController::GetGameTitleFromDir(const std::string &p_BasePath) {
  std::vector<sfo::SfoData> s_Data;
  if (!ReadSfoFromDir(p_BasePath, s_Data)) {
    return "";
  }
  return GetSfoString("MAINTITLE", s_Data);
}

// ============================================================================
// POST /api/decrypt
// ============================================================================

/*
 * @brief Accepts a sealed key + save file, decrypts the save in the
          background, and returns a job ID for status polling.
 *
 * Request format: multipart/form-data with fields:
 *   - `sealed_key` (file, 96 bytes)
 *   - `save_file`  (file, >= save_data::c_MinSaveSize_ bytes)
 *   - `open_psid`  (string, optional, 32-character (16 bytes) hex-encoded Open PSID)
 *
 * Response: `{ "job_id": "<16-char hex>" }`
 *
 * The actual decryption runs on a detached background thread. Poll
 * `/api/job/{jobId}` for progress and result.
 */
void SaveDataController::Decrypt(const drogon::HttpRequestPtr &p_Req, std::function<void(const drogon::HttpResponsePtr &)> &&p_Callback) {
  // --- Authentication (must occur before multipart parsing) -----------------
  drogon::HttpResponsePtr s_AuthResp;
  if (!CheckAuth(p_Req, s_AuthResp)) {
    p_Callback(s_AuthResp);
    return;
  }

  // --- Parse multipart form data --------------------------------------------
  ParsedMultipart s_Mp;
  if (!s_Mp.parse(p_Req)) {
    drogon::HttpResponsePtr s_Resp{drogon::HttpResponse::newHttpJsonResponse(MakeError("Failed to parse multipart form data"))};
    s_Resp->setStatusCode(drogon::k400BadRequest);
    p_Callback(s_Resp);
    return;
  }

  // --- Validate sealed key --------------------------------------
  std::vector<unsigned char> s_SealedKeyData;

  if (!s_Mp.getFile("sealed_key", s_SealedKeyData)) {
    drogon::HttpResponsePtr s_Resp{drogon::HttpResponse::newHttpJsonResponse(MakeError("Missing sealed_key"))};
    s_Resp->setStatusCode(drogon::k400BadRequest);
    p_Callback(s_Resp);
    return;
  }
  if (s_SealedKeyData.size() != sizeof(sealed_key::SealedKeyFile)) {
    drogon::HttpResponsePtr s_Resp{drogon::HttpResponse::newHttpJsonResponse(MakeError("Sealed key file must be exactly " + std::to_string(sizeof(sealed_key::SealedKeyFile)) + " bytes (got " + std::to_string(s_SealedKeyData.size()) + ")"))};
    s_Resp->setStatusCode(drogon::k400BadRequest);
    p_Callback(s_Resp);
    return;
  }
  if (!sealed_key::IsSealedKey(s_SealedKeyData.data(), s_SealedKeyData.size())) {
    drogon::HttpResponsePtr s_Resp{drogon::HttpResponse::newHttpJsonResponse(MakeError("Provided sealed key file has an invalid magic or is corrupt"))};
    s_Resp->setStatusCode(drogon::k400BadRequest);
    p_Callback(s_Resp);
    return;
  }

  // --- Validate save file (size only - data stays on disk) -------
  size_t s_SaveSize{0};

  if (!s_Mp.hasFile("save_file", s_SaveSize)) {
    drogon::HttpResponsePtr s_Resp{drogon::HttpResponse::newHttpJsonResponse(MakeError("Missing save_file"))};
    s_Resp->setStatusCode(drogon::k400BadRequest);
    p_Callback(s_Resp);
    return;
  }
  if (s_SaveSize < save_data::c_MinSaveSize_) {
    drogon::HttpResponsePtr s_Resp{drogon::HttpResponse::newHttpJsonResponse(MakeError("Save file must be at least " + std::to_string(save_data::c_MinSaveSize_) + " bytes (got " + std::to_string(s_SaveSize) + ")"))};
    s_Resp->setStatusCode(drogon::k400BadRequest);
    p_Callback(s_Resp);
    return;
  }

  // --- Parse optional Open PSID ---------------------------------------------
  std::vector<unsigned char> s_OpenPsid;
  std::string s_OpenPsidHex{s_Mp.getParam("open_psid")};
  if (!s_OpenPsidHex.empty()) {
    if (!ValidateHexString(s_OpenPsidHex, 32)) {
      drogon::HttpResponsePtr s_Resp{drogon::HttpResponse::newHttpJsonResponse(MakeError("Invalid open_psid: must be a 32-character (16 bytes) hex string"))};
      s_Resp->setStatusCode(drogon::k400BadRequest);
      p_Callback(s_Resp);
      return;
    }
    try {
      s_OpenPsid = HexToBytes(s_OpenPsidHex);
    } catch (const std::exception &e) {
      drogon::HttpResponsePtr s_Resp{drogon::HttpResponse::newHttpJsonResponse(MakeError(std::string("Invalid open_psid: ") + e.what()))};
      s_Resp->setStatusCode(drogon::k400BadRequest);
      p_Callback(s_Resp);
      return;
    }
  }

  // --- Decrypt sealed key ---------------------------------------------------
  std::vector<unsigned char> s_DecryptedKey;
  if (!sealed_key::Decrypt(s_SealedKeyData.data(), s_SealedKeyData.size(), s_DecryptedKey)) {
    drogon::HttpResponsePtr s_Resp{drogon::HttpResponse::newHttpJsonResponse(MakeError("Failed to decrypt sealed key"))};
    s_Resp->setStatusCode(drogon::k400BadRequest);
    p_Callback(s_Resp);
    return;
  }

  // --- Enforce concurrent-job limit -----------------------------------------
  {
    std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
    if (RunningJobCount() >= static_cast<size_t>(FLAGS_max_concurrent_jobs)) {
      drogon::HttpResponsePtr s_Resp{drogon::HttpResponse::newHttpJsonResponse(MakeError("Server is busy, please try again later"))};
      s_Resp->setStatusCode(drogon::k503ServiceUnavailable);
      p_Callback(s_Resp);
      return;
    }
  }

  // --- Create and register the job ------------------------------------------
  std::shared_ptr<api::JobState> s_Job{std::make_shared<JobState>()};
  s_Job->status = "running";
  std::string s_JobId{ReserveJobId(s_Job)};
  if (s_JobId.empty()) {
    drogon::HttpResponsePtr s_Resp{drogon::HttpResponse::newHttpJsonResponse(MakeError("Server is busy, please try again later"))};
    s_Resp->setStatusCode(drogon::k503ServiceUnavailable);
    p_Callback(s_Resp);
    return;
  }

  std::string s_OutputDir{TempJobDir(s_JobId)};
  std::filesystem::create_directories(s_OutputDir);
  s_Job->result_path = s_OutputDir;
  s_Job->job_type = "decrypt";

  // Save the uploaded file directly to disk so that we never hold Drogon's
  // internal buffer and our working vector in memory at the same time. The
  // background thread will read from this path.
  std::string s_SaveFilePath{s_OutputDir + "/upload.bin"};
  {
    size_t s_Written{0};
    if (!s_Mp.saveFile("save_file", s_SaveFilePath, s_Written)) {
      drogon::HttpResponsePtr s_Resp{drogon::HttpResponse::newHttpJsonResponse(MakeError("Failed to save uploaded file"))};
      s_Resp->setStatusCode(drogon::k500InternalServerError);
      p_Callback(s_Resp);
      return;
    }
  }

  // Return the job ID immediately - work continues in the background.
  Json::Value s_Json;
  s_Json["job_id"] = s_JobId;
  p_Callback(drogon::HttpResponse::newHttpJsonResponse(s_Json));

  // --- Background decryption worker -----------------------------------------
  {
    std::thread worker([this, s_JobId, s_Job, s_SaveFilePath = std::move(s_SaveFilePath), s_DecryptedKey = std::move(s_DecryptedKey), s_OutputDir, s_OpenPsid = std::move(s_OpenPsid)]() mutable {
      auto shouldAbort = [&]() {
        return m_ShutdownRequested.load() || s_Job->cancel_requested.load();
      };

      if (shouldAbort()) {
        std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
        s_Job->status = "error";
        s_Job->error = m_ShutdownRequested.load() ? "server shutting down" : "job cancelled";
        s_Job->completed_at = std::chrono::steady_clock::now();
        return;
      }

      try {
        AddLog(s_JobId, "Starting decryption...", "info");

        {
          std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
          s_Job->progress = 10;
        }

        // Memory-map the uploaded file (S4). The OS pages data in/out on
        // demand, so the resident-set size stays proportional to the working
        // set rather than the full image size. MAP_PRIVATE gives us copy-on-
        // write semantics - the underlying file is never modified, but the PFS
        // decrypt code can write freely.
        bool s_MmapOk{false};
        MappedBuffer s_SaveData(s_SaveFilePath, s_MmapOk);
        if (!s_MmapOk) {
          AddLog(s_JobId, "Failed to mmap uploaded file from disk", "error");
          std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
          s_Job->status = "error";
          s_Job->error = "Failed to mmap uploaded file from disk";
          s_Job->completed_at = std::chrono::steady_clock::now();
          return;
        }

        // If the client supplied an Open PSID, record it and perform the same
        // digest verification that `save_data::Decrypt` will run. The result
        // is written to the job log so the front-end can inform the user
        // whether the value matched the digest embedded in the save header.
        if (!s_OpenPsid.empty()) {
          AddLog(s_JobId, std::string("Using Open PSID: ") + BytesToHex(s_OpenPsid), "info");
          bool p_Match{false};
          bool p_Ok{save_data::VerifyOpenPsidDigest(s_SaveData.data(), s_SaveData.size(), s_OpenPsid, &p_Match)};
          if (!p_Ok) {
            AddLog(s_JobId, "Failed to verify Open PSID digest", "warning");
          } else if (s_OpenPsid.size() != KEYMGR_OPEN_PSID_SIZE) {
            AddLog(s_JobId, "Invalid Open PSID size, skipping verification", "warning");
          } else if (p_Match) {
            AddLog(s_JobId, "Open PSID digest matches header", "success");
          } else {
            AddLog(s_JobId, "Open PSID digest does not match header", "warning");
          }
        }

        if (shouldAbort()) {
          std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
          s_Job->status = "error";
          s_Job->error = m_ShutdownRequested.load() ? "server shutting down" : "job cancelled";
          s_Job->completed_at = std::chrono::steady_clock::now();
          return;
        }

        bool s_Ok{save_data::Decrypt(std::move(s_SaveData), s_DecryptedKey, s_OutputDir, s_OpenPsid)};
        // Remove the temp upload now that decryption is complete.
        std::filesystem::remove(s_SaveFilePath);

        if (s_Ok) {
          AddLog(s_JobId, "Decryption completed successfully", "success");

          // Derive metadata immediately while extraction results are fresh.
          // Read the SFO once to avoid triple file I/O.
          std::vector<sfo::SfoData> s_SfoData;
          ReadSfoFromDir(s_OutputDir, s_SfoData);
          std::string s_AccountId{GetAccountIdHexFromSfo(s_SfoData)};
          std::string s_TitleId{GetSfoString("TITLE_ID", s_SfoData)};
          std::string s_GameTitle{GetSfoString("MAINTITLE", s_SfoData)};

          // Create a zip of the output for download.
          PackDirToZipFile(s_OutputDir, s_OutputDir + ".zip");

          std::vector<JobState::FileEntry> s_Files;
          EnumerateFiles(s_OutputDir, s_Files);
          {
            std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
            s_Job->files = std::move(s_Files);
            if (!s_AccountId.empty()) {
              s_Job->account_id = s_AccountId;
            }
            if (!s_TitleId.empty()) {
              s_Job->title_id = s_TitleId;
            }
            if (!s_GameTitle.empty()) {
              s_Job->game_title = s_GameTitle;
            }
            s_Job->progress = 100;
            s_Job->status = "complete";
            s_Job->completed_at = std::chrono::steady_clock::now();
          }
        } else {
          AddLog(s_JobId, "Decryption failed", "error");
          {
            std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
            s_Job->status = "error";
            s_Job->error = "Decryption failed - check logs for details";
            s_Job->completed_at = std::chrono::steady_clock::now();
          }
        }
      } catch (const std::exception &e) {
        LOG(ERROR) << "Decrypt job " << s_JobId << " threw: " << e.what();
        AddLog(s_JobId, std::string("Internal error: ") + e.what(), "error");
        std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
        s_Job->status = "error";
        s_Job->error = "Internal server error";
        s_Job->completed_at = std::chrono::steady_clock::now();
      } catch (...) {
        LOG(ERROR) << "Decrypt job " << s_JobId << " threw unknown exception";
        AddLog(s_JobId, "Internal error (unknown exception)", "error");
        std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
        s_Job->status = "error";
        s_Job->error = "Internal server error";
        s_Job->completed_at = std::chrono::steady_clock::now();
      } });
    AddWorkerThread(std::move(worker));
  }
}

// ============================================================================
// POST /api/encrypt
// ============================================================================

/*
 * @brief From-scratch encryption endpoint.
 *
 * Accepts a ZIP file containing save-data files (must include
 * `sce_sys/param.sfo`, `sce_sys/keystone` and `sce_sys/icon0.png`), and an
 * optional JSON params object with encryption/PFS parameters.
 *
 * Creates a PFS image from scratch, encrypts it, generates a sealed key, and
 * packages both into a ZIP for download.
 */
void SaveDataController::Encrypt(const drogon::HttpRequestPtr &p_Req, std::function<void(const drogon::HttpResponsePtr &)> &&p_Callback) {
  // --------------------------------------------------------------------------
  // Accepts: save_file (ZIP with save data files), optional params JSON.
  // Returns: job ID; background thread creates + encrypts PFS image.
  // --------------------------------------------------------------------------
  ParsedMultipart s_Mp;
  if (!s_Mp.parse(p_Req)) {
    drogon::HttpResponsePtr s_Resp{drogon::HttpResponse::newHttpJsonResponse(MakeError("Failed to parse multipart form data"))};
    s_Resp->setStatusCode(drogon::k400BadRequest);
    p_Callback(s_Resp);
    return;
  }

  size_t s_ZipSize{0};
  if (!s_Mp.hasFile("save_file", s_ZipSize)) {
    drogon::HttpResponsePtr s_Resp{drogon::HttpResponse::newHttpJsonResponse(MakeError("Missing save_file (ZIP with save data files)"))};
    s_Resp->setStatusCode(drogon::k400BadRequest);
    p_Callback(s_Resp);
    return;
  }

  // Parse optional params.
  std::string s_ParamsJson{s_Mp.getParam("params")};

  // Check concurrent job limit.
  {
    std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
    if (RunningJobCount() >= static_cast<size_t>(FLAGS_max_concurrent_jobs)) {
      drogon::HttpResponsePtr s_Resp{drogon::HttpResponse::newHttpJsonResponse(MakeError("Server is busy, please try again later"))};
      s_Resp->setStatusCode(drogon::k503ServiceUnavailable);
      p_Callback(s_Resp);
      return;
    }
  }

  // Create job and reserve an ID.
  std::shared_ptr<api::JobState> s_Job{std::make_shared<JobState>()};
  s_Job->status = "running";
  std::string s_JobId{ReserveJobId(s_Job)};
  if (s_JobId.empty()) {
    drogon::HttpResponsePtr s_Resp{drogon::HttpResponse::newHttpJsonResponse(MakeError("Server is busy, please try again later"))};
    s_Resp->setStatusCode(drogon::k503ServiceUnavailable);
    p_Callback(s_Resp);
    return;
  }

  std::string s_WorkDir{TempJobDir(s_JobId)};
  std::filesystem::create_directories(s_WorkDir);
  std::string s_InputDir{s_WorkDir + "/input"};
  std::string s_OutputDir{s_WorkDir + "/output"};
  std::filesystem::create_directories(s_InputDir);
  std::filesystem::create_directories(s_OutputDir);
  s_Job->result_path = s_OutputDir;
  s_Job->job_type = "encrypt";

  // Save the uploaded ZIP directly to disk so that its content is never held
  // in a std::vector at all. The background thread will extract from this file
  // path and then delete it.
  std::string s_ZipFilePath{s_WorkDir + "/upload.zip"};
  {
    size_t s_Written{0};
    if (!s_Mp.saveFile("save_file", s_ZipFilePath, s_Written)) {
      drogon::HttpResponsePtr s_Resp{drogon::HttpResponse::newHttpJsonResponse(MakeError("Failed to save uploaded ZIP"))};
      s_Resp->setStatusCode(drogon::k500InternalServerError);
      p_Callback(s_Resp);
      return;
    }
  }

  Json::Value s_RespJson;
  s_RespJson["job_id"] = s_JobId;
  p_Callback(drogon::HttpResponse::newHttpJsonResponse(s_RespJson));

  // Background work.
  {
    std::thread worker([this, s_JobId, s_Job, s_ZipFilePath = std::move(s_ZipFilePath), s_InputDir, s_OutputDir, s_WorkDir, s_ParamsJson]() mutable {
      auto shouldAbort = [&]() {
        return m_ShutdownRequested.load() || s_Job->cancel_requested.load();
      };

      if (shouldAbort()) {
        std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
        s_Job->status = "error";
        s_Job->error = m_ShutdownRequested.load() ? "server shutting down" : "job cancelled";
        s_Job->completed_at = std::chrono::steady_clock::now();
        return;
      }

      try {
        // --- Extract the uploaded ZIP ---------------------------------------
        AddLog(s_JobId, "Extracting uploaded save files...", "info");

        if (!ExtractZipFileToDir(s_ZipFilePath, s_InputDir)) {
          AddLog(s_JobId, "Failed to extract save file ZIP", "error");
          std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
          s_Job->status = "error";
          s_Job->error = "Failed to extract save file ZIP";
          s_Job->completed_at = std::chrono::steady_clock::now();
          return;
        }
        // Remove the temp ZIP now that it has been extracted.
        std::filesystem::remove(s_ZipFilePath);

        // --- Validate required files ----------------------------------------
        AddLog(s_JobId, "Validating save data contents...", "info");

        bool s_HasKeystone{std::filesystem::exists(s_InputDir + "/sce_sys/keystone")};
        bool s_HasIcon{std::filesystem::exists(s_InputDir + "/sce_sys/icon0.png")};
        bool s_HasParamSfo{std::filesystem::exists(s_InputDir + "/sce_sys/param.sfo")};

        if (!s_HasKeystone) {
          AddLog(s_JobId, "Missing required file: sce_sys/keystone", "error");
          std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
          s_Job->status = "error";
          s_Job->error = "ZIP must contain sce_sys/keystone";
          s_Job->completed_at = std::chrono::steady_clock::now();
          return;
        }
        if (!s_HasIcon) {
          AddLog(s_JobId, "Missing required file: sce_sys/icon0.png", "error");
          std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
          s_Job->status = "error";
          s_Job->error = "ZIP must contain sce_sys/icon0.png";
          s_Job->completed_at = std::chrono::steady_clock::now();
          return;
        }
        if (!s_HasParamSfo) {
          AddLog(s_JobId, "Missing required file: sce_sys/param.sfo", "error");
          std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
          s_Job->status = "error";
          s_Job->error = "ZIP must contain sce_sys/param.sfo";
          s_Job->completed_at = std::chrono::steady_clock::now();
          return;
        }

        // TODO: Other things to verify
        // sce_sys/icon0.png
        //   - 228 x 128 pixels
        //   - PNG 24-bit
        //   - Non-interlaced format
        //   - Maximum file size of 116,736 (= 228 x 128 x 4) bytes
        // sce_sys/keystone
        //   - https://www.psdevwiki.com/ps4/Keystone
        // sce_sys/param.sfo
        //   - Must have TITLE_ID, ACCOUNT_ID, etc, see what else is required

        AddLog(s_JobId, "Required files validated (icon0.png, keystone, param.sfo)", "info");

        {
          std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
          s_Job->progress = 10;
        }

        if (shouldAbort()) {
          std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
          s_Job->status = "error";
          s_Job->error = m_ShutdownRequested.load() ? "server shutting down" : "job cancelled";
          s_Job->completed_at = std::chrono::steady_clock::now();
          return;
        }

        // --- Parse parameters -----------------------------------------------
        uint32_t s_BasicBlockSize{0x8000}; // 32 KiB default
        pfs::pfs_format s_Format{pfs::PFS_FORMAT_32_SIGNED};
        bool s_IsEncrypted{true};
        bool s_IsSigned{true};
        uint32_t s_SdKeyVer{1};
        uint32_t s_SealedKeyVersion{1};
        std::vector<unsigned char> s_OpenPsid;
        int64_t s_CopyCtr{0};
        std::vector<unsigned char> s_CryptSeed;
        uint32_t s_NumBlocks{0}; // 0 = auto (determined by PfsCreateImage)
        std::vector<unsigned char> s_PartialIdps;
        uint64_t s_GamePaid{0};
        uint64_t s_ShelluiPaid{0x380000000000000F}; // SHELLUI default
        std::string s_AccountIdHex;

        if (!s_ParamsJson.empty()) {
          Json::Value s_Params;
          Json::Reader s_Reader;
          if (s_Reader.parse(s_ParamsJson, s_Params)) {
            if (s_Params.isMember("basic_block_size")) {
              s_BasicBlockSize = static_cast<uint32_t>(s_Params["basic_block_size"].asUInt());

              static const uint32_t s_AllowedSizes[] = {0x1000, 0x2000, 0x4000, 0x8000, 0x10000, 0x20000, 0x40000, 0x80000, 0x100000, 0x200000, 0x400000, 0x800000};
              bool s_SizeOk{false};
              for (uint32_t v : s_AllowedSizes) {
                if (s_BasicBlockSize == v) {
                  s_SizeOk = true;
                  break;
                }
              }

              if (!s_SizeOk) {
                AddLog(s_JobId, "Invalid basic_block_size: " + std::to_string(s_BasicBlockSize), "error");
                std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
                s_Job->status = "error";
                s_Job->error = "basic_block_size must be one of: 0x1000, 0x2000, 0x4000, 0x8000, 0x10000, 0x20000, 0x40000, 0x80000, 0x100000, 0x200000, 0x400000, 0x800000";
                s_Job->completed_at = std::chrono::steady_clock::now();
                return;
              }
            }
            if (s_Params.isMember("format")) {
              s_Format = static_cast<pfs::pfs_format>(s_Params["format"].asInt());

              if (s_Format < pfs::PFS_FORMAT_32 || s_Format > pfs::PFS_FORMAT_64_SIGNED) {
                AddLog(s_JobId, "Invalid format value: " + std::to_string(static_cast<int>(s_Format)), "error");
                std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
                s_Job->status = "error";
                s_Job->error = "format must be 0, 1, 2 or 3";
                s_Job->completed_at = std::chrono::steady_clock::now();
                return;
              }
            }
            if (s_Params.isMember("is_encrypted")) {
              s_IsEncrypted = s_Params["is_encrypted"].asBool();
            }
            if (s_Params.isMember("is_signed")) {
              s_IsSigned = s_Params["is_signed"].asBool();
            }
            if (s_Params.isMember("sd_key_ver")) {
              s_SdKeyVer = static_cast<uint32_t>(s_Params["sd_key_ver"].asUInt());
              {
                const std::vector<uint32_t> s_ValidSdVersions{key_store::GetKeyVersionsAt("SAVE_DATA", "CONTENT_KEY")};
                if (s_ValidSdVersions.empty()) {
                  AddLog(s_JobId, "Server misconfigured: no SAVE_DATA CONTENT_KEY slots", "error");
                  std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
                  s_Job->status = "error";
                  s_Job->error = "Server misconfigured: no SD key slots available";
                  s_Job->completed_at = std::chrono::steady_clock::now();
                  return;
                }
                if (std::find(s_ValidSdVersions.begin(), s_ValidSdVersions.end(), s_SdKeyVer) == s_ValidSdVersions.end()) {
                  std::ostringstream s_ValidList;
                  for (size_t i = 0; i < s_ValidSdVersions.size(); ++i) {
                    if (i > 0) { s_ValidList << ", "; }
                    s_ValidList << s_ValidSdVersions[i];
                  }
                  AddLog(s_JobId, "sd_key_ver " + std::to_string(s_SdKeyVer) + " is not a valid version; valid: " + s_ValidList.str(), "error");
                  std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
                  s_Job->status = "error";
                  s_Job->error = "sd_key_ver " + std::to_string(s_SdKeyVer) + " is not a valid version; valid: " + s_ValidList.str();
                  s_Job->completed_at = std::chrono::steady_clock::now();
                  return;
                }
              }
            }
            if (s_Params.isMember("sealed_key_version")) {
              s_SealedKeyVersion = static_cast<uint32_t>(s_Params["sealed_key_version"].asUInt());
              {
                const std::vector<uint32_t> s_ValidSkVersions{key_store::GetKeyVersionsAt("SEALED_KEY", "KEY_ENC_KEY")};
                if (s_ValidSkVersions.empty()) {
                  AddLog(s_JobId, "Server misconfigured: no SEALED_KEY KEY_ENC_KEY slots", "error");
                  std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
                  s_Job->status = "error";
                  s_Job->error = "Server misconfigured: no sealed key slots available";
                  s_Job->completed_at = std::chrono::steady_clock::now();
                  return;
                }
                if (std::find(s_ValidSkVersions.begin(), s_ValidSkVersions.end(), s_SealedKeyVersion) == s_ValidSkVersions.end()) {
                  std::ostringstream s_ValidList;
                  for (size_t i = 0; i < s_ValidSkVersions.size(); ++i) {
                    if (i > 0) { s_ValidList << ", "; }
                    s_ValidList << s_ValidSkVersions[i];
                  }
                  AddLog(s_JobId, "sealed_key_version " + std::to_string(s_SealedKeyVersion) + " is not a valid version; valid: " + s_ValidList.str(), "error");
                  std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
                  s_Job->status = "error";
                  s_Job->error = "sealed_key_version " + std::to_string(s_SealedKeyVersion) + " is not a valid version; valid: " + s_ValidList.str();
                  s_Job->completed_at = std::chrono::steady_clock::now();
                  return;
                }
              }
            }
            // open_psid is only meaningful for sd_key_ver > 2 (info_data is
            // zeroed in older formats). Skip silently when not applicable.
            if (s_SdKeyVer > 2 && s_Params.isMember("open_psid") && !s_Params["open_psid"].asString().empty()) {
              std::string s_HexVal = s_Params["open_psid"].asString();

              if (!ValidateHexString(s_HexVal, 32)) {
                AddLog(s_JobId, "open_psid must be a 32-character (16 bytes) hex string", "error");
                std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
                s_Job->status = "error";
                s_Job->error = "open_psid must be a 32-character (16 bytes) hex string";
                s_Job->completed_at = std::chrono::steady_clock::now();
                return;
              }

              try {
                s_OpenPsid = HexToBytes(s_HexVal);
              } catch (const std::exception &e) {
                AddLog(s_JobId, "Invalid open_psid: " + std::string(e.what()), "error");
                std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
                s_Job->status = "error";
                s_Job->error = std::string("Invalid open_psid: ") + e.what();
                s_Job->completed_at = std::chrono::steady_clock::now();
                return;
              }
            }
            // copy_ctr is only meaningful for sd_key_ver > 2 (no auth-code
            // block exists in older formats). Skip silently when not applicable.
            if (s_SdKeyVer > 2 && s_Params.isMember("copy_ctr")) {
              s_CopyCtr = s_Params["copy_ctr"].asInt64();

              // TODO: Is this actually signed or unsigned? Make it the same all the way through

              // Reject negative values rather than letting them silently wrap
              // when cast to the unsigned copy counter in Encrypt(). The API
              // documentation already states that the value must be non-
              // negative, so mirror that constraint here and abort early.
              if (s_CopyCtr < 0) {
                AddLog(s_JobId, "copy_ctr must be non-negative", "error");
                std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
                s_Job->status = "error";
                s_Job->error = "copy_ctr must be non-negative";
                s_Job->completed_at = std::chrono::steady_clock::now();
                return;
              }
            }
            if (s_Params.isMember("num_blocks")) {
              s_NumBlocks = static_cast<uint32_t>(s_Params["num_blocks"].asUInt());

              if (s_NumBlocks * s_BasicBlockSize > 1024 * 1024 * 1024) {
                // TODO: Set a max to stop malicious save creation, biggest real save is 1GB?
              }
            }
            if (s_Params.isMember("crypt_seed") && !s_Params["crypt_seed"].asString().empty()) {
              std::string s_HexVal = s_Params["crypt_seed"].asString();

              if (!ValidateHexString(s_HexVal, 32)) {
                AddLog(s_JobId, "crypt_seed must be a 32-character (16 bytes) hex string", "error");
                std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
                s_Job->status = "error";
                s_Job->error = "crypt_seed must be a 32-character (16 bytes) hex string";
                s_Job->completed_at = std::chrono::steady_clock::now();
                return;
              }

              try {
                s_CryptSeed = HexToBytes(s_HexVal);
              } catch (const std::exception &e) {
                AddLog(s_JobId, "Invalid crypt_seed: " + std::string(e.what()), "error");
                std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
                s_Job->status = "error";
                s_Job->error = std::string("Invalid crypt_seed: ") + e.what();
                s_Job->completed_at = std::chrono::steady_clock::now();
                return;
              }
            }
            // partial_idps is only meaningful for sd_key_ver > 2 (info_data is
            // zeroed in older formats). Skip silently when not applicable.
            if (s_SdKeyVer > 2 && s_Params.isMember("partial_idps") && !s_Params["partial_idps"].asString().empty()) {
              std::string s_HexVal = s_Params["partial_idps"].asString();

              if (!ValidateHexString(s_HexVal, 8)) {
                AddLog(s_JobId, "partial_idps must be a 8-character (4 bytes) hex string", "error");
                std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
                s_Job->status = "error";
                s_Job->error = "partial_idps must be a 8-character (4 bytes) hex string";
                s_Job->completed_at = std::chrono::steady_clock::now();
                return;
              }

              try {
                s_PartialIdps = HexToBytes(s_HexVal);
              } catch (const std::exception &e) {
                AddLog(s_JobId, "Invalid partial_idps: " + std::string(e.what()), "error");
                std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
                s_Job->status = "error";
                s_Job->error = std::string("Invalid partial_idps: ") + e.what();
                s_Job->completed_at = std::chrono::steady_clock::now();
                return;
              }
            }
            // game_paid is only meaningful for sd_key_ver > 2 (info_data is
            // zeroed in older formats). Skip silently when not applicable.
            if (s_SdKeyVer > 2 && s_Params.isMember("game_paid") && !s_Params["game_paid"].asString().empty()) {
              std::string s_HexVal = s_Params["game_paid"].asString();

              if (!ValidateHexString(s_HexVal, 16)) {
                AddLog(s_JobId, "game_paid must be a 16-character (8 bytes) hex string", "error");
                std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
                s_Job->status = "error";
                s_Job->error = "game_paid must be a 16-character (8 bytes) hex string";
                s_Job->completed_at = std::chrono::steady_clock::now();
                return;
              }

              try {
                s_GamePaid = std::stoull(s_HexVal, nullptr, 16);
              } catch (const std::exception &e) {
                AddLog(s_JobId, "Invalid game_paid: " + std::string(e.what()), "error");
                std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
                s_Job->status = "error";
                s_Job->error = std::string("Invalid game_paid: ") + e.what();
                s_Job->completed_at = std::chrono::steady_clock::now();
                return;
              }
            }
            // shellui_paid is only meaningful for sd_key_ver > 2 (info_data is
            // zeroed in older formats). Skip silently when not applicable.
            if (s_SdKeyVer > 2 && s_Params.isMember("shellui_paid") && !s_Params["shellui_paid"].asString().empty()) {
              std::string s_HexVal = s_Params["shellui_paid"].asString();

              if (!ValidateHexString(s_HexVal, 16)) {
                AddLog(s_JobId, "shellui_paid must be a 16-character (8 bytes) hex string", "error");
                std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
                s_Job->status = "error";
                s_Job->error = "shellui_paid must be a 16-character (8 bytes) hex string";
                s_Job->completed_at = std::chrono::steady_clock::now();
                return;
              }

              try {
                s_ShelluiPaid = std::stoull(s_HexVal, nullptr, 16);
              } catch (const std::exception &e) {
                AddLog(s_JobId, "Invalid shellui_paid: " + std::string(e.what()), "error");
                std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
                s_Job->status = "error";
                s_Job->error = std::string("Invalid shellui_paid: ") + e.what();
                s_Job->completed_at = std::chrono::steady_clock::now();
                return;
              }

              // Validate against known ShellUI PAID values.
              if (s_ShelluiPaid != 0x0000000000000000 && //
                  s_ShelluiPaid != 0x3800000000000010 && // SHELLCORE
                  s_ShelluiPaid != 0x380000000000000F && // SHELLUI
                  s_ShelluiPaid != 0x3800000000000015 && // NPXS21003
                  s_ShelluiPaid != 0x3800000000000033    // SECURE UI PROCESS
              ) {
                AddLog(s_JobId, "Warning: Unexpected ShellUI PAID value", "warning");
              }
            }
            if (s_Params.isMember("account_id") && !s_Params["account_id"].asString().empty()) {
              // TODO:
              // std::string s_HexVal = s_Params["account_id"].asString();
              //
              // if (!validateHexString(s_HexVal, 16)) {
              //   AddLog(s_JobId, "account_id must be a 16-character (8 bytes) hex string", "error");
              //   std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
              //   s_Job->status = "error";
              //   s_Job->error = "account_id must be a 16-character (8 bytes) hex string";
              //   s_Job->completed_at = std::chrono::steady_clock::now();
              //   return;
              // }
              //
              // try {
              //   s_AccountIdHex = HexToBytes(s_HexVal);
              // } catch (const std::exception &e) {
              //   AddLog(s_JobId, "Invalid account_id: " + std::string(e.what()), "error");
              //   std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
              //   s_Job->status = "error";
              //   s_Job->error = std::string("Invalid account_id: ") + e.what();
              //   s_Job->completed_at = std::chrono::steady_clock::now();
              //   return;
              // }
              //
              s_AccountIdHex = s_Params["account_id"].asString();
              if (!ValidateHexString(s_AccountIdHex, 16)) {
                AddLog(s_JobId, "account_id must be a 16-character (8 bytes) hex string", "error");
                std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
                s_Job->status = "error";
                s_Job->error = "account_id must be a 16-character (8 bytes) hex string";
                s_Job->completed_at = std::chrono::steady_clock::now();
                return;
              }
            }
          } else {
            AddLog(s_JobId, "Warning: Failed to parse params JSON, using defaults", "warning");
          }
        }

        // Generate random crypt_seed if not provided.
        if (s_CryptSeed.empty()) {
          s_CryptSeed.resize(16);
          if (RAND_bytes(s_CryptSeed.data(), 16) != 1) {
            AddLog(s_JobId, "Failed to generate random crypt seed", "error");
            std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
            s_Job->status = "error";
            s_Job->error = "Failed to generate random crypt seed";
            s_Job->completed_at = std::chrono::steady_clock::now();
            return;
          }
        } else if (s_CryptSeed.size() != 16) {
          AddLog(s_JobId, "crypt_seed must be a 32-characters (16 bytes) hex string", "error");
          std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
          s_Job->status = "error";
          s_Job->error = "crypt_seed must be a 32-characters (16 bytes) hex string";
          s_Job->completed_at = std::chrono::steady_clock::now();
          return;
        }

        AddLog(s_JobId, "Parameters: block_size=" + std::to_string(s_BasicBlockSize) + " num_blocks=" + (s_NumBlocks == 0 ? "auto" : std::to_string(s_NumBlocks)) + " format=" + std::to_string(static_cast<int>(s_Format)) + " encrypted=" + (s_IsEncrypted ? "yes" : "no") + " signed=" + (s_IsSigned ? "yes" : "no") + " sd_key_ver=" + std::to_string(s_SdKeyVer) + " sealed_key_ver=" + std::to_string(s_SealedKeyVersion), "info");

        {
          std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
          s_Job->progress = 20;
        }

        if (shouldAbort()) {
          std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
          s_Job->status = "error";
          s_Job->error = m_ShutdownRequested.load() ? "server shutting down" : "job cancelled";
          s_Job->completed_at = std::chrono::steady_clock::now();
          return;
        }

        // --- Read param.sfo; resolve ACCOUNT_ID and SAVEDATA_BLOCKS overrides
        {
          std::string s_SfoPath{s_InputDir + "/sce_sys/param.sfo"};
          std::ifstream s_SfoIn(s_SfoPath, std::ios::binary);
          if (!s_SfoIn.good()) {
            AddLog(s_JobId, "Failed to open param.sfo", "error");
            std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
            s_Job->status = "error";
            s_Job->error = "Failed to open param.sfo";
            s_Job->completed_at = std::chrono::steady_clock::now();
            return;
          }
          std::vector<unsigned char> s_SfoRaw((std::istreambuf_iterator<char>(s_SfoIn)), std::istreambuf_iterator<char>());
          s_SfoIn.close();
          std::vector<sfo::SfoData> s_SfoData;
          if (!sfo::Read(s_SfoRaw.data(), s_SfoRaw.size(), s_SfoData)) {
            AddLog(s_JobId, "Failed to parse param.sfo", "error");
            std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
            s_Job->status = "error";
            s_Job->error = "Failed to parse param.sfo";
            s_Job->completed_at = std::chrono::steady_clock::now();
            return;
          }

          bool s_SfoModified{false};

          // Determine the initial block count: either read from the SFO or use
          // the explicit override. The floor of 96 is applied later.
          if (s_NumBlocks == 0) {
            std::vector<unsigned char> s_BlocksBytes{sfo::GetValue("SAVEDATA_BLOCKS", s_SfoData)};
            if (s_BlocksBytes.size() >= sizeof(uint32_t)) {
              uint32_t s_SfoBlocks{0};
              std::copy(s_BlocksBytes.data(), s_BlocksBytes.data() + sizeof(uint32_t), reinterpret_cast<unsigned char *>(&s_SfoBlocks));
              s_NumBlocks = s_SfoBlocks;
              AddLog(s_JobId, "SAVEDATA_BLOCKS from param.sfo: " + std::to_string(s_SfoBlocks), "info");
            }
          }

          // Floor at the PFS hard minimum.
          s_NumBlocks = std::max<uint32_t>(96, s_NumBlocks);

          // Estimate the minimum block count needed by the actual content so
          // SAVEDATA_BLOCKS is correct on the first (and only) PFS build.
          {
            uint64_t s_EstimatedBlocks{pfs::PfsEstimateImageBlocks(s_InputDir, s_BasicBlockSize, s_Format)};
            if (s_EstimatedBlocks > 0 && s_EstimatedBlocks > static_cast<uint64_t>(s_NumBlocks)) {
              AddLog(s_JobId, "Content requires " + std::to_string(s_EstimatedBlocks) + " blocks (had " + std::to_string(s_NumBlocks) + "); adjusting", "info");
              s_NumBlocks = static_cast<uint32_t>(s_EstimatedBlocks);
            }
          }

          // Always write the final block count to the SFO. This covers
          // explicit overrides, content-driven raises, and ensures the
          // embedded param.sfo matches the image size.
          {
            std::vector<unsigned char> s_BlocksOrig{sfo::GetValue("SAVEDATA_BLOCKS", s_SfoData)};
            uint32_t s_OrigLen{sfo::GetLength("SAVEDATA_BLOCKS", s_SfoData)};
            uint32_t s_BlocksMaxLen{sfo::GetMaxLength("SAVEDATA_BLOCKS", s_SfoData)};
            uint16_t s_BlocksFmt{sfo::GetFormat("SAVEDATA_BLOCKS", s_SfoData)};
            const std::string s_BlocksFmtStr{(s_BlocksFmt == 0x0004) ? "special" : (s_BlocksFmt == 0x0204) ? "utf-8" : "integer"};
            uint32_t s_WriteLen{(s_OrigLen >= static_cast<uint32_t>(sizeof(uint32_t))) ? s_OrigLen : static_cast<uint32_t>(sizeof(uint32_t))};
            if (s_BlocksMaxLen < s_WriteLen) {
              s_BlocksMaxLen = s_WriteLen;
            }
            std::vector<unsigned char> s_BlocksBytes(s_WriteLen, 0u);
            if (s_BlocksOrig.size() >= s_WriteLen) {
              std::copy(s_BlocksOrig.begin(), s_BlocksOrig.end(), s_BlocksBytes.begin());
            }
            std::copy(reinterpret_cast<const unsigned char *>(&s_NumBlocks), reinterpret_cast<const unsigned char *>(&s_NumBlocks) + sizeof(uint32_t), s_BlocksBytes.data());
            sfo::SfoData s_BlocksEntry{sfo::BuildData("SAVEDATA_BLOCKS", s_BlocksFmtStr, s_WriteLen, s_BlocksMaxLen, s_BlocksBytes)};
            s_SfoData = sfo::AddData(s_BlocksEntry, s_SfoData);
            s_SfoModified = true;
          }
          AddLog(s_JobId, "SAVEDATA_BLOCKS: " + std::to_string(s_NumBlocks), "info");

          // Patch ACCOUNT_ID if an explicit override was given.
          if (!s_AccountIdHex.empty()) {
            std::vector<unsigned char> s_NewAccountId{HexToBytes(s_AccountIdHex)};
            uint32_t s_AcctMaxLen{sfo::GetMaxLength("ACCOUNT_ID", s_SfoData)};
            if (s_AcctMaxLen == 0) {
              s_AcctMaxLen = static_cast<uint32_t>(s_NewAccountId.size());
            }
            sfo::SfoData s_NewAcctEntry{sfo::BuildData("ACCOUNT_ID", "special", static_cast<uint32_t>(s_NewAccountId.size()), s_AcctMaxLen, s_NewAccountId)};
            s_SfoData = sfo::AddData(s_NewAcctEntry, s_SfoData);
            s_SfoModified = true;
            AddLog(s_JobId, "param.sfo patched with new account ID: " + s_AccountIdHex, "info");
          }

          if (s_SfoModified) {
            sfo::Write(s_SfoData, s_SfoPath);
          }
        }

        // --- Create PFS image from scratch ----------------------------------
        AddLog(s_JobId, "Creating PFS image from uploaded files...", "info");

        std::vector<unsigned char> s_PfsImage;
        pfs::PfsImageLayout s_Layout;
        if (!pfs::PfsCreateImage(s_InputDir, s_BasicBlockSize, s_Format, s_IsEncrypted, s_IsSigned, s_SdKeyVer, s_CryptSeed, s_NumBlocks, s_PfsImage, &s_Layout)) {
          AddLog(s_JobId, "Failed to create PFS image", "error");
          std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
          s_Job->status = "error";
          s_Job->error = "Failed to create PFS image from uploaded files";
          s_Job->completed_at = std::chrono::steady_clock::now();
          return;
        }

        AddLog(s_JobId, "PFS image created: " + std::to_string(s_PfsImage.size()) + " bytes", "info");

        {
          std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
          s_Job->progress = 40;
        }

        if (shouldAbort()) {
          std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
          s_Job->status = "error";
          s_Job->error = m_ShutdownRequested.load() ? "server shutting down" : "job cancelled";
          s_Job->completed_at = std::chrono::steady_clock::now();
          return;
        }

        // --- Apply partial IDPS and PAID overrides (while image is still in-memory)
        // info_data fields (Open PSID digest, partial IDPS, PAIDs) are only
        // present in sd_key_ver > 2 saves. Older formats keep info_data zeroed.
        if (s_PfsImage.size() >= sizeof(pfs::pfs_header) && s_SdKeyVer > 2) {
          pfs::pfs_header *s_PfsHdr{reinterpret_cast<pfs::pfs_header *>(s_PfsImage.data())};
          if (!s_PartialIdps.empty()) {
            std::copy(s_PartialIdps.begin(), s_PartialIdps.end(), s_PfsHdr->info_data.partial_idps);
            AddLog(s_JobId, "PFS header partial IDPS set.", "info");
          }
          s_PfsHdr->info_data.game_paid = s_GamePaid;
          s_PfsHdr->info_data.shellui_paid = s_ShelluiPaid;
          AddLog(s_JobId, "PFS header Game PAID: " + Hex(s_GamePaid, false), "info");
          AddLog(s_JobId, "PFS header ShellUI PAID: " + Hex(s_ShelluiPaid, false), "info");
        } else if (s_SdKeyVer <= 2) {
          AddLog(s_JobId, "sd_key_ver=" + std::to_string(s_SdKeyVer) + ": skipping info_data fields (not used in this format)", "info");
        }

        // --- Flush image to disk and mmap for encrypt/sign ------------------
        // Writing the PFS image to a temp file and then mapping it with
        // MAP_PRIVATE (copy-on-write) lets the encrypt/sign phase operate
        // without keeping the ~1 GB vector in the heap - matching the mmap
        // strategy already used by the decrypt path.
        std::string s_ImageTmpPath{s_WorkDir + "/pfs_image.bin"};
        MappedBuffer s_MappedImage;
        {
          {
            std::ofstream s_ImgOut(s_ImageTmpPath, std::ios::out | std::ios::binary | std::ios::trunc);
            if (!s_ImgOut.good()) {
              AddLog(s_JobId, "Failed to create temp file for PFS image", "error");
              std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
              s_Job->status = "error";
              s_Job->error = "Failed to create temp file for PFS image";
              s_Job->completed_at = std::chrono::steady_clock::now();
              return;
            }
            s_ImgOut.write(reinterpret_cast<const char *>(s_PfsImage.data()), static_cast<std::streamsize>(s_PfsImage.size()));
            if (!s_ImgOut.good()) {
              AddLog(s_JobId, "Failed to write PFS image to temp file", "error");
              std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
              s_Job->status = "error";
              s_Job->error = "Failed to write PFS image to temp file";
              s_Job->completed_at = std::chrono::steady_clock::now();
              return;
            }
          }

          // Release the heap-allocated image before mapping.
          std::vector<unsigned char>().swap(s_PfsImage);

          bool s_MmapOk{false};
          s_MappedImage = MappedBuffer(s_ImageTmpPath, s_MmapOk);
          if (!s_MmapOk) {
            AddLog(s_JobId, "Failed to mmap PFS image temp file", "error");
            std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
            s_Job->status = "error";
            s_Job->error = "Failed to mmap PFS image temp file";
            s_Job->completed_at = std::chrono::steady_clock::now();
            return;
          }
          AddLog(s_JobId, "PFS image flushed to disk and mmap'd (" + std::to_string(s_MappedImage.size()) + " bytes)", "info");
        }

        // --- Build encryption context ---------------------------------------
        AddLog(s_JobId, "Building encryption context...", "info");

        save_data::encrypt_context s_EncCtx;
        std::vector<unsigned char> s_RawKeyMaterial;
        if (!save_data::BuildEncryptContextFromParams(std::move(s_MappedImage), s_SdKeyVer, s_OpenPsid, s_CopyCtr, s_EncCtx, s_RawKeyMaterial)) {
          AddLog(s_JobId, "Failed to build encryption context", "error");
          std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
          s_Job->status = "error";
          s_Job->error = "Failed to build encryption context";
          s_Job->completed_at = std::chrono::steady_clock::now();
          return;
        }

        // BuildEncryptContextFromParams reads is_encrypted / is_signed from
        // the PFS header mode. For from-scratch images PfsCreateImage does NOT
        // set the encrypted/signed mode flags (the data is plaintext), so the
        // context fields default to false. Override them with the desired
        // output state so Encrypt() performs in-place encryption.
        s_EncCtx.is_encrypted = s_IsEncrypted;
        s_EncCtx.is_signed = s_IsSigned;
        s_EncCtx.used_block_count = s_Layout.used_block_count;
        s_EncCtx.backup_block = s_Layout.backup_block;

        {
          std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
          s_Job->progress = 50;
        }

        if (shouldAbort()) {
          std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
          s_Job->status = "error";
          s_Job->error = m_ShutdownRequested.load() ? "server shutting down" : "job cancelled";
          s_Job->completed_at = std::chrono::steady_clock::now();
          return;
        }

        // --- Encrypt the PFS image ------------------------------------------
        AddLog(s_JobId, "Encrypting save data...", "info");

        std::string s_SaveDirName{GetSaveDataDirNameFromDir(s_InputDir)};
        if (s_SaveDirName.empty()) {
          s_SaveDirName = "sce_sdmemory";
        }
        std::string s_EncSavePath{s_OutputDir + "/" + s_SaveDirName};
        if (!save_data::Encrypt(s_EncCtx, s_InputDir, s_EncSavePath)) {
          AddLog(s_JobId, "Encryption failed", "error");
          std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
          s_Job->status = "error";
          s_Job->error = "Encryption failed - check logs for details";
          s_Job->completed_at = std::chrono::steady_clock::now();
          return;
        }

        {
          std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
          s_Job->progress = 80;
        }

        // --- Create sealed key file -----------------------------------------
        AddLog(s_JobId, "Creating sealed key...", "info");

        std::vector<unsigned char> s_SealedKeyData;
        if (!save_data::CreateSealedKey(s_RawKeyMaterial, s_SealedKeyVersion, s_SealedKeyData)) {
          AddLog(s_JobId, "Failed to create sealed key", "error");
          std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
          s_Job->status = "error";
          s_Job->error = "Failed to create sealed key";
          s_Job->completed_at = std::chrono::steady_clock::now();
          return;
        }

        // Write sealed key to file.
        std::string s_SealedKeyPath{s_OutputDir + "/" + s_SaveDirName + ".bin"};
        {
          std::ofstream s_OutFile(s_SealedKeyPath, std::ios::out | std::ios::binary | std::ios::trunc);
          if (!s_OutFile.good()) {
            AddLog(s_JobId, "Failed to write sealed key file", "error");
            std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
            s_Job->status = "error";
            s_Job->error = "Failed to write sealed key file";
            s_Job->completed_at = std::chrono::steady_clock::now();
            return;
          }
          s_OutFile.write(reinterpret_cast<const char *>(s_SealedKeyData.data()), static_cast<std::streamsize>(s_SealedKeyData.size()));
          s_OutFile.close();
        }

        {
          std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
          s_Job->progress = 90;
        }

        // --- Create output ZIP ----------------------------------------------
        AddLog(s_JobId, "Packaging output files...", "info");

        std::string s_ZipPath{s_OutputDir + ".zip"};
        if (!PackDirToZipFile(s_OutputDir, s_ZipPath)) {
          AddLog(s_JobId, "Failed to create output ZIP", "error");
          std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
          s_Job->status = "error";
          s_Job->error = "Failed to create output ZIP";
          s_Job->completed_at = std::chrono::steady_clock::now();
          return;
        }

        // Populate file list for the status endpoint.
        {
          std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
          for (auto &l_Entry : std::filesystem::directory_iterator(s_OutputDir)) {
            if (l_Entry.is_regular_file()) {
              s_Job->files.push_back({l_Entry.path().filename().string(), static_cast<size_t>(l_Entry.file_size())});
            }
          }
        }

        AddLog(s_JobId, "Encryption completed successfully", "success");
        {
          std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
          s_Job->progress = 100;
          s_Job->status = "complete";
          s_Job->completed_at = std::chrono::steady_clock::now();
        }
      } catch (const std::exception &e) {
        LOG(ERROR) << "Encrypt job " << s_JobId << " threw: " << e.what();
        AddLog(s_JobId, std::string("Internal error: ") + e.what(), "error");
        std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
        s_Job->status = "error";
        s_Job->error = "Internal server error";
        s_Job->completed_at = std::chrono::steady_clock::now();
      } catch (...) {
        LOG(ERROR) << "Encrypt job " << s_JobId << " threw unknown exception";
        AddLog(s_JobId, "Internal error (unknown exception)", "error");
        std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
        s_Job->status = "error";
        s_Job->error = "Internal server error";
        s_Job->completed_at = std::chrono::steady_clock::now();
      } });
    AddWorkerThread(std::move(worker));
  }
}

// ============================================================================
// GET /api/job/{jobId}
// ============================================================================

/*
 * @brief Returns the current status, progress, and new log entries for a job.
 *
 * Implements incremental log delivery: each poll returns only the log entries
 * that have been added since the previous poll (tracked by `logs_cursor`). On
 * completion, also includes the download URL, file list, and any SFO metadata
 * (account_id, title_id, game_title).
 */
void SaveDataController::Job(const drogon::HttpRequestPtr &p_Req, std::function<void(const drogon::HttpResponsePtr &)> &&p_Callback, const std::string &p_JobId) {
  drogon::HttpResponsePtr s_AuthResp;
  if (!CheckAuth(p_Req, s_AuthResp)) {
    p_Callback(s_AuthResp);
    return;
  }

  if (!ValidateHexString(p_JobId, 16)) {
    drogon::HttpResponsePtr s_Resp{drogon::HttpResponse::newHttpJsonResponse(MakeError("Invalid job ID"))};
    s_Resp->setStatusCode(drogon::k400BadRequest);
    p_Callback(s_Resp);
    return;
  }

  std::shared_ptr<api::JobState> s_Job{GetJob(p_JobId)};
  if (!s_Job) {
    drogon::HttpResponsePtr s_Resp{drogon::HttpResponse::newHttpJsonResponse(MakeError("Job not found: " + p_JobId))};
    s_Resp->setStatusCode(drogon::k404NotFound);
    p_Callback(s_Resp);
    return;
  }

  Json::Value s_Json;
  {
    std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
    s_Json["status"] = s_Job->status;
    s_Json["progress"] = s_Job->progress;

    if (!s_Job->error.empty()) {
      s_Json["error"] = s_Job->error;
    }

    // Incremental log delivery - only new entries since last poll.
    Json::Value s_Logs(Json::arrayValue);
    for (size_t i{s_Job->logs_cursor}; i < s_Job->logs.size(); ++i) {
      Json::Value s_Entry;
      s_Entry["message"] = s_Job->logs[i].message;
      s_Entry["level"] = s_Job->logs[i].level;
      s_Logs.append(s_Entry);
    }
    s_Job->logs_cursor = s_Job->logs.size();
    s_Json["logs"] = s_Logs;

    // On completion, include download URL, file list, and metadata.
    if (s_Job->status == "complete") {
      s_Json["download_url"] = "/api/download/" + p_JobId;

      Json::Value s_Files(Json::arrayValue);
      for (api::JobState::FileEntry &f : s_Job->files) {
        Json::Value s_F;
        s_F["name"] = f.name;
        s_F["size"] = static_cast<Json::UInt64>(f.size);
        s_Files.append(s_F);
      }
      s_Json["files"] = s_Files;

      if (!s_Job->account_id.empty()) {
        s_Json["account_id"] = s_Job->account_id;
      }
      if (!s_Job->title_id.empty()) {
        s_Json["title_id"] = s_Job->title_id;
      }
      if (!s_Job->game_title.empty()) {
        s_Json["game_title"] = s_Job->game_title;
      }
    }
  }

  p_Callback(drogon::HttpResponse::newHttpJsonResponse(s_Json));
}

// ============================================================================
// GET /api/download/{jobId}
// ============================================================================

/*
 * @brief Downloads the result of a completed job.
 *
 * Both decrypt and encrypt jobs produce a directory result, which is served as
 * a zip archive. The Content-Disposition filename is derived from SFO
 * metadata: for decrypt jobs the SFO is read directly from the result
 * directory; for encrypt jobs it is read from the sibling input/ directory
 * (the output directory contains only the encrypted artefacts and has no SFO).
 * Falls back to "save.zip" when no metadata is available.
 */
void SaveDataController::Download(const drogon::HttpRequestPtr &p_Req, std::function<void(const drogon::HttpResponsePtr &)> &&p_Callback, const std::string &p_JobId) {
  drogon::HttpResponsePtr s_AuthResp;
  if (!CheckAuth(p_Req, s_AuthResp)) {
    p_Callback(s_AuthResp);
    return;
  }

  if (!ValidateHexString(p_JobId, 16)) {
    drogon::HttpResponsePtr s_Resp{drogon::HttpResponse::newHttpJsonResponse(MakeError("Invalid job ID"))};
    s_Resp->setStatusCode(drogon::k400BadRequest);
    p_Callback(s_Resp);
    return;
  }

  std::shared_ptr<api::JobState> s_Job{GetJob(p_JobId)};
  if (!s_Job) {
    drogon::HttpResponsePtr s_Resp{drogon::HttpResponse::newHttpJsonResponse(MakeError("Job not found"))};
    s_Resp->setStatusCode(drogon::k404NotFound);
    p_Callback(s_Resp);
    return;
  }

  std::string s_ResultPath;
  {
    std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
    if (s_Job->status != "complete") {
      drogon::HttpResponsePtr s_Resp{drogon::HttpResponse::newHttpJsonResponse(MakeError("Job not complete"))};
      s_Resp->setStatusCode(drogon::k400BadRequest);
      p_Callback(s_Resp);
      return;
    }
    s_ResultPath = s_Job->result_path;
  }

  // Directory result -> serve the companion zip.
  if (std::filesystem::is_directory(s_ResultPath)) {
    std::string s_ZipPath{s_ResultPath + ".zip"};
    if (!std::filesystem::exists(s_ZipPath)) {
      drogon::HttpResponsePtr s_Resp{drogon::HttpResponse::newHttpJsonResponse(MakeError("Result zip not found"))};
      s_Resp->setStatusCode(drogon::k500InternalServerError);
      p_Callback(s_Resp);
      return;
    }
    drogon::HttpResponsePtr s_Resp{drogon::HttpResponse::newFileResponse(s_ZipPath, "", drogon::CT_CUSTOM, "application/zip")};

    // Derive a descriptive filename from SFO metadata.
    // For encrypt jobs the SFO lives in the sibling input/ directory, not in
    // the output directory that result_path points to.
    std::string s_SfoSearchPath{s_ResultPath};
    if (s_Job->job_type == "encrypt") {
      s_SfoSearchPath = std::filesystem::path(s_ResultPath).parent_path() / "input";
    }
    const std::string s_Fallback{(s_Job->job_type == "encrypt") ? "encrypted_save" : "decrypted_save"};
    std::string s_Basename{GetBaseFilenameFromDir(s_SfoSearchPath, s_Fallback)};
    std::string s_Filename{s_Basename + ".zip"};
    s_Resp->addHeader("Content-Disposition", "attachment; filename=\"" + s_Filename + "\"");
    p_Callback(s_Resp);
  } else {
    // Single-file result (encrypt).
    if (!std::filesystem::exists(s_ResultPath)) {
      drogon::HttpResponsePtr s_Resp{drogon::HttpResponse::newHttpJsonResponse(MakeError("Result file not found"))};
      s_Resp->setStatusCode(drogon::k500InternalServerError);
      p_Callback(s_Resp);
      return;
    }
    drogon::HttpResponsePtr s_Resp{drogon::HttpResponse::newFileResponse(s_ResultPath, "", drogon::CT_CUSTOM, "application/octet-stream")};
    s_Resp->addHeader("Content-Disposition", "attachment; filename=\"encrypted_save.bin\"");
    p_Callback(s_Resp);
  }
}

// ============================================================================
// GET /api/download-file/{jobId}?file=<filename>
// ============================================================================

/*
 * @brief Downloads a single file from a completed decrypt job.
 *
 * The `file` query parameter specifies the relative path within the extracted
 * directory. Path-traversal protection is layered:
 *   1. IsPathSafe() rejects absolute paths, backslashes, NULL bytes, and any
 *      `..` component (via the slash-sandwich check).
 *   2. The full path is canonicalised and verified to be a descendant of the
 *      job's result directory (second safety net).
 */
void SaveDataController::DownloadFile(const drogon::HttpRequestPtr &p_Req, std::function<void(const drogon::HttpResponsePtr &)> &&p_Callback, const std::string &p_JobId) {
  drogon::HttpResponsePtr s_AuthResp;
  if (!CheckAuth(p_Req, s_AuthResp)) {
    p_Callback(s_AuthResp);
    return;
  }

  if (!ValidateHexString(p_JobId, 16)) {
    drogon::HttpResponsePtr s_Resp{drogon::HttpResponse::newHttpJsonResponse(MakeError("Invalid job ID"))};
    s_Resp->setStatusCode(drogon::k400BadRequest);
    p_Callback(s_Resp);
    return;
  }

  // Get filename from query parameter (Drogon auto-decodes query params).
  std::string s_Filename{p_Req->getParameter("file")};
  if (s_Filename.empty()) {
    drogon::HttpResponsePtr s_Resp{drogon::HttpResponse::newHttpJsonResponse(MakeError("Missing 'file' query parameter"))};
    s_Resp->setStatusCode(drogon::k400BadRequest);
    p_Callback(s_Resp);
    return;
  }

  // IsPathSafe() rejects absolute paths, backslashes, embedded NULL bytes, and
  // any ".." component. The canonical-path check below is a second safety net
  // in case a future path-construction change introduces a new gap.
  if (!IsPathSafe(s_Filename)) {
    drogon::HttpResponsePtr s_Resp{drogon::HttpResponse::newHttpJsonResponse(MakeError("Invalid filename"))};
    s_Resp->setStatusCode(drogon::k400BadRequest);
    p_Callback(s_Resp);
    return;
  }

  std::shared_ptr<api::JobState> s_Job{GetJob(p_JobId)};
  if (!s_Job) {
    drogon::HttpResponsePtr s_Resp{drogon::HttpResponse::newHttpJsonResponse(MakeError("Job not found"))};
    s_Resp->setStatusCode(drogon::k404NotFound);
    p_Callback(s_Resp);
    return;
  }

  std::string s_ResultPath;
  {
    std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
    if (s_Job->status != "complete") {
      drogon::HttpResponsePtr s_Resp{drogon::HttpResponse::newHttpJsonResponse(MakeError("Job not complete"))};
      s_Resp->setStatusCode(drogon::k400BadRequest);
      p_Callback(s_Resp);
      return;
    }
    s_ResultPath = s_Job->result_path;
  }

  // Canonicalise and verify containment - the resolved path must start with
  // the result directory's canonical path.
  std::string s_FilePath{s_ResultPath + "/" + s_Filename};
  {
    std::error_code s_Ec1;
    std::error_code s_Ec2;
    std::filesystem::path s_Canonical{std::filesystem::canonical(s_FilePath, s_Ec1)};
    std::filesystem::path s_BaseCanonical{std::filesystem::canonical(s_ResultPath, s_Ec2)};
    if (s_Ec1 || s_Ec2 || s_Canonical.string().find(s_BaseCanonical.string()) != 0) {
      drogon::HttpResponsePtr s_Resp{drogon::HttpResponse::newHttpJsonResponse(MakeError("Invalid filename"))};
      s_Resp->setStatusCode(drogon::k400BadRequest);
      p_Callback(s_Resp);
      return;
    }
  }
  if (!std::filesystem::exists(s_FilePath) || !std::filesystem::is_regular_file(s_FilePath)) {
    drogon::HttpResponsePtr s_Resp{drogon::HttpResponse::newHttpJsonResponse(MakeError("File not found: " + s_Filename))};
    s_Resp->setStatusCode(drogon::k404NotFound);
    p_Callback(s_Resp);
    return;
  }

  drogon::HttpResponsePtr s_Resp{drogon::HttpResponse::newFileResponse(s_FilePath, "", drogon::CT_CUSTOM, "application/octet-stream")};
  std::string s_SafeName{SanitizeFilenameForHeader(s_Filename)};
  s_Resp->addHeader("Content-Disposition", "attachment; filename=\"" + s_SafeName + "\"");
  p_Callback(s_Resp);
}

// ============================================================================
// GET /api/auth
// ============================================================================

/*
 * @brief Validates the API key and returns 200 OK on success.
 *
 * Authentication is handled by the global pre-routing advice in `main.cc`
 * (which returns 401 before the request reaches this handler when the key is
 * wrong or missing). This handler therefore only runs when auth passes.
 *
 * Used by `auth.html` to confirm a key is valid before redirecting the user to
 * the main tool.
 */
void SaveDataController::Auth(const drogon::HttpRequestPtr &p_Req, std::function<void(const drogon::HttpResponsePtr &)> &&p_Callback) {
  (void)p_Req;
  Json::Value s_Json;
  s_Json["status"] = "ok";

  p_Callback(drogon::HttpResponse::newHttpJsonResponse(s_Json));
}

// ============================================================================
// GET /api/health
// ============================================================================

/*
 * @brief Returns a JSON health-check response with job counts.
 *
 * This endpoint is intentionally public (no auth required) so that load
 * balancers and monitoring tools can probe liveness without an API key.
 */
void SaveDataController::Health(const drogon::HttpRequestPtr &p_Req, std::function<void(const drogon::HttpResponsePtr &)> &&p_Callback) {
  (void)p_Req;
  Json::Value s_Json;
  s_Json["status"] = "ok";

  p_Callback(drogon::HttpResponse::newHttpJsonResponse(s_Json));
}

// ============================================================================
// GET /api/status
// ============================================================================

/*
 * @brief Returns a JSON snapshot of server configuration and runtime statistics.
 *
 * This endpoint is intentionally public (no auth required) so status pages and
 * monitoring dashboards can poll it without needing a key.
 *
 * Fields returned:
 *   - version          - application version string (`APP_VERSION` compile define).
 *   - build_date       - compile-time date string (`__DATE__`).
 *   - uptime_seconds   - seconds since the controller was constructed.
 *   - threads          - number of Drogon I/O threads.
 *   - total_jobs       - total jobs in the job map (all states).
 *   - running_jobs     - jobs currently in the "running" state.
 *   - available_jobs   - remaining job slots (max_concurrent_jobs - running_jobs).
 *   - completed_jobs   - jobs currently in the "complete" state.
 *   - failed_jobs      - jobs currently in the "error" state.
 *   - sd_key_slots     - number of SAVE_DATA -> CONTENT_KEY entries in the key store.
 *   - sealed_key_slots - number of SEALED_KEY -> KEY_ENC_KEY entries in the key store.
 *   - max_upload_mb    - maximum upload body size allowed by the server.
 *   - job_ttl_minutes  - minutes before completed jobs are purged.
 */
void SaveDataController::Status(const drogon::HttpRequestPtr &p_Req, std::function<void(const drogon::HttpResponsePtr &)> &&p_Callback) {
  (void)p_Req;

  const std::chrono::steady_clock::time_point s_Now{std::chrono::steady_clock::now()};
  const int64_t s_UptimeSeconds{std::chrono::duration_cast<std::chrono::seconds>(s_Now - m_StartTime).count()};

  Json::Value s_Json;
  s_Json["version"] = APP_VERSION;
  s_Json["build_date"] = __DATE__;
  s_Json["uptime_seconds"] = static_cast<Json::Int64>(s_UptimeSeconds);
  s_Json["threads"] = static_cast<Json::UInt64>(drogon::app().getThreadNum());
  s_Json["max_upload_mb"] = FLAGS_max_upload_mb;
  s_Json["job_ttl_minutes"] = FLAGS_job_ttl_minutes;

  {
    std::lock_guard<std::mutex> s_Lock(m_JobsMtx);
    const size_t s_Running{RunningJobCount()};
    const int64_t s_Available{static_cast<int64_t>(FLAGS_max_concurrent_jobs) - static_cast<int64_t>(s_Running)};
    s_Json["total_jobs"] = static_cast<Json::UInt64>(m_Jobs.size());
    s_Json["running_jobs"] = static_cast<Json::UInt64>(s_Running);
    s_Json["available_jobs"] = static_cast<Json::UInt64>(s_Available > 0 ? static_cast<uint64_t>(s_Available) : 0);
    s_Json["completed_jobs"] = static_cast<Json::UInt64>(CompletedJobCount());
    s_Json["failed_jobs"] = static_cast<Json::UInt64>(FailedJobCount());
  }

  {
    const std::vector<uint32_t> s_SdVersions{key_store::GetKeyVersionsAt("SAVE_DATA", "CONTENT_KEY")};
    Json::Value s_SdArr{Json::arrayValue};
    for (const uint32_t s_Ver : s_SdVersions) {
      s_SdArr.append(static_cast<Json::UInt>(s_Ver));
    }
    s_Json["sd_key_versions"] = s_SdArr;
    s_Json["sd_key_slots"] = static_cast<Json::UInt64>(s_SdVersions.size());
  }
  {
    const std::vector<uint32_t> s_SkVersions{key_store::GetKeyVersionsAt("SEALED_KEY", "KEY_ENC_KEY")};
    Json::Value s_SkArr{Json::arrayValue};
    for (const uint32_t s_Ver : s_SkVersions) {
      s_SkArr.append(static_cast<Json::UInt>(s_Ver));
    }
    s_Json["sealed_key_versions"] = s_SkArr;
    s_Json["sealed_key_slots"] = static_cast<Json::UInt64>(s_SkVersions.size());
  }

  p_Callback(drogon::HttpResponse::newHttpJsonResponse(s_Json));
}

} // namespace api
