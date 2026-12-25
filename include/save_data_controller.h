/*
 * File: save_data_controller.h
 *
 * Summary:
 *     Drogon HTTP controller for the save-data web API.
 *
 * Description:
 *     Defines REST endpoints, job-tracking structures, and the controller
 *     class that ties together the save-data library and the web front-end.
 *     Manages the full lifecycle of a save-data job: receiving uploads,
 *     dispatching background workers, tracking progress, and serving results
 *     for download.
 *
 * Responsibilities:
 *     - Job state tracking (LogEntry, JobState)
 *     - Temp-path helper functions
 *     - HTTP endpoint handlers (decrypt, encrypt,
 *       job status, download, auth, health, status)
 *     - Job lifecycle management and cleanup
 *
 * Notes:
 *     Asynchronous job model using std::thread. Jobs are tracked in an
 *     unordered_map protected by a mutex. Log entries are capped at
 *     c_MaxLogEntries_. Temp-path helpers are inlined for test access.
 */

#ifndef SAVE_DATA_CONTROLLER_H_
#define SAVE_DATA_CONTROLLER_H_

#include <atomic>        // std::atomic
#include <chrono>        // std::chrono::steady_clock::now, std::chrono::steady_clock::time_point
#include <cstddef>       // size_t
#include <functional>    // std::function
#include <memory>        // std::shared_ptr
#include <mutex>         // std::mutex
#include <string>        // std::string
#include <thread>        // std::thread
#include <unordered_map> // std::unordered_map
#include <vector>        // std::vector

#include <drogon/HttpController.h> // ADD_METHOD_TO, drogon::HttpController, METHOD_LIST_BEGIN, METHOD_LIST_END
#include <drogon/HttpRequest.h>    // drogon::HttpRequestPtr
#include <drogon/HttpResponse.h>   // drogon::HttpResponsePtr
#include <drogon/HttpTypes.h>      // drogon::Get, drogon::Post
#include <jsoncpp/json/json.h>     // Json::Value

namespace api {

// ============================================================================
// Constants
// ============================================================================

/*
 * @brief Maximum number of log entries retained per job.
 *
 * Without this cap the `logs` vector can grow unboundedly if a client
 * repeatedly polls the status endpoint or if a worker loops on an error.
 * Oldest entries are trimmed once the limit is exceeded.
 */
inline constexpr size_t c_MaxLogEntries_{1024};

/*
 * @brief Prefix for temporary directories created under `/tmp`.
 *
 * @todo Replace `"todo_name"` with the application name or a pattern that
 *       includes the process ID for multi-instance safety.
 */
inline constexpr const char c_TempPrefix_[] = "todo_name";

// ============================================================================
// Job tracking
// ============================================================================

/*
 * @brief A single log message attached to a job.
 *
 * Log entries accumulate in `JobState::logs` as the background worker
 * progresses. The front-end polls `/api/job/{id}` and receives any log entries
 * that have not yet been sent (cursor-based incremental delivery).
 */
struct LogEntry {
  std::string message; /**< Human-readable log text. */
  std::string level;   /**< Severity: "info", "warning", "error", or "success". */
};

/*
 * @brief Mutable state for a single background decrypt / encrypt job.
 *
 * Created when a request arrives at `/api/decrypt` (or `/encrypt`), updated by
 * the background worker thread, and read by the status / download endpoints.
 * All access from request threads must go through the controller's
 * `m_JobsMtx`.
 *
 * Lifecycle: `"running"` -> `"complete"` | `"error"`.
 *
 * The `cancel_requested` flag is set by `cleanupExpiredJobs()` when a job
 * exceeds its time-to-live. Workers should poll this flag periodically and
 * abort gracefully.
 */
struct JobState {
  std::string status;         /**< Job phase: "running", "complete", or "error". */
  int progress{0};            /**< Completion percentage (0-100). */
  std::string error;          /**< Error message (non-empty only when status == "error"). */
  std::vector<LogEntry> logs; /**< Accumulated log entries. */
  std::string result_path;    /**< Filesystem path to the job's output (file or directory). */
  std::string job_type;       /**< Job kind: "decrypt" or "encrypt". */

  /*
   * @brief Describes one file extracted during decryption.
   *
   * Populated by the decrypt worker so the front-end can display a file
   * listing without reading the result directory.
   */
  struct FileEntry {
    std::string name; /**< Relative filename inside the extracted directory. */
    size_t size;      /**< File size in bytes. */
  };
  std::vector<FileEntry> files; /**< List of extracted files (decrypt results only). */

  /** @name Metadata extracted from the save's SFO (cached after decryption). */
  /** @{ */
  std::string account_id; /**< Account ID from the directory structure (hex string). */
  std::string title_id;   /**< Title ID (e.g. "CUSA00001"). */
  std::string game_title; /**< Human-readable game title from param.sfo. */
  /** @} */

  size_t logs_cursor{0}; /**< Internal: index of the next unsent log entry. */

  /** @name Lifecycle tracking. */
  /** @{ */
  std::atomic<bool> cancel_requested{false};                                          /**< Set by cleanup when the job exceeds TTL. */
  std::chrono::steady_clock::time_point created_at{std::chrono::steady_clock::now()}; /**< Job creation time. */
  std::chrono::steady_clock::time_point completed_at{};                               /**< Set when status changes to complete / error. */
  /** @} */
};

// ============================================================================
// Temp-path helpers (inlined for test access without linker dependency)
// ============================================================================

/*
 * @brief Returns the directory used for in-flight multipart uploads.
 *
 * @return `"/tmp/<prefix>_uploads"`.
 */
inline std::string TempUploadDir() {
  return std::string("/tmp/") + c_TempPrefix_ + "_uploads";
}

/*
 * @brief Returns the common prefix for per-job temporary directories.
 *
 * @return `"/tmp/<prefix>_job_"`.
 */
inline std::string TempJobDirPrefix() {
  return std::string("/tmp/") + c_TempPrefix_ + "_job_";
}

/*
 * @brief Returns the temporary directory for a specific job.
 *
 * @param jobId  UUID-like job identifier.
 * @return `"/tmp/<prefix>_job_<jobId>"`.
 */
inline std::string TempJobDir(const std::string &jobId) {
  return TempJobDirPrefix() + jobId;
}

// ============================================================================
// Controller
// ============================================================================

/*
 * @brief Drogon HTTP controller exposing the
 *        save-data REST API.
 *
 * Endpoints:
 *   - POST /api/decrypt
 *       Upload save + sealed key -> start
 *       decrypt job.
 *   - POST /api/encrypt
 *       Upload modified files -> start
 *       encrypt job.
 *   - GET  /api/job/{id}
 *       Poll job progress and logs.
 *   - GET  /api/download/{id}
 *       Download the result as a ZIP.
 *   - GET  /api/download-file/{id}
 *       Download a single file from the result.
 *   - GET  /api/auth
 *       Validate the API key.
 *   - GET  /api/health
 *       Health check, always returns 200
 *       (public - no auth required).
 *   - GET  /api/status
 *       Server config and runtime statistics
 *       (public - no auth required).
 *
 * The controller owns the job map, the worker-thread list, and a shutdown
 * flag. On destruction it signals all workers to stop and joins them.
 */
class SaveDataController : public drogon::HttpController<SaveDataController> {
public:
  // Tests use friendship to call private helpers directly.
  friend class SaveDataControllerTest;

  METHOD_LIST_BEGIN
  ADD_METHOD_TO(SaveDataController::Decrypt, "/api/decrypt", drogon::Post);
  ADD_METHOD_TO(SaveDataController::Encrypt, "/api/encrypt", drogon::Post);
  ADD_METHOD_TO(SaveDataController::Job, "/api/job/{1}", drogon::Get);
  ADD_METHOD_TO(SaveDataController::Download, "/api/download/{1}", drogon::Get);
  ADD_METHOD_TO(SaveDataController::DownloadFile, "/api/download-file/{1}", drogon::Get);
  ADD_METHOD_TO(SaveDataController::Auth, "/api/auth", drogon::Get);
  ADD_METHOD_TO(SaveDataController::Health, "/api/health", drogon::Get);
  ADD_METHOD_TO(SaveDataController::Status, "/api/status", drogon::Get);
  METHOD_LIST_END

  SaveDataController();
  ~SaveDataController();

  // --- Public endpoint handlers ---------------------------------------------

  /** @brief Handles `POST /api/decrypt` - starts a background decryption job. */
  void Decrypt(const drogon::HttpRequestPtr &p_Req, std::function<void(const drogon::HttpResponsePtr &)> &&p_Callback);

  /** @brief Handles `POST /api/encrypt` - starts a background encryption job. */
  void Encrypt(const drogon::HttpRequestPtr &p_Req, std::function<void(const drogon::HttpResponsePtr &)> &&p_Callback);

  /** @brief Handles `GET /api/job/{id}` - returns job progress and incremental logs. */
  void Job(const drogon::HttpRequestPtr &p_Req, std::function<void(const drogon::HttpResponsePtr &)> &&p_Callback, const std::string &p_JobId);

  /** @brief Handles `GET /api/download/{id}` - serves the result as a ZIP archive. */
  void Download(const drogon::HttpRequestPtr &p_Req, std::function<void(const drogon::HttpResponsePtr &)> &&p_Callback, const std::string &p_JobId);

  /** @brief Handles `GET /api/download-file/{id}` - serves a single file from the result. */
  void DownloadFile(const drogon::HttpRequestPtr &p_Req, std::function<void(const drogon::HttpResponsePtr &)> &&p_Callback, const std::string &p_JobId);

  /** @brief Handles `GET /api/auth` - validates the API key; returns 200 OK or 401 Unauthorized. */
  void Auth(const drogon::HttpRequestPtr &p_Req, std::function<void(const drogon::HttpResponsePtr &)> &&p_Callback);

  /** @brief Handles `GET /api/health` - public health probe, always returns 200 OK (no auth required). */
  void Health(const drogon::HttpRequestPtr &p_Req, std::function<void(const drogon::HttpResponsePtr &)> &&p_Callback);

  /** @brief Handles `GET /api/status` - public server statistics (no auth required). */
  void Status(const drogon::HttpRequestPtr &p_Req, std::function<void(const drogon::HttpResponsePtr &)> &&p_Callback);

private:
  // --- Static utility helpers -----------------------------------------------

  /** @brief Generates a UUID-like job identifier (128-bit random hex). */
  static std::string GenerateJobId();

  /** @brief Inserts a new job into the job map under a freshly generated ID. */
  std::string ReserveJobId(const std::shared_ptr<JobState> &p_Job);

  /** @brief Converts a byte vector to a lowercase hex string. */
  static std::string BytesToHex(const std::vector<unsigned char> &p_Data);

  /** @brief Converts a hex string to a byte vector. */
  static std::vector<unsigned char> HexToBytes(const std::string &p_Hex);

  /** @brief Builds a JSON error response body: `{ "error": msg }`. */
  static Json::Value MakeError(const std::string &p_Msg);

  /** @brief Validates that a string is a hex-encoded value of a given length. */
  static bool ValidateHexString(const std::string &p_Hex, size_t p_Len);

  /*
   * @brief Strips or replaces characters that are unsafe in a
   *        `Content-Disposition` filename header field.
   */
  static std::string SanitizeFilenameForHeader(const std::string &p_Filename);

  // --- SFO metadata extraction helpers (work on the unpacked directory) -----

  /** @brief Reads the account-ID hex string from the extracted directory layout. */
  static std::string GetAccountIdHexFromDir(const std::string &p_BasePath);

  /** @brief Checks the `X-API-Key` header against the configured key. */
  static bool CheckAuth(const drogon::HttpRequestPtr &p_Req, drogon::HttpResponsePtr &p_Resp);

  /** @brief Returns true if Drogon has already parsed the multipart body for the current request cycle. */
  static bool MultipartParseOccurred();

  /** @brief Resets the multipart-parsed flag for the current request cycle. */
  static void MultipartParseReset();

  /** @brief Extracts the title ID (e.g. "CUSA00001") from the directory layout. */
  static std::string GetTitleIdFromDir(const std::string &p_BasePath);

  /** @brief Extracts the save-data directory name from the directory layout. */
  static std::string GetSaveDataDirNameFromDir(const std::string &p_BasePath);

  /** @brief Returns the innermost directory name (i.e. the save-data folder name). */
  static std::string GetBaseFilenameFromDir(const std::string &p_BasePath, const std::string &p_Fallback = "save");

  /** @brief Reads the game title string from `param.sfo` inside the extracted save. */
  static std::string GetGameTitleFromDir(const std::string &p_BasePath);

  /*
   * @brief Appends a log entry to the specified job.
   *
   * Thread-safe: acquires `m_JobsMtx` internally.
   */
  void AddLog(const std::string &p_JobId, const std::string &p_Message, const std::string &p_Level = "info");

  /** @brief Looks up a job by ID (returns nullptr if not found). */
  std::shared_ptr<JobState> GetJob(const std::string &p_JobId);

  // --- Job lifecycle management ---------------------------------------------

  /*
   * @brief Removes completed / errored jobs that have exceeded their TTL and
   *        signals any still-running jobs that are past the grace period.
   */
  void CleanupExpiredJobs();

  /*
   * @brief Returns the number of jobs currently in "running" state.
   *
   * @pre `m_JobsMtx` must be held by the caller.
   */
  size_t RunningJobCount() const;

  /*
   * @brief Returns the number of jobs in the "complete" state.
   *
   * @pre `m_JobsMtx` must be held by the caller.
   */
  size_t CompletedJobCount() const;

  /*
   * @brief Returns the number of jobs in the "error" state.
   *
   * @pre `m_JobsMtx` must be held by the caller.
   */
  size_t FailedJobCount() const;

  // --- Instance state -------------------------------------------------------

  std::mutex m_JobsMtx;                                              /**< Protects `m_Jobs`. */
  std::unordered_map<std::string, std::shared_ptr<JobState>> m_Jobs; /**< Active and recently completed jobs. */

  /*
   * @brief Worker threads spawned by decrypt() / encrypt().
   *
   * Kept alive so the destructor can join them during shutdown. A separate
   * mutex is used because new threads are added on request-handler threads
   * while the destructor may be running concurrently.
   */
  std::mutex m_ThreadsMtx;
  std::vector<std::thread> m_WorkerThreads;

  /*
   * @brief Shutdown flag - set by the destructor before joining workers.
   *
   * Workers poll this flag and abort early when it is true so that the server
   * shuts down promptly.
   */
  std::atomic<bool> m_ShutdownRequested{false};

  /** @brief Monotonic clock point captured at controller construction - used to compute uptime. */
  std::chrono::steady_clock::time_point m_StartTime{std::chrono::steady_clock::now()};

  /** @brief Appends a worker thread to `m_WorkerThreads` (thread-safe). */
  void AddWorkerThread(std::thread &&p_Thread);
};

} // namespace api

#endif // SAVE_DATA_CONTROLLER_H_
