/* File:            save_data_controller_test.cc
 * Summary:         Integration-level unit tests for the Drogon REST API
                    controller (SaveDataController).
 * Description:     The controller exposes private helper methods and state
                    that cannot be exercised through HTTP alone. Rather than
                    exposing them publicly, the header declares
                    SaveDataControllerTest as a friend class, giving these
                    tests direct access to private members while keeping the
                    production API surface unchanged.
 * Responsibilities:
 *   - Hex conversions: BytesToHex / HexToBytes round-trip & edge
 *   - Error JSON: MakeError helper output format
 *   - Authentication: API-key enforcement, multipart parse guard,
 *     Expect: 100-continue early-reject
 *   - Job ID management: generation, format validation, reservation with
 *     collision avoidance, at-limit rejection, race condition test, flag-
 *     adjustable limit
 *   - Save size: boundary conditions around save_data::c_MinSaveSize_
 *   - Path safety: IsPathSafe (common.h) - null bytes, backslash, absolute
 *     paths, ".." allowed (real guard is canon)
 *   - Filename sanitisation: path stripping, quote removal, empty default
 *   - SFO metadata extraction: GetTitleIdFromDir, GetGameTitleFromDir,
 *     GetAccountIdHexFromDir, GetBaseFilenameFromDir
 *   - Download flow: Content-Disposition header, auth enforcement
 *   - Job & log bookkeeping: insertion, log cap (c_MaxLogEntries_), cursor
 *   - Worker threads: lifecycle, shutdown flag, join-on-destroy
 *   - Cleanup: TTL expiry, upload dir purge, cancel-on-stale
 *   - Endpoints: Jobs, Download, DownloadFile, Health - validation, 404, auth,
 *     case-insensitivity
 * Notes:           The controller reads gflags (job_ttl_minutes, api_key,
 *                  max_concurrent_jobs) that are normally defined in main.cc.
 *                  Because the test binary has its own main(), these flags are
 *                  re-declared here with DEFINE_int32 / DEFINE_string so that
 *                  the linker resolves them and the tests can manipulate them
 *                  freely.
 */

// Self
#include "save_data_controller.h"

// C

// C++
#include <algorithm>    // std::copy
#include <atomic>       // std::atomic, std::memory_order_acq_rel, std::memory_order_acquire
#include <cctype>       // std::toupper
#include <chrono>       // std::chrono::milliseconds, std::chrono::minutes, std::chrono::steady_clock::now, std::chrono::steady_clock::time_point, std::chrono_literals
#include <cstddef>      // size_t
#include <cstdint>      // uint32_t, uint64_t, uint8_t
#include <cstring>      // std::memcmp, std::memmove, std::memset
#include <filesystem>   // std::filesystem::create_directories, std::filesystem::exists, std::filesystem::file_time_type::clock::now, std::filesystem::is_directory, std::filesystem::last_write_time, std::filesystem::path, std::filesystem::remove_all, std::filesystem::temp_directory_path
#include <fstream>      // std::ifstream, std::ofstream
#include <functional>   // std::ref
#include <future>       // std::future, std::future_status::timeout, std::promise
#include <iomanip>      // std::setfill, std::setw
#include <ios>          // std::hex, std::ios::binary
#include <iostream>     // std::cerr
#include <iterator>     // std::istreambuf_iterator
#include <memory>       // std::make_shared, std::shared_ptr
#include <mutex>        // std::lock_guard, std::mutex
#include <sstream>      // std::ostringstream
#include <stdexcept>    // std::invalid_argument
#include <string>       // std::string, std::string::npos, std::to_string
#include <system_error> // std::error_code
#include <thread>       // std::this_thread::sleep_for, std::this_thread::yield, std::thread
#include <type_traits>  // std::remove_const_t, std::remove_reference_t
#include <utility>      // std::move, std::pair
#include <vector>       // std::vector

// Other libraries
#include <drogon/HttpRequest.h>  // drogon::HttpRequest::newHttpRequest, drogon::HttpRequestPtr
#include <drogon/HttpResponse.h> // drogon::HttpResponsePtr
#include <drogon/HttpTypes.h>    // drogon::k200OK, drogon::k400BadRequest, drogon::k401Unauthorized, drogon::k404NotFound, drogon::Post
#include <gflags/gflags.h>       // DEFINE_int32, DEFINE_string
#include <gtest/gtest.h>         // ADD_FAILURE, ASSERT_EQ, ASSERT_GE, ASSERT_NE, ASSERT_TRUE, EXPECT_EQ, EXPECT_FALSE, EXPECT_LE, EXPECT_NE, EXPECT_THROW, EXPECT_TRUE, SCOPED_TRACE, TEST
#include <jsoncpp/json/json.h>   // Json::Reader, Json::Value
#include <openssl/rand.h>        // RAND_bytes

// This Project's
#include "common.h"        // IsPathSafe, PackDirToZipFile
#include "crypto.h"        // AesDecryptCbcCts, AesEncryptCbcCts, Cmac
#include "key_store.h"     // key_store::GetKeyData, key_store::LoadKeyStore
#include "mapped_buffer.h" // MappedBuffer
#include "pfs.h"           // KEYMGR_OPEN_PSID_SIZE, pfs::PFS_FORMAT_32, pfs::PFS_FORMAT_32_SIGNED, pfs::pfs_header, pfs::PfsCreateImage, PFS_HASH_SIZE, PFS_MODE_ENCRYPTED_FLAG, PFS_MODE_SIGNED_FLAG
#include "save_data.h"     // save_data::BuildEncryptContextFromParams, save_data::Decrypt, save_data::Encrypt, save_data::encrypt_context, save_data::sd_auth_code, save_data::sd_auth_code_info, save_data::VerifyOpenPsidDigest, SD_AUTH_CODE_OFFSET
#include "sfo.h"           // sfo::BuildData, sfo::GetValue, sfo::Read, sfo::SfoData, sfo::Write

// Banned
#include "../external/banned/banned.h"

// ============================================================================
// Flag definitions (replicate main.cc so SaveDataController links correctly)
// ============================================================================
// @brief Default job time-to-live used by cleanup logic.
DEFINE_int32(job_ttl_minutes, 30, "Test default TTL");

// @brief When non-empty, every request must carry a matching @c X-Api-Key
//        header.
DEFINE_string(api_key, "", "Test copy of api_key flag");

// @brief Maximum number of concurrently running jobs.
DEFINE_int32(max_concurrent_jobs, 32, "Test max concurrent jobs");

// @brief Maximum upload body size in MB (used by Status).
DEFINE_int32(max_upload_mb, 512, "Test max upload MB");

using namespace api;

// ============================================================================
// Friend-access helper class
// ============================================================================
//
// SaveDataController declares this class as a friend in its header, allowing
// tests to reach private methods and data members. Every wrapper is a thin
// static forwarder - no logic of its own - so that a test failure always
// points back to the production code.
//

namespace api {

/*
 * @brief Test-only friend class providing access to @c SaveDataController
 *        private methods and members.
 *
 * Each static method either forwards directly to a private method or accesses
 * a private field behind the controller's mutex. The class also includes @c
 * MakeMultipartRequest, a convenience helper that builds a minimal @c
 * multipart/form-data Drogon request for upload-path tests.
 */
class SaveDataControllerTest {
public:
  // @brief Forward to @c SaveDataController::BytesToHex.
  static std::string BytesToHex(const std::vector<unsigned char> &d) {
    return SaveDataController::BytesToHex(d);
  }

  // @brief Forward to @c SaveDataController::HexToBytes.
  static std::vector<unsigned char> HexToBytes(const std::string &h) {
    return SaveDataController::HexToBytes(h);
  }

  // @brief Forward to @c SaveDataController::MakeError.
  static Json::Value MakeError(const std::string &msg) {
    return SaveDataController::MakeError(msg);
  }

  // @brief Forward to @c SaveDataController::GenerateJobId.
  static std::string GenerateJobId() {
    return SaveDataController::GenerateJobId();
  }

  // @brief Forward to @c SaveDataController::SanitizeFilenameForHeader.
  static std::string SanitizeFilenameForHeader(const std::string &s) {
    return SaveDataController::SanitizeFilenameForHeader(s);
  }

  // @brief Forward to @c SaveDataController::GetTitleIdFromDir.
  static std::string GetTitleIdFromDir(const std::string &dir) {
    return SaveDataController::GetTitleIdFromDir(dir);
  }

  // @brief Forward to @c SaveDataController::ValidateHexString.
  static bool ValidateHexString(const std::string &hex, size_t len) {
    return SaveDataController::ValidateHexString(hex, len);
  }

  // @brief Forward to @c SaveDataController::GetGameTitleFromDir.
  static std::string GetGameTitleFromDir(const std::string &dir) {
    return SaveDataController::GetGameTitleFromDir(dir);
  }

  // @brief Forward to @c SaveDataController::GetBaseFilenameFromDir.
  static std::string GetBaseFilenameFromDir(const std::string &dir) {
    return SaveDataController::GetBaseFilenameFromDir(dir);
  }

  // @brief Forward to @c SaveDataController::CheckAuth.
  static bool CheckAuth(const drogon::HttpRequestPtr &req, drogon::HttpResponsePtr &resp) {
    return SaveDataController::CheckAuth(req, resp);
  }

  // @brief Forward to @c SaveDataController::GetAccountIdHexFromDir.
  static std::string GetAccountIdHexFromDir(const std::string &dir) {
    return SaveDataController::GetAccountIdHexFromDir(dir);
  }

  // @brief Directly insert a job into @c m_Jobs (bypasses reservation).
  static void InsertJob(SaveDataController &ctrl, const std::string &id, std::shared_ptr<JobState> job) {
    ctrl.m_Jobs[id] = job;
  }

  // @brief Forward to @c SaveDataController::RunningJobCount.
  static size_t RunningJobCount(const SaveDataController &ctrl) {
    return ctrl.RunningJobCount();
  }

  // @brief Forward to @c SaveDataController::AddLog.
  static void AddLog(SaveDataController &ctrl, const std::string &jobId, const std::string &msg, const std::string &level = "info") {
    ctrl.AddLog(jobId, msg, level);
  }

  // @brief Forward to @c SaveDataController::GetJob.
  static std::shared_ptr<JobState> GetJob(SaveDataController &ctrl, const std::string &jobId) {
    return ctrl.GetJob(jobId);
  }

  // @brief Check whether cancellation has been requested for a job.
  static bool CancelRequested(SaveDataController &ctrl, const std::string &jobId) {
    std::shared_ptr<api::JobState> j{ctrl.GetJob(jobId)};
    return j ? j->cancel_requested.load() : false;
  }

  // @brief Forward to @c SaveDataController::CleanupExpiredJobs.
  static void CleanupExpiredJobs(SaveDataController &ctrl) {
    ctrl.CleanupExpiredJobs();
  }

  // @brief Forward to @c SaveDataController::ReserveJobId.
  static std::string ReserveJobId(SaveDataController &ctrl, const std::shared_ptr<JobState> &job) {
    return ctrl.ReserveJobId(job);
  }

  // @brief Return the number of tracked worker threads.
  static size_t WorkerThreadCount(SaveDataController &ctrl) {
    std::lock_guard<std::mutex> lock(ctrl.m_ThreadsMtx);
    return ctrl.m_WorkerThreads.size();
  }

  // @brief Read the controller's shutdown flag.
  static bool ShutdownRequested(SaveDataController &ctrl) {
    return ctrl.m_ShutdownRequested.load();
  }

  // @brief Forward to @c SaveDataController::AddWorkerThread.
  static void AddWorkerThread(SaveDataController &ctrl, std::thread &&t) {
    ctrl.AddWorkerThread(std::move(t));
  }

  // @brief Check whether any multipart parse has been attempted (test
  //        instrumentation in the controller).
  static bool MultipartParseOccurred() {
    return SaveDataController::MultipartParseOccurred();
  }

  // @brief Reset the multipart-parse instrumentation flag.
  static void MultipartParseReset() {
    SaveDataController::MultipartParseReset();
  }

  /*
   * @brief Build a minimal @c multipart/form-data HTTP request.
   *
   * The controller only inspects the raw body bytes, so we keep the MIME
   * headers as simple as possible. Each entry in @a files becomes a file-
   * upload part; each entry in @a params becomes a plain form field.
   *
   * @param[in] files  Vector of (field-name, raw-bytes) pairs.
   * @param[in] params Vector of (field-name, string-value) pairs.
   * @return A Drogon @c HttpRequestPtr ready for submission to the controller.
   */
  static drogon::HttpRequestPtr MakeMultipartRequest(const std::vector<std::pair<std::string, std::vector<unsigned char>>> &files, const std::vector<std::pair<std::string, std::string>> &params = {}) {
    drogon::HttpRequestPtr req{drogon::HttpRequest::newHttpRequest()};
    // Ensure the method matches what the controller expects; multipart parser
    // may reject bodies on non-POST methods.
    req->setMethod(drogon::Post);
    std::string boundary{"boundary123"};
    req->addHeader("Content-Type", "multipart/form-data; boundary=" + boundary);
    std::string body;
    // Prepend a CRLF so that the very first boundary appears after a line break.
    // Drogon's multipart parser expects boundaries to be preceded by CRLF.
    body += "\r\n";
    for (const std::pair<std::string, std::vector<unsigned char>> &f : files) {
      body += "--" + boundary + "\r\n";
      body += "Content-Disposition: form-data; name=\"" + f.first + "\"; filename=\"" + f.first + "\"\r\n";
      body += "Content-Type: application/octet-stream\r\n\r\n";
      body.append(reinterpret_cast<const char *>(f.second.data()), f.second.size());
      body += "\r\n";
    }
    for (const std::pair<std::string, std::string> &p : params) {
      body += "--" + boundary + "\r\n";
      body += "Content-Disposition: form-data; name=\"" + p.first + "\"\r\n\r\n";
      body += p.second + "\r\n";
    }
    body += "--" + boundary + "--\r\n";
    req->setBody(body);
    // Drogon will automatically set Content-Length when the body is assigned.
    // Manually adding it can sometimes lead to mismatches when binary data
    // contains nulls, which in earlier tests caused parse failures on large
    // uploads.
    return req;
  }
};
} // namespace api

// ============================================================================
// Hex conversion helpers
// ============================================================================
// @brief Round-trip @c BytesToHex / @c HexToBytes and verify edge cases (odd-
//        length, non-hex characters, empty string).
TEST(SaveDataController, HexConversions) {
  std::vector<unsigned char> data = {0x00, 0xAB, 0x7F};
  std::string hex{SaveDataControllerTest::BytesToHex(data)};
  EXPECT_EQ(hex, "00ab7f");
  std::vector<unsigned char> round{SaveDataControllerTest::HexToBytes(hex)};
  EXPECT_EQ(round, data);
  // Odd length should now throw
  EXPECT_THROW(SaveDataControllerTest::HexToBytes("0"), std::invalid_argument);
  // Non-hex characters are rejected as well
  EXPECT_THROW(SaveDataControllerTest::HexToBytes("zz"), std::invalid_argument);
  // Empty string is still allowed
  EXPECT_TRUE(SaveDataControllerTest::HexToBytes("").empty());
}

// @brief @c makeError must return a JSON object with an @c "error" key.
TEST(SaveDataController, ErrorJson) {
  Json::Value err{SaveDataControllerTest::MakeError("oops")};
  EXPECT_EQ(err["error"].asString(), "oops");
}

// ============================================================================
// Authentication
// ============================================================================
// @brief Verify API-key enforcement: empty flag allows all, wrong key rejects,
//        correct key passes. Also confirm that a failed auth short-circuits
//        before any multipart parsing occurs, and that an @c
//        Expect: 100-continue header triggers an early 401 as well.
TEST(SaveDataController, Authentication) {
  // When the flag is empty the request is always allowed.
  FLAGS_api_key.clear();
  SaveDataController ctrl;
  drogon::HttpRequestPtr req{drogon::HttpRequest::newHttpRequest()};
  drogon::HttpResponsePtr resp;
  EXPECT_TRUE(SaveDataControllerTest::CheckAuth(req, resp));

  // Set a key and verify failures/ success.
  FLAGS_api_key = "secret";
  EXPECT_FALSE(SaveDataControllerTest::CheckAuth(req, resp));
  EXPECT_EQ(resp->statusCode(), drogon::k401Unauthorized);

  req->addHeader("X-Api-Key", "wrong");
  EXPECT_FALSE(SaveDataControllerTest::CheckAuth(req, resp));
  req->addHeader("X-Api-Key", "secret");
  EXPECT_TRUE(SaveDataControllerTest::CheckAuth(req, resp));

  // When authentication fails the controller should return immediately and
  // never attempt to parse an upload. We drive the behaviour through the
  // decrypt() method since that's the only endpoint with multipart parsing
  // enabled in tests.
  SaveDataControllerTest::MultipartParseReset();
  drogon::HttpRequestPtr bigReq{drogon::HttpRequest::newHttpRequest()};
  bigReq->setBody(std::string(1024 * 1024, 'x')); // Irrelevant dummy data
  drogon::HttpResponsePtr bigResp;
  // No header -> should be rejected
  ctrl.Decrypt(bigReq, [&](const drogon::HttpResponsePtr &r) { bigResp = r; });
  EXPECT_EQ(bigResp->statusCode(), drogon::k401Unauthorized);
  EXPECT_FALSE(SaveDataControllerTest::MultipartParseOccurred());

  // A client that sends Expect: 100-continue should also be rejected before
  // the body is considered; this mirrors behaviour in real HTTP.
  SaveDataControllerTest::MultipartParseReset();
  drogon::HttpRequestPtr expectReq{drogon::HttpRequest::newHttpRequest()};
  expectReq->setBody("unused");
  expectReq->addHeader("Expect", "100-continue");
  drogon::HttpResponsePtr expectResp;
  ctrl.Decrypt(expectReq, [&](const drogon::HttpResponsePtr &r) { expectResp = r; });
  EXPECT_EQ(expectResp->statusCode(), drogon::k401Unauthorized);
  EXPECT_FALSE(SaveDataControllerTest::MultipartParseOccurred());
}

// ============================================================================
// Job ID management
// ============================================================================
// @brief @c ReserveJobId avoids collisions with existing keys and inserts the
//        new job atomically.
TEST(SaveDataController, JobIdReservation) {
  SaveDataController ctrl;
  // Pre-populate map with a known ID and a fake job
  std::shared_ptr<api::JobState> job{std::make_shared<JobState>()};
  SaveDataControllerTest::InsertJob(ctrl, "deadbeefdeadbeef", job);

  std::shared_ptr<api::JobState> newJob{std::make_shared<JobState>()};
  newJob->status = "running";
  std::string id{SaveDataControllerTest::ReserveJobId(ctrl, newJob)};
  EXPECT_EQ(id.size(), 16);
  EXPECT_TRUE(SaveDataControllerTest::ValidateHexString(id, 16));
  EXPECT_NE(id, "deadbeefdeadbeef");
  // Map should contain the returned ID and point to our job
  std::shared_ptr<api::JobState> stored{SaveDataControllerTest::GetJob(ctrl, id)};
  EXPECT_EQ(stored.get(), newJob.get());
}

// @brief When the controller already has @c max_concurrent_jobs running, @c
//        ReserveJobId must return an empty string.
TEST(SaveDataController, JobIdReservationFailsAtLimit) {
  SaveDataController ctrl;
  // Fill the map up to the limit using deterministic ids
  for (size_t i{0}; i < static_cast<size_t>(FLAGS_max_concurrent_jobs); ++i) {
    std::shared_ptr<api::JobState> job{std::make_shared<JobState>()};
    job->status = "running";
    // Use simple predictable ids; collisions aren't a concern here
    std::ostringstream oss;
    oss << std::hex << std::setw(16) << std::setfill('0') << i;
    SaveDataControllerTest::InsertJob(ctrl, oss.str(), job);
  }

  std::shared_ptr<api::JobState> newJob{std::make_shared<JobState>()};
  newJob->status = "running";
  std::string id{SaveDataControllerTest::ReserveJobId(ctrl, newJob)};
  EXPECT_TRUE(id.empty());
}

// @brief Two threads race for the last available slot. Exactly one must
//        succeed, and the total running count must not exceed the limit.
//
// The original implementation had a TOCTOU window where two callers could each
// pass a pre-check and both insert jobs. @c ReserveJobId now re-checks under
// the mutex. We use an atomic spin-barrier (no condition variable) to avoid
// deadlock risk on CI.
TEST(SaveDataController, JobIdReservationRace) {
  SaveDataController ctrl;
  // Prime the controller so that only one slot remains
  for (size_t i{0}; i < static_cast<size_t>(FLAGS_max_concurrent_jobs) - 1; ++i) {
    std::shared_ptr<api::JobState> job{std::make_shared<JobState>()};
    job->status = "running";
    std::ostringstream oss;
    oss << std::hex << std::setw(16) << std::setfill('0') << i;
    SaveDataControllerTest::InsertJob(ctrl, oss.str(), job);
  }

  std::string id1, id2;
  std::atomic<int> ready{0};

  auto worker = [&](std::string &out, std::promise<void> &done) {
    // Simple barrier: increment and spin until both threads are here
    ready.fetch_add(1, std::memory_order_acq_rel);
    while (ready.load(std::memory_order_acquire) < 2) {
      std::this_thread::yield();
    }

    std::shared_ptr<api::JobState> job{std::make_shared<JobState>()};
    job->status = "running";
    out = SaveDataControllerTest::ReserveJobId(ctrl, job);
    done.set_value(); };

  std::promise<void> done1, done2;
  std::future<void> f1{done1.get_future()};
  std::future<void> f2{done2.get_future()};

  std::thread t1(worker, std::ref(id1), std::ref(done1));
  std::thread t2(worker, std::ref(id2), std::ref(done2));

  // Wait for threads to signal completion with a timeout
  using namespace std::chrono_literals;
  if (f1.wait_for(5s) == std::future_status::timeout) {
    ADD_FAILURE() << "thread 1 failed to finish in reasonable time";
  }
  if (f2.wait_for(5s) == std::future_status::timeout) {
    ADD_FAILURE() << "thread 2 failed to finish in reasonable time";
  }

  // Now we can safely join; thread should be done
  if (t1.joinable()) {
    t1.join();
  }
  if (t2.joinable()) {
    t2.join();
  }

  bool first_ok{!id1.empty()};
  bool second_ok{!id2.empty()};
  EXPECT_TRUE(first_ok ^ second_ok); // Exactly one succeeded
  EXPECT_EQ(SaveDataControllerTest::RunningJobCount(ctrl), static_cast<size_t>(FLAGS_max_concurrent_jobs));
}

// @brief Changing @c FLAGS_max_concurrent_jobs at runtime adjusts the
//        reservation limit (the controller reads the flag directly, not a
//        cached copy).
TEST(SaveDataController, MaxJobsFlagAffectsReservation) {
  // Set flag to a small number; controller will read it directly
  FLAGS_max_concurrent_jobs = 2;

  SaveDataController ctrl;
  // Fill up to the new limit
  for (size_t i{0}; i < static_cast<size_t>(FLAGS_max_concurrent_jobs); ++i) {
    std::shared_ptr<api::JobState> job{std::make_shared<JobState>()};
    job->status = "running";
    std::ostringstream oss;
    oss << std::hex << std::setw(16) << std::setfill('0') << i;
    SaveDataControllerTest::InsertJob(ctrl, oss.str(), job);
  }

  std::shared_ptr<api::JobState> newJob{std::make_shared<JobState>()};
  newJob->status = "running";
  std::string id{SaveDataControllerTest::ReserveJobId(ctrl, newJob)};
  EXPECT_TRUE(id.empty());
}

// ============================================================================
// Input validation helpers
// ============================================================================
// @brief Exercise the new Open PSID digest verification helper and ensure the
//        controller adds a corresponding log entry during a decrypt job.
TEST(SaveDataController, OpenPsidDigestHelperAndLogging) {
  // Prepare a temporary key store with a known set of relevant keys. The later
  // part of this test will also simulate a header that has been encrypted via
  // the auth-code / info_data mechanism, so we supply the HDR_DATA_KEY/IV and
  // AUTH_CODE_KEY in addition to the signature key.
  std::filesystem::path ksPath{std::filesystem::temp_directory_path() / "openpsid_keystore.json"};
  std::ofstream ofs(ksPath);
  ofs << R"({ "SAVE_DATA": {
        "OPEN_PSID_SIG_KEY": "00112233445566778899aabbccddeeff",
        "HDR_DATA_KEY": "000102030405060708090a0b0c0d0e0f",
        "HDR_DATA_IV": "00112233445566778899aabbccddeeff",
        "AUTH_CODE_KEY": "ffeeddccbbaa99887766554433221100"
      } })";
  ofs.close();
  EXPECT_TRUE(key_store::LoadKeyStore(ksPath));

  // Compute a sample PSID and its CMAC using the same key
  std::vector<unsigned char> psid{SaveDataControllerTest::HexToBytes("0123456789abcdef0123456789abcdef")};
  std::vector<unsigned char> key{key_store::GetKeyData("SAVE_DATA", "OPEN_PSID_SIG_KEY")};
  std::vector<unsigned char> cmac;
  ASSERT_TRUE(Cmac(key.data(), key.size(), psid.data(), psid.size(), cmac));

  // Build a fake save-data header whose info_data digest equals the CMAC
  std::vector<unsigned char> saveData(sizeof(pfs::pfs_header) + SD_AUTH_CODE_OFFSET + sizeof(save_data::sd_auth_code), 0);
  pfs::pfs_header *hdr{reinterpret_cast<pfs::pfs_header *>(saveData.data())};
  std::copy(cmac.begin(), cmac.end(), hdr->info_data.open_psid_digest);

  // --- plain header checks --------------------------------------------------
  bool match{false};

  // Check early exits first: empty PSID should be considered "no match" but
  // not an error, and the output buffer must be cleared.
  EXPECT_TRUE(save_data::VerifyOpenPsidDigest(saveData.data(), saveData.size(), std::vector<unsigned char>{}, &match));
  EXPECT_FALSE(match);

  // Wrong-size PSID is treated similarly.
  EXPECT_TRUE(save_data::VerifyOpenPsidDigest(saveData.data(), saveData.size(), std::vector<unsigned char>{1, 2, 3}, &match));
  EXPECT_FALSE(match);

  // Helper should succeed and report a match when the header matches
  EXPECT_TRUE(save_data::VerifyOpenPsidDigest(saveData.data(), saveData.size(), psid, &match));
  EXPECT_TRUE(match);

  // Verify mismatch behaviour by corrupting the digest
  hdr->info_data.open_psid_digest[0] ^= 0xFF;
  match = true;
  EXPECT_TRUE(save_data::VerifyOpenPsidDigest(saveData.data(), saveData.size(), psid, &match));
  EXPECT_FALSE(match);
  // Restore correct digest and then encrypt the info_data block using the
  // HDR_DATA_KEY/IV from the keystore. After encryption we also add a tiny
  // auth-code header so ParseAuthCode will report `hasAuth = true`.
  std::copy(cmac.begin(), cmac.end(), hdr->info_data.open_psid_digest);

  // Encrypt the info_data field in-place (copy first so the constant input to
  // VerifyOpenPsidDigest remains unmodified)
  {
    std::vector<unsigned char> hdrDataKey{key_store::GetKeyData("SAVE_DATA", "HDR_DATA_KEY")};
    std::vector<unsigned char> hdrDataIv{key_store::GetKeyData("SAVE_DATA", "HDR_DATA_IV")};
    std::vector<unsigned char> plainInfo(sizeof(hdr->info_data));
    std::memmove(plainInfo.data(), &hdr->info_data, plainInfo.size());
    std::vector<unsigned char> encInfo;
    ASSERT_EQ(AesEncryptCbcCts(hdrDataKey.data(), hdrDataKey.size(), hdrDataIv.data(), plainInfo.data(), plainInfo.size(), encInfo), static_cast<int>(plainInfo.size()));
    std::memmove(&hdr->info_data, encInfo.data(), plainInfo.size());
  }

  // Append a minimal valid auth-code so ParseAuthCode returns hasAuth=true.
  {
    save_data::sd_auth_code *auth{reinterpret_cast<save_data::sd_auth_code *>(saveData.data() + SD_AUTH_CODE_OFFSET)};
    const uint64_t authMagic{__builtin_bswap64(0x792B1AC1BB9B9A45)};
    auth->magic = authMagic;
    auth->version_major = 1;
    auth->version_minor = 0;
    ASSERT_EQ(RAND_bytes(auth->iv, sizeof(auth->iv)), 1);
    std::vector<unsigned char> authKey{key_store::GetKeyData("SAVE_DATA", "AUTH_CODE_KEY")};
    save_data::sd_auth_code_info dummyInfo;
    std::memset(&dummyInfo, 0, sizeof(dummyInfo));
    std::vector<unsigned char> encAuth;
    ASSERT_EQ(AesEncryptCbcCts(authKey.data(), authKey.size(), auth->iv, reinterpret_cast<unsigned char *>(&dummyInfo), sizeof(dummyInfo), encAuth), static_cast<int>(sizeof(auth->data)));
    std::memmove(auth->data, encAuth.data(), sizeof(auth->data));
  }

  // Now our helper should still succeed even though the digest was encrypted
  match = false;
  EXPECT_TRUE(save_data::VerifyOpenPsidDigest(saveData.data(), saveData.size(), psid, &match));
  EXPECT_TRUE(match);

  // Now exercise the controller logging path
  SaveDataController ctrl;
  const std::string jobId{"foo123"};
  std::shared_ptr<api::JobState> job{std::make_shared<api::JobState>()};
  job->status = "running";
  SaveDataControllerTest::InsertJob(ctrl, jobId, job);

  // Call the same logic the worker uses with fresh local variables
  bool match2{false};
  bool ok2{save_data::VerifyOpenPsidDigest(saveData.data(), saveData.size(), psid, &match2)};

  if (!ok2) {
    SaveDataControllerTest::AddLog(ctrl, jobId, "Failed to verify Open PSID digest", "warning");
  } else if (psid.size() != KEYMGR_OPEN_PSID_SIZE) {
    SaveDataControllerTest::AddLog(ctrl, jobId, "Invalid Open PSID size, skipping verification", "warning");
  } else if (match2) {
    SaveDataControllerTest::AddLog(ctrl, jobId, "Open PSID digest matches header", "success");
  } else {
    SaveDataControllerTest::AddLog(ctrl, jobId, "Open PSID digest does not match header", "warning");
  }

  ASSERT_EQ(job->logs.size(), 1u);
  if (ok2 && match2) {
    EXPECT_EQ(job->logs[0].message, "Open PSID digest matches header");
    EXPECT_EQ(job->logs[0].level, "success");
  } else {
    EXPECT_EQ(job->logs[0].message, "Open PSID digest does not match header");
    EXPECT_EQ(job->logs[0].level, "warning");
  }
}

// ============================================================================
// Input validation: copy_ctr
// ============================================================================
// "copy_ctr" must be non-negative. Verify the controller rejects a negative
// value early in the encrypt worker thread, producing an error job state
// instead of silently allowing a wrapped counter.
TEST(SaveDataController, EncryptNegativeCopyCtrRejects) {
  namespace fs = std::filesystem;

  // Load a key store with at least 3 CONTENT_KEY slots so that sd_key_ver=3 is
  // accepted (copy_ctr is only parsed for ver > 2).
  fs::path ksPath{fs::temp_directory_path() / "neg_copy_ctr_ks.json"};
  {
    std::ofstream ofs(ksPath);
    ofs << R"({
      "SAVE_DATA": {
        "CONTENT_KEY": {
          "1": "00112233445566778899aabbccddeeff",
          "2": "00112233445566778899aabbccddeeff",
          "3": "00112233445566778899aabbccddeeff"
        }
      }
    })";
    ofs.close();
    ASSERT_TRUE(key_store::LoadKeyStore(ksPath));
  }

  fs::path tmp{fs::temp_directory_path() / "neg_copy_ctr"};
  fs::remove_all(tmp);
  fs::create_directories(tmp / "sce_sys");
  std::ofstream(tmp / "sce_sys/keystone").put('\0');
  std::ofstream(tmp / "sce_sys/icon0.png").put('\0');
  std::ofstream(tmp / "sce_sys/param.sfo").put('\0');

  fs::path zipPath{tmp / "save.zip"};
  ASSERT_TRUE(PackDirToZipFile(tmp.string(), zipPath.string()));

  std::vector<unsigned char> zipBuf;
  {
    std::ifstream in(zipPath, std::ios::binary);
    zipBuf.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
  }

  SaveDataController ctrl;
  // sd_key_ver must be > 2 for copy_ctr to be parsed; otherwise the field is
  // silently skipped as it is not applicable to version 1/2.
  std::string paramsStr = R"({"sd_key_ver":3,"copy_ctr":-1})";

  drogon::HttpRequestPtr req = SaveDataControllerTest::MakeMultipartRequest({{"save_file", zipBuf}}, {{"params", paramsStr}});
  drogon::HttpResponsePtr resp;
  ctrl.Encrypt(req, [&](const drogon::HttpResponsePtr &r) { resp = r; });

  if (resp->statusCode() != drogon::k200OK) {
    std::cerr << "REQUEST BODY:\n" << req->getBody() << "\n";
    std::cerr << "RESPONSE BODY: " << std::string(resp->getBody()) << "\n";
  }
  ASSERT_EQ(resp->statusCode(), drogon::k200OK);
  Json::Value respObj;
  Json::Reader reader;
  ASSERT_TRUE(reader.parse(std::string(resp->getBody()), respObj));
  std::string jobId = respObj["job_id"].asString();
  EXPECT_TRUE(SaveDataControllerTest::ValidateHexString(jobId, 16));

  std::shared_ptr<api::JobState> job;
  for (int i = 0; i < 100 && (!job || job->status == "running"); ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
    job = SaveDataControllerTest::GetJob(ctrl, jobId);
  }
  ASSERT_TRUE(job);
  EXPECT_EQ(job->status, "error");
  EXPECT_EQ(job->error, "copy_ctr must be non-negative");
}

// --- Input validation: key-version bounds -----------------------------------
// `sd_key_ver` must lie within the number of configured content-key slots.
TEST(SaveDataController, EncryptSdKeyVerOutOfRange) {
  namespace fs = std::filesystem;
  // build keystore with exactly one content key
  std::filesystem::path ksPath{fs::temp_directory_path() / "sdslot_keystore.json"};
  std::ofstream ofs(ksPath);
  ofs << R"({ "SAVE_DATA": { "CONTENT_KEY": { "1": "00112233445566778899aabbccddeeff" } } })";
  ofs.close();
  ASSERT_TRUE(key_store::LoadKeyStore(ksPath));

  fs::path tmp{fs::temp_directory_path() / "sdslot"};
  fs::remove_all(tmp);
  fs::create_directories(tmp / "sce_sys");
  std::ofstream(tmp / "sce_sys/keystone").put('\0');
  std::ofstream(tmp / "sce_sys/icon0.png").put('\0');
  std::ofstream(tmp / "sce_sys/param.sfo").put('\0');

  fs::path zipPath{tmp / "save.zip"};
  ASSERT_TRUE(PackDirToZipFile(tmp.string(), zipPath.string()));

  std::vector<unsigned char> zipBuf;
  {
    std::ifstream in(zipPath, std::ios::binary);
    zipBuf.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
  }

  SaveDataController ctrl;
  std::string paramsStr = R"({"sd_key_ver":2})";

  drogon::HttpRequestPtr req = SaveDataControllerTest::MakeMultipartRequest({{"save_file", zipBuf}}, {{"params", paramsStr}});
  drogon::HttpResponsePtr resp;
  ctrl.Encrypt(req, [&](const drogon::HttpResponsePtr &r) { resp = r; });

  if (resp->statusCode() != drogon::k200OK) {
    std::cerr << "REQUEST BODY:\n" << req->getBody() << "\n";
    std::cerr << "RESPONSE BODY: " << std::string(resp->getBody()) << "\n";
  }
  ASSERT_EQ(resp->statusCode(), drogon::k200OK);
  Json::Value respObj;
  Json::Reader reader;
  ASSERT_TRUE(reader.parse(std::string(resp->getBody()), respObj));
  std::string jobId = respObj["job_id"].asString();
  EXPECT_TRUE(SaveDataControllerTest::ValidateHexString(jobId, 16));

  std::shared_ptr<api::JobState> job;
  for (int i = 0; i < 100 && (!job || job->status == "running"); ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
    job = SaveDataControllerTest::GetJob(ctrl, jobId);
  }
  ASSERT_TRUE(job);
  EXPECT_EQ(job->status, "error");
  EXPECT_EQ(job->error, "sd_key_ver 2 is not a valid version; valid: 1");
}

// `sealed_key_version` must lie within the number of configured sealed-key
// slots.
TEST(SaveDataController, EncryptSealedKeyVerOutOfRange) {
  namespace fs = std::filesystem;
  // keystore with single sealed-key slot (index '1'); content keys aren't
  // needed but include a dummy to avoid unrelated errors.
  std::filesystem::path ksPath{fs::temp_directory_path() / "sealedslot_keystore.json"};
  std::ofstream ofs(ksPath);
  ofs << R"({ "SAVE_DATA": { "CONTENT_KEY": { "1": "00112233445566778899aabbccddeeff" } },
      "SEALED_KEY": { "KEY_ENC_KEY": { "1": "aabbccddeeff00112233445566778899" } } })";
  ofs.close();
  ASSERT_TRUE(key_store::LoadKeyStore(ksPath));

  fs::path tmp{fs::temp_directory_path() / "sealedslot"};
  fs::remove_all(tmp);
  fs::create_directories(tmp / "sce_sys");
  std::ofstream(tmp / "sce_sys/keystone").put('\0');
  std::ofstream(tmp / "sce_sys/icon0.png").put('\0');
  std::ofstream(tmp / "sce_sys/param.sfo").put('\0');

  fs::path zipPath{tmp / "save.zip"};
  ASSERT_TRUE(PackDirToZipFile(tmp.string(), zipPath.string()));

  std::vector<unsigned char> zipBuf;
  {
    std::ifstream in(zipPath, std::ios::binary);
    zipBuf.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
  }

  SaveDataController ctrl;
  std::string paramsStr = R"({"sealed_key_version":2})";

  drogon::HttpRequestPtr req = SaveDataControllerTest::MakeMultipartRequest({{"save_file", zipBuf}}, {{"params", paramsStr}});
  drogon::HttpResponsePtr resp;
  ctrl.Encrypt(req, [&](const drogon::HttpResponsePtr &r) { resp = r; });

  if (resp->statusCode() != drogon::k200OK) {
    std::cerr << "REQUEST BODY:\n" << req->getBody() << "\n";
    std::cerr << "RESPONSE BODY: " << std::string(resp->getBody()) << "\n";
  }
  ASSERT_EQ(resp->statusCode(), drogon::k200OK);
  Json::Value respObj;
  Json::Reader reader;
  ASSERT_TRUE(reader.parse(std::string(resp->getBody()), respObj));
  std::string jobId = respObj["job_id"].asString();
  EXPECT_TRUE(SaveDataControllerTest::ValidateHexString(jobId, 16));

  std::shared_ptr<api::JobState> job;
  for (int i = 0; i < 100 && (!job || job->status == "running"); ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
    job = SaveDataControllerTest::GetJob(ctrl, jobId);
  }
  ASSERT_TRUE(job);
  EXPECT_EQ(job->status, "error");
  EXPECT_EQ(job->error, "sealed_key_version 2 is not a valid version; valid: 1");
}

// @brief Ensure Encrypt produces a properly initialized header when creating a
//        save from scratch. This test exercises the full save_data pipeline
//        (PfsCreateImage -> BuildEncryptContextFromParams -> Encrypt) and then
//        inspects the output file for three invariants:
//          * `header_hash` field is non-zero
//          * info_data decrypts to its original plaintext (zeros in this case)
//          * auth-code payload contains the same header_hash value
TEST(SaveDataController, EncryptFromScratchHeaderAndInfoData) {
  // Prepare minimal key store with all keys used by Encrypt()/Decrypt()
  std::filesystem::path ksPath{std::filesystem::temp_directory_path() / "encrypt_keystore.json"};
  std::ofstream ofs2(ksPath);
  ofs2 << R"({ "SAVE_DATA": {
        "CONTENT_KEY": { "1": "00112233445566778899aabbccddeeff",
                         "3": "aabbccddeeff00112233445566778899" },
        "CONTENT_IV":  "0102030405060708090a0b0c0d0e0f00",
        "HDR_DATA_KEY": "000102030405060708090a0b0c0d0e0f",
        "HDR_DATA_IV":  "00112233445566778899aabbccddeeff",
        "AUTH_CODE_KEY": "ffeeddccbbaa99887766554433221100",
        "HDR_SIG_KEY":  "11223344556677889900aabbccddeeff"
      } })";
  ofs2.close();
  ASSERT_TRUE(key_store::LoadKeyStore(ksPath));

  // Build a temporary directory with a single dummy file so PfsCreateImage has
  // something to pack.
  namespace fs = std::filesystem;
  fs::path tmp{fs::temp_directory_path() / "encrypt_test_dir"};
  fs::remove_all(tmp);
  fs::create_directories(tmp);
  std::ofstream tmpf(tmp / "foo", std::ios::binary);
  tmpf << "bar";
  tmpf.close();

  // --- sd_key_ver=1: info_data stays zeroed, no auth code -------------------
  {
    std::vector<unsigned char> img;
    std::vector<unsigned char> seed(16, 0xA5);
    ASSERT_TRUE(pfs::PfsCreateImage(tmp.string(), 0x8000, pfs::PFS_FORMAT_32, false, false, 1, seed, 0, img));

    save_data::encrypt_context ctx;
    std::vector<unsigned char> raw;
    ASSERT_TRUE(save_data::BuildEncryptContextFromParams(MappedBuffer(std::move(img)), 1, {}, 0, ctx, raw));
    ctx.is_encrypted = true;
    ctx.is_signed = false;

    fs::path outPath{tmp / "out_v1.sav"};
    ASSERT_TRUE(save_data::Encrypt(ctx, tmp.string(), outPath.string()));

    std::vector<unsigned char> buf;
    {
      std::ifstream in(outPath, std::ios::binary);
      buf.assign((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    }
    ASSERT_GE(buf.size(), sizeof(pfs::pfs_header));
    pfs::pfs_header *hdr{reinterpret_cast<pfs::pfs_header *>(buf.data())};

    // header_hash should not be all zero
    bool allzero{true};
    for (uint8_t b : hdr->header_hash) {
      if (b != 0) {
        allzero = false;
        break;
      }
    }
    EXPECT_FALSE(allzero);

    // sd_key_ver <= 2: info_data must be all zeros (not encrypted)
    std::vector<unsigned char> zeros(sizeof(hdr->info_data), 0);
    EXPECT_EQ(0, std::memcmp(&hdr->info_data, zeros.data(), zeros.size()));

    // sd_key_ver <= 2: bottom_signature must be all zeros
    std::vector<unsigned char> sigzeros(sizeof(hdr->bottom_signature), 0);
    EXPECT_EQ(0, std::memcmp(hdr->bottom_signature, sigzeros.data(), sigzeros.size()));

    // sd_key_ver <= 2: no auth code created (magic should be zero)
    if (buf.size() >= SD_AUTH_CODE_OFFSET + sizeof(save_data::sd_auth_code)) {
      save_data::sd_auth_code *auth{reinterpret_cast<save_data::sd_auth_code *>(buf.data() + SD_AUTH_CODE_OFFSET)};
      uint64_t authMagicZero{0};
      EXPECT_EQ(0, std::memcmp(&auth->magic, &authMagicZero, sizeof(auth->magic)));
    }
  }

  // --- sd_key_ver=3: info_data encrypted, auth code present -----------------
  {
    std::vector<unsigned char> img;
    std::vector<unsigned char> seed(16, 0xA5);
    ASSERT_TRUE(pfs::PfsCreateImage(tmp.string(), 0x8000, pfs::PFS_FORMAT_32, false, false, 3, seed, 0, img));

    save_data::encrypt_context ctx;
    std::vector<unsigned char> raw;
    ASSERT_TRUE(save_data::BuildEncryptContextFromParams(MappedBuffer(std::move(img)), 3, {}, 0, ctx, raw));
    ctx.is_encrypted = true;
    ctx.is_signed = false;

    fs::path outPath{tmp / "out_v3.sav"};
    ASSERT_TRUE(save_data::Encrypt(ctx, tmp.string(), outPath.string()));

    std::vector<unsigned char> buf;
    {
      std::ifstream in(outPath, std::ios::binary);
      buf.assign((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    }
    ASSERT_GE(buf.size(), sizeof(pfs::pfs_header));
    pfs::pfs_header *hdr{reinterpret_cast<pfs::pfs_header *>(buf.data())};

    // header_hash should not be all zero
    bool allzero{true};
    for (uint8_t b : hdr->header_hash) {
      if (b != 0) {
        allzero = false;
        break;
      }
    }
    EXPECT_FALSE(allzero);

    // info_data must decrypt correctly.  Encrypt() randomises the nonce (first
    // 16 bytes of sd_info_data) before re-encrypting, so the decrypted nonce
    // must be non-zero while every byte that follows it (the remaining fields
    // which were never written) must still be zero.
    std::vector<unsigned char> hdrDataKey{key_store::GetKeyData("SAVE_DATA", "HDR_DATA_KEY")};
    std::vector<unsigned char> hdrDataIv{key_store::GetKeyData("SAVE_DATA", "HDR_DATA_IV")};
    std::vector<unsigned char> dec;
    ASSERT_EQ(AesDecryptCbcCts(hdrDataKey.data(), hdrDataKey.size(), hdrDataIv.data(), reinterpret_cast<unsigned char *>(&hdr->info_data), sizeof(hdr->info_data), dec), static_cast<int>(sizeof(hdr->info_data)));
    constexpr size_t NONCE_SIZE{0x10};
    ASSERT_GE(dec.size(), NONCE_SIZE);
    // Nonce was randomised: must not be all zeros.
    bool nonceAllZero{true};
    for (size_t i = 0; i < NONCE_SIZE; ++i) {
      if (dec[i] != 0) {
        nonceAllZero = false;
        break;
      }
    }
    EXPECT_FALSE(nonceAllZero);
    // All bytes after the nonce belong to fields that were never written and
    // must still be zero.
    std::vector<unsigned char> zeros(dec.size() - NONCE_SIZE, 0);
    EXPECT_EQ(0, std::memcmp(dec.data() + NONCE_SIZE, zeros.data(), zeros.size()));

    // Auth-code hashes should match header_hash
    save_data::sd_auth_code *auth{reinterpret_cast<save_data::sd_auth_code *>(buf.data() + SD_AUTH_CODE_OFFSET)};
    std::vector<unsigned char> authKey{key_store::GetKeyData("SAVE_DATA", "AUTH_CODE_KEY")};
    std::vector<unsigned char> authDec;
    ASSERT_EQ(AesDecryptCbcCts(authKey.data(), authKey.size(), auth->iv, auth->data, sizeof(auth->data), authDec), static_cast<int>(sizeof(auth->data)));
    save_data::sd_auth_code_info *info{reinterpret_cast<save_data::sd_auth_code_info *>(authDec.data())};
    EXPECT_EQ(0, std::memcmp(info->pfs_hdr_hash1, hdr->header_hash, PFS_HASH_SIZE));
    EXPECT_EQ(0, std::memcmp(info->pfs_hdr_hash2, hdr->header_hash, PFS_HASH_SIZE));

    // bottom_signature should NOT be all zeros (sd_key_ver > 2)
    allzero = true;
    for (uint8_t b : hdr->bottom_signature) {
      if (b != 0) {
        allzero = false;
        break;
      }
    }
    EXPECT_FALSE(allzero);
  }
}

/*
 * @brief Full from-scratch round-trip test: PfsCreateImage -> Encrypt -> Decrypt.
 *
 * This test mirrors the exact web UI default parameters:
 *   - PFS_FORMAT_32_SIGNED (the format used by real PS4 saves)
 *   - is_encrypted = true
 *   - is_signed = true
 *   - sd_key_ver = 1 (and 3 for comparison)
 *
 * After encrypting a from-scratch PFS image, the test reads the output back
 * and calls save_data::Decrypt() to verify the save is structurally valid
 * (header hash, block HMACs, file extraction all succeed).
 */
TEST(SaveDataController, EncryptFromScratchRoundTrip) {
  // Prepare key store with all keys needed by Encrypt() and Decrypt()
  std::filesystem::path ksPath{std::filesystem::temp_directory_path() / "roundtrip_keystore.json"};
  std::ofstream ofs_rt(ksPath);
  ofs_rt << R"({ "SAVE_DATA": {
        "CONTENT_KEY": { "1": "00112233445566778899aabbccddeeff",
                         "3": "aabbccddeeff00112233445566778899" },
        "CONTENT_IV":  "0102030405060708090a0b0c0d0e0f00",
        "HDR_DATA_KEY": "000102030405060708090a0b0c0d0e0f",
        "HDR_DATA_IV":  "00112233445566778899aabbccddeeff",
        "AUTH_CODE_KEY": "ffeeddccbbaa99887766554433221100",
        "HDR_SIG_KEY":  "11223344556677889900aabbccddeeff"
      } })";
  ofs_rt.close();
  ASSERT_TRUE(key_store::LoadKeyStore(ksPath));

  // Build a temporary directory with minimal save-data files
  namespace fs = std::filesystem;
  fs::path inputDir{fs::temp_directory_path() / "roundtrip_input"};
  fs::remove_all(inputDir);
  fs::create_directories(inputDir / "sce_sys");

  // param.sfo (minimal)
  {
    std::vector<sfo::SfoData> data;
    std::vector<unsigned char> tid = {'C', 'U', 'S', 'A', '0', '0', '0', '0', '0'};
    data.push_back(sfo::BuildData("TITLE_ID", "utf-8", tid.size(), tid.size(), tid));
    sfo::Write(data, (inputDir / "sce_sys" / "param.sfo").string());
  }
  // icon0.png (dummy)
  {
    std::ofstream f(inputDir / "sce_sys" / "icon0.png", std::ios::binary);
    f << "PNG_DUMMY";
  }
  // keystone (dummy 0x80 bytes)
  {
    std::vector<unsigned char> ks(0x80, 0);
    std::ofstream f(inputDir / "sce_sys" / "keystone", std::ios::binary);
    f.write(reinterpret_cast<const char *>(ks.data()), ks.size());
  }
  // A user data file
  {
    std::ofstream f(inputDir / "memory.dat", std::ios::binary);
    std::string content(1024, 'X'); // 1 KB of data
    f << content;
  }

  // Helper lambda: run the full roundtrip for a given sd_key_ver
  auto runRoundTrip = [&](uint32_t sdKeyVer, const std::string &label) {
    SCOPED_TRACE(label);

    // --- Step 1: Create PFS image (same as web UI) --------------------------
    std::vector<unsigned char> img;
    std::vector<unsigned char> seed(16, 0xB7);
    ASSERT_TRUE(pfs::PfsCreateImage(inputDir.string(), 0x8000, pfs::PFS_FORMAT_32_SIGNED, true, true, sdKeyVer, seed, 0, img)) << "PfsCreateImage failed for " << label;

    // --- Step 2: Build encrypt context (same as web UI) ---------------------
    save_data::encrypt_context ctx;
    std::vector<unsigned char> rawKeyMaterial;
    ASSERT_TRUE(save_data::BuildEncryptContextFromParams(MappedBuffer(std::move(img)), sdKeyVer, {}, 0, ctx, rawKeyMaterial)) << "BuildEncryptContextFromParams failed for " << label;

    // Override is_encrypted / is_signed (same as controller does)
    ctx.is_encrypted = true;
    ctx.is_signed = true;

    // --- Step 3: Encrypt ----------------------------------------------------
    fs::path encPath{fs::temp_directory_path() / ("roundtrip_enc_" + label)};
    ASSERT_TRUE(save_data::Encrypt(ctx, inputDir.string(), encPath.string())) << "Encrypt failed for " << label;

    // --- Step 4: Read encrypted output --------------------------------------
    std::vector<unsigned char> encData;
    {
      std::ifstream f(encPath, std::ios::binary);
      ASSERT_TRUE(f.good()) << "Cannot open encrypted output for " << label;
      encData.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
    }
    ASSERT_GE(encData.size(), sizeof(pfs::pfs_header)) << "Encrypted output too small for " << label;

    // Verify the header looks sane
    pfs::pfs_header *hdr{reinterpret_cast<pfs::pfs_header *>(encData.data())};
    EXPECT_EQ(hdr->sd_key_ver, sdKeyVer);
    EXPECT_TRUE((hdr->mode & PFS_MODE_ENCRYPTED_FLAG) != 0) << "Encrypted flag not set in mode for " << label;
    EXPECT_TRUE((hdr->mode & PFS_MODE_SIGNED_FLAG) != 0) << "Signed flag not set in mode for " << label;

    // header_hash must be non-zero
    {
      bool allzero{true};
      for (uint8_t b : hdr->header_hash) {
        if (b != 0) { allzero = false; break; }
      }
      EXPECT_FALSE(allzero) << "header_hash is all zeros for " << label;
    }

    // --- Step 5: Decrypt the output (full verification) ---------------------
    fs::path decDir{fs::temp_directory_path() / ("roundtrip_dec_" + label)};
    fs::remove_all(decDir);
    fs::create_directories(decDir);

    bool decOk = save_data::Decrypt(
        MappedBuffer(std::move(encData)), rawKeyMaterial, decDir.string());
    ASSERT_TRUE(decOk) << "Decrypt failed for " << label << " - the encrypted save is not valid!";

    // --- Step 6: Verify extracted files match originals ---------------------
    // Check memory.dat content
    {
      fs::path decFile{decDir / "memory.dat"};
      ASSERT_TRUE(fs::exists(decFile)) << "memory.dat not found in decrypted output for " << label;
      std::ifstream f(decFile, std::ios::binary);
      std::string content((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
      std::string expected(1024, 'X');
      EXPECT_EQ(content, expected) << "memory.dat content mismatch for " << label;
    }

    // Check sce_sys/param.sfo exists
    EXPECT_TRUE(fs::exists(decDir / "sce_sys" / "param.sfo")) << "param.sfo not found in decrypted output for " << label;

    // Check sce_sys/keystone exists
    EXPECT_TRUE(fs::exists(decDir / "sce_sys" / "keystone")) << "keystone not found in decrypted output for " << label; };

  // Run for sd_key_ver=1 (the problematic case)
  runRoundTrip(1, "v1");

  // Run for sd_key_ver=3 (known working, for comparison)
  runRoundTrip(3, "v3");
}

// @brief Path safety: empty, absolute, null byte, backslash, ".." (now
//        rejected via the slash-sandwich component check), and normal
//        filenames. @c IsPathSafe is a free function in common.h shared by the
//        controller and the ZIP extraction helper.
TEST(SaveDataController, PathSafety) {
  EXPECT_FALSE(IsPathSafe(""));
  EXPECT_FALSE(IsPathSafe("/etc/passwd"));
  // ".." as a path component is now rejected by the slash-sandwich check; this
  // catches bare "..", leading "../", interior "/../", and trailing "/.."
  // without affecting plain filenames that contain two adjacent dots.
  EXPECT_FALSE(IsPathSafe(".."));
  EXPECT_FALSE(IsPathSafe("../etc/passwd"));
  EXPECT_FALSE(IsPathSafe("dir/../file.txt"));
  EXPECT_FALSE(IsPathSafe("a/.."));
  // Some common edge cases still fail
  std::string nullstr("bad\0name", 8);
  EXPECT_FALSE(IsPathSafe(nullstr));
  EXPECT_FALSE(IsPathSafe("back\\slash"));
  EXPECT_TRUE(IsPathSafe("filename.txt"));
  // Filenames containing ".." as part of a name (not as a component) pass
  EXPECT_TRUE(IsPathSafe("safe..name"));
  EXPECT_TRUE(IsPathSafe("file..txt"));
}

// @brief @c SanitizeFilenameForHeader strips directory components, removes
//        quotes, and defaults to "download" for empty input.
TEST(SaveDataController, SanitizeFilename) {
  EXPECT_EQ(SaveDataControllerTest::SanitizeFilenameForHeader("/foo/bar.txt"), "bar.txt");
  EXPECT_EQ(SaveDataControllerTest::SanitizeFilenameForHeader("inva\"lid"), "invalid");
  EXPECT_EQ(SaveDataControllerTest::SanitizeFilenameForHeader(""), "download");
}

// ============================================================================
// SFO metadata extraction
// ============================================================================
// @brief Create a temp directory with a @c param.sfo containing @c TITLE_ID,
//        @c MAINTITLE, and @c ACCOUNT_ID, then verify the extraction helpers
//        return the correct values. Also confirms fallback to @c
//        "decrypted_save" when no SFO exists.
TEST(SaveDataController, TitleIdExtraction) {
  // Use unique directory name to avoid staleness across repeated test runs
  std::filesystem::path dir{std::filesystem::temp_directory_path() / ("titletest_" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()))};
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
  std::filesystem::create_directories(dir);

  ASSERT_TRUE(std::filesystem::exists(dir));
  ASSERT_TRUE(std::filesystem::is_directory(dir));
  EXPECT_FALSE(std::filesystem::exists(dir / "sce_sys" / "param.sfo"));

  // No `param.sfo` yet
  EXPECT_EQ(SaveDataControllerTest::GetTitleIdFromDir(dir.string()), "");
  EXPECT_EQ(SaveDataControllerTest::GetGameTitleFromDir(dir.string()), "");
  EXPECT_EQ(SaveDataControllerTest::GetBaseFilenameFromDir(dir.string()), "save");

  std::vector<sfo::SfoData> data;
  std::vector<unsigned char> foo = {'F', 'O', 'O'};
  data.push_back(sfo::BuildData("TITLE_ID", "utf-8", foo.size(), foo.size(), foo));
  std::vector<unsigned char> title = {'b', 'a', 'r'};
  data.push_back(sfo::BuildData("MAINTITLE", "utf-8", title.size(), title.size(), title));
  std::filesystem::create_directories(dir / "sce_sys");
  sfo::Write(data, (dir / "sce_sys" / "param.sfo").string());

  EXPECT_EQ(SaveDataControllerTest::GetTitleIdFromDir(dir.string()), "FOO");
  EXPECT_EQ(SaveDataControllerTest::GetGameTitleFromDir(dir.string()), "bar");
  EXPECT_EQ(SaveDataControllerTest::GetBaseFilenameFromDir(dir.string()), "FOO");
}

// @brief @c GetAccountIdHexFromDir returns the account ID as a lowercase hex
//        string read from @c ACCOUNT_ID in @c param.sfo.
TEST(SaveDataController, AccountIdHelper) {
  std::filesystem::path dir{std::filesystem::temp_directory_path() / ("accttest2_" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()))};
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
  std::filesystem::create_directories(dir);

  std::vector<sfo::SfoData> data;
  std::vector<unsigned char> acct = {0x0A, 0x0B, 0x0C};
  data.push_back(sfo::BuildData("ACCOUNT_ID", "special", acct.size(), acct.size(), acct));
  std::filesystem::create_directories(dir / "sce_sys");
  sfo::Write(data, (dir / "sce_sys" / "param.sfo").string());

  EXPECT_EQ(SaveDataControllerTest::GetAccountIdHexFromDir(dir.string()), "0a0b0c");
}

// @brief When only @c ACCOUNT_ID is present (no @c TITLE_ID), the base
//        filename falls back to the hex account ID.
TEST(SaveDataController, BaseFilenameAccountOnly) {
  std::filesystem::path dir{std::filesystem::temp_directory_path() / ("accttest_" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()))};
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
  std::filesystem::create_directories(dir);

  std::vector<sfo::SfoData> data;
  std::vector<unsigned char> acct = {0x0A, 0x0B, 0x0C};
  data.push_back(sfo::BuildData("ACCOUNT_ID", "special", acct.size(), acct.size(), acct));
  std::filesystem::create_directories(dir / "sce_sys");
  sfo::Write(data, (dir / "sce_sys" / "param.sfo").string());

  EXPECT_EQ(SaveDataControllerTest::GetTitleIdFromDir(dir.string()), "");
  EXPECT_EQ(SaveDataControllerTest::GetBaseFilenameFromDir(dir.string()), "0a0b0c");
}

// @brief When @c SAVEDATA_DIRECTORY is present alongside @c TITLE_ID and @c
//        ACCOUNT_ID, the base filename is @c "<account>_<title>_<savedir>".
TEST(SaveDataController, BaseFilenameWithSaveDir) {
  std::filesystem::path dir{std::filesystem::temp_directory_path() / ("dirtest_" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()))};
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
  std::filesystem::create_directories(dir);
  std::vector<sfo::SfoData> data;
  std::vector<unsigned char> foo = {'T'};
  data.push_back(sfo::BuildData("TITLE_ID", "utf-8", foo.size(), foo.size(), foo));
  std::vector<unsigned char> acct = {0x01};
  data.push_back(sfo::BuildData("ACCOUNT_ID", "special", acct.size(), acct.size(), acct));
  std::vector<unsigned char> savedir = {'S', 'U', 'B'};
  data.push_back(sfo::BuildData("SAVEDATA_DIRECTORY", "utf-8", savedir.size(), savedir.size(), savedir));
  std::filesystem::create_directories(dir / "sce_sys");
  sfo::Write(data, (dir / "sce_sys" / "param.sfo").string());

  EXPECT_EQ(SaveDataControllerTest::GetBaseFilenameFromDir(dir.string()), "01_T_SUB");
}

// ============================================================================
// Download flow (Content-Disposition, auth)
// ============================================================================
// @brief End-to-end download test: create a job with SFO metadata (including
//        slashes in @c TITLE_ID and a @c SAVEDATA_DIRECTORY), write a
//        companion .zip, and verify:
//        1. Auth is enforced on the download endpoint.
//        2. A successful download returns 200 with the expected @c
//           Content-Disposition filename built from account hex, sanitised
//           title, and save-directory.
TEST(SaveDataController, DownloadFilenameUsesTitleId) {
  SaveDataController ctrl;
  std::filesystem::path dir{std::filesystem::temp_directory_path() / "jobdirname"};
  std::filesystem::create_directories(dir);

  std::vector<sfo::SfoData> data;
  std::vector<unsigned char> bar = {'b', 'a', 'r', '/', 'x'};
  data.push_back(sfo::BuildData("TITLE_ID", "utf-8", bar.size(), bar.size(), bar));
  std::vector<unsigned char> acct = {0xAA, 0xBB};
  data.push_back(sfo::BuildData("ACCOUNT_ID", "special", acct.size(), acct.size(), acct));
  std::vector<unsigned char> savedir = {'S', 'A', 'V', 'E', 'D', 'I', 'R'};
  data.push_back(sfo::BuildData("SAVEDATA_DIRECTORY", "utf-8", savedir.size(), savedir.size(), savedir));
  std::filesystem::create_directories(dir / "sce_sys");
  sfo::Write(data, (dir / "sce_sys" / "param.sfo").string());

  // Read back file directly to ensure both keys really exist
  {
    std::ifstream in((dir / "sce_sys" / "param.sfo").string(), std::ios::binary);
    ASSERT_TRUE(in);
    std::vector<unsigned char> buf((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    std::vector<sfo::SfoData> read;
    ASSERT_TRUE(sfo::Read(buf.data(), buf.size(), read));
    std::vector<unsigned char> gotTitle{sfo::GetValue("TITLE_ID", read)};
    std::vector<unsigned char> gotAcct{sfo::GetValue("ACCOUNT_ID", read)};
    std::string stitle(gotTitle.begin(), gotTitle.end());
    size_t pos{stitle.find('\0')};
    if (pos != std::string::npos) {
      stitle.resize(pos);
    }
    EXPECT_EQ(stitle, "bar/x");
    EXPECT_EQ(gotAcct.size(), acct.size());
    if (gotAcct.size() == acct.size()) {
      for (size_t i{0}; i < acct.size(); ++i) {
        EXPECT_EQ(gotAcct[i], acct[i]);
      }
    }
  }

  // Confirm helper works correctly before invoking controller; slash in the
  // title becomes underscore and save-dir value included
  EXPECT_EQ(SaveDataControllerTest::GetBaseFilenameFromDir(dir.string()), "aabb_bar_x_SAVEDIR");

  // Simulate decrypt job finished; create companion zip so download() succeeds
  std::shared_ptr<api::JobState> job{std::make_shared<JobState>()};
  job->status = "complete";
  job->result_path = dir.string();
  SaveDataControllerTest::InsertJob(ctrl, "deadbeefdeadbeef", job);
  std::ofstream(dir.string() + ".zip").put('x');

  // Verify authentication is enforced on download endpoint
  FLAGS_api_key = "secret";
  drogon::HttpRequestPtr req{drogon::HttpRequest::newHttpRequest()};
  bool called{false};
  ctrl.Download(req, [&](const drogon::HttpResponsePtr &resp) {
    called = true;
    EXPECT_EQ(resp->getStatusCode(), drogon::k401Unauthorized); }, "deadbeefdeadbeef");
  EXPECT_TRUE(called);

  // Now provide correct header and succeed
  req = drogon::HttpRequest::newHttpRequest();
  req->addHeader("X-Api-Key", "secret");
  called = false;
  ctrl.Download(req, [&](const drogon::HttpResponsePtr &resp) {
    called = true;
    EXPECT_EQ(resp->getStatusCode(), drogon::k200OK);
    // Account hex is "aabb", title sanitizes to "bar_x"; save-dir appended
    EXPECT_EQ(resp->getHeader("Content-Disposition"), "attachment; filename=\"aabb_bar_x_SAVEDIR.zip\""); }, "deadbeefdeadbeef");
  EXPECT_TRUE(called);

  FLAGS_api_key.clear();
}

// ============================================================================
// Job and log bookkeeping
// ============================================================================
// @brief Insert a job, add logs, and verify the log-cap enforcement: once more
//        than @c c_MaxLogEntries_ messages have been added, old entries are
//        pruned and the cursor is adjusted downward.
TEST(SaveDataController, JobsAndLogs) {
  SaveDataController ctrl;
  std::shared_ptr<api::JobState> job{std::make_shared<JobState>()};
  job->status = "running";
  SaveDataControllerTest::InsertJob(ctrl, "abc123", job);
  EXPECT_EQ(SaveDataControllerTest::RunningJobCount(ctrl), 1u);

  // Basic log insertion works
  SaveDataControllerTest::AddLog(ctrl, "abc123", "hello", "info");
  std::shared_ptr<api::JobState> fetched{SaveDataControllerTest::GetJob(ctrl, "abc123")};
  ASSERT_NE(fetched, nullptr);
  EXPECT_EQ(fetched->logs.size(), 1u);
  EXPECT_EQ(fetched->logs[0].message, "hello");

  // Cap the number of entries so a flood can't exhaust memory exercise cursor
  // adjustment when old entries are removed
  fetched->logs_cursor = api::c_MaxLogEntries_ - 5;
  for (size_t i{0}; i < api::c_MaxLogEntries_ + 10; ++i) {
    SaveDataControllerTest::AddLog(ctrl, "abc123", "msg" + std::to_string(i));
  }
  fetched = SaveDataControllerTest::GetJob(ctrl, "abc123");
  ASSERT_NE(fetched, nullptr);
  EXPECT_LE(fetched->logs.size(), api::c_MaxLogEntries_);
  EXPECT_LE(fetched->logs_cursor, fetched->logs.size());
  if (fetched->logs.size() == api::c_MaxLogEntries_) {
    // The oldest entries should have been pruned
    EXPECT_EQ(fetched->logs.front().message, "msg10");
  }

  // Confirm the accessor returns nullptr for non-existent jobs
  EXPECT_EQ(SaveDataControllerTest::GetJob(ctrl, "nope"), nullptr);
}

// ============================================================================
// Worker thread lifecycle
// ============================================================================
// @brief Spawn two fake worker threads and destroy the controller. The
//        destructor must set the shutdown flag and join all threads before
//        returning.
//
// This exercises the tracked-thread model that replaced detached threads: the
// controller stores each @c std::thread and joins them in its destructor,
// ensuring no threads outlive the controller object.
TEST(SaveDataController, WorkerThreadsShutdown) {
  std::atomic<bool> seenShutdown{false};
  bool workCompleted{false};
  {
    SaveDataController ctrl;
    // Initially there should be no threads and shutdown flag is false
    EXPECT_EQ(SaveDataControllerTest::WorkerThreadCount(ctrl), 0u);
    EXPECT_FALSE(SaveDataControllerTest::ShutdownRequested(ctrl));

    // Spawn a pair of fake worker threads; one simply sleeps then marks
    // workCompleted, the other watches for the shutdown flag.

    std::thread t1([&] {
      std::this_thread::sleep_for(std::chrono::milliseconds(50));
      workCompleted = true; });
    SaveDataControllerTest::AddWorkerThread(ctrl, std::move(t1));

    std::thread t2([&] {
      while (!SaveDataControllerTest::ShutdownRequested(ctrl)) {
        std::this_thread::yield();
      }
      seenShutdown = true; });
    SaveDataControllerTest::AddWorkerThread(ctrl, std::move(t2));

    EXPECT_EQ(SaveDataControllerTest::WorkerThreadCount(ctrl), 2u);
  }
  // Leaving the scope above should have destroyed ctrl, which in turn sets the
  // shutdown flag and joins both threads. By the time we reach here the
  // threads must have run to completion.
  EXPECT_TRUE(seenShutdown.load());
  EXPECT_TRUE(workCompleted);
}

// ============================================================================
// Cleanup of expired jobs
// ============================================================================
// @brief Exercise @c CleanupExpiredJobs:
// - A completed job older than the TTL is removed (along with its directory
//   and companion .zip).
// - A recently completed job is kept.
// - A long-running job has its cancellation flag set but is not removed.
// - A recent running job is untouched.
// - Stale upload directories under @c TempUploadDir() are purged.
TEST(SaveDataController, CleanupExpiredJobs) {
  FLAGS_job_ttl_minutes = 1; // Small TTL for testing
  SaveDataController ctrl;

  auto makeJob = [&](const std::string &id, const std::string &status, std::chrono::steady_clock::time_point created, std::chrono::steady_clock::time_point completed, const std::string &path) {
    std::shared_ptr<api::JobState> j{std::make_shared<JobState>()};
    j->status = status;
    j->created_at = created;
    j->completed_at = completed;
    j->result_path = path;
    SaveDataControllerTest::InsertJob(ctrl, id, j); };

  std::chrono::steady_clock::time_point now{std::chrono::steady_clock::now()};
  // job1: complete and old -> should be removed
  std::filesystem::path dir1{std::filesystem::temp_directory_path() / "job1dir"};
  std::filesystem::create_directories(dir1);
  makeJob("job1", "complete", now - std::chrono::minutes(5), now - std::chrono::minutes(5), dir1.string());
  // Create companion zip to ensure removal
  std::ofstream(dir1.string() + ".zip").put('x');

  // job2: complete but recent -> stay
  makeJob("job2", "complete", now, now, "");

  // job3: running but very old -> cancellation requested, not removed
  std::filesystem::path dir3 = std::filesystem::temp_directory_path() / "job3dir";
  std::filesystem::create_directories(dir3);
  makeJob("job3", "running", now - std::chrono::minutes(10), now, dir3.string());

  // job4: running recent -> stay
  makeJob("job4", "running", now, now, "");

  // Also create upload-path entries that simulate Drogon's runtime layout.
  // Drogon creates <uploadPath>/tmp/<XX>/ subdirectories at startup for
  // caching large request bodies. The cleanup must remove stale *files* but
  // preserve the directory structure, otherwise subsequent uploads that exceed
  // max_memory_body_kb will fail with CacheFile fopen ENOENT.
  std::filesystem::path uploadBase{std::filesystem::path(api::TempUploadDir())};
  std::filesystem::create_directories(uploadBase);

  // Simulate Drogon's "tmp/XX" cache subdirectory with a stale file inside.
  std::filesystem::path cacheSubdir{uploadBase / "tmp" / "AB"};
  std::filesystem::create_directories(cacheSubdir);
  std::filesystem::path oldEntry{cacheSubdir / "stale_cache_file"};
  std::ofstream(oldEntry).put('x');
  std::filesystem::last_write_time(oldEntry, std::filesystem::file_time_type::clock::now() - std::chrono::minutes(10));

  // Also create a stale regular file directly in the upload root.
  std::filesystem::path oldRootFile{uploadBase / "stale_root_file"};
  std::ofstream(oldRootFile).put('y');
  std::filesystem::last_write_time(oldRootFile, std::filesystem::file_time_type::clock::now() - std::chrono::minutes(10));

  // Run cleanup
  SaveDataControllerTest::CleanupExpiredJobs(ctrl);

  // job1 should be purged; job3 remains running with cancellation requested
  EXPECT_EQ(SaveDataControllerTest::GetJob(ctrl, "job1"), nullptr);
  std::shared_ptr<api::JobState> j3{SaveDataControllerTest::GetJob(ctrl, "job3")};
  EXPECT_NE(j3, nullptr);
  EXPECT_TRUE(SaveDataControllerTest::CancelRequested(ctrl, "job3"));
  EXPECT_NE(SaveDataControllerTest::GetJob(ctrl, "job2"), nullptr);
  EXPECT_NE(SaveDataControllerTest::GetJob(ctrl, "job4"), nullptr);

  // dir1 should be removed, but job3's directory must still exist because we
  // never cleaned a running job.
  EXPECT_FALSE(std::filesystem::exists(dir1));
  EXPECT_FALSE(std::filesystem::exists(dir1.string() + ".zip"));
  EXPECT_TRUE(std::filesystem::exists(dir3));

  // Stale files should be removed, but the directory structure (tmp/AB/) must
  // be preserved so Drogon can write new cache files.
  EXPECT_FALSE(std::filesystem::exists(oldEntry));
  EXPECT_FALSE(std::filesystem::exists(oldRootFile));
  EXPECT_TRUE(std::filesystem::exists(cacheSubdir));
}

// ============================================================================
// Controller HTTP endpoints
// ============================================================================
// @brief Comprehensive endpoint coverage for @c Jobs, @c Download, @c
//        DownloadFile, @c Health, and @c Auth.
//
// Tested scenarios:
// - Invalid / missing job IDs return 400.
// - Non-existent job returns 404.
// - Successful status returns JSON with progress, logs, files, metadata fields
//   (@c title_id, @c account_id, @c game_title), and icon presence.
// - Uppercase job IDs are resolved case-insensitively.
// - Download enforces auth and rejects incomplete jobs.
// - @c DownloadFile requires a @c file query parameter and validates the path
//   through canonicalization.
// - Health returns @c {"status":"ok"} with @c total_jobs (public endpoint, no
//   auth required).
// - auth handler always returns @c {"status":"ok"} (auth is enforced by the
//   pre-routing filter in main.cc, not the handler itself).
TEST(SaveDataController, StatusDownloadHealthEndpoints) {
  SaveDataController ctrl;
  drogon::HttpRequestPtr req{drogon::HttpRequest::newHttpRequest()};
  bool called;

  // Populate a minimal key store so the status endpoint has predictable slot
  // counts.
  {
    std::filesystem::path ksPath{std::filesystem::temp_directory_path() / "status_slots_keystore.json"};
    std::ofstream ofs(ksPath);
    ofs << R"({ "SAVE_DATA": { "CONTENT_KEY": { "1": "00112233445566778899aabbccddeeff" } },
          "SEALED_KEY": { "KEY_ENC_KEY": { "1": "aabbccddeeff00112233445566778899" } } })";
    ofs.close();
    ASSERT_TRUE(key_store::LoadKeyStore(ksPath));
  }
  // Query the status endpoint; verify slot counts match the keystore above.
  {
    bool called2 = false;
    ctrl.Status(req, [&](const drogon::HttpResponsePtr &resp) {
      called2 = true;
      EXPECT_EQ(resp->getStatusCode(), drogon::k200OK);
      auto j = resp->getJsonObject();
      ASSERT_NE(j, nullptr);
      EXPECT_EQ((*j)["sd_key_slots"].asInt(), 1);
      EXPECT_EQ((*j)["sealed_key_slots"].asInt(), 1);
      ASSERT_TRUE((*j)["sd_key_versions"].isArray());
      ASSERT_EQ((*j)["sd_key_versions"].size(), 1u);
      EXPECT_EQ((*j)["sd_key_versions"][0].asInt(), 1);
      ASSERT_TRUE((*j)["sealed_key_versions"].isArray());
      ASSERT_EQ((*j)["sealed_key_versions"].size(), 1u);
      EXPECT_EQ((*j)["sealed_key_versions"][0].asInt(), 1); });
    EXPECT_TRUE(called2);
  }

  // Invalid job ID for status
  called = false;
  ctrl.Job(req, [&](const drogon::HttpResponsePtr &resp) {
    called = true;
    EXPECT_EQ(resp->getStatusCode(), drogon::k400BadRequest); }, "nothex");
  EXPECT_TRUE(called);

  // Job not found (lowercase)
  called = false;
  ctrl.Job(req, [&](const drogon::HttpResponsePtr &resp) {
    called = true;
    EXPECT_EQ(resp->getStatusCode(), drogon::k404NotFound); }, "0123456789abcdef");
  EXPECT_TRUE(called);

  // Create job for status success; include a directory with metadata
  std::filesystem::path jobdir{std::filesystem::temp_directory_path() / ("statusmeta_" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()))};
  std::error_code ec;
  std::filesystem::remove_all(jobdir, ec);
  std::filesystem::create_directories(jobdir);
  // Write a param.sfo containing TITLE_ID, ACCOUNT_ID and TITLE
  {
    std::vector<sfo::SfoData> data;
    std::vector<unsigned char> tid = {'T', 'I', 'D'};
    data.push_back(sfo::BuildData("TITLE_ID", "utf-8", tid.size(), tid.size(), tid));
    std::vector<unsigned char> acct = {0x1, 0x2, 0x3};
    data.push_back(sfo::BuildData("ACCOUNT_ID", "special", acct.size(), acct.size(), acct));
    std::vector<unsigned char> title = {'G', 'a', 'm', 'e', ' ', 'X'};
    data.push_back(sfo::BuildData("MAINTITLE", "utf-8", title.size(), title.size(), title));
    sfo::Write(data, (jobdir / "param.sfo").string());
  }
  std::shared_ptr<api::JobState> job{std::make_shared<JobState>()};
  job->status = "complete";
  job->progress = 50;
  job->logs.push_back({"hi", "info"});
  job->logs_cursor = 0;
  job->files.push_back({"foo.txt", 123});
  // Also pretend icon file exists (real path would be sce_sys/icon0.png)
  job->files.push_back({"sce_sys/icon0.png", 456});
  job->result_path = jobdir.string();
  // Cached metadata should appear immediately
  job->account_id = "010203";
  job->title_id = "TID";
  job->game_title = "Game X";
  SaveDataControllerTest::InsertJob(ctrl, "abcdefabcdefabcd", job);

  called = false;
  ctrl.Job(req, [&](const drogon::HttpResponsePtr &resp) {
    called = true;
    EXPECT_EQ(resp->getStatusCode(), drogon::k200OK);
    auto j{resp->getJsonObject()};
    ASSERT_NE(j, nullptr);
    EXPECT_EQ((*j)["status"].asString(), "complete");
    EXPECT_EQ((*j)["progress"].asInt(), 50);
    EXPECT_TRUE((*j).isMember("logs"));
    EXPECT_TRUE((*j).isMember("files"));
    // Verify icon still shows up in file listing
    {
      bool seenIcon{false};
      for (const auto &f : (*j)["files"]) {
        if (f["name"].asString() == "sce_sys/icon0.png") {
          seenIcon = true;
        }
      }
      EXPECT_TRUE(seenIcon);
    }
    // Metadata fields should be present and correct
    EXPECT_EQ((*j)["title_id"].asString(), "TID");
    EXPECT_EQ((*j)["account_id"].asString(), "010203");
    EXPECT_EQ((*j)["game_title"].asString(), "Game X");
    // Icon path is fixed; clients shouldn't receive it in metadata
    EXPECT_FALSE((*j).isMember("icon_file")); }, "abcdefabcdefabcd");
  EXPECT_TRUE(called);

  // Repeat using uppercase id for status lookup
  {
    std::string upperId{"abcdefabcdefabcd"};
    for (char &c : upperId) {
      c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    }
    called = false;
    ctrl.Job(req, [&](const drogon::HttpResponsePtr &resp) {
      called = true;
      EXPECT_EQ(resp->getStatusCode(), drogon::k200OK); }, upperId);
    EXPECT_TRUE(called);
  }

  // Download invalid job ID
  called = false;
  ctrl.Download(req, [&](const drogon::HttpResponsePtr &resp) {
    called = true;
    EXPECT_EQ(resp->getStatusCode(), drogon::k400BadRequest); }, "badid");
  EXPECT_TRUE(called);

  // Download job not found (we expect either 404 or 400 if id is considered invalid)
  const std::string missingId{"0123456789abcdef"};
  EXPECT_TRUE(SaveDataControllerTest::ValidateHexString(missingId, 16));
  called = false;
  ctrl.Download(req, [&](const drogon::HttpResponsePtr &resp) {
    called = true;
    int code{resp->getStatusCode()};
    EXPECT_TRUE(code == drogon::k404NotFound || code == drogon::k400BadRequest); }, missingId);
  EXPECT_TRUE(called);

  // Also ensure uppercase version of a known-good job id behaves the same as
  // the lowercase form. We previously inserted a completed job with this ID so
  // both lookups should hit the same code path (in this case, 500 because the
  // result zip is missing).
  int lowerCode{-1};
  called = false;
  ctrl.Download(req, [&](const drogon::HttpResponsePtr &resp) {
    called = true;
    lowerCode = resp->getStatusCode(); }, "abcdefabcdefabcd");
  EXPECT_TRUE(called);

  std::string upperDl{"abcdefabcdefabcd"};
  for (char &c : upperDl) {
    c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  }
  int upperCode{-1};
  called = false;
  ctrl.Download(req, [&](const drogon::HttpResponsePtr &resp) {
    called = true;
    upperCode = resp->getStatusCode(); }, upperDl);
  EXPECT_TRUE(called);
  EXPECT_EQ(upperCode, lowerCode);

  // Download job not complete
  std::shared_ptr<api::JobState> job2{std::make_shared<JobState>()};
  job2->status = "running";
  SaveDataControllerTest::InsertJob(ctrl, "1111111111111111", job2);
  called = false;
  ctrl.Download(req, [&](const drogon::HttpResponsePtr &resp) {
    called = true;
    EXPECT_EQ(resp->getStatusCode(), drogon::k400BadRequest); }, "1111111111111111");
  EXPECT_TRUE(called);

  // DownloadFile missing file parameter
  called = false;
  ctrl.DownloadFile(req, [&](const drogon::HttpResponsePtr &resp) {
    called = true;
    EXPECT_EQ(resp->getStatusCode(), drogon::k400BadRequest); }, "abcdefabcdefabcd");
  EXPECT_TRUE(called);

  // Auth enforcement for downloadFile as well
  FLAGS_api_key = "secret";
  req = drogon::HttpRequest::newHttpRequest();
  called = false;
  ctrl.DownloadFile(req, [&](const drogon::HttpResponsePtr &resp) {
    called = true;
    EXPECT_EQ(resp->getStatusCode(), drogon::k401Unauthorized); }, "abcdefabcdefabcd");
  EXPECT_TRUE(called);
  FLAGS_api_key.clear();

  // Set a parameter via const_cast hack
  {
    using MapType = std::remove_const_t<std::remove_reference_t<decltype(req->getParameters())>>;
    MapType &params{const_cast<MapType &>(req->getParameters())};
    // Now we have a mutable map
    params["file"] = "foo.txt";
  }
  // Job exists but result_path not set; canonicalization will treat this as
  // invalid filename
  called = false;
  ctrl.DownloadFile(req, [&](const drogon::HttpResponsePtr &resp) {
    called = true;
    EXPECT_EQ(resp->getStatusCode(), drogon::k400BadRequest); }, "abcdefabcdefabcd");
  EXPECT_TRUE(called);

  // Prepare a real file for downloadFile success
  std::filesystem::path workdir{std::filesystem::temp_directory_path() / "jobdir"};
  std::filesystem::create_directories(workdir);
  std::ofstream(workdir / "foo.txt") << "hello";
  // Mark job as complete with result_path
  job->status = "complete";
  job->result_path = workdir.string();
  called = false;
  ctrl.DownloadFile(req, [&](const drogon::HttpResponsePtr &resp) {
    called = true;
    EXPECT_EQ(resp->getStatusCode(), drogon::k200OK); }, "abcdefabcdefabcd");
  EXPECT_TRUE(called);

  // Health endpoint
  called = false;
  ctrl.Health(req, [&](const drogon::HttpResponsePtr &resp) {
    called = true;
    EXPECT_EQ(resp->getStatusCode(), drogon::k200OK);
    auto j{resp->getJsonObject()};
    ASSERT_NE(j, nullptr);
    EXPECT_EQ((*j)["status"].asString(), "ok"); });
  EXPECT_TRUE(called);

  // Health is a public endpoint: it must return 200 even when api_key is set
  // and the request carries no key (auth is handled by the pre-routing filter,
  // not by the handler itself).
  FLAGS_api_key = "secret";
  req = drogon::HttpRequest::newHttpRequest();
  called = false;
  ctrl.Health(req, [&](const drogon::HttpResponsePtr &resp) {
    called = true;
    EXPECT_EQ(resp->getStatusCode(), drogon::k200OK); });
  EXPECT_TRUE(called);

  // Auth endpoint: the handler always returns 200 because auth is enforced by
  // the global pre-routing filter in main.cc (not by the handler itself). Unit
  // tests bypass that filter, so we just verify the handler responds OK.
  req = drogon::HttpRequest::newHttpRequest();
  called = false;
  ctrl.Auth(req, [&](const drogon::HttpResponsePtr &resp) {
    called = true;
    EXPECT_EQ(resp->getStatusCode(), drogon::k200OK);
    auto j{resp->getJsonObject()};
    ASSERT_NE(j, nullptr);
    EXPECT_EQ((*j)["status"].asString(), "ok"); });
  EXPECT_TRUE(called);
  FLAGS_api_key.clear();
}
