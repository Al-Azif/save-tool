/*
 * File: main.cc
 *
 * Summary:
 *     Application entry point for the Drogon web server.
 *
 * Description:
 *     Parses command-line flags, initialises logging, loads the cryptographic
 *     key store, configures the Drogon HTTP framework (listeners, threads,
 *     upload limits, security headers, static files), and runs the event loop.
 *
 * Responsibilities:
 *     - Command-line flag parsing (gflags)
 *     - Logging initialisation (glog)
 *     - Key store loading
 *     - Drogon configuration and startup
 *     - Pre-routing API key authentication
 *     - Security header injection
 */

// Self

// C

// C++
#include <csignal>    // SIGINT, SIGTERM, std::signal
#include <cstddef>    // size_t
#include <filesystem> // std::filesystem::canonical, std::filesystem::exists, std::filesystem::path
#include <functional> // std::function
#include <string>     // std::string
#include <thread>     // std::thread::hardware_concurrency

// Other libraries
#include <drogon/HttpAppFramework.h> // drogon::app
#include <drogon/HttpRequest.h>      // drogon::HttpRequestPtr
#include <drogon/HttpResponse.h>     // drogon::HttpResponse::newFileResponse, drogon::HttpResponse::newHttpResponse, drogon::HttpResponsePtr
#include <drogon/HttpTypes.h>        // drogon::Get, drogon::k401Unauthorized
#include <drogon/drogon_callbacks.h> // drogon::AdviceCallback, drogon::AdviceChainCallback
#include <gflags/gflags.h>           // DEFINE_int32, DEFINE_string
#include <glog/logging.h>            // google::InitGoogleLogging, google::InstallFailureSignalHandler, LOG
#include <trantor/utils/Logger.h>    // trantor::Logger::kWarn

// This Project's
#include "key_store.h"            // key_store::LoadKeyStore
#include "save_data_controller.h" // api::TempUploadDir

// Banned
#include "../external/banned/banned.h"

// ============================================================================
// Command-line flags
// ============================================================================

DEFINE_string(keys, "keys.json", "Path of the key file to load");
DEFINE_string(host, "0.0.0.0", "Address to bind the web server to");
DEFINE_int32(port, 8080, "Port for the web server");
DEFINE_string(webroot, "web", "Path to the static web files directory");
DEFINE_int32(threads, 0, "Number of IO threads (0 = auto-detect from hardware)");
DEFINE_int32(idle_timeout, 60, "Idle connection timeout in seconds");
DEFINE_int32(max_upload_mb, 512, "Maximum upload body size in MB");
DEFINE_int32(max_memory_body_kb, 256, "Maximum body size held in memory (KB); larger bodies are streamed to a temp file");
DEFINE_string(api_key, "", "Optional API key for simple auth; require X-Api-Key header if set");
DEFINE_int32(job_ttl_minutes, 30, "Minutes to keep completed jobs before cleanup");
DEFINE_int32(max_concurrent_jobs, 32, "Maximum number of concurrent jobs the server will run");

// ============================================================================
// Signal handling
// ============================================================================

/*
 * @brief Graceful-shutdown signal handler.
 *
 * Logs the signal number and asks Drogon to exit its event loop. Called by the
 * OS when SIGINT (Ctrl-C) or SIGTERM (systemd stop) is received.
 */
static void SignalHandler(int p_Signal) {
  LOG(INFO) << "Received signal " << p_Signal << ", shutting down...";
  drogon::app().quit();
}

// ============================================================================
// Entry point
// ============================================================================

int main(int argc, char *argv[]) {
  // --- Bootstrap gflags & glog ----------------------------------------------
  gflags::ParseCommandLineFlags(&argc, &argv, true);
  google::InitGoogleLogging(argv[0]);
  google::InstallFailureSignalHandler();

  // Install graceful shutdown handlers for SIGINT and SIGTERM.
  std::signal(SIGINT, SignalHandler);
  std::signal(SIGTERM, SignalHandler);

  // --- Load cryptographic key store -----------------------------------------
  if (!key_store::LoadKeyStore(FLAGS_keys)) {
    LOG(FATAL) << "Could not load key file: " << FLAGS_keys;
    return 1;
  }
  LOG(INFO) << "Key store loaded: " << FLAGS_keys;

  // --- Resolve the static web root ------------------------------------------
  // If the user-specified path does not exist, fall back to a `web/` directory
  // adjacent to the executable (common in Docker images where the binary is
  // installed to `/opt/app/bin/` and static files live at `/opt/app/web/`).
  std::string s_WebRoot{FLAGS_webroot};
  if (!std::filesystem::exists(s_WebRoot)) {
    std::filesystem::path s_ExePath{std::filesystem::canonical("/proc/self/exe").parent_path()};
    std::filesystem::path s_Alt{s_ExePath.parent_path() / "web"};
    if (std::filesystem::exists(s_Alt)) {
      s_WebRoot = s_Alt.string();
    } else {
      LOG(WARNING) << "Web root directory not found: " << s_WebRoot;
    }
  }
  LOG(INFO) << "Serving static files from: " << s_WebRoot;

  // --- Determine thread count -----------------------------------------------
  // 0 or negative -> auto-detect from hardware_concurrency(). A fallback of 4
  // is used when hardware_concurrency() returns 0 (e.g. inside some
  // containerised environments).
  int s_ThreadCount{FLAGS_threads};
  if (s_ThreadCount <= 0) {
    s_ThreadCount = static_cast<int>(std::thread::hardware_concurrency());
    if (s_ThreadCount <= 0) {
      s_ThreadCount = 4;
    }
  }

  const size_t s_MaxBodyBytes{static_cast<size_t>(FLAGS_max_upload_mb) * 1024 * 1024};
  const size_t s_MaxMemoryBodyBytes{static_cast<size_t>(FLAGS_max_memory_body_kb) * 1024};

  // --- Configure Drogon -----------------------------------------------------
  drogon::app()                                         //
      .setLogPath("")                                   // Disable Drogon's built-in file logging; we use glog.
      .setLogLevel(trantor::Logger::kWarn)              // Suppress Drogon info/debug noise.
      .addListener(FLAGS_host, FLAGS_port)              //
      .setDocumentRoot(s_WebRoot)                       //
      .setUploadPath(api::TempUploadDir())              //
      .setClientMaxBodySize(s_MaxBodyBytes)             //
      .setClientMaxMemoryBodySize(s_MaxMemoryBodyBytes) // Bodies larger than this are streamed to a temp file.
      .setThreadNum(s_ThreadCount)                      //
      .enableGzip(true)                                 // Compress responses for bandwidth savings.
      .setStaticFilesCacheTime(3600)                    // Cache static assets for 1 hour.
      .setIdleConnectionTimeout(FLAGS_idle_timeout)     // Drop idle keep-alive connections.
      .setKeepaliveRequestsNumber(100)                  // Cap requests per keep-alive connection.
      .enableSendfile(true)                             // Use sendfile(2) for large static files.
      .setImplicitPageEnable(false);                    // No automatic directory listings.

  // --- Request logging ------------------------------------------------------
  drogon::app().registerPreHandlingAdvice([](const drogon::HttpRequestPtr &p_Req) { LOG(INFO) << p_Req->methodString() << " " << p_Req->path() << " (" << p_Req->getPeerAddr().toIpPort() << ")"; });

  // --- Optional API-key authentication --------------------------------------
  // When --api_key is set, any request to /api/* that does not carry a
  // matching X-Api-Key header is rejected with 401 *before* the body is read.
  // This avoids wasting bandwidth on anonymous uploads.
  if (!FLAGS_api_key.empty()) {
    LOG(INFO) << "API key authentication enabled";

    drogon::app().registerPreRoutingAdvice([](const drogon::HttpRequestPtr &p_Req, drogon::AdviceCallback &&p_Callback, drogon::AdviceChainCallback &&p_Chain) {
      if (p_Req->path().rfind("/api/", 0) == 0) {
        // These endpoints are intentionally public: health is used by
        // monitoring/load-balancers; status is read by status.html without
        // requiring an API key.
        const std::string &s_Path{p_Req->path()};
        if (s_Path == "/api/health" || s_Path == "/api/status") {
          p_Chain();
          return;
        }
        const std::string p_Value{p_Req->getHeader("X-Api-Key")};
        if (p_Value != FLAGS_api_key) {
          drogon::HttpResponsePtr s_Resp{drogon::HttpResponse::newHttpResponse()};
          s_Resp->setStatusCode(drogon::k401Unauthorized);
          s_Resp->setBody("Unauthorized");
          p_Callback(s_Resp);
          return;
        }
      }
      p_Chain(); });
  }

  // --- Security headers (applied to every response) -------------------------
  drogon::app().registerPostHandlingAdvice([](const drogon::HttpRequestPtr &p_Req, const drogon::HttpResponsePtr &p_Resp) {
      p_Resp->addHeader("X-Content-Type-Options", "nosniff");
      p_Resp->addHeader("X-Frame-Options", "DENY");
      p_Resp->addHeader("Referrer-Policy", "strict-origin-when-cross-origin");
      p_Resp->addHeader("X-XSS-Protection", "1; mode=block");
      p_Resp->addHeader("Content-Security-Policy",
                        "default-src 'self'; "
                        "script-src 'self'; "
                        "style-src 'self'; "
                        "img-src 'self' data: blob:; "
                        "connect-src 'self'; "
                        "font-src 'self'; "
                        "object-src 'none'; "
                        "frame-ancestors 'none'");
      p_Resp->addHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()");
      // Prevent caching of API responses - they may contain decrypted data.
      if (p_Req->path().find("/api/") == 0) {
        p_Resp->addHeader("Cache-Control", "no-store");
      } });

  // --- Custom 404 page (SPA fallback) ---------------------------------------
  drogon::app().setCustom404Page(drogon::HttpResponse::newFileResponse(s_WebRoot + "/404.html"));

  // --- Explicit rewrites / friendly aliases ---------------------------------
  // Certain paths should load a specific HTML file rather than relying on the
  // static-file handler or the SPA fallback. This mirrors what an Apache
  // "mod_rewrite" rule would do but is implemented with simple Drogon
  // handlers. We only care about GET requests because the files are static
  // assets.
  {
    // Capture by value for lambdas below
    std::string s_Root{s_WebRoot};

    // Use the callback-style interface that Drogon expects. The lambda takes
    // the request and a callback object which we invoke immediately with the
    // static file response.
    drogon::app().registerHandler("/status", [s_Root](const drogon::HttpRequestPtr &, std::function<void(const drogon::HttpResponsePtr &)> &&p_Callback) { p_Callback(drogon::HttpResponse::newFileResponse(s_Root + "/status.html")); }, {drogon::Get});
    drogon::app().registerHandler("/auth", [s_Root](const drogon::HttpRequestPtr &, std::function<void(const drogon::HttpResponsePtr &)> &&p_Callback) { p_Callback(drogon::HttpResponse::newFileResponse(s_Root + "/auth.html")); }, {drogon::Get});
  }

  // --- Launch ---------------------------------------------------------------
  LOG(INFO) << "TODO_NAME Web Server starting on " << FLAGS_host << ":" << FLAGS_port << " (threads=" << s_ThreadCount << ", max_upload=" << FLAGS_max_upload_mb << "MB, max_memory_body=" << FLAGS_max_memory_body_kb << "KB, idle_timeout=" << FLAGS_idle_timeout << "s, job_ttl=" << FLAGS_job_ttl_minutes << "min, max_jobs=" << FLAGS_max_concurrent_jobs << ")";
  drogon::app().run();

  LOG(INFO) << "TODO_NAME Web Server stopped.";
  gflags::ShutDownCommandLineFlags();

  return 0;
}
