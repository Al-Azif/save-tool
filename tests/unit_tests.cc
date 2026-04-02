// This is an open source non-commercial project. Dear PVS-Studio, please check it.
// PVS-Studio Static Code Analyzer for C, C++, C#, and Java: https://pvs-studio.com

/*
 * File: unit_tests.cc
 *
 * Summary:
 *     Test harness entry-point.
 *
 * Description:
 *     Initialises Google Test and glog, handles coverage data flush and
 *     OpenSSL atexit crash avoidance.
 */

// C

// C++

// Other libraries
#include <glog/logging.h> // google::InitGoogleLogging, LOG
#include <gtest/gtest.h>  // testing::InitGoogleTest, RUN_ALL_TESTS

// This Project's

// Banned
#include "../external/banned/banned.h"

// ----------------------------------------------------------------------------
// Forward declarations for compiler-specific coverage flush functions. These
// symbols are provided by the coverage runtime library and are only available
// when the binary is compiled with the corresponding flags
// (-fprofile-instr-generate for Clang, --coverage / -fprofile-arcs for GCC).
// ----------------------------------------------------------------------------
#if defined(__clang__)
extern "C" void __llvm_profile_write_file(void);
#endif
#if defined(__GNUC__)
extern "C" void __gcov_flush(void);
#endif

/*
 * @brief Test-harness entry point.
 *
 * Initialises glog and Google Test, runs all registered tests, flushes
 * coverage profiling data, then terminates the process via @c _exit() to avoid
 * an OpenSSL atexit-handler crash.
 *
 * @param[in] argc Argument count forwarded to Google Test.
 * @param[in] argv Argument vector forwarded to Google Test and glog.
 * @return The process exit code produced by @c RUN_ALL_TESTS() - zero if every
 *         test passed, non-zero otherwise. Note: the return value is passed to
 *         @c _exit() rather than being returned to the C runtime.
 */
int main(int argc, char **argv) {
  google::InitGoogleLogging(argv[0]);
  ::testing::InitGoogleTest(&argc, argv);
  int result{RUN_ALL_TESTS()};

  // Coverage instrumentation writes its profile data when the process exits
  // via an atexit handler. Because we bypass normal exit below we must flush
  // the data manually. GCC and Clang use different runtime functions for this
  // (gcov vs llvm profile), so call the appropriate one depending on the
  // compiler that built the binary.
#if defined(__clang__)
  __llvm_profile_write_file();
#elif defined(__GNUC__)
  __gcov_flush();
#endif

  // Bypass normal exit so that OpenSSL's atexit cleanup handler (which can
  // crash due to library bugs or conflicts with coverage) never runs. We
  // already performed our own cleanup above by flushing coverage data.
  _exit(result);
}
