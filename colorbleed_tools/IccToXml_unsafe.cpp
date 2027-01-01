/*!
 *  @file IccToXml_unsafe.cpp
 *  @brief Sandboxed Unsafe ICC Blob Reader
 *  @author David Hoyt
 *  @date 28 FEB 2026
 *  @version 6.0.1
 *
 *  Fork-isolated ICC->XML conversion using vanilla (unpatched) iccDEV.
 *  Each profile operation runs in a child process with resource limits.
 *  Library crashes are caught and reported as security findings.
 *
 *  This program is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 3 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program. If not, see <http://www.gnu.org/licenses/>.
 *
 *  @section CHANGES
 *  - 12/06/2021, h02332: Initial commit
 *  - 28/02/2026, h02332: Fork/exec sandbox isolation
 *  - 10/03/2026, h02332: Diagnostic XML fallback for malformed profiles
 *
 */

#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <unistd.h>
#include <climits>
#include <cstdlib>
#include "IccTagXmlFactory.h"
#include "IccMpeXmlFactory.h"
#include "IccProfileXml.h"
#include "IccIO.h"
#include "IccProfLibVer.h"
#include "IccLibXMLVer.h"
#define COLORBLEED_SKIP_XML_PREFLIGHT
#include "ColorBleedPreflight.h"
#include "ColorBleedSandbox.h"
#include "ColorBleedDiagnosticXml.h"
#include "ColorBleedConversionDiagnostics.h"

// Global state for signal recovery -- write partial XML on crash
static std::string* g_xml_output = nullptr;
static char         g_dst_path[PATH_MAX] = {0};

static constexpr int kExitUsage = 64;
static constexpr int kExitNoInput = 66;

static bool IsHelpFlag(const char* arg) {
  return arg && (!strcmp(arg, "-h") || !strcmp(arg, "--help"));
}

static void PrintUsage() {
  printf("IccToXml_unsafe built with IccProfLib Version " ICCPROFLIBVER ", IccLibXML Version " ICCLIBXMLVER "\n");
  printf("Copyright (c) 2021-2026 David H Hoyt LLC\n");
  printf("Usage: IccToXml_unsafe src_icc_profile dest_xml_file [--diagnostics]\n");
  printf("       IccToXml_unsafe src_icc_profile --inspect-only\n");
  printf("  --diagnostics  log input geometry, conversion stages, time, and memory to stderr\n");
  printf("  --inspect-only  report raw ICC structure without library conversion\n");
  printf("  Sandboxed: fork-isolated with ASan/UBSan recoverable mode\n");
  printf("\n");
}

static void WritePartialOutput(bool crashed = true) {
  if (!g_xml_output || g_xml_output->empty() || g_dst_path[0] == '\0') return;

  g_xml_output->append(crashed ?
      "\n<!-- [ColorBleed] XML TRUNCATED: library crash during conversion -->\n" :
      "\n<!-- [ColorBleed] XML INCOMPLETE: ToXml returned false -->\n");

  int fd = open(g_dst_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd >= 0) {
    FILE* f = fdopen(fd, "wb");
    if (f) {
      size_t written = fwrite(g_xml_output->c_str(), 1, g_xml_output->size(), f);
      int close_result = fclose(f);
      if (written == g_xml_output->size() && close_result == 0) {
        fprintf(stderr, "[ColorBleed] Wrote %zu bytes of partial XML to %s\n",
                g_xml_output->size(), g_dst_path);
      } else {
        fprintf(stderr, "[ColorBleed] Partial XML write/close failed: %zu of %zu bytes to %s\n",
                written, g_xml_output->size(), g_dst_path);
      }
    } else {
      close(fd);
    }
  }
}

static void WritePartialOutputOnCrash() {
  WritePartialOutput(true);
}

static bool IsXmlInput(const char* path) {
  int fd = open(path, O_RDONLY);
  if (fd < 0) return false;
  unsigned char prefix[512] = {};
  ssize_t count = read(fd, prefix, sizeof(prefix));
  close(fd);
  if (count <= 0) return false;
  size_t size = static_cast<size_t>(count);
  if (size >= 40 && !memcmp(prefix + 36, "acsp", 4)) return false;
  size_t offset = 0;
  if (size >= 3 && !memcmp(prefix, "\xef\xbb\xbf", 3)) offset = 3;
  while (offset < size && (prefix[offset] == ' ' || prefix[offset] == '\t' ||
                          prefix[offset] == '\r' || prefix[offset] == '\n')) {
    ++offset;
  }
  return (size - offset >= 5 && !memcmp(prefix + offset, "<?xml", 5)) ||
         (size - offset >= 11 && !memcmp(prefix + offset, "<IccProfile", 11));
}

int main(int argc, char* argv[])
{
  if (argc == 2 && IsHelpFlag(argv[1])) {
    PrintUsage();
    return 0;
  }

  if (argc != 3 && argc != 4) {
    PrintUsage();
    return kExitUsage;
  }
  const bool inspect_only = argc == 3 && !strcmp(argv[2], "--inspect-only");
  const bool diagnostics = inspect_only ||
                           (argc == 4 && !strcmp(argv[3], "--diagnostics"));
  if (argc == 4 && !diagnostics) {
    PrintUsage();
    return kExitUsage;
  }

  // Validate output path (traversal, symlinks, system directories)
  std::string safe_dst = inspect_only ? "" : ValidateOutputPath(argv[2]);
  if (!inspect_only && safe_dst.empty()) {
    return kExitUsage;
  }

  // Validate input path
  char resolved_src[PATH_MAX];
  if (!realpath(argv[1], resolved_src)) {
    fprintf(stderr, "[ColorBleed] Cannot resolve input path: %s\n", argv[1]);
    return kExitNoInput;
  }
  struct stat input_stat = {};
  if (stat(resolved_src, &input_stat) != 0 || !S_ISREG(input_stat.st_mode)) {
    fprintf(stderr, "[ColorBleed] ERROR: input must be a regular ICC file: %s\n",
            resolved_src);
    return kExitNoInput;
  }
  const char* src_path = resolved_src;
  const char* dst_path = safe_dst.c_str();

  if (IsXmlInput(src_path)) {
    fprintf(stderr, "[ColorBleed] ERROR: input contains XML; use iccFromXml_unsafe "
                    "to import it. No binary ICC diagnostics were generated.\n");
    return 65;
  }

  printf("[ColorBleed] ICC->XML %s\n",
         inspect_only ? "inspection" : "sandboxed conversion");
  printf("[ColorBleed] Input:  %s\n", src_path);
  if (!inspect_only) printf("[ColorBleed] Output: %s\n", dst_path);

  // Pre-flight validation (pure binary read, no iccDEV calls)
  PreflightResult preflight = PreflightValidateICC(src_path);
  preflight.Report(src_path);
  ColorBleedReportIccGeometry(src_path, diagnostics);
  if (inspect_only) {
    printf("[ColorBleed] Raw ICC inspection complete; no XML was created\n");
    return 0;
  }

  SandboxLimits limits;
  limits.max_mem_mb  = 4096;
  limits.max_cpu_sec = 120;
  limits.max_fsize_mb = 512;
  limits.max_wall_sec = 30;

  // Tighten resource limits for profiles with critical pre-flight warnings
  if (preflight.worst == PreflightSeverity::CRITICAL) {
    limits.max_cpu_sec  = 30;   // reduce CPU budget for suspicious profiles
    limits.max_fsize_mb = 128;  // reduce output budget
    limits.max_wall_sec = 15;
  }
  if (diagnostics) {
    fprintf(stderr, "[ColorBleed] [diag] limits memory_mb=%zu cpu_sec=%zu "
                    "output_mb=%zu wall_sec=%zu strict_sanitizers=%s\n",
            limits.max_mem_mb, limits.max_cpu_sec, limits.max_fsize_mb,
            limits.max_wall_sec, ColorBleedStrictSanitizers() ? "yes" : "no");
  }

  // CRITICAL pre-flight = known dangerous patterns (SBO, HBO, unterminated strings).
  // Route to diagnostic XML instead of risking ASAN errors in ToXml().
  if (preflight.worst == PreflightSeverity::CRITICAL) {
    fprintf(stderr, "[ColorBleed] CRITICAL pre-flight -- routing to diagnostic XML\n");
    std::string diagXml;
    std::string reason = "Pre-flight CRITICAL:";
    for (const auto& w : preflight.warnings) {
      if (w.severity == PreflightSeverity::CRITICAL) {
        reason += " [" + std::string(w.heuristic) + "] " + std::string(w.message) + ";";
      }
    }
    if (GenerateDiagnosticXml(src_path, diagXml, reason.c_str())) {
      int dfd = open(safe_dst.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
      if (dfd >= 0) {
        FILE* df = fdopen(dfd, "wb");
        if (df) {
          size_t dw = fwrite(diagXml.c_str(), 1, diagXml.size(), df);
          int close_result = fclose(df);
          if (dw == diagXml.size() && close_result == 0) {
            printf("[ColorBleed] Diagnostic XML written (%zu bytes) -> %s\n",
                   diagXml.size(), safe_dst.c_str());
            printf("[ColorBleed] CRITICAL pre-flight: ToXml skipped to prevent ASAN errors\n");
            return 6;
          }
        } else {
          close(dfd);
        }
      }
    }
    fprintf(stderr, "[ColorBleed] ERROR: diagnostic XML generation or write failed\n");
    return 2;
  }

  SandboxResult result = RunSandboxed([&]() -> int {
    ColorBleedConversionTrace trace(diagnostics);
    trace.Mark("factory-registration-enter");
    CIccTagCreator::PushFactory(new CIccTagXmlFactory());
    CIccMpeCreator::PushFactory(new CIccMpeXmlFactory());
    trace.Mark("factory-registration-complete");

    CIccProfileXml profile;
    CIccFileIO srcIO;

    trace.Mark("input-open-enter");
    if (!srcIO.Open(src_path, "r")) {
      fprintf(stderr, "Unable to open '%s'\n", src_path);
      trace.Mark("input-open-failed");
      return 1;
    }
    trace.Mark("input-open-complete");

    trace.Mark("profile-read-enter");
    if (!profile.Read(&srcIO)) {
      trace.Mark("profile-read-failed");
      fprintf(stderr, "Unable to read '%s' -- generating diagnostic XML from raw binary\n", src_path);
      srcIO.Close();

      // Generate diagnostic XML from raw binary analysis
      std::string diagXml;
      if (GenerateDiagnosticXml(src_path, diagXml, "iccDEV CIccProfile::Read() returned false")) {
        int dfd = open(dst_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (dfd >= 0) {
          FILE* df = fdopen(dfd, "wb");
          if (df) {
            size_t dw = fwrite(diagXml.c_str(), 1, diagXml.size(), df);
            int close_result = fclose(df);
            if (dw == diagXml.size() && close_result == 0) {
              fprintf(stderr, "[ColorBleed] Diagnostic XML written (%zu bytes) -> %s\n",
                      diagXml.size(), dst_path);
              printf("[ColorBleed] DIAGNOSTIC MODE: profile malformed, raw analysis written\n");
              return 6; // Distinct exit code: diagnostic mode
            }
          } else {
            close(dfd);
          }
        }
        fprintf(stderr, "[ColorBleed] Failed to write diagnostic XML to %s\n", dst_path);
      }
      return 2;
    }
    trace.Mark("profile-read-complete");
    if (diagnostics) {
      fprintf(stderr, "[ColorBleed] [diag] loaded_tag_entries=%zu\n",
              profile.m_Tags.size());
    }

    // Set up global state for crash recovery
    static std::string xml;
    xml.clear();
    g_xml_output = &xml;
    snprintf(g_dst_path, sizeof(g_dst_path), "%s", dst_path);
    SetCrashRecoveryCallback(WritePartialOutputOnCrash);

    trace.Mark("to-xml-enter");
    if (!profile.ToXml(xml)) {
      trace.Mark("to-xml-failed");
      SetCrashRecoveryCallback(nullptr);
      fprintf(stderr, "Unable to convert '%s' to xml\n", src_path);
      // Still try to write whatever we got
      WritePartialOutput(false);
      g_xml_output = nullptr;
      return 3;
    }
    trace.Mark("to-xml-complete");
    SetCrashRecoveryCallback(nullptr);
    if (diagnostics) {
      fprintf(stderr, "[ColorBleed] [diag] xml_output_bytes=%zu\n", xml.size());
    }

    // Clean path -- write full output with restricted permissions
    trace.Mark("output-write-enter");
    int fd = open(dst_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
      fprintf(stderr, "Unable to open '%s'\n", dst_path);
      g_xml_output = nullptr;
      return 4;
    }
    FILE* f = fdopen(fd, "wb");
    if (!f) {
      close(fd);
      fprintf(stderr, "Unable to open '%s'\n", dst_path);
      g_xml_output = nullptr;
      return 4;
    }

    size_t written = fwrite(xml.c_str(), 1, xml.size(), f);
    int close_result = fclose(f);
    g_xml_output = nullptr;

    if (written == xml.size() && close_result == 0) {
      trace.Mark("output-write-complete");
      printf("XML successfully created (%zu bytes)\n", xml.size());
      printf("[ColorBleed] Sanitize the outputs of Sensitive Information\n");
    } else {
      fprintf(stderr, "Unable to write '%s'\n", dst_path);
      return 5;
    }

    return 0;
  }, limits);

  // Exit code 6 = diagnostic mode (profile malformed, raw XML written successfully)
  if (result.exit_code == 6 && !result.timed_out && !result.oom_killed &&
      result.signal_num == 0) {
    printf("\n[ColorBleed] Diagnostic XML written (profile malformed, library Read failed)\n");
    printf("[ColorBleed] Output contains raw binary analysis -- NOT a valid ICC XML\n");
    return 6;
  }

  result.Report("ICC -> XML", src_path);

  if (result.SanitizerFinding()) {
    printf("[ColorBleed] FINDING: Profile triggered sanitizer report\n");
    printf("[ColorBleed] Exit code: %d\n", result.exit_code);
    return result.exit_code;
  }

  if (result.crashed) {
    printf("[ColorBleed] FINDING: Profile triggered library crash\n");
    printf("[ColorBleed] Exit code: %d  Signal: %s\n",
           result.exit_code, result.SignalName());
    return 100 + result.signal_num;
  }

  return result.exit_code;
}
