#ifndef COLORBLEED_CONVERSION_DIAGNOSTICS_H
#define COLORBLEED_CONVERSION_DIAGNOSTICS_H

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <libxml/xmlreader.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "ColorBleedPreflight.h"

size_t ColorBleedIccReallocAcceptedBytes();
size_t ColorBleedIccReallocCalls();
size_t ColorBleedIccReallocFailures();

// Diagnostics are observational. A failed probe never changes conversion status.
class ColorBleedConversionTrace {
 public:
  explicit ColorBleedConversionTrace(bool enabled) : enabled_(enabled) {
    clock_gettime(CLOCK_MONOTONIC, &start_);
    previous_ = start_;
  }

  void Mark(const char* stage) {
    if (!enabled_) return;
    timespec now = {};
    clock_gettime(CLOCK_MONOTONIC, &now);
    struct rusage usage = {};
    getrusage(RUSAGE_SELF, &usage);

    unsigned long long rss = 0, anonymous_rss = 0, stack = 0;
    FILE* status = fopen("/proc/self/status", "rb");
    if (status) {
      char line[160];
      while (fgets(line, sizeof(line), status)) {
        unsigned long long value = 0;
        if (sscanf(line, "VmRSS: %llu kB", &value) == 1) rss = value;
        if (sscanf(line, "RssAnon: %llu kB", &value) == 1) anonymous_rss = value;
        if (sscanf(line, "VmStk: %llu kB", &value) == 1) stack = value;
      }
      fclose(status);
    }

    fprintf(stderr,
            "[ColorBleed] [diag] stage=%s elapsed_ms=%lld delta_ms=%lld "
            "user_ms=%lld sys_ms=%lld peak_rss_kb=%ld rss_kb=%llu "
            "anonymous_rss_kb=%llu stack_mapping_kb=%llu "
            "minor_faults=%ld major_faults=%ld icc_realloc_calls=%zu "
            "icc_realloc_accepted_bytes=%zu icc_realloc_failures=%zu\n",
            stage, Milliseconds(start_, now), Milliseconds(previous_, now),
            TimevalMilliseconds(usage.ru_utime), TimevalMilliseconds(usage.ru_stime),
            usage.ru_maxrss, rss, anonymous_rss, stack,
            usage.ru_minflt, usage.ru_majflt,
            ColorBleedIccReallocCalls(), ColorBleedIccReallocAcceptedBytes(),
            ColorBleedIccReallocFailures());
    fflush(stderr);
    previous_ = now;
  }

 private:
  static long long Milliseconds(const timespec& before, const timespec& after) {
    const long long nanoseconds =
        (static_cast<long long>(after.tv_sec) - before.tv_sec) * 1000000000LL +
        (static_cast<long long>(after.tv_nsec) - before.tv_nsec);
    return nanoseconds / 1000000;
  }

  static long long TimevalMilliseconds(const timeval& value) {
    return static_cast<long long>(value.tv_sec) * 1000 + value.tv_usec / 1000;
  }

  bool enabled_;
  timespec start_ = {};
  timespec previous_ = {};
};

[[maybe_unused]] static void ColorBleedReportIccGeometry(const char* path, bool enabled) {
  if (!enabled) return;
  int fd = open(path, O_RDONLY);
  struct stat st = {};
  if (fd < 0 || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    fprintf(stderr, "[ColorBleed] [diag] ICC geometry unavailable\n");
    if (fd >= 0) close(fd);
    return;
  }
  fprintf(stderr, "[ColorBleed] [diag] ICC file_bytes=%lld\n",
          static_cast<long long>(st.st_size));
  uint8_t header[132];
  if (pread(fd, header, sizeof(header), 0) == sizeof(header)) {
    const uint32_t declared = ReadBE32(header);
    const uint32_t tags = ReadBE32(header + 128);
    char profile_class[5], color_space[5], pcs[5];
    SanitizeSig4(header + 12, profile_class);
    SanitizeSig4(header + 16, color_space);
    SanitizeSig4(header + 20, pcs);
    const uint64_t available = static_cast<uint64_t>(st.st_size);
    const uint64_t table_end = 132ULL + static_cast<uint64_t>(tags) * 12;
    fprintf(stderr,
            "[ColorBleed] [diag] ICC declared_bytes=%u trailing_bytes=%llu "
            "version=%u.%u class=%.4s color_space=%.4s pcs=%.4s "
            "tag_entries=%u tag_table_end=%llu tag_table_complete=%s\n",
            declared, available > declared ?
                static_cast<unsigned long long>(available - declared) : 0ULL,
            header[8], header[9] >> 4, profile_class, color_space, pcs, tags,
            static_cast<unsigned long long>(table_end),
            table_end <= available ? "yes" : "no");
    const uint64_t readable_entries = available >= 132 ? (available - 132) / 12 : 0;
    const uint64_t inspected = std::min<uint64_t>(
        std::min<uint64_t>(tags, readable_entries), 256);
    uint64_t max_tag_end = 0;
    uint32_t largest_tag = 0;
    uint64_t outside_file = 0;
    uint64_t read_entries = 0;
    for (uint64_t i = 0; i < inspected; ++i) {
      uint8_t entry[12];
      if (pread(fd, entry, sizeof(entry), 132 + i * 12) != sizeof(entry)) break;
      ++read_entries;
      const uint32_t offset = ReadBE32(entry + 4);
      const uint32_t size = ReadBE32(entry + 8);
      const uint64_t end = static_cast<uint64_t>(offset) + size;
      max_tag_end = std::max(max_tag_end, end);
      largest_tag = std::max(largest_tag, size);
      if (end > available) ++outside_file;
    }
    fprintf(stderr,
            "[ColorBleed] [diag] ICC tag_entries_inspected=%llu "
            "largest_tag_bytes=%u max_tag_end=%llu tags_past_file=%llu\n",
            static_cast<unsigned long long>(read_entries), largest_tag,
            static_cast<unsigned long long>(max_tag_end),
            static_cast<unsigned long long>(outside_file));
  } else {
    fprintf(stderr, "[ColorBleed] [diag] ICC header incomplete\n");
  }
  close(fd);
  fflush(stderr);
}

static bool ColorBleedDecimalAttribute(const xmlChar* value) {
  if (!value || !*value) return false;
  const unsigned char* p = value;
  if (*p == '+' || *p == '-') ++p;
  bool digits = false;
  while (*p >= '0' && *p <= '9') { digits = true; ++p; }
  if (*p == '.') {
    ++p;
    bool fraction = false;
    while (*p >= '0' && *p <= '9') { fraction = true; ++p; }
    if (!fraction) return false;
    digits = true;
  }
  if (!digits) return false;
  if (*p == 'e' || *p == 'E') {
    ++p;
    if (*p == '+' || *p == '-') ++p;
    bool exponent = false;
    while (*p >= '0' && *p <= '9') { exponent = true; ++p; }
    if (!exponent) return false;
  }
  return *p == 0;
}

// A streaming structure probe. It does not evaluate CalculatorElement or tag data.
[[maybe_unused]] static bool ColorBleedReportXmlGeometry(const char* path, bool enabled) {
  if (!enabled) return true;
  struct stat st = {};
  if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) {
    fprintf(stderr, "[ColorBleed] [diag] XML geometry unavailable\n");
    return false;
  }
  fprintf(stderr, "[ColorBleed] [diag] XML file_bytes=%lld\n",
          static_cast<long long>(st.st_size));

  xmlTextReaderPtr reader = xmlReaderForFile(
      path, nullptr,
      XML_PARSE_NONET | XML_PARSE_COMPACT | XML_PARSE_NOERROR | XML_PARSE_NOWARNING);
  if (!reader) {
    fprintf(stderr, "[ColorBleed] [diag] XML structure probe could not open reader\n");
    return false;
  }
  uint64_t elements = 0, tags = 0, calculators = 0, mpe = 0;
  uint64_t spectral = 0, spd = 0, observer = 0, invalid_numbers = 0;
  int first_calculator_line = 0;
  int tags_depth = -1;
  int max_depth = 0;
  int rc = 0;
  while ((rc = xmlTextReaderRead(reader)) == 1) {
    const int node_type = xmlTextReaderNodeType(reader);
    const int depth = xmlTextReaderDepth(reader);
    const xmlChar* name = xmlTextReaderConstLocalName(reader);
    if (node_type == XML_READER_TYPE_END_ELEMENT && tags_depth == depth &&
        name && xmlStrEqual(name, BAD_CAST "Tags")) {
      tags_depth = -1;
    }
    if (node_type != XML_READER_TYPE_ELEMENT) continue;
    ++elements;
    max_depth = std::max(max_depth, depth);
    if (!name) continue;
    if (tags_depth >= 0 && depth == tags_depth + 1) ++tags;
    if (depth == 1 && xmlStrEqual(name, BAD_CAST "Tags") &&
        !xmlTextReaderIsEmptyElement(reader)) {
      tags_depth = depth;
    }
    if (xmlStrEqual(name, BAD_CAST "CalculatorElement")) {
      ++calculators;
      if (!first_calculator_line) {
        first_calculator_line = xmlTextReaderGetParserLineNumber(reader);
      }
    }
    if (xmlStrEqual(name, BAD_CAST "MultiProcessElements")) ++mpe;
    if (xmlStrEqual(name, BAD_CAST "spectralViewingConditionsType")) ++spectral;
    const bool is_spd = xmlStrEqual(name, BAD_CAST "IlluminantSPD");
    const bool is_observer = xmlStrEqual(name, BAD_CAST "ObserverFuncs");
    if (is_spd) ++spd;
    if (is_observer) ++observer;
    if (is_spd || is_observer) {
      const char* names[] = {"start", "end", "steps"};
      for (const char* attribute : names) {
        xmlChar* value = xmlTextReaderGetAttribute(reader, BAD_CAST attribute);
        if (value && !ColorBleedDecimalAttribute(value)) {
          ++invalid_numbers;
          if (invalid_numbers <= 8) {
            char shown[33] = {};
            size_t length = strlen(reinterpret_cast<const char*>(value));
            size_t count = std::min(length, sizeof(shown) - 1);
            for (size_t i = 0; i < count; ++i) {
              unsigned char byte = value[i];
              shown[i] = byte >= 0x20 && byte <= 0x7e ? byte : '?';
            }
            fprintf(stderr,
                    "[ColorBleed] [diag] WARNING: noncanonical %s/%s at line %d "
                    "value='%s' attribute_bytes=%zu\n",
                    is_spd ? "IlluminantSPD" : "ObserverFuncs", attribute,
                    xmlTextReaderGetParserLineNumber(reader), shown, length);
          }
        }
        if (value) xmlFree(value);
      }
    }
  }
  const int last_line = xmlTextReaderGetParserLineNumber(reader);
  if (rc < 0) {
    const xmlError* error = xmlGetLastError();
    fprintf(stderr, "[ColorBleed] [diag] WARNING: XML structure parse error "
                    "code=%d line=%d\n",
            error ? error->code : 0, error ? error->line : last_line);
  }
  fprintf(stderr,
          "[ColorBleed] [diag] XML lines=%d elements=%llu tag_elements=%llu max_depth=%d "
          "mpe=%llu calculator_elements=%llu spectral_conditions=%llu "
          "illuminant_spd=%llu observer_funcs=%llu noncanonical_numeric_attributes=%llu "
          "first_calculator_reader_line=%d structure_status=%s\n",
          last_line,
          static_cast<unsigned long long>(elements),
          static_cast<unsigned long long>(tags), max_depth,
          static_cast<unsigned long long>(mpe),
          static_cast<unsigned long long>(calculators),
          static_cast<unsigned long long>(spectral),
          static_cast<unsigned long long>(spd),
          static_cast<unsigned long long>(observer),
          static_cast<unsigned long long>(invalid_numbers),
          first_calculator_line,
          rc == 0 ? "complete" : "parse-error");
  xmlFreeTextReader(reader);
  fflush(stderr);
  return rc == 0;
}

#endif
