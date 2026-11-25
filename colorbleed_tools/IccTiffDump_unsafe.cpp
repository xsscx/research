/*!
 *  @file IccTiffDump_unsafe.cpp
 *  @brief Sandboxed unsafe TIFF reader and embedded ICC profile extractor
 *
 *  Inventories the bounded main-IFD/SubIFD graph, stages embedded ICC fields
 *  byte-for-byte, and then exercises the vanilla iccDEV parser.
 */

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cmath>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <vector>

#include <openssl/evp.h>
#include <openssl/sha.h>
#include <tiffio.h>

#include "IccFileUtil.h"
#include "IccProfile.h"
#include "IccProfLibVer.h"
#include "IccTagBasic.h"
#include "IccUtil.h"
#include "ColorBleedSandbox.h"

static constexpr int kExitUsage = 64;
static constexpr int kExitNoInput = 66;
static constexpr unsigned int kMaxDirectories = 256;
static constexpr unsigned int kMaxSubIfdDepth = 16;
static constexpr uint32_t kMaxEmbeddedProfileBytes = UINT32_MAX;
static constexpr uint64_t kMaxExtractionSetBytes = 8ULL * 1024 * 1024 * 1024;
static constexpr uint64_t kMaxInputIdentityBytes = 8ULL * 1024 * 1024 * 1024;
static constexpr unsigned int kMaxLibTiffMessages = 20;
static constexpr unsigned int kMaxReportedTags = 256;
static constexpr unsigned int kNoArtifact = UINT_MAX;
static constexpr size_t kExtractionArtifactFilenameBytes = 160;
static constexpr char kExtractAllEquals[] = "--extract-all=";

#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1 << 0)
#endif

enum class OutputMode {
    Verbose,
    Summary,
    EvidenceJson,
};

enum class IccLengthStatus : uint8_t {
    NotPresent,
    Exact,
    TrailingCarrierData,
    ShortHeader,
    ZeroDeclaredLength,
    DeclaredLengthBelowHeader,
    DeclaredLengthMissingTagCount,
    DeclaredLengthExceedsCarrier,
};

enum class IccLayoutAnalysisStatus : uint8_t {
    Unavailable,
    Complete,
    Bounded,
};

enum class IccLayoutReason : uint8_t {
    NoSelectedIcc,
    None,
    FieldLimitExceeded,
    DeclaredLengthUnusable,
    TagCountUnavailable,
    TagTableOutsideDeclaredProfile,
    ReportLimit,
};

enum class InputIdentityStatus : uint8_t {
    NotAttempted,
    Complete,
    OpenFailed,
    StatFailed,
    NotRegular,
    SizeLimitExceeded,
    DigestFailed,
    ReadFailed,
    ChangedDuringHash,
};

struct TiffDirectoryEvidence {
    unsigned int ordinal;
    unsigned int parent_directory;
    unsigned int depth;
    unsigned int main_index;
    uint64_t offset;
    uint64_t pixel_count;
    uint64_t block_count;
    uint32_t width;
    uint32_t height;
    uint32_t tile_width;
    uint32_t tile_height;
    uint32_t rows_per_strip;
    uint32_t icc_bytes;
    uint32_t icc_header_declared_bytes;
    uint32_t icc_declared_profile_bytes;
    uint32_t icc_trailing_bytes;
    uint32_t icc_profile_version;
    uint32_t icc_profile_class;
    uint32_t icc_data_color_space;
    uint32_t icc_pcs;
    uint32_t icc_header_signature;
    uint32_t icc_tag_count;
    uint64_t icc_tag_table_bytes_required;
    unsigned int subifd_references;
    uint16_t bits_per_sample;
    uint16_t samples_per_pixel;
    uint16_t compression;
    uint16_t photometric;
    uint16_t planar_config;
    uint16_t sample_format;
    uint16_t orientation;
    uint16_t resolution_unit;
    float x_resolution;
    float y_resolution;
    bool is_subifd;
    bool is_tiled;
    bool codec_available;
    bool has_icc;
    bool icc_header_declared_available;
    bool icc_hashes_computed;
    bool icc_too_large;
    bool icc_profile_header_available;
    bool icc_header_signature_valid;
    bool icc_tag_count_available;
    bool icc_tag_table_within_carrier;
    bool icc_tag_table_within_declared_profile;
    IccLengthStatus icc_length_status;
    char icc_sha256[SHA256_DIGEST_LENGTH * 2 + 1];
    char icc_declared_profile_sha256[SHA256_DIGEST_LENGTH * 2 + 1];
    char icc_trailing_sha256[SHA256_DIGEST_LENGTH * 2 + 1];
};

struct IccTagEvidence {
    uint32_t signature;
    uint32_t type_signature;
    uint32_t offset;
    uint32_t size;
    uint64_t end_offset;
    bool type_available;
    bool loaded;
    bool offset_aligned;
    bool offset_at_or_after_tag_table;
    bool end_within_carrier;
    bool end_within_declared_profile;
};

struct IccTagLayoutEntryEvidence {
    uint32_t signature;
    uint32_t offset;
    uint32_t size;
    uint64_t end_offset;
    uint64_t padded_end_offset;
    bool offset_aligned;
    bool offset_at_or_after_tag_table;
    bool end_within_declared_profile;
    bool duplicate_signature;
    bool shares_exact_range;
    bool partial_overlap_observed;
};

struct ExtractionArtifactEvidence {
    unsigned int directory;
    unsigned int duplicate_of;
    uint32_t bytes;
    bool staged;
    bool published;
    char filename[kExtractionArtifactFilenameBytes];
};

struct TiffEvidence {
    unsigned int directories_read;
    unsigned int main_directories;
    unsigned int subifd_directories;
    unsigned int subifd_references;
    unsigned int duplicate_offset_references;
    unsigned int cycle_references;
    unsigned int profile_directories;
    unsigned int selected_directory;
    unsigned int libtiff_warnings;
    unsigned int libtiff_errors;
    uint32_t embedded_bytes;
    int validation_status;
    bool extraction_complete;
    bool icc_opened;
    bool tags_loaded;
    bool profile_too_large;
    bool any_profile_too_large;
    bool big_tiff;
    bool big_endian;
    bool main_chain_complete;
    bool subifd_traversal_complete;
    bool graph_complete;
    bool directory_limit_reached;
    bool depth_limit_reached;
    uint64_t temporary_device;
    uint64_t temporary_inode;
    uint64_t input_file_bytes;
    uint64_t input_identity_device;
    uint64_t input_identity_inode;
    uint64_t input_identity_expected_bytes;
    uint64_t input_identity_bytes_hashed;
    uint64_t input_identity_byte_limit;
    int64_t input_identity_mtime_seconds;
    int64_t input_identity_mtime_nanoseconds;
    int64_t input_identity_ctime_seconds;
    int64_t input_identity_ctime_nanoseconds;
    uint64_t icc_carrier_bytes_observed;
    uint64_t icc_hash_input_bytes;
    uint64_t selected_bytes_staged;
    uint64_t selected_bytes_published;
    uint64_t field_analysis_microseconds;
    uint64_t stage_microseconds;
    uint64_t traversal_microseconds;
    uint64_t publish_microseconds;
    uint64_t open_microseconds;
    uint64_t tag_load_microseconds;
    uint64_t validation_microseconds;
    uint64_t input_hash_microseconds;
    uint64_t total_microseconds;
    uint64_t user_cpu_microseconds;
    uint64_t system_cpu_microseconds;
    uint64_t max_resident_set_kb;
    unsigned int icc_fields_hashed;
    unsigned int tags_reported;
    unsigned int duplicate_tag_signatures_observed;
    unsigned int tag_layout_entries_examined;
    unsigned int tag_layout_unique_ranges_observed;
    unsigned int tag_layout_exact_shared_references_observed;
    unsigned int tag_layout_duplicate_signatures_observed;
    unsigned int tag_layout_partial_overlap_pairs_observed;
    unsigned int tag_layout_sequence_breaks_observed;
    unsigned int tag_layout_range_ends_outside_declared_observed;
    unsigned int tag_layout_padding_spans_unavailable;
    unsigned int tag_layout_nonzero_padding_bytes_observed;
    unsigned int extraction_artifacts;
    unsigned int extraction_artifacts_staged;
    unsigned int extraction_artifacts_published;
    unsigned int extraction_duplicate_digests;
    unsigned int selected_extraction_artifact;
    uint32_t tag_layout_entries_declared;
    uint64_t tag_layout_tag_table_end;
    uint64_t tag_layout_last_padded_end;
    uint64_t tag_layout_unexpected_gap_bytes_observed;
    uint64_t tag_layout_padding_bytes_examined;
    uint64_t extraction_bytes_observed;
    uint64_t extraction_bytes_staged;
    uint64_t extraction_bytes_published;
    uint64_t extraction_byte_limit;
    bool input_regular_file;
    bool input_identity_baseline_available;
    bool input_identity_stability_checked;
    bool input_identity_stable_through_processing;
    bool tag_directory_available;
    bool tag_report_limit_reached;
    bool tag_layout_proof_complete;
    bool tag_layout_padding_proof_complete;
    bool tag_layout_all_ranges_within_declared;
    bool tag_layout_first_data_immediately_after_table;
    bool tag_layout_last_padded_end_matches_declared;
    bool extract_all_requested;
    bool extraction_set_staging_complete;
    bool extraction_set_published;
    bool extraction_set_limit_exceeded;
    bool temporary_is_directory;
    uint64_t tag_entries_parsed;
    IccLayoutAnalysisStatus tag_layout_status;
    IccLayoutReason tag_layout_reason;
    InputIdentityStatus input_identity_status;
    char sha256[SHA256_DIGEST_LENGTH * 2 + 1];
    char input_sha256[SHA256_DIGEST_LENGTH * 2 + 1];
    char temporary_path[PATH_MAX];
    IccTagEvidence tags[kMaxReportedTags];
    IccTagLayoutEntryEvidence tag_layout_entries[kMaxReportedTags];
    ExtractionArtifactEvidence extraction_set[kMaxDirectories];
    TiffDirectoryEvidence directories[kMaxDirectories];
};

struct PendingSubIfd {
    uint64_t offset;
    unsigned int parent_directory;
    unsigned int depth;
};

static TiffEvidence *g_tiff_evidence = nullptr;

static uint32_t EmbeddedProfileLimit()
{
    const char *value = getenv("COLORBLEED_MAX_ICC_BYTES");
    if (!value || !value[0]) {
        return kMaxEmbeddedProfileBytes;
    }

    char *end = nullptr;
    errno = 0;
    unsigned long parsed = strtoul(value, &end, 10);
    if (errno || !end || *end || parsed == 0 || parsed > kMaxEmbeddedProfileBytes) {
        fprintf(stderr,
                "[ColorBleed] WARNING: ignoring invalid COLORBLEED_MAX_ICC_BYTES='%s'\n",
                icSanitizeConsoleText(value).c_str());
        return kMaxEmbeddedProfileBytes;
    }
    return static_cast<uint32_t>(parsed);
}

static uint64_t ExtractionSetLimit()
{
    const char *value = getenv("COLORBLEED_MAX_EXTRACT_ALL_BYTES");
    if (!value || !value[0]) {
        return kMaxExtractionSetBytes;
    }

    char *end = nullptr;
    errno = 0;
    unsigned long long parsed = strtoull(value, &end, 10);
    if (errno || !end || *end || parsed == 0 || parsed > kMaxExtractionSetBytes) {
        fprintf(stderr,
                "[ColorBleed] WARNING: ignoring invalid "
                "COLORBLEED_MAX_EXTRACT_ALL_BYTES='%s'\n",
                icSanitizeConsoleText(value).c_str());
        return kMaxExtractionSetBytes;
    }
    return static_cast<uint64_t>(parsed);
}

static uint64_t InputIdentityLimit()
{
    const char *value = getenv("COLORBLEED_MAX_INPUT_HASH_BYTES");
    if (!value || !value[0]) {
        return kMaxInputIdentityBytes;
    }

    char *end = nullptr;
    errno = 0;
    unsigned long long parsed = strtoull(value, &end, 10);
    if (errno || !end || *end || parsed == 0 || parsed > kMaxInputIdentityBytes) {
        fprintf(stderr,
                "[ColorBleed] WARNING: ignoring invalid "
                "COLORBLEED_MAX_INPUT_HASH_BYTES='%s'\n",
                icSanitizeConsoleText(value).c_str());
        return kMaxInputIdentityBytes;
    }
    return static_cast<uint64_t>(parsed);
}

static bool IsHelpFlag(const char *arg)
{
    return arg && (!strcmp(arg, "-h") || !strcmp(arg, "--help"));
}

static bool IsVersionFlag(const char *arg)
{
    return arg && !strcmp(arg, "--version");
}

static const char *ModeName(OutputMode mode)
{
    switch (mode) {
        case OutputMode::Verbose: return "verbose";
        case OutputMode::Summary: return "summary";
        case OutputMode::EvidenceJson: return "evidence-json";
    }
    return "unknown";
}

static void PrintVersion(FILE *stream)
{
    const char *raw_tiff_version = TIFFGetVersion();
    std::string tiff_version = raw_tiff_version ? raw_tiff_version : "unknown";
    size_t line_end = tiff_version.find_first_of("\r\n");
    if (line_end != std::string::npos) {
        tiff_version.resize(line_end);
    }
    fprintf(stream, "iccTiffDump_unsafe IccProfLib=" ICCPROFLIBVER
            " libtiff=%s\n", tiff_version.c_str());
}

static void PrintUsage(FILE *stream)
{
    PrintVersion(stream);
    fprintf(stream, "Usage:\n");
    fprintf(stream, "  iccTiffDump_unsafe [options] input.tif [embedded.icc]\n");
    fprintf(stream, "  iccTiffDump_unsafe [options] --extract-all output-dir input.tif\n");
    fprintf(stream, "  iccTiffDump_unsafe [options] --extract-all=output-dir input.tif\n");
    fprintf(stream, "  iccTiffDump_unsafe --help | --version\n");
    fprintf(stream, "Options:\n");
    fprintf(stream, "  --verbose       Full escaped TIFF directory and ICC tag dump (default).\n");
    fprintf(stream, "  --summary       Compact human-readable phase and result output.\n");
    fprintf(stream, "  --evidence-json Emit one JSON evidence object on stdout.\n");
    fprintf(stream, "  --qa-flags      Add QA flags; requires --evidence-json.\n");
    fprintf(stream, "  --extract-all DIR, --extract-all=DIR\n");
    fprintf(stream, "                  Atomically publish every visited ICC field in DIR.\n");
    fprintf(stream, "  --              End option parsing for dash-prefixed positional paths.\n");
    fprintf(stream, "  -h, --help      Show this help and exit.\n");
    fprintf(stream, "  --version       Show linked component versions and exit.\n");
    fprintf(stream, "Options may precede or follow positional paths until '--'.\n");
    fprintf(stream, "Use --extract-all=-DIR for a dash-prefixed extraction directory.\n");
    fprintf(stream, "Positional embedded.icc and --extract-all are mutually exclusive.\n");
}

static int UsageError(const char *format, ...)
    __attribute__((format(printf, 1, 2)));

static int UsageError(const char *format, ...)
{
    fprintf(stderr, "[ColorBleed] ERROR: ");
    va_list args;
    va_start(args, format);
    vfprintf(stderr, format, args);
    va_end(args);
    fprintf(stderr, "\n");
    PrintUsage(stderr);
    return kExitUsage;
}

static std::string NormalizeExtractionDirectory(const char *path)
{
    std::string normalized = path ? path : "";
    while (normalized.size() > 1 && normalized.back() == '/') {
        normalized.pop_back();
    }
    return normalized;
}

static const char *DirectoryKindName(const TiffDirectoryEvidence& directory)
{
    return directory.is_subifd ? "sub-ifd" : "main-ifd";
}

static const char *LayoutName(const TiffDirectoryEvidence& directory)
{
    return directory.is_tiled ? "tiled" : "stripped";
}

static const char *IccLengthStatusName(IccLengthStatus status)
{
    switch (status) {
        case IccLengthStatus::NotPresent: return "not-present";
        case IccLengthStatus::Exact: return "exact";
        case IccLengthStatus::TrailingCarrierData: return "trailing-carrier-data";
        case IccLengthStatus::ShortHeader: return "short-header";
        case IccLengthStatus::ZeroDeclaredLength: return "zero-declared-length";
        case IccLengthStatus::DeclaredLengthBelowHeader:
            return "declared-length-below-header";
        case IccLengthStatus::DeclaredLengthMissingTagCount:
            return "declared-length-missing-tag-count";
        case IccLengthStatus::DeclaredLengthExceedsCarrier:
            return "declared-length-exceeds-carrier";
    }
    return "unknown";
}

static const char *IccLayoutAnalysisStatusName(IccLayoutAnalysisStatus status)
{
    switch (status) {
        case IccLayoutAnalysisStatus::Unavailable: return "unavailable";
        case IccLayoutAnalysisStatus::Complete: return "complete";
        case IccLayoutAnalysisStatus::Bounded: return "bounded";
    }
    return "unknown";
}

static const char *IccLayoutReasonName(IccLayoutReason reason)
{
    switch (reason) {
        case IccLayoutReason::NoSelectedIcc: return "no-selected-icc";
        case IccLayoutReason::None: return nullptr;
        case IccLayoutReason::FieldLimitExceeded: return "field-limit-exceeded";
        case IccLayoutReason::DeclaredLengthUnusable:
            return "declared-length-unusable";
        case IccLayoutReason::TagCountUnavailable: return "tag-count-unavailable";
        case IccLayoutReason::TagTableOutsideDeclaredProfile:
            return "tag-table-outside-declared-profile";
        case IccLayoutReason::ReportLimit: return "report-limit";
    }
    return "unknown";
}

static const char *InputIdentityStatusName(InputIdentityStatus status)
{
    switch (status) {
        case InputIdentityStatus::NotAttempted: return "not-attempted";
        case InputIdentityStatus::Complete: return "complete";
        case InputIdentityStatus::OpenFailed: return "open-failed";
        case InputIdentityStatus::StatFailed: return "stat-failed";
        case InputIdentityStatus::NotRegular: return "not-regular";
        case InputIdentityStatus::SizeLimitExceeded: return "size-limit-exceeded";
        case InputIdentityStatus::DigestFailed: return "digest-failed";
        case InputIdentityStatus::ReadFailed: return "read-failed";
        case InputIdentityStatus::ChangedDuringHash: return "changed-during-hash";
    }
    return "unknown";
}

using SteadyClock = std::chrono::steady_clock;

static uint64_t ElapsedMicroseconds(const SteadyClock::time_point& start)
{
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
        SteadyClock::now() - start).count());
}

class ScopedMicrosecondTimer {
public:
    explicit ScopedMicrosecondTimer(uint64_t *output)
        : m_output(output), m_start(SteadyClock::now()), m_running(true) {}

    ~ScopedMicrosecondTimer()
    {
        Stop();
    }

    void Stop()
    {
        if (m_running && m_output) {
            *m_output += ElapsedMicroseconds(m_start);
        }
        m_running = false;
    }

private:
    uint64_t *m_output;
    SteadyClock::time_point m_start;
    bool m_running;
};

static uint32_t ReadBigEndian32(const icUInt8Number *data)
{
    return (static_cast<uint32_t>(data[0]) << 24) |
        (static_cast<uint32_t>(data[1]) << 16) |
        (static_cast<uint32_t>(data[2]) << 8) |
        static_cast<uint32_t>(data[3]);
}

static std::string SignatureJsonText(uint32_t signature)
{
    static const char hex[] = "0123456789ABCDEF";
    std::string result;
    for (unsigned int shift : {24U, 16U, 8U, 0U}) {
        unsigned char byte = static_cast<unsigned char>((signature >> shift) & 0xff);
        if (byte == '"' || byte == '\\') {
            result += '\\';
            result += static_cast<char>(byte);
        } else if (byte >= 0x20 && byte < 0x7f) {
            result += static_cast<char>(byte);
        } else {
            result += "\\u00";
            result += hex[(byte >> 4) & 0xf];
            result += hex[byte & 0xf];
        }
    }
    return result;
}

static std::string JsonEscape(const char *text)
{
    static const char hex[] = "0123456789ABCDEF";
    std::string result;

    if (!text) {
        return result;
    }

    const unsigned char *p = reinterpret_cast<const unsigned char *>(text);
    for (; *p; p++) {
        unsigned char ch = *p;
        switch (ch) {
            case '"': result += "\\\""; break;
            case '\\': result += "\\\\"; break;
            case '\b': result += "\\b"; break;
            case '\f': result += "\\f"; break;
            case '\n': result += "\\n"; break;
            case '\r': result += "\\r"; break;
            case '\t': result += "\\t"; break;
            default:
                if (ch >= 0x20 && ch < 0x7f) {
                    result += static_cast<char>(ch);
                } else {
                    result += "\\u00";
                    result += hex[(ch >> 4) & 0xf];
                    result += hex[ch & 0xf];
                }
        }
    }
    return result;
}

static std::string Sha256Hex(const icUInt8Number *data, size_t size)
{
    static const char hex[] = "0123456789abcdef";
    unsigned char digest[SHA256_DIGEST_LENGTH];
    std::string result;

    if (!data || !SHA256(data, size, digest)) {
        return result;
    }

    result.reserve(SHA256_DIGEST_LENGTH * 2);
    for (unsigned char byte : digest) {
        result += hex[(byte >> 4) & 0xf];
        result += hex[byte & 0xf];
    }
    return result;
}

static int64_t StatMtimeSeconds(const struct stat& value)
{
#if defined(__APPLE__)
    return static_cast<int64_t>(value.st_mtimespec.tv_sec);
#else
    return static_cast<int64_t>(value.st_mtim.tv_sec);
#endif
}

static int64_t StatMtimeNanoseconds(const struct stat& value)
{
#if defined(__APPLE__)
    return static_cast<int64_t>(value.st_mtimespec.tv_nsec);
#else
    return static_cast<int64_t>(value.st_mtim.tv_nsec);
#endif
}

static int64_t StatCtimeSeconds(const struct stat& value)
{
#if defined(__APPLE__)
    return static_cast<int64_t>(value.st_ctimespec.tv_sec);
#else
    return static_cast<int64_t>(value.st_ctim.tv_sec);
#endif
}

static int64_t StatCtimeNanoseconds(const struct stat& value)
{
#if defined(__APPLE__)
    return static_cast<int64_t>(value.st_ctimespec.tv_nsec);
#else
    return static_cast<int64_t>(value.st_ctim.tv_nsec);
#endif
}

static bool InputIdentityStatMatches(const struct stat& value,
                                     const TiffEvidence& evidence)
{
    return S_ISREG(value.st_mode) && value.st_size >= 0 &&
        static_cast<uint64_t>(value.st_dev) == evidence.input_identity_device &&
        static_cast<uint64_t>(value.st_ino) == evidence.input_identity_inode &&
        static_cast<uint64_t>(value.st_size) ==
            evidence.input_identity_expected_bytes &&
        StatMtimeSeconds(value) == evidence.input_identity_mtime_seconds &&
        StatMtimeNanoseconds(value) == evidence.input_identity_mtime_nanoseconds &&
        StatCtimeSeconds(value) == evidence.input_identity_ctime_seconds &&
        StatCtimeNanoseconds(value) == evidence.input_identity_ctime_nanoseconds;
}

static int OpenAndCaptureInputIdentity(const char *path, TiffEvidence *evidence)
{
    if (!path || !evidence) {
        return -1;
    }

    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        evidence->input_identity_status = InputIdentityStatus::OpenFailed;
        return -1;
    }

    struct stat before;
    if (fstat(fd, &before) != 0) {
        evidence->input_identity_status = InputIdentityStatus::StatFailed;
        return fd;
    }
    if (!S_ISREG(before.st_mode) || before.st_size < 0) {
        evidence->input_identity_status = InputIdentityStatus::NotRegular;
        return fd;
    }

    evidence->input_identity_baseline_available = true;
    evidence->input_identity_device = static_cast<uint64_t>(before.st_dev);
    evidence->input_identity_inode = static_cast<uint64_t>(before.st_ino);
    evidence->input_identity_expected_bytes =
        static_cast<uint64_t>(before.st_size);
    evidence->input_identity_mtime_seconds = StatMtimeSeconds(before);
    evidence->input_identity_mtime_nanoseconds = StatMtimeNanoseconds(before);
    evidence->input_identity_ctime_seconds = StatCtimeSeconds(before);
    evidence->input_identity_ctime_nanoseconds = StatCtimeNanoseconds(before);
    if (evidence->input_identity_expected_bytes >
        evidence->input_identity_byte_limit) {
        evidence->input_identity_status = InputIdentityStatus::SizeLimitExceeded;
        return fd;
    }

    EVP_MD_CTX *context = EVP_MD_CTX_new();
    if (!context || EVP_DigestInit_ex(context, EVP_sha256(), nullptr) != 1) {
        evidence->input_identity_status = InputIdentityStatus::DigestFailed;
        EVP_MD_CTX_free(context);
        return fd;
    }

    std::vector<unsigned char> buffer(1024 * 1024);
    bool digest_failed = false;
    bool read_failed = false;
    for (;;) {
        ssize_t count = read(fd, buffer.data(), buffer.size());
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0) {
            read_failed = true;
            break;
        }
        if (count == 0) {
            break;
        }
        if (EVP_DigestUpdate(context, buffer.data(),
                             static_cast<size_t>(count)) != 1) {
            digest_failed = true;
            break;
        }
        evidence->input_identity_bytes_hashed +=
            static_cast<uint64_t>(count);
    }

    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_size = 0;
    if (!read_failed && !digest_failed &&
        EVP_DigestFinal_ex(context, digest, &digest_size) != 1) {
        digest_failed = true;
    }
    EVP_MD_CTX_free(context);

    struct stat after;
    bool after_available = fstat(fd, &after) == 0;
    bool rewound = lseek(fd, 0, SEEK_SET) == 0;

    if (read_failed) {
        evidence->input_identity_status = InputIdentityStatus::ReadFailed;
        return fd;
    }
    if (digest_failed || digest_size != SHA256_DIGEST_LENGTH) {
        evidence->input_identity_status = InputIdentityStatus::DigestFailed;
        return fd;
    }
    if (!rewound || !after_available ||
        !InputIdentityStatMatches(after, *evidence) ||
        evidence->input_identity_bytes_hashed !=
            evidence->input_identity_expected_bytes) {
        evidence->input_identity_status = InputIdentityStatus::ChangedDuringHash;
        return fd;
    }

    static const char hex[] = "0123456789abcdef";
    for (unsigned int i = 0; i < SHA256_DIGEST_LENGTH; i++) {
        evidence->input_sha256[i * 2] = hex[(digest[i] >> 4) & 0xf];
        evidence->input_sha256[i * 2 + 1] = hex[digest[i] & 0xf];
    }
    evidence->input_sha256[SHA256_DIGEST_LENGTH * 2] = '\0';
    evidence->input_identity_status = InputIdentityStatus::Complete;
    return fd;
}

static void VerifyInputIdentityStability(int fd,
                                         TiffEvidence *evidence)
{
    if (fd < 0 || !evidence ||
        evidence->input_identity_status != InputIdentityStatus::Complete) {
        return;
    }
    evidence->input_identity_stability_checked = true;
    struct stat current;
    evidence->input_identity_stable_through_processing =
        fstat(fd, &current) == 0 &&
        InputIdentityStatMatches(current, *evidence);
}

static void AnalyzeIccField(const icUInt8Number *data, uint32_t size,
                            bool compute_hashes, TiffDirectoryEvidence& directory)
{
    // docs/iccDEV/specifications/ICC.1-2022-05.pdf, sections 7.1, 7.2.2,
    // and 7.3, and ICC.2-2023.pdf, sections 7.1, 7.2.4, and 7.3: the profile
    // starts with a 128-byte header; bytes 0..3 declare the exact total
    // profile size; the four-byte tag count at byte 128 begins the tag table.
    // Keep this declaration separate from the enclosing TIFF field size so
    // malformed profiles cannot redefine the byte-exact extraction boundary.
    directory.has_icc = true;
    directory.icc_bytes = size;
    directory.icc_declared_profile_bytes = size;
    directory.icc_trailing_bytes = 0;

    if (size < 4) {
        directory.icc_length_status = IccLengthStatus::ShortHeader;
    } else {
        directory.icc_header_declared_available = true;
        directory.icc_header_declared_bytes = ReadBigEndian32(data);

        uint32_t declared = directory.icc_header_declared_bytes;
        if (!declared) {
            directory.icc_length_status = IccLengthStatus::ZeroDeclaredLength;
        } else if (declared < 128) {
            directory.icc_length_status =
                IccLengthStatus::DeclaredLengthBelowHeader;
        } else if (declared < 132) {
            directory.icc_length_status =
                IccLengthStatus::DeclaredLengthMissingTagCount;
        } else if (declared > size) {
            directory.icc_length_status =
                IccLengthStatus::DeclaredLengthExceedsCarrier;
        } else {
            directory.icc_declared_profile_bytes = declared;
            directory.icc_trailing_bytes = size - declared;
            directory.icc_length_status = directory.icc_trailing_bytes
                ? IccLengthStatus::TrailingCarrierData
                : IccLengthStatus::Exact;
        }
    }

    if (size >= 128) {
        directory.icc_profile_header_available = true;
        directory.icc_profile_version = ReadBigEndian32(data + 8);
        directory.icc_profile_class = ReadBigEndian32(data + 12);
        directory.icc_data_color_space = ReadBigEndian32(data + 16);
        directory.icc_pcs = ReadBigEndian32(data + 20);
        directory.icc_header_signature = ReadBigEndian32(data + 36);
        directory.icc_header_signature_valid =
            directory.icc_header_signature == 0x61637370U;
    }
    if (size >= 132) {
        directory.icc_tag_count_available = true;
        directory.icc_tag_count = ReadBigEndian32(data + 128);
        directory.icc_tag_table_bytes_required =
            132ULL + static_cast<uint64_t>(directory.icc_tag_count) * 12ULL;
        directory.icc_tag_table_within_carrier =
            directory.icc_tag_table_bytes_required <= size;
        bool declared_length_usable =
            directory.icc_length_status == IccLengthStatus::Exact ||
            directory.icc_length_status == IccLengthStatus::TrailingCarrierData;
        directory.icc_tag_table_within_declared_profile = declared_length_usable &&
            directory.icc_tag_table_bytes_required <=
                directory.icc_declared_profile_bytes;
    }

    if (!compute_hashes) {
        return;
    }

    std::string carrier_digest = Sha256Hex(data, size);
    std::string declared_digest =
        Sha256Hex(data, directory.icc_declared_profile_bytes);
    std::string trailing_digest = Sha256Hex(
        data + directory.icc_declared_profile_bytes,
        directory.icc_trailing_bytes);
    snprintf(directory.icc_sha256, sizeof(directory.icc_sha256), "%s",
             carrier_digest.c_str());
    snprintf(directory.icc_declared_profile_sha256,
             sizeof(directory.icc_declared_profile_sha256), "%s",
             declared_digest.c_str());
    snprintf(directory.icc_trailing_sha256,
             sizeof(directory.icc_trailing_sha256), "%s",
             trailing_digest.c_str());
    directory.icc_hashes_computed = !carrier_digest.empty() &&
        !declared_digest.empty() && !trailing_digest.empty();
}

static void AnalyzeIccTagDataLayout(const icUInt8Number *data,
                                    const TiffDirectoryEvidence& directory,
                                    TiffEvidence *evidence)
{
    // ICC.1:2022 and ICC.2:2023 clauses 7.1, 7.3, and 7.4 require the
    // unique tag-data ranges to start immediately after the tag table, form a
    // padded contiguous sequence, use zero pad bytes, and end at the declared
    // profile boundary. Exact offset-and-size sharing is permitted; partial
    // overlap and duplicate tag signatures are not. This reporter records the
    // raw facts only. CIccProfile validation remains the conformance authority.
    evidence->tag_layout_entries_declared = directory.icc_tag_count;
    evidence->tag_layout_tag_table_end = directory.icc_tag_table_bytes_required;

    if (directory.icc_too_large) {
        evidence->tag_layout_reason = IccLayoutReason::FieldLimitExceeded;
        return;
    }

    bool declared_length_usable =
        directory.icc_length_status == IccLengthStatus::Exact ||
        directory.icc_length_status == IccLengthStatus::TrailingCarrierData;
    if (!declared_length_usable) {
        evidence->tag_layout_reason = IccLayoutReason::DeclaredLengthUnusable;
        return;
    }
    if (!directory.icc_tag_count_available) {
        evidence->tag_layout_reason = IccLayoutReason::TagCountUnavailable;
        return;
    }
    if (!directory.icc_tag_table_within_declared_profile) {
        evidence->tag_layout_reason =
            IccLayoutReason::TagTableOutsideDeclaredProfile;
        return;
    }

    unsigned int examined = std::min<uint64_t>(
        directory.icc_tag_count, kMaxReportedTags);
    evidence->tag_layout_entries_examined = examined;
    if (directory.icc_tag_count > kMaxReportedTags) {
        evidence->tag_layout_status = IccLayoutAnalysisStatus::Bounded;
        evidence->tag_layout_reason = IccLayoutReason::ReportLimit;
    } else {
        evidence->tag_layout_status = IccLayoutAnalysisStatus::Complete;
        evidence->tag_layout_reason = IccLayoutReason::None;
    }

    for (unsigned int i = 0; i < examined; i++) {
        const icUInt8Number *raw = data + 132 + static_cast<size_t>(i) * 12;
        IccTagLayoutEntryEvidence& entry = evidence->tag_layout_entries[i];
        entry.signature = ReadBigEndian32(raw);
        entry.offset = ReadBigEndian32(raw + 4);
        entry.size = ReadBigEndian32(raw + 8);
        entry.end_offset = static_cast<uint64_t>(entry.offset) + entry.size;
        entry.padded_end_offset = (entry.end_offset + 3ULL) & ~3ULL;
        entry.offset_aligned = (entry.offset & 3U) == 0;
        entry.offset_at_or_after_tag_table =
            entry.offset >= directory.icc_tag_table_bytes_required;
        entry.end_within_declared_profile =
            entry.end_offset <= directory.icc_declared_profile_bytes;

        for (unsigned int j = 0; j < i; j++) {
            IccTagLayoutEntryEvidence& prior = evidence->tag_layout_entries[j];
            if (prior.signature == entry.signature) {
                entry.duplicate_signature = true;
                prior.duplicate_signature = true;
            }
            if (prior.offset == entry.offset && prior.size == entry.size) {
                entry.shares_exact_range = true;
                prior.shares_exact_range = true;
            }
        }
    }

    for (unsigned int i = 0; i < examined; i++) {
        const IccTagLayoutEntryEvidence& entry = evidence->tag_layout_entries[i];
        if (entry.duplicate_signature) {
            bool first_duplicate_reference = true;
            for (unsigned int j = 0; j < i; j++) {
                if (evidence->tag_layout_entries[j].signature == entry.signature) {
                    first_duplicate_reference = false;
                    break;
                }
            }
            if (!first_duplicate_reference) {
                evidence->tag_layout_duplicate_signatures_observed++;
            }
        }
        if (entry.shares_exact_range) {
            bool first_shared_reference = true;
            for (unsigned int j = 0; j < i; j++) {
                const IccTagLayoutEntryEvidence& prior =
                    evidence->tag_layout_entries[j];
                if (prior.offset == entry.offset && prior.size == entry.size) {
                    first_shared_reference = false;
                    break;
                }
            }
            if (!first_shared_reference) {
                evidence->tag_layout_exact_shared_references_observed++;
            }
        }
    }

    struct LayoutRange {
        uint32_t offset;
        uint32_t size;
        uint64_t end_offset;
        uint64_t padded_end_offset;
    };
    std::vector<LayoutRange> ranges;
    ranges.reserve(examined);
    for (unsigned int i = 0; i < examined; i++) {
        const IccTagLayoutEntryEvidence& entry = evidence->tag_layout_entries[i];
        bool already_present = false;
        for (const LayoutRange& range : ranges) {
            if (range.offset == entry.offset && range.size == entry.size) {
                already_present = true;
                break;
            }
        }
        if (!already_present) {
            ranges.push_back({entry.offset, entry.size, entry.end_offset,
                              entry.padded_end_offset});
        }
    }
    evidence->tag_layout_unique_ranges_observed = ranges.size();

    for (size_t i = 0; i < ranges.size(); i++) {
        for (size_t j = i + 1; j < ranges.size(); j++) {
            const LayoutRange& left = ranges[i];
            const LayoutRange& right = ranges[j];
            bool overlap = left.offset < right.end_offset &&
                right.offset < left.end_offset;
            if (!overlap) {
                continue;
            }
            evidence->tag_layout_partial_overlap_pairs_observed++;
            for (unsigned int k = 0; k < examined; k++) {
                IccTagLayoutEntryEvidence& entry =
                    evidence->tag_layout_entries[k];
                if ((entry.offset == left.offset && entry.size == left.size) ||
                    (entry.offset == right.offset && entry.size == right.size)) {
                    entry.partial_overlap_observed = true;
                }
            }
        }
    }

    std::sort(ranges.begin(), ranges.end(),
              [](const LayoutRange& left, const LayoutRange& right) {
                  if (left.offset != right.offset) {
                      return left.offset < right.offset;
                  }
                  return left.size < right.size;
              });

    evidence->tag_layout_all_ranges_within_declared = true;
    evidence->tag_layout_padding_proof_complete = true;
    uint64_t frontier = directory.icc_tag_table_bytes_required;
    if (!ranges.empty()) {
        evidence->tag_layout_first_data_immediately_after_table =
            ranges.front().offset == directory.icc_tag_table_bytes_required;
    }
    for (const LayoutRange& range : ranges) {
        if (range.offset != frontier) {
            evidence->tag_layout_sequence_breaks_observed++;
            if (range.offset > frontier) {
                evidence->tag_layout_unexpected_gap_bytes_observed +=
                    static_cast<uint64_t>(range.offset) - frontier;
            }
        }
        if (range.end_offset > directory.icc_declared_profile_bytes) {
            evidence->tag_layout_range_ends_outside_declared_observed++;
            evidence->tag_layout_all_ranges_within_declared = false;
        }
        if (range.padded_end_offset > directory.icc_declared_profile_bytes) {
            evidence->tag_layout_padding_spans_unavailable++;
            evidence->tag_layout_padding_proof_complete = false;
        } else {
            for (uint64_t pos = range.end_offset;
                 pos < range.padded_end_offset; pos++) {
                evidence->tag_layout_padding_bytes_examined++;
                if (data[pos] != 0) {
                    evidence->tag_layout_nonzero_padding_bytes_observed++;
                }
            }
        }
        if (range.padded_end_offset > frontier) {
            frontier = range.padded_end_offset;
        }
    }
    evidence->tag_layout_last_padded_end = frontier;
    evidence->tag_layout_last_padded_end_matches_declared =
        frontier == directory.icc_declared_profile_bytes;
    evidence->tag_layout_proof_complete =
        evidence->tag_layout_status == IccLayoutAnalysisStatus::Complete &&
        evidence->tag_layout_padding_proof_complete;
}

static void TiffMessage(bool error, const char *module, const char *format, va_list args)
    __attribute__((format(printf, 3, 0)));

static void TiffMessage(bool error, const char *module, const char *format, va_list args)
{
    char message[2048];
    if (format) {
        vsnprintf(message, sizeof(message), format, args);
    } else {
        message[0] = '\0';
    }

    unsigned int count = 0;
    if (g_tiff_evidence) {
        unsigned int *counter = error ? &g_tiff_evidence->libtiff_errors
                                      : &g_tiff_evidence->libtiff_warnings;
        (*counter)++;
        count = *counter;
    }

    if (!g_tiff_evidence || count <= kMaxLibTiffMessages) {
        std::string safe_module = icSanitizeConsoleText(module ? module : "libtiff");
        std::string safe_message = icSanitizeConsoleText(message);
        fprintf(stderr, "[ColorBleed] LIBTIFF_%s: %s: %s\n",
                error ? "ERROR" : "WARNING", safe_module.c_str(), safe_message.c_str());
    } else if (count == kMaxLibTiffMessages + 1) {
        fprintf(stderr, "[ColorBleed] LIBTIFF_%s: further messages suppressed\n",
                error ? "ERROR" : "WARNING");
    }
}

static void TiffErrorHandler(const char *module, const char *format, va_list args)
    __attribute__((format(printf, 2, 0)));

static void TiffErrorHandler(const char *module, const char *format, va_list args)
{
    TiffMessage(true, module, format, args);
}

static void TiffWarningHandler(const char *module, const char *format, va_list args)
    __attribute__((format(printf, 2, 0)));

static void TiffWarningHandler(const char *module, const char *format, va_list args)
{
    TiffMessage(false, module, format, args);
}

static const char *PlanarName(uint16_t value)
{
    switch (value) {
        case PLANARCONFIG_CONTIG: return "Interleaved samples";
        case PLANARCONFIG_SEPARATE: return "Samples in separate planes";
        default: return "Unknown";
    }
}

static const char *SampleFormatName(uint16_t value)
{
    switch (value) {
        case SAMPLEFORMAT_UINT: return "unsigned integer";
        case SAMPLEFORMAT_INT: return "signed integer";
        case SAMPLEFORMAT_IEEEFP: return "floating point";
        case SAMPLEFORMAT_VOID: return "undefined";
        case SAMPLEFORMAT_COMPLEXINT: return "complex signed integer";
        case SAMPLEFORMAT_COMPLEXIEEEFP: return "complex floating point";
        default: return "unknown sample format";
    }
}

static const char *PhotometricName(uint16_t value)
{
    switch (value) {
        case PHOTOMETRIC_MINISWHITE: return "Min Is White";
        case PHOTOMETRIC_MINISBLACK: return "Min Is Black";
        case PHOTOMETRIC_RGB: return "RGB";
        case PHOTOMETRIC_PALETTE: return "Palette";
        case PHOTOMETRIC_MASK: return "Transparency Mask";
        case PHOTOMETRIC_SEPARATED: return "Separated";
        case PHOTOMETRIC_YCBCR: return "YCbCr";
        case PHOTOMETRIC_CIELAB: return "CIELab";
        case PHOTOMETRIC_ICCLAB: return "ICCLab";
        case PHOTOMETRIC_ITULAB: return "ITU Lab";
        case PHOTOMETRIC_LOGL: return "LogL";
        case PHOTOMETRIC_LOGLUV: return "LogLuv";
        default: return nullptr;
    }
}

static const char *CompressionName(uint16_t value)
{
    switch (value) {
        case COMPRESSION_NONE: return "None";
        case COMPRESSION_CCITTRLE: return "CCITT RLE";
        case COMPRESSION_CCITTFAX3: return "CCITT Group 3";
        case COMPRESSION_CCITTFAX4: return "CCITT Group 4";
        case COMPRESSION_LZW: return "LZW";
        case COMPRESSION_JPEG: return "JPEG";
        case COMPRESSION_ADOBE_DEFLATE: return "Deflate";
        case COMPRESSION_DEFLATE: return "Deflate";
        case COMPRESSION_PACKBITS: return "PackBits";
        default: return nullptr;
    }
}

static const char *ResolutionUnitName(uint16_t value)
{
    switch (value) {
        case RESUNIT_NONE: return "(relative, no absolute unit)";
        case RESUNIT_INCH: return "pixels per/inch";
        case RESUNIT_CENTIMETER: return "pixels per/centimeter";
        default: return "pixels per/unrecognized unit";
    }
}

static uint64_t BytesPerLine(const TiffDirectoryEvidence& directory)
{
    if (!directory.width || !directory.bits_per_sample ||
        !directory.samples_per_pixel) {
        return 0;
    }
    uint64_t bits = static_cast<uint64_t>(directory.width) *
                    directory.bits_per_sample * directory.samples_per_pixel;
    return bits / 8 + (bits % 8 ? 1 : 0);
}

static void PrintTiffDirectoryReport(TIFF *tiff,
                                     const TiffDirectoryEvidence& directory,
                                     const TiffEvidence& evidence)
{
    char *description = nullptr;
    const char *filename = TIFFFileName(tiff);
    const char *photometric = PhotometricName(directory.photometric);
    const char *compression = CompressionName(directory.compression);
    uint64_t bytes_per_line = BytesPerLine(directory);

    printf("-------------------->Tiff Image Dump<---------------------------\n");
    printf("Filename:          %s\n",
           icSanitizeConsoleText(filename ? filename : "").c_str());
    printf("Directory:         %u\n", directory.ordinal);
    printf("Directory kind:    %s\n", DirectoryKindName(directory));
    printf("IFD offset:        0x%llx\n",
           static_cast<unsigned long long>(directory.offset));
    printf("IFD depth:         %u\n", directory.depth);
    if (directory.parent_directory == UINT_MAX) {
        printf("Parent directory:  None\n");
    } else {
        printf("Parent directory:  %u\n", directory.parent_directory);
    }
    printf("Metadata:          libtiff interpretation (not a TIFF validity check)\n");
    printf("Container:         %s\n", evidence.big_tiff ? "BigTIFF" : "TIFF");
    printf("Layout:            %s\n", directory.is_tiled ? "Tiled" : "Stripped");
    if (directory.is_tiled) {
        printf("Tile size:         %u x %u\n",
               directory.tile_width, directory.tile_height);
    } else {
        printf("RowsPerStrip:      %u\n", directory.rows_per_strip);
    }
    printf("Block count:       %llu\n",
           static_cast<unsigned long long>(directory.block_count));
    printf("Codec available:   %s (not a pixel decode check)\n",
           directory.codec_available ? "yes" : "no");
    if ((directory.resolution_unit == RESUNIT_INCH ||
         directory.resolution_unit == RESUNIT_CENTIMETER) &&
        std::isfinite(directory.x_resolution) && directory.x_resolution > 0.0f &&
        std::isfinite(directory.y_resolution) && directory.y_resolution > 0.0f) {
        double width_inches = directory.width / directory.x_resolution;
        double height_inches = directory.height / directory.y_resolution;
        if (directory.resolution_unit == RESUNIT_CENTIMETER) {
            width_inches /= 2.54;
            height_inches /= 2.54;
        }
        printf("Size:              (%u x %u) pixels, (%.2f\" x %.2f\")\n",
               directory.width, directory.height, width_inches, height_inches);
    } else {
        printf("Size:              (%u x %u) pixels\n",
               directory.width, directory.height);
    }
    printf("Planar:            %s\n", PlanarName(directory.planar_config));
    printf("BitsPerSample:     %u (%s)\n", directory.bits_per_sample,
           SampleFormatName(directory.sample_format));
    printf("SamplesPerPixel:   %u\n", directory.samples_per_pixel);
    if (photometric) {
        printf("Photometric:       %s\n", photometric);
    } else {
        printf("Photometric:       Unknown (%u)\n", directory.photometric);
    }
    if (bytes_per_line) {
        printf("BytesPerLine:      %llu\n",
               static_cast<unsigned long long>(bytes_per_line));
    } else {
        printf("BytesPerLine:      unavailable (unsupported pixel geometry)\n");
    }
    printf("Resolution:        (%f x %f) %s\n",
           directory.x_resolution, directory.y_resolution,
           ResolutionUnitName(directory.resolution_unit));
    if (compression) {
        printf("Compression:       %s\n", compression);
    } else {
        printf("Compression:       Unknown (%u)\n", directory.compression);
    }
    printf("Orientation:       %u\n", directory.orientation);
    printf("SubIFD references: %u\n", directory.subifd_references);
    if (evidence.libtiff_warnings || evidence.libtiff_errors) {
        printf("TIFF diagnostics:  %u warning(s), %u error(s); see stderr\n",
               evidence.libtiff_warnings, evidence.libtiff_errors);
        printf("Metadata caveat:   libtiff may have ignored or repaired stored fields; "
               "reported values are not a raw IFD dump\n");
    }
    if (TIFFGetField(tiff, TIFFTAG_IMAGEDESCRIPTION, &description) == 1 && description) {
        printf("ImageDescription:  %s\n", icSanitizeConsoleText(description).c_str());
    }
    if (!directory.has_icc) {
        printf("Profile:           None\n");
        return;
    }

    printf("Profile:           Embedded\n");
    printf("Profile bytes:     %u\n", directory.icc_bytes);
    printf("Profile SHA-256:   %s\n",
           directory.icc_sha256[0] ? directory.icc_sha256 : "not-computed");
    if (directory.icc_header_declared_available) {
        printf("Header size:       %u\n", directory.icc_header_declared_bytes);
    } else {
        printf("Header size:       unavailable\n");
    }
    printf("Analysis bytes:    %u\n", directory.icc_declared_profile_bytes);
    printf("Trailing bytes:    %u\n", directory.icc_trailing_bytes);
    printf("Length status:     %s%s\n",
           IccLengthStatusName(directory.icc_length_status),
           directory.icc_too_large ? " (over limit)" : "");
}

static void ClearTemporaryEvidence(TiffEvidence *evidence)
{
    if (!evidence) {
        return;
    }
    evidence->temporary_path[0] = '\0';
    evidence->temporary_device = 0;
    evidence->temporary_inode = 0;
    evidence->temporary_is_directory = false;
}

static bool StageProfileFile(const char *dst_path, const icUInt8Number *data,
                             size_t size, TiffEvidence *evidence)
{
    const char *temporary_root = getenv("TMPDIR");
    if (!temporary_root || !temporary_root[0]) {
        temporary_root = "/tmp";
    }
    std::string pattern = dst_path ? std::string(dst_path) + ".tmp-XXXXXX"
                                   : std::string(temporary_root) +
                                         "/colorbleed-tiff-icc-XXXXXX";
    if (pattern.size() >= PATH_MAX) {
        fprintf(stderr, "[ColorBleed] ERROR: output path is too long\n");
        return false;
    }

    std::vector<char> temporary(pattern.begin(), pattern.end());
    temporary.push_back('\0');
    int fd = mkstemp(temporary.data());
    if (fd < 0) {
        fprintf(stderr, "[ColorBleed] ERROR: cannot create extraction temporary: %s\n",
                strerror(errno));
        return false;
    }

    if (evidence) {
        snprintf(evidence->temporary_path, sizeof(evidence->temporary_path), "%s",
                 temporary.data());
        struct stat temporary_stat;
        if (fstat(fd, &temporary_stat) == 0) {
            evidence->temporary_device = static_cast<uint64_t>(temporary_stat.st_dev);
            evidence->temporary_inode = static_cast<uint64_t>(temporary_stat.st_ino);
        }
    }

    bool failed = false;
    int failure_errno = 0;
    size_t offset = 0;
    while (offset < size) {
        ssize_t count = write(fd, data + offset, size - offset);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            failed = true;
            failure_errno = count < 0 ? errno : EIO;
            break;
        }
        offset += static_cast<size_t>(count);
    }

    if (!failed && fsync(fd) != 0) {
        failed = true;
        failure_errno = errno;
    }
    if (close(fd) != 0 && !failed) {
        failed = true;
        failure_errno = errno;
    }

    if (failed) {
        fprintf(stderr, "[ColorBleed] ERROR: extraction write failed: %s\n",
                strerror(failure_errno));
        unlink(temporary.data());
        ClearTemporaryEvidence(evidence);
        return false;
    }

    return true;
}

static bool CreateExtractionSetDirectory(const char *dst_path,
                                         TiffEvidence *evidence)
{
    if (!dst_path || !evidence) {
        return false;
    }
    if (evidence->temporary_path[0]) {
        return evidence->temporary_is_directory;
    }

    std::string pattern = std::string(dst_path) + ".tmp-XXXXXX";
    if (pattern.size() >= PATH_MAX) {
        fprintf(stderr, "[ColorBleed] ERROR: extraction-set path is too long\n");
        return false;
    }

    std::vector<char> temporary(pattern.begin(), pattern.end());
    temporary.push_back('\0');
    if (!mkdtemp(temporary.data())) {
        fprintf(stderr,
                "[ColorBleed] ERROR: cannot create extraction-set temporary: %s\n",
                strerror(errno));
        return false;
    }

    snprintf(evidence->temporary_path, sizeof(evidence->temporary_path), "%s",
             temporary.data());
    evidence->temporary_is_directory = true;
    struct stat temporary_stat;
    if (lstat(temporary.data(), &temporary_stat) != 0 ||
        !S_ISDIR(temporary_stat.st_mode)) {
        fprintf(stderr,
                "[ColorBleed] ERROR: cannot identify extraction-set temporary: %s\n",
                strerror(errno));
        rmdir(temporary.data());
        ClearTemporaryEvidence(evidence);
        return false;
    }
    evidence->temporary_device = static_cast<uint64_t>(temporary_stat.st_dev);
    evidence->temporary_inode = static_cast<uint64_t>(temporary_stat.st_ino);
    return true;
}

static int OpenVerifiedExtractionSetDirectory(const TiffEvidence& evidence)
{
    if (!evidence.temporary_is_directory || !evidence.temporary_path[0] ||
        !evidence.temporary_device || !evidence.temporary_inode) {
        errno = EINVAL;
        return -1;
    }

    int fd = open(evidence.temporary_path,
                  O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        return -1;
    }
    struct stat temporary_stat;
    if (fstat(fd, &temporary_stat) != 0) {
        int failure_errno = errno;
        close(fd);
        errno = failure_errno;
        return -1;
    }
    if (!S_ISDIR(temporary_stat.st_mode) ||
        static_cast<uint64_t>(temporary_stat.st_dev) != evidence.temporary_device ||
        static_cast<uint64_t>(temporary_stat.st_ino) != evidence.temporary_inode) {
        close(fd);
        errno = ESTALE;
        return -1;
    }
    return fd;
}

static bool StageExtractionSetArtifact(const char *dst_path,
                                       const icUInt8Number *data, size_t size,
                                       const TiffDirectoryEvidence& directory,
                                       bool staging_already_failed,
                                       TiffEvidence *evidence)
{
    if (!evidence || evidence->extraction_artifacts == kMaxDirectories) {
        return false;
    }

    unsigned int artifact_index = evidence->extraction_artifacts++;
    ExtractionArtifactEvidence& artifact = evidence->extraction_set[artifact_index];
    memset(&artifact, 0, sizeof(artifact));
    artifact.directory = directory.ordinal;
    artifact.duplicate_of = kNoArtifact;
    artifact.bytes = static_cast<uint32_t>(size);
    evidence->extraction_bytes_observed += size;

    if (directory.icc_hashes_computed) {
        for (unsigned int i = 0; i < artifact_index; i++) {
            const ExtractionArtifactEvidence& prior = evidence->extraction_set[i];
            const TiffDirectoryEvidence& prior_directory =
                evidence->directories[prior.directory];
            if (prior_directory.icc_sha256[0] &&
                !strcmp(prior_directory.icc_sha256, directory.icc_sha256)) {
                artifact.duplicate_of = i;
                evidence->extraction_duplicate_digests++;
                break;
            }
        }
        snprintf(artifact.filename, sizeof(artifact.filename),
                 "%03u-%s-%016llx-%s.icc", directory.ordinal,
                 DirectoryKindName(directory),
                 static_cast<unsigned long long>(directory.offset),
                 directory.icc_sha256);
    }

    if (directory.icc_too_large || staging_already_failed) {
        return !staging_already_failed;
    }
    if (!artifact.filename[0]) {
        fprintf(stderr,
                "[ColorBleed] ERROR: extraction-set artifact hash is unavailable\n");
        return false;
    }
    if (evidence->extraction_bytes_staged > evidence->extraction_byte_limit ||
        size > evidence->extraction_byte_limit -
                   evidence->extraction_bytes_staged) {
        evidence->extraction_set_limit_exceeded = true;
        fprintf(stderr,
                "[ColorBleed] ERROR: extraction set exceeds %llu-byte limit\n",
                static_cast<unsigned long long>(evidence->extraction_byte_limit));
        return false;
    }
    if (!CreateExtractionSetDirectory(dst_path, evidence)) {
        return false;
    }

    int directory_fd = OpenVerifiedExtractionSetDirectory(*evidence);
    if (directory_fd < 0) {
        fprintf(stderr,
                "[ColorBleed] ERROR: cannot open extraction-set temporary: %s\n",
                strerror(errno));
        return false;
    }
    int fd = openat(directory_fd, artifact.filename,
                    O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        int failure_errno = errno;
        close(directory_fd);
        fprintf(stderr,
                "[ColorBleed] ERROR: cannot create extraction-set artifact: %s\n",
                strerror(failure_errno));
        return false;
    }

    bool failed = false;
    int failure_errno = 0;
    size_t offset = 0;
    while (offset < size) {
        ssize_t count = write(fd, data + offset, size - offset);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            failed = true;
            failure_errno = count < 0 ? errno : EIO;
            break;
        }
        offset += static_cast<size_t>(count);
    }
    if (!failed && fsync(fd) != 0) {
        failed = true;
        failure_errno = errno;
    }
    if (close(fd) != 0 && !failed) {
        failed = true;
        failure_errno = errno;
    }
    close(directory_fd);

    if (failed) {
        fprintf(stderr, "[ColorBleed] ERROR: extraction-set write failed: %s\n",
                strerror(failure_errno));
        return false;
    }

    artifact.staged = true;
    evidence->extraction_artifacts_staged++;
    evidence->extraction_bytes_staged += size;
    return true;
}

static void RemoveStagedExtractionSet(TiffEvidence *evidence)
{
    if (!evidence || !evidence->temporary_is_directory ||
        !evidence->temporary_path[0]) {
        return;
    }

    int directory_fd = OpenVerifiedExtractionSetDirectory(*evidence);
    if (directory_fd < 0) {
        fprintf(stderr,
                "[ColorBleed] WARNING: extraction-set temporary identity was not "
                "verified; cleanup skipped\n");
        return;
    }
    for (unsigned int i = 0; i < evidence->extraction_artifacts; i++) {
        const ExtractionArtifactEvidence& artifact = evidence->extraction_set[i];
        if (artifact.filename[0] &&
            unlinkat(directory_fd, artifact.filename, 0) != 0 && errno != ENOENT) {
            fprintf(stderr,
                    "[ColorBleed] WARNING: cannot remove extraction-set artifact: %s\n",
                    strerror(errno));
        }
    }
    close(directory_fd);
    if (rmdir(evidence->temporary_path) != 0 && errno != ENOENT) {
        fprintf(stderr,
                "[ColorBleed] WARNING: cannot remove extraction-set temporary '%s': %s\n",
                icSanitizeConsoleText(evidence->temporary_path).c_str(),
                strerror(errno));
        return;
    }
    ClearTemporaryEvidence(evidence);
}

static bool PublishExtractionSet(const char *path, TiffEvidence *evidence)
{
    if (!path || !evidence || !evidence->extraction_set_staging_complete) {
        fprintf(stderr,
                "[ColorBleed] ERROR: no complete extraction set to publish\n");
        return false;
    }

    int directory_fd = OpenVerifiedExtractionSetDirectory(*evidence);
    if (directory_fd < 0) {
        fprintf(stderr,
                "[ColorBleed] ERROR: cannot verify extraction set for publication: %s\n",
                strerror(errno));
        return false;
    }
    bool synced = fsync(directory_fd) == 0;
    int sync_errno = errno;
    close(directory_fd);
    if (!synced) {
        fprintf(stderr,
                "[ColorBleed] ERROR: cannot sync extraction set for publication: %s\n",
                strerror(sync_errno));
        return false;
    }

#ifdef SYS_renameat2
    int rename_status = static_cast<int>(syscall(
        SYS_renameat2, AT_FDCWD, evidence->temporary_path,
        AT_FDCWD, path, RENAME_NOREPLACE));
#else
    errno = ENOSYS;
    int rename_status = -1;
#endif
    if (rename_status != 0) {
        int rename_errno = errno;
        if (rename_errno == EEXIST) {
            fprintf(stderr,
                    "[ColorBleed] ERROR: extraction-set output directory '%s' "
                    "already exists; choose a new directory for each input\n",
                    icSanitizeConsoleText(path).c_str());
        } else {
            fprintf(stderr,
                    "[ColorBleed] ERROR: cannot publish extraction set '%s': %s\n",
                    icSanitizeConsoleText(path).c_str(), strerror(rename_errno));
        }
        return false;
    }

    evidence->extraction_set_published = true;
    evidence->extraction_artifacts_published =
        evidence->extraction_artifacts_staged;
    evidence->extraction_bytes_published = evidence->extraction_bytes_staged;
    for (unsigned int i = 0; i < evidence->extraction_artifacts; i++) {
        evidence->extraction_set[i].published =
            evidence->extraction_set[i].staged;
    }
    evidence->extraction_complete = true;
    evidence->selected_bytes_published = evidence->embedded_bytes;
    ClearTemporaryEvidence(evidence);
    return true;
}

static bool PublishStagedProfile(const char *path, TiffEvidence *evidence)
{
    if (!evidence || !evidence->temporary_path[0]) {
        fprintf(stderr, "[ColorBleed] ERROR: no complete extraction temporary to publish\n");
        return false;
    }

    if (link(evidence->temporary_path, path) != 0) {
        int link_errno = errno;
        fprintf(stderr, "[ColorBleed] ERROR: cannot publish '%s': %s\n",
                icSanitizeConsoleText(path).c_str(), strerror(link_errno));
        unlink(evidence->temporary_path);
        ClearTemporaryEvidence(evidence);
        return false;
    }

    evidence->extraction_complete = true;
    return true;
}

static void RemoveStagedProfile(TiffEvidence *evidence)
{
    if (!evidence || !evidence->temporary_path[0]) {
        return;
    }
    if (unlink(evidence->temporary_path) != 0 && errno != ENOENT) {
        fprintf(stderr, "[ColorBleed] WARNING: cannot remove analysis temporary '%s': %s\n",
                icSanitizeConsoleText(evidence->temporary_path).c_str(), strerror(errno));
        return;
    }
    ClearTemporaryEvidence(evidence);
}

static const char *ValidationName(icValidateStatus status)
{
    switch (status) {
        case icValidateOK: return "valid";
        case icValidateWarning: return "warning";
        case icValidateNonCompliant: return "non-compliant";
        case icValidateCriticalError: return "critical-error";
        default: return "unknown";
    }
}

static void PrintSanitizedReport(const std::string& report)
{
    size_t start = 0;
    while (start < report.size()) {
        size_t end = report.find('\n', start);
        std::string line = report.substr(start, end == std::string::npos
                                                ? std::string::npos : end - start);
        printf("%s\n", icSanitizeConsoleText(line).c_str());
        if (end == std::string::npos) {
            break;
        }
        start = end + 1;
    }
}

static void CaptureTagDirectory(const CIccProfile& profile, TiffEvidence *evidence)
{
    evidence->tag_directory_available = true;
    evidence->tag_entries_parsed = profile.m_Tags.size();
    const TiffDirectoryEvidence *selected =
        evidence->selected_directory < evidence->directories_read
            ? &evidence->directories[evidence->selected_directory] : nullptr;
    bool declared_length_usable = selected &&
        (selected->icc_length_status == IccLengthStatus::Exact ||
         selected->icc_length_status == IccLengthStatus::TrailingCarrierData);

    for (const auto& entry : profile.m_Tags) {
        if (evidence->tags_reported == kMaxReportedTags) {
            evidence->tag_report_limit_reached = true;
            break;
        }
        IccTagEvidence& tag = evidence->tags[evidence->tags_reported];
        tag.signature = entry.TagInfo.sig;
        tag.offset = entry.TagInfo.offset;
        tag.size = entry.TagInfo.size;
        tag.end_offset = static_cast<uint64_t>(tag.offset) + tag.size;
        tag.offset_aligned = (tag.offset & 3U) == 0;
        tag.offset_at_or_after_tag_table = selected &&
            selected->icc_tag_count_available &&
            tag.offset >= selected->icc_tag_table_bytes_required;
        tag.end_within_carrier = selected && tag.end_offset <= selected->icc_bytes;
        tag.end_within_declared_profile = declared_length_usable &&
            tag.end_offset <= selected->icc_declared_profile_bytes;
        for (unsigned int i = 0; i < evidence->tags_reported; i++) {
            if (evidence->tags[i].signature == tag.signature) {
                evidence->duplicate_tag_signatures_observed++;
                break;
            }
        }
        evidence->tags_reported++;
    }
    evidence->tag_report_limit_reached =
        evidence->tag_entries_parsed > evidence->tags_reported;
}

static void CaptureLoadedTagTypes(const CIccProfile& profile, TiffEvidence *evidence)
{
    unsigned int index = 0;
    for (const auto& entry : profile.m_Tags) {
        if (index == evidence->tags_reported) {
            break;
        }
        IccTagEvidence& tag = evidence->tags[index++];
        tag.loaded = entry.pTag != nullptr;
        if (entry.pTag) {
            tag.type_signature = entry.pTag->GetType();
            tag.type_available = true;
        }
    }
}

static int DumpIccProfile(const char *profile_path, uint32_t profile_size,
                          OutputMode mode, TiffEvidence *evidence)
{
    if (mode == OutputMode::Verbose) {
        printf("\n[ICC] Embedded profile: %u bytes\n", profile_size);
        unsigned char header[40];
        FILE *stream = fopen(profile_path, "rb");
        size_t header_bytes = stream ? fread(header, 1, sizeof(header), stream) : 0;
        if (stream) {
            fclose(stream);
        }
        if (header_bytes == sizeof(header)) {
            std::string magic(reinterpret_cast<const char *>(&header[36]), 4);
            printf("[ICC] Header magic: %02x%02x%02x%02x ('%s')\n",
                   header[36], header[37], header[38], header[39],
                   icSanitizeConsoleText(magic).c_str());
        }
    }

    CIccProfile *profile = nullptr;
    {
        ScopedMicrosecondTimer timer(&evidence->open_microseconds);
        profile = OpenIccProfile(profile_path);
    }
    if (!profile) {
        fprintf(stderr, "[ColorBleed] ERROR: iccDEV rejected the embedded profile header\n");
        return 4;
    }
    evidence->icc_opened = true;
    CaptureTagDirectory(*profile, evidence);

    if (mode == OutputMode::Verbose) {
        CIccInfo info;
        printf("[ICC] Version: %s\n", info.GetVersionName(profile->m_Header.version));
        printf("[ICC] Class: %s\n", info.GetProfileClassSigName(profile->m_Header.deviceClass));
        printf("[ICC] Color space: %s\n", info.GetColorSpaceSigName(profile->m_Header.colorSpace));
        printf("[ICC] PCS: %s\n", info.GetColorSpaceSigName(profile->m_Header.pcs));
        printf("[ICC] Tag directory entries: %zu\n", profile->m_Tags.size());

        for (const auto& entry : profile->m_Tags) {
            char sig[16];
            printf("[ICC] Tag %s offset=%u size=%u loaded=%s\n",
                   icGetSig(sig, sizeof(sig), entry.TagInfo.sig, false),
                   entry.TagInfo.offset, entry.TagInfo.size,
                   entry.pTag ? "yes" : "no");
        }
    }

    if (mode != OutputMode::EvidenceJson) {
        fprintf(stderr, "[ColorBleed] ICC phase: recursively loading all tags\n");
    }
    bool tags_loaded = false;
    {
        ScopedMicrosecondTimer timer(&evidence->tag_load_microseconds);
        tags_loaded = profile->ReadTags(profile);
    }
    CaptureLoadedTagTypes(*profile, evidence);
    if (!tags_loaded) {
        fprintf(stderr, "[ColorBleed] ERROR: iccDEV failed while loading ICC tags\n");
        delete profile;
        return 5;
    }
    evidence->tags_loaded = true;

    std::string report;
    icValidateStatus status;
    {
        ScopedMicrosecondTimer timer(&evidence->validation_microseconds);
        status = profile->Validate(report);
    }
    evidence->validation_status = static_cast<int>(status);
    if (mode == OutputMode::Verbose) {
        printf("[ICC] Validation: %s (%d)\n", ValidationName(status), status);
        if (!report.empty()) {
            printf("[ICC] Validation report follows:\n");
            PrintSanitizedReport(report);
        }
    }

    delete profile;
    return status > icValidateWarning ? 6 : 0;
}

static bool OffsetVisited(const TiffEvidence& evidence, uint64_t offset)
{
    for (unsigned int i = 0; i < evidence.directories_read; i++) {
        if (evidence.directories[i].offset == offset) {
            return true;
        }
    }
    return false;
}

static bool OffsetQueued(const std::vector<PendingSubIfd>& pending, uint64_t offset)
{
    return std::any_of(pending.begin(), pending.end(), [offset](const PendingSubIfd& item) {
        return item.offset == offset;
    });
}

static bool OffsetIsAncestor(const TiffEvidence& evidence, unsigned int parent,
                             uint64_t offset)
{
    while (parent != UINT_MAX && parent < evidence.directories_read) {
        const TiffDirectoryEvidence& directory = evidence.directories[parent];
        if (directory.offset == offset) {
            return true;
        }
        parent = directory.parent_directory;
    }
    return false;
}

static void QueueSubIfds(const TiffDirectoryEvidence& directory,
                         const toff_t *offsets,
                         std::vector<PendingSubIfd>& pending,
                         TiffEvidence *evidence)
{
    if (!offsets || !directory.subifd_references) {
        return;
    }
    for (unsigned int i = 0; i < directory.subifd_references; i++) {
        uint64_t offset = static_cast<uint64_t>(offsets[i]);
        if (!offset) {
            evidence->subifd_traversal_complete = false;
            continue;
        }
        if (OffsetIsAncestor(*evidence, directory.ordinal, offset)) {
            evidence->cycle_references++;
            continue;
        }
        if (OffsetVisited(*evidence, offset) || OffsetQueued(pending, offset)) {
            evidence->duplicate_offset_references++;
            continue;
        }
        // A cycle or duplicate at the depth boundary needs no traversal.  Only
        // a novel descendant consumes another level and makes the graph bounded.
        if (directory.depth >= kMaxSubIfdDepth) {
            evidence->depth_limit_reached = true;
            evidence->subifd_traversal_complete = false;
            continue;
        }
        if (pending.size() == kMaxDirectories) {
            evidence->directory_limit_reached = true;
            evidence->subifd_traversal_complete = false;
            continue;
        }
        pending.push_back({offset, directory.ordinal, directory.depth + 1});
    }
}

static int InspectCurrentDirectory(TIFF *tiff, bool is_subifd,
                                   unsigned int parent_directory,
                                   unsigned int depth, unsigned int main_index,
                                   OutputMode mode, const char *dst_path,
                                   bool extract_all,
                                   bool& staging_failed,
                                   std::vector<PendingSubIfd>& pending,
                                   TiffEvidence *evidence)
{
    if (evidence->directories_read == kMaxDirectories) {
        evidence->directory_limit_reached = true;
        return 8;
    }

    unsigned int ordinal = evidence->directories_read;
    TiffDirectoryEvidence& directory = evidence->directories[ordinal];
    memset(&directory, 0, sizeof(directory));
    directory.ordinal = ordinal;
    directory.parent_directory = parent_directory;
    directory.depth = depth;
    directory.main_index = main_index;
    directory.offset = static_cast<uint64_t>(TIFFCurrentDirOffset(tiff));
    directory.is_subifd = is_subifd;

    TIFFGetField(tiff, TIFFTAG_IMAGEWIDTH, &directory.width);
    TIFFGetField(tiff, TIFFTAG_IMAGELENGTH, &directory.height);
    TIFFGetFieldDefaulted(tiff, TIFFTAG_BITSPERSAMPLE, &directory.bits_per_sample);
    TIFFGetFieldDefaulted(tiff, TIFFTAG_SAMPLESPERPIXEL, &directory.samples_per_pixel);
    TIFFGetFieldDefaulted(tiff, TIFFTAG_COMPRESSION, &directory.compression);
    TIFFGetFieldDefaulted(tiff, TIFFTAG_PHOTOMETRIC, &directory.photometric);
    TIFFGetFieldDefaulted(tiff, TIFFTAG_PLANARCONFIG, &directory.planar_config);
    TIFFGetFieldDefaulted(tiff, TIFFTAG_SAMPLEFORMAT, &directory.sample_format);
    TIFFGetFieldDefaulted(tiff, TIFFTAG_ORIENTATION, &directory.orientation);
    TIFFGetFieldDefaulted(tiff, TIFFTAG_RESOLUTIONUNIT, &directory.resolution_unit);
    TIFFGetField(tiff, TIFFTAG_XRESOLUTION, &directory.x_resolution);
    TIFFGetField(tiff, TIFFTAG_YRESOLUTION, &directory.y_resolution);
    directory.pixel_count = static_cast<uint64_t>(directory.width) * directory.height;
    directory.is_tiled = TIFFIsTiled(tiff) != 0;
    if (directory.is_tiled) {
        TIFFGetField(tiff, TIFFTAG_TILEWIDTH, &directory.tile_width);
        TIFFGetField(tiff, TIFFTAG_TILELENGTH, &directory.tile_height);
        directory.block_count = static_cast<uint64_t>(TIFFNumberOfTiles(tiff));
    } else {
        TIFFGetFieldDefaulted(tiff, TIFFTAG_ROWSPERSTRIP, &directory.rows_per_strip);
        directory.block_count = static_cast<uint64_t>(TIFFNumberOfStrips(tiff));
    }
    directory.codec_available = TIFFIsCODECConfigured(directory.compression) != 0;

    uint16_t subifd_count = 0;
    toff_t *subifd_offsets = nullptr;
    if (TIFFGetField(tiff, TIFFTAG_SUBIFD, &subifd_count, &subifd_offsets) == 1 &&
        subifd_offsets) {
        directory.subifd_references = subifd_count;
        evidence->subifd_references += subifd_count;
    }

    uint32_t profile_size = 0;
    void *profile_bytes = nullptr;
    // docs/iccDEV/specifications/ICC-Technote-ProfileEmbedding.pdf, TIFF
    // section: tag 34675 is one
    // UNDEFINED field, its count is the embedded profile byte count, and the
    // field is extracted intact.  Analyze the ICC header inside that carrier,
    // but stage and publish all profile_size bytes returned by libtiff.
    if (TIFFGetField(tiff, TIFFTAG_ICCPROFILE, &profile_size, &profile_bytes) == 1 &&
        profile_bytes && profile_size > 0) {
        directory.icc_too_large = profile_size > EmbeddedProfileLimit();
        evidence->any_profile_too_large =
            evidence->any_profile_too_large || directory.icc_too_large;
        evidence->profile_directories++;
        evidence->icc_carrier_bytes_observed += profile_size;
        const icUInt8Number *begin = static_cast<const icUInt8Number *>(profile_bytes);
        bool selected_field = evidence->selected_directory == UINT_MAX;
        {
            ScopedMicrosecondTimer timer(&evidence->field_analysis_microseconds);
            AnalyzeIccField(begin, profile_size, !directory.icc_too_large, directory);
            if (selected_field) {
                AnalyzeIccTagDataLayout(begin, directory, evidence);
            }
        }
        if (directory.icc_hashes_computed) {
            evidence->icc_fields_hashed++;
            evidence->icc_hash_input_bytes +=
                static_cast<uint64_t>(profile_size) +
                directory.icc_declared_profile_bytes +
                directory.icc_trailing_bytes;
        }
        unsigned int extraction_artifact = kNoArtifact;
        if (extract_all) {
            extraction_artifact = evidence->extraction_artifacts;
            bool staged = false;
            {
                ScopedMicrosecondTimer timer(&evidence->stage_microseconds);
                staged = StageExtractionSetArtifact(
                    dst_path, begin, profile_size, directory,
                    staging_failed, evidence);
            }
            if (!staged && !directory.icc_too_large) {
                staging_failed = true;
            }
        }
        if (selected_field) {
            evidence->selected_directory = ordinal;
            evidence->embedded_bytes = profile_size;
            if (directory.icc_sha256[0]) {
                snprintf(evidence->sha256, sizeof(evidence->sha256), "%s",
                         directory.icc_sha256);
            }
            if (directory.icc_too_large) {
                evidence->profile_too_large = true;
            } else if (extract_all) {
                evidence->selected_extraction_artifact = extraction_artifact;
                if (extraction_artifact < evidence->extraction_artifacts &&
                    evidence->extraction_set[extraction_artifact].staged) {
                    evidence->selected_bytes_staged = profile_size;
                }
            } else {
                bool staged = false;
                {
                    ScopedMicrosecondTimer timer(&evidence->stage_microseconds);
                    staged = StageProfileFile(
                        dst_path, begin, profile_size, evidence);
                }
                if (staged) {
                    evidence->selected_bytes_staged = profile_size;
                } else {
                    staging_failed = true;
                }
            }
        }
    }

    evidence->directories_read++;
    if (is_subifd) {
        evidence->subifd_directories++;
    } else {
        evidence->main_directories++;
    }

    if (mode == OutputMode::Verbose) {
        printf("\n");
        PrintTiffDirectoryReport(tiff, directory, *evidence);
    }

    QueueSubIfds(directory, subifd_offsets, pending, evidence);
    return 0;
}

static int DumpTiff(int input_fd, const char *src_path, const char *dst_path,
                    bool extract_all, OutputMode mode, TiffEvidence *evidence)
{
    ScopedMicrosecondTimer traversal_timer(&evidence->traversal_microseconds);
    g_tiff_evidence = evidence;
    TIFFSetErrorHandler(TiffErrorHandler);
    TIFFSetWarningHandler(TiffWarningHandler);

    // Keep libtiff's normal Classic TIFF/BigTIFF field handling, but do not
    // memory-map the complete carrier in addition to materializing tag 34675.
    TIFF *tiff = input_fd >= 0
        ? TIFFFdOpen(input_fd, src_path, "rm")
        : nullptr;
    if (!tiff) {
        fprintf(stderr, "[ColorBleed] ERROR: libtiff could not open '%s'\n",
                icSanitizeConsoleText(src_path).c_str());
        return 2;
    }

    evidence->big_tiff = TIFFIsBigTIFF(tiff) != 0;
    evidence->big_endian = TIFFIsBigEndian(tiff) != 0;
    evidence->subifd_traversal_complete = true;
    std::vector<PendingSubIfd> pending;
    pending.reserve(kMaxDirectories);
    bool staging_failed = false;
    unsigned int main_index = 0;

    for (;;) {
        uint64_t offset = static_cast<uint64_t>(TIFFCurrentDirOffset(tiff));
        if (OffsetVisited(*evidence, offset)) {
            evidence->cycle_references++;
            TIFFCleanup(tiff);
            fprintf(stderr, "[ColorBleed] ERROR: cycle in main TIFF directory chain\n");
            return 8;
        }
        int inspect_status = InspectCurrentDirectory(
            tiff, false, UINT_MAX, 0, main_index, mode, dst_path, extract_all,
            staging_failed, pending, evidence);
        if (inspect_status) {
            TIFFCleanup(tiff);
            return inspect_status;
        }
        if (TIFFLastDirectory(tiff)) {
            evidence->main_chain_complete = true;
            break;
        }
        if (evidence->directories_read == kMaxDirectories) {
            evidence->directory_limit_reached = true;
            TIFFCleanup(tiff);
            fprintf(stderr, "[ColorBleed] ERROR: TIFF directory cap reached (%u)\n",
                    kMaxDirectories);
            return 8;
        }

        unsigned int errors_before = evidence->libtiff_errors;
        if (TIFFReadDirectory(tiff) != 1) {
            TIFFCleanup(tiff);
            fprintf(stderr, "[ColorBleed] ERROR: failed to read main TIFF directory %u%s\n",
                    main_index + 1, evidence->libtiff_errors > errors_before
                                        ? " after a libtiff error" : "");
            return 8;
        }
        main_index++;
    }

    for (size_t i = 0; i < pending.size(); i++) {
        PendingSubIfd item = pending[i];
        if (OffsetVisited(*evidence, item.offset)) {
            evidence->duplicate_offset_references++;
            continue;
        }
        if (evidence->directories_read == kMaxDirectories) {
            evidence->directory_limit_reached = true;
            evidence->subifd_traversal_complete = false;
            break;
        }
        unsigned int errors_before = evidence->libtiff_errors;
        if (TIFFSetSubDirectory(tiff, static_cast<toff_t>(item.offset)) != 1) {
            evidence->subifd_traversal_complete = false;
            TIFFCleanup(tiff);
            fprintf(stderr, "[ColorBleed] ERROR: failed to read SubIFD at offset %llu%s\n",
                    static_cast<unsigned long long>(item.offset),
                    evidence->libtiff_errors > errors_before
                        ? " after a libtiff error" : "");
            return 8;
        }
        int inspect_status = InspectCurrentDirectory(
            tiff, true, item.parent_directory, item.depth, UINT_MAX, mode,
            dst_path, extract_all, staging_failed, pending, evidence);
        if (inspect_status) {
            TIFFCleanup(tiff);
            return inspect_status;
        }
    }

    if (!evidence->subifd_traversal_complete || evidence->directory_limit_reached ||
        evidence->depth_limit_reached) {
        TIFFCleanup(tiff);
        fprintf(stderr, "[ColorBleed] ERROR: incomplete bounded TIFF directory graph\n");
        return 8;
    }
    evidence->graph_complete = evidence->main_chain_complete;
    TIFFCleanup(tiff);
    traversal_timer.Stop();

    if (mode == OutputMode::Verbose) {
        printf("\n[TIFF] Directories read: %u (main=%u SubIFD=%u); "
               "directories with ICC: %u\n",
               evidence->directories_read, evidence->main_directories,
               evidence->subifd_directories, evidence->profile_directories);
    }

    if (evidence->any_profile_too_large) {
        fprintf(stderr,
                "[ColorBleed] ERROR: an embedded ICC field exceeds %u-byte limit\n",
                EmbeddedProfileLimit());
        return 9;
    }

    if (evidence->selected_directory == UINT_MAX) {
        if (dst_path) {
            fprintf(stderr, "[ColorBleed] ERROR: no embedded ICC profile to extract\n");
            return 3;
        }
        return 0;
    }

    if (staging_failed) {
        return 7;
    }

    if (evidence->profile_directories > 1) {
        if (extract_all) {
            fprintf(stderr,
                    "[ColorBleed] WARNING: multiple TIFF directories contain ICC "
                    "profiles; diagnostics use directory %u and extraction preserves all\n",
                    evidence->selected_directory);
        } else {
            fprintf(stderr,
                    "[ColorBleed] WARNING: multiple TIFF directories contain ICC "
                    "profiles; diagnostics and extraction use directory %u\n",
                    evidence->selected_directory);
        }
    }

    if (extract_all) {
        evidence->extraction_set_staging_complete =
            evidence->extraction_artifacts == evidence->profile_directories &&
            evidence->extraction_artifacts_staged == evidence->extraction_artifacts;
        if (!evidence->extraction_set_staging_complete ||
            evidence->selected_extraction_artifact >=
                evidence->extraction_artifacts) {
            return 7;
        }

        const ExtractionArtifactEvidence& selected_artifact =
            evidence->extraction_set[evidence->selected_extraction_artifact];
        bool published = false;
        {
            ScopedMicrosecondTimer timer(&evidence->publish_microseconds);
            published = PublishExtractionSet(dst_path, evidence);
        }
        if (!published) {
            return 7;
        }
        if (mode == OutputMode::Verbose) {
            printf("[ColorBleed] Extracted %u ICC fields (%llu bytes) to %s\n",
                   evidence->extraction_artifacts_published,
                   static_cast<unsigned long long>(
                       evidence->extraction_bytes_published),
                   icSanitizeConsoleText(dst_path).c_str());
        }
        std::string profile_path = std::string(dst_path) + "/" +
            selected_artifact.filename;
        return DumpIccProfile(
            profile_path.c_str(), evidence->embedded_bytes, mode, evidence);
    }

    if (dst_path) {
        bool published = false;
        {
            ScopedMicrosecondTimer timer(&evidence->publish_microseconds);
            published = PublishStagedProfile(dst_path, evidence);
        }
        if (!published) {
            return 7;
        }
        evidence->selected_bytes_published = evidence->embedded_bytes;
        if (mode == OutputMode::Verbose) {
            printf("[ColorBleed] Extracted %u original ICC bytes to %s sha256=%s\n",
                   evidence->embedded_bytes, icSanitizeConsoleText(dst_path).c_str(),
                   evidence->sha256);
        }
    }

    const char *profile_path = evidence->temporary_path;
    int profile_status = DumpIccProfile(
        profile_path, evidence->embedded_bytes, mode, evidence);
    RemoveStagedProfile(evidence);
    return profile_status;
}

static const char *OutcomeName(const SandboxResult& result)
{
    if (result.SanitizerFinding()) return "sanitizer-finding";
    if (result.crashed) return result.timed_out ? "timeout" : "crash";
    if (result.exit_code == 0) return "clean";
    return "soft-failure";
}

static void PrintSummary(const SandboxResult& result, const TiffEvidence& evidence)
{
    const char *validation = evidence.validation_status >= 0
        ? ValidationName(static_cast<icValidateStatus>(evidence.validation_status)) : "not-run";
    std::string selected = evidence.selected_directory == UINT_MAX
        ? "none" : std::to_string(evidence.selected_directory);
    printf("[ColorBleed] RESULT outcome=%s exit=%d directories=%u main_ifds=%u "
           "sub_ifds=%u sub_ifd_refs=%u graph_complete=%s icc_directories=%u "
           "selected=%s bytes=%u sha256=%s extracted=%s opened=%s tags_loaded=%s "
           "validation=%s libtiff_warnings=%u libtiff_errors=%u\n",
           OutcomeName(result), result.exit_code, evidence.directories_read,
           evidence.main_directories, evidence.subifd_directories,
           evidence.subifd_references, evidence.graph_complete ? "yes" : "no",
           evidence.profile_directories, selected.c_str(), evidence.embedded_bytes,
           evidence.sha256[0] ? evidence.sha256 : "none",
           evidence.extraction_complete ? "yes" : "no",
           evidence.icc_opened ? "yes" : "no", evidence.tags_loaded ? "yes" : "no",
           validation, evidence.libtiff_warnings, evidence.libtiff_errors);
}

static void PrintJsonFloat(float value)
{
    if (std::isfinite(value)) {
        printf("%.9g", static_cast<double>(value));
    } else {
        printf("null");
    }
}

static void PrintJsonHash(const char *name, const char *value)
{
    if (value && value[0]) {
        printf("\"%s\":\"%s\",", name, value);
    } else {
        printf("\"%s\":null,", name);
    }
}

static void PrintJsonNullableBoolean(const char *name, bool known, bool value)
{
    if (known) {
        printf("\"%s\":%s,", name, value ? "true" : "false");
    } else {
        printf("\"%s\":null,", name);
    }
}

static void PrintProfileHeaderJson(const TiffDirectoryEvidence *directory)
{
    printf("\"profileHeader\":{");
    if (!directory || !directory->icc_profile_header_available) {
        printf("\"available\":false,\"signature\":null,"
               "\"signatureRaw\":null,\"signatureValid\":null,"
               "\"versionRaw\":null,\"versionName\":null,"
               "\"profileClass\":null,\"profileClassRaw\":null,"
               "\"profileClassName\":null,\"dataColorSpace\":null,"
               "\"dataColorSpaceRaw\":null,\"dataColorSpaceName\":null,"
               "\"pcs\":null,\"pcsRaw\":null,\"pcsName\":null,"
               "\"tagCount\":null,\"tagTableBytesRequired\":null,"
               "\"tagTableWithinCarrier\":null,"
               "\"tagTableWithinDeclaredProfile\":null},");
        return;
    }

    CIccInfo info;
    std::string version_name = info.GetVersionName(directory->icc_profile_version);
    std::string profile_class_name = info.GetProfileClassSigName(
        static_cast<icProfileClassSignature>(directory->icc_profile_class));
    std::string data_color_space_name = info.GetColorSpaceSigName(
        static_cast<icColorSpaceSignature>(directory->icc_data_color_space));
    std::string pcs_name = info.GetColorSpaceSigName(
        static_cast<icColorSpaceSignature>(directory->icc_pcs));
    printf("\"available\":true,\"signature\":\"%s\","
           "\"signatureRaw\":%u,\"signatureValid\":%s,"
           "\"versionRaw\":%u,\"versionName\":\"%s\","
           "\"profileClass\":\"%s\",\"profileClassRaw\":%u,"
           "\"profileClassName\":\"%s\","
           "\"dataColorSpace\":\"%s\",\"dataColorSpaceRaw\":%u,"
           "\"dataColorSpaceName\":\"%s\","
           "\"pcs\":\"%s\",\"pcsRaw\":%u,\"pcsName\":\"%s\",",
           SignatureJsonText(directory->icc_header_signature).c_str(),
           directory->icc_header_signature,
           directory->icc_header_signature_valid ? "true" : "false",
           directory->icc_profile_version, JsonEscape(version_name.c_str()).c_str(),
           SignatureJsonText(directory->icc_profile_class).c_str(),
           directory->icc_profile_class,
           JsonEscape(profile_class_name.c_str()).c_str(),
           SignatureJsonText(directory->icc_data_color_space).c_str(),
           directory->icc_data_color_space,
           JsonEscape(data_color_space_name.c_str()).c_str(),
           SignatureJsonText(directory->icc_pcs).c_str(), directory->icc_pcs,
           JsonEscape(pcs_name.c_str()).c_str());
    if (directory->icc_tag_count_available) {
        printf("\"tagCount\":%u,\"tagTableBytesRequired\":%llu,"
               "\"tagTableWithinCarrier\":%s,"
               "\"tagTableWithinDeclaredProfile\":%s},",
               directory->icc_tag_count,
               static_cast<unsigned long long>(directory->icc_tag_table_bytes_required),
               directory->icc_tag_table_within_carrier ? "true" : "false",
               directory->icc_tag_table_within_declared_profile ? "true" : "false");
    } else {
        printf("\"tagCount\":null,\"tagTableBytesRequired\":null,"
               "\"tagTableWithinCarrier\":null,"
               "\"tagTableWithinDeclaredProfile\":null},");
    }
}

static void PrintIccPrecisionJson(const TiffDirectoryEvidence *directory)
{
    if (!directory || !directory->has_icc) {
        printf("\"carrierBytes\":0,\"carrierSha256\":null,"
               "\"carrierBytesMultipleOf4\":null,"
               "\"headerDeclaredProfileBytes\":null,"
               "\"headerDeclaredProfileBytesMultipleOf4\":null,"
               "\"declaredProfileBytes\":null,\"declaredProfileSha256\":null,"
               "\"declaredProfileBytesMultipleOf4\":null,"
               "\"trailingBytes\":null,\"trailingSha256\":null,"
               "\"lengthStatus\":\"not-present\",\"hashesComputed\":false,");
        PrintProfileHeaderJson(directory);
        return;
    }

    printf("\"carrierBytes\":%u,", directory->icc_bytes);
    PrintJsonHash("carrierSha256", directory->icc_sha256);
    printf("\"carrierBytesMultipleOf4\":%s,",
           (directory->icc_bytes & 3U) == 0 ? "true" : "false");
    if (directory->icc_header_declared_available) {
        printf("\"headerDeclaredProfileBytes\":%u,"
               "\"headerDeclaredProfileBytesMultipleOf4\":%s,",
               directory->icc_header_declared_bytes,
               (directory->icc_header_declared_bytes & 3U) == 0
                   ? "true" : "false");
    } else {
        printf("\"headerDeclaredProfileBytes\":null,"
               "\"headerDeclaredProfileBytesMultipleOf4\":null,");
    }
    printf("\"declaredProfileBytes\":%u,",
           directory->icc_declared_profile_bytes);
    PrintJsonHash("declaredProfileSha256",
                  directory->icc_declared_profile_sha256);
    printf("\"declaredProfileBytesMultipleOf4\":%s,",
           (directory->icc_declared_profile_bytes & 3U) == 0
               ? "true" : "false");
    printf("\"trailingBytes\":%u,", directory->icc_trailing_bytes);
    PrintJsonHash("trailingSha256", directory->icc_trailing_sha256);
    printf("\"lengthStatus\":\"%s\",\"hashesComputed\":%s,",
           IccLengthStatusName(directory->icc_length_status),
           directory->icc_hashes_computed ? "true" : "false");
    PrintProfileHeaderJson(directory);
}

static void PrintTagDirectoryJson(const TiffEvidence& evidence,
                                  const TiffDirectoryEvidence *selected)
{
    printf("\"tagDirectory\":{\"available\":%s,"
           "\"parsedEntries\":%llu,\"reportedEntries\":%u,"
           "\"reportLimit\":%u,\"reportLimitReached\":%s,"
           "\"duplicateSignaturesObserved\":%u,",
           evidence.tag_directory_available ? "true" : "false",
           static_cast<unsigned long long>(evidence.tag_entries_parsed),
           evidence.tags_reported, kMaxReportedTags,
           evidence.tag_report_limit_reached ? "true" : "false",
           evidence.duplicate_tag_signatures_observed);
    if (selected && selected->icc_tag_count_available &&
        evidence.tag_directory_available) {
        printf("\"headerCountMatchesParsed\":%s,",
               selected->icc_tag_count == evidence.tag_entries_parsed
                   ? "true" : "false");
    } else {
        printf("\"headerCountMatchesParsed\":null,");
    }
    printf("\"entries\":[");
    CIccInfo info;
    for (unsigned int i = 0; i < evidence.tags_reported; i++) {
        const IccTagEvidence& tag = evidence.tags[i];
        const char *tag_name_value = info.GetTagSigName(
            static_cast<icTagSignature>(tag.signature));
        std::string tag_name = tag_name_value ? tag_name_value : "Unknown";
        printf("%s{\"index\":%u,\"signature\":\"%s\","
               "\"signatureRaw\":%u,\"iccDevName\":\"%s\","
               "\"offset\":%u,\"size\":%u,\"endOffset\":%llu,"
               "\"offsetAligned\":%s,\"offsetAtOrAfterTagTable\":%s,"
               "\"endWithinCarrier\":%s,"
               "\"endWithinDeclaredProfile\":%s,\"loaded\":%s,",
               i ? "," : "", i, SignatureJsonText(tag.signature).c_str(),
               tag.signature, JsonEscape(tag_name.c_str()).c_str(),
               tag.offset, tag.size,
               static_cast<unsigned long long>(tag.end_offset),
               tag.offset_aligned ? "true" : "false",
               tag.offset_at_or_after_tag_table ? "true" : "false",
               tag.end_within_carrier ? "true" : "false",
               tag.end_within_declared_profile ? "true" : "false",
               tag.loaded ? "true" : "false");
        if (tag.type_available) {
            const char *type_name_value = info.GetTagTypeSigName(
                static_cast<icTagTypeSignature>(tag.type_signature));
            std::string type_name = type_name_value ? type_name_value : "Unknown";
            printf("\"typeSignature\":\"%s\",\"typeSignatureRaw\":%u,"
                   "\"iccDevTypeName\":\"%s\"}",
                   SignatureJsonText(tag.type_signature).c_str(),
                   tag.type_signature, JsonEscape(type_name.c_str()).c_str());
        } else {
            printf("\"typeSignature\":null,\"typeSignatureRaw\":null,"
                   "\"iccDevTypeName\":null}");
        }
    }
    printf("]},");
}

static void PrintTagDataLayoutJson(const TiffEvidence& evidence)
{
    bool complete =
        evidence.tag_layout_status == IccLayoutAnalysisStatus::Complete;
    const char *reason = IccLayoutReasonName(evidence.tag_layout_reason);
    printf("\"tagDataLayout\":{\"analysisStatus\":\"%s\",\"reason\":",
           IccLayoutAnalysisStatusName(evidence.tag_layout_status));
    if (reason) {
        printf("\"%s\",", reason);
    } else {
        printf("null,");
    }
    printf("\"proofComplete\":%s,\"declaredEntries\":%u,"
           "\"examinedEntries\":%u,\"entryLimit\":%u,"
           "\"reportLimitReached\":%s,\"tagTableEndOffset\":%llu,"
           "\"uniqueRangesObserved\":%u,"
           "\"exactSharedReferencesObserved\":%u,"
           "\"duplicateSignatureReferencesObserved\":%u,"
           "\"partialOverlapPairsObserved\":%u,"
           "\"sequenceBreaksObserved\":%u,"
           "\"unexpectedGapBytesObserved\":%llu,"
           "\"rangeEndsOutsideDeclaredProfileObserved\":%u,"
           "\"paddingBytesExamined\":%llu,"
           "\"paddingSpansUnavailable\":%u,"
           "\"nonZeroPaddingBytesObserved\":%u,"
           "\"lastPaddedEndOffset\":%llu,",
           evidence.tag_layout_proof_complete ? "true" : "false",
           evidence.tag_layout_entries_declared,
           evidence.tag_layout_entries_examined, kMaxReportedTags,
           evidence.tag_layout_status == IccLayoutAnalysisStatus::Bounded
               ? "true" : "false",
           static_cast<unsigned long long>(evidence.tag_layout_tag_table_end),
           evidence.tag_layout_unique_ranges_observed,
           evidence.tag_layout_exact_shared_references_observed,
           evidence.tag_layout_duplicate_signatures_observed,
           evidence.tag_layout_partial_overlap_pairs_observed,
           evidence.tag_layout_sequence_breaks_observed,
           static_cast<unsigned long long>(
               evidence.tag_layout_unexpected_gap_bytes_observed),
           evidence.tag_layout_range_ends_outside_declared_observed,
           static_cast<unsigned long long>(
               evidence.tag_layout_padding_bytes_examined),
           evidence.tag_layout_padding_spans_unavailable,
           evidence.tag_layout_nonzero_padding_bytes_observed,
           static_cast<unsigned long long>(evidence.tag_layout_last_padded_end));

    PrintJsonNullableBoolean(
        "duplicateSignaturesAbsent",
        complete || evidence.tag_layout_duplicate_signatures_observed != 0,
        evidence.tag_layout_duplicate_signatures_observed == 0);
    PrintJsonNullableBoolean(
        "allTagDataRangesWithinDeclaredProfile",
        complete ||
            evidence.tag_layout_range_ends_outside_declared_observed != 0,
        evidence.tag_layout_all_ranges_within_declared);
    PrintJsonNullableBoolean(
        "firstTagDataImmediatelyAfterTagTable",
        complete && evidence.tag_layout_unique_ranges_observed != 0,
        evidence.tag_layout_first_data_immediately_after_table);
    PrintJsonNullableBoolean(
        "uniqueTagDataRangesContiguous", complete,
        evidence.tag_layout_sequence_breaks_observed == 0);
    PrintJsonNullableBoolean(
        "onlyExactSharedRangesOverlap",
        complete || evidence.tag_layout_partial_overlap_pairs_observed != 0,
        evidence.tag_layout_partial_overlap_pairs_observed == 0);
    PrintJsonNullableBoolean(
        "allPaddingBytesZero",
        complete && evidence.tag_layout_padding_proof_complete,
        evidence.tag_layout_nonzero_padding_bytes_observed == 0);
    PrintJsonNullableBoolean(
        "lastPaddedEndMatchesDeclaredProfile", complete,
        evidence.tag_layout_last_padded_end_matches_declared);

    printf("\"entries\":[");
    for (unsigned int i = 0; i < evidence.tag_layout_entries_examined; i++) {
        const IccTagLayoutEntryEvidence& entry =
            evidence.tag_layout_entries[i];
        printf("%s{\"index\":%u,\"signature\":\"%s\","
               "\"signatureRaw\":%u,\"offset\":%u,\"size\":%u,"
               "\"endOffset\":%llu,\"paddedEndOffset\":%llu,"
               "\"offsetAligned\":%s,"
               "\"offsetAtOrAfterTagTable\":%s,"
               "\"endWithinDeclaredProfile\":%s,"
               "\"duplicateSignature\":%s,\"sharesExactRange\":%s,"
               "\"partialOverlapObserved\":%s}",
               i ? "," : "", i, SignatureJsonText(entry.signature).c_str(),
               entry.signature, entry.offset, entry.size,
               static_cast<unsigned long long>(entry.end_offset),
               static_cast<unsigned long long>(entry.padded_end_offset),
               entry.offset_aligned ? "true" : "false",
               entry.offset_at_or_after_tag_table ? "true" : "false",
               entry.end_within_declared_profile ? "true" : "false",
               entry.duplicate_signature ? "true" : "false",
               entry.shares_exact_range ? "true" : "false",
               entry.partial_overlap_observed ? "true" : "false");
    }
    printf("]},");
}

static void PrintExtractionSetJson(const char *dst_path,
                                   const TiffEvidence& evidence)
{
    printf("\"extractionSet\":{");
    printf("\"requested\":%s,",
           evidence.extract_all_requested ? "true" : "false");
    if (evidence.extract_all_requested && dst_path) {
        printf("\"outputDirectory\":\"%s\",",
               JsonEscape(dst_path).c_str());
    } else {
        printf("\"outputDirectory\":null,");
    }
    printf("\"stagingComplete\":%s,\"published\":%s,"
           "\"aggregateLimitExceeded\":%s,"
           "\"artifactsObserved\":%u,\"artifactsStaged\":%u,"
           "\"artifactsPublished\":%u,\"duplicateDigests\":%u,"
           "\"artifactLimit\":%u,",
           evidence.extraction_set_staging_complete ? "true" : "false",
           evidence.extraction_set_published ? "true" : "false",
           evidence.extraction_set_limit_exceeded ? "true" : "false",
           evidence.extraction_artifacts,
           evidence.extraction_artifacts_staged,
           evidence.extraction_artifacts_published,
           evidence.extraction_duplicate_digests, kMaxDirectories);
    if (evidence.extract_all_requested) {
        printf("\"byteLimit\":%llu,",
               static_cast<unsigned long long>(
                   evidence.extraction_byte_limit));
    } else {
        printf("\"byteLimit\":null,");
    }
    printf("\"bytesObserved\":%llu,\"bytesStaged\":%llu,"
           "\"bytesPublished\":%llu,\"artifacts\":[",
           static_cast<unsigned long long>(
               evidence.extraction_bytes_observed),
           static_cast<unsigned long long>(
               evidence.extraction_bytes_staged),
           static_cast<unsigned long long>(
               evidence.extraction_bytes_published));
    for (unsigned int i = 0; i < evidence.extraction_artifacts; i++) {
        const ExtractionArtifactEvidence& artifact = evidence.extraction_set[i];
        const TiffDirectoryEvidence& directory =
            evidence.directories[artifact.directory];
        printf("%s{\"artifact\":%u,\"directory\":%u,\"kind\":\"%s\","
               "\"offset\":%llu,\"bytes\":%u,",
               i ? "," : "", i, artifact.directory,
               DirectoryKindName(directory),
               static_cast<unsigned long long>(directory.offset),
               artifact.bytes);
        if (directory.icc_sha256[0]) {
            printf("\"sha256\":\"%s\",", directory.icc_sha256);
        } else {
            printf("\"sha256\":null,");
        }
        if (artifact.filename[0]) {
            printf("\"filename\":\"%s\",",
                   JsonEscape(artifact.filename).c_str());
        } else {
            printf("\"filename\":null,");
        }
        if (artifact.duplicate_of == kNoArtifact) {
            printf("\"duplicateOf\":null,");
        } else {
            printf("\"duplicateOf\":%u,", artifact.duplicate_of);
        }
        printf("\"tooLarge\":%s,\"staged\":%s,\"published\":%s}",
               directory.icc_too_large ? "true" : "false",
               artifact.staged ? "true" : "false",
               artifact.published ? "true" : "false");
    }
    printf("]},");
}

static void PrintInputIdentityJson(const TiffEvidence& evidence)
{
    bool complete =
        evidence.input_identity_status == InputIdentityStatus::Complete;
    printf("\"inputIdentity\":{\"algorithm\":\"sha256\","
           "\"status\":\"%s\",\"complete\":%s,",
           InputIdentityStatusName(evidence.input_identity_status),
           complete ? "true" : "false");
    if (evidence.input_sha256[0]) {
        printf("\"sha256\":\"%s\",", evidence.input_sha256);
    } else {
        printf("\"sha256\":null,");
    }
    printf("\"bytesHashed\":%llu,\"byteLimit\":%llu,",
           static_cast<unsigned long long>(
               evidence.input_identity_bytes_hashed),
           static_cast<unsigned long long>(
               evidence.input_identity_byte_limit));
    if (evidence.input_identity_baseline_available) {
        printf("\"expectedBytes\":%llu,\"device\":%llu,\"inode\":%llu,",
               static_cast<unsigned long long>(
                   evidence.input_identity_expected_bytes),
               static_cast<unsigned long long>(
                   evidence.input_identity_device),
               static_cast<unsigned long long>(
                   evidence.input_identity_inode));
    } else {
        printf("\"expectedBytes\":null,\"device\":null,\"inode\":null,");
    }
    if (evidence.input_identity_baseline_available &&
        evidence.input_regular_file) {
        printf("\"sizeMatchesPreflight\":%s,",
               evidence.input_identity_expected_bytes == evidence.input_file_bytes
                   ? "true" : "false");
    } else {
        printf("\"sizeMatchesPreflight\":null,");
    }
    if (evidence.input_identity_stability_checked) {
        printf("\"stableThroughProcessing\":%s},",
               evidence.input_identity_stable_through_processing
                   ? "true" : "false");
    } else {
        printf("\"stableThroughProcessing\":null},");
    }
}

static void PrintEvidenceJson(const char *src_path, const char *dst_path,
                              const SandboxResult& result, const TiffEvidence& evidence,
                              bool qa_flags)
{
    printf("{");
    printf("\"schema\":\"colorbleed-tiff-evidence/v1\",");
    printf("\"tool\":\"iccTiffDump_unsafe\",");
    printf("\"input\":\"%s\",", JsonEscape(src_path).c_str());
    if (dst_path) {
        printf("\"output\":\"%s\",", JsonEscape(dst_path).c_str());
    } else {
        printf("\"output\":null,");
    }
    PrintInputIdentityJson(evidence);
    printf("\"mode\":\"%s\",", ModeName(OutputMode::EvidenceJson));
    printf("\"outcome\":\"%s\",", OutcomeName(result));
    printf("\"tiff\":{");
    printf("\"directoriesRead\":%u,\"mainDirectories\":%u,"
           "\"subIfdDirectories\":%u,\"subIfdReferences\":%u,"
           "\"duplicateOffsetReferences\":%u,\"cycleReferences\":%u,"
           "\"iccDirectories\":%u,\"iccFieldLimitExceeded\":%s,",
           evidence.directories_read, evidence.main_directories,
           evidence.subifd_directories, evidence.subifd_references,
           evidence.duplicate_offset_references, evidence.cycle_references,
           evidence.profile_directories,
           evidence.any_profile_too_large ? "true" : "false");
    if (evidence.selected_directory == UINT_MAX) {
        printf("\"selectedDirectory\":null,\"selectedDirectoryKind\":null,");
    } else {
        printf("\"selectedDirectory\":%u,\"selectedDirectoryKind\":\"%s\",",
               evidence.selected_directory,
               DirectoryKindName(evidence.directories[evidence.selected_directory]));
    }
    printf("\"bigTiff\":%s,\"bigEndian\":%s,"
           "\"mainChainComplete\":%s,\"subIfdTraversalComplete\":%s,"
           "\"graphComplete\":%s,\"directoryLimitReached\":%s,"
           "\"depthLimitReached\":%s,\"directoryLimit\":%u,"
           "\"subIfdDepthLimit\":%u,\"warnings\":%u,\"errors\":%u,",
           evidence.big_tiff ? "true" : "false",
           evidence.big_endian ? "true" : "false",
           evidence.main_chain_complete ? "true" : "false",
           evidence.subifd_traversal_complete ? "true" : "false",
           evidence.graph_complete ? "true" : "false",
           evidence.directory_limit_reached ? "true" : "false",
           evidence.depth_limit_reached ? "true" : "false",
           kMaxDirectories, kMaxSubIfdDepth,
           evidence.libtiff_warnings, evidence.libtiff_errors);
    printf("\"directories\":[");
    for (unsigned int i = 0; i < evidence.directories_read; i++) {
        const TiffDirectoryEvidence& directory = evidence.directories[i];
        printf("%s{\"directory\":%u,\"kind\":\"%s\",\"offset\":%llu,",
               i ? "," : "", directory.ordinal, DirectoryKindName(directory),
               static_cast<unsigned long long>(directory.offset));
        if (directory.parent_directory == UINT_MAX) {
            printf("\"parentDirectory\":null,");
        } else {
            printf("\"parentDirectory\":%u,", directory.parent_directory);
        }
        if (directory.main_index == UINT_MAX) {
            printf("\"mainIndex\":null,");
        } else {
            printf("\"mainIndex\":%u,", directory.main_index);
        }
        printf("\"depth\":%u,\"width\":%u,\"height\":%u,\"pixelCount\":%llu,"
               "\"layout\":\"%s\",\"tiled\":%s,\"tileWidth\":%u,"
               "\"tileHeight\":%u,\"rowsPerStrip\":%u,\"blockCount\":%llu,"
               "\"bitsPerSample\":%u,\"samplesPerPixel\":%u,"
               "\"compression\":%u,\"codecAvailable\":%s,"
               "\"photometric\":%u,\"planar\":%u,\"sampleFormat\":%u,"
               "\"orientation\":%u,\"resolutionUnit\":%u,",
               directory.depth, directory.width, directory.height,
               static_cast<unsigned long long>(directory.pixel_count),
               LayoutName(directory), directory.is_tiled ? "true" : "false",
               directory.tile_width, directory.tile_height, directory.rows_per_strip,
               static_cast<unsigned long long>(directory.block_count),
               directory.bits_per_sample, directory.samples_per_pixel,
               directory.compression, directory.codec_available ? "true" : "false",
               directory.photometric, directory.planar_config, directory.sample_format,
               directory.orientation, directory.resolution_unit);
        printf("\"xResolution\":");
        PrintJsonFloat(directory.x_resolution);
        printf(",\"yResolution\":");
        PrintJsonFloat(directory.y_resolution);
        printf(",\"subIfdReferences\":%u,\"icc\":{\"bytes\":%u,",
               directory.subifd_references, directory.icc_bytes);
        if (directory.icc_sha256[0]) {
            printf("\"sha256\":\"%s\",", directory.icc_sha256);
        } else {
            printf("\"sha256\":null,");
        }
        PrintIccPrecisionJson(&directory);
        printf("\"tooLarge\":%s}}", directory.icc_too_large ? "true" : "false");
    }
    printf("]},");
    PrintExtractionSetJson(dst_path, evidence);
    printf("\"icc\":{");
    printf("\"bytes\":%u,", evidence.embedded_bytes);
    if (evidence.sha256[0]) {
        printf("\"sha256\":\"%s\",", evidence.sha256);
    } else {
        printf("\"sha256\":null,");
    }
    const TiffDirectoryEvidence *selected_directory =
        evidence.selected_directory < evidence.directories_read
            ? &evidence.directories[evidence.selected_directory] : nullptr;
    PrintIccPrecisionJson(selected_directory);
    PrintTagDirectoryJson(evidence, selected_directory);
    PrintTagDataLayoutJson(evidence);
    printf("\"extracted\":%s,\"opened\":%s,\"tagsLoaded\":%s,",
           evidence.extraction_complete ? "true" : "false",
           evidence.icc_opened ? "true" : "false",
           evidence.tags_loaded ? "true" : "false");
    if (evidence.validation_status >= 0) {
        printf("\"validation\":\"%s\",",
               ValidationName(static_cast<icValidateStatus>(evidence.validation_status)));
    } else {
        printf("\"validation\":null,");
    }
    printf("\"tooLarge\":%s},", evidence.profile_too_large ? "true" : "false");
    if (qa_flags) {
        printf("\"qaFlags\":{");
        printf("\"imageMetadataOnly\":true,\"decodedPixels\":0,\"decodedBytes\":0,"
               "\"extractionPreservesSourceBytes\":true,"
               "\"byteExactExtraction\":%s,\"artifactPublished\":%s,"
               "\"selectedFieldStagedComplete\":%s,"
               "\"geometryReported\":%s,\"directoryGraphComplete\":%s,"
               "\"mainChainComplete\":%s,\"subIfdTraversalComplete\":%s,"
               "\"directoryLimitReached\":%s,\"depthLimitReached\":%s,"
               "\"cycleReferencesObserved\":%s,",
               evidence.extraction_complete ? "true" : "false",
               evidence.extraction_complete ? "true" : "false",
               selected_directory && evidence.selected_bytes_staged ==
                       selected_directory->icc_bytes ? "true" : "false",
               evidence.directories_read ? "true" : "false",
               evidence.graph_complete ? "true" : "false",
               evidence.main_chain_complete ? "true" : "false",
               evidence.subifd_traversal_complete ? "true" : "false",
               evidence.directory_limit_reached ? "true" : "false",
               evidence.depth_limit_reached ? "true" : "false",
               evidence.cycle_references ? "true" : "false");
        if (selected_directory) {
            bool declared_length_usable =
                selected_directory->icc_length_status == IccLengthStatus::Exact ||
                selected_directory->icc_length_status ==
                    IccLengthStatus::TrailingCarrierData;
            bool trailing_observed = selected_directory->icc_length_status ==
                IccLengthStatus::TrailingCarrierData;
            if (selected_directory->icc_header_declared_available) {
                printf("\"declaredLengthMatchesCarrier\":%s,",
                       selected_directory->icc_header_declared_bytes ==
                               selected_directory->icc_bytes
                           ? "true" : "false");
            } else {
                printf("\"declaredLengthMatchesCarrier\":null,");
            }
            printf("\"declaredLengthUsable\":%s,"
                   "\"trailingCarrierDataObserved\":%s,"
                   "\"fieldHashesComputed\":%s,",
                   declared_length_usable ? "true" : "false",
                   trailing_observed ? "true" : "false",
                   selected_directory->icc_hashes_computed ? "true" : "false");
            if (selected_directory->icc_profile_header_available) {
                printf("\"profileHeaderSignatureValid\":%s,",
                       selected_directory->icc_header_signature_valid
                           ? "true" : "false");
            } else {
                printf("\"profileHeaderSignatureValid\":null,");
            }
            if (selected_directory->icc_tag_count_available) {
                printf("\"tagTableWithinCarrier\":%s,"
                       "\"tagTableWithinDeclaredProfile\":%s,",
                       selected_directory->icc_tag_table_within_carrier
                           ? "true" : "false",
                       selected_directory->icc_tag_table_within_declared_profile
                           ? "true" : "false");
            } else {
                printf("\"tagTableWithinCarrier\":null,"
                       "\"tagTableWithinDeclaredProfile\":null,");
            }
            if (evidence.tag_directory_available) {
                bool offsets_aligned = true;
                bool tags_within_carrier = true;
                bool tags_within_declared = true;
                for (unsigned int i = 0; i < evidence.tags_reported; i++) {
                    offsets_aligned = offsets_aligned &&
                        evidence.tags[i].offset_aligned;
                    tags_within_carrier = tags_within_carrier &&
                        evidence.tags[i].end_within_carrier;
                    tags_within_declared = tags_within_declared &&
                        evidence.tags[i].end_within_declared_profile;
                }
                printf("\"tagDirectoryReportComplete\":%s,"
                       "\"reportedTagOffsetsAligned\":%s,"
                       "\"reportedTagsWithinCarrier\":%s,"
                       "\"reportedTagsWithinDeclaredProfile\":%s},",
                       evidence.tag_report_limit_reached ? "false" : "true",
                       offsets_aligned ? "true" : "false",
                       tags_within_carrier ? "true" : "false",
                       tags_within_declared ? "true" : "false");
            } else {
                printf("\"tagDirectoryReportComplete\":null,"
                       "\"reportedTagOffsetsAligned\":null,"
                       "\"reportedTagsWithinCarrier\":null,"
                       "\"reportedTagsWithinDeclaredProfile\":null},");
            }
        } else {
            printf("\"declaredLengthMatchesCarrier\":null,"
                   "\"declaredLengthUsable\":null,"
                   "\"trailingCarrierDataObserved\":null,"
                   "\"fieldHashesComputed\":false,"
                   "\"profileHeaderSignatureValid\":null,"
                   "\"tagTableWithinCarrier\":null,"
                   "\"tagTableWithinDeclaredProfile\":null,"
                   "\"tagDirectoryReportComplete\":null,"
                   "\"reportedTagOffsetsAligned\":null,"
                   "\"reportedTagsWithinCarrier\":null,"
                   "\"reportedTagsWithinDeclaredProfile\":null},");
        }
    }
    printf("\"telemetry\":{");
    if (evidence.input_regular_file) {
        printf("\"inputFileBytes\":%llu,",
               static_cast<unsigned long long>(evidence.input_file_bytes));
    } else {
        printf("\"inputFileBytes\":null,");
    }
    printf("\"iccCarrierBytesObserved\":%llu,\"iccFieldsHashed\":%u,"
           "\"iccHashInputBytes\":%llu,\"selectedBytesStaged\":%llu,"
           "\"selectedBytesPublished\":%llu,"
           "\"extractionSetBytesStaged\":%llu,"
           "\"extractionSetBytesPublished\":%llu,"
           "\"timingMicroseconds\":{"
           "\"inputHash\":%llu,"
           "\"fieldAnalysis\":%llu,\"staging\":%llu,"
           "\"tiffTraversal\":%llu,\"publication\":%llu,"
           "\"iccOpen\":%llu,\"tagLoad\":%llu,\"validation\":%llu,"
           "\"totalChild\":%llu},\"resourceUsage\":{"
           "\"userCpuMicroseconds\":%llu,\"systemCpuMicroseconds\":%llu,"
           "\"maxResidentSetKb\":%llu}},",
           static_cast<unsigned long long>(evidence.icc_carrier_bytes_observed),
           evidence.icc_fields_hashed,
           static_cast<unsigned long long>(evidence.icc_hash_input_bytes),
           static_cast<unsigned long long>(evidence.selected_bytes_staged),
           static_cast<unsigned long long>(evidence.selected_bytes_published),
           static_cast<unsigned long long>(evidence.extraction_bytes_staged),
           static_cast<unsigned long long>(evidence.extraction_bytes_published),
           static_cast<unsigned long long>(evidence.input_hash_microseconds),
           static_cast<unsigned long long>(evidence.field_analysis_microseconds),
           static_cast<unsigned long long>(evidence.stage_microseconds),
           static_cast<unsigned long long>(evidence.traversal_microseconds),
           static_cast<unsigned long long>(evidence.publish_microseconds),
           static_cast<unsigned long long>(evidence.open_microseconds),
           static_cast<unsigned long long>(evidence.tag_load_microseconds),
           static_cast<unsigned long long>(evidence.validation_microseconds),
           static_cast<unsigned long long>(evidence.total_microseconds),
           static_cast<unsigned long long>(evidence.user_cpu_microseconds),
           static_cast<unsigned long long>(evidence.system_cpu_microseconds),
           static_cast<unsigned long long>(evidence.max_resident_set_kb));
    printf("\"sandbox\":{");
    printf("\"exitCode\":%d,\"signal\":%d,\"timedOut\":%s,",
           result.exit_code, result.signal_num, result.timed_out ? "true" : "false");
    printf("\"sanitizerFinding\":%s,\"crashed\":%s}",
           result.SanitizerFinding() ? "true" : "false",
           result.crashed ? "true" : "false");
    printf("}\n");
}

static void PrintPreflightEvidenceJson(const char *src_path, const char *dst_path,
                                       int exit_code, bool qa_flags,
                                       bool extract_all = false)
{
    TiffEvidence evidence = {};
    evidence.selected_directory = UINT_MAX;
    evidence.selected_extraction_artifact = kNoArtifact;
    evidence.validation_status = -1;
    evidence.extract_all_requested = extract_all;
    evidence.extraction_byte_limit = extract_all ? ExtractionSetLimit() : 0;
    evidence.input_identity_byte_limit = InputIdentityLimit();
    SandboxResult result = {};
    result.exit_code = exit_code;
    PrintEvidenceJson(src_path ? src_path : "", dst_path, result, evidence, qa_flags);
}

int main(int argc, char *argv[])
{
    setvbuf(stdout, nullptr, _IONBF, 0);

    if (argc == 2 && IsHelpFlag(argv[1])) {
        PrintUsage(stdout);
        return 0;
    }
    if (argc == 2 && IsVersionFlag(argv[1])) {
        PrintVersion(stdout);
        return 0;
    }

    OutputMode mode = OutputMode::Verbose;
    bool mode_selected = false;
    bool qa_flags = false;
    bool extract_all = false;
    const char *extract_all_path = nullptr;
    bool end_of_options = false;
    std::vector<const char *> positional;
    positional.reserve(2);
    for (int arg_index = 1; arg_index < argc; arg_index++) {
        const char *arg = argv[arg_index];
        if (!end_of_options && !strcmp(arg, "--")) {
            end_of_options = true;
            continue;
        }
        if (end_of_options || arg[0] != '-' || arg[1] == '\0') {
            positional.push_back(arg);
            continue;
        }
        if (IsHelpFlag(arg) || IsVersionFlag(arg)) {
            return UsageError("option '%s' must be used alone",
                              icSanitizeConsoleText(arg).c_str());
        }

        OutputMode requested_mode = mode;
        bool is_mode = true;
        if (!strcmp(arg, "--verbose")) {
            requested_mode = OutputMode::Verbose;
        } else if (!strcmp(arg, "--summary")) {
            requested_mode = OutputMode::Summary;
        } else if (!strcmp(arg, "--evidence-json")) {
            requested_mode = OutputMode::EvidenceJson;
        } else {
            is_mode = false;
        }
        if (is_mode) {
            if (mode_selected) {
                return UsageError("output mode specified more than once at '%s'",
                                  icSanitizeConsoleText(arg).c_str());
            }
            mode = requested_mode;
            mode_selected = true;
            continue;
        }
        if (!strcmp(arg, "--qa-flags")) {
            if (qa_flags) {
                return UsageError("option '--qa-flags' specified more than once");
            }
            qa_flags = true;
            continue;
        }
        if (!strncmp(arg, kExtractAllEquals, sizeof(kExtractAllEquals) - 1)) {
            if (extract_all) {
                return UsageError("option '--extract-all' specified more than once");
            }
            const char *value = arg + sizeof(kExtractAllEquals) - 1;
            if (!value[0]) {
                return UsageError("option '--extract-all' requires a non-empty output directory");
            }
            extract_all = true;
            extract_all_path = value;
            continue;
        }
        if (!strcmp(arg, "--extract-all")) {
            if (extract_all) {
                return UsageError("option '--extract-all' specified more than once");
            }
            if (arg_index + 1 >= argc ||
                argv[arg_index + 1][0] == '\0' ||
                (argv[arg_index + 1][0] == '-' && argv[arg_index + 1][1] != '\0')) {
                return UsageError("option '--extract-all' requires a non-empty output directory");
            }
            extract_all = true;
            extract_all_path = argv[arg_index + 1];
            arg_index++;
            continue;
        }
        return UsageError("unknown option '%s'; use '--' before a dash-prefixed path",
                          icSanitizeConsoleText(arg).c_str());
    }
    if (qa_flags && mode != OutputMode::EvidenceJson) {
        return UsageError("option '--qa-flags' requires '--evidence-json'");
    }

    if (positional.empty()) {
        if (extract_all) {
            return UsageError("missing input TIFF after --extract-all output directory '%s'",
                              icSanitizeConsoleText(extract_all_path).c_str());
        }
        return UsageError("missing input TIFF");
    }
    if (extract_all && positional.size() > 1) {
        return UsageError("--extract-all accepts one input TIFF and no positional output");
    }
    if (!extract_all && positional.size() > 2) {
        return UsageError("expected input.tif and optional embedded.icc; got %zu positional arguments",
                          positional.size());
    }

    const char *src_arg = positional[0];
    const char *positional_dst = positional.size() == 2 ? positional[1] : nullptr;

    char resolved_src[PATH_MAX];
    if (!realpath(src_arg, resolved_src)) {
        fprintf(stderr, "[ColorBleed] ERROR: cannot resolve input '%s': %s\n",
                icSanitizeConsoleText(src_arg).c_str(), strerror(errno));
        if (mode == OutputMode::EvidenceJson) {
            PrintPreflightEvidenceJson(src_arg,
                                       extract_all ? extract_all_path
                                                   : positional_dst,
                                       kExitNoInput, qa_flags, extract_all);
        }
        return kExitNoInput;
    }

    std::string safe_dst;
    std::string normalized_extract_all_path;
    if (extract_all || positional_dst) {
        const char *raw_dst = extract_all ? extract_all_path : positional_dst;
        if (!raw_dst[0]) {
            fprintf(stderr, "[ColorBleed] ERROR: output path must not be empty\n");
        } else {
            const char *validated_dst = raw_dst;
            if (extract_all) {
                normalized_extract_all_path = NormalizeExtractionDirectory(raw_dst);
                validated_dst = normalized_extract_all_path.c_str();
                if (normalized_extract_all_path == "/") {
                    fprintf(stderr,
                            "[ColorBleed] ERROR: extraction-set output directory "
                            "must not be the filesystem root\n");
                    validated_dst = "";
                }
            }
            if (validated_dst[0]) {
                safe_dst = ValidateOutputPath(validated_dst);
            }
        }
        if (extract_all && !safe_dst.empty() &&
            safe_dst.size() + 1 + kExtractionArtifactFilenameBytes >= PATH_MAX) {
            fprintf(stderr,
                    "[ColorBleed] ERROR: extraction-set output path is too long\n");
            safe_dst.clear();
        }
        if (safe_dst.empty()) {
            if (mode == OutputMode::EvidenceJson) {
                PrintPreflightEvidenceJson(resolved_src, raw_dst,
                                           kExitUsage, qa_flags, extract_all);
            }
            return kExitUsage;
        }
    }

    TiffEvidence *evidence = static_cast<TiffEvidence *>(
        mmap(nullptr, sizeof(TiffEvidence), PROT_READ | PROT_WRITE,
             MAP_SHARED | MAP_ANONYMOUS, -1, 0));
    if (evidence == MAP_FAILED) {
        fprintf(stderr, "[ColorBleed] ERROR: cannot allocate shared evidence: %s\n",
                strerror(errno));
        if (mode == OutputMode::EvidenceJson) {
            PrintPreflightEvidenceJson(resolved_src,
                                       safe_dst.empty() ? nullptr : safe_dst.c_str(), 70,
                                       qa_flags, extract_all);
        }
        return 70;
    }
    memset(evidence, 0, sizeof(*evidence));
    evidence->selected_directory = UINT_MAX;
    evidence->selected_extraction_artifact = kNoArtifact;
    evidence->validation_status = -1;
    evidence->extract_all_requested = extract_all;
    evidence->extraction_byte_limit = extract_all ? ExtractionSetLimit() : 0;
    evidence->input_identity_byte_limit = InputIdentityLimit();
    struct stat input_stat;
    if (stat(resolved_src, &input_stat) == 0 && S_ISREG(input_stat.st_mode) &&
        input_stat.st_size >= 0) {
        evidence->input_regular_file = true;
        evidence->input_file_bytes = static_cast<uint64_t>(input_stat.st_size);
    }

    if (mode == OutputMode::Verbose) {
        printf("[ColorBleed] Sandboxed TIFF and embedded ICC dump\n");
        printf("[ColorBleed] Input: %s\n", icSanitizeConsoleText(resolved_src).c_str());
        if (!safe_dst.empty()) {
            if (extract_all) {
                printf("[ColorBleed] ICC output set: %s "
                       "(atomic new directory, exact embedded fields)\n",
                       icSanitizeConsoleText(safe_dst).c_str());
            } else {
                printf("[ColorBleed] ICC output: %s "
                       "(atomic new file, exact embedded bytes)\n",
                       icSanitizeConsoleText(safe_dst).c_str());
            }
        }
    }
    if (mode != OutputMode::EvidenceJson) {
        fprintf(stderr, "[ColorBleed] TIFF phase: opening input with libtiff\n");
    }

    SandboxLimits limits;
    limits.max_mem_mb = 8192;
    limits.max_cpu_sec = 120;
    limits.max_fsize_mb = 4096;
    limits.max_wall_sec = 120;

    const char *dst_path = safe_dst.empty() ? nullptr : safe_dst.c_str();
    SandboxResult result = RunSandboxed([&]() -> int {
        int status = 0;
        int input_fd = -1;
        {
            ScopedMicrosecondTimer timer(&evidence->total_microseconds);
            {
                ScopedMicrosecondTimer hash_timer(
                    &evidence->input_hash_microseconds);
                input_fd = OpenAndCaptureInputIdentity(resolved_src, evidence);
            }
            status = DumpTiff(input_fd, resolved_src, dst_path, extract_all,
                              mode, evidence);
            VerifyInputIdentityStability(input_fd, evidence);
            if (input_fd >= 0) {
                close(input_fd);
            }
        }
        struct rusage usage;
        if (getrusage(RUSAGE_SELF, &usage) == 0) {
            evidence->user_cpu_microseconds =
                static_cast<uint64_t>(usage.ru_utime.tv_sec) * 1000000ULL +
                static_cast<uint64_t>(usage.ru_utime.tv_usec);
            evidence->system_cpu_microseconds =
                static_cast<uint64_t>(usage.ru_stime.tv_sec) * 1000000ULL +
                static_cast<uint64_t>(usage.ru_stime.tv_usec);
            if (usage.ru_maxrss > 0) {
                evidence->max_resident_set_kb =
                    static_cast<uint64_t>(usage.ru_maxrss);
            }
        }
        return status;
    }, limits);

    if (evidence->temporary_path[0]) {
        if (evidence->temporary_is_directory) {
            RemoveStagedExtractionSet(evidence);
        } else {
            struct stat temporary_stat;
            bool exact_temporary =
                evidence->temporary_device && evidence->temporary_inode &&
                lstat(evidence->temporary_path, &temporary_stat) == 0 &&
                static_cast<uint64_t>(temporary_stat.st_dev) ==
                    evidence->temporary_device &&
                static_cast<uint64_t>(temporary_stat.st_ino) ==
                    evidence->temporary_inode;
            if (exact_temporary) {
                if (unlink(evidence->temporary_path) != 0 && errno != ENOENT) {
                    fprintf(stderr,
                            "[ColorBleed] WARNING: cannot clean extraction "
                            "temporary '%s': %s\n",
                            icSanitizeConsoleText(evidence->temporary_path).c_str(),
                            strerror(errno));
                }
            } else {
                fprintf(stderr,
                        "[ColorBleed] WARNING: extraction temporary identity was not "
                        "verified; cleanup skipped\n");
            }
            evidence->temporary_path[0] = '\0';
        }
    }

    if (mode == OutputMode::Verbose) {
        result.Report("TIFF + embedded ICC dump", resolved_src);
    } else if (mode == OutputMode::Summary) {
        PrintSummary(result, *evidence);
    } else {
        PrintEvidenceJson(resolved_src, dst_path, result, *evidence, qa_flags);
    }

    if (result.SanitizerFinding()) {
        fprintf(stderr, "[ColorBleed] FINDING: TIFF/ICC processing triggered a sanitizer report\n");
    } else if (result.crashed) {
        fprintf(stderr, "[ColorBleed] FINDING: TIFF/ICC processing crashed: %s\n",
                result.SignalName());
    }

    int exit_code = result.exit_code;
    munmap(evidence, sizeof(*evidence));
    return exit_code;
}
