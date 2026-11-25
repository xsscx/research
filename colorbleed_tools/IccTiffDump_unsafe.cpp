/*!
 *  @file IccTiffDump_unsafe.cpp
 *  @brief Sandboxed unsafe TIFF reader and embedded ICC profile extractor
 *
 *  Inventories the bounded main-IFD/SubIFD graph, stages the first embedded ICC
 *  profile byte-for-byte, and then exercises the vanilla iccDEV parser.
 */

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cmath>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#include <openssl/sha.h>
#include <tiffio.h>

#include "IccFileUtil.h"
#include "IccProfile.h"
#include "IccProfLibVer.h"
#include "IccUtil.h"
#include "ColorBleedSandbox.h"

static constexpr int kExitUsage = 64;
static constexpr int kExitNoInput = 66;
static constexpr unsigned int kMaxDirectories = 256;
static constexpr unsigned int kMaxSubIfdDepth = 16;
static constexpr uint32_t kMaxEmbeddedProfileBytes = UINT32_MAX;
static constexpr unsigned int kMaxLibTiffMessages = 20;

enum class OutputMode {
    Verbose,
    Summary,
    EvidenceJson,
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
    bool icc_too_large;
    char icc_sha256[SHA256_DIGEST_LENGTH * 2 + 1];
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
    bool big_tiff;
    bool big_endian;
    bool main_chain_complete;
    bool subifd_traversal_complete;
    bool graph_complete;
    bool directory_limit_reached;
    bool depth_limit_reached;
    uint64_t temporary_device;
    uint64_t temporary_inode;
    char sha256[SHA256_DIGEST_LENGTH * 2 + 1];
    char temporary_path[PATH_MAX];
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

static bool IsHelpFlag(const char *arg)
{
    return arg && (!strcmp(arg, "-h") || !strcmp(arg, "--help"));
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

static void PrintUsage()
{
    printf("iccTiffDump_unsafe built with IccProfLib Version " ICCPROFLIBVER
           " and %s\n", TIFFGetVersion());
    printf("Usage: iccTiffDump_unsafe [--verbose|--summary|--evidence-json] [--qa-flags] "
           "input.tif [embedded.icc]\n");
    printf("  --verbose       Full escaped TIFF directory and ICC tag dump (default).\n");
    printf("  --summary       Compact human-readable phase and result output.\n");
    printf("  --evidence-json Emit one JSON evidence object on stdout.\n");
    printf("  --qa-flags      Add image-decoding and traversal QA flags to JSON evidence.\n");
    printf("  Optional extraction atomically preserves the original embedded ICC bytes.\n");
}

static const char *DirectoryKindName(const TiffDirectoryEvidence& directory)
{
    return directory.is_subifd ? "sub-ifd" : "main-ifd";
}

static const char *LayoutName(const TiffDirectoryEvidence& directory)
{
    return directory.is_tiled ? "tiled" : "stripped";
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

static void PrintEscapedTiffDirectory(TIFF *tiff,
                                      const TiffDirectoryEvidence& directory)
{
    char *description = nullptr;

    printf("TIFF %s at offset 0x%llx depth=%u\n",
           DirectoryKindName(directory),
           static_cast<unsigned long long>(directory.offset), directory.depth);
    printf("  Image Width: %u Image Length: %u Pixels: %llu\n",
           directory.width, directory.height,
           static_cast<unsigned long long>(directory.pixel_count));
    printf("  Layout: %s Blocks: %llu\n", LayoutName(directory),
           static_cast<unsigned long long>(directory.block_count));
    if (directory.is_tiled) {
        printf("  Tile Width: %u Tile Length: %u\n",
               directory.tile_width, directory.tile_height);
    } else {
        printf("  Rows/Strip: %u\n", directory.rows_per_strip);
    }
    printf("  Bits/Sample: %u\n", directory.bits_per_sample);
    printf("  Compression: %u (codec %s)\n", directory.compression,
           directory.codec_available ? "available" : "unavailable");
    printf("  Photometric: %u\n", directory.photometric);
    printf("  Samples/Pixel: %u\n", directory.samples_per_pixel);
    printf("  Planar Configuration: %u\n", directory.planar_config);
    printf("  Sample Format: %u Orientation: %u\n",
           directory.sample_format, directory.orientation);
    printf("  SubIFD References: %u\n", directory.subifd_references);
    if (TIFFGetField(tiff, TIFFTAG_IMAGEDESCRIPTION, &description) == 1 && description) {
        printf("  ImageDescription: %s\n", icSanitizeConsoleText(description).c_str());
    }
}

static void ClearTemporaryEvidence(TiffEvidence *evidence)
{
    if (!evidence) {
        return;
    }
    evidence->temporary_path[0] = '\0';
    evidence->temporary_device = 0;
    evidence->temporary_inode = 0;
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

    CIccProfile *profile = OpenIccProfile(profile_path);
    if (!profile) {
        fprintf(stderr, "[ColorBleed] ERROR: iccDEV rejected the embedded profile header\n");
        return 4;
    }
    evidence->icc_opened = true;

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
    if (!profile->ReadTags(profile)) {
        fprintf(stderr, "[ColorBleed] ERROR: iccDEV failed while loading ICC tags\n");
        delete profile;
        return 5;
    }
    evidence->tags_loaded = true;

    std::string report;
    icValidateStatus status = profile->Validate(report);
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
    if (directory.depth >= kMaxSubIfdDepth) {
        evidence->depth_limit_reached = true;
        evidence->subifd_traversal_complete = false;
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
    if (TIFFGetField(tiff, TIFFTAG_ICCPROFILE, &profile_size, &profile_bytes) == 1 &&
        profile_bytes && profile_size > 0) {
        directory.has_icc = true;
        directory.icc_bytes = profile_size;
        directory.icc_too_large = profile_size > EmbeddedProfileLimit();
        evidence->profile_directories++;
        const icUInt8Number *begin = static_cast<const icUInt8Number *>(profile_bytes);
        if (!directory.icc_too_large) {
            std::string digest = Sha256Hex(begin, profile_size);
            snprintf(directory.icc_sha256, sizeof(directory.icc_sha256), "%s",
                     digest.c_str());
        }
        if (evidence->selected_directory == UINT_MAX) {
            evidence->selected_directory = ordinal;
            evidence->embedded_bytes = profile_size;
            if (directory.icc_sha256[0]) {
                snprintf(evidence->sha256, sizeof(evidence->sha256), "%s",
                         directory.icc_sha256);
            }
            if (directory.icc_too_large) {
                evidence->profile_too_large = true;
            } else if (!StageProfileFile(dst_path, begin, profile_size, evidence)) {
                staging_failed = true;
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
        printf("\n[TIFF] Directory %u (%s)\n", ordinal, DirectoryKindName(directory));
        PrintEscapedTiffDirectory(tiff, directory);
        if (directory.has_icc) {
            printf("[TIFF] Directory %u ICC profile: %u bytes sha256=%s%s\n",
                   ordinal, directory.icc_bytes,
                   directory.icc_sha256[0] ? directory.icc_sha256 : "not-computed",
                   directory.icc_too_large ? " (over limit)" : "");
        } else {
            printf("[TIFF] Directory %u ICC profile: none\n", ordinal);
        }
    }

    QueueSubIfds(directory, subifd_offsets, pending, evidence);
    return 0;
}

static int DumpTiff(const char *src_path, const char *dst_path,
                    OutputMode mode, TiffEvidence *evidence)
{
    g_tiff_evidence = evidence;
    TIFFSetErrorHandler(TiffErrorHandler);
    TIFFSetWarningHandler(TiffWarningHandler);

    TIFF *tiff = TIFFOpen(src_path, "r");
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
            TIFFClose(tiff);
            fprintf(stderr, "[ColorBleed] ERROR: cycle in main TIFF directory chain\n");
            return 8;
        }
        int inspect_status = InspectCurrentDirectory(
            tiff, false, UINT_MAX, 0, main_index, mode, dst_path,
            staging_failed, pending, evidence);
        if (inspect_status) {
            TIFFClose(tiff);
            return inspect_status;
        }
        if (TIFFLastDirectory(tiff)) {
            evidence->main_chain_complete = true;
            break;
        }
        if (evidence->directories_read == kMaxDirectories) {
            evidence->directory_limit_reached = true;
            TIFFClose(tiff);
            fprintf(stderr, "[ColorBleed] ERROR: TIFF directory cap reached (%u)\n",
                    kMaxDirectories);
            return 8;
        }

        unsigned int errors_before = evidence->libtiff_errors;
        if (TIFFReadDirectory(tiff) != 1) {
            TIFFClose(tiff);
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
            TIFFClose(tiff);
            fprintf(stderr, "[ColorBleed] ERROR: failed to read SubIFD at offset %llu%s\n",
                    static_cast<unsigned long long>(item.offset),
                    evidence->libtiff_errors > errors_before
                        ? " after a libtiff error" : "");
            return 8;
        }
        int inspect_status = InspectCurrentDirectory(
            tiff, true, item.parent_directory, item.depth, UINT_MAX, mode,
            dst_path, staging_failed, pending, evidence);
        if (inspect_status) {
            TIFFClose(tiff);
            return inspect_status;
        }
    }

    if (!evidence->subifd_traversal_complete || evidence->directory_limit_reached ||
        evidence->depth_limit_reached) {
        TIFFClose(tiff);
        fprintf(stderr, "[ColorBleed] ERROR: incomplete bounded TIFF directory graph\n");
        return 8;
    }
    evidence->graph_complete = evidence->main_chain_complete;
    TIFFClose(tiff);

    if (mode == OutputMode::Verbose) {
        printf("\n[TIFF] Directories read: %u (main=%u SubIFD=%u); "
               "directories with ICC: %u\n",
               evidence->directories_read, evidence->main_directories,
               evidence->subifd_directories, evidence->profile_directories);
    }

    if (evidence->profile_too_large) {
        fprintf(stderr,
                "[ColorBleed] ERROR: embedded ICC profile exceeds %u-byte limit\n",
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
        fprintf(stderr,
                "[ColorBleed] WARNING: multiple TIFF directories contain ICC profiles; "
                "diagnostics and extraction use directory %u\n",
                evidence->selected_directory);
    }

    if (dst_path) {
        if (!PublishStagedProfile(dst_path, evidence)) {
            return 7;
        }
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
    printf("\"mode\":\"%s\",", ModeName(OutputMode::EvidenceJson));
    printf("\"outcome\":\"%s\",", OutcomeName(result));
    printf("\"tiff\":{");
    printf("\"directoriesRead\":%u,\"mainDirectories\":%u,"
           "\"subIfdDirectories\":%u,\"subIfdReferences\":%u,"
           "\"duplicateOffsetReferences\":%u,\"cycleReferences\":%u,"
           "\"iccDirectories\":%u,",
           evidence.directories_read, evidence.main_directories,
           evidence.subifd_directories, evidence.subifd_references,
           evidence.duplicate_offset_references, evidence.cycle_references,
           evidence.profile_directories);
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
        printf("\"tooLarge\":%s}}", directory.icc_too_large ? "true" : "false");
    }
    printf("]},");
    printf("\"icc\":{");
    printf("\"bytes\":%u,", evidence.embedded_bytes);
    if (evidence.sha256[0]) {
        printf("\"sha256\":\"%s\",", evidence.sha256);
    } else {
        printf("\"sha256\":null,");
    }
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
               "\"geometryReported\":true,\"directoryGraphComplete\":%s,"
               "\"mainChainComplete\":%s,\"subIfdTraversalComplete\":%s,"
               "\"directoryLimitReached\":%s,\"depthLimitReached\":%s,"
               "\"cycleReferencesObserved\":%s},",
               evidence.extraction_complete ? "true" : "false",
               evidence.extraction_complete ? "true" : "false",
               evidence.graph_complete ? "true" : "false",
               evidence.main_chain_complete ? "true" : "false",
               evidence.subifd_traversal_complete ? "true" : "false",
               evidence.directory_limit_reached ? "true" : "false",
               evidence.depth_limit_reached ? "true" : "false",
               evidence.cycle_references ? "true" : "false");
    }
    printf("\"sandbox\":{");
    printf("\"exitCode\":%d,\"signal\":%d,\"timedOut\":%s,",
           result.exit_code, result.signal_num, result.timed_out ? "true" : "false");
    printf("\"sanitizerFinding\":%s,\"crashed\":%s}",
           result.SanitizerFinding() ? "true" : "false",
           result.crashed ? "true" : "false");
    printf("}\n");
}

static void PrintPreflightEvidenceJson(const char *src_path, const char *dst_path,
                                       int exit_code, bool qa_flags)
{
    TiffEvidence evidence = {};
    evidence.selected_directory = UINT_MAX;
    evidence.validation_status = -1;
    SandboxResult result = {};
    result.exit_code = exit_code;
    PrintEvidenceJson(src_path ? src_path : "", dst_path, result, evidence, qa_flags);
}

int main(int argc, char *argv[])
{
    setvbuf(stdout, nullptr, _IONBF, 0);

    if (argc == 2 && IsHelpFlag(argv[1])) {
        PrintUsage();
        return 0;
    }

    OutputMode mode = OutputMode::Verbose;
    bool mode_selected = false;
    bool qa_flags = false;
    int arg_index = 1;
    while (arg_index < argc) {
        OutputMode requested_mode = mode;
        bool is_mode = true;
        if (!strcmp(argv[arg_index], "--verbose")) {
            requested_mode = OutputMode::Verbose;
        } else if (!strcmp(argv[arg_index], "--summary")) {
            requested_mode = OutputMode::Summary;
        } else if (!strcmp(argv[arg_index], "--evidence-json")) {
            requested_mode = OutputMode::EvidenceJson;
        } else {
            is_mode = false;
        }
        if (is_mode) {
            if (mode_selected) {
                PrintUsage();
                return kExitUsage;
            }
            mode = requested_mode;
            mode_selected = true;
            arg_index++;
            continue;
        }
        if (!strcmp(argv[arg_index], "--qa-flags")) {
            if (qa_flags) {
                PrintUsage();
                return kExitUsage;
            }
            qa_flags = true;
            arg_index++;
            continue;
        }
        break;
    }
    if (qa_flags && mode != OutputMode::EvidenceJson) {
        fprintf(stderr, "[ColorBleed] ERROR: --qa-flags requires --evidence-json\n");
        PrintUsage();
        return kExitUsage;
    }

    int remaining = argc - arg_index;
    if (remaining < 1 || remaining > 2 ||
        (remaining >= 1 && IsHelpFlag(argv[arg_index]))) {
        PrintUsage();
        return remaining == 1 && IsHelpFlag(argv[arg_index]) ? 0 : kExitUsage;
    }

    char resolved_src[PATH_MAX];
    if (!realpath(argv[arg_index], resolved_src)) {
        fprintf(stderr, "[ColorBleed] ERROR: cannot resolve input '%s': %s\n",
                icSanitizeConsoleText(argv[arg_index]).c_str(), strerror(errno));
        if (mode == OutputMode::EvidenceJson) {
            PrintPreflightEvidenceJson(argv[arg_index],
                                       remaining == 2 ? argv[arg_index + 1] : nullptr,
                                       kExitNoInput, qa_flags);
        }
        return kExitNoInput;
    }

    std::string safe_dst;
    if (remaining == 2) {
        safe_dst = ValidateOutputPath(argv[arg_index + 1]);
        if (safe_dst.empty()) {
            if (mode == OutputMode::EvidenceJson) {
                PrintPreflightEvidenceJson(resolved_src, argv[arg_index + 1],
                                           kExitUsage, qa_flags);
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
                                       qa_flags);
        }
        return 70;
    }
    memset(evidence, 0, sizeof(*evidence));
    evidence->selected_directory = UINT_MAX;
    evidence->validation_status = -1;

    if (mode == OutputMode::Verbose) {
        printf("[ColorBleed] Sandboxed TIFF and embedded ICC dump\n");
        printf("[ColorBleed] Input: %s\n", icSanitizeConsoleText(resolved_src).c_str());
        if (!safe_dst.empty()) {
            printf("[ColorBleed] ICC output: %s (atomic new file, exact embedded bytes)\n",
                   icSanitizeConsoleText(safe_dst).c_str());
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
        return DumpTiff(resolved_src, dst_path, mode, evidence);
    }, limits);

    if (evidence->temporary_path[0]) {
        struct stat temporary_stat;
        bool exact_temporary = evidence->temporary_device && evidence->temporary_inode &&
            lstat(evidence->temporary_path, &temporary_stat) == 0 &&
            static_cast<uint64_t>(temporary_stat.st_dev) == evidence->temporary_device &&
            static_cast<uint64_t>(temporary_stat.st_ino) == evidence->temporary_inode;
        if (exact_temporary) {
            if (unlink(evidence->temporary_path) != 0 && errno != ENOENT) {
                fprintf(stderr,
                        "[ColorBleed] WARNING: cannot clean extraction temporary '%s': %s\n",
                        icSanitizeConsoleText(evidence->temporary_path).c_str(), strerror(errno));
            }
        } else {
            fprintf(stderr,
                    "[ColorBleed] WARNING: extraction temporary identity was not verified; "
                    "cleanup skipped\n");
        }
        evidence->temporary_path[0] = '\0';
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
