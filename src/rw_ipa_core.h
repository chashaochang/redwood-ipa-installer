/*
 * rw_ipa_core.h -- Pure-C IPA ZIP/ZIP64 parser, streaming extractor, Mach-O/cryptid
 * inspector, Info.plist (XML + bplist00) reader, and disk-space / path-safety helpers.
 *
 * Depends ONLY on standard POSIX libc + zlib (-lz). Zero PrivateFrameworks, zero shell.
 * Compiles cleanly with -Wall -Wextra -Werror on both arm64e iOS 26 and host platforms.
 */
#ifndef RW_IPA_CORE_H
#define RW_IPA_CORE_H

#if !defined(__APPLE__)
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif
#endif

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <unistd.h>
#include <zlib.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(off_t) == 8, "64-bit off_t required");
#endif

#define RW_IPA_MAX_APP_NAME_LEN     200u
#define RW_IPA_MAX_ENTRY_PATH_LEN   1024u
#define RW_IPA_MAX_ZIP_ENTRIES      131072u
#define RW_IPA_MAX_CD_BYTES         (128ULL * 1024ULL * 1024ULL)
#define RW_IPA_DISK_MARGIN_BYTES    (128ULL * 1024ULL * 1024ULL)
#define RW_IPA_IO_CHUNK_SIZE        65536u
#define RW_IPA_MAX_PLIST_BYTES      (8u * 1024u * 1024u)
#define RW_IPA_MAX_ICON_BYTES       (16u * 1024u * 1024u)
#define RW_IPA_MAX_SYMLINK_BYTES    4096u
#define RW_IPA_DEFAULT_EXTRACT_CAP  (4ULL * 1024ULL * 1024ULL * 1024ULL)

typedef struct {
	char     *name;
	uint16_t  name_len;
	uint16_t  method;
	uint16_t  flags;
	uint16_t  made_by;
	uint32_t  crc32;
	uint32_t  external_attr;
	uint64_t  comp_size;
	uint64_t  uncomp_size;
	uint64_t  local_hdr_offset;
} rw_zip_entry_t;

typedef struct {
	int             fd;
	uint64_t        file_size;
	rw_zip_entry_t *entries;
	size_t          entry_count;
	size_t          entry_cap;
} rw_ipa_zip_t;

typedef struct {
	bool     valid_macho;
	bool     is_fat;
	bool     has_arm64;
	bool     has_arm64e;
	bool     has_other_arch;
	bool     is_encrypted;
	bool     has_code_signature;
	uint32_t slice_count;
} rw_macho_info_t;

typedef struct {
	bool     has_app;
	char     app_dir_name[256];
	char     main_rel_exec[512];
	char     bundle_id[256];
	char     display_name[256];
	char     version[128];
	char     build_version[128];
	char     min_os_version[64];
	char     icon_entry_name[1024];
	uint64_t zip_file_size;
	uint64_t unpacked_size;
	uint64_t required_disk_bytes;
	uint32_t file_count;
	rw_macho_info_t macho;
} rw_ipa_inspect_t;

typedef enum {
	RW_IPA_OK = 0,
	RW_IPA_ERR_ARG = -1,
	RW_IPA_ERR_IO = -2,
	RW_IPA_ERR_FORMAT = -3,
	RW_IPA_ERR_UNSUPPORTED = -4,
	RW_IPA_ERR_PATH = -5,
	RW_IPA_ERR_SYMLINK = -6,
	RW_IPA_ERR_CRC = -7,
	RW_IPA_ERR_BOMB = -8,
	RW_IPA_ERR_NO_APP = -9,
	RW_IPA_ERR_PROTECTED = -10,
	RW_IPA_ERR_NOMEM = -11
} rw_ipa_err_t;

typedef void (*rw_ipa_progress_fn)(
    uint64_t done_entries,
    uint64_t total_entries,
    uint64_t done_bytes,
    uint64_t total_bytes,
    void *ctx);

/* ---- Little/Big Endian Readers ---- */

static inline uint16_t rw_rd_le16(const uint8_t *p) {
	return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static inline uint32_t rw_rd_le32(const uint8_t *p) {
	return (uint32_t)p[0] |
	       ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) |
	       ((uint32_t)p[3] << 24);
}

static inline uint64_t rw_rd_le64(const uint8_t *p) {
	return (uint64_t)rw_rd_le32(p) | ((uint64_t)rw_rd_le32(p + 4) << 32);
}

static inline uint16_t rw_rd_be16(const uint8_t *p) {
	return ((uint16_t)p[0] << 8) | (uint16_t)p[1];
}

static inline uint32_t rw_rd_be32(const uint8_t *p) {
	return ((uint32_t)p[0] << 24) |
	       ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) |
	       (uint32_t)p[3];
}

static inline uint64_t rw_rd_be64(const uint8_t *p) {
	return ((uint64_t)rw_rd_be32(p) << 32) | (uint64_t)rw_rd_be32(p + 4);
}

static inline uint32_t rw_swap32(uint32_t v) {
	return ((v & 0x000000FFu) << 24) |
	       ((v & 0x0000FF00u) << 8) |
	       ((v & 0x00FF0000u) >> 8) |
	       ((v & 0xFF000000u) >> 24);
}

static inline uint64_t rw_swap64(uint64_t v) {
	return ((uint64_t)rw_swap32((uint32_t)(v & 0xFFFFFFFFULL)) << 32) |
	       (uint64_t)rw_swap32((uint32_t)(v >> 32));
}

static inline bool rw_ipa_ascii_casecmp(const char *a, const char *b) {
	if (a == NULL || b == NULL) return false;
	while (*a != '\0' && *b != '\0') {
		unsigned char ca = (unsigned char)*a++;
		unsigned char cb = (unsigned char)*b++;
		if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca - 'A' + 'a');
		if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb - 'A' + 'a');
		if (ca != cb) return false;
	}
	return *a == '\0' && *b == '\0';
}

/* ---- UTF-8 & Path / Identifier Validation ---- */

static inline bool rw_ipa_is_valid_utf8_and_safe_chars(const char *s, size_t len, bool allow_slash) {
	size_t i = 0u;
	while (i < len) {
		unsigned char c = (unsigned char)s[i];
		if (c == 0u || c < 0x20u || c == 0x7Fu || c == '\\') {
			return false;
		}
		if (!allow_slash && c == '/') {
			return false;
		}
		if (c < 0x80u) {
			i++;
			continue;
		}
		/* Strict UTF-8 multibyte validation */
		if (c >= 0xC2u && c <= 0xDFu) {
			if (i + 1u >= len) return false;
			unsigned char c1 = (unsigned char)s[i + 1u];
			if ((c1 & 0xC0u) != 0x80u) return false;
			i += 2u;
		} else if (c >= 0xE0u && c <= 0xEFu) {
			if (i + 2u >= len) return false;
			unsigned char c1 = (unsigned char)s[i + 1u];
			unsigned char c2 = (unsigned char)s[i + 2u];
			if ((c1 & 0xC0u) != 0x80u || (c2 & 0xC0u) != 0x80u) return false;
			if (c == 0xE0u && c1 < 0xA0u) return false;
			if (c == 0xEDu && c1 >= 0xA0u) return false;
			i += 3u;
		} else if (c >= 0xF0u && c <= 0xF4u) {
			if (i + 3u >= len) return false;
			unsigned char c1 = (unsigned char)s[i + 1u];
			unsigned char c2 = (unsigned char)s[i + 2u];
			unsigned char c3 = (unsigned char)s[i + 3u];
			if ((c1 & 0xC0u) != 0x80u || (c2 & 0xC0u) != 0x80u || (c3 & 0xC0u) != 0x80u) return false;
			if (c == 0xF0u && c1 < 0x90u) return false;
			if (c == 0xF4u && c1 > 0x8Fu) return false;
			i += 4u;
		} else {
			return false;
		}
	}
	return true;
}

static inline bool rw_ipa_is_safe_app_name(const char *name) {
	if (name == NULL) return false;
	size_t len = strlen(name);
	if (len < 5u || len > RW_IPA_MAX_APP_NAME_LEN) return false;
	if (name[0] == '.') return false;
	if (strcmp(name + len - 4u, ".app") != 0) return false;
	if (strstr(name, "..") != NULL) return false;
	return rw_ipa_is_valid_utf8_and_safe_chars(name, len, false);
}

static inline bool rw_ipa_is_protected_app_name(const char *name) {
	if (name == NULL) return false;
	return rw_ipa_ascii_casecmp(name, "Sileo.app") ||
	       rw_ipa_ascii_casecmp(name, "RedwoodIPAInstaller.app");
}

static inline bool rw_ipa_validate_zip_entry_path(const char *entry, size_t len) {
	if (entry == NULL || len == 0u || len >= RW_IPA_MAX_ENTRY_PATH_LEN) {
		return false;
	}
	if (entry[0] == '/') return false;
	if (!rw_ipa_is_valid_utf8_and_safe_chars(entry, len, true)) {
		return false;
	}
	size_t effective_len = len;
	if (entry[effective_len - 1u] == '/') {
		effective_len--;
		if (effective_len == 0u) return false;
	}
	size_t seg_start = 0u;
	for (size_t i = 0u; i <= effective_len; i++) {
		if (i == effective_len || entry[i] == '/') {
			size_t seg_len = i - seg_start;
			if (seg_len == 0u) return false;
			if (seg_len == 1u && entry[seg_start] == '.') return false;
			if (seg_len == 2u && entry[seg_start] == '.' && entry[seg_start + 1u] == '.') return false;
			seg_start = i + 1u;
		}
	}
	return true;
}

static inline bool rw_ipa_validate_symlink_target(const char *entry_rel_to_app, const char *target) {
	if (entry_rel_to_app == NULL || entry_rel_to_app[0] == '\0' ||
	    target == NULL || target[0] == '\0') {
		return false;
	}
	size_t tlen = strlen(target);
	if (tlen >= RW_IPA_MAX_SYMLINK_BYTES || target[0] == '/') {
		return false;
	}
	if (!rw_ipa_is_valid_utf8_and_safe_chars(target, tlen, true)) {
		return false;
	}
	/* Compute parent directory depth inside .app bundle */
	int depth = 0;
	size_t rlen = strlen(entry_rel_to_app);
	while (rlen > 0u && entry_rel_to_app[rlen - 1u] == '/') {
		rlen--;
	}
	if (rlen == 0u) return false;
	for (size_t i = 0u; i < rlen; i++) {
		if (entry_rel_to_app[i] == '/') {
			if (depth >= 256) return false;
			depth++;
		}
	}
	size_t seg_start = 0u;
	for (size_t i = 0u; i <= tlen; i++) {
		if (i == tlen || target[i] == '/') {
			size_t seg_len = i - seg_start;
			if (seg_len == 0u || (seg_len == 1u && target[seg_start] == '.')) {
				/* no-op */
			} else if (seg_len == 2u && target[seg_start] == '.' && target[seg_start + 1u] == '.') {
				depth--;
				if (depth < 0) {
					return false;
				}
			} else {
				if (depth >= 256) return false;
				depth++;
			}
			seg_start = i + 1u;
		}
	}
	return true;
}

static inline bool rw_ipa_extract_payload_app_name(
    const char *entry,
    char *app_out,
    size_t cap,
    const char **rel_out)
{
	if (entry == NULL || app_out == NULL || cap < 6u) {
		return false;
	}
	app_out[0] = '\0';
	if (rel_out != NULL) *rel_out = "";

	size_t len = strlen(entry);
	if (!rw_ipa_validate_zip_entry_path(entry, len)) {
		return false;
	}
	static const char k_prefix[] = "Payload/";
	if (len <= sizeof(k_prefix) - 1u || memcmp(entry, k_prefix, sizeof(k_prefix) - 1u) != 0) {
		return false;
	}
	const char *rest = entry + (sizeof(k_prefix) - 1u);
	const char *slash = strchr(rest, '/');
	size_t app_len = (slash != NULL) ? (size_t)(slash - rest) : strlen(rest);
	if (app_len == 0u || app_len + 1u > cap) {
		return false;
	}
	memcpy(app_out, rest, app_len);
	app_out[app_len] = '\0';
	if (!rw_ipa_is_safe_app_name(app_out)) {
		app_out[0] = '\0';
		return false;
	}
	if (rel_out != NULL) {
		*rel_out = (slash != NULL) ? (slash + 1) : "";
	}
	return true;
}

/* ---- Disk Space & JSON Utilities ---- */

static inline uint64_t rw_ipa_required_disk_bytes(uint64_t uncompressed_bytes) {
	uint64_t tenth = uncompressed_bytes / 10ULL;
	uint64_t sum = uncompressed_bytes;
	if (sum > UINT64_MAX - tenth) return UINT64_MAX;
	sum += tenth;
	if (sum > UINT64_MAX - RW_IPA_DISK_MARGIN_BYTES) return UINT64_MAX;
	return sum + RW_IPA_DISK_MARGIN_BYTES;
}

static inline bool rw_ipa_check_disk_space(
    const char *mount_path,
    uint64_t uncompressed_bytes,
    uint64_t *free_out,
    uint64_t *total_out)
{
	if (free_out != NULL) *free_out = 0ULL;
	if (total_out != NULL) *total_out = 0ULL;
	if (mount_path == NULL || mount_path[0] == '\0') return false;

	struct statvfs sv;
	memset(&sv, 0, sizeof(sv));
	if (statvfs(mount_path, &sv) != 0) {
		return false;
	}
	uint64_t bsize = (sv.f_frsize != 0) ? (uint64_t)sv.f_frsize : (uint64_t)sv.f_bsize;
	if (bsize == 0ULL) bsize = 4096ULL;

	uint64_t avail_blocks = (uint64_t)sv.f_bavail;
	uint64_t total_blocks = (uint64_t)sv.f_blocks;
	uint64_t free_bytes = (avail_blocks > UINT64_MAX / bsize) ? UINT64_MAX : avail_blocks * bsize;
	uint64_t total_bytes = (total_blocks > UINT64_MAX / bsize) ? UINT64_MAX : total_blocks * bsize;

	if (free_out != NULL) *free_out = free_bytes;
	if (total_out != NULL) *total_out = total_bytes;

	return free_bytes >= rw_ipa_required_disk_bytes(uncompressed_bytes);
}

static inline bool rw_ipa_json_escape(const char *src, char *dst, size_t cap) {
	if (dst == NULL || cap == 0u) return false;
	if (src == NULL) {
		dst[0] = '\0';
		return true;
	}
	size_t o = 0u;
	for (size_t i = 0u; src[i] != '\0'; i++) {
		unsigned char c = (unsigned char)src[i];
		const char *esc = NULL;
		char ubuf[7];
		if (c == '"') esc = "\\\"";
		else if (c == '\\') esc = "\\\\";
		else if (c == '\b') esc = "\\b";
		else if (c == '\f') esc = "\\f";
		else if (c == '\n') esc = "\\n";
		else if (c == '\r') esc = "\\r";
		else if (c == '\t') esc = "\\t";
		else if (c < 0x20u) {
			snprintf(ubuf, sizeof(ubuf), "\\u%04x", (unsigned)c);
			esc = ubuf;
		}
		if (esc != NULL) {
			size_t elen = strlen(esc);
			if (o + elen >= cap) {
				dst[o] = '\0';
				return false;
			}
			memcpy(dst + o, esc, elen);
			o += elen;
		} else {
			if (o + 1u >= cap) {
				dst[o] = '\0';
				return false;
			}
			dst[o++] = (char)c;
		}
	}
	dst[o] = '\0';
	return true;
}

/* ---- Low-level pread/write Helpers ---- */

static inline bool rw_pread_exact(int fd, void *buf, size_t len, uint64_t off) {
	uint8_t *p = (uint8_t *)buf;
	size_t got = 0u;
	while (got < len) {
		if (off > (uint64_t)INT64_MAX - (uint64_t)got) return false;
		ssize_t r = pread(fd, p + got, len - got, (off_t)(off + (uint64_t)got));
		if (r < 0) {
			if (errno == EINTR) continue;
			return false;
		}
		if (r == 0) return false;
		got += (size_t)r;
	}
	return true;
}

static inline bool rw_write_exact(int fd, const void *buf, size_t len) {
	const uint8_t *p = (const uint8_t *)buf;
	size_t wrote = 0u;
	while (wrote < len) {
		ssize_t w = write(fd, p + wrote, len - wrote);
		if (w < 0) {
			if (errno == EINTR) continue;
			return false;
		}
		if (w == 0) return false;
		wrote += (size_t)w;
	}
	return true;
}

/* ---- ZIP + ZIP64 Reader ---- */

static inline void rw_ipa_zip_close(rw_ipa_zip_t *z) {
	if (z == NULL) return;
	if (z->fd >= 0) {
		close(z->fd);
		z->fd = -1;
	}
	if (z->entries != NULL) {
		for (size_t i = 0u; i < z->entry_count; i++) {
			free(z->entries[i].name);
		}
		free(z->entries);
		z->entries = NULL;
	}
	z->entry_count = 0u;
	z->entry_cap = 0u;
	z->file_size = 0ULL;
}

static inline rw_ipa_err_t rw_ipa_zip_open(const char *path, rw_ipa_zip_t *z) {
	if (path == NULL || path[0] == '\0' || z == NULL) {
		return RW_IPA_ERR_ARG;
	}
	memset(z, 0, sizeof(*z));
	z->fd = open(path, O_RDONLY);
	if (z->fd < 0) {
		return RW_IPA_ERR_IO;
	}
	struct stat st;
	if (fstat(z->fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 22) {
		rw_ipa_zip_close(z);
		return RW_IPA_ERR_FORMAT;
	}
	z->file_size = (uint64_t)st.st_size;

	size_t tail_len = (z->file_size < 65557ULL) ? (size_t)z->file_size : 65557u;
	uint64_t tail_off = z->file_size - (uint64_t)tail_len;
	uint8_t *tail = (uint8_t *)malloc(tail_len);
	if (tail == NULL) {
		rw_ipa_zip_close(z);
		return RW_IPA_ERR_NOMEM;
	}
	if (!rw_pread_exact(z->fd, tail, tail_len, tail_off)) {
		free(tail);
		rw_ipa_zip_close(z);
		return RW_IPA_ERR_IO;
	}

	bool found_eocd = false;
	size_t eocd_pos = 0u;
	for (size_t i = tail_len - 22u;; i--) {
		if (rw_rd_le32(tail + i) == 0x06054b50u) {
			uint16_t comment_len = rw_rd_le16(tail + i + 20u);
			if (i + 22u + (size_t)comment_len == tail_len) {
				eocd_pos = i;
				found_eocd = true;
				break;
			}
		}
		if (i == 0u) break;
	}
	if (!found_eocd) {
		free(tail);
		rw_ipa_zip_close(z);
		return RW_IPA_ERR_FORMAT;
	}

	uint16_t disk_no = rw_rd_le16(tail + eocd_pos + 4u);
	uint16_t cd_disk = rw_rd_le16(tail + eocd_pos + 6u);
	uint64_t entries_total = (uint64_t)rw_rd_le16(tail + eocd_pos + 10u);
	uint64_t cd_size = (uint64_t)rw_rd_le32(tail + eocd_pos + 12u);
	uint64_t cd_offset = (uint64_t)rw_rd_le32(tail + eocd_pos + 16u);
	uint64_t eocd_file_off = tail_off + (uint64_t)eocd_pos;
	free(tail);

	/* Check ZIP64 EOCD Locator if present immediately before EOCD */
	if (eocd_file_off >= 20ULL) {
		uint8_t loc[20];
		if (rw_pread_exact(z->fd, loc, sizeof(loc), eocd_file_off - 20ULL) &&
		    rw_rd_le32(loc) == 0x07064b50u) {
			uint64_t z64_off = rw_rd_le64(loc + 8u);
			if (z64_off + 56ULL <= eocd_file_off) {
				uint8_t z64[56];
				if (!rw_pread_exact(z->fd, z64, sizeof(z64), z64_off) ||
				    rw_rd_le32(z64) != 0x06064b50u) {
					rw_ipa_zip_close(z);
					return RW_IPA_ERR_FORMAT;
				}
				uint32_t z64_disk = rw_rd_le32(z64 + 16u);
				uint32_t z64_cd_disk = rw_rd_le32(z64 + 20u);
				uint64_t z64_entries = rw_rd_le64(z64 + 32u);
				uint64_t z64_cd_size = rw_rd_le64(z64 + 40u);
				uint64_t z64_cd_off = rw_rd_le64(z64 + 48u);
				if (disk_no == 0xFFFFu) disk_no = (uint16_t)(z64_disk & 0xFFFFu);
				if (cd_disk == 0xFFFFu) cd_disk = (uint16_t)(z64_cd_disk & 0xFFFFu);
				if (entries_total == 0xFFFFULL) entries_total = z64_entries;
				if (cd_size == 0xFFFFFFFFULL) cd_size = z64_cd_size;
				if (cd_offset == 0xFFFFFFFFULL) cd_offset = z64_cd_off;
				if (z64_disk != 0u || z64_cd_disk != 0u) {
					rw_ipa_zip_close(z);
					return RW_IPA_ERR_UNSUPPORTED;
				}
			}
		}
	}

	if (disk_no != 0u || cd_disk != 0u) {
		rw_ipa_zip_close(z);
		return RW_IPA_ERR_UNSUPPORTED;
	}
	if (entries_total > RW_IPA_MAX_ZIP_ENTRIES || cd_size > RW_IPA_MAX_CD_BYTES ||
	    cd_offset > z->file_size || cd_size > z->file_size - cd_offset) {
		rw_ipa_zip_close(z);
		return RW_IPA_ERR_FORMAT;
	}
	if (entries_total == 0ULL) {
		return RW_IPA_OK;
	}

	uint8_t *cd = (uint8_t *)malloc((size_t)cd_size);
	if (cd == NULL) {
		rw_ipa_zip_close(z);
		return RW_IPA_ERR_NOMEM;
	}
	if (!rw_pread_exact(z->fd, cd, (size_t)cd_size, cd_offset)) {
		free(cd);
		rw_ipa_zip_close(z);
		return RW_IPA_ERR_IO;
	}

	z->entries = (rw_zip_entry_t *)calloc((size_t)entries_total, sizeof(rw_zip_entry_t));
	if (z->entries == NULL) {
		free(cd);
		rw_ipa_zip_close(z);
		return RW_IPA_ERR_NOMEM;
	}
	z->entry_cap = (size_t)entries_total;

	size_t pos = 0u;
	size_t cd_len = (size_t)cd_size;
	for (uint64_t idx = 0ULL; idx < entries_total; idx++) {
		if (pos + 46u > cd_len || rw_rd_le32(cd + pos) != 0x02014b50u) {
			free(cd);
			rw_ipa_zip_close(z);
			return RW_IPA_ERR_FORMAT;
		}
		uint16_t made_by = (uint16_t)(rw_rd_le16(cd + pos + 4u) >> 8);
		uint16_t flags = rw_rd_le16(cd + pos + 8u);
		uint16_t method = rw_rd_le16(cd + pos + 10u);
		uint32_t crc = rw_rd_le32(cd + pos + 16u);
		uint64_t comp_sz = (uint64_t)rw_rd_le32(cd + pos + 20u);
		uint64_t uncomp_sz = (uint64_t)rw_rd_le32(cd + pos + 24u);
		uint16_t nlen = rw_rd_le16(cd + pos + 28u);
		uint16_t xlen = rw_rd_le16(cd + pos + 30u);
		uint16_t clen = rw_rd_le16(cd + pos + 32u);
		uint32_t ext_attr = rw_rd_le32(cd + pos + 38u);
		uint64_t lhoff = (uint64_t)rw_rd_le32(cd + pos + 42u);

		size_t rec_extra = (size_t)nlen + (size_t)xlen + (size_t)clen;
		if (pos + 46u + rec_extra > cd_len) {
			free(cd);
			rw_ipa_zip_close(z);
			return RW_IPA_ERR_FORMAT;
		}

		const uint8_t *name_ptr = cd + pos + 46u;
		const uint8_t *extra_ptr = name_ptr + nlen;

		/* Parse ZIP64 extra field (0x0001) if any 32-bit fields are sentinel 0xFFFFFFFF */
		size_t ep = 0u;
		while (ep + 4u <= (size_t)xlen) {
			uint16_t tag = rw_rd_le16(extra_ptr + ep);
			uint16_t sz = rw_rd_le16(extra_ptr + ep + 2u);
			ep += 4u;
			if (ep + (size_t)sz > (size_t)xlen) break;
			if (tag == 0x0001u) {
				size_t zp = 0u;
				if (uncomp_sz == 0xFFFFFFFFULL && zp + 8u <= (size_t)sz) {
					uncomp_sz = rw_rd_le64(extra_ptr + ep + zp);
					zp += 8u;
				}
				if (comp_sz == 0xFFFFFFFFULL && zp + 8u <= (size_t)sz) {
					comp_sz = rw_rd_le64(extra_ptr + ep + zp);
					zp += 8u;
				}
				if (lhoff == 0xFFFFFFFFULL && zp + 8u <= (size_t)sz) {
					lhoff = rw_rd_le64(extra_ptr + ep + zp);
					zp += 8u;
				}
				break;
			}
			ep += (size_t)sz;
		}

		rw_zip_entry_t *ent = &z->entries[z->entry_count];
		ent->name = (char *)malloc((size_t)nlen + 1u);
		if (ent->name == NULL) {
			free(cd);
			rw_ipa_zip_close(z);
			return RW_IPA_ERR_NOMEM;
		}
		memcpy(ent->name, name_ptr, nlen);
		ent->name[nlen] = '\0';
		ent->name_len = nlen;
		ent->method = method;
		ent->flags = flags;
		ent->made_by = made_by;
		ent->crc32 = crc;
		ent->external_attr = ext_attr;
		ent->comp_size = comp_sz;
		ent->uncomp_size = uncomp_sz;
		ent->local_hdr_offset = lhoff;
		z->entry_count++;

		pos += 46u + rec_extra;
	}

	free(cd);
	return RW_IPA_OK;
}

static inline const rw_zip_entry_t *rw_ipa_zip_find(const rw_ipa_zip_t *z, const char *name) {
	if (z == NULL || name == NULL) return NULL;
	for (size_t i = 0u; i < z->entry_count; i++) {
		if (strcmp(z->entries[i].name, name) == 0) {
			return &z->entries[i];
		}
	}
	return NULL;
}

static inline bool rw_ipa_zip_entry_is_dir(const rw_zip_entry_t *e) {
	if (e == NULL) return false;
	if (e->name_len > 0u && e->name[e->name_len - 1u] == '/') return true;
	if (e->made_by == 3u || e->made_by == 19u) {
		uint16_t mode = (uint16_t)(e->external_attr >> 16);
		if (S_ISDIR(mode)) return true;
	}
	return false;
}

static inline bool rw_ipa_zip_entry_is_symlink(const rw_zip_entry_t *e) {
	if (e == NULL) return false;
	if (e->made_by == 3u || e->made_by == 19u) {
		uint16_t mode = (uint16_t)(e->external_attr >> 16);
		if (S_ISLNK(mode)) return true;
	}
	return false;
}

static inline bool rw_ipa_zip_entry_is_exec(const rw_zip_entry_t *e) {
	if (e == NULL) return false;
	if (e->made_by == 3u || e->made_by == 19u) {
		uint16_t mode = (uint16_t)(e->external_attr >> 16);
		return (mode & 0111u) != 0u;
	}
	return false;
}

static inline rw_ipa_err_t rw_ipa_zip_resolve_data_offset(
    const rw_ipa_zip_t *z,
    const rw_zip_entry_t *e,
    uint64_t *data_off_out)
{
	if (z == NULL || z->fd < 0 || e == NULL || data_off_out == NULL) {
		return RW_IPA_ERR_ARG;
	}
	if (e->local_hdr_offset > z->file_size || z->file_size - e->local_hdr_offset < 30ULL) {
		return RW_IPA_ERR_FORMAT;
	}
	uint8_t lfh[30];
	if (!rw_pread_exact(z->fd, lfh, sizeof(lfh), e->local_hdr_offset)) {
		return RW_IPA_ERR_IO;
	}
	if (rw_rd_le32(lfh) != 0x04034b50u) {
		return RW_IPA_ERR_FORMAT;
	}
	uint16_t l_nlen = rw_rd_le16(lfh + 26u);
	uint16_t l_xlen = rw_rd_le16(lfh + 28u);
	uint64_t hdr_bytes = 30ULL + (uint64_t)l_nlen + (uint64_t)l_xlen;
	if (e->local_hdr_offset > z->file_size - hdr_bytes) {
		return RW_IPA_ERR_FORMAT;
	}
	uint64_t data_off = e->local_hdr_offset + hdr_bytes;
	if (e->comp_size > z->file_size - data_off) {
		return RW_IPA_ERR_FORMAT;
	}
	*data_off_out = data_off;
	return RW_IPA_OK;
}

static inline rw_ipa_err_t rw_ipa_zip_read_entry_stream(
    const rw_ipa_zip_t *z,
    const rw_zip_entry_t *e,
    uint64_t skip_bytes,
    uint8_t *out_buf,
    size_t max_bytes,
    size_t *out_len,
    bool verify_full_crc)
{
	if (out_len != NULL) *out_len = 0u;
	if (z == NULL || e == NULL || (max_bytes > 0u && out_buf == NULL)) {
		return RW_IPA_ERR_ARG;
	}
	if ((e->flags & 0x0001u) != 0u) {
		return RW_IPA_ERR_UNSUPPORTED; /* Encrypted ZIP entry */
	}
	if (e->method != 0u && e->method != 8u) {
		return RW_IPA_ERR_UNSUPPORTED;
	}
	if (skip_bytes > e->uncomp_size) {
		return RW_IPA_ERR_ARG;
	}

	uint64_t data_off = 0ULL;
	rw_ipa_err_t rerr = rw_ipa_zip_resolve_data_offset(z, e, &data_off);
	if (rerr != RW_IPA_OK) return rerr;

	/* Fast path for STORED when full CRC is not required: O(1) slice pread */
	if (e->method == 0u && !verify_full_crc) {
		if (e->comp_size != e->uncomp_size) return RW_IPA_ERR_FORMAT;
		uint64_t avail = e->uncomp_size - skip_bytes;
		size_t to_read = (avail < (uint64_t)max_bytes) ? (size_t)avail : max_bytes;
		if (to_read > 0u && !rw_pread_exact(z->fd, out_buf, to_read, data_off + skip_bytes)) {
			return RW_IPA_ERR_IO;
		}
		if (out_len != NULL) *out_len = to_read;
		return RW_IPA_OK;
	}

	uint8_t *in_buf = (uint8_t *)malloc(RW_IPA_IO_CHUNK_SIZE);
	uint8_t *tmp_out = (uint8_t *)malloc(RW_IPA_IO_CHUNK_SIZE);
	if (in_buf == NULL || tmp_out == NULL) {
		free(in_buf);
		free(tmp_out);
		return RW_IPA_ERR_NOMEM;
	}

	if (e->method == 0u) {
		if (e->comp_size != e->uncomp_size) {
			free(in_buf);
			free(tmp_out);
			return RW_IPA_ERR_FORMAT;
		}
		uint64_t pos = 0ULL;
		size_t copied = 0u;
		uint32_t crc = (uint32_t)crc32(0L, Z_NULL, 0);
		while (pos < e->uncomp_size) {
			uint64_t rem = e->uncomp_size - pos;
			size_t chunk = (rem < RW_IPA_IO_CHUNK_SIZE) ? (size_t)rem : RW_IPA_IO_CHUNK_SIZE;
			if (!rw_pread_exact(z->fd, in_buf, chunk, data_off + pos)) {
				free(in_buf);
				free(tmp_out);
				return RW_IPA_ERR_IO;
			}
			crc = (uint32_t)crc32(crc, in_buf, (uInt)chunk);
			uint64_t c_end = pos + (uint64_t)chunk;
			if (c_end > skip_bytes && copied < max_bytes) {
				size_t off_in_chunk = (pos < skip_bytes) ? (size_t)(skip_bytes - pos) : 0u;
				size_t avail = chunk - off_in_chunk;
				size_t want = max_bytes - copied;
				size_t take = (avail < want) ? avail : want;
				memcpy(out_buf + copied, in_buf + off_in_chunk, take);
				copied += take;
			}
			pos += (uint64_t)chunk;
		}
		free(in_buf);
		free(tmp_out);
		if (crc != e->crc32) return RW_IPA_ERR_CRC;
		if (out_len != NULL) *out_len = copied;
		return RW_IPA_OK;
	}

	z_stream zs;
	memset(&zs, 0, sizeof(zs));
	if (inflateInit2(&zs, -MAX_WBITS) != Z_OK) {
		free(in_buf);
		free(tmp_out);
		return RW_IPA_ERR_FORMAT;
	}

	uint64_t in_pos = 0ULL;
	uint64_t out_pos = 0ULL;
	size_t copied = 0u;
	uint32_t crc = (uint32_t)crc32(0L, Z_NULL, 0);
	int zret = Z_OK;
	bool early_stop = false;

	while (zret != Z_STREAM_END) {
		if (zs.avail_in == 0u && in_pos < e->comp_size) {
			uint64_t rem = e->comp_size - in_pos;
			size_t chunk = (rem < RW_IPA_IO_CHUNK_SIZE) ? (size_t)rem : RW_IPA_IO_CHUNK_SIZE;
			if (!rw_pread_exact(z->fd, in_buf, chunk, data_off + in_pos)) {
				inflateEnd(&zs);
				free(in_buf);
				free(tmp_out);
				return RW_IPA_ERR_IO;
			}
			in_pos += (uint64_t)chunk;
			zs.next_in = in_buf;
			zs.avail_in = (uInt)chunk;
		}
		zs.next_out = tmp_out;
		zs.avail_out = RW_IPA_IO_CHUNK_SIZE;
		zret = inflate(&zs, Z_NO_FLUSH);
		if (zret != Z_OK && zret != Z_STREAM_END) {
			inflateEnd(&zs);
			free(in_buf);
			free(tmp_out);
			return RW_IPA_ERR_FORMAT;
		}
		size_t produced = RW_IPA_IO_CHUNK_SIZE - (size_t)zs.avail_out;
		if (produced > 0u) {
			if (out_pos + (uint64_t)produced > e->uncomp_size) {
				inflateEnd(&zs);
				free(in_buf);
				free(tmp_out);
				return RW_IPA_ERR_BOMB;
			}
			if (verify_full_crc) {
				crc = (uint32_t)crc32(crc, tmp_out, (uInt)produced);
			}
			uint64_t p_end = out_pos + (uint64_t)produced;
			if (p_end > skip_bytes && copied < max_bytes) {
				size_t off_in_chunk = (out_pos < skip_bytes) ? (size_t)(skip_bytes - out_pos) : 0u;
				size_t avail = produced - off_in_chunk;
				size_t want = max_bytes - copied;
				size_t take = (avail < want) ? avail : want;
				memcpy(out_buf + copied, tmp_out + off_in_chunk, take);
				copied += take;
			}
			out_pos += (uint64_t)produced;
			if (!verify_full_crc && copied >= max_bytes) {
				early_stop = true;
				break;
			}
		} else if (zs.avail_in == 0u && in_pos >= e->comp_size && zret != Z_STREAM_END) {
			inflateEnd(&zs);
			free(in_buf);
			free(tmp_out);
			return RW_IPA_ERR_FORMAT;
		}
	}

	inflateEnd(&zs);
	free(in_buf);
	free(tmp_out);

	if (!early_stop) {
		if (out_pos != e->uncomp_size) return RW_IPA_ERR_FORMAT;
		if (verify_full_crc && crc != e->crc32) return RW_IPA_ERR_CRC;
	}
	if (out_len != NULL) *out_len = copied;
	return RW_IPA_OK;
}

static inline rw_ipa_err_t rw_ipa_zip_read_entry_alloc(
    const rw_ipa_zip_t *z,
    const rw_zip_entry_t *e,
    size_t max_bytes,
    uint8_t **buf_out,
    size_t *len_out)
{
	if (buf_out == NULL || len_out == NULL || z == NULL || e == NULL) {
		return RW_IPA_ERR_ARG;
	}
	*buf_out = NULL;
	*len_out = 0u;
	if (e->uncomp_size > (uint64_t)max_bytes) {
		return RW_IPA_ERR_BOMB;
	}
	size_t alloc_sz = (e->uncomp_size == 0ULL) ? 1u : (size_t)e->uncomp_size;
	uint8_t *buf = (uint8_t *)malloc(alloc_sz + 1u);
	if (buf == NULL) return RW_IPA_ERR_NOMEM;
	size_t got = 0u;
	rw_ipa_err_t err = rw_ipa_zip_read_entry_stream(
	    z, e, 0ULL, buf, (size_t)e->uncomp_size, &got, true);
	if (err != RW_IPA_OK) {
		free(buf);
		return err;
	}
	buf[got] = '\0';
	*buf_out = buf;
	*len_out = got;
	return RW_IPA_OK;
}

static inline rw_ipa_err_t rw_ipa_zip_extract_entry_to_fd(
    const rw_ipa_zip_t *z,
    const rw_zip_entry_t *e,
    int out_fd,
    uint64_t max_allowed_bytes,
    uint64_t *written_out,
    void (*chunk_cb)(uint64_t delta, void *ctx),
    void *ctx)
{
	if (written_out != NULL) *written_out = 0ULL;
	if (z == NULL || e == NULL || out_fd < 0) return RW_IPA_ERR_ARG;
	if ((e->flags & 0x0001u) != 0u) return RW_IPA_ERR_UNSUPPORTED;
	if (e->method != 0u && e->method != 8u) return RW_IPA_ERR_UNSUPPORTED;
	if (e->uncomp_size > max_allowed_bytes) return RW_IPA_ERR_BOMB;

	uint64_t data_off = 0ULL;
	rw_ipa_err_t rerr = rw_ipa_zip_resolve_data_offset(z, e, &data_off);
	if (rerr != RW_IPA_OK) return rerr;

	uint8_t *in_buf = (uint8_t *)malloc(RW_IPA_IO_CHUNK_SIZE);
	uint8_t *out_buf = (uint8_t *)malloc(RW_IPA_IO_CHUNK_SIZE);
	if (in_buf == NULL || out_buf == NULL) {
		free(in_buf);
		free(out_buf);
		return RW_IPA_ERR_NOMEM;
	}

	uint32_t crc = (uint32_t)crc32(0L, Z_NULL, 0);
	uint64_t total_out = 0ULL;

	if (e->method == 0u) {
		if (e->comp_size != e->uncomp_size) {
			free(in_buf);
			free(out_buf);
			return RW_IPA_ERR_FORMAT;
		}
		while (total_out < e->uncomp_size) {
			uint64_t rem = e->uncomp_size - total_out;
			size_t chunk = (rem < RW_IPA_IO_CHUNK_SIZE) ? (size_t)rem : RW_IPA_IO_CHUNK_SIZE;
			if (!rw_pread_exact(z->fd, in_buf, chunk, data_off + total_out)) {
				free(in_buf);
				free(out_buf);
				return RW_IPA_ERR_IO;
			}
			crc = (uint32_t)crc32(crc, in_buf, (uInt)chunk);
			if (!rw_write_exact(out_fd, in_buf, chunk)) {
				free(in_buf);
				free(out_buf);
				return RW_IPA_ERR_IO;
			}
			total_out += (uint64_t)chunk;
			if (chunk_cb != NULL) chunk_cb((uint64_t)chunk, ctx);
		}
		free(in_buf);
		free(out_buf);
		if (crc != e->crc32) return RW_IPA_ERR_CRC;
		if (written_out != NULL) *written_out = total_out;
		return RW_IPA_OK;
	}

	z_stream zs;
	memset(&zs, 0, sizeof(zs));
	if (inflateInit2(&zs, -MAX_WBITS) != Z_OK) {
		free(in_buf);
		free(out_buf);
		return RW_IPA_ERR_FORMAT;
	}

	uint64_t in_pos = 0ULL;
	int zret = Z_OK;
	while (zret != Z_STREAM_END) {
		if (zs.avail_in == 0u && in_pos < e->comp_size) {
			uint64_t rem = e->comp_size - in_pos;
			size_t chunk = (rem < RW_IPA_IO_CHUNK_SIZE) ? (size_t)rem : RW_IPA_IO_CHUNK_SIZE;
			if (!rw_pread_exact(z->fd, in_buf, chunk, data_off + in_pos)) {
				inflateEnd(&zs);
				free(in_buf);
				free(out_buf);
				return RW_IPA_ERR_IO;
			}
			in_pos += (uint64_t)chunk;
			zs.next_in = in_buf;
			zs.avail_in = (uInt)chunk;
		}
		zs.next_out = out_buf;
		zs.avail_out = RW_IPA_IO_CHUNK_SIZE;
		zret = inflate(&zs, Z_NO_FLUSH);
		if (zret != Z_OK && zret != Z_STREAM_END) {
			inflateEnd(&zs);
			free(in_buf);
			free(out_buf);
			return RW_IPA_ERR_FORMAT;
		}
		size_t produced = RW_IPA_IO_CHUNK_SIZE - (size_t)zs.avail_out;
		if (produced > 0u) {
			if (total_out + (uint64_t)produced > max_allowed_bytes ||
			    total_out + (uint64_t)produced > e->uncomp_size) {
				inflateEnd(&zs);
				free(in_buf);
				free(out_buf);
				return RW_IPA_ERR_BOMB;
			}
			crc = (uint32_t)crc32(crc, out_buf, (uInt)produced);
			if (!rw_write_exact(out_fd, out_buf, produced)) {
				inflateEnd(&zs);
				free(in_buf);
				free(out_buf);
				return RW_IPA_ERR_IO;
			}
			total_out += (uint64_t)produced;
			if (chunk_cb != NULL) chunk_cb((uint64_t)produced, ctx);
		} else if (zs.avail_in == 0u && in_pos >= e->comp_size && zret != Z_STREAM_END) {
			inflateEnd(&zs);
			free(in_buf);
			free(out_buf);
			return RW_IPA_ERR_FORMAT;
		}
	}

	inflateEnd(&zs);
	free(in_buf);
	free(out_buf);
	if (total_out != e->uncomp_size) return RW_IPA_ERR_FORMAT;
	if (crc != e->crc32) return RW_IPA_ERR_CRC;
	if (written_out != NULL) *written_out = total_out;
	return RW_IPA_OK;
}

/* ---- Mach-O Architecture & FairPlay cryptid Inspector ---- */

static inline void rw_macho_inspect_slice_buf(
    const uint8_t *buf,
    size_t len,
    rw_macho_info_t *out)
{
	if (len < 28u) return;
	uint32_t magic = rw_rd_le32(buf);
	uint32_t cputype = 0u;
	uint32_t cpusubtype = 0u;
	uint32_t ncmds = 0u;
	uint32_t sizeofcmds = 0u;
	size_t hdr_sz = 0u;

	if (magic == 0xFEEDFACFu) {
		if (len < 32u) return;
		cputype = rw_rd_le32(buf + 4u);
		cpusubtype = rw_rd_le32(buf + 8u);
		ncmds = rw_rd_le32(buf + 16u);
		sizeofcmds = rw_rd_le32(buf + 20u);
		hdr_sz = 32u;
	} else if (magic == 0xFEEDFACEu) {
		cputype = rw_rd_le32(buf + 4u);
		cpusubtype = rw_rd_le32(buf + 8u);
		ncmds = rw_rd_le32(buf + 16u);
		sizeofcmds = rw_rd_le32(buf + 20u);
		hdr_sz = 28u;
	} else {
		return;
	}

	out->valid_macho = true;
	out->slice_count++;

	bool is_arm64_slice = (cputype == 0x0100000Cu);
	uint32_t sub = cpusubtype & 0x00FFFFFFu;
	if (is_arm64_slice) {
		if (sub == 2u) out->has_arm64e = true;
		else out->has_arm64 = true;
	} else {
		out->has_other_arch = true;
	}

	size_t cmds_end = hdr_sz + (size_t)sizeofcmds;
	if (cmds_end > len) cmds_end = len;
	size_t off = hdr_sz;
	for (uint32_t i = 0u; i < ncmds && off + 8u <= cmds_end; i++) {
		uint32_t cmd = rw_rd_le32(buf + off);
		uint32_t cmdsize = rw_rd_le32(buf + off + 4u);
		if (cmdsize < 8u || off + (size_t)cmdsize > cmds_end) break;

		if (cmd == 0x2Cu && cmdsize >= 24u) { /* LC_ENCRYPTION_INFO_64 */
			uint32_t cryptid = rw_rd_le32(buf + off + 16u);
			if (cryptid != 0u && is_arm64_slice) {
				out->is_encrypted = true;
			}
		} else if (cmd == 0x21u && cmdsize >= 20u) { /* LC_ENCRYPTION_INFO */
			uint32_t cryptid = rw_rd_le32(buf + off + 16u);
			if (cryptid != 0u && is_arm64_slice) {
				out->is_encrypted = true;
			}
		} else if (cmd == 0x1Du && cmdsize >= 16u) { /* LC_CODE_SIGNATURE */
			out->has_code_signature = true;
		}
		off += (size_t)cmdsize;
	}
}

static inline rw_ipa_err_t rw_macho_inspect_zip_entry(
    const rw_ipa_zip_t *z,
    const rw_zip_entry_t *e,
    rw_macho_info_t *out)
{
	if (out == NULL) return RW_IPA_ERR_ARG;
	memset(out, 0, sizeof(*out));
	if (z == NULL || e == NULL) return RW_IPA_ERR_ARG;

	const size_t k_probe_sz = 65536u;
	uint8_t *hdr = (uint8_t *)malloc(k_probe_sz);
	if (hdr == NULL) return RW_IPA_ERR_NOMEM;

	size_t got = 0u;
	rw_ipa_err_t err = rw_ipa_zip_read_entry_stream(z, e, 0ULL, hdr, k_probe_sz, &got, false);
	if (err != RW_IPA_OK) {
		free(hdr);
		return err;
	}
	if (got < 28u) {
		free(hdr);
		return RW_IPA_OK;
	}

	uint32_t magic_le = rw_rd_le32(hdr);
	uint32_t magic_be = rw_rd_be32(hdr);

	if (magic_le == 0xFEEDFACFu || magic_le == 0xFEEDFACEu) {
		rw_macho_inspect_slice_buf(hdr, got, out);
		free(hdr);
		return RW_IPA_OK;
	}

	if (magic_be == 0xCAFEBABEu || magic_be == 0xCAFEBABFu) {
		uint32_t nfat = rw_rd_be32(hdr + 4u);
		if (nfat == 0u || nfat > 32u) {
			free(hdr);
			return RW_IPA_OK;
		}
		bool is64 = (magic_be == 0xCAFEBABFu);
		size_t stride = is64 ? 32u : 20u;
		if (8u + (size_t)nfat * stride > got) {
			free(hdr);
			return RW_IPA_ERR_FORMAT;
		}
		out->is_fat = true;
		uint8_t *slice_buf = (uint8_t *)malloc(k_probe_sz);
		if (slice_buf == NULL) {
			free(hdr);
			return RW_IPA_ERR_NOMEM;
		}
		for (uint32_t i = 0u; i < nfat; i++) {
			const uint8_t *arch = hdr + 8u + (size_t)i * stride;
			uint32_t cputype = rw_rd_be32(arch + 0u);
			uint32_t cpusubtype = rw_rd_be32(arch + 4u);
			uint64_t soff = is64 ? rw_rd_be64(arch + 8u) : (uint64_t)rw_rd_be32(arch + 8u);
			uint64_t ssize = is64 ? rw_rd_be64(arch + 16u) : (uint64_t)rw_rd_be32(arch + 12u);
			if (soff > e->uncomp_size || ssize < 28ULL || ssize > e->uncomp_size - soff) {
				continue;
			}
			if (cputype != 0x0100000Cu) {
				out->valid_macho = true;
				out->has_other_arch = true;
				out->slice_count++;
				continue;
			}
			size_t want = (ssize < (uint64_t)k_probe_sz) ? (size_t)ssize : k_probe_sz;
			size_t sgot = 0u;
			if (soff + (uint64_t)want <= (uint64_t)got) {
				rw_macho_inspect_slice_buf(hdr + (size_t)soff, want, out);
			} else if (rw_ipa_zip_read_entry_stream(z, e, soff, slice_buf, want, &sgot, false) == RW_IPA_OK) {
				rw_macho_inspect_slice_buf(slice_buf, sgot, out);
			} else {
				uint32_t sub = cpusubtype & 0x00FFFFFFu;
				if (sub == 2u) out->has_arm64e = true;
				else out->has_arm64 = true;
			}
		}
		free(slice_buf);
		free(hdr);
		return RW_IPA_OK;
	}

	free(hdr);
	return RW_IPA_OK;
}

static inline bool rw_macho_is_file(const char *path) {
	if (path == NULL || path[0] == '\0') return false;
	int fd = open(path, O_RDONLY);
	if (fd < 0) return false;
	uint8_t hdr[8];
	ssize_t n = read(fd, hdr, sizeof(hdr));
	close(fd);
	if (n < 4) return false;
	uint32_t mle = rw_rd_le32(hdr);
	uint32_t mbe = rw_rd_be32(hdr);
	if (mle == 0xFEEDFACFu || mle == 0xFEEDFACEu ||
	    mle == 0xCFFAEDFEu || mle == 0xCEFAEDFEu) {
		return true;
	}
	if ((mbe == 0xCAFEBABEu || mbe == 0xCAFEBABFu) && n >= 8) {
		uint32_t nfat = rw_rd_be32(hdr + 4u);
		return nfat >= 1u && nfat <= 32u;
	}
	return false;
}

/* ---- Pure-C Info.plist Parser (XML + bplist00) ---- */

static inline uint64_t rw_bplist_read_be_n(const uint8_t *p, uint8_t n) {
	uint64_t v = 0ULL;
	for (uint8_t i = 0u; i < n; i++) {
		v = (v << 8) | (uint64_t)p[i];
	}
	return v;
}

static inline bool rw_bplist_read_count(
    const uint8_t *buf,
    size_t limit,
    size_t pos,
    uint8_t nib,
    uint64_t *cnt_out,
    size_t *after_out)
{
	if (pos >= limit) return false;
	if (nib != 0x0Fu) {
		*cnt_out = (uint64_t)nib;
		*after_out = pos + 1u;
		return true;
	}
	if (pos + 1u >= limit) return false;
	uint8_t b = buf[pos + 1u];
	if ((b & 0xF0u) != 0x10u) return false;
	uint8_t pow2 = b & 0x0Fu;
	if (pow2 > 3u) return false;
	uint8_t nbytes = (uint8_t)(1u << pow2);
	if (pos + 2u + (size_t)nbytes > limit) return false;
	*cnt_out = rw_bplist_read_be_n(buf + pos + 2u, nbytes);
	*after_out = pos + 2u + (size_t)nbytes;
	return true;
}

static inline bool rw_bplist_extract_utf8_string(
    const uint8_t *buf,
    size_t limit,
    size_t pos,
    char *out,
    size_t cap)
{
	if (pos >= limit || out == NULL || cap < 2u) return false;
	uint8_t m = buf[pos];
	uint8_t kind = m & 0xF0u;
	uint64_t cnt = 0ULL;
	size_t data_pos = 0u;
	if (!rw_bplist_read_count(buf, limit, pos, (uint8_t)(m & 0x0Fu), &cnt, &data_pos)) {
		return false;
	}
	if (kind == 0x50u) {
		if (cnt > (uint64_t)(limit - data_pos)) return false;
		size_t copy_n = (cnt < (uint64_t)(cap - 1u)) ? (size_t)cnt : (cap - 1u);
		memcpy(out, buf + data_pos, copy_n);
		out[copy_n] = '\0';
		return true;
	}
	if (kind == 0x60u) {
		if (cnt > ((uint64_t)(limit - data_pos) / 2ULL)) return false;
		size_t o = 0u;
		for (uint64_t i = 0ULL; i < cnt && o + 4u < cap; i++) {
			uint16_t u1 = rw_rd_be16(buf + data_pos + (size_t)i * 2u);
			uint32_t cp = u1;
			if (u1 >= 0xD800u && u1 <= 0xDBFFu && i + 1ULL < cnt) {
				uint16_t u2 = rw_rd_be16(buf + data_pos + (size_t)(i + 1ULL) * 2u);
				if (u2 >= 0xDC00u && u2 <= 0xDFFFu) {
					cp = 0x10000u + (((uint32_t)(u1 - 0xD800u) << 10) | (uint32_t)(u2 - 0xDC00u));
					i++;
				}
			}
			if (cp < 0x80u) {
				out[o++] = (char)cp;
			} else if (cp < 0x800u) {
				out[o++] = (char)(0xC0u | (cp >> 6));
				out[o++] = (char)(0x80u | (cp & 0x3Fu));
			} else if (cp < 0x10000u) {
				out[o++] = (char)(0xE0u | (cp >> 12));
				out[o++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
				out[o++] = (char)(0x80u | (cp & 0x3Fu));
			} else {
				out[o++] = (char)(0xF0u | (cp >> 18));
				out[o++] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
				out[o++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
				out[o++] = (char)(0x80u | (cp & 0x3Fu));
			}
		}
		out[o] = '\0';
		return true;
	}
	return false;
}

typedef struct {
	const uint8_t *buf;
	size_t         len;
	uint8_t        off_sz;
	uint8_t        ref_sz;
	uint64_t       num_objs;
	uint64_t       top_obj;
	uint64_t       off_tbl;
} rw_bplist_ctx_t;

static inline bool rw_bplist_init(const uint8_t *buf, size_t len, rw_bplist_ctx_t *ctx) {
	if (buf == NULL || len < 40u || memcmp(buf, "bplist00", 8u) != 0) return false;
	const uint8_t *tr = buf + len - 32u;
	uint8_t off_sz = tr[6];
	uint8_t ref_sz = tr[7];
	if ((off_sz != 1u && off_sz != 2u && off_sz != 4u && off_sz != 8u) ||
	    (ref_sz != 1u && ref_sz != 2u && ref_sz != 4u && ref_sz != 8u)) {
		return false;
	}
	uint64_t num_objs = rw_rd_be64(tr + 8u);
	uint64_t top_obj = rw_rd_be64(tr + 16u);
	uint64_t off_tbl = rw_rd_be64(tr + 24u);
	if (num_objs == 0ULL || num_objs > 65536ULL || top_obj >= num_objs) return false;
	if (off_tbl < 8ULL || off_tbl > (uint64_t)(len - 32u)) return false;
	if (num_objs > ((uint64_t)(len - 32u) - off_tbl) / (uint64_t)off_sz) return false;

	ctx->buf = buf;
	ctx->len = len;
	ctx->off_sz = off_sz;
	ctx->ref_sz = ref_sz;
	ctx->num_objs = num_objs;
	ctx->top_obj = top_obj;
	ctx->off_tbl = off_tbl;
	return true;
}

static inline bool rw_bplist_obj_offset(const rw_bplist_ctx_t *c, uint64_t idx, size_t *pos_out) {
	if (idx >= c->num_objs) return false;
	uint64_t pos = rw_bplist_read_be_n(c->buf + (size_t)c->off_tbl + (size_t)idx * (size_t)c->off_sz, c->off_sz);
	if (pos < 8ULL || pos >= c->off_tbl) return false;
	*pos_out = (size_t)pos;
	return true;
}

static inline bool rw_bplist_dict_lookup(
    const rw_bplist_ctx_t *c,
    uint64_t dict_obj,
    const char *key,
    uint64_t *val_obj_out)
{
	size_t dpos = 0u;
	if (!rw_bplist_obj_offset(c, dict_obj, &dpos)) return false;
	uint8_t m = c->buf[dpos];
	if ((m & 0xF0u) != 0xD0u) return false;
	uint64_t cnt = 0ULL;
	size_t after = 0u;
	if (!rw_bplist_read_count(c->buf, (size_t)c->off_tbl, dpos, (uint8_t)(m & 0x0Fu), &cnt, &after)) {
		return false;
	}
	if (cnt > 4096ULL || cnt > (c->off_tbl - (uint64_t)after) / (2ULL * (uint64_t)c->ref_sz)) {
		return false;
	}
	size_t keys_pos = after;
	size_t vals_pos = after + (size_t)cnt * (size_t)c->ref_sz;
	char kbuf[256];
	for (size_t i = 0u; i < (size_t)cnt; i++) {
		uint64_t kref = rw_bplist_read_be_n(c->buf + keys_pos + i * (size_t)c->ref_sz, c->ref_sz);
		size_t kpos = 0u;
		if (!rw_bplist_obj_offset(c, kref, &kpos)) continue;
		if (rw_bplist_extract_utf8_string(c->buf, (size_t)c->off_tbl, kpos, kbuf, sizeof(kbuf)) &&
		    strcmp(kbuf, key) == 0) {
			*val_obj_out = rw_bplist_read_be_n(c->buf + vals_pos + i * (size_t)c->ref_sz, c->ref_sz);
			return true;
		}
	}
	return false;
}

static inline size_t rw_xml_unescape(const char *src, size_t src_len, char *dst, size_t cap) {
	if (cap == 0u) return 0u;
	size_t o = 0u;
	for (size_t i = 0u; i < src_len && o + 1u < cap; i++) {
		if (src[i] == '&') {
			size_t rem = src_len - i;
			if (rem >= 5u && memcmp(src + i, "&amp;", 5u) == 0) { dst[o++] = '&'; i += 4u; continue; }
			if (rem >= 4u && memcmp(src + i, "&lt;", 4u) == 0) { dst[o++] = '<'; i += 3u; continue; }
			if (rem >= 4u && memcmp(src + i, "&gt;", 4u) == 0) { dst[o++] = '>'; i += 3u; continue; }
			if (rem >= 6u && memcmp(src + i, "&quot;", 6u) == 0) { dst[o++] = '"'; i += 5u; continue; }
			if (rem >= 6u && memcmp(src + i, "&apos;", 6u) == 0) { dst[o++] = '\''; i += 5u; continue; }
		}
		dst[o++] = src[i];
	}
	dst[o] = '\0';
	return o;
}

static inline bool rw_ipa_xml_plist_get_string(
    const uint8_t *buf,
    size_t len,
    const char *want_key,
    char *out,
    size_t cap)
{
	if (buf == NULL || want_key == NULL || out == NULL || cap < 2u) return false;
	out[0] = '\0';
	const char *s = (const char *)buf;
	size_t pos = 0u;
	int dict_depth = 0;
	int array_depth = 0;
	bool matched_top_key = false;

	while (pos < len) {
		const char *lt = (const char *)memchr(s + pos, '<', len - pos);
		if (lt == NULL) break;
		pos = (size_t)(lt - s);

		/* Skip XML comments <!-- ... --> */
		if (pos + 4u <= len && memcmp(s + pos, "<!--", 4u) == 0) {
			size_t cend = pos + 4u;
			while (cend + 3u <= len && memcmp(s + cend, "-->", 3u) != 0) cend++;
			pos = (cend + 3u <= len) ? (cend + 3u) : len;
			continue;
		}
		const char *gt = (const char *)memchr(s + pos, '>', len - pos);
		if (gt == NULL) break;
		size_t tag_end = (size_t)(gt - s);
		size_t tlen = tag_end - pos - 1u;
		const char *tag = s + pos + 1u;
		pos = tag_end + 1u;

		if (tlen == 4u && memcmp(tag, "dict", 4u) == 0) {
			dict_depth++;
			matched_top_key = false;
		} else if (tlen == 5u && memcmp(tag, "/dict", 5u) == 0) {
			if (dict_depth > 0) dict_depth--;
			matched_top_key = false;
		} else if (tlen == 5u && memcmp(tag, "dict/", 5u) == 0) {
			matched_top_key = false;
		} else if (tlen == 5u && memcmp(tag, "array", 5u) == 0) {
			array_depth++;
			matched_top_key = false;
		} else if (tlen == 6u && memcmp(tag, "/array", 6u) == 0) {
			if (array_depth > 0) array_depth--;
			matched_top_key = false;
		} else if (tlen == 6u && memcmp(tag, "array/", 6u) == 0) {
			matched_top_key = false;
		} else if (tlen == 3u && memcmp(tag, "key", 3u) == 0) {
			const char *kclose = NULL;
			for (size_t p = pos; p + 6u <= len; p++) {
				if (memcmp(s + p, "</key>", 6u) == 0) {
					kclose = s + p;
					break;
				}
			}
			if (kclose == NULL) break;
			if (dict_depth == 1 && array_depth == 0) {
				char kbuf[256];
				size_t klen = (size_t)(kclose - (s + pos));
				if (klen < sizeof(kbuf)) {
					rw_xml_unescape(s + pos, klen, kbuf, sizeof(kbuf));
					matched_top_key = (strcmp(kbuf, want_key) == 0);
				} else {
					matched_top_key = false;
				}
			}
			pos = (size_t)(kclose - s) + 6u;
		} else if (tlen == 6u && memcmp(tag, "string", 6u) == 0) {
			const char *sclose = NULL;
			for (size_t p = pos; p + 9u <= len; p++) {
				if (memcmp(s + p, "</string>", 9u) == 0) {
					sclose = s + p;
					break;
				}
			}
			if (sclose == NULL) break;
			if (matched_top_key && dict_depth == 1 && array_depth == 0) {
				size_t vlen = (size_t)(sclose - (s + pos));
				rw_xml_unescape(s + pos, vlen, out, cap);
				return true;
			}
			matched_top_key = false;
			pos = (size_t)(sclose - s) + 9u;
		} else if (tlen > 0u && tag[0] != '?' && tag[0] != '!' && tag[0] != '/') {
			if (dict_depth == 1 && array_depth == 0) {
				matched_top_key = false;
			}
		}
	}
	return false;
}

static inline bool rw_ipa_plist_get_string(
    const uint8_t *buf,
    size_t len,
    const char *key,
    char *out,
    size_t cap)
{
	if (buf == NULL || len == 0u || key == NULL || out == NULL || cap < 2u) return false;
	out[0] = '\0';
	if (len >= 8u && memcmp(buf, "bplist00", 8u) == 0) {
		rw_bplist_ctx_t ctx;
		if (!rw_bplist_init(buf, len, &ctx)) return false;
		uint64_t val_obj = 0ULL;
		if (!rw_bplist_dict_lookup(&ctx, ctx.top_obj, key, &val_obj)) return false;
		size_t vpos = 0u;
		if (!rw_bplist_obj_offset(&ctx, val_obj, &vpos)) return false;
		return rw_bplist_extract_utf8_string(ctx.buf, (size_t)ctx.off_tbl, vpos, out, cap);
	}
	return rw_ipa_xml_plist_get_string(buf, len, key, out, cap);
}

static inline size_t rw_ipa_plist_find_icon_candidates(
    const uint8_t *buf,
    size_t len,
    char out_names[][128],
    size_t max_names)
{
	if (buf == NULL || len == 0u || out_names == NULL || max_names == 0u) return 0u;
	size_t count = 0u;

	if (len >= 8u && memcmp(buf, "bplist00", 8u) == 0) {
		rw_bplist_ctx_t ctx;
		if (rw_bplist_init(buf, len, &ctx)) {
			uint64_t arr_obj = 0ULL;
			bool have_arr = false;
			uint64_t icons_obj = 0ULL;
			uint64_t primary_obj = 0ULL;
			if (rw_bplist_dict_lookup(&ctx, ctx.top_obj, "CFBundleIcons", &icons_obj) &&
			    rw_bplist_dict_lookup(&ctx, icons_obj, "CFBundlePrimaryIcon", &primary_obj) &&
			    rw_bplist_dict_lookup(&ctx, primary_obj, "CFBundleIconFiles", &arr_obj)) {
				have_arr = true;
			} else if (rw_bplist_dict_lookup(&ctx, ctx.top_obj, "CFBundleIconFiles", &arr_obj)) {
				have_arr = true;
			}
			if (have_arr) {
				size_t apos = 0u;
				if (rw_bplist_obj_offset(&ctx, arr_obj, &apos) && (ctx.buf[apos] & 0xF0u) == 0xA0u) {
					uint64_t acnt = 0ULL;
					size_t after = 0u;
					if (rw_bplist_read_count(ctx.buf, (size_t)ctx.off_tbl, apos,
					        (uint8_t)(ctx.buf[apos] & 0x0Fu), &acnt, &after)) {
						for (uint64_t i = 0ULL; i < acnt && count < max_names &&
						     after + ((size_t)i + 1u) * (size_t)ctx.ref_sz <= (size_t)ctx.off_tbl; i++) {
							uint64_t iref = rw_bplist_read_be_n(ctx.buf + after + (size_t)i * (size_t)ctx.ref_sz, ctx.ref_sz);
							size_t ipos = 0u;
							if (rw_bplist_obj_offset(&ctx, iref, &ipos) &&
							    rw_bplist_extract_utf8_string(ctx.buf, (size_t)ctx.off_tbl, ipos,
							        out_names[count], 128u) &&
							    out_names[count][0] != '\0') {
								count++;
							}
						}
					}
				}
			}
			char single[128];
			if (count < max_names && rw_ipa_plist_get_string(buf, len, "CFBundleIconFile", single, sizeof(single)) &&
			    single[0] != '\0') {
				snprintf(out_names[count++], 128u, "%s", single);
			}
			if (count < max_names && rw_ipa_plist_get_string(buf, len, "CFBundleIconName", single, sizeof(single)) &&
			    single[0] != '\0') {
				snprintf(out_names[count++], 128u, "%s", single);
			}
		}
	} else {
		/* XML scan for CFBundleIconFiles array & CFBundleIconFile / CFBundleIconName */
		const char *s = (const char *)buf;
		const char *p = NULL;
		for (size_t i = 0u; i + 28u <= len; i++) {
			if (memcmp(s + i, "<key>CFBundleIconFiles</key>", 28u) == 0) {
				p = s + i + 28u;
				break;
			}
		}
		if (p != NULL) {
			size_t rem = len - (size_t)(p - s);
			const char *aopen = NULL;
			for (size_t i = 0u; i + 7u <= rem; i++) {
				if (memcmp(p + i, "<array>", 7u) == 0) {
					aopen = p + i + 7u;
					break;
				}
				if (memcmp(p + i, "</dict>", 7u) == 0) break;
			}
			if (aopen != NULL) {
				size_t arem = len - (size_t)(aopen - s);
				size_t ap = 0u;
				while (ap < arem && count < max_names) {
					if (ap + 8u <= arem && memcmp(aopen + ap, "</array>", 8u) == 0) break;
					if (ap + 8u <= arem && memcmp(aopen + ap, "<string>", 8u) == 0) {
						size_t vs = ap + 8u;
						size_t ve = vs;
						while (ve + 9u <= arem && memcmp(aopen + ve, "</string>", 9u) != 0) ve++;
						if (ve + 9u <= arem) {
							rw_xml_unescape(aopen + vs, ve - vs, out_names[count], 128u);
							if (out_names[count][0] != '\0') count++;
							ap = ve + 9u;
							continue;
						}
					}
					ap++;
				}
			}
		}
		char single[128];
		if (count < max_names && rw_ipa_xml_plist_get_string(buf, len, "CFBundleIconFile", single, sizeof(single)) &&
		    single[0] != '\0') {
			snprintf(out_names[count++], 128u, "%s", single);
		}
		if (count < max_names && rw_ipa_xml_plist_get_string(buf, len, "CFBundleIconName", single, sizeof(single)) &&
		    single[0] != '\0') {
			snprintf(out_names[count++], 128u, "%s", single);
		}
	}

	if (count < max_names) {
		snprintf(out_names[count++], 128u, "AppIcon");
	}
	return count;
}

static inline const rw_zip_entry_t *rw_ipa_find_best_icon_entry(
    const rw_ipa_zip_t *z,
    const char *app_name,
    const uint8_t *plist_buf,
    size_t plist_len)
{
	if (z == NULL || app_name == NULL) return NULL;
	char cands[8][128];
	size_t ncand = rw_ipa_plist_find_icon_candidates(plist_buf, plist_len, cands, 8u);

	const rw_zip_entry_t *best = NULL;
	int best_score = -1;

	for (size_t i = 0u; i < z->entry_count; i++) {
		const rw_zip_entry_t *e = &z->entries[i];
		if (rw_ipa_zip_entry_is_dir(e) || rw_ipa_zip_entry_is_symlink(e)) continue;
		char app_buf[256];
		const char *rel = NULL;
		if (!rw_ipa_extract_payload_app_name(e->name, app_buf, sizeof(app_buf), &rel)) continue;
		if (strcmp(app_buf, app_name) != 0 || rel == NULL || rel[0] == '\0') continue;
		if (strchr(rel, '/') != NULL) continue; /* Top-level bundle icon PNGs only */
		size_t rlen = strlen(rel);
		if (rlen < 5u || !rw_ipa_ascii_casecmp(rel + rlen - 4u, ".png")) continue;

		int score = 0;
		for (size_t c = 0u; c < ncand; c++) {
			size_t clen = strlen(cands[c]);
			if (clen == 0u) continue;
			if (rw_ipa_ascii_casecmp(rel, cands[c])) {
				score = 1000;
				break;
			}
			if (rlen > clen && strncmp(rel, cands[c], clen) == 0) {
				score = 800;
				break;
			}
		}
		if (score == 0 && (strstr(rel, "Icon") != NULL || strstr(rel, "icon") != NULL)) {
			score = 300;
		}
		if (score == 0) continue;

		if (strstr(rel, "@3x") != NULL) score += 60;
		else if (strstr(rel, "@2x") != NULL) score += 40;
		if (strstr(rel, "60x60") != NULL) score += 30;
		else if (strstr(rel, "76x76") != NULL) score += 20;
		if (e->uncomp_size > 1024ULL) score += 10;

		if (score > best_score ||
		    (score == best_score && best != NULL && e->uncomp_size > best->uncomp_size)) {
			best = e;
			best_score = score;
		}
	}
	return best;
}

/* ---- Streaming Bundle Extractor ---- */

static inline bool rw_ipa_ensure_clean_dir_chain(const char *root_dir, const char *rel_dir) {
	if (root_dir == NULL || root_dir[0] == '\0') return false;
	char cur[PATH_MAX];
	int n = snprintf(cur, sizeof(cur), "%s", root_dir);
	if (n <= 0 || (size_t)n >= sizeof(cur)) return false;

	struct stat st;
	if (lstat(cur, &st) == 0) {
		if (!S_ISDIR(st.st_mode)) return false;
	} else if (mkdir(cur, 0755) != 0 && errno != EEXIST) {
		return false;
	}

	if (rel_dir == NULL || rel_dir[0] == '\0') return true;

	size_t len = strlen(rel_dir);
	size_t pos = 0u;
	while (pos < len) {
		while (pos < len && rel_dir[pos] == '/') pos++;
		if (pos >= len) break;
		const char *slash = strchr(rel_dir + pos, '/');
		size_t seg_len = (slash != NULL) ? (size_t)(slash - (rel_dir + pos)) : (len - pos);
		if (seg_len == 0u) break;
		if ((size_t)n + 1u + seg_len >= sizeof(cur)) return false;
		cur[n++] = '/';
		memcpy(cur + n, rel_dir + pos, seg_len);
		n += (int)seg_len;
		cur[n] = '\0';

		if (lstat(cur, &st) == 0) {
			/* Reject pre-existing symlinks on directory traversal path */
			if (!S_ISDIR(st.st_mode)) return false;
		} else {
			if (mkdir(cur, 0755) != 0 && errno != EEXIST) return false;
			if (lstat(cur, &st) != 0 || !S_ISDIR(st.st_mode)) return false;
		}
		pos += seg_len;
	}
	return true;
}

typedef struct {
	rw_ipa_progress_fn cb;
	void              *ctx;
	uint64_t           done_entries;
	uint64_t           total_entries;
	uint64_t           done_bytes;
	uint64_t           total_bytes;
	uint64_t           last_reported_bytes;
} rw_extract_prog_state_t;

static inline void rw_extract_chunk_cb(uint64_t delta, void *vctx) {
	rw_extract_prog_state_t *ps = (rw_extract_prog_state_t *)vctx;
	ps->done_bytes += delta;
	if (ps->cb != NULL &&
	    (ps->done_bytes - ps->last_reported_bytes >= (512ULL * 1024ULL) ||
	     ps->done_bytes >= ps->total_bytes)) {
		ps->last_reported_bytes = ps->done_bytes;
		ps->cb(ps->done_entries, ps->total_entries, ps->done_bytes, ps->total_bytes, ps->ctx);
	}
}

static inline rw_ipa_err_t rw_ipa_extract_app_bundle(
    const rw_ipa_zip_t *z,
    const char *app_name,
    const char *dest_parent_dir,
    uint64_t max_total_bytes,
    rw_ipa_progress_fn progress_cb,
    void *progress_ctx,
    char *app_out_path,
    size_t app_out_cap)
{
	if (z == NULL || !rw_ipa_is_safe_app_name(app_name) ||
	    dest_parent_dir == NULL || dest_parent_dir[0] == '\0') {
		return RW_IPA_ERR_ARG;
	}
	if (rw_ipa_is_protected_app_name(app_name)) {
		return RW_IPA_ERR_PROTECTED;
	}
	if (max_total_bytes == 0ULL) max_total_bytes = RW_IPA_DEFAULT_EXTRACT_CAP;

	char bundle_root[PATH_MAX];
	int rn = snprintf(bundle_root, sizeof(bundle_root), "%s/%s", dest_parent_dir, app_name);
	if (rn <= 0 || (size_t)rn >= sizeof(bundle_root)) return RW_IPA_ERR_PATH;
	if (app_out_path != NULL && app_out_cap > 0u) {
		if ((size_t)rn >= app_out_cap) return RW_IPA_ERR_PATH;
		memcpy(app_out_path, bundle_root, (size_t)rn + 1u);
	}

	/* Pass 1: validate ALL archive entry paths (fail closed on zip-slip) & count matching entries */
	uint64_t total_entries = 0ULL;
	uint64_t total_bytes = 0ULL;
	for (size_t i = 0u; i < z->entry_count; i++) {
		const rw_zip_entry_t *e = &z->entries[i];
		if (!rw_ipa_validate_zip_entry_path(e->name, e->name_len)) {
			return RW_IPA_ERR_PATH;
		}
		char e_app[256];
		const char *rel = NULL;
		if (!rw_ipa_extract_payload_app_name(e->name, e_app, sizeof(e_app), &rel)) {
			continue;
		}
		if (strcmp(e_app, app_name) != 0) continue;
		total_entries++;
		if (e->uncomp_size > max_total_bytes - total_bytes) {
			return RW_IPA_ERR_BOMB;
		}
		total_bytes += e->uncomp_size;
	}
	if (total_entries == 0ULL) {
		return RW_IPA_ERR_NO_APP;
	}

	if (!rw_ipa_ensure_clean_dir_chain(dest_parent_dir, app_name)) {
		return RW_IPA_ERR_IO;
	}

	rw_extract_prog_state_t pstate;
	memset(&pstate, 0, sizeof(pstate));
	pstate.cb = progress_cb;
	pstate.ctx = progress_ctx;
	pstate.total_entries = total_entries;
	pstate.total_bytes = total_bytes;

	uint64_t cumulative_written = 0ULL;

	/* Pass 2a: directories */
	for (size_t i = 0u; i < z->entry_count; i++) {
		const rw_zip_entry_t *e = &z->entries[i];
		if (!rw_ipa_zip_entry_is_dir(e)) continue;
		char e_app[256];
		const char *rel = NULL;
		if (!rw_ipa_extract_payload_app_name(e->name, e_app, sizeof(e_app), &rel)) continue;
		if (strcmp(e_app, app_name) != 0) continue;

		if (rel[0] != '\0') {
			char rel_dir[RW_IPA_MAX_ENTRY_PATH_LEN];
			size_t rlen = strlen(rel);
			if (rlen >= sizeof(rel_dir)) return RW_IPA_ERR_PATH;
			memcpy(rel_dir, rel, rlen + 1u);
			while (rlen > 0u && rel_dir[rlen - 1u] == '/') rel_dir[--rlen] = '\0';
			if (!rw_ipa_ensure_clean_dir_chain(bundle_root, rel_dir)) {
				return RW_IPA_ERR_IO;
			}
		}
		pstate.done_entries++;
	}

	/* Pass 2b: regular files */
	for (size_t i = 0u; i < z->entry_count; i++) {
		const rw_zip_entry_t *e = &z->entries[i];
		if (rw_ipa_zip_entry_is_dir(e) || rw_ipa_zip_entry_is_symlink(e)) continue;
		char e_app[256];
		const char *rel = NULL;
		if (!rw_ipa_extract_payload_app_name(e->name, e_app, sizeof(e_app), &rel)) continue;
		if (strcmp(e_app, app_name) != 0 || rel[0] == '\0') continue;

		const char *last_slash = strrchr(rel, '/');
		if (last_slash != NULL) {
			char parent_rel[RW_IPA_MAX_ENTRY_PATH_LEN];
			size_t plen = (size_t)(last_slash - rel);
			if (plen >= sizeof(parent_rel)) return RW_IPA_ERR_PATH;
			memcpy(parent_rel, rel, plen);
			parent_rel[plen] = '\0';
			if (!rw_ipa_ensure_clean_dir_chain(bundle_root, parent_rel)) {
				return RW_IPA_ERR_IO;
			}
		}

		char full_path[PATH_MAX];
		int fn = snprintf(full_path, sizeof(full_path), "%s/%s", bundle_root, rel);
		if (fn <= 0 || (size_t)fn >= sizeof(full_path)) return RW_IPA_ERR_PATH;

		(void)unlink(full_path);
		int out_fd = open(full_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0644);
		if (out_fd < 0) return RW_IPA_ERR_IO;

		uint64_t written = 0ULL;
		rw_ipa_err_t xerr = rw_ipa_zip_extract_entry_to_fd(
		    z, e, out_fd, max_total_bytes - cumulative_written, &written,
		    rw_extract_chunk_cb, &pstate);
		if (xerr == RW_IPA_OK) {
			mode_t mode = rw_ipa_zip_entry_is_exec(e) ? 0755 : 0644;
			(void)fchmod(out_fd, mode);
		}
		if (close(out_fd) != 0 && xerr == RW_IPA_OK) xerr = RW_IPA_ERR_IO;
		if (xerr != RW_IPA_OK) {
			(void)unlink(full_path);
			return xerr;
		}
		cumulative_written += written;
		pstate.done_entries++;
	}

	/* Pass 2c: internal symlinks (strictly bounded inside .app) */
	for (size_t i = 0u; i < z->entry_count; i++) {
		const rw_zip_entry_t *e = &z->entries[i];
		if (!rw_ipa_zip_entry_is_symlink(e)) continue;
		char e_app[256];
		const char *rel = NULL;
		if (!rw_ipa_extract_payload_app_name(e->name, e_app, sizeof(e_app), &rel)) continue;
		if (strcmp(e_app, app_name) != 0 || rel[0] == '\0') continue;

		if (e->uncomp_size == 0ULL || e->uncomp_size >= RW_IPA_MAX_SYMLINK_BYTES) {
			return RW_IPA_ERR_SYMLINK;
		}
		char target[RW_IPA_MAX_SYMLINK_BYTES];
		size_t tlen = 0u;
		rw_ipa_err_t serr = rw_ipa_zip_read_entry_stream(
		    z, e, 0ULL, (uint8_t *)target, sizeof(target) - 1u, &tlen, true);
		if (serr != RW_IPA_OK) return serr;
		target[tlen] = '\0';

		if (!rw_ipa_validate_symlink_target(rel, target)) {
			return RW_IPA_ERR_SYMLINK;
		}

		const char *last_slash = strrchr(rel, '/');
		if (last_slash != NULL) {
			char parent_rel[RW_IPA_MAX_ENTRY_PATH_LEN];
			size_t plen = (size_t)(last_slash - rel);
			if (plen >= sizeof(parent_rel)) return RW_IPA_ERR_PATH;
			memcpy(parent_rel, rel, plen);
			parent_rel[plen] = '\0';
			if (!rw_ipa_ensure_clean_dir_chain(bundle_root, parent_rel)) {
				return RW_IPA_ERR_IO;
			}
		}

		char full_path[PATH_MAX];
		int fn = snprintf(full_path, sizeof(full_path), "%s/%s", bundle_root, rel);
		if (fn <= 0 || (size_t)fn >= sizeof(full_path)) return RW_IPA_ERR_PATH;
		(void)unlink(full_path);
		if (symlink(target, full_path) != 0) {
			return RW_IPA_ERR_IO;
		}
		pstate.done_entries++;
	}

	if (progress_cb != NULL) {
		progress_cb(pstate.done_entries, total_entries, pstate.done_bytes, total_bytes, progress_ctx);
	}
	return RW_IPA_OK;
}

/* ---- High-Level IPA Inspector ---- */

static inline rw_ipa_err_t rw_ipa_inspect_archive(
    const char *ipa_path,
    const char *disk_mount_path,
    const char *extract_icon_out_path,
    rw_ipa_inspect_t *out,
    uint64_t *disk_free_out,
    uint64_t *disk_total_out)
{
	if (ipa_path == NULL || out == NULL) return RW_IPA_ERR_ARG;
	memset(out, 0, sizeof(*out));

	rw_ipa_zip_t z;
	rw_ipa_err_t err = rw_ipa_zip_open(ipa_path, &z);
	if (err != RW_IPA_OK) return err;
	out->zip_file_size = z.file_size;

	/* Locate first valid Payload/<AppName>.app/Info.plist (reject malformed zip-slip paths) */
	const rw_zip_entry_t *plist_ent = NULL;
	for (size_t i = 0u; i < z.entry_count; i++) {
		if (!rw_ipa_validate_zip_entry_path(z.entries[i].name, z.entries[i].name_len)) {
			rw_ipa_zip_close(&z);
			return RW_IPA_ERR_PATH;
		}
		char app_buf[256];
		const char *rel = NULL;
		if (!rw_ipa_extract_payload_app_name(z.entries[i].name, app_buf, sizeof(app_buf), &rel)) {
			continue;
		}
		if (plist_ent == NULL && strcmp(rel, "Info.plist") == 0 &&
		    !rw_ipa_zip_entry_is_dir(&z.entries[i]) &&
		    !rw_ipa_zip_entry_is_symlink(&z.entries[i])) {
			snprintf(out->app_dir_name, sizeof(out->app_dir_name), "%s", app_buf);
			plist_ent = &z.entries[i];
			out->has_app = true;
		}
	}
	if (!out->has_app || plist_ent == NULL) {
		rw_ipa_zip_close(&z);
		return RW_IPA_ERR_NO_APP;
	}

	uint64_t total_uncomp = 0ULL;
	uint32_t fcnt = 0u;
	for (size_t i = 0u; i < z.entry_count; i++) {
		char app_buf[256];
		const char *rel = NULL;
		if (!rw_ipa_extract_payload_app_name(z.entries[i].name, app_buf, sizeof(app_buf), &rel)) {
			continue;
		}
		if (strcmp(app_buf, out->app_dir_name) != 0) continue;
		if (total_uncomp <= UINT64_MAX - z.entries[i].uncomp_size) {
			total_uncomp += z.entries[i].uncomp_size;
		} else {
			total_uncomp = UINT64_MAX;
		}
		if (!rw_ipa_zip_entry_is_dir(&z.entries[i])) fcnt++;
	}
	out->unpacked_size = total_uncomp;
	out->required_disk_bytes = rw_ipa_required_disk_bytes(total_uncomp);
	out->file_count = fcnt;

	uint8_t *pbuf = NULL;
	size_t plen = 0u;
	err = rw_ipa_zip_read_entry_alloc(&z, plist_ent, RW_IPA_MAX_PLIST_BYTES, &pbuf, &plen);
	if (err != RW_IPA_OK) {
		rw_ipa_zip_close(&z);
		return err;
	}

	(void)rw_ipa_plist_get_string(pbuf, plen, "CFBundleIdentifier", out->bundle_id, sizeof(out->bundle_id));
	if (!rw_ipa_plist_get_string(pbuf, plen, "CFBundleDisplayName", out->display_name, sizeof(out->display_name)) ||
	    out->display_name[0] == '\0') {
		(void)rw_ipa_plist_get_string(pbuf, plen, "CFBundleName", out->display_name, sizeof(out->display_name));
	}
	if (out->display_name[0] == '\0') {
		size_t alen = strlen(out->app_dir_name);
		size_t stem = (alen > 4u) ? (alen - 4u) : alen;
		if (stem >= sizeof(out->display_name)) stem = sizeof(out->display_name) - 1u;
		memcpy(out->display_name, out->app_dir_name, stem);
		out->display_name[stem] = '\0';
	}
	(void)rw_ipa_plist_get_string(pbuf, plen, "CFBundleShortVersionString", out->version, sizeof(out->version));
	(void)rw_ipa_plist_get_string(pbuf, plen, "CFBundleVersion", out->build_version, sizeof(out->build_version));
	(void)rw_ipa_plist_get_string(pbuf, plen, "MinimumOSVersion", out->min_os_version, sizeof(out->min_os_version));

	char exec_name[256];
	exec_name[0] = '\0';
	if (rw_ipa_plist_get_string(pbuf, plen, "CFBundleExecutable", exec_name, sizeof(exec_name)) &&
	    exec_name[0] != '\0' && strchr(exec_name, '/') == NULL && strchr(exec_name, '\\') == NULL) {
		snprintf(out->main_rel_exec, sizeof(out->main_rel_exec), "%s", exec_name);
		char full_exec_entry[1024];
		int en = snprintf(full_exec_entry, sizeof(full_exec_entry), "Payload/%s/%s",
		    out->app_dir_name, exec_name);
		if (en > 0 && (size_t)en < sizeof(full_exec_entry)) {
			const rw_zip_entry_t *exec_ent = rw_ipa_zip_find(&z, full_exec_entry);
			if (exec_ent != NULL) {
				(void)rw_macho_inspect_zip_entry(&z, exec_ent, &out->macho);
			}
		}
	}

	const rw_zip_entry_t *icon_ent = rw_ipa_find_best_icon_entry(&z, out->app_dir_name, pbuf, plen);
	if (icon_ent != NULL) {
		snprintf(out->icon_entry_name, sizeof(out->icon_entry_name), "%s", icon_ent->name);
		if (extract_icon_out_path != NULL && extract_icon_out_path[0] != '\0') {
			uint8_t *ibuf = NULL;
			size_t ilen = 0u;
			if (rw_ipa_zip_read_entry_alloc(&z, icon_ent, RW_IPA_MAX_ICON_BYTES, &ibuf, &ilen) == RW_IPA_OK &&
			    ibuf != NULL && ilen > 0u) {
				(void)unlink(extract_icon_out_path);
				int ifd = open(extract_icon_out_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0644);
				if (ifd >= 0) {
					if (!rw_write_exact(ifd, ibuf, ilen)) {
						(void)unlink(extract_icon_out_path);
					}
					close(ifd);
				}
			}
			free(ibuf);
		}
	}

	free(pbuf);
	rw_ipa_zip_close(&z);

	if (disk_mount_path != NULL) {
		(void)rw_ipa_check_disk_space(disk_mount_path, out->unpacked_size, disk_free_out, disk_total_out);
	}
	return RW_IPA_OK;
}

#ifdef __cplusplus
}
#endif

#endif /* RW_IPA_CORE_H */
