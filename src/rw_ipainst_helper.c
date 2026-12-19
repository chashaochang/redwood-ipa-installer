/*
 * rw_ipainst_helper.c -- Setuid-root (04755) IPA installer backend helper for NX789J iOS 26.
 *
 * Subcommands:
 *   inspect   <ipa_path> [--extract-icon <out_png_path>]
 *   install   <ipa_path> [--try-fpdec] [--delete-source]
 *   uninstall <AppName.app>
 *   resign    <AppName.app>
 *   list
 *
 * Security & architecture constraints:
 *   - ZERO PrivateFrameworks linkage (links ONLY public CoreFoundation + libz on iOS).
 *   - ZERO shell execution: uses posix_spawn() with explicit argv[] arrays only.
 *   - Production paths are strictly hardcoded constants; env overrides exist ONLY under
 *     -DRW_IPAINST_HOST_TEST for isolated host unit testing.
 *   - Never follows symlinks during bundle traversal, signing, or removal.
 */
#if !defined(__APPLE__)
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif
#endif

#include "rw_ipa_core.h"

#include <dlfcn.h>
#include <pwd.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <sys/wait.h>
#include <time.h>

#ifdef __APPLE__
#include <CoreFoundation/CoreFoundation.h>
#ifndef RW_IPAINST_HOST_TEST
#include <objc/message.h>
#include <objc/runtime.h>
#endif
#endif

extern char **environ;

#define RW_IPA_PROD_APPS_ROOT      "/var/jb/Applications"
#define RW_IPA_PROD_USER_APPS_ROOT "/private/var/containers/Bundle/Application"
#define RW_IPA_PROD_META_ROOT      "/private/var/jb/var/lib/rw_ipainst"
#define RW_IPA_PROD_TMP_ROOT       "/private/var/tmp"
#define RW_IPA_PROD_LOG_PATH       "/private/var/tmp/rw_ipainst.log"
#define RW_IPA_PROD_LDID_PATH      "/var/jb/usr/bin/ldid"
#define RW_IPA_PROD_UICACHE        "/var/jb/usr/bin/uicache"
#define RW_IPA_PROD_FPDEC          "/redwood/bin/redwood_fpdec"
#define RW_IPA_PROD_DISK_PATH      "/private/var"

#define RW_IPAINST_SPAWN_TIMEOUT_MS 30000LL
#define RW_IPAINST_LOG_MAX_BYTES    65536

typedef struct {
	const char *apps_root;
	const char *user_apps_root;
	const char *meta_root;
	const char *tmp_root;
	const char *log_path;
	const char *ldid_path;
	const char *uicache_path;
	const char *fpdec_path;
	const char *disk_path;
} rw_helper_cfg_t;

static rw_helper_cfg_t g_cfg;
static volatile uint64_t g_tmp_seq = 0ULL;

static void rw_init_cfg(void) {
	g_cfg.apps_root      = RW_IPA_PROD_APPS_ROOT;
	g_cfg.user_apps_root = RW_IPA_PROD_USER_APPS_ROOT;
	g_cfg.meta_root      = RW_IPA_PROD_META_ROOT;
	g_cfg.tmp_root       = RW_IPA_PROD_TMP_ROOT;
	g_cfg.log_path       = RW_IPA_PROD_LOG_PATH;
	g_cfg.ldid_path      = RW_IPA_PROD_LDID_PATH;
	g_cfg.uicache_path   = RW_IPA_PROD_UICACHE;
	g_cfg.fpdec_path     = RW_IPA_PROD_FPDEC;
	g_cfg.disk_path      = RW_IPA_PROD_DISK_PATH;

#ifdef RW_IPAINST_HOST_TEST
	const char *v;
	if ((v = getenv("RW_IPAINST_APPS_ROOT")) != NULL && v[0] != '\0') g_cfg.apps_root = v;
	if ((v = getenv("RW_IPAINST_USER_APPS_ROOT")) != NULL && v[0] != '\0') g_cfg.user_apps_root = v;
	else g_cfg.user_apps_root = g_cfg.apps_root;
	if ((v = getenv("RW_IPAINST_META_ROOT")) != NULL && v[0] != '\0') g_cfg.meta_root = v;
	if ((v = getenv("RW_IPAINST_TMP_ROOT")) != NULL && v[0] != '\0') g_cfg.tmp_root = v;
	if ((v = getenv("RW_IPAINST_LOG_PATH")) != NULL && v[0] != '\0') g_cfg.log_path = v;
	if ((v = getenv("RW_IPAINST_LDID")) != NULL && v[0] != '\0') g_cfg.ldid_path = v;
	if ((v = getenv("RW_IPAINST_UICACHE")) != NULL && v[0] != '\0') g_cfg.uicache_path = v;
	if ((v = getenv("RW_IPAINST_FPDEC")) != NULL && v[0] != '\0') g_cfg.fpdec_path = v;
	if ((v = getenv("RW_IPAINST_DISK_PATH")) != NULL && v[0] != '\0') g_cfg.disk_path = v;
#endif
}

static void rw_log_line(const char *fmt, ...) {
	if (g_cfg.log_path == NULL || g_cfg.log_path[0] == '\0') return;
	char buf[1024];
	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(buf, sizeof(buf) - 1u, fmt, ap);
	va_end(ap);
	if (n <= 0) return;
	if ((size_t)n >= sizeof(buf) - 1u) n = (int)(sizeof(buf) - 2u);
	buf[n++] = '\n';
	buf[n] = '\0';

	struct stat st;
	int flags = O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW;
	if (lstat(g_cfg.log_path, &st) == 0 && st.st_size > RW_IPAINST_LOG_MAX_BYTES) {
		flags = O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW;
	}
	int fd = open(g_cfg.log_path, flags, 0644);
	if (fd >= 0) {
		(void)rw_write_exact(fd, buf, (size_t)n);
		close(fd);
	}
}

static void rw_emit_progress(int pct, const char *msg) {
	if (pct < 0) pct = 0;
	if (pct > 100) pct = 100;
	printf("PROGRESS %d %s\n", pct, (msg != NULL) ? msg : "");
	fflush(stdout);
}

static void rw_emit_error(const char *code, const char *msg) {
	rw_log_line("[ERR] %s: %s", code ? code : "ERR_UNKNOWN", msg ? msg : "");
	printf("ERROR %s %s\n", code ? code : "ERR_UNKNOWN", msg ? msg : "");
	fflush(stdout);
}

static void rw_elevate_root(void) {
#ifndef RW_IPAINST_HOST_TEST
	if (setgid(0) != 0) {
		rw_log_line("[WARN] setgid(0) failed: %s", strerror(errno));
	}
	if (setuid(0) != 0) {
		rw_log_line("[WARN] setuid(0) failed: %s", strerror(errno));
	}
#endif
}

static void rw_chown_root(const char *path) {
#ifndef RW_IPAINST_HOST_TEST
	(void)lchown(path, 0, 0);
#else
	(void)path;
#endif
}

static void rw_resolve_installd_ugid(uid_t *uid_out, gid_t *gid_out) {
#ifndef RW_IPAINST_HOST_TEST
	struct passwd *pw = getpwnam("_installd");
	if (pw != NULL) {
		*uid_out = pw->pw_uid;
		*gid_out = pw->pw_gid;
		return;
	}
#endif
	*uid_out = (uid_t)33;
	*gid_out = (gid_t)33;
}

static void rw_chown_installd_tree_depth(const char *path, uid_t uid, gid_t gid, int depth) {
#ifdef RW_IPAINST_HOST_TEST
	(void)path;
	(void)uid;
	(void)gid;
	(void)depth;
#else
	if (path == NULL || path[0] == '\0' || depth > 24) return;
	struct stat st;
	if (lstat(path, &st) != 0) return;
	(void)lchown(path, uid, gid);
	if (!S_ISDIR(st.st_mode)) return;
	DIR *d = opendir(path);
	if (d == NULL) return;
	struct dirent *de;
	while ((de = readdir(d)) != NULL) {
		if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
		char child[PATH_MAX];
		int n = snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
		if (n <= 0 || (size_t)n >= sizeof(child)) continue;
		rw_chown_installd_tree_depth(child, uid, gid, depth + 1);
	}
	closedir(d);
#endif
}

static bool rw_str_has_prefix(const char *s, const char *pfx) {
	if (s == NULL || pfx == NULL) return false;
	size_t n = strlen(pfx);
	return strncmp(s, pfx, n) == 0;
}

static bool rw_is_path_inside_root(const char *path, const char *root) {
	if (path == NULL || root == NULL || path[0] != '/' || root[0] != '/') return false;
	size_t rlen = strlen(root);
	while (rlen > 1u && root[rlen - 1u] == '/') rlen--;
	if (strncmp(path, root, rlen) != 0 || path[rlen] != '/') return false;
	if (strstr(path, "/../") != NULL || strstr(path, "/./") != NULL) return false;
	size_t plen = strlen(path);
	if (plen >= 3u && strcmp(path + plen - 3u, "/..") == 0) return false;
	return true;
}

static bool rw_ipa_is_protected_bundle_id(const char *bid) {
	if (bid == NULL || bid[0] == '\0') return false;
	return rw_ipa_ascii_casecmp(bid, "com.redwood.RedwoodIPAInstaller") ||
	       rw_ipa_ascii_casecmp(bid, "org.coolstar.SileoStore") ||
	       rw_ipa_ascii_casecmp(bid, "com.nx789j.switchandroid");
}

static void rw_to_uicache_path(const char *bundle_path, char *out, size_t cap) {
	if (out == NULL || cap == 0u) return;
	out[0] = '\0';
	if (bundle_path == NULL) return;
	if (rw_str_has_prefix(bundle_path, "/private/var/containers/")) {
		(void)snprintf(out, cap, "%s", bundle_path + 8);
	} else {
		(void)snprintf(out, cap, "%s", bundle_path);
	}
}

static int64_t rw_monotonic_ms(void) {
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
		return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
	}
	return 0LL;
}

static void rw_sleep_ms(long ms) {
	if (ms <= 0) return;
	struct timespec req;
	req.tv_sec = ms / 1000L;
	req.tv_nsec = (ms % 1000L) * 1000000L;
	while (nanosleep(&req, &req) != 0 && errno == EINTR) {}
}

/* Safe posix_spawn wrapper with explicit argv[], bounded 30s timeout, zero shell. */
static int rw_spawn_and_wait(const char *exe, char *const argv[], int stdout_fd) {
	if (exe == NULL || exe[0] == '\0' || argv == NULL) return -1;

	posix_spawn_file_actions_t fa;
	if (posix_spawn_file_actions_init(&fa) != 0) return -1;
	int devnull = open("/dev/null", O_RDWR | O_CLOEXEC);
	if (devnull < 0) {
		posix_spawn_file_actions_destroy(&fa);
		return -1;
	}
	if (posix_spawn_file_actions_adddup2(&fa, devnull, STDIN_FILENO) != 0 ||
	    posix_spawn_file_actions_adddup2(&fa, devnull, STDERR_FILENO) != 0 ||
	    posix_spawn_file_actions_adddup2(&fa, (stdout_fd >= 0) ? stdout_fd : devnull, STDOUT_FILENO) != 0) {
		posix_spawn_file_actions_destroy(&fa);
		close(devnull);
		return -1;
	}

#ifndef RW_IPAINST_HOST_TEST
	static char env_path[] = "PATH=/var/jb/usr/bin:/var/jb/bin:/redwood/bin:/usr/bin:/bin";
	static char env_home[] = "HOME=/var/root";
	char *const clean_env[] = { env_path, env_home, NULL };
	char *const *spawn_env = clean_env;
#else
	char *const *spawn_env = environ;
#endif

	pid_t pid = -1;
#ifdef __APPLE__
	posix_spawnattr_t attr;
	if (posix_spawnattr_init(&attr) != 0) {
		posix_spawn_file_actions_destroy(&fa);
		close(devnull);
		return -1;
	}
	if (posix_spawnattr_setflags(&attr, POSIX_SPAWN_CLOEXEC_DEFAULT) != 0) {
		posix_spawnattr_destroy(&attr);
		posix_spawn_file_actions_destroy(&fa);
		close(devnull);
		return -1;
	}
	int sp = posix_spawn(&pid, exe, &fa, &attr, argv, spawn_env);
	posix_spawnattr_destroy(&attr);
#else
	int sp = posix_spawn(&pid, exe, &fa, NULL, argv, spawn_env);
#endif
	posix_spawn_file_actions_destroy(&fa);
	close(devnull);
	if (sp != 0 || pid <= 0) {
		rw_log_line("[SPAWN] posix_spawn(%s) failed: %s", exe, strerror(sp));
		return -1;
	}

	int status = 0;
	int64_t deadline = rw_monotonic_ms() + RW_IPAINST_SPAWN_TIMEOUT_MS;
	long nap_ms = 1L;
	for (;;) {
		pid_t wr = waitpid(pid, &status, WNOHANG);
		if (wr == pid) break;
		if (wr < 0) {
			if (errno == EINTR) continue;
			return -1;
		}
		if (rw_monotonic_ms() >= deadline) {
			(void)kill(pid, SIGKILL);
			(void)waitpid(pid, &status, 0);
			rw_log_line("[SPAWN] %s timed out after 30s", exe);
			return -1;
		}
		rw_sleep_ms(nap_ms);
		nap_ms = (nap_ms < 5L) ? 5L : 20L;
	}

	if (!WIFEXITED(status)) return -1;
	return WEXITSTATUS(status);
}

/* ---- Plist Reading (CoreFoundation on Apple + Pure-C fallback) ---- */

static bool rw_read_file_bounded(const char *path, size_t max_bytes, uint8_t **out_buf, size_t *out_len) {
	*out_buf = NULL;
	*out_len = 0u;
	int fd = open(path, O_RDONLY | O_NOFOLLOW);
	if (fd < 0) return false;
	struct stat st;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
	    (uint64_t)st.st_size > (uint64_t)max_bytes) {
		close(fd);
		return false;
	}
	size_t sz = (size_t)st.st_size;
	uint8_t *buf = (uint8_t *)malloc(sz + 1u);
	if (buf == NULL) {
		close(fd);
		return false;
	}
	if (!rw_pread_exact(fd, buf, sz, 0ULL)) {
		free(buf);
		close(fd);
		return false;
	}
	close(fd);
	buf[sz] = '\0';
	*out_buf = buf;
	*out_len = sz;
	return true;
}

static void rw_read_app_plist_fields_buf(
    const uint8_t *buf,
    size_t len,
    char *bundle_id, size_t bid_cap,
    char *display_name, size_t dname_cap,
    char *version, size_t ver_cap,
    char *build_ver, size_t bld_cap,
    char *exec_name, size_t exe_cap)
{
#ifdef __APPLE__
	CFDataRef data = CFDataCreate(kCFAllocatorDefault, buf, (CFIndex)len);
	if (data != NULL) {
		CFPropertyListRef pl = CFPropertyListCreateWithData(
		    kCFAllocatorDefault, data, kCFPropertyListImmutable, NULL, NULL);
		CFRelease(data);
		if (pl != NULL && CFGetTypeID(pl) == CFDictionaryGetTypeID()) {
			CFDictionaryRef dict = (CFDictionaryRef)pl;
			struct {
				const char *key;
				char *out;
				size_t cap;
			} map[] = {
				{ "CFBundleIdentifier", bundle_id, bid_cap },
				{ "CFBundleDisplayName", display_name, dname_cap },
				{ "CFBundleShortVersionString", version, ver_cap },
				{ "CFBundleVersion", build_ver, bld_cap },
				{ "CFBundleExecutable", exec_name, exe_cap },
			};
			for (size_t i = 0u; i < sizeof(map) / sizeof(map[0]); i++) {
				if (map[i].out == NULL || map[i].cap < 2u) continue;
				CFStringRef k = CFStringCreateWithCString(kCFAllocatorDefault, map[i].key, kCFStringEncodingUTF8);
				if (k != NULL) {
					CFTypeRef v = CFDictionaryGetValue(dict, k);
					CFRelease(k);
					if (v != NULL && CFGetTypeID(v) == CFStringGetTypeID()) {
						(void)CFStringGetCString((CFStringRef)v, map[i].out, (CFIndex)map[i].cap, kCFStringEncodingUTF8);
					}
				}
			}
			if (display_name != NULL && display_name[0] == '\0' && dname_cap >= 2u) {
				CFTypeRef v = CFDictionaryGetValue(dict, CFSTR("CFBundleName"));
				if (v != NULL && CFGetTypeID(v) == CFStringGetTypeID()) {
					(void)CFStringGetCString((CFStringRef)v, display_name, (CFIndex)dname_cap, kCFStringEncodingUTF8);
				}
			}
		}
		if (pl != NULL) CFRelease(pl);
		return;
	}
#endif
	if (bundle_id != NULL) (void)rw_ipa_plist_get_string(buf, len, "CFBundleIdentifier", bundle_id, bid_cap);
	if (display_name != NULL) {
		if (!rw_ipa_plist_get_string(buf, len, "CFBundleDisplayName", display_name, dname_cap) ||
		    display_name[0] == '\0') {
			(void)rw_ipa_plist_get_string(buf, len, "CFBundleName", display_name, dname_cap);
		}
	}
	if (version != NULL) (void)rw_ipa_plist_get_string(buf, len, "CFBundleShortVersionString", version, ver_cap);
	if (build_ver != NULL) (void)rw_ipa_plist_get_string(buf, len, "CFBundleVersion", build_ver, bld_cap);
	if (exec_name != NULL) (void)rw_ipa_plist_get_string(buf, len, "CFBundleExecutable", exec_name, exe_cap);
}

/* ---- Recursive No-Follow Directory Helpers ---- */

static bool rw_rm_rf_depth(const char *path, int depth) {
	if (path == NULL || path[0] == '\0' || depth > 24) return false;
	struct stat st;
	if (lstat(path, &st) != 0) {
		return errno == ENOENT;
	}
	if (!S_ISDIR(st.st_mode)) {
		return unlink(path) == 0 || errno == ENOENT;
	}
	DIR *d = opendir(path);
	if (d == NULL) return false;
	bool ok = true;
	struct dirent *de;
	while ((de = readdir(d)) != NULL) {
		if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
		char child[PATH_MAX];
		int n = snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
		if (n <= 0 || (size_t)n >= sizeof(child)) {
			ok = false;
			continue;
		}
		if (!rw_rm_rf_depth(child, depth + 1)) ok = false;
	}
	closedir(d);
	if (rmdir(path) != 0 && errno != ENOENT) ok = false;
	return ok;
}

static bool rw_rm_rf(const char *path) {
	return rw_rm_rf_depth(path, 0);
}

static bool rw_mkdir_p(const char *dir) {
	if (dir == NULL || dir[0] == '\0') return false;
	char buf[PATH_MAX];
	int n = snprintf(buf, sizeof(buf), "%s", dir);
	if (n <= 0 || (size_t)n >= sizeof(buf)) return false;

	for (size_t i = 1u; buf[i] != '\0'; i++) {
		if (buf[i] == '/') {
			buf[i] = '\0';
			if (mkdir(buf, 0755) != 0 && errno != EEXIST) return false;
			buf[i] = '/';
		}
	}
	if (mkdir(buf, 0755) != 0 && errno != EEXIST) return false;
	struct stat st;
	return lstat(buf, &st) == 0 && S_ISDIR(st.st_mode);
}

static bool rw_copy_tree_nofollow_depth(const char *src, const char *dst, int depth) {
	if (depth > 24) return false;
	struct stat st;
	if (lstat(src, &st) != 0) return false;

	if (S_ISDIR(st.st_mode)) {
		if (mkdir(dst, 0755) != 0 && errno != EEXIST) return false;
		rw_chown_root(dst);
		DIR *d = opendir(src);
		if (d == NULL) return false;
		bool ok = true;
		struct dirent *de;
		while ((de = readdir(d)) != NULL) {
			if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
			char sc[PATH_MAX], dc[PATH_MAX];
			int sn = snprintf(sc, sizeof(sc), "%s/%s", src, de->d_name);
			int dn = snprintf(dc, sizeof(dc), "%s/%s", dst, de->d_name);
			if (sn <= 0 || (size_t)sn >= sizeof(sc) || dn <= 0 || (size_t)dn >= sizeof(dc)) {
				ok = false;
				break;
			}
			if (!rw_copy_tree_nofollow_depth(sc, dc, depth + 1)) {
				ok = false;
				break;
			}
		}
		closedir(d);
		return ok;
	}
	if (S_ISLNK(st.st_mode)) {
		char target[RW_IPA_MAX_SYMLINK_BYTES];
		ssize_t tl = readlink(src, target, sizeof(target) - 1u);
		if (tl <= 0 || (size_t)tl >= sizeof(target)) return false;
		target[tl] = '\0';
		(void)unlink(dst);
		if (symlink(target, dst) != 0) return false;
		rw_chown_root(dst);
		return true;
	}
	if (S_ISREG(st.st_mode)) {
		int sfd = open(src, O_RDONLY | O_NOFOLLOW);
		if (sfd < 0) return false;
		int dfd = open(dst, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, st.st_mode & 0777);
		if (dfd < 0) {
			close(sfd);
			return false;
		}
		uint8_t *buf = (uint8_t *)malloc(RW_IPA_IO_CHUNK_SIZE);
		if (buf == NULL) {
			close(sfd);
			close(dfd);
			return false;
		}
		bool ok = true;
		for (;;) {
			ssize_t r = read(sfd, buf, RW_IPA_IO_CHUNK_SIZE);
			if (r < 0) {
				if (errno == EINTR) continue;
				ok = false;
				break;
			}
			if (r == 0) break;
			if (!rw_write_exact(dfd, buf, (size_t)r)) {
				ok = false;
				break;
			}
		}
		free(buf);
		(void)fchmod(dfd, (st.st_mode & 0111) ? 0755 : 0644);
		close(sfd);
		if (close(dfd) != 0) ok = false;
		if (ok) rw_chown_root(dst);
		return ok;
	}
	return false;
}

static bool rw_disk_file_macho_is_encrypted(const char *path) {
	int fd = open(path, O_RDONLY | O_NOFOLLOW);
	if (fd < 0) return false;
	struct stat st;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 28) {
		close(fd);
		return false;
	}
	uint64_t fsz = (uint64_t)st.st_size;
	const size_t k_probe = 65536u;
	uint8_t *buf = (uint8_t *)malloc(k_probe);
	if (buf == NULL) {
		close(fd);
		return false;
	}
	size_t want = (fsz < (uint64_t)k_probe) ? (size_t)fsz : k_probe;
	if (!rw_pread_exact(fd, buf, want, 0ULL)) {
		free(buf);
		close(fd);
		return false;
	}

	rw_macho_info_t info;
	memset(&info, 0, sizeof(info));
	uint32_t mle = rw_rd_le32(buf);
	uint32_t mbe = rw_rd_be32(buf);
	if (mle == 0xFEEDFACFu || mle == 0xFEEDFACEu) {
		rw_macho_inspect_slice_buf(buf, want, &info);
	} else if ((mbe == 0xCAFEBABEu || mbe == 0xCAFEBABFu) && want >= 8u) {
		uint32_t nfat = rw_rd_be32(buf + 4u);
		bool is64 = (mbe == 0xCAFEBABFu);
		size_t stride = is64 ? 32u : 20u;
		if (nfat >= 1u && nfat <= 32u && 8u + (size_t)nfat * stride <= want) {
			uint8_t *sbuf = (uint8_t *)malloc(k_probe);
			if (sbuf != NULL) {
				for (uint32_t i = 0u; i < nfat; i++) {
					const uint8_t *arch = buf + 8u + (size_t)i * stride;
					uint32_t cputype = rw_rd_be32(arch);
					if (cputype != 0x0100000Cu) continue;
					uint64_t soff = is64 ? rw_rd_be64(arch + 8u) : (uint64_t)rw_rd_be32(arch + 8u);
					uint64_t ssize = is64 ? rw_rd_be64(arch + 16u) : (uint64_t)rw_rd_be32(arch + 12u);
					if (soff > fsz || ssize < 28ULL || ssize > fsz - soff) continue;
					size_t swant = (ssize < (uint64_t)k_probe) ? (size_t)ssize : k_probe;
					if (rw_pread_exact(fd, sbuf, swant, soff)) {
						rw_macho_inspect_slice_buf(sbuf, swant, &info);
					}
				}
				free(sbuf);
			}
		}
	}

	free(buf);
	close(fd);
	return info.is_encrypted;
}

typedef struct {
	char **items;
	size_t count;
	size_t cap;
	bool   has_encrypted;
} rw_macho_walk_t;

static void rw_macho_walk_free(rw_macho_walk_t *w) {
	if (w == NULL) return;
	for (size_t i = 0u; i < w->count; i++) free(w->items[i]);
	free(w->items);
	w->items = NULL;
	w->count = 0u;
	w->cap = 0u;
}

static bool rw_collect_macho_and_normalize_depth(
    const char *dir_path,
    int depth,
    rw_macho_walk_t *walk)
{
	if (depth > 16) return false;
	struct stat dst;
	if (lstat(dir_path, &dst) != 0 || !S_ISDIR(dst.st_mode)) return false;
	(void)chmod(dir_path, 0755);
	rw_chown_root(dir_path);

	DIR *d = opendir(dir_path);
	if (d == NULL) return false;
	bool ok = true;
	struct dirent *de;
	while ((de = readdir(d)) != NULL) {
		if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
		char child[PATH_MAX];
		int n = snprintf(child, sizeof(child), "%s/%s", dir_path, de->d_name);
		if (n <= 0 || (size_t)n >= sizeof(child)) {
			ok = false;
			break;
		}
		struct stat cst;
		if (lstat(child, &cst) != 0) {
			ok = false;
			break;
		}
		if (S_ISLNK(cst.st_mode)) {
			rw_chown_root(child);
			continue;
		}
		if (S_ISDIR(cst.st_mode)) {
			if (!rw_collect_macho_and_normalize_depth(child, depth + 1, walk)) {
				ok = false;
				break;
			}
		} else if (S_ISREG(cst.st_mode)) {
			bool is_macho = rw_macho_is_file(child);
			if (is_macho) {
				if (rw_disk_file_macho_is_encrypted(child)) {
					walk->has_encrypted = true;
				}
				if (walk->count >= walk->cap) {
					size_t ncap = (walk->cap == 0u) ? 16u : (walk->cap * 2u);
					if (ncap > 16384u) { ok = false; break; }
					char **ni = (char **)realloc(walk->items, ncap * sizeof(char *));
					if (ni == NULL) { ok = false; break; }
					walk->items = ni;
					walk->cap = ncap;
				}
				walk->items[walk->count] = strdup(child);
				if (walk->items[walk->count] == NULL) { ok = false; break; }
				walk->count++;
				(void)chmod(child, 0755);
			} else {
				(void)chmod(child, (cst.st_mode & 0111) ? 0755 : 0644);
			}
			rw_chown_root(child);
		}
	}
	closedir(d);
	return ok;
}

static bool rw_bundle_dir_size_depth(const char *dir_path, int depth, uint64_t *bytes_out) {
	if (depth > 20) return true;
	DIR *d = opendir(dir_path);
	if (d == NULL) return false;
	struct dirent *de;
	while ((de = readdir(d)) != NULL) {
		if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
		char child[PATH_MAX];
		int n = snprintf(child, sizeof(child), "%s/%s", dir_path, de->d_name);
		if (n <= 0 || (size_t)n >= sizeof(child)) continue;
		struct stat cst;
		if (lstat(child, &cst) != 0) continue;
		if (S_ISDIR(cst.st_mode)) {
			(void)rw_bundle_dir_size_depth(child, depth + 1, bytes_out);
		} else if (S_ISREG(cst.st_mode)) {
			uint64_t sz = (uint64_t)cst.st_size;
			if (*bytes_out <= UINT64_MAX - sz) *bytes_out += sz;
		}
	}
	closedir(d);
	return true;
}

static bool rw_is_valid_ident_arg(const char *s) {
	if (s == NULL || s[0] == '\0' || s[0] == '-') return false;
	for (size_t i = 0u; s[i] != '\0'; i++) {
		unsigned char c = (unsigned char)s[i];
		if (c < 0x20u || c >= 0x7Fu || c == '/' || c == '\\') return false;
	}
	return true;
}

static bool rw_resign_single_macho(
    const char *bin_path,
    const char *forced_ident,
    const char *ent_tmp_path)
{
	(void)unlink(ent_tmp_path);
	int ent_fd = open(ent_tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
	if (ent_fd < 0) return false;

	char *e_argv[] = { (char *)g_cfg.ldid_path, (char *)"-e", (char *)bin_path, NULL };
	int e_rc = rw_spawn_and_wait(g_cfg.ldid_path, e_argv, ent_fd);
	close(ent_fd);

	if (e_rc < 0) {
		(void)unlink(ent_tmp_path);
		return false;
	}

	bool has_ent = false;
	if (e_rc == 0) {
		uint8_t *ebuf = NULL;
		size_t elen = 0u;
		if (rw_read_file_bounded(ent_tmp_path, 262144u, &ebuf, &elen) && ebuf != NULL && elen > 0u) {
			if (strstr((const char *)ebuf, "<plist") != NULL ||
			    strstr((const char *)ebuf, "<dict") != NULL) {
				has_ent = true;
			}
			free(ebuf);
		}
	}

	char i_flag[300];
	bool use_ident = (forced_ident != NULL && rw_is_valid_ident_arg(forced_ident));
	if (use_ident) {
		int in = snprintf(i_flag, sizeof(i_flag), "-I%s", forced_ident);
		if (in <= 0 || (size_t)in >= sizeof(i_flag)) use_ident = false;
	}

	char s_flag[PATH_MAX + 4];
	if (has_ent) {
		int sn = snprintf(s_flag, sizeof(s_flag), "-S%s", ent_tmp_path);
		if (sn <= 0 || (size_t)sn >= sizeof(s_flag)) {
			(void)unlink(ent_tmp_path);
			return false;
		}
	} else {
		snprintf(s_flag, sizeof(s_flag), "-S");
	}

	int s_rc = -1;
	if (use_ident) {
		char *s_argv[] = { (char *)g_cfg.ldid_path, i_flag, s_flag, (char *)bin_path, NULL };
		s_rc = rw_spawn_and_wait(g_cfg.ldid_path, s_argv, -1);
	} else {
		char *s_argv[] = { (char *)g_cfg.ldid_path, s_flag, (char *)bin_path, NULL };
		s_rc = rw_spawn_and_wait(g_cfg.ldid_path, s_argv, -1);
	}

	(void)unlink(ent_tmp_path);
	if (s_rc != 0) {
		rw_log_line("[LDID] resign failed rc=%d for %s", s_rc, bin_path);
		return false;
	}
	return true;
}

static bool rw_resign_bundle(
    const char *bundle_path,
    const char *main_exec_rel,
    const char *main_bundle_id,
    const char *ent_tmp_path,
    int pct_start,
    int pct_end)
{
	if (access(g_cfg.ldid_path, X_OK) != 0) {
		rw_emit_error("ERR_LDID_FAILED", "未找到 /var/jb/usr/bin/ldid，请先确认越狱环境完整");
		return false;
	}

	rw_macho_walk_t walk;
	memset(&walk, 0, sizeof(walk));
	if (!rw_collect_macho_and_normalize_depth(bundle_path, 0, &walk)) {
		rw_macho_walk_free(&walk);
		rw_emit_error("ERR_LDID_FAILED", "遍历应用二进制文件失败");
		return false;
	}

	char main_exec_full[PATH_MAX];
	main_exec_full[0] = '\0';
	if (main_exec_rel != NULL && main_exec_rel[0] != '\0') {
		(void)snprintf(main_exec_full, sizeof(main_exec_full), "%s/%s", bundle_path, main_exec_rel);
	}

	bool all_ok = true;
	for (size_t i = 0u; i < walk.count; i++) {
		const char *bin = walk.items[i];
		const char *ident = NULL;
		if (main_exec_full[0] != '\0' && strcmp(bin, main_exec_full) == 0 &&
		    main_bundle_id != NULL && main_bundle_id[0] != '\0') {
			ident = main_bundle_id;
		}
		if (!rw_resign_single_macho(bin, ident, ent_tmp_path)) {
			all_ok = false;
			break;
		}
		(void)chmod(bin, 0755);
		rw_chown_root(bin);
		if (walk.count > 0u) {
			int pct = pct_start + (int)(((i + 1u) * (size_t)(pct_end - pct_start)) / walk.count);
			rw_emit_progress(pct, "正在自签可执行组件...");
		}
	}

	rw_macho_walk_free(&walk);
	if (!all_ok) {
		rw_emit_error("ERR_LDID_FAILED", "ldid 签名应用二进制失败");
		return false;
	}
	return true;
}

static bool rw_write_metadata_json(
    const char *app_dir_name,
    const char *display_name,
    const char *bundle_id,
    const char *version,
    const char *build_ver,
    uint64_t unpacked_size,
    const char *source_name,
    const char *install_scope,
    const char *container_path,
    const char *bundle_path)
{
	if (!rw_mkdir_p(g_cfg.meta_root)) return false;

	char j_app[512], j_name[512], j_bid[512], j_ver[256], j_bld[256], j_src[512];
	char j_scope[64], j_cont[PATH_MAX * 2], j_bpath[PATH_MAX * 2];
	if (!rw_ipa_json_escape(app_dir_name, j_app, sizeof(j_app)) ||
	    !rw_ipa_json_escape(display_name, j_name, sizeof(j_name)) ||
	    !rw_ipa_json_escape(bundle_id, j_bid, sizeof(j_bid)) ||
	    !rw_ipa_json_escape(version, j_ver, sizeof(j_ver)) ||
	    !rw_ipa_json_escape(build_ver, j_bld, sizeof(j_bld)) ||
	    !rw_ipa_json_escape(source_name, j_src, sizeof(j_src)) ||
	    !rw_ipa_json_escape(install_scope ? install_scope : "user", j_scope, sizeof(j_scope)) ||
	    !rw_ipa_json_escape(container_path ? container_path : "", j_cont, sizeof(j_cont)) ||
	    !rw_ipa_json_escape(bundle_path ? bundle_path : "", j_bpath, sizeof(j_bpath))) {
		return false;
	}

	char json_buf[8192];
	int jlen = snprintf(json_buf, sizeof(json_buf),
	    "{\n"
	    "  \"app_dir\": \"%s\",\n"
	    "  \"display_name\": \"%s\",\n"
	    "  \"bundle_id\": \"%s\",\n"
	    "  \"version\": \"%s\",\n"
	    "  \"build\": \"%s\",\n"
	    "  \"unpacked_size\": %llu,\n"
	    "  \"installed_at\": %llu,\n"
	    "  \"source_name\": \"%s\",\n"
	    "  \"install_scope\": \"%s\",\n"
	    "  \"container_path\": \"%s\",\n"
	    "  \"bundle_path\": \"%s\",\n"
	    "  \"managed\": true\n"
	    "}\n",
	    j_app, j_name, j_bid, j_ver, j_bld,
	    (unsigned long long)unpacked_size,
	    (unsigned long long)time(NULL),
	    j_src,
	    j_scope,
	    j_cont,
	    j_bpath);
	if (jlen <= 0 || (size_t)jlen >= sizeof(json_buf)) return false;

	char tmp_path[PATH_MAX], final_path[PATH_MAX];
	int tn = snprintf(tmp_path, sizeof(tmp_path), "%s/.%s.tmp.%ld",
	    g_cfg.meta_root, app_dir_name, (long)getpid());
	int fn = snprintf(final_path, sizeof(final_path), "%s/%s.json",
	    g_cfg.meta_root, app_dir_name);
	if (tn <= 0 || (size_t)tn >= sizeof(tmp_path) ||
	    fn <= 0 || (size_t)fn >= sizeof(final_path)) {
		return false;
	}

	(void)unlink(tmp_path);
	int fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0644);
	if (fd < 0) return false;
	bool ok = rw_write_exact(fd, json_buf, (size_t)jlen);
	if (close(fd) != 0) ok = false;
	if (!ok || rename(tmp_path, final_path) != 0) {
		(void)unlink(tmp_path);
		return false;
	}
	rw_chown_root(final_path);
	return true;
}

static bool rw_meta_extract_str(const char *json_buf, const char *key, char *out, size_t cap) {
	if (out == NULL || cap < 2u) return false;
	out[0] = '\0';
	if (json_buf == NULL || key == NULL) return false;
	char pat[128];
	int pn = snprintf(pat, sizeof(pat), "\"%s\"", key);
	if (pn <= 0 || (size_t)pn >= sizeof(pat)) return false;
	const char *p = strstr(json_buf, pat);
	if (p == NULL) return false;
	p += (size_t)pn;
	while (*p == ' ' || *p == '\t' || *p == ':') p++;
	if (*p != '"') return false;
	p++;
	size_t o = 0u;
	while (*p != '\0' && *p != '"' && o + 1u < cap) {
		if (*p == '\\' && p[1] != '\0') {
			p++;
			if (*p == 'n') out[o++] = '\n';
			else if (*p == 't') out[o++] = '\t';
			else out[o++] = *p;
			p++;
		} else {
			out[o++] = *p++;
		}
	}
	out[o] = '\0';
	return o > 0u;
}

typedef struct {
	char app_dir[256];
	char bundle_id[256];
	char install_scope[32];
	char container_path[PATH_MAX];
	char bundle_path[PATH_MAX];
	char meta_path[PATH_MAX];
} rw_managed_meta_t;

static bool rw_load_managed_meta_file(const char *meta_path, rw_managed_meta_t *out) {
	memset(out, 0, sizeof(*out));
	uint8_t *mbuf = NULL;
	size_t mlen = 0u;
	if (!rw_read_file_bounded(meta_path, 32768u, &mbuf, &mlen) || mbuf == NULL) return false;
	const char *s = (const char *)mbuf;
	(void)rw_meta_extract_str(s, "app_dir", out->app_dir, sizeof(out->app_dir));
	(void)rw_meta_extract_str(s, "bundle_id", out->bundle_id, sizeof(out->bundle_id));
	(void)rw_meta_extract_str(s, "install_scope", out->install_scope, sizeof(out->install_scope));
	(void)rw_meta_extract_str(s, "container_path", out->container_path, sizeof(out->container_path));
	(void)rw_meta_extract_str(s, "bundle_path", out->bundle_path, sizeof(out->bundle_path));
	(void)snprintf(out->meta_path, sizeof(out->meta_path), "%s", meta_path);
	free(mbuf);
	return true;
}

static bool rw_find_managed_meta_by_app_or_bid(
    const char *app_dir_name,
    const char *bundle_id,
    rw_managed_meta_t *out)
{
	if (app_dir_name != NULL && app_dir_name[0] != '\0') {
		char meta_path[PATH_MAX];
		int mn = snprintf(meta_path, sizeof(meta_path), "%s/%s.json", g_cfg.meta_root, app_dir_name);
		if (mn > 0 && (size_t)mn < sizeof(meta_path) && rw_load_managed_meta_file(meta_path, out)) {
			return true;
		}
	}
	if (bundle_id == NULL || bundle_id[0] == '\0') return false;
	DIR *d = opendir(g_cfg.meta_root);
	if (d == NULL) return false;
	bool found = false;
	struct dirent *de;
	while ((de = readdir(d)) != NULL) {
		size_t nl = strlen(de->d_name);
		if (nl < 6u || strcmp(de->d_name + nl - 5u, ".json") != 0) continue;
		char meta_path[PATH_MAX];
		int mn = snprintf(meta_path, sizeof(meta_path), "%s/%s", g_cfg.meta_root, de->d_name);
		if (mn <= 0 || (size_t)mn >= sizeof(meta_path)) continue;
		rw_managed_meta_t cand;
		if (rw_load_managed_meta_file(meta_path, &cand) &&
		    cand.bundle_id[0] != '\0' &&
		    strcmp(cand.bundle_id, bundle_id) == 0) {
			*out = cand;
			found = true;
			break;
		}
	}
	closedir(d);
	return found;
}

static bool rw_acquire_user_bundle_container(const char *bundle_id, char *out_dir, size_t out_cap) {
	if (bundle_id == NULL || bundle_id[0] == '\0' || out_dir == NULL || out_cap < 8u) return false;
	out_dir[0] = '\0';

#ifdef RW_IPAINST_HOST_TEST
	char safe_bid[256];
	size_t o = 0u;
	for (size_t i = 0u; bundle_id[i] != '\0' && o + 1u < sizeof(safe_bid); i++) {
		unsigned char c = (unsigned char)bundle_id[i];
		if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		    (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_') {
			safe_bid[o++] = (char)c;
		} else {
			safe_bid[o++] = '_';
		}
	}
	safe_bid[o] = '\0';
	if (o == 0u || strcmp(safe_bid, ".") == 0 || strcmp(safe_bid, "..") == 0) return false;
	int n = snprintf(out_dir, out_cap, "%s/%s", g_cfg.user_apps_root, safe_bid);
	if (n <= 0 || (size_t)n >= out_cap) return false;
	return rw_mkdir_p(out_dir);
#elif defined(__APPLE__)
	typedef char *(*rw_container_create_fn_t)(uint64_t, const char *, bool, bool, bool *, uint64_t *);
	void *sym = dlsym(RTLD_DEFAULT, "container_create_or_lookup_path_for_current_user");
	if (sym == NULL) {
		rw_log_line("[MCM] dlsym container_create_or_lookup_path_for_current_user missing");
		return false;
	}
	rw_container_create_fn_t fn = (rw_container_create_fn_t)sym;
	bool existed = false;
	uint64_t cerr = 0ULL;
	char *path = fn(1ULL, bundle_id, true, false, &existed, &cerr);
	if (path == NULL) {
		rw_log_line("[MCM] create container failed for %s err=%llu", bundle_id, (unsigned long long)cerr);
		return false;
	}
	bool valid = rw_str_has_prefix(path, "/private/var/containers/Bundle/Application/") ||
	             rw_str_has_prefix(path, "/var/containers/Bundle/Application/");
	if (!valid) {
		rw_log_line("[MCM] unexpected container path: %s", path);
		free(path);
		return false;
	}
	if (rw_str_has_prefix(path, "/var/containers/")) {
		int n = snprintf(out_dir, out_cap, "/private%s", path);
		free(path);
		return n > 0 && (size_t)n < out_cap;
	}
	int n = snprintf(out_dir, out_cap, "%s", path);
	free(path);
	return n > 0 && (size_t)n < out_cap;
#else
	(void)bundle_id;
	(void)out_dir;
	(void)out_cap;
	return false;
#endif
}

static bool rw_ix_uninstall_user_app(
    const char *bundle_id,
    const char *container_dir,
    const char *uicache_path)
{
#ifdef RW_IPAINST_HOST_TEST
	(void)bundle_id;
	if (access(g_cfg.uicache_path, X_OK) == 0 && uicache_path != NULL && uicache_path[0] != '\0') {
		char *ui_argv[] = { (char *)g_cfg.uicache_path, (char *)"-u", (char *)uicache_path, NULL };
		(void)rw_spawn_and_wait(g_cfg.uicache_path, ui_argv, -1);
	}
	if (container_dir != NULL && container_dir[0] != '\0') {
		return rw_rm_rf(container_dir);
	}
	return true;
#elif defined(__APPLE__)
	(void)uicache_path;
	bool ok = false;
	if (bundle_id != NULL && bundle_id[0] != '\0') {
		void *h = dlopen("/System/Library/PrivateFrameworks/InstallCoordination.framework/InstallCoordination", RTLD_LAZY);
		if (h == NULL) {
			rw_log_line("[IX] dlopen InstallCoordination failed: %s", dlerror() ? dlerror() : "unknown");
		} else {
			Class cls = objc_getClass("IXAppInstallCoordinator");
			if (cls != Nil) {
				CFStringRef cf_bid = CFStringCreateWithCString(kCFAllocatorDefault, bundle_id, kCFStringEncodingUTF8);
				if (cf_bid != NULL) {
					SEL s_wait = sel_registerName("uninstallAppWithBundleID:requestUserConfirmation:waitForDeletion:error:");
					SEL s_simple = sel_registerName("uninstallAppWithBundleID:error:");
					Class meta = object_getClass((id)cls);
					CFErrorRef cf_err = NULL;
					if (class_respondsToSelector(meta, s_wait)) {
						ok = ((BOOL (*)(Class, SEL, CFStringRef, BOOL, BOOL, CFErrorRef *))objc_msgSend)(
						    cls, s_wait, cf_bid, NO, YES, &cf_err);
					} else if (class_respondsToSelector(meta, s_simple)) {
						ok = ((BOOL (*)(Class, SEL, CFStringRef, CFErrorRef *))objc_msgSend)(
						    cls, s_simple, cf_bid, &cf_err);
					}
					if (!ok && cf_err != NULL) {
						CFStringRef desc = CFErrorCopyDescription(cf_err);
						if (desc != NULL) {
							char ebuf[512];
							if (CFStringGetCString(desc, ebuf, (CFIndex)sizeof(ebuf), kCFStringEncodingUTF8)) {
								rw_log_line("[IX] uninstall %s failed: %s", bundle_id, ebuf);
							}
							CFRelease(desc);
						}
					}
					CFRelease(cf_bid);
				}
			}
		}
	}
	if (container_dir != NULL && container_dir[0] != '\0') {
		struct stat st;
		if (lstat(container_dir, &st) == 0) {
			(void)rw_rm_rf(container_dir);
		}
		if (lstat(container_dir, &st) != 0 && errno == ENOENT) {
			ok = true;
		}
	}
	return ok;
#else
	(void)bundle_id;
	(void)container_dir;
	(void)uicache_path;
	return false;
#endif
}

static void rw_migrate_legacy_apps(const char *app_dir_name, const char *bundle_id) {
	DIR *d = opendir(g_cfg.apps_root);
	if (d == NULL) return;
	struct dirent *de;
	while ((de = readdir(d)) != NULL) {
		if (!rw_ipa_is_safe_app_name(de->d_name)) continue;
		if (rw_ipa_is_protected_app_name(de->d_name)) continue;
		char full_app[PATH_MAX];
		int an = snprintf(full_app, sizeof(full_app), "%s/%s", g_cfg.apps_root, de->d_name);
		if (an <= 0 || (size_t)an >= sizeof(full_app)) continue;
		struct stat st;
		if (lstat(full_app, &st) != 0 || !S_ISDIR(st.st_mode)) continue;

		bool match = (app_dir_name != NULL && strcmp(de->d_name, app_dir_name) == 0);
		if (!match && bundle_id != NULL && bundle_id[0] != '\0') {
			char plist_path[PATH_MAX], leg_bid[256];
			leg_bid[0] = '\0';
			snprintf(plist_path, sizeof(plist_path), "%s/Info.plist", full_app);
			uint8_t *pbuf = NULL;
			size_t plen = 0u;
			if (rw_read_file_bounded(plist_path, RW_IPA_MAX_PLIST_BYTES, &pbuf, &plen)) {
				rw_read_app_plist_fields_buf(pbuf, plen, leg_bid, sizeof(leg_bid), NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u);
				free(pbuf);
			}
			if (leg_bid[0] != '\0' && strcmp(leg_bid, bundle_id) == 0 && !rw_ipa_is_protected_bundle_id(leg_bid)) {
				match = true;
			}
		}
		if (match) {
			if (access(g_cfg.uicache_path, X_OK) == 0) {
				char *ui_argv[] = { (char *)g_cfg.uicache_path, (char *)"-u", full_app, NULL };
				(void)rw_spawn_and_wait(g_cfg.uicache_path, ui_argv, -1);
			}
			(void)rw_rm_rf(full_app);
			rw_log_line("[MIGRATE] removed legacy app %s", full_app);
		}
	}
	closedir(d);
}

/* ---- Subcommand: inspect ---- */

static int cmd_inspect(int argc, char **argv) {
	if (argc < 3) {
		rw_emit_error("ERR_ARG", "缺少 IPA 文件路径");
		return 2;
	}
	const char *ipa_path = argv[2];
	const char *icon_out = NULL;
	for (int i = 3; i < argc; i++) {
		if (strcmp(argv[i], "--extract-icon") == 0 && i + 1 < argc) {
			icon_out = argv[++i];
		}
	}

	rw_ipa_inspect_t info;
	uint64_t disk_free = 0ULL, disk_total = 0ULL;
	rw_ipa_err_t err = rw_ipa_inspect_archive(
	    ipa_path, g_cfg.disk_path, icon_out, &info, &disk_free, &disk_total);

	if (err == RW_IPA_ERR_IO) {
		rw_emit_error("ERR_OPEN_IPA", "无法读取 IPA 文件");
		return 1;
	}
	if (err == RW_IPA_ERR_NO_APP) {
		rw_emit_error("ERR_BAD_IPA", "压缩包内未找到有效的 Payload/*.app/Info.plist");
		return 1;
	}
	if (err == RW_IPA_ERR_PATH) {
		rw_emit_error("ERR_BAD_IPA", "IPA 包内包含非法危险路径");
		return 1;
	}
	if (err != RW_IPA_OK) {
		rw_emit_error("ERR_BAD_IPA", "IPA 文件损坏或格式不受支持");
		return 1;
	}

	/* Refine plist strings via CoreFoundation on Apple (handles XML entities/edge cases) */
#ifdef __APPLE__
	rw_ipa_zip_t z;
	if (rw_ipa_zip_open(ipa_path, &z) == RW_IPA_OK) {
		char plist_entry[1024];
		snprintf(plist_entry, sizeof(plist_entry), "Payload/%s/Info.plist", info.app_dir_name);
		const rw_zip_entry_t *pe = rw_ipa_zip_find(&z, plist_entry);
		if (pe != NULL) {
			uint8_t *pb = NULL;
			size_t pl = 0u;
			if (rw_ipa_zip_read_entry_alloc(&z, pe, RW_IPA_MAX_PLIST_BYTES, &pb, &pl) == RW_IPA_OK && pb != NULL) {
				rw_read_app_plist_fields_buf(pb, pl,
				    info.bundle_id, sizeof(info.bundle_id),
				    info.display_name, sizeof(info.display_name),
				    info.version, sizeof(info.version),
				    info.build_version, sizeof(info.build_version),
				    NULL, 0u);
				free(pb);
			}
		}
		rw_ipa_zip_close(&z);
	}
#endif

	char target_app[PATH_MAX];
	snprintf(target_app, sizeof(target_app), "%s/%s", g_cfg.apps_root, info.app_dir_name);
	struct stat tst;
	bool exists_installed = (lstat(target_app, &tst) == 0 && S_ISDIR(tst.st_mode));
	if (!exists_installed) {
		rw_managed_meta_t mm;
		if (rw_find_managed_meta_by_app_or_bid(info.app_dir_name, info.bundle_id, &mm) &&
		    mm.bundle_path[0] != '\0' &&
		    lstat(mm.bundle_path, &tst) == 0 && S_ISDIR(tst.st_mode)) {
			exists_installed = true;
		}
	}
	bool is_protected = rw_ipa_is_protected_app_name(info.app_dir_name) ||
	                    rw_ipa_is_protected_bundle_id(info.bundle_id);
	bool has_space = rw_ipa_check_disk_space(g_cfg.disk_path, info.unpacked_size, &disk_free, &disk_total);

	bool icon_ok = false;
	if (icon_out != NULL && icon_out[0] != '\0') {
		struct stat ist;
		if (lstat(icon_out, &ist) == 0 && S_ISREG(ist.st_mode) && ist.st_size > 0) {
			icon_ok = true;
		}
	}

	char j_app[512], j_name[512], j_bid[512], j_ver[256], j_bld[256], j_minos[128];
	(void)rw_ipa_json_escape(info.app_dir_name, j_app, sizeof(j_app));
	(void)rw_ipa_json_escape(info.display_name, j_name, sizeof(j_name));
	(void)rw_ipa_json_escape(info.bundle_id, j_bid, sizeof(j_bid));
	(void)rw_ipa_json_escape(info.version, j_ver, sizeof(j_ver));
	(void)rw_ipa_json_escape(info.build_version, j_bld, sizeof(j_bld));
	(void)rw_ipa_json_escape(info.min_os_version, j_minos, sizeof(j_minos));

	printf("RESULT {\"ok\":true,\"app_dir\":\"%s\",\"display_name\":\"%s\","
	       "\"bundle_id\":\"%s\",\"version\":\"%s\",\"build\":\"%s\",\"min_os\":\"%s\","
	       "\"zip_size\":%llu,\"unpacked_size\":%llu,\"required_bytes\":%llu,"
	       "\"disk_free\":%llu,\"disk_total\":%llu,\"has_space\":%s,"
	       "\"file_count\":%u,\"valid_macho\":%s,\"is_fat\":%s,"
	       "\"has_arm64\":%s,\"has_arm64e\":%s,\"is_encrypted\":%s,"
	       "\"exists_installed\":%s,\"is_protected\":%s,\"icon_extracted\":%s}\n",
	       j_app, j_name, j_bid, j_ver, j_bld, j_minos,
	       (unsigned long long)info.zip_file_size,
	       (unsigned long long)info.unpacked_size,
	       (unsigned long long)info.required_disk_bytes,
	       (unsigned long long)disk_free,
	       (unsigned long long)disk_total,
	       has_space ? "true" : "false",
	       info.file_count,
	       info.macho.valid_macho ? "true" : "false",
	       info.macho.is_fat ? "true" : "false",
	       info.macho.has_arm64 ? "true" : "false",
	       info.macho.has_arm64e ? "true" : "false",
	       info.macho.is_encrypted ? "true" : "false",
	       exists_installed ? "true" : "false",
	       is_protected ? "true" : "false",
	       icon_ok ? "true" : "false");
	fflush(stdout);
	return 0;
}

/* ---- Subcommand: install ---- */

typedef struct {
	int last_pct;
} rw_install_prog_ctx_t;

static void rw_install_extract_cb(
    uint64_t done_entries,
    uint64_t total_entries,
    uint64_t done_bytes,
    uint64_t total_bytes,
    void *vctx)
{
	rw_install_prog_ctx_t *pc = (rw_install_prog_ctx_t *)vctx;
	int pct = 10;
	if (total_bytes > 0ULL) {
		pct = 10 + (int)((done_bytes * 45ULL) / total_bytes);
	} else if (total_entries > 0ULL) {
		pct = 10 + (int)((done_entries * 45ULL) / total_entries);
	}
	if (pct > 55) pct = 55;
	if (pct > pc->last_pct) {
		pc->last_pct = pct;
		rw_emit_progress(pct, "正在解压应用包...");
	}
}

static int cmd_install(int argc, char **argv) {
	if (argc < 3) {
		rw_emit_error("ERR_ARG", "缺少 IPA 文件路径");
		return 2;
	}
	const char *ipa_path = argv[2];
	bool try_fpdec = false;
	bool delete_source = false;
	for (int i = 3; i < argc; i++) {
		if (strcmp(argv[i], "--try-fpdec") == 0) try_fpdec = true;
		else if (strcmp(argv[i], "--delete-source") == 0) delete_source = true;
	}

	rw_elevate_root();
	rw_emit_progress(5, "正在校验 IPA 文件与磁盘空间...");

	rw_ipa_inspect_t info;
	uint64_t disk_free = 0ULL, disk_total = 0ULL;
	rw_ipa_err_t ierr = rw_ipa_inspect_archive(
	    ipa_path, g_cfg.disk_path, NULL, &info, &disk_free, &disk_total);
	if (ierr == RW_IPA_ERR_IO) {
		rw_emit_error("ERR_OPEN_IPA", "无法打开 IPA 文件");
		return 1;
	}
	if (ierr == RW_IPA_ERR_NO_APP || ierr == RW_IPA_ERR_PATH || ierr != RW_IPA_OK) {
		rw_emit_error("ERR_BAD_IPA", "IPA 包损坏、缺少 Payload/*.app 或包含非法路径");
		return 1;
	}
	if (rw_ipa_is_protected_app_name(info.app_dir_name) || rw_ipa_is_protected_bundle_id(info.bundle_id)) {
		rw_emit_error("ERR_PROTECTED_APP", "禁止覆盖受保护的系统越狱组件");
		return 1;
	}
	if (info.bundle_id[0] == '\0') {
		rw_emit_error("ERR_BAD_IPA", "安装包缺少有效的 CFBundleIdentifier");
		return 1;
	}
	if (!rw_ipa_check_disk_space(g_cfg.disk_path, info.unpacked_size, &disk_free, &disk_total)) {
		char msg[256];
		snprintf(msg, sizeof(msg),
		    "可用空间不足：需约 %llu MB，当前仅剩 %llu MB",
		    (unsigned long long)(info.required_disk_bytes / (1024ULL * 1024ULL)),
		    (unsigned long long)(disk_free / (1024ULL * 1024ULL)));
		rw_emit_error("ERR_NO_SPACE", msg);
		return 1;
	}

	if (!rw_mkdir_p(g_cfg.tmp_root) || !rw_mkdir_p(g_cfg.apps_root)) {
		rw_emit_error("ERR_INSTALL_FAILED", "无法创建临时或目标目录");
		return 1;
	}

	uint64_t seq = __atomic_fetch_add(&g_tmp_seq, 1ULL, __ATOMIC_RELAXED) + 1ULL;
	char stage_dir[PATH_MAX];
	snprintf(stage_dir, sizeof(stage_dir), "%s/rw_ipainst_%ld_%llu",
	    g_cfg.tmp_root, (long)getpid(), (unsigned long long)seq);
	(void)rw_rm_rf(stage_dir);
	if (mkdir(stage_dir, 0755) != 0) {
		rw_emit_error("ERR_EXTRACT_FAILED", "无法创建解压暂存目录");
		return 1;
	}

	rw_ipa_zip_t z;
	if (rw_ipa_zip_open(ipa_path, &z) != RW_IPA_OK) {
		(void)rw_rm_rf(stage_dir);
		rw_emit_error("ERR_OPEN_IPA", "重新读取 IPA 文件失败");
		return 1;
	}

	rw_emit_progress(10, "正在解压应用包...");
	rw_install_prog_ctx_t pctx = { 10 };
	char staged_app[PATH_MAX];
	rw_ipa_err_t xerr = rw_ipa_extract_app_bundle(
	    &z, info.app_dir_name, stage_dir, RW_IPA_DEFAULT_EXTRACT_CAP,
	    rw_install_extract_cb, &pctx, staged_app, sizeof(staged_app));
	rw_ipa_zip_close(&z);

	if (xerr != RW_IPA_OK) {
		(void)rw_rm_rf(stage_dir);
		if (xerr == RW_IPA_ERR_CRC) rw_emit_error("ERR_EXTRACT_FAILED", "IPA 解压 CRC 校验失败");
		else if (xerr == RW_IPA_ERR_PATH || xerr == RW_IPA_ERR_SYMLINK)
			rw_emit_error("ERR_BAD_IPA", "检测到非法路径或越界符号链接，已拦截");
		else if (xerr == RW_IPA_ERR_BOMB)
			rw_emit_error("ERR_BAD_IPA", "应用解压体积超出安全上限");
		else
			rw_emit_error("ERR_EXTRACT_FAILED", "解压应用文件失败");
		return 1;
	}

	rw_emit_progress(58, "正在清理旧签名与检查加密状态...");

	/* Read authoritative Info.plist from staged bundle */
	char staged_plist[PATH_MAX];
	snprintf(staged_plist, sizeof(staged_plist), "%s/Info.plist", staged_app);
	uint8_t *pbuf = NULL;
	size_t plen = 0u;
	if (rw_read_file_bounded(staged_plist, RW_IPA_MAX_PLIST_BYTES, &pbuf, &plen)) {
		rw_read_app_plist_fields_buf(pbuf, plen,
		    info.bundle_id, sizeof(info.bundle_id),
		    info.display_name, sizeof(info.display_name),
		    info.version, sizeof(info.version),
		    info.build_version, sizeof(info.build_version),
		    info.main_rel_exec, sizeof(info.main_rel_exec));
		free(pbuf);
	}

	/* Re-check authoritative bundle_id & protection after reading staged Info.plist */
	if (info.bundle_id[0] == '\0') {
		(void)rw_rm_rf(stage_dir);
		rw_emit_error("ERR_BAD_IPA", "安装包缺少有效的 CFBundleIdentifier");
		return 1;
	}
	if (rw_ipa_is_protected_bundle_id(info.bundle_id)) {
		(void)rw_rm_rf(stage_dir);
		rw_emit_error("ERR_PROTECTED_APP", "禁止覆盖受保护的系统越狱组件");
		return 1;
	}

	/* Remove old Apple/enterprise signatures before re-signing */
	char old_cs[PATH_MAX], old_mp[PATH_MAX];
	snprintf(old_cs, sizeof(old_cs), "%s/_CodeSignature", staged_app);
	snprintf(old_mp, sizeof(old_mp), "%s/embedded.mobileprovision", staged_app);
	(void)rw_rm_rf(old_cs);
	(void)unlink(old_mp);

	/* Check FairPlay encryption across ALL Mach-O binaries in staged bundle */
	rw_macho_walk_t enc_check;
	memset(&enc_check, 0, sizeof(enc_check));
	(void)rw_collect_macho_and_normalize_depth(staged_app, 0, &enc_check);
	bool is_enc = info.macho.is_encrypted || enc_check.has_encrypted;
	rw_macho_walk_free(&enc_check);

	if (is_enc) {
		if (!try_fpdec) {
			(void)rw_rm_rf(stage_dir);
			rw_emit_error("ERR_ENCRYPTED_IPA",
			    "该 IPA 未砸壳 (cryptid=1)，无法直接安装；请换用已砸壳包或开启 FairPlay 尝试解密");
			return 1;
		}
		if (access(g_cfg.fpdec_path, X_OK) != 0) {
			(void)rw_rm_rf(stage_dir);
			rw_emit_error("ERR_FPDEC_FAILED", "本机未找到 /redwood/bin/redwood_fpdec 解密组件");
			return 1;
		}
		rw_emit_progress(61, "检测到未砸壳包，正在尝试本地 FairPlay 解密...");
		char *fp_argv[] = {
			(char *)g_cfg.fpdec_path,
			(char *)"--bundle", staged_app,
			(char *)"--resign", (char *)g_cfg.ldid_path,
			(char *)"--json", NULL
		};
		int fp_rc = rw_spawn_and_wait(g_cfg.fpdec_path, fp_argv, -1);

		rw_macho_walk_t post_check;
		memset(&post_check, 0, sizeof(post_check));
		(void)rw_collect_macho_and_normalize_depth(staged_app, 0, &post_check);
		bool still_enc = post_check.has_encrypted;
		rw_macho_walk_free(&post_check);

		if (fp_rc != 0 || still_enc) {
			(void)rw_rm_rf(stage_dir);
			rw_emit_error("ERR_FPDEC_FAILED",
			    "FairPlay 解密失败（缺少对应 Apple ID 的 credential.bin 凭据或密钥不匹配）");
			return 1;
		}
	}

	rw_emit_progress(65, "正在使用 ldid 自签可执行文件...");
	char ent_tmp[PATH_MAX];
	snprintf(ent_tmp, sizeof(ent_tmp), "%s/ent.plist", stage_dir);
	if (!rw_resign_bundle(staged_app, info.main_rel_exec, info.bundle_id, ent_tmp, 65, 86)) {
		(void)rw_rm_rf(stage_dir);
		return 1;
	}

	rw_emit_progress(88, "正在写入应用容器...");
	char container_dir[PATH_MAX];
	if (!rw_acquire_user_bundle_container(info.bundle_id, container_dir, sizeof(container_dir))) {
		(void)rw_rm_rf(stage_dir);
		rw_emit_error("ERR_INSTALL_FAILED", "创建应用容器失败");
		return 1;
	}

	char target_app[PATH_MAX], backup_app[PATH_MAX];
	snprintf(target_app, sizeof(target_app), "%s/%s", container_dir, info.app_dir_name);
	snprintf(backup_app, sizeof(backup_app), "%s/.%s.bak.%ld",
	    container_dir, info.app_dir_name, (long)getpid());
	(void)rw_rm_rf(backup_app);

	/* Remove any prior *.app with a different directory name inside the same container */
	DIR *cd = opendir(container_dir);
	if (cd != NULL) {
		struct dirent *cde;
		while ((cde = readdir(cd)) != NULL) {
			if (!rw_ipa_is_safe_app_name(cde->d_name)) continue;
			if (strcmp(cde->d_name, info.app_dir_name) == 0) continue;
			char stale_app[PATH_MAX];
			int sn = snprintf(stale_app, sizeof(stale_app), "%s/%s", container_dir, cde->d_name);
			if (sn > 0 && (size_t)sn < sizeof(stale_app)) {
				(void)rw_rm_rf(stale_app);
			}
		}
		closedir(cd);
	}

	bool had_existing = false;
	struct stat tst;
	if (lstat(target_app, &tst) == 0) {
		if (rename(target_app, backup_app) != 0) {
			(void)rw_rm_rf(stage_dir);
			rw_emit_error("ERR_INSTALL_FAILED", "备份旧版本应用失败");
			return 1;
		}
		had_existing = true;
	}

	if (rename(staged_app, target_app) != 0) {
		if (errno == EXDEV) {
			char fs_stage[PATH_MAX];
			snprintf(fs_stage, sizeof(fs_stage), "%s/.%s.stage.%ld",
			    container_dir, info.app_dir_name, (long)getpid());
			(void)rw_rm_rf(fs_stage);
			if (!rw_copy_tree_nofollow_depth(staged_app, fs_stage, 0) ||
			    rename(fs_stage, target_app) != 0) {
				(void)rw_rm_rf(fs_stage);
				if (had_existing) (void)rename(backup_app, target_app);
				(void)rw_rm_rf(stage_dir);
				rw_emit_error("ERR_INSTALL_FAILED", "跨分区移动应用目录失败");
				return 1;
			}
		} else {
			if (had_existing) (void)rename(backup_app, target_app);
			(void)rw_rm_rf(stage_dir);
			rw_emit_error("ERR_INSTALL_FAILED", "写入目标应用容器失败");
			return 1;
		}
	}
	if (had_existing) (void)rw_rm_rf(backup_app);
	(void)rw_rm_rf(stage_dir);

	uid_t inst_uid = (uid_t)33;
	gid_t inst_gid = (gid_t)33;
	rw_resolve_installd_ugid(&inst_uid, &inst_gid);
	rw_chown_installd_tree_depth(target_app, inst_uid, inst_gid, 0);

	/* Migrate/remove any older non-protected copy under /var/jb/Applications */
	rw_migrate_legacy_apps(info.app_dir_name, info.bundle_id);

	rw_emit_progress(93, "正在注册桌面图标...");
	if (access(g_cfg.uicache_path, X_OK) != 0) {
		rw_emit_error("ERR_UICACHE_FAILED", "未找到 /var/jb/usr/bin/uicache");
		return 1;
	}
	char uicache_target[PATH_MAX];
	rw_to_uicache_path(target_app, uicache_target, sizeof(uicache_target));
	char *ui_argv[] = { (char *)g_cfg.uicache_path, (char *)"-p", uicache_target, NULL };
	int ui_rc = rw_spawn_and_wait(g_cfg.uicache_path, ui_argv, -1);
	if (ui_rc != 0) {
		rw_emit_error("ERR_UICACHE_FAILED", "uicache 注册桌面图标失败");
		return 1;
	}

	const char *base_src = strrchr(ipa_path, '/');
	base_src = (base_src != NULL) ? (base_src + 1) : ipa_path;
	(void)rw_write_metadata_json(
	    info.app_dir_name, info.display_name, info.bundle_id,
	    info.version, info.build_version, info.unpacked_size, base_src,
	    "user", container_dir, target_app);

	if (delete_source) {
		struct stat sst;
		if (lstat(ipa_path, &sst) == 0 && S_ISREG(sst.st_mode)) {
			(void)unlink(ipa_path);
		}
	}

	rw_emit_progress(100, "安装完成");
	rw_log_line("[OK] installed(user) %s (%s v%s) -> %s", info.app_dir_name, info.bundle_id, info.version, target_app);

	char j_app[512], j_name[512], j_bid[512], j_ver[256], j_path[PATH_MAX * 2];
	(void)rw_ipa_json_escape(info.app_dir_name, j_app, sizeof(j_app));
	(void)rw_ipa_json_escape(info.display_name, j_name, sizeof(j_name));
	(void)rw_ipa_json_escape(info.bundle_id, j_bid, sizeof(j_bid));
	(void)rw_ipa_json_escape(info.version, j_ver, sizeof(j_ver));
	(void)rw_ipa_json_escape(target_app, j_path, sizeof(j_path));

	printf("RESULT {\"ok\":true,\"app_dir\":\"%s\",\"display_name\":\"%s\","
	       "\"bundle_id\":\"%s\",\"version\":\"%s\",\"installed_path\":\"%s\",\"install_scope\":\"user\"}\n",
	       j_app, j_name, j_bid, j_ver, j_path);
	fflush(stdout);
	return 0;
}

/* ---- Subcommand: uninstall ---- */

static int cmd_uninstall(int argc, char **argv) {
	if (argc < 3) {
		rw_emit_error("ERR_ARG", "缺少目标 .app 名称");
		return 2;
	}
	const char *app_name = argv[2];
	if (!rw_ipa_is_safe_app_name(app_name)) {
		rw_emit_error("ERR_ARG", "非法的 .app 目录名");
		return 1;
	}
	if (rw_ipa_is_protected_app_name(app_name)) {
		rw_emit_error("ERR_PROTECTED_APP", "受保护的系统应用不可卸载");
		return 1;
	}

	rw_elevate_root();

	rw_managed_meta_t mm;
	char meta_path[PATH_MAX];
	snprintf(meta_path, sizeof(meta_path), "%s/%s.json", g_cfg.meta_root, app_name);
	if (rw_load_managed_meta_file(meta_path, &mm) &&
	    strcmp(mm.install_scope, "user") == 0 &&
	    mm.bundle_path[0] != '\0' &&
	    rw_is_path_inside_root(mm.bundle_path, g_cfg.user_apps_root)) {
		if (rw_ipa_is_protected_bundle_id(mm.bundle_id)) {
			rw_emit_error("ERR_PROTECTED_APP", "受保护的系统应用不可卸载");
			return 1;
		}
		rw_emit_progress(35, "正在卸载应用与清理数据...");
		char uicache_target[PATH_MAX];
		rw_to_uicache_path(mm.bundle_path, uicache_target, sizeof(uicache_target));
		if (!rw_ix_uninstall_user_app(mm.bundle_id, mm.container_path, uicache_target)) {
			rw_emit_error("ERR_UNINSTALL_FAILED", "系统卸载应用失败");
			return 1;
		}
		(void)unlink(meta_path);
		rw_emit_progress(100, "已卸载");
		rw_log_line("[OK] uninstalled(user) %s (%s)", app_name, mm.bundle_id);
		char j_app[512];
		(void)rw_ipa_json_escape(app_name, j_app, sizeof(j_app));
		printf("RESULT {\"ok\":true,\"app_dir\":\"%s\"}\n", j_app);
		fflush(stdout);
		return 0;
	}

	char target_app[PATH_MAX];
	snprintf(target_app, sizeof(target_app), "%s/%s", g_cfg.apps_root, app_name);
	struct stat st;
	if (lstat(target_app, &st) != 0 || !S_ISDIR(st.st_mode)) {
		rw_emit_error("ERR_NOT_FOUND", "未找到已安装的应用目录");
		return 1;
	}

	rw_emit_progress(35, "正在从桌面注销图标...");
	if (access(g_cfg.uicache_path, X_OK) == 0) {
		char *ui_argv[] = { (char *)g_cfg.uicache_path, (char *)"-u", target_app, NULL };
		(void)rw_spawn_and_wait(g_cfg.uicache_path, ui_argv, -1);
	}

	rw_emit_progress(75, "正在删除应用文件...");
	if (!rw_rm_rf(target_app)) {
		rw_emit_error("ERR_UNINSTALL_FAILED", "删除应用目录失败");
		return 1;
	}

	(void)unlink(meta_path);

	rw_emit_progress(100, "已卸载");
	rw_log_line("[OK] uninstalled(legacy) %s", app_name);

	char j_app[512];
	(void)rw_ipa_json_escape(app_name, j_app, sizeof(j_app));
	printf("RESULT {\"ok\":true,\"app_dir\":\"%s\"}\n", j_app);
	fflush(stdout);
	return 0;
}

/* ---- Subcommand: resign ---- */

static int cmd_resign(int argc, char **argv) {
	if (argc < 3) {
		rw_emit_error("ERR_ARG", "缺少目标 .app 名称");
		return 2;
	}
	const char *app_name = argv[2];
	if (!rw_ipa_is_safe_app_name(app_name)) {
		rw_emit_error("ERR_ARG", "非法的 .app 目录名");
		return 1;
	}
	if (rw_ipa_is_protected_app_name(app_name)) {
		rw_emit_error("ERR_PROTECTED_APP", "受保护的系统应用不可重签");
		return 1;
	}

	rw_elevate_root();

	bool is_user_scope = false;
	char target_app[PATH_MAX];
	rw_managed_meta_t mm;
	char meta_path[PATH_MAX];
	snprintf(meta_path, sizeof(meta_path), "%s/%s.json", g_cfg.meta_root, app_name);
	if (rw_load_managed_meta_file(meta_path, &mm) &&
	    strcmp(mm.install_scope, "user") == 0 &&
	    mm.bundle_path[0] != '\0' &&
	    rw_is_path_inside_root(mm.bundle_path, g_cfg.user_apps_root)) {
		if (rw_ipa_is_protected_bundle_id(mm.bundle_id)) {
			rw_emit_error("ERR_PROTECTED_APP", "受保护的系统应用不可重签");
			return 1;
		}
		snprintf(target_app, sizeof(target_app), "%s", mm.bundle_path);
		is_user_scope = true;
	} else {
		snprintf(target_app, sizeof(target_app), "%s/%s", g_cfg.apps_root, app_name);
	}

	struct stat st;
	if (lstat(target_app, &st) != 0 || !S_ISDIR(st.st_mode)) {
		rw_emit_error("ERR_NOT_FOUND", "未找到目标应用");
		return 1;
	}

	char plist_path[PATH_MAX], bid[256], exec_rel[512];
	bid[0] = '\0';
	exec_rel[0] = '\0';
	snprintf(plist_path, sizeof(plist_path), "%s/Info.plist", target_app);
	uint8_t *pbuf = NULL;
	size_t plen = 0u;
	if (rw_read_file_bounded(plist_path, RW_IPA_MAX_PLIST_BYTES, &pbuf, &plen)) {
		rw_read_app_plist_fields_buf(pbuf, plen,
		    bid, sizeof(bid), NULL, 0u, NULL, 0u, NULL, 0u, exec_rel, sizeof(exec_rel));
		free(pbuf);
	}

	(void)rw_mkdir_p(g_cfg.tmp_root);
	char ent_tmp[PATH_MAX];
	snprintf(ent_tmp, sizeof(ent_tmp), "%s/rw_iparesign_ent_%ld.plist", g_cfg.tmp_root, (long)getpid());
	rw_emit_progress(15, "正在重新自签应用...");
	if (!rw_resign_bundle(target_app, exec_rel, bid, ent_tmp, 15, 85)) {
		return 1;
	}

	if (is_user_scope) {
		uid_t inst_uid = (uid_t)33;
		gid_t inst_gid = (gid_t)33;
		rw_resolve_installd_ugid(&inst_uid, &inst_gid);
		rw_chown_installd_tree_depth(target_app, inst_uid, inst_gid, 0);
	}

	rw_emit_progress(92, "正在刷新图标缓存...");
	if (access(g_cfg.uicache_path, X_OK) == 0) {
		char uicache_target[PATH_MAX];
		rw_to_uicache_path(target_app, uicache_target, sizeof(uicache_target));
		char *ui_argv[] = { (char *)g_cfg.uicache_path, (char *)"-p", uicache_target, NULL };
		int ui_rc = rw_spawn_and_wait(g_cfg.uicache_path, ui_argv, -1);
		if (ui_rc != 0) {
			rw_emit_error("ERR_UICACHE_FAILED", "uicache 刷新失败");
			return 1;
		}
	}

	rw_emit_progress(100, "重签完成");
	char j_app[512];
	(void)rw_ipa_json_escape(app_name, j_app, sizeof(j_app));
	printf("RESULT {\"ok\":true,\"app_dir\":\"%s\"}\n", j_app);
	fflush(stdout);
	return 0;
}

/* ---- Subcommand: list ---- */

static bool rw_seen_bid(char seen[][256], size_t count, const char *bid) {
	if (bid == NULL || bid[0] == '\0') return false;
	for (size_t i = 0u; i < count; i++) {
		if (strcmp(seen[i], bid) == 0) return true;
	}
	return false;
}

static void rw_emit_list_app_entry(
    const char *app_dir_name,
    const char *full_app,
    const rw_managed_meta_t *mm,
    const char *scope,
    bool managed,
    bool *first,
    char seen_bids[][256],
    size_t *seen_count,
    size_t seen_cap)
{
	char display_name[256], bid[256], version[128], build[128];
	display_name[0] = '\0';
	bid[0] = '\0';
	version[0] = '\0';
	build[0] = '\0';

	char plist_path[PATH_MAX];
	snprintf(plist_path, sizeof(plist_path), "%s/Info.plist", full_app);
	uint8_t *pbuf = NULL;
	size_t plen = 0u;
	if (rw_read_file_bounded(plist_path, RW_IPA_MAX_PLIST_BYTES, &pbuf, &plen)) {
		rw_read_app_plist_fields_buf(pbuf, plen,
		    bid, sizeof(bid), display_name, sizeof(display_name),
		    version, sizeof(version), build, sizeof(build), NULL, 0u);
		free(pbuf);
	}
	if (mm != NULL && bid[0] == '\0' && mm->bundle_id[0] != '\0') {
		(void)snprintf(bid, sizeof(bid), "%s", mm->bundle_id);
	}
	if (display_name[0] == '\0') {
		size_t dl = strlen(app_dir_name);
		size_t stem = (dl > 4u) ? (dl - 4u) : dl;
		if (stem >= sizeof(display_name)) stem = sizeof(display_name) - 1u;
		memcpy(display_name, app_dir_name, stem);
		display_name[stem] = '\0';
	}

	if (bid[0] != '\0' && *seen_count < seen_cap) {
		(void)snprintf(seen_bids[*seen_count], sizeof(seen_bids[0]), "%s", bid);
		(*seen_count)++;
	}

	uint64_t sz = 0ULL;
	(void)rw_bundle_dir_size_depth(full_app, 0, &sz);

	char j_app[512], j_name[512], j_bid[512], j_ver[256];
	(void)rw_ipa_json_escape(app_dir_name, j_app, sizeof(j_app));
	(void)rw_ipa_json_escape(display_name, j_name, sizeof(j_name));
	(void)rw_ipa_json_escape(bid, j_bid, sizeof(j_bid));
	(void)rw_ipa_json_escape(version, j_ver, sizeof(j_ver));

	bool is_prot = rw_ipa_is_protected_app_name(app_dir_name) || rw_ipa_is_protected_bundle_id(bid);
	printf("%s{\"app_dir\":\"%s\",\"display_name\":\"%s\","
	       "\"bundle_id\":\"%s\",\"version\":\"%s\","
	       "\"size_bytes\":%llu,\"managed\":%s,\"is_protected\":%s,\"install_scope\":\"%s\"}",
	       *first ? "" : ",",
	       j_app, j_name, j_bid, j_ver,
	       (unsigned long long)sz,
	       managed ? "true" : "false",
	       is_prot ? "true" : "false",
	       scope ? scope : "system");
	*first = false;
}

static int cmd_list(void) {
	uint64_t disk_free = 0ULL, disk_total = 0ULL;
	(void)rw_ipa_check_disk_space(g_cfg.disk_path, 0ULL, &disk_free, &disk_total);

	printf("RESULT {\"ok\":true,\"disk_free\":%llu,\"disk_total\":%llu,\"apps\":[",
	       (unsigned long long)disk_free, (unsigned long long)disk_total);

	static const size_t k_seen_cap = 256u;
	char (*seen_bids)[256] = (char (*)[256])calloc(k_seen_cap, sizeof(*seen_bids));
	size_t seen_count = 0u;
	bool first = true;

	/* 1. Managed User apps under /private/var/containers/Bundle/Application */
	DIR *md = opendir(g_cfg.meta_root);
	if (md != NULL) {
		struct dirent *mde;
		while ((mde = readdir(md)) != NULL) {
			size_t nl = strlen(mde->d_name);
			if (nl < 6u || strcmp(mde->d_name + nl - 5u, ".json") != 0) continue;
			char meta_path[PATH_MAX];
			int mn = snprintf(meta_path, sizeof(meta_path), "%s/%s", g_cfg.meta_root, mde->d_name);
			if (mn <= 0 || (size_t)mn >= sizeof(meta_path)) continue;
			rw_managed_meta_t mm;
			if (!rw_load_managed_meta_file(meta_path, &mm)) continue;
			if (strcmp(mm.install_scope, "user") != 0 || mm.bundle_path[0] == '\0') continue;
			if (!rw_is_path_inside_root(mm.bundle_path, g_cfg.user_apps_root)) continue;
			if (!rw_ipa_is_safe_app_name(mm.app_dir)) continue;

			struct stat st;
			if (lstat(mm.bundle_path, &st) != 0 || !S_ISDIR(st.st_mode)) {
				/* User deleted the app from the Home Screen -> prune stale metadata */
				(void)unlink(meta_path);
				continue;
			}
			rw_emit_list_app_entry(mm.app_dir, mm.bundle_path, &mm, "user", true,
			    &first, seen_bids, &seen_count, seen_bids ? k_seen_cap : 0u);
		}
		closedir(md);
	}

	/* 2. Legacy apps under /var/jb/Applications */
	DIR *d = opendir(g_cfg.apps_root);
	if (d != NULL) {
		struct dirent *de;
		while ((de = readdir(d)) != NULL) {
			if (!rw_ipa_is_safe_app_name(de->d_name)) continue;
			if (rw_ipa_ascii_casecmp(de->d_name, "RedwoodIPAInstaller.app")) continue;

			char full_app[PATH_MAX];
			int an = snprintf(full_app, sizeof(full_app), "%s/%s", g_cfg.apps_root, de->d_name);
			if (an <= 0 || (size_t)an >= sizeof(full_app)) continue;
			struct stat st;
			if (lstat(full_app, &st) != 0 || !S_ISDIR(st.st_mode)) continue;

			char plist_path[PATH_MAX], leg_bid[256];
			leg_bid[0] = '\0';
			snprintf(plist_path, sizeof(plist_path), "%s/Info.plist", full_app);
			uint8_t *pbuf = NULL;
			size_t plen = 0u;
			if (rw_read_file_bounded(plist_path, RW_IPA_MAX_PLIST_BYTES, &pbuf, &plen)) {
				rw_read_app_plist_fields_buf(pbuf, plen, leg_bid, sizeof(leg_bid), NULL, 0u, NULL, 0u, NULL, 0u, NULL, 0u);
				free(pbuf);
			}
			if (seen_bids != NULL && rw_seen_bid(seen_bids, seen_count, leg_bid)) continue;

			bool managed = false;
			rw_managed_meta_t mm;
			char meta_path[PATH_MAX];
			snprintf(meta_path, sizeof(meta_path), "%s/%s.json", g_cfg.meta_root, de->d_name);
			if (rw_load_managed_meta_file(meta_path, &mm)) {
				managed = true;
			}
			rw_emit_list_app_entry(de->d_name, full_app, managed ? &mm : NULL, "system", managed,
			    &first, seen_bids, &seen_count, seen_bids ? k_seen_cap : 0u);
		}
		closedir(d);
	}

	free(seen_bids);
	printf("]}\n");
	fflush(stdout);
	return 0;
}

int main(int argc, char **argv) {
	(void)setvbuf(stdout, NULL, _IOLBF, 0);
	rw_init_cfg();

	if (argc < 2) {
		rw_emit_error("ERR_ARG", "用法: rw-ipainst-helper <inspect|install|uninstall|resign|list> ...");
		return 2;
	}

	const char *cmd = argv[1];
	if (strcmp(cmd, "inspect") == 0) return cmd_inspect(argc, argv);
	if (strcmp(cmd, "install") == 0) return cmd_install(argc, argv);
	if (strcmp(cmd, "uninstall") == 0) return cmd_uninstall(argc, argv);
	if (strcmp(cmd, "resign") == 0) return cmd_resign(argc, argv);
	if (strcmp(cmd, "list") == 0) return cmd_list();

	rw_emit_error("ERR_ARG", "未知子命令");
	return 2;
}
