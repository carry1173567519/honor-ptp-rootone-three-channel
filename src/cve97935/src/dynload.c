/*
 * dynload.c — load a ko-dynpatch dynamic bundle from the CVE-2026-98260
 * rootd window.
 *
 * Usage:
 *   dynload <ko.patched.ko> <ksuhook.ko> <ksud-src> [ksu.param]
 *
 * Runs inside the rootd child (uid 0, full caps, valid SELinux SID after
 * rootd's setcon, kernel permissive).  Everything that has to happen while
 * the permissive window is still open is done in this one process:
 *
 *   1. stage the manager APK's ksud at /data/adb/ksud (+ ksu/bin symlinks)
 *   2. finit_module the kopatch-patched manager LKM (params from ksu.param)
 *   3. finit_module the ksuhook.ko companion (kprobe sucompat backend)
 *   4. relabel /data/adb/ksud u:object_r:ksu_file:s0 (type exists after
 *      step 2 injected the KSU policy)
 *   5. if still permissive, write 1 to /sys/fs/selinux/enforce
 *
 * Re-entrant: if kernelsu is already live this only repairs a missing
 * companion + label, so a caller may safely retry dynload once.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/xattr.h>
#include <unistd.h>

#ifndef SYS_init_module
#define SYS_init_module 105
#endif
#ifndef SYS_finit_module
#define SYS_finit_module 273
#endif

static long file_size(const char *path)
{
	struct stat st;
	return stat(path, &st) == 0 ? (long)st.st_size : -1;
}

static int read_int_file(const char *path)
{
	char b[32];
	int f = open(path, O_RDONLY | O_CLOEXEC);
	int n;
	if (f < 0)
		return -1;
	n = (int)read(f, b, sizeof(b) - 1);
	close(f);
	if (n <= 0)
		return -1;
	b[n] = 0;
	return atoi(b);
}

static int write_text_file(const char *path, const char *s)
{
	int f = open(path, O_WRONLY | O_CLOEXEC);
	ssize_t n;
	if (f < 0)
		return -1;
	n = write(f, s, strlen(s));
	close(f);
	return n == (ssize_t)strlen(s) ? 0 : -1;
}

static int copy_file(const char *src, const char *dst, mode_t mode)
{
	char buf[65536];
	int in = open(src, O_RDONLY | O_CLOEXEC);
	int out;
	ssize_t n;
	if (in < 0) {
		printf("[dynload] open %s failed errno=%d\n", src, errno);
		return -1;
	}
	out = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
	if (out < 0) {
		printf("[dynload] create %s failed errno=%d\n", dst, errno);
		close(in);
		return -1;
	}
	while ((n = read(in, buf, sizeof buf)) > 0) {
		char *p = buf;
		while (n > 0) {
			ssize_t w = write(out, p, (size_t)n);
			if (w <= 0) {
				printf("[dynload] write %s failed errno=%d\n", dst, errno);
				close(in);
				close(out);
				return -1;
			}
			p += w;
			n -= w;
		}
	}
	close(in);
	close(out);
	if (n < 0) {
		printf("[dynload] read %s failed errno=%d\n", src, errno);
		return -1;
	}
	(void)chmod(dst, mode);
	return 0;
}

static int module_live(const char *name)
{
	FILE *f = fopen("/proc/modules", "r");
	char line[512];
	size_t nl = strlen(name);
	if (!f)
		return 0;
	while (fgets(line, sizeof line, f)) {
		if (!strncmp(line, name, nl) && line[nl] == ' ') {
			fclose(f);
			return 1;
		}
	}
	fclose(f);
	return 0;
}

static int set_ksu_label(const char *path)
{
	static const char label[] = "u:object_r:ksu_file:s0";
	if (lsetxattr(path, "security.selinux", label, sizeof label, 0) != 0) {
		printf("[dynload] relabel %s failed errno=%d\n", path, errno);
		return -1;
	}
	return 0;
}

/*
 * Split-out helpers used by the enforcing=1 97935 path (src/cve97935.c).
 * The permissive window path above still runs them from main(); the
 * enforcing path calls them after the manager LKM was init_module()'d
 * in-process (at that point the loader already runs in the ksu domain).
 */
int ksu_stage_userspace(const char *ksud_src)
{
	(void)mkdir("/data/adb", 0700);
	(void)mkdir("/data/adb/ksu", 0700);
	(void)mkdir("/data/adb/ksu/bin", 0700);
	(void)mkdir("/data/adb/modules", 0700);
	if (!ksud_src || !*ksud_src || file_size(ksud_src) <= 0) {
		printf("[dynload] stage: ksud source missing (%s)\n",
		       ksud_src ? ksud_src : "?");
		return -1;
	}
	{
		int ce = copy_file(ksud_src, "/data/adb/ksud", 0755);
		printf("[dynload] copy ksud rc=%d errno=%d\n", ce, errno);
		if (ce != 0)
			return -1;
		(void)chmod("/data/adb/ksud", 0755);
	}
	(void)unlink("/data/adb/ksu/bin/ksud");
	(void)unlink("/data/adb/ksu/bin/su");
	(void)symlink("/data/adb/ksud", "/data/adb/ksu/bin/ksud");
	(void)symlink("/data/adb/ksud", "/data/adb/ksu/bin/su");
	printf("[dynload] ksud size=%ld\n", file_size("/data/adb/ksud"));
	return 0;
}

int ksu_label_ksud(const char *path)
{
	return set_ksu_label(path);
}

int ksu_module_live(const char *name)
{
	return module_live(name);
}

long init_module_mem(const void *buf, size_t len, const char *params)
{
	long rc;
	int e;

	errno = 0;
	rc = syscall(SYS_init_module, buf, len, params ? params : "");
	e = errno;
	return rc == 0 ? 0 : -(e ? e : EPERM);
}

static int load_lkm(const char *path, const char *params)
{
	int fd;
	long rc;
	int fe;

	if (file_size(path) <= 0) {
		printf("[-] dynload: %s missing\n", path);
		return -1;
	}
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		printf("[-] dynload: open %s failed errno=%d\n", path, errno);
		return -1;
	}
	errno = 0;
	rc = syscall(SYS_finit_module, fd, params ? params : "", 0);
	fe = errno;
	close(fd);
	printf("[dynload] finit_module %s params='%s' rc=%ld errno=%d\n",
	       path, params ? params : "", rc, fe);
	return rc == 0 ? 0 : -1;
}

int main(int argc, char **argv)
{
	const char *ko, *ko2, *ksud_src;
	char params[384] = "allow_shell=1";
	int main_ok, hook_ok, before, after;

	setvbuf(stdout, NULL, _IONBF, 0);
	if (argc < 4) {
		fprintf(stderr,
			"usage: %s <ko.patched.ko> <ksuhook.ko> <ksud-src> [ksu.param]\n",
			argv[0]);
		return 2;
	}
	ko = argv[1];
	ko2 = argv[2];
	ksud_src = argv[3];

	if (argc >= 5 && argv[4][0]) {
		FILE *f = fopen(argv[4], "r");
		if (f) {
			if (fgets(params, sizeof params, f)) {
				char *nl = strchr(params, '\n');
				if (nl)
					*nl = 0;
				char *cr = strchr(params, '\r');
				if (cr)
					*cr = 0;
			}
			fclose(f);
		}
		if (!params[0])
			snprintf(params, sizeof params, "allow_shell=1");
	}

	printf("[dynload] uid=%u euid=%u enforce=%d ko=%s\n",
	       (unsigned)getuid(), (unsigned)geteuid(),
	       read_int_file("/sys/fs/selinux/enforce"), ko);

	/* 1) stage the same-APK ksud before the main module can flip SELinux */
	(void)ksu_stage_userspace(ksud_src);

	/* 2) main manager LKM (HONOR ABI patched, UND->ABS, exact vermagic) */
	if (!module_live("kernelsu")) {
		if (load_lkm(ko, params) != 0) {
			printf("[-] dynload: main KO load failed errno=%d\n", errno);
			return 1;
		}
		if (!module_live("kernelsu")) {
			printf("[-] dynload: main KO not live after finit_module\n");
			return 1;
		}
		printf("[dynload] main live\n");
	} else {
		printf("[dynload] kernelsu already live, skipping main load\n");
	}

	/* 3) ksuhook companion (kprobe sucompat; symbols resolve against main).
	 * 6.6.139 bundles have no companion: an empty/missing path skips it. */
	if (ko2 && ko2[0] && file_size(ko2) > 0) {
		if (!module_live("ksuhook")) {
			if (load_lkm(ko2, "") != 0)
				printf("[!] dynload: companion load failed errno=%d\n", errno);
		}
		hook_ok = module_live("ksuhook");
	} else {
		printf("[dynload] companion skipped (none)\n");
		hook_ok = 1;
	}
	main_ok = module_live("kernelsu");
	printf("[dynload] live main=%d hook=%d\n", main_ok, hook_ok);

	/* 4) label ksud now that ksu_file exists in the injected policy */
	if (main_ok && file_size("/data/adb/ksud") > 0) {
		int lr = ksu_label_ksud("/data/adb/ksud");
		printf("[dynload] label rc=%d\n", lr);
	}

	/* 5) close the permissive window (same process, valid system_server SID).
	 * Skipped when DYNLOAD_KEEP_PERMISSIVE=1: the KSU post stage
	 * (ksud install / feature / late-load / crowning) still needs it. */
	before = read_int_file("/sys/fs/selinux/enforce");
	if (before == 0 && !(getenv("DYNLOAD_KEEP_PERMISSIVE") &&
			     getenv("DYNLOAD_KEEP_PERMISSIVE")[0] == '1'))
		(void)write_text_file("/sys/fs/selinux/enforce", "1");
	after = read_int_file("/sys/fs/selinux/enforce");
	printf("[dynload] enforce %d -> %d\n", before, after);

	printf("DYNLOAD=%s main=%d hook=%d ksud=%ld\n",
	       (main_ok && hook_ok) ? "ok" : "fail",
	       main_ok, hook_ok, file_size("/data/adb/ksud"));
	return (main_ok && hook_ok) ? 0 : 3;
}
