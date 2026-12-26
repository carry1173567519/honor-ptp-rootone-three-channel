/*
 * CVE-2026-143204 — OnePlus 16 (PYB110, 6.18.21) UMH finishing helper.
 *
 * Launched by uar_61821.c Stage C through the forged
 * call_usermodehelper_exec_work() on the controlled page P.  The helper
 * runs as uid 0 with full capabilities, no app seccomp and SELinux
 * permissive, so the KernelSU finishing step is a direct FinaSU
 * `libksud.so late-load` invocation:
 *
 *   libksud.so late-load --allow-shell --kmi android17-6.18-kg5 \
 *       --package-name me.yuki.fina
 *
 * Unlike the older vivo 6.12.58 chain (src/lateload.inc), no live
 * kallsyms file is generated and there is no private mount namespace /
 * bind mount of /proc/kallsyms or /proc/sys/kernel/kptr_restrict: those
 * were vivo-specific workarounds for a shell-credential chain.  Here the
 * UMH process already holds full root capabilities and the permissive
 * window covers ksud's kallsyms read and module load.
 *
 * argv[1] (optional) is the marker/log path written by the helper; the
 * late-load child log is created next to it as ksu_late_load.log.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sched.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define DEFAULT_MARKER "/data/local/tmp/ksu_load_marker.txt"
#define DEFAULT_PACKAGE "me.yuki.fina"
#define OFFICIAL_KSU_PACKAGE "me.weishu.kernelsu"
/* Package name passed to ksud late-load for its trailing manager restart.
 * FinaSU/SukiSU late-load step 14 runs `am force-stop <pkg>` then
 * `am start -n <pkg>/...MainActivity`; if we pass the real manager here it
 * briefly opens the manager before Si crowns it, and Si's crown then
 * force-stops it and opens it again (visible double jump).  Use a
 * non-installed placeholder so late-load's restart is a harmless no-op and
 * Si alone opens the manager once after crowning. */
#define LATE_LOAD_AUTOSTART_PKG "com.si.noauto"
#define UNLOAD_GUARD_MODULE "oplus_secure_guard_new"
#ifndef SYS_delete_module
#define SYS_delete_module 106
#endif
#ifndef SYS_reboot
#if defined(__aarch64__)
#define SYS_reboot 142
#else
#define SYS_reboot __NR_reboot
#endif
#endif
#ifndef __NR_pidfd_open
#define __NR_pidfd_open 434
#endif
#ifndef __NR_pidfd_getfd
#define __NR_pidfd_getfd 438
#endif

static int logfd = -1;
static int g_panic_probe_fd = -1;
static uint64_t g_helper_start_ms;

static uint64_t helper_now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}
#define MARKER_MAP_SIZE 16384U
static unsigned char *marker_map;
static size_t marker_map_used;
static int g_ksu_probe_observed;
static char g_late_log[512] = "/data/local/tmp/ksu_late_load.log";

static void logline(const char *fmt, ...)
{
	char buf[2048];
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	if (n < 0)
		return;
	if (n > (int)sizeof(buf) - 1)
		n = (int)sizeof(buf) - 1;
	if (marker_map != NULL) {
		/* Marker file is pre-sized and mapped MAP_SHARED while SELinux
		 * is permissive.  Appends after kernelsu.ko switches to
		 * Enforcing are pure memory stores; the original marker thus
		 * keeps the module-state result instead of stopping at
		 * LATE_LOAD_BEGIN. */
		if (marker_map_used + (size_t)n < MARKER_MAP_SIZE) {
			memcpy(marker_map + marker_map_used, buf, (size_t)n);
			marker_map_used += (size_t)n;
		}
	} else if (logfd >= 0) {
		(void)write(logfd, buf, (size_t)n);
		(void)fsync(logfd);
	}
}

static void shrink_marker_file(void)
{
	if (logfd >= 0 && marker_map != NULL && marker_map_used > 0)
		(void)ftruncate(logfd, (off_t)marker_map_used);
}

struct root_keeper_report {
	long long copied;
	long long errors;
	long long sources;
	long long scan_errors;
};

static int g_panic_on_oops_fd = -1;
static int g_panic_on_oops_ro_fd = -1;
static int g_sysrq_trigger_fd = -1;

#if defined(__ANDROID__)
extern int __system_property_get(const char *name, char *value);
#else
static int __system_property_get(const char *name, char *value)
{
	(void)name;
	if (value)
		value[0] = 0;
	return 0;
}
#endif

static int valid_manager_package(const char *s)
{
	size_t i;

	if (s == NULL || s[0] == '\0' || strlen(s) > 64)
		return 0;
	for (i = 0; s[i] != '\0'; i++) {
		unsigned char c = (unsigned char)s[i];

		if (!((c >= 'a' && c <= 'z') ||
		      (c >= 'A' && c <= 'Z') ||
		      (c >= '0' && c <= '9') ||
		      c == '.' || c == '_' || c == '-'))
			return 0;
	}
	return 1;
}

static void root_keeper_ignore_signals(void)
{
	sigset_t term_set;

	(void)signal(SIGHUP, SIG_IGN);
	(void)signal(SIGINT, SIG_IGN);
	(void)signal(SIGQUIT, SIG_IGN);
	(void)signal(SIGALRM, SIG_IGN);
	(void)signal(SIGUSR1, SIG_IGN);
	(void)signal(SIGUSR2, SIG_IGN);
	(void)signal(SIGPIPE, SIG_IGN);
	(void)signal(SIGXCPU, SIG_IGN);
	(void)signal(SIGXFSZ, SIG_IGN);
	/* Block SIGTERM so sigwaitinfo() below catches init's shutdown
	 * SIGTERM synchronously without a pause()/signal check race. */
	sigemptyset(&term_set);
	sigaddset(&term_set, SIGTERM);
	(void)sigprocmask(SIG_BLOCK, &term_set, NULL);
}

/* During Android shutdown init sends SIGTERM to untracked process groups,
 * waits 3000 ms, then SIGKILLs them.  The root holder carries the last
 * references to hazardous TCP sockets; its SIGKILL teardown would close
 * them and Oops in __tcp_close.  The main helper disables panic_on_oops
 * while the permissive window is still open (before late-load switches
 * SELinux to Enforcing), so that shutdown-time Oops only kills the exiting
 * task instead of panicking the kernel into a second reboot.
 *
 * Never issue a direct reboot syscall from this holder: Honor's
 * qcom_dload_mode notifier panics with "Reboot is not allowed for process
 * 'hb-root-hold'" for non-whitelisted callers (observed 2026-12-22
 * 10:22:46, AP_S_PANIC).  Under Enforcing the shutdown-time write through
 * the pre-opened panic_on_oops fd is denied (EACCES), so first confirm the
 * current value through the read fd and treat "0" as success. */
static void root_keeper_handle_shutdown(void)
{
	char val[16];
	ssize_t n;

	if (g_panic_on_oops_ro_fd >= 0) {
		(void)lseek(g_panic_on_oops_ro_fd, 0, SEEK_SET);
		n = read(g_panic_on_oops_ro_fd, val, sizeof(val) - 1);
		if (n > 0) {
			val[n] = 0;
			if (val[0] == '0')
				return;
		}
	}
	if (g_panic_on_oops_fd >= 0) {
		(void)lseek(g_panic_on_oops_fd, 0, SEEK_SET);
		if (write(g_panic_on_oops_fd, "0\n", 2) == 2)
			return;
	}
	/* Fall through: init continues its shutdown; do not call reboot(). */
}

/*
 * Fork a root-owned (kernel-domain, uid 0) holder before SELinux is restored.
 * The app-uid UAR keepers die on app force-stop, closing the last reference
 * to sockets with dangling OOO/queue pointers and panicking.  This holder
 * duplicates every descriptor held by the kfd-hold* keeper processes while
 * the permissive window is still open, then parks until reboot.  It is only
 * a safety holder: no filesystem persistence, no autostart, killed on reboot.
 */

static void root_keeper_child(int report_fd)
{
	struct root_keeper_report rep;
	struct rlimit lim;
	DIR *proc;
	struct dirent *de;
	int oomfd;

	memset(&rep, 0, sizeof(rep));
	if (getrlimit(RLIMIT_NOFILE, &lim) == 0) {
		struct rlimit high = { 1048576, 1048576 };

		lim.rlim_cur = lim.rlim_max;
		if (setrlimit(RLIMIT_NOFILE, &high) != 0)
			(void)setrlimit(RLIMIT_NOFILE, &lim);
	}
	(void)setsid();
	(void)prctl(PR_SET_PDEATHSIG, 0);
	(void)prctl(PR_SET_NAME, "hb-root-hold", 0, 0, 0);
	root_keeper_ignore_signals();
	g_panic_on_oops_fd = open("/proc/sys/kernel/panic_on_oops",
				  O_WRONLY | O_CLOEXEC);
	g_panic_on_oops_ro_fd = open("/proc/sys/kernel/panic_on_oops",
				     O_RDONLY | O_CLOEXEC);
	g_sysrq_trigger_fd = open("/proc/sysrq-trigger",
				  O_WRONLY | O_CLOEXEC);
	{
		char warm[128];

		(void)__system_property_get("sys.powerctl", warm);
	}
	oomfd = open("/proc/self/oom_score_adj", O_WRONLY | O_CLOEXEC);
	if (oomfd >= 0) {
		(void)write(oomfd, "-1000\n", 6);
		close(oomfd);
	}
	proc = opendir("/proc");
	if (proc == NULL) {
		rep.scan_errors++;
	} else {
		while ((de = readdir(proc)) != NULL) {
			char *end = NULL;
			long pid = strtol(de->d_name, &end, 10);
			char comm_path[64];
			char comm[64];
			int comm_fd;
			ssize_t comm_n;
			int pidfd;
			char fd_dir_path[96];
			DIR *fd_dir;
			struct dirent *fe;

			if (de->d_name[0] == 0 || end == NULL || *end != 0 ||
			    pid <= 0)
				continue;
			snprintf(comm_path, sizeof(comm_path),
				 "/proc/%ld/comm", pid);
			comm_fd = open(comm_path, O_RDONLY | O_CLOEXEC);
			if (comm_fd < 0)
				continue;
			comm_n = read(comm_fd, comm, sizeof(comm) - 1);
			close(comm_fd);
			if (comm_n <= 0)
				continue;
			comm[comm_n] = 0;
			while (comm_n > 0 &&
			       (comm[comm_n - 1] == '\n' ||
				comm[comm_n - 1] == '\r'))
				comm[--comm_n] = 0;
			if (strncmp(comm, "kfd-hold", 8) != 0)
				continue;
			pidfd = (int)syscall(__NR_pidfd_open, (pid_t)pid, 0);
			if (pidfd < 0) {
				rep.scan_errors++;
				continue;
			}
			rep.sources++;
			snprintf(fd_dir_path, sizeof(fd_dir_path),
				 "/proc/%ld/fd", pid);
			fd_dir = opendir(fd_dir_path);
			if (fd_dir == NULL) {
				rep.scan_errors++;
				close(pidfd);
				continue;
			}
			while ((fe = readdir(fd_dir)) != NULL) {
				char *fend = NULL;
				long fdnum = strtol(fe->d_name, &fend, 10);
				int dupfd;

				if (fe->d_name[0] == 0 || fend == NULL ||
				    *fend != 0 || fdnum < 3)
					continue;
				dupfd = (int)syscall(__NR_pidfd_getfd, pidfd,
						     (unsigned int)fdnum, 0);
				if (dupfd >= 0)
					rep.copied++;
				else
					rep.errors++;
			}
			closedir(fd_dir);
			close(pidfd);
		}
		closedir(proc);
	}
	(void)write(report_fd, &rep, sizeof(rep));
	close(report_fd);
	{
		sigset_t term_set;

		sigemptyset(&term_set);
		sigaddset(&term_set, SIGTERM);
		for (;;) {
			int sig = sigwaitinfo(&term_set, NULL);

			if (sig == SIGTERM)
				root_keeper_handle_shutdown();
		}
	}
}

static int read_file(const char *path, char *buf, size_t cap)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	ssize_t n;

	if (fd < 0)
		return -1;
	n = read(fd, buf, cap - 1);
	close(fd);
	if (n < 0)
		return -1;
	buf[n] = 0;
	return (int)n;
}

static void read_val(const char *tag, const char *path)
{
	char b[4096];
	int n = read_file(path, b, sizeof(b));

	if (n < 0) {
		logline("%s=ERR%d\n", tag, errno);
		return;
	}
	while (n > 0 && (b[n - 1] == '\n' || b[n - 1] == '\r'))
		b[--n] = 0;
	if (n > 1000)
		b[1000] = 0;
	logline("%s=%s\n", tag, b);
}

static int write_enforce(const char *value)
{
	int fd = open("/sys/fs/selinux/enforce", O_WRONLY | O_CLOEXEC);
	int err = 0;
	size_t len = strlen(value);

	if (fd < 0)
		return errno;
	if (write(fd, value, len) != (ssize_t)len)
		err = errno ? errno : EIO;
	close(fd);
	return err;
}

static int module_live(char *line, size_t cap, int *readable)
{
	FILE *f = fopen("/proc/modules", "r");
	char l[512];
	int live = 0;

	if (readable != NULL)
		*readable = 0;
	if (line != NULL && cap > 0)
		line[0] = 0;
	if (f == NULL)
		return 0;
	if (readable != NULL)
		*readable = 1;
	while (fgets(l, sizeof(l), f) != NULL) {
		if (!strncmp(l, "kernelsu ", 9)) {
			if (line != NULL && cap > 0) {
				snprintf(line, cap, "%s", l);
				while (strlen(line) &&
				       (line[strlen(line) - 1] == '\n' ||
					line[strlen(line) - 1] == '\r'))
					line[strlen(line) - 1] = 0;
			}
			if (strstr(l, " Live"))
				live = 1;
			break;
		}
	}
	fclose(f);
	return live;
}

/* KernelSU drives its fd handshake through reboot(0xdeadbeef,
 * 0xcafebabe, 0, &fd).  When kernelsu.ko is live this returns a control
 * fd even under Enforcing where u:r:kernel:s0 has no proc_modules read
 * permission; when it is absent the normal reboot syscall returns -EINVAL
 * for the unknown magic without side effects. */
static int ksu_reboot_probe(void)
{
	int fd = -1;

	errno = 0;
	(void)syscall(SYS_reboot, 0xdeadbeefU, 0xcafebabeU, 0U, &fd);
	if (fd >= 0) {
		(void)close(fd);
		return 1;
	}
	return 0;
}

static int probe_module_state(char *line, size_t cap, const char **source,
			      int *proc_readable_out, int *probe_out)
{
	int proc_readable = 0;
	int proc_live = module_live(line, cap, &proc_readable);
	int probe = 0;
	int live = proc_live;
	const char *src = "none";

	if (proc_live) {
		src = "proc_modules";
	} else if (proc_readable) {
		/* /proc/modules is readable and says kernelsu is not live.
		 * Do not churn the KernelSU control-fd handshake every 100ms
		 * during late-load polling; only use the reboot-magic probe
		 * when proc_modules is denied (Enforcing). */
		src = (line != NULL && line[0] != 0) ? "ksu_coming" : "none";
	} else {
		probe = ksu_reboot_probe();
		if (probe) {
			g_ksu_probe_observed = 1;
			live = 1;
			src = "ksu_reboot_probe";
			if (line != NULL && cap > 0)
				snprintf(line, cap,
					 "kernelsu (ksu_reboot_probe)");
		} else {
			src = "denied";
		}
	}
	if (source != NULL)
		*source = src;
	if (proc_readable_out != NULL)
		*proc_readable_out = proc_readable;
	if (probe_out != NULL)
		*probe_out = probe;
	return live;
}

static char g_ksud_hint[512];

static int find_ksud(char *out, size_t cap, const char *package)
{
	glob_t g;
	char pattern[512];
	static const char *const libdirs[] = { "arm64", "arm64-v8a" };

	/* 6.6.139 adaptation: prefer the ksud staged next to the marker. */
	if (g_ksud_hint[0] && access(g_ksud_hint, X_OK) == 0) {
		snprintf(out, cap, "%s", g_ksud_hint);
		return 0;
	}
	for (unsigned int d = 0; d < 2; d++) {
		memset(&g, 0, sizeof(g));
		snprintf(pattern, sizeof(pattern),
			 "/data/app/*/%s-*/lib/%s/libksud.so",
			 package, libdirs[d]);
		if (glob(pattern, 0, NULL, &g) == 0) {
			for (size_t i = 0; i < g.gl_pathc; i++) {
				struct stat st;

				if (stat(g.gl_pathv[i], &st) == 0 &&
				    st.st_size > 1024 * 1024) {
					snprintf(out, cap, "%s", g.gl_pathv[i]);
					globfree(&g);
					return 0;
				}
			}
		}
		globfree(&g);
	}
	/* Fallback for managers whose ksud is stored under an obfuscated
	 * library name (SukiSU Nova ships it as libqcetmsgjuw.so). */
	for (unsigned int d = 0; d < 2; d++) {
		const char *best = NULL;
		off_t best_sz = 0;

		memset(&g, 0, sizeof(g));
		snprintf(pattern, sizeof(pattern),
			 "/data/app/*/%s-*/lib/%s/*.so", package, libdirs[d]);
		if (glob(pattern, 0, NULL, &g) == 0) {
			for (size_t i = 0; i < g.gl_pathc; i++) {
				struct stat st;

				if (stat(g.gl_pathv[i], &st) == 0 &&
				    st.st_size > 1024 * 1024 &&
				    st.st_size > best_sz) {
					best_sz = st.st_size;
					best = g.gl_pathv[i];
				}
			}
			if (best != NULL) {
				if (g_ksud_hint[0]) {
					FILE *fi = fopen(best, "rb");
					FILE *fo = fi ? fopen(g_ksud_hint, "wb") : NULL;

					if (fi != NULL && fo != NULL) {
						char cbuf[65536];
						size_t nr;
						int bad = 0;

						while ((nr = fread(cbuf, 1, sizeof(cbuf), fi)) > 0) {
							if (fwrite(cbuf, 1, nr, fo) != nr) {
								bad = 1;
								break;
							}
						}
						if (fflush(fo) != 0 || fsync(fileno(fo)) != 0)
							bad = 1;
						fclose(fi);
						fclose(fo);
						if (!bad) {
							chmod(g_ksud_hint, 0755);
							snprintf(out, cap, "%s", g_ksud_hint);
							globfree(&g);
							return 0;
						}
						unlink(g_ksud_hint);
					} else {
						if (fi != NULL)
							fclose(fi);
						if (fo != NULL)
							fclose(fo);
					}
				}
				snprintf(out, cap, "%s", best);
				globfree(&g);
				return 0;
			}
		}
		globfree(&g);
	}
	if (access("/data/adb/ksud", X_OK) == 0) {
		snprintf(out, cap, "/data/adb/ksud");
		return 0;
	}
	return -1;
}

/*
 * FinaSU v2.0.4+ splits the android17-6.18 module by KMI generation:
 * android17-6.18-kg5_kernelsu.ko / android17-6.18-kg6_kernelsu.ko.
 * For a release like 6.18.21-android17-5-g... the generation is the
 * "-android17-5-" component, and ksud expects android17-6.18-kg5.
 */
static int derive_kmi(const char *rel, char *out, size_t cap)
{
	int maj = 0, min = 0, android = 0, gen = -1;
	const char *p = strstr(rel, "-android");
	int kg;

	if (sscanf(rel, "%d.%d", &maj, &min) != 2 || p == NULL)
		return -1;
	if (sscanf(p, "-android%d-%d-", &android, &gen) != 2) {
		if (sscanf(p, "-android%d-", &android) != 1)
			return -1;
		gen = -1;
	}
	if (android == 17 && maj == 6 && min == 18) {
		/* FinaSU generation split list for android17-6.18: {5, 6}: pick
		 * the largest generation <= current, latest when unknown. */
		if (gen < 0)
			kg = 6;
		else if (gen >= 6)
			kg = 6;
		else if (gen >= 5)
			kg = 5;
		else
			kg = 5;
	} else {
		kg = (gen < 0 || gen < 5) ? 5 : (gen > 6 ? 6 : gen);
	}
	/* SukiSU Ultra 4.3.0-r2 embeds base-KMI modules
	 * (android15-6.6_kernelsu.ko etc.), not -kgN variants. */
	(void)kg;
	snprintf(out, cap, "android%d-%d.%d", android, maj, min);
	return 0;
}

static int run_cmd_log(const char *tag, const char *path, char *const argv[],
		       int timeout_ms)
{
	int pipefd[2] = { -1, -1 };
	pid_t pid;
	int st = 0, done = 0;
	char out[2048];
	size_t out_len = 0;

	if (pipe(pipefd) != 0)
		return -1;
	/* Keep the pipe write end clear of fd 0..2 so dup2/close cannot
	 * close stdout/stderr in the child. */
	if (pipefd[0] <= 2 || pipefd[1] <= 2) {
		int hi0 = fcntl(pipefd[0], F_DUPFD_CLOEXEC, 3);
		int hi1 = fcntl(pipefd[1], F_DUPFD_CLOEXEC, 3);

		if (hi0 >= 0 && hi1 >= 0) {
			close(pipefd[0]);
			close(pipefd[1]);
			pipefd[0] = hi0;
			pipefd[1] = hi1;
		} else {
			if (hi0 >= 0)
				close(hi0);
			if (hi1 >= 0)
				close(hi1);
		}
	}
	pid = fork();
	if (pid == 0) {
		setenv("PATH",
		       "/system/bin:/system/xbin:/vendor/bin:/sbin:/data/adb/ksu/bin",
		       1);
		setenv("HOME", "/", 1);
		setenv("ANDROID_ROOT", "/system", 1);
		setenv("ANDROID_DATA", "/data", 1);
		if (pipefd[0] != 0 && pipefd[0] != 1 && pipefd[0] != 2)
			close(pipefd[0]);
		if (pipefd[1] > 2) {
			dup2(pipefd[1], 1);
			dup2(pipefd[1], 2);
			close(pipefd[1]);
		}
		execv(path, argv);
		_exit(127);
	}
	close(pipefd[1]);
	if (pid < 0) {
		close(pipefd[0]);
		return -1;
	}
	(void)fcntl(pipefd[0], F_SETFL,
		    fcntl(pipefd[0], F_GETFL, 0) | O_NONBLOCK);
	{
		int reaped = 0;
		int wait_error = 0;

		for (int t = 0; t < timeout_ms / 2; t++) {
			pid_t w;
			char buf[512];
			ssize_t n;

			do {
				w = waitpid(pid, &st, WNOHANG);
			} while (w < 0 && errno == EINTR);
			while ((n = read(pipefd[0], buf, sizeof(buf))) > 0) {
				if (out_len + (size_t)n < sizeof(out) - 1) {
					memcpy(out + out_len, buf, (size_t)n);
					out_len += (size_t)n;
				}
			}
			if (w == pid) {
				done = 1;
				reaped = 1;
				break;
			}
			if (w < 0) {
				wait_error = errno;
				break;
			}
			usleep(2000);
		}
		if (!done && !reaped) {
			int kill_rc;
			int kill_errno;
			pid_t rw;

			/* A timed-out command must not keep running.  Reap
			 * with bounded WNOHANG polling: SIGKILL cannot finish
			 * a child stuck in uninterruptible D state, so a
			 * blocking waitpid(pid, &st, 0) here could hang the
			 * helper until the outer 120s timeout. */
			errno = 0;
			kill_rc = kill(pid, SIGKILL);
			kill_errno = kill_rc == 0 ? 0 : errno;
			reaped = 0;
			for (int r = 0; r < 100; r++) {
				rw = waitpid(pid, &st, WNOHANG);
				if (rw == pid) {
					reaped = 1;
					break;
				}
				if (rw < 0) {
					if (errno == EINTR)
						continue;
					break;
				}
				usleep(10000);
			}
			logline("%s_TIMEOUT pid=%d wait_errno=%d kill_rc=%d kill_errno=%d reaped=%d\n",
				tag, (int)pid, wait_error, kill_rc,
				kill_errno, reaped);
		}
	}
	{
		char buf[512];
		ssize_t n;

		while ((n = read(pipefd[0], buf, sizeof(buf))) > 0) {
			if (out_len + (size_t)n < sizeof(out) - 1) {
				memcpy(out + out_len, buf, (size_t)n);
				out_len += (size_t)n;
			}
		}
		if (out_len > 0) {
			out[out_len] = 0;
			while (out_len > 0 &&
			       (out[out_len - 1] == '\n' ||
				out[out_len - 1] == '\r'))
				out[--out_len] = 0;
			if (out_len > 0)
				logline("%s_OUT=%s\n", tag, out);
		}
	}
	close(pipefd[0]);
	logline("%s_DONE=%d RC=%d\n", tag, done,
		done && WIFEXITED(st) ? WEXITSTATUS(st) : -1);
	return done ? (WIFEXITED(st) ? WEXITSTATUS(st) : -1) : -2;
}

static int files_identical(const char *a, const char *b)
{
	static char ba[65536], bb[65536];
	struct stat sa, sb;
	int fa, fb, same = 1;

	if (stat(a, &sa) != 0 || stat(b, &sb) != 0 ||
	    !S_ISREG(sa.st_mode) || sa.st_size != sb.st_size)
		return 0;
	fa = open(a, O_RDONLY | O_CLOEXEC);
	if (fa < 0)
		return 0;
	fb = open(b, O_RDONLY | O_CLOEXEC);
	if (fb < 0) {
		close(fa);
		return 0;
	}
	for (;;) {
		ssize_t na = read(fa, ba, sizeof(ba));
		ssize_t nb;

		if (na < 0) {
			same = 0;
			break;
		}
		nb = read(fb, bb, sizeof(bb));
		if (nb != na) {
			same = 0;
			break;
		}
		if (na == 0)
			break;
		if (memcmp(ba, bb, (size_t)na) != 0) {
			same = 0;
			break;
		}
	}
	close(fa);
	close(fb);
	return same;
}

static int install_ksud_if_needed(const char *ksud)
{
	char tmp[256];
	FILE *in, *out;
	char b[65536];
	size_t r;
	int write_failed = 0;

	/* Repair /data/adb/ksu if an older manager left a symlink/file. */
	{
		static const char *const dirs[] = { "/data/adb/ksu",
						    "/data/adb/ksu/bin" };
		for (unsigned int i = 0; i < 2; i++) {
			struct stat st;
			if (lstat(dirs[i], &st) == 0 && !S_ISDIR(st.st_mode)) {
				char bak[256];
				snprintf(bak, sizeof(bak), "%s.bak", dirs[i]);
				if (rename(dirs[i], bak) != 0)
					unlink(dirs[i]);
			}
		}
	}
	mkdir("/data/adb", 0755);
	mkdir("/data/adb/ksu", 0755);
	mkdir("/data/adb/ksu/bin", 0755);

	if (strcmp(ksud, "/data/adb/ksud") != 0 &&
	    access("/data/adb/ksud", F_OK) == 0 &&
	    files_identical(ksud, "/data/adb/ksud")) {
		chmod("/data/adb/ksud", 0755);
		logline("KSUD_PRESENT /data/adb/ksud unchanged\n");
		return 0;
	}
	if (strcmp(ksud, "/data/adb/ksud") == 0) {
		if (access("/data/adb/ksud", X_OK) == 0) {
			logline("KSUD_PRESENT /data/adb/ksud\n");
			return 0;
		}
	}
	in = fopen(ksud, "rb");
	if (!in) {
		logline("KSUD_INSTALL_FAIL errno=%d\n", errno);
		return -1;
	}
	snprintf(tmp, sizeof(tmp), "/data/adb/ksud.new");
	out = fopen(tmp, "wb");
	if (!out) {
		fclose(in);
		logline("KSUD_INSTALL_FAIL errno=%d\n", errno);
		return -1;
	}
	while ((r = fread(b, 1, sizeof(b), in)) > 0) {
		if (fwrite(b, 1, r, out) != r) {
			write_failed = 1;
			break;
		}
	}
	if (fflush(out) != 0 || fsync(fileno(out)) != 0)
		write_failed = 1;
	if (fclose(out) != 0)
		write_failed = 1;
	fclose(in);
	if (write_failed) {
		unlink(tmp);
		logline("KSUD_INSTALL_WRITE_FAIL errno=%d\n", errno);
		return -1;
	}
	chmod(tmp, 0755);
	if (rename(tmp, "/data/adb/ksud") != 0) {
		logline("KSUD_INSTALL_RENAME_FAIL errno=%d\n", errno);
		return -1;
	}
	logline("KSUD_INSTALLED from %s\n", ksud);
	return 0;
}

/* Return the value of a build property from common prop files, falling
 * back to /system/bin/getprop (the UMH environment has /system/bin PATH). */
static int read_prop_value(const char *key, char *out, size_t cap)
{
	static const char *const paths[] = {
		"/my_product/build.prop",
		"/system/build.prop",
		"/vendor/build.prop",
		"/product/build.prop",
		"/odm/etc/build.prop",
	};
	size_t klen = strlen(key);
	unsigned int i;

	out[0] = 0;
	for (i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
		FILE *f = fopen(paths[i], "re");
		char line[1024];

		if (f == NULL)
			continue;
		while (fgets(line, sizeof(line), f) != NULL) {
			char *v;
			size_t n;

			if (strncmp(line, key, klen) != 0 ||
			    line[klen] != '=')
				continue;
			v = line + klen + 1;
			n = strcspn(v, "\r\n");
			if (n >= cap)
				n = cap - 1;
			memcpy(out, v, n);
			out[n] = 0;
			fclose(f);
			return n > 0 ? 0 : -1;
		}
		fclose(f);
	}
	{
		char cmd[128];
		FILE *p;

		snprintf(cmd, sizeof(cmd),
			 "getprop %s 2>/dev/null", key);
		p = popen(cmd, "r");
		if (p != NULL) {
			if (fgets(out, (int)cap, p) != NULL) {
				size_t n = strcspn(out, "\r\n");

				out[n] = 0;
				pclose(p);
				return n > 0 ? 0 : -1;
			}
			pclose(p);
		}
	}
	return -1;
}

static int str_contains_ci(const char *haystack, const char *needle)
{
	size_t nlen = strlen(needle);

	if (nlen == 0)
		return 1;
	for (; *haystack != 0; haystack++) {
		size_t i;

		for (i = 0; i < nlen; i++) {
			char a = haystack[i];
			char b = needle[i];

			if (a >= 'A' && a <= 'Z')
				a = (char)(a - 'A' + 'a');
			if (b >= 'A' && b <= 'Z')
				b = (char)(b - 'A' + 'a');
			if (a != b)
				break;
		}
		if (i == nlen)
			return 1;
	}
	return 0;
}

/* OnePlus devices default to unloading the vendor kernel security guard
 * after KernelSU is live (same behavior as onekeyjb's
 * "越狱后卸载内核安全防护").  OPPO/realme/other brands stay opt-in. */
static int device_oneplus_default(void)
{
	char brand[128] = "";
	char model[128] = "";

	(void)read_prop_value("ro.product.brand", brand, sizeof(brand));
	(void)read_prop_value("ro.product.model", model, sizeof(model));
	if (brand[0] == 0)
		(void)read_prop_value("ro.product.manufacturer", brand,
				      sizeof(brand));
	return str_contains_ci(brand, "oneplus") ||
	       str_contains_ci(model, "PYB110");
}

static int unload_guard_enabled(int argc, char **argv)
{
	const char *env = getenv("UAR_UNLOAD_GUARD");
	int i;

	for (i = 2; i < argc; i++) {
		if (strcmp(argv[i], "--unload-guard") == 0 ||
		    strcmp(argv[i], "unload_guard=1") == 0 ||
		    strcmp(argv[i], "unload-guard=1") == 0)
			return 1;
		if (strcmp(argv[i], "--no-unload-guard") == 0 ||
		    strcmp(argv[i], "unload_guard=0") == 0 ||
		    strcmp(argv[i], "unload-guard=0") == 0)
			return 0;
	}
	if (env != NULL && env[0] != 0) {
		if (strcmp(env, "1") == 0 || strcmp(env, "true") == 0 ||
		    strcmp(env, "yes") == 0)
			return 1;
		if (strcmp(env, "0") == 0 || strcmp(env, "false") == 0 ||
		    strcmp(env, "no") == 0)
			return 0;
	}
	return device_oneplus_default();
}

static void unload_kernel_guard(int argc, char **argv)
{
	int want = unload_guard_enabled(argc, argv);
	long rc;
	int err;

	if (!want) {
		logline("UNLOAD_GUARD=disabled\n");
		return;
	}
	/* Do not rely on /proc/modules or the module_live() readback: after a
	 * fresh late-load SELinux may already be enforcing and deny those reads.
	 * delete_module() returns ENOENT when the module is not loaded. */
	errno = 0;
	rc = syscall(SYS_delete_module, UNLOAD_GUARD_MODULE, O_NONBLOCK);
	err = errno;
	if (rc == 0) {
		logline("UNLOAD_GUARD=ok module=%s\n",
			UNLOAD_GUARD_MODULE);
	} else if (err == ENOENT) {
		logline("UNLOAD_GUARD=absent module=%s errno=%d\n",
			UNLOAD_GUARD_MODULE, err);
	} else {
		logline("UNLOAD_GUARD=fail module=%s rc=%ld errno=%d\n",
			UNLOAD_GUARD_MODULE, rc, err);
	}
}

static int tmp_clean_remove_path(const char *path, int depth)
{
	struct stat st;

	if (lstat(path, &st) != 0)
		return errno == ENOENT ? 0 : -1;
	if (S_ISDIR(st.st_mode)) {
		DIR *d;
		struct dirent *de;
		int rc = 0;

		if (depth > 8)
			return -1;
		d = opendir(path);
		if (!d)
			return -1;
		while ((de = readdir(d)) != NULL) {
			char child[1024];

			if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
				continue;
			if (snprintf(child, sizeof(child), "%s/%s", path,
				     de->d_name) >= (int)sizeof(child)) {
				rc = -1;
				continue;
			}
			if (tmp_clean_remove_path(child, depth + 1) != 0)
				rc = -1;
		}
		closedir(d);
		if (rmdir(path) != 0)
			rc = -1;
		return rc;
	}
	return unlink(path) == 0 ? 0 : -1;
}

/* Route 8 (marker in the app's private dir) has no shell/Shizuku cleanup
 * step afterwards; once FinaSU late-load restores Enforcing this uid-0
 * helper is still in u:r:untrusted_app and loses write access to
 * /data/local/tmp.  Remove staged files now while SELinux is still
 * permissive (route 7 keeps its staging/marker under /data/local/tmp and
 * cleans up after run.sh finishes, so skip when the marker lives there). */
static void clean_local_tmp(void)
{
	DIR *d = opendir("/data/local/tmp");
	struct dirent *de;
	int removed = 0, failed = 0, kept = 0, first_err = 0;

	if (!d) {
		logline("TMP_CLEAN open_fail errno=%d\n", errno);
		return;
	}
	while ((de = readdir(d)) != NULL) {
		char path[1024];

		if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
			continue;
		if (!strcmp(de->d_name, "dalvik-cache")) {
			kept++;
			continue;
		}
		if (snprintf(path, sizeof(path), "/data/local/tmp/%s",
			     de->d_name) >= (int)sizeof(path)) {
			failed++;
			continue;
		}
		if (tmp_clean_remove_path(path, 0) == 0) {
			removed++;
		} else {
			if (!first_err)
				first_err = errno;
			failed++;
		}
	}
	closedir(d);
	logline("TMP_CLEAN removed=%d kept_dalvik=%d failed=%d errno=%d\n",
		removed, kept, failed, first_err);
}

int main(int argc, char **argv)
{
	const char *marker = argc > 1 ? argv[1] : DEFAULT_MARKER;
	const char *slash = strrchr(marker, '/');
	const char *package_env = getenv("KSU_PACKAGE");
	const char *package = package_env != NULL && package_env[0] != '\0'
			      ? package_env : DEFAULT_PACKAGE;
	char ksud[1024] = "";
	char mline[512] = "";
	char rel[256] = "";
	char kmi[128] = "";
	int live, have_kmi;

	g_helper_start_ms = helper_now_ms();
	if (slash != NULL) {
		size_t dlen = (size_t)(slash - marker + 1);

		if (dlen < sizeof(g_late_log) - 32) {
			snprintf(g_late_log, sizeof(g_late_log),
				 "%.*sksu_late_load.log", (int)dlen, marker);
		}
		if (dlen + 5 < sizeof(g_ksud_hint)) {
			snprintf(g_ksud_hint, sizeof(g_ksud_hint),
				 "%.*sksud", (int)dlen, marker);
		}
	}
	{
		int nullfd = open("/dev/null", O_RDWR | O_CLOEXEC);

		if (nullfd >= 0) {
			if (fcntl(STDIN_FILENO, F_GETFD) < 0)
				dup2(nullfd, STDIN_FILENO);
			if (fcntl(STDOUT_FILENO, F_GETFD) < 0)
				dup2(nullfd, STDOUT_FILENO);
			if (fcntl(STDERR_FILENO, F_GETFD) < 0)
				dup2(nullfd, STDERR_FILENO);
			if (nullfd > 2)
				close(nullfd);
		}
	}
	logfd = open(marker, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0666);
	if (logfd >= 0 && logfd <= 2) {
		int hi = fcntl(logfd, F_DUPFD_CLOEXEC, 3);

		if (hi >= 0) {
			close(logfd);
			logfd = hi;
		}
	}
	if (logfd >= 0)
		(void)fchmod(logfd, 0666);
	if (logfd >= 0 && ftruncate(logfd, (off_t)MARKER_MAP_SIZE) == 0) {
		void *mapped = mmap(NULL, MARKER_MAP_SIZE,
				    PROT_READ | PROT_WRITE, MAP_SHARED,
				    logfd, 0);

		if (mapped != MAP_FAILED) {
			/* Fault all pages while still permissive. */
			memset(mapped, 0, MARKER_MAP_SIZE);
			marker_map = mapped;
			marker_map_used = 0;
		}
	}
	logline("KSU_HELPER_START pid=%d uid=%u euid=%u\n",
		(int)getpid(), (unsigned)getuid(), (unsigned)geteuid());
	logline("KSU_PACKAGE=%s\n", package);
	if (!valid_manager_package(package)) {
		logline("KSU_PACKAGE_INVALID\n");
		shrink_marker_file();
		return 1;
	}
	read_val("CTX", "/proc/self/attr/current");
	read_val("ENFORCE_BEFORE", "/sys/fs/selinux/enforce");
	{
		char statbuf[8192];

		if (read_file("/proc/self/status", statbuf,
			      sizeof(statbuf)) > 0)
			logline("STATUS_BEGIN\n%sSTATUS_END\n", statbuf);
	}
	if (strncmp(marker, "/data/local/tmp/", 16) != 0)
		clean_local_tmp();

	{
		const char *src = "none";
		int proc_readable = 0, probe = 0;

		live = probe_module_state(mline, sizeof(mline), &src,
					  &proc_readable, &probe);
		logline("MODULE_LIVE_BEFORE=%d %s\n", live, mline);
		logline("MODULE_SOURCE_BEFORE=%s proc_readable=%d probe=%d\n",
			src, proc_readable, probe);
	}

	g_panic_probe_fd = open("/proc/sys/kernel/panic_on_oops",
				O_WRONLY | O_CLOEXEC);
	if (g_panic_probe_fd >= 0) {
		int pe = 0;

		(void)lseek(g_panic_probe_fd, 0, SEEK_SET);
		if (write(g_panic_probe_fd, "0\n", 2) != 2)
			pe = errno;
		logline("PANIC_ON_OOPS_DISABLE errno=%d\n", pe);
	}
	if (find_ksud(ksud, sizeof(ksud), package) != 0) {
		logline("KSUD_FIND_FAIL\n");
		logline("RESULT=KSUD_MISSING\n");
		shrink_marker_file();
		return 1;
	}
	logline("KSUD_PATH=%s\n", ksud);
	{
		int keeper_pipe[2] = { -1, -1 };
		pid_t keeper_child = -1;

		if (pipe(keeper_pipe) == 0) {
			keeper_child = fork();
			if (keeper_child == 0) {
				close(keeper_pipe[0]);
				if (logfd >= 3)
					close(logfd);
				logfd = -1;
				if (marker_map != NULL) {
					(void)munmap(marker_map, MARKER_MAP_SIZE);
					marker_map = NULL;
				}
				root_keeper_child(keeper_pipe[1]);
				_exit(0);
			}
			if (keeper_child > 0) {
				close(keeper_pipe[1]);
				keeper_pipe[1] = -1;
			} else {
				logline("ROOT_KEEPER=fail reason=fork errno=%d\n", errno);
				close(keeper_pipe[0]);
				keeper_pipe[0] = -1;
				close(keeper_pipe[1]);
				keeper_pipe[1] = -1;
			}
		} else {
			logline("ROOT_KEEPER=fail reason=pipe errno=%d\n", errno);
		}
		{
			char *vargv[] = { ksud, "--version", NULL };

			run_cmd_log("KSUD_VERSION", ksud, vargv, 5000);
		}
		/* Keep the pipe descriptors alive until just before late-load. */
		if (keeper_pipe[0] >= 0) {
			struct root_keeper_report rep;
			struct pollfd pfd;
			ssize_t got = -1;

			memset(&rep, 0, sizeof(rep));
			pfd.fd = keeper_pipe[0];
			pfd.events = POLLIN;
			/* App-domain keepers can hold thousands of parked
			 * decoy descriptors; allow pidfd_getfd time to copy
			 * them before the late-load enforcing switch. */
			if (poll(&pfd, 1, 20000) > 0)
				got = read(keeper_pipe[0], &rep,
					   sizeof(rep));
			close(keeper_pipe[0]);
			keeper_pipe[0] = -1;
			if (got == (ssize_t)sizeof(rep)) {
				logline("ROOT_KEEPER=held held=%lld pids=%lld errors=%lld scan_errors=%lld child_pid=%d\n",
					rep.copied, rep.sources, rep.errors,
					rep.scan_errors, (int)keeper_child);
			} else {
				logline("ROOT_KEEPER=fail read=%zd errno=%d child_pid=%d\n",
					got, errno, (int)keeper_child);
			}
		}
	}

	if (read_file("/proc/sys/kernel/osrelease", rel, sizeof(rel)) <= 0) {
		FILE *u = popen("uname -r", "r");

		if (u != NULL) {
			if (fgets(rel, sizeof(rel), u) != NULL) {
				/* keep */
			}
			pclose(u);
		}
	}
	while (strlen(rel) &&
	       (rel[strlen(rel) - 1] == '\n' ||
		rel[strlen(rel) - 1] == '\r'))
		rel[strlen(rel) - 1] = 0;
	logline("RELEASE=%s\n", rel);
	have_kmi = derive_kmi(rel, kmi, sizeof(kmi)) == 0;
	if (strcmp(package, OFFICIAL_KSU_PACKAGE) == 0)
		have_kmi = 0;
	logline("KMI=%s have=%d\n", have_kmi ? kmi : "(auto)", have_kmi);

	/* Finishing steps that only touch /data/adb are done while SELinux is
	 * still permissive: loading kernelsu.ko makes KernelSU flip SELinux to
	 * enforcing, after which a u:r:kernel:s0 helper can be denied writes to
	 * app-private marker files and /data/adb. */
	logline("HELPER_PHASE pre_install=%llums\n",
		(unsigned long long)(helper_now_ms() - g_helper_start_ms));
	(void)install_ksud_if_needed(ksud);
	if (access("/data/adb/ksu/bin/su", F_OK) != 0) {
		if (symlink("/data/adb/ksud", "/data/adb/ksu/bin/su") == 0)
			logline("SYMLINK_SU=ok\n");
		else
			logline("SYMLINK_SU_FAIL errno=%d\n", errno);
	}
	if (access("/data/adb/ksu/bin/ksud", F_OK) != 0) {
		if (symlink("/data/adb/ksud", "/data/adb/ksu/bin/ksud") == 0)
			logline("SYMLINK_KSUD=ok\n");
		else
			logline("SYMLINK_KSUD_FAIL errno=%d\n", errno);
	}
	logline("HELPER_PHASE pre_late_load=%llums\n",
		(unsigned long long)(helper_now_ms() - g_helper_start_ms));

	if (!live) {
		pid_t pid;

		logline("LATE_LOAD_BEGIN\n");
		unlink(g_late_log);
		pid = fork();
		if (pid == 0) {
			int lf = open(g_late_log, O_WRONLY | O_CREAT |
				      O_TRUNC | O_CLOEXEC, 0666);

			if (lf >= 0) {
				dup2(lf, 1);
				dup2(lf, 2);
				close(lf);
			}
			setenv("PATH",
			       "/system/bin:/system/xbin:/vendor/bin:/sbin:/data/adb/ksu/bin",
			       1);
			setenv("HOME", "/", 1);
			setenv("ANDROID_ROOT", "/system", 1);
			setenv("ANDROID_DATA", "/data", 1);
			if (have_kmi) {
				execl(ksud, ksud, "late-load", "--allow-shell",
				      "--kmi", kmi, "--package-name",
				      package, (char *)NULL);
			} else {
				execl(ksud, ksud, "late-load", "--allow-shell",
				      "--package-name", package,
				      (char *)NULL);
			}
			_exit(127);
		}
		if (pid < 0) {
			logline("LATE_LOAD_FORK_FAIL errno=%d\n", errno);
		} else {
			int st = 0;

			/* FinaSU late-load daemonizes early; poll for the
			 * module becoming Live instead of only waiting for
			 * the immediate parent process.  probe_module_state
			 * falls back to the KernelSU reboot-magic probe when
			 * Enforcing denies /proc/modules to u:r:kernel:s0. */
			for (int t = 0; t < 6000; t++) {
				pid_t w = waitpid(pid, &st, WNOHANG);
				const char *src = "none";
				int proc_readable = 0, probe = 0;
				int live_now = probe_module_state(
					mline, sizeof(mline), &src,
					&proc_readable, &probe);

				if (live_now) {
					live = 1;
					logline("LATE_LOAD_LIVE t=%dms source=%s proc_readable=%d probe=%d line=%s\n",
						t * 5, src, proc_readable,
						probe, mline);
					break;
				}
				if (w == pid && t > 80) {
					logline("LATE_LOAD_EXITED rc=%d t=%dms\n",
						WIFEXITED(st) ? WEXITSTATUS(st) : -1,
						t * 5);
					pid = -1;
				}
				if (pid == -1 && t > 200 && proc_readable)
					break;
				usleep(5000);
			}
			if (pid > 0) {
				pid_t w = waitpid(pid, &st, WNOHANG);

				if (w == pid)
					logline("LATE_LOAD_EXIT rc=%d\n",
						WIFEXITED(st) ? WEXITSTATUS(st) : -1);
				else
					logline("LATE_LOAD_STILL_RUNNING\n");
			}
		}
		{
			char lb[4096];
			int n = read_file(g_late_log, lb, sizeof(lb));

			if (n > 0)
				logline("LATE_LOAD_LOG_BEGIN\n%s\nLATE_LOAD_LOG_END\n",
					lb);
		}
		{
			/* Under Enforcing, reading /proc/modules is denied;
			 * probe_module_state falls back to the KernelSU
			 * reboot-magic fd probe so module state stays valid. */
			const char *src = "none";
			int proc_readable = 0, probe = 0;
			int live_now = probe_module_state(
				mline, sizeof(mline), &src,
				&proc_readable, &probe);

			if (live_now)
				live = 1;
			logline("MODULE_LIVE_AFTER_LATE_LOAD=%d %s\n",
				live_now, mline);
			logline("MODULE_SOURCE_AFTER_LATE_LOAD=%s proc_readable=%d probe=%d\n",
				src, proc_readable, probe);
		}
	}
	/* Loading kernelsu.ko switches SELinux to enforcing.  Re-open the
	 * permissive window so the post-load ksud commands and marker writes
	 * below still work; Enforcing is restored at the end either way.
	 * This must not be gated on module_live(): reading /proc/modules can
	 * itself fail once Enforcing is active.  If kernel_t lacks setenforce
	 * under enforcing, the write fails and the caller detects completion
	 * via helper exit and helper logs may stop after LATE_LOAD_BEGIN
	 * (handled by uar_61821.c). */
	{
		char eb[32];
		int en;
		int read_errno;
		int reopen;

		errno = 0;
		en = read_file("/sys/fs/selinux/enforce", eb, sizeof(eb));
		read_errno = en > 0 ? 0 : errno;
		/* A failed read with EACCES already proves Enforcing is
		 * active and this domain cannot touch selinuxfs under it
		 * (route 8's helper stays in u:r:untrusted_app), so the old
		 * blind write("0") here could only fail with ERR13 and
		 * changed nothing.  Skip it in that case; keep the reopen
		 * for a privileged domain (route 7's u:r:kernel:s0 helper)
		 * where the value reads back as "1". */
		reopen = en > 0 ? (eb[0] != '0') : (read_errno != EACCES);

		if (reopen) {
			int e;
			char ea[32];
			int en2;

			if (en > 0) {
				while (en > 0 &&
				       (eb[en - 1] == '\n' ||
					eb[en - 1] == '\r'))
					eb[--en] = 0;
			} else {
				snprintf(eb, sizeof(eb), "ERR%d", read_errno);
			}
			e = write_enforce("0\n");
			en2 = read_file("/sys/fs/selinux/enforce", ea,
					sizeof(ea));
			if (en2 > 0) {
				while (en2 > 0 &&
				       (ea[en2 - 1] == '\n' ||
					ea[en2 - 1] == '\r'))
					ea[--en2] = 0;
			} else {
				snprintf(ea, sizeof(ea), "ERR%d", errno);
			}
			logline("ENFORCE_REOPEN_PERMISSIVE before=%s errno=%d after=%s\n",
				eb, e, ea);
			if (ea[0] == '0') {
				const char *src = "none";
				int proc_readable = 0, probe = 0;
				int live2 = probe_module_state(
					mline, sizeof(mline), &src,
					&proc_readable, &probe);

				logline("MODULE_LIVE_AFTER_REOPEN=%d %s\n",
					live2, mline);
				logline("MODULE_SOURCE_AFTER_REOPEN=%s proc_readable=%d probe=%d\n",
					src, proc_readable, probe);
				if (live2)
					live = 1;
			}
		} else if (en <= 0) {
			logline("ENFORCE_ALREADY_ENFORCING errno=%d\n",
				read_errno);
		}
	}

	if (live && access("/data/adb/ksud", X_OK) == 0) {
		char *argv_mark[] = { "/data/adb/ksud", "debug", "mark",
				      "refresh", NULL };
		char *argv_feat[] = { "/data/adb/ksud", "feature", "set",
				      "su_compat", "1", NULL };
		char *argv_kumnt[] = { "/data/adb/ksud", "feature", "set",
				       "kernel_umount", "1", NULL };
		char *argv_info[] = { "/data/adb/ksud", "debug", "info", NULL };

		run_cmd_log("KSUD_MARK_REFRESH", "/data/adb/ksud", argv_mark,
			    5000);
		run_cmd_log("KSUD_FEATURE_SU_COMPAT", "/data/adb/ksud",
			    argv_feat, 5000);
		run_cmd_log("KSUD_FEATURE_KERNEL_UMOUNT", "/data/adb/ksud",
			    argv_kumnt, 5000);
		run_cmd_log("KSUD_DEBUG_INFO", "/data/adb/ksud", argv_info,
			    5000);
	}
	/* Read module state and run the su probe while still in the permissive
	 * window: after restoring Enforcing, this uid-0 u:r:kernel:s0 helper can
	 * be denied /proc/modules and /system/bin/su access. */
	{
		const char *src = "none";
		int proc_readable = 0, probe = 0;
		int live_now = probe_module_state(mline, sizeof(mline), &src,
						  &proc_readable, &probe);

		if (!live_now && g_ksu_probe_observed && !proc_readable) {
			live_now = 1;
			src = "ksu_reboot_probe_cached";
			snprintf(mline, sizeof(mline),
				 "kernelsu (ksu_reboot_probe)");
		}
		if (live_now)
			live = 1;
		logline("MODULE_LIVE_FINAL=%d %s\n", live_now, mline);
		logline("MODULE_SOURCE_FINAL=%s proc_readable=%d probe=%d live_sticky=%d\n",
			src, proc_readable, probe, live);
	}
	{
		struct stat st;

		if (stat("/system/bin/su", &st) == 0)
			logline("SYSTEM_SU size=%ld\n", (long)st.st_size);
		else
			logline("SYSTEM_SU_MISSING errno=%d\n", errno);
		if (access("/system/bin/su", X_OK) == 0) {
			char *a[] = { "/system/bin/su", "-c", "id", NULL };

			run_cmd_log("SU_SYSTEM_ID", "/system/bin/su", a, 5000);
		}
		if (access("/data/adb/ksu/bin/su", X_OK) == 0) {
			char *a[] = { "/data/adb/ksu/bin/su", "-c", "id",
				      NULL };

			run_cmd_log("SU_KSUBIN_ID", "/data/adb/ksu/bin/su", a,
				    5000);
		}
	}
	/* Optional post-jailbreak vendor guard unload (default on OnePlus). */
	unload_kernel_guard(argc, argv);
	{
		int pe = 0;

		if (g_panic_probe_fd >= 0) {
			(void)lseek(g_panic_probe_fd, 0, SEEK_SET);
			if (write(g_panic_probe_fd, "0\n", 2) != 2)
				pe = errno;
			close(g_panic_probe_fd);
			g_panic_probe_fd = -1;
		} else {
			pe = errno;
		}
		logline("PROC_PANIC_TEST errno=%d\n", pe);
	}
	{
		int final = -1;
		int last_errno = 0;

		/* Verify/restore the final SELinux state.  While permissive,
		 * the helper can read "0" and write "1\n" to selinuxfs; under
		 * Enforcing the read fails with EACCES for this app-domain
		 * helper, which by itself proves Enforcing is already active
		 * (permissive mode would allow the read and return "0").
		 * Only write when a read actually returned "0", so a normal
		 * route 8 run no longer emits a doomed ERR13 write attempt. */
		for (int i = 0; i < 5; i++) {
			char b[32];
			int rn;

			errno = 0;
			rn = read_file("/sys/fs/selinux/enforce", b, sizeof(b));
			if (rn > 0) {
				if (b[0] == '1') {
					final = 1;
					break;
				}
				if (b[0] == '0') {
					int e;

					final = 0;
					e = write_enforce("1\n");
					last_errno = e;
					logline("ENFORCE_RESTORE errno=%d\n", e);
					usleep(10000);
					continue;
				}
			}
			last_errno = errno;
			if (last_errno == EACCES) {
				final = 1;
				break;
			}
			usleep(10000);
		}
		if (final == 1)
			logline("ENFORCE_FINAL=1\n");
		else if (final == 0)
			logline("ENFORCE_FINAL=0 errno=%d\n", last_errno);
		else
			logline("ENFORCE_FINAL=unknown errno=%d\n", last_errno);
	}

	logline("RESULT=%s line=%s\n", live ? "KSU_LIVE" : "KSU_NOT_LIVE",
		mline);
	logline("HELPER_PHASE done=%llums\n",
		(unsigned long long)(helper_now_ms() - g_helper_start_ms));
	logline("KSU_HELPER_DONE\n");
	/* Shrink the pre-sized marker when still permissive; under Enforcing
	 * this fails and the trailing zeros are harmless to the line parser. */
	shrink_marker_file();
	if (logfd >= 0)
		close(logfd);
	return live ? 0 : 1;
}
