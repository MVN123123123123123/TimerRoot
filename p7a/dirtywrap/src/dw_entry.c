/*
 * DirtyWrap entry point for the merged binary.
 *
 * The app speaks one CLI: "--conf <profile> --protocol N <mode>". This file
 * gives the kTLS endgame that same surface, so the profile's "exploit" key
 * alone decides which loader runs, and it enforces the same start-up gates the
 * timer loader does (release, page size, exploit id) before anything writes to
 * a page cache.
 *
 * Modes, matching what the app and the porting harness send:
 *   target      print the identity block the app scans, write nothing
 *   selfcheck   re-read the profile and report the device facts it gates on
 *   shell       the live chain: netd root shell, stage 1, KernelSU
 *   fake        the app's KernelSU watcher: report whether su already works
 *   permissive  the chain ends permissive already, so this is "shell" too
 *   probe|ids|leak   not implemented for this endgame; refuse loudly instead
 *                    of running a plant with a mode it does not understand
 *
 * Manual modes are passed straight to the upstream CLI: setup, restore, full.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include "exploits.h"

#define APP_PROTOCOL 3
#define MAX_CONF 16384

/* Upstream CLI (its main is renamed at compile time). */
int dw_root_command_main(int argc, char **argv);
/* Set by this file from the profile's ksu_kmi so the staged dwroot.conf names
 * the module family for this build instead of guessing from uname -r. */
extern const char *g_ksu_kmi_override;

/* Literals the app byte-scans. "target=lynx" is shared with the timer on
 * purpose: it means "this binary is a conf-driven endgame", not "timer". */
static const char kTargetMarker[] = "target=lynx";
static const char kProtocolMarker[] = "TIMER_PROTOCOL=" "3";
static const char kExploitList[] = TIMER_EXPLOITS_MARKER;

struct dw_conf {
    char exploit[64];
    char release[128];
    char ksu_kmi[32];
    char tls_module[32];
    char tls_vermagic[256];
    long page_size;
};

static void trim(char *s) {
    char *p = s;
    while (*p == ' ' || *p == '\t') p++;
    if (p != s) memmove(s, p, strlen(p) + 1);
    size_t n = strlen(s);
    while (n && (s[n - 1] == '\r' || s[n - 1] == ' ' || s[n - 1] == '\t'))
        s[--n] = '\0';
}

/* One "key = value" per line, quotes optional. The app already validated the
 * file, so this only has to agree with it, not re-derive every rule. */
static int read_conf(const char *path, struct dw_conf *c, char *err, size_t errlen) {
    char buf[MAX_CONF + 1];
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        snprintf(err, errlen, "cannot open %s: %s", path, strerror(errno));
        return -1;
    }
    ssize_t got = read(fd, buf, MAX_CONF);
    int extra = got == MAX_CONF;
    close(fd);
    if (got <= 0) {
        snprintf(err, errlen, "cannot read %s", path);
        return -1;
    }
    buf[got] = '\0';
    if (extra) {
        snprintf(err, errlen, "profile %s is larger than %d bytes", path, MAX_CONF);
        return -1;
    }
    memset(c, 0, sizeof(*c));
    for (char *line = buf; line && *line; ) {
        char *end = strchr(line, '\n');
        if (end) *end = '\0';
        trim(line);
        char *p = line;
        if (*p && *p != '#' && strncmp(p, "//", 2)) {
            char *eq = strchr(p, '=');
            if (eq) {
                *eq = '\0';
                char *key = p, *val = eq + 1;
                trim(key);
                trim(val);
                size_t len = strlen(val);
                if (len >= 2 && (val[0] == '"' || val[0] == '\'') &&
                    val[len - 1] == val[0]) {
                    val[len - 1] = '\0';
                    val++;
                }
                char *hash = strstr(val, " #");
                if (hash) { *hash = '\0'; trim(val); }
                if (!strcmp(key, "exploit"))
                    snprintf(c->exploit, sizeof(c->exploit), "%s", val);
                else if (!strcmp(key, "release"))
                    snprintf(c->release, sizeof(c->release), "%s", val);
                else if (!strcmp(key, "ksu_kmi"))
                    snprintf(c->ksu_kmi, sizeof(c->ksu_kmi), "%s", val);
                else if (!strcmp(key, "tls_module"))
                    snprintf(c->tls_module, sizeof(c->tls_module), "%s", val);
                else if (!strcmp(key, "tls_vermagic"))
                    snprintf(c->tls_vermagic, sizeof(c->tls_vermagic), "%s", val);
                else if (!strcmp(key, "page_size"))
                    c->page_size = strtol(val, NULL, 0);
            }
        }
        line = end ? end + 1 : NULL;
    }
    if (!c->release[0]) {
        snprintf(err, errlen, "profile %s has no release", path);
        return -1;
    }
    return 0;
}

/* The "-4k" userspace suffix is optional on both sides, like the timer. */
static int release_matches(const char *conf, const char *running) {
    if (!strcmp(conf, running)) return 1;
    size_t a = strlen(conf), b = strlen(running);
    if (a > 3 && !strcmp(conf + a - 3, "-4k")) a -= 3;
    if (b > 3 && !strcmp(running + b - 3, "-4k")) b -= 3;
    return a == b && !strncmp(conf, running, a);
}

/* True when su hands out a KernelSU context right now. */
static int ksu_alive(void) {
    FILE *f = popen("/system/bin/su -c id 2>/dev/null", "r");
    if (!f) return 0;
    char line[512];
    int ok = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, "u:r:ksu:s0")) ok = 1;
    }
    pclose(f);
    return ok;
}

int dw_root_main(int argc, char **argv) {
    const char *conf_path = NULL;
    const char *mode = NULL;
    int protocol = 0;
    int start = 1;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--conf") && i + 1 < argc) {
            conf_path = argv[++i];
        } else if (!strcmp(argv[i], "--protocol") && i + 1 < argc) {
            protocol = atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--exploit") && i + 1 < argc) {
            i++;
        } else if (!strncmp(argv[i], "--", 2)) {
            /* --force and the like are timer gates; this endgame has none. */
        } else {
            mode = argv[i++];
            break;
        }
        start = i + 1;
    }
    if (!conf_path) {
        fprintf(stderr,
                "usage: %s --conf <profile> [--protocol %d]"
                " [target|selfcheck|shell|fake|permissive|setup|restore|full]\n",
                argv[0], APP_PROTOCOL);
        return 2;
    }
    if (protocol > 0 && protocol < APP_PROTOCOL) {
        fprintf(stderr, "[!] OLD_APP_DETECTED app_protocol=%d required=%d\n",
                protocol, APP_PROTOCOL);
        fprintf(stderr, "[!] %s\n", kProtocolMarker);
        fprintf(stderr, "Update Chillet's Laboratory, then install the"
                " exploit again.\n");
        return 78;
    }

    struct dw_conf c;
    char err[256];
    if (read_conf(conf_path, &c, err, sizeof(err))) {
        fprintf(stderr, "[-] %s\n", err);
        return 1;
    }
    if (c.exploit[0] && strcmp(c.exploit, DIRTYWRAP_EXPLOIT_ID)) {
        fprintf(stderr, "[-] conf is for %s, this binary runs %s only\n",
                c.exploit, DIRTYWRAP_EXPLOIT_ID);
        return 1;
    }

    struct utsname u;
    if (uname(&u)) {
        fprintf(stderr, "[-] uname failed: %s\n", strerror(errno));
        return 1;
    }
    long page = sysconf(_SC_PAGESIZE);
    int release_ok = release_matches(c.release, u.release);
    int page_ok = !c.page_size || c.page_size == page;

    if (mode && !strcmp(mode, "selfcheck")) {
        printf("conf=%s\nexploit=%s\nrelease=%s\nrunning=%s\npage_size=%ld\n"
               "running_page_size=%ld\nksu_kmi=%s\ntls_module=%s\n"
               "tls_vermagic=%s\n",
               conf_path, c.exploit[0] ? c.exploit : DIRTYWRAP_EXPLOIT_ID,
               c.release, u.release, c.page_size, page,
               c.ksu_kmi[0] ? c.ksu_kmi : "(none)",
               c.tls_module[0] ? c.tls_module : "(none)",
               c.tls_vermagic[0] ? c.tls_vermagic : "(none)");
        if (!release_ok || !page_ok || !c.tls_module[0])
            return 1;
        return 0;
    }

    if (mode && !strcmp(mode, "target")) {
        printf("%s\ndevice=dirtywrap\nkernel=%s\npagesize=%ld\nprofile=%s\n"
               "conf=%s\nexploit=%s\nprotocol=%d\ntls_module=%s\n"
               "tls_vermagic=%s\n%s\n%s\n",
               kTargetMarker, u.release, page,
               c.ksu_kmi[0] ? c.ksu_kmi : "unknown", conf_path,
               DIRTYWRAP_EXPLOIT_ID, APP_PROTOCOL,
               c.tls_module[0] ? c.tls_module : "(none)",
               c.tls_vermagic[0] ? c.tls_vermagic : "(none)",
               kProtocolMarker, kExploitList);
        return 0;
    }

    /*
     * Same wording as the timer loader's gates: FailureClassifier matches
     * these literals, so a refused DirtyWrap profile is reported as the
     * structural mismatch it is instead of an unknown failure.
     */
    if (!release_ok) {
        fprintf(stderr, "[-] conf release mismatch: conf=%s running=%s\n",
                c.release, u.release);
        return 1;
    }
    if (!page_ok) {
        fprintf(stderr, "[-] conf page size mismatch: conf=%ld running=%ld\n",
                c.page_size, page);
        return 1;
    }
    if (!c.tls_module[0]) {
        fprintf(stderr, "[-] conf missing required fields: %s (no tls_module)\n",
                conf_path);
        return 1;
    }
    if (c.ksu_kmi[0])
        g_ksu_kmi_override = c.ksu_kmi;

    /*
     * The chain is one plant: the shell stage loads KernelSU itself, so the
     * app's follow-up "fake" stage only has to report the result. Re-running
     * the chain there would spend a second write that this kernel does not
     * need and could not undo.
     */
    if (mode && !strcmp(mode, "fake")) {
        if (ksu_alive()) {
            printf("KSU_LOADED\nsu hands out u:r:ksu:s0\n");
            return 0;
        }
        printf("[ksu] ksud missing or not loaded; the shell stage loads it\n");
        printf("[ksu] ksud missing\n");
        return 1;
    }

    if (mode && (!strcmp(mode, "probe") || !strcmp(mode, "ids") ||
                 !strcmp(mode, "leak"))) {
        fprintf(stderr, "[-] %s is a timer diagnostic; DirtyWrap has no"
                " equivalent\n", mode);
        return 2;
    }

    if (mode && (!strcmp(mode, "setup") || !strcmp(mode, "restore") ||
                 !strcmp(mode, "full"))) {
        /* Manual upstream CLI: rebuild argv without the app's flags. */
        char *av[16];
        int n = 0;
        av[n++] = argv[0];
        for (int i = start; i < argc && n < 15; i++) {
            if (!strcmp(argv[i], "--conf") || !strcmp(argv[i], "--protocol") ||
                !strcmp(argv[i], "--exploit")) {
                i++;
                continue;
            }
            if (!strncmp(argv[i], "--", 2)) continue;
            av[n++] = argv[i];
        }
        av[n] = NULL;
        return dw_root_command_main(n, av);
    }

    /*
     * "shell", "permissive", and a bare profile all mean the live chain.
     * Anything else is a mode this endgame does not have: refuse rather than
     * guess, so a mistyped run cannot write to a page cache by accident.
     */
    if (mode && strcmp(mode, "shell") && strcmp(mode, "permissive") &&
        strcmp(mode, "verify")) {
        fprintf(stderr, "[-] unsupported mode for DirtyWrap: %s\n", mode);
        return 2;
    }

    char *av[3];
    av[0] = argv[0];
    av[1] = (char *)"full";
    av[2] = NULL;
    (void)printf("=== DirtyWrap (%s) ===\nconf=%s\nrelease=%s\n"
                 "pagesize=%ld\nksu_kmi=%s\n", DIRTYWRAP_EXPLOIT_ID,
                 conf_path, u.release, page,
                 c.ksu_kmi[0] ? c.ksu_kmi : "unknown");
    (void)fflush(stdout);
    return dw_root_command_main(2, av);
}
