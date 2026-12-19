/*
 * One binary, several endgames.
 *
 * The app only knows "the exploit binary": it resolves a profile, appends the
 * mode and starts one process. Which endgame that process runs is the
 * profile's own "exploit" key, so the app never has to know a second CLI and a
 * profile can never be read by the wrong loader.
 *
 *   exploit = "cve-2026-98260"   POSIX CPU timer UAF  -> timer_main()
 *   exploit = "cve-2026-145930"  kTLS page-cache write -> dw_root_main()
 *
 * A profile without the key is the timer one: that is what every profile
 * written before the multi-exploit layout says, and the timer existed first.
 *
 * The profile is still the only place the gates live: "--exploit <id>" merely
 * picks a loader, and the loader then reads the conf it was given.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include "exploits.h"

int timer_main(int argc, char **argv);

#ifdef TIMER_WITH_DIRTYWRAP
int dw_root_main(int argc, char **argv);
#endif

/* The literal the app byte-scans to learn which endgames this binary has.
 * Referenced here as well as in the DirtyWrap entry so a timer-only build
 * still carries it. */
static const char kExploitList[] = TIMER_EXPLOITS_MARKER;

/* Largest profile accepted here; the app allows 16 KiB and the loader fails
 * closed, so a bigger file is refused rather than truncated. */
#define MAX_CONF 16384

/**
 * The value of the top-level "exploit" key, or "" when the file has none.
 *
 * Deliberately a line scan and not a full HOCON parse: it answers one question
 * before any loader runs, and both loaders do their own strict parse of the
 * file afterwards.
 */
static void conf_exploit(const char *path, char *out, size_t n) {
    char buf[MAX_CONF + 1];
    out[0] = '\0';
    int fd = open(path, O_RDONLY);
    if (fd < 0) return;
    ssize_t got = read(fd, buf, MAX_CONF);
    close(fd);
    if (got <= 0) return;
    buf[got] = '\0';
    if (memchr(buf, '\0', (size_t)got) != NULL) return; /* binary junk */
    for (char *line = buf; line && *line; ) {
        char *end = strchr(line, '\n');
        if (end) *end = '\0';
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p != '#' && *p != '/' && !strncmp(p, "exploit", 7)) {
            char *eq = p + 7;
            while (*eq == ' ' || *eq == '\t') eq++;
            if (*eq == '=') {
                eq++;
                while (*eq == ' ' || *eq == '\t') eq++;
                char quote = 0;
                if (*eq == '"' || *eq == '\'') quote = *eq++;
                size_t i = 0;
                while (eq[i] && i + 1 < n) {
                    if (quote ? eq[i] == quote
                              : (eq[i] == ' ' || eq[i] == '\t' ||
                                 eq[i] == '#' || eq[i] == '/'))
                        break;
                    out[i] = eq[i];
                    i++;
                }
                out[i] = '\0';
                return;
            }
        }
        line = end ? end + 1 : NULL;
    }
}

static int wants_dirtywrap(int argc, char **argv) {
    const char *conf = NULL;
    const char *want = NULL;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--conf") && i + 1 < argc)
            conf = argv[++i];
        else if (!strcmp(argv[i], "--exploit") && i + 1 < argc)
            want = argv[++i];
    }
    if (want)
        return !strcmp(want, DIRTYWRAP_EXPLOIT_ID) || !strcmp(want, "dirtywrap");
    if (conf) {
        char id[64];
        conf_exploit(conf, id, sizeof(id));
        return !strcmp(id, DIRTYWRAP_EXPLOIT_ID);
    }
    return 0;
}

int main(int argc, char **argv) {
    /*
     * The exploit list on stdout, for the porting harness and anyone checking
     * an installed binary by hand.
     */
    if (argc > 1 && !strcmp(argv[1], "--list-exploits")) {
        printf("%s\n", kExploitList);
        return 0;
    }
    /*
     * "dw" as the first argument keeps the exploit usable by hand from adb
     * without a profile, mirroring how the timer takes "kopatch".
     */
    if (argc > 1 && !strcmp(argv[1], "dw")) {
#ifdef TIMER_WITH_DIRTYWRAP
        return dw_root_main(argc - 1, argv + 1);
#else
        fprintf(stderr, "this build has no DirtyWrap endgame\n");
        return 2;
#endif
    }
    if (wants_dirtywrap(argc, argv)) {
#ifdef TIMER_WITH_DIRTYWRAP
        return dw_root_main(argc, argv);
#else
        fprintf(stderr,
                "[-] this profile is for " DIRTYWRAP_EXPLOIT_ID ", but this"
                " binary was built without it\n");
        return 2;
#endif
    }
    return timer_main(argc, argv);
}
