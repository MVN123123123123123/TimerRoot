/* Measure how long scm_fp_dup()'s get_file() loop really takes on this
 * device: the MSG_PEEK recvmsg duration as a function of the number of
 * fds in the queued scm_fp_list.  Slope = per-iteration cost, intercept =
 * everything else in the syscall. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <time.h>
#include <sched.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <errno.h>

#define MAXF 251

static long ns_now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long)t.tv_sec * 1000000000L + t.tv_nsec;
}

static int cmp(const void *a, const void *b) {
    long x = *(const long *)a, y = *(const long *)b;
    return (x > y) - (x < y);
}

static long bench(int nfds, int iters, long *out) {
    int sv[2];
    int fds[MAXF];
    for (int i = 0; i < nfds; i++) {
        int p[2];
        if (pipe(p) < 0) { perror("pipe"); exit(1); }
        fds[i] = p[1];
        close(p[0]);
    }
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0) { perror("socketpair"); exit(1); }

    char cbuf[CMSG_SPACE(sizeof(int) * MAXF)];
    memset(cbuf, 0, sizeof(cbuf));
    struct cmsghdr *cm = (struct cmsghdr *)cbuf;
    cm->cmsg_len = CMSG_LEN(sizeof(int) * nfds);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    memcpy(CMSG_DATA(cm), fds, sizeof(int) * nfds);

    char byte = 'A';
    struct iovec iov = { &byte, 1 };
    struct msghdr mh;
    memset(&mh, 0, sizeof(mh));
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    mh.msg_control = cbuf;
    mh.msg_controllen = cm->cmsg_len;
    if (sendmsg(sv[1], &mh, 0) < 0) { perror("sendmsg"); exit(1); }

    char rbuf[64];
    char rcbuf[CMSG_SPACE(sizeof(int) * MAXF)];
    for (int i = 0; i < iters; i++) {
        struct iovec riov = { rbuf, sizeof(rbuf) };
        struct msghdr rmh;
        memset(&rmh, 0, sizeof(rmh));
        rmh.msg_iov = &riov;
        rmh.msg_iovlen = 1;
        rmh.msg_control = rcbuf;
        rmh.msg_controllen = sizeof(rcbuf);
        long t0 = ns_now();
        ssize_t r = recvmsg(sv[0], &rmh, MSG_PEEK | MSG_DONTWAIT);
        long t1 = ns_now();
        if (r < 0) { perror("recvmsg"); exit(1); }
        out[i] = t1 - t0;
        /* MSG_PEEK installs a copy of every fd: close them, or the fd
         * table overflows after a few hundred iterations. */
        for (struct cmsghdr *c = CMSG_FIRSTHDR(&rmh); c; c = CMSG_NXTHDR(&rmh, c)) {
            if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS)
                continue;
            int cnt = (int)((c->cmsg_len - CMSG_LEN(0)) / sizeof(int));
            int *pp = (int *)CMSG_DATA(c);
            for (int k = 0; k < cnt; k++)
                close(pp[k]);
        }
    }
    close(sv[0]);
    close(sv[1]);
    for (int i = 0; i < nfds; i++)
        close(fds[i]);
    return out[iters / 2];
}

int main(void) {
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(1, &set);
    sched_setaffinity(0, sizeof(set), &set);

    static long out[2000];
    int counts[] = { 4, 32, 96, 192, 251 };
    for (unsigned c = 0; c < sizeof(counts) / sizeof(counts[0]); c++) {
        int n = counts[c];
        bench(n, 2000, out);
        qsort(out, 2000, sizeof(long), cmp);
        printf("N=%-4d p50=%-6ld p90=%-6ld p99=%-6ld min=%ld\n",
               n, out[1000], out[1800], out[1980], out[0]);
        fflush(stdout);
    }
    return 0;
}
