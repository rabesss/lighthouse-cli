/*
 * Test-only LD_PRELOAD shim that delays one TCSAFLUSH/TCSETSF terminal
 * transition.  It records only phase markers (no input, output or terminal
 * bytes) so the regression can prove the hidden prompt is written after the
 * echo-disabling transition completed.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>

static int delayed_once = 0;
static int signal_delayed_once = 0;

static void mark_event(const char *event) {
    const char *path = getenv("LH_TEST_TTY_DELAY_TRACE");
    if (!path || !*path) return;
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd < 0) return;
    ssize_t ignored = write(fd, event, strlen(event));
    (void)ignored;
    close(fd);
}

static void mark_signal_event(const char *event) {
    const char *path = getenv("LH_TEST_SIGNAL_DELAY_TRACE");
    if (!path || !*path) return;
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd < 0) return;
    ssize_t ignored = write(fd, event, strlen(event));
    (void)ignored;
    close(fd);
}

static int take_delay(void) {
    if (__atomic_exchange_n(&delayed_once, 1, __ATOMIC_SEQ_CST) != 0) return 0;
    const char *ms = getenv("LH_TEST_TTY_DELAY_MS");
    return ms && atoi(ms) > 0;
}

static void delay_once(void) {
    const char *ms = getenv("LH_TEST_TTY_DELAY_MS");
    if (ms && atoi(ms) > 0) usleep((useconds_t)atoi(ms) * 1000);
}

static int take_signal_delay(void) {
    if (__atomic_exchange_n(&signal_delayed_once, 1, __ATOMIC_SEQ_CST) != 0) return 0;
    const char *ms = getenv("LH_TEST_SIGNAL_DELAY_MS");
    return ms && atoi(ms) > 0;
}

int sigprocmask(int how, const sigset_t *set, sigset_t *oldset) {
    static int (*real_sigprocmask)(int, const sigset_t *, sigset_t *) = NULL;
    if (!real_sigprocmask) real_sigprocmask = dlsym(RTLD_NEXT, "sigprocmask");
    if (set != NULL && sigismember(set, SIGINT) == 1 && take_signal_delay()) {
        const char *ms = getenv("LH_TEST_SIGNAL_DELAY_MS");
        mark_signal_event("signal-delay-start\n");
        if (ms && atoi(ms) > 0) usleep((useconds_t)atoi(ms) * 1000);
        int rc = real_sigprocmask(how, set, oldset);
        mark_signal_event("signal-delay-end\n");
        return rc;
    }
    return real_sigprocmask(how, set, oldset);
}

int ioctl(int fd, unsigned long request, ...) {
    static int (*real_ioctl)(int, unsigned long, ...) = NULL;
    if (!real_ioctl) real_ioctl = dlsym(RTLD_NEXT, "ioctl");
    va_list ap;
    va_start(ap, request);
    void *arg = va_arg(ap, void *);
    va_end(ap);
    if (request == 0x5404 && take_delay()) {
        mark_event("delay-start\n");
        delay_once();
        int rc = real_ioctl(fd, request, arg);
        mark_event("delay-end\n");
        return rc;
    }
    return real_ioctl(fd, request, arg);
}

int tcsetattr(int fd, int optional_actions, const struct termios *termios_p) {
    static int (*real_tcsetattr)(int, int, const struct termios *) = NULL;
    if (!real_tcsetattr) real_tcsetattr = dlsym(RTLD_NEXT, "tcsetattr");
    if (optional_actions == TCSAFLUSH && take_delay()) {
        mark_event("delay-start\n");
        delay_once();
        int rc = real_tcsetattr(fd, optional_actions, termios_p);
        mark_event("delay-end\n");
        return rc;
    }
    return real_tcsetattr(fd, optional_actions, termios_p);
}
