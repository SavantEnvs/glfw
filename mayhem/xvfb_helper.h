// Starts a private Xvfb for an X11 fuzz target (once per process) and points DISPLAY at it.
// The server is killed with the fuzzer (PR_SET_PDEATHSIG), even when the fuzzer crashes.
#ifndef MAYHEM_XVFB_HELPER_H
#define MAYHEM_XVFB_HELPER_H
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/types.h>
#include <unistd.h>

static pid_t xvfb_pid;

static inline void on_error(int code, const char* desc) { (void) code; (void) desc; }

static inline void stop_xvfb(void)
{
    if (xvfb_pid > 0)
        kill(xvfb_pid, SIGTERM);
}

static inline void start_xvfb(void)
{
    if (getenv("FUZZ_USE_EXISTING_DISPLAY") && getenv("DISPLAY"))
        return;
    // -displayfd: Xvfb picks a free display and writes its number to the pipe once it is ready.
    int fds[2];
    if (pipe(fds))
        abort();
    xvfb_pid = fork();
    if (xvfb_pid < 0)
        abort();
    if (xvfb_pid == 0)
    {
        // Take the server down with the fuzzer, even when the fuzzer dies on a crash.
        prctl(PR_SET_PDEATHSIG, SIGTERM);
        close(fds[0]);
        char fdstr[16];
        snprintf(fdstr, sizeof(fdstr), "%d", fds[1]);
        execlp("Xvfb", "Xvfb", "-displayfd", fdstr, "-screen", "0", "640x480x24",
               "-nolisten", "tcp", (char*) NULL);
        _exit(127);
    }
    close(fds[1]);
    atexit(stop_xvfb);
    char buf[32];
    size_t got = 0;
    while (got < sizeof(buf) - 1)
    {
        ssize_t r = read(fds[0], buf + got, sizeof(buf) - 1 - got);
        if (r <= 0)
            break;
        got += (size_t) r;
        if (buf[got - 1] == '\n')
            break;
    }
    close(fds[0]);
    buf[got] = '\0';
    if (got == 0)
    {
        fprintf(stderr, "Xvfb did not start\n");
        abort();
    }
    char disp[40];
    snprintf(disp, sizeof(disp), ":%d", atoi(buf));
    setenv("DISPLAY", disp, 1);
}

#endif
