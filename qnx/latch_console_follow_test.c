/*
 * latch_console_follow_test.c -- the host proof for the guest console's
 * follow loop.
 *
 * WHY A HOST TEST, AND WHY IT RUNS THE SHIPPED CODE
 * -------------------------------------------------
 * The follow loop lives in the shipped header `qnx/latch_console_follow.h`
 * and `qnx/latchctl.c` CALLS it.  A test that exercised a COPY of the
 * loop would prove that the copy works, which says nothing about the
 * operator's command.  So this test runs the SHIPPED loop, against
 * REAL inputs:
 *
 *   * a REAL FIFO, whose writer closes -- which is the QNX-documented
 *     FINAL end of a pipe, and the follow must end there;
 *   * a REAL growing regular file -- whose end-of-file is TRANSIENT, and
 *     the follow must NOT end there; and
 *   * a REAL child process running the shipped loop, interrupted by a
 *     REAL SIGINT -- which is the operator's Ctrl-C.
 *
 * The decision tables are proved as COUNTS (exactly two outcomes stop
 * the follow, exactly one asks for a retry), because a gate weakened
 * to a single check would still refuse SOME rows -- it would just
 * allow three instead of one.
 */
#include "latch_console_follow.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int g_checks = 0;
static int g_failures = 0;

static void check(int ok, const char *what) {
    ++g_checks;
    if (!ok) {
        ++g_failures;
        printf("  FAIL: %s\n", what);
    }
}

/* A temporary path in /tmp, unique per process. */
static void tmp_path(char *out, size_t n, const char *tag) {
    snprintf(out, n, "/tmp/latch-console-follow-%ld-%s", (long)getpid(), tag);
}

/*
 * WAIT FOR A CHILD, WITH A DEADLINE.
 *
 * A follow loop that cannot be interrupted is a HANG, and a test that
 * HANGS is worse than a test that fails: it would hang the CI instead
 * of reporting the defect.  So the wait is bounded, and a child that
 * does not exit in time is KILLED and reported as a failure.
 *
 * The deadline is generous (ten seconds) because the property being
 * tested is "the loop ends", not "the loop ends quickly".
 */
static bool wait_with_deadline(pid_t pid, int *status_out, long deadline_ms) {
    struct timespec ts = { 0, 10000000L }; /* 10 ms */
    long waited = 0;
    for (;;) {
        pid_t r = waitpid(pid, status_out, WNOHANG);
        if (r == pid) {
            return true;
        }
        if (r < 0) {
            return false;
        }
        if (waited >= deadline_ms) {
            return false;
        }
        (void)nanosleep(&ts, NULL);
        waited += 10;
    }
}

/* -------------------------------------------------------------------------
 * PART 1. THE DECISION TABLES
 * ------------------------------------------------------------------------- */

/* THE SLEEP. */
static void test_the_sleep_decisions(void) {
    check(latch_console_sleep_decide(0, 0, false) == LATCH_CONSOLE_STEP_CONTINUE,
          "a sleep that ran to completion means KEEP GOING");
    check(latch_console_sleep_decide(-1, EINTR, false) == LATCH_CONSOLE_STEP_RETRY,
          "a sleep INTERRUPTED by a signal asks to be retried -- it is not "
          "an error and not a stop");
    check(latch_console_sleep_decide(-1, EINTR, true) == LATCH_CONSOLE_STEP_STOP_SIGNAL,
          "a sleep interrupted by a signal, WITH the termination already "
          "pending, ends the follow");
    check(latch_console_sleep_decide(-1, EINVAL, false) == LATCH_CONSOLE_STEP_ERROR,
          "a sleep that failed for any other reason is an ERROR");
}

/* THE READ. */
static void test_the_read_decisions(void) {
    check(latch_console_read_decide(true, false, 0, true) == LATCH_CONSOLE_STEP_STOP_EOF,
          "the FINAL end of the source stops the follow");
    check(latch_console_read_decide(true, false, 0, false) == LATCH_CONSOLE_STEP_CONTINUE,
          "a TRANSIENT end of file does NOT stop the follow -- the source "
          "may be appended to, and the console would be lost");
    check(latch_console_read_decide(false, true, EINTR, false) == LATCH_CONSOLE_STEP_RETRY,
          "an INTERRUPTED read asks to be retried -- it is emphatically NOT "
          "an end of file");
    check(latch_console_read_decide(false, true, EIO, false) == LATCH_CONSOLE_STEP_ERROR,
          "a read that failed for any other reason is an ERROR");
    check(latch_console_read_decide(false, false, 0, false) == LATCH_CONSOLE_STEP_RETRY,
          "a read that produced no line and reported no reason establishes "
          "nothing, so the only honest answer is to ask again");
}

/* THE OUTCOMES. */
static void test_the_outcomes(void) {
    check(LATCH_CONSOLE_STEP_UNKNOWN == 0,
          "the ZERO value of the outcome enum is the UNKNOWN one, so an "
          "unassigned decision establishes NOTHING");
    check(latch_console_step_stops(LATCH_CONSOLE_STEP_STOP_SIGNAL),
          "a signal stops the follow");
    check(latch_console_step_stops(LATCH_CONSOLE_STEP_STOP_EOF),
          "the final end of the source stops the follow");
    check(!latch_console_step_stops(LATCH_CONSOLE_STEP_CONTINUE),
          "CONTINUE does not stop the follow");
    check(!latch_console_step_stops(LATCH_CONSOLE_STEP_RETRY),
          "a RETRY does not stop the follow");
    check(!latch_console_step_stops(LATCH_CONSOLE_STEP_ERROR),
          "the ERROR outcome is not a stop -- the caller decides what an "
          "error means");
    check(!latch_console_step_stops(LATCH_CONSOLE_STEP_UNKNOWN),
          "the UNKNOWN outcome does not stop the follow -- it establishes "
          "nothing");
    check(latch_console_step_retries(LATCH_CONSOLE_STEP_RETRY),
          "RETRY is the outcome that asks for another attempt");

    /* EXACTLY TWO of the outcomes stop the follow, and EXACTLY ONE
     * asks for a retry.  The COUNTS are the proof. */
    int stops = 0;
    int retries = 0;
    for (int i = 0; i <= (int)LATCH_CONSOLE_STEP_ERROR; ++i) {
        latch_console_step_t s = (latch_console_step_t)i;
        if (latch_console_step_stops(s)) {
            ++stops;
        }
        if (latch_console_step_retries(s)) {
            ++retries;
        }
    }
    check(stops == 2,
          "EXACTLY TWO outcomes stop the follow -- the signal and the final "
          "end of the source -- and no other");
    check(retries == 1,
          "EXACTLY ONE outcome asks for a retry -- the interrupted call -- "
          "and no other");

    /*
     * THE EXIT STATUS.
     *
     * The two outcomes that mean "the follow ended as it should" are
     * zero, and EVERYTHING else is non-zero -- including the UNKNOWN
     * one.  The UNKNOWN case is the one that matters: an outcome that
     * was never established establishes nothing, so it must NOT be
     * reported as a success.
     */
    check(latch_console_step_exit_status(LATCH_CONSOLE_STEP_STOP_SIGNAL) == 0,
          "the operator's signal is a SUCCESS -- the follow ended as it "
          "should");
    check(latch_console_step_exit_status(LATCH_CONSOLE_STEP_STOP_EOF) == 0,
          "the source's final end is a SUCCESS -- the follow ended as it "
          "should");
    check(latch_console_step_exit_status(LATCH_CONSOLE_STEP_ERROR) != 0,
          "an ERROR is not a success");
    check(latch_console_step_exit_status(LATCH_CONSOLE_STEP_UNKNOWN) != 0,
          "the UNKNOWN outcome is NOT a success -- it establishes nothing, "
          "so the command must fail CLOSED rather than claim it worked");
    check(latch_console_step_exit_status(LATCH_CONSOLE_STEP_CONTINUE) != 0,
          "a CONTINUE outcome is not a success");
    check(latch_console_step_exit_status(LATCH_CONSOLE_STEP_RETRY) != 0,
          "a RETRY outcome is not a success");

    /* EXACTLY TWO of the outcomes are a successful exit. */
    int successes = 0;
    for (int i = 0; i <= (int)LATCH_CONSOLE_STEP_ERROR; ++i) {
        if (latch_console_step_exit_status((latch_console_step_t)i) == 0) {
            ++successes;
        }
    }
    check(successes == 2,
          "EXACTLY TWO outcomes are a successful exit -- the signal and the "
          "final end -- and every other outcome fails closed");
}

/* THE SOURCE'S END-OF-FILE. */
static void test_which_sources_have_a_final_end(void) {
    /*
     * THE MODES ARE DERIVED FROM REAL OBJECTS, NOT FROM CONSTANTS.
     *
     * `S_IFIFO` and friends are not exposed by every C library under a
     * strict feature-test macro set, and a test that hard-codes the
     * constants would be testing the test's own spelling.  So the
     * modes come from REAL filesystem objects: a real FIFO, a real
     * regular file, a real character device and a real socket.
     */
    char path[256];
    tmp_path(path, sizeof(path), "modes");
    unlink(path);
    if (mkfifo(path, 0600) != 0) {
        check(false, "the FIFO for the source-type test could not be created");
        return;
    }

    struct stat st;
    mode_t fifo_mode = 0;
    mode_t reg_mode = 0;
    mode_t chr_mode = 0;
    mode_t sock_mode = 0;

    if (stat(path, &st) == 0) {
        fifo_mode = st.st_mode;
    }
    unlink(path);

    FILE *w = fopen(path, "w");
    if (w != NULL) {
        fclose(w);
        if (stat(path, &st) == 0) {
            reg_mode = st.st_mode;
        }
        unlink(path);
    }

    if (stat("/dev/null", &st) == 0) {
        chr_mode = st.st_mode;
    }

    int sv[2] = { -1, -1 };
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) {
        if (fstat(sv[0], &st) == 0) {
            sock_mode = st.st_mode;
        }
        close(sv[0]);
        close(sv[1]);
    }

    check(fifo_mode != 0 && S_ISFIFO(fifo_mode),
          "the FIFO's mode was derived from a REAL FIFO");
    check(reg_mode != 0 && S_ISREG(reg_mode),
          "the regular file's mode was derived from a REAL regular file");
    check(chr_mode != 0 && S_ISCHR(chr_mode),
          "the character device's mode was derived from a REAL device");
    check(sock_mode != 0 && S_ISSOCK(sock_mode),
          "the socket's mode was derived from a REAL socket");

    check(latch_console_source_eof_is_final(fifo_mode),
          "a FIFO's end-of-file is FINAL -- no writer means no more bytes");
    check(latch_console_source_eof_is_final(sock_mode),
          "a socket's end-of-file is FINAL -- the peer closed");
    check(!latch_console_source_eof_is_final(reg_mode),
          "a REGULAR FILE's end-of-file is TRANSIENT -- the shipped console "
          "is a regular file under /dev/shmem and the hypervisor appends "
          "to it, so the follow must keep waiting");
    check(!latch_console_source_eof_is_final(chr_mode),
          "a DEVICE SPECIAL FILE's end-of-file is TRANSIENT -- the QNX 8.0 "
          "read() reference says so explicitly");
}

/* -------------------------------------------------------------------------
 * PART 2. THE BEHAVIOURAL HALF -- REAL INPUTS
 * ------------------------------------------------------------------------- */

/*
 * A REAL FIFO WHOSE WRITER CLOSES.
 *
 * The QNX 8.0 `read()` reference: "When attempting to read from an
 * empty pipe or FIFO: If no process has the pipe open for writing,
 * read() returns 0 to indicate the end of file."  So this source's end
 * is FINAL, and the shipped follow must end there -- with the
 * STOP_EOF outcome and NOT with an error.
 *
 * The child runs the SHIPPED loop; the parent writes and then closes,
 * which is what makes the end final.
 */
static void test_a_real_fifo_ends_the_follow(void) {
    char path[256];
    tmp_path(path, sizeof(path), "fifo");
    unlink(path);
    if (mkfifo(path, 0600) != 0) {
        check(false, "the FIFO for the final-end test could not be created");
        return;
    }

    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) {
        check(false, "the child for the FIFO test could not be forked");
        unlink(path);
        return;
    }

    if (pid == 0) {
        /* THE CHILD: the reader. */
        FILE *fp = fopen(path, "r");
        if (fp == NULL) {
            _exit(10);
        }
        char line[256];
        FILE *sink = fopen("/dev/null", "w");
        latch_console_follow_options_t opt;
        opt.fp            = fp;
        opt.out           = (sink != NULL) ? sink : stdout;
        opt.follow        = true;
        opt.eof_is_final  = true;   /* a FIFO's end IS final */
        opt.poll_ns       = 20000000L; /* 20 ms: the test must be quick */
        opt.line          = line;
        opt.line_size     = sizeof(line);

        latch_console_follow_result_t res = latch_console_follow_stream(&opt);
        if (sink != NULL) {
            fclose(sink);
        }
        fclose(fp);
        /* 0 = the follow ended at the FINAL end of the source. */
        _exit(res.outcome == LATCH_CONSOLE_STEP_STOP_EOF ? 0 : 11);
    }

    /* THE PARENT: the writer. */
    FILE *w = fopen(path, "w");
    if (w == NULL) {
        check(false, "the FIFO could not be opened for writing");
        kill(pid, SIGKILL);
        (void)waitpid(pid, NULL, 0);
        unlink(path);
        return;
    }
    fputs("hello from the guest console\n", w);
    fflush(w);
    fclose(w);                 /* the writer closes: the end is FINAL */

    int status = 0;
    bool exited = wait_with_deadline(pid, &status, 10000L);
    if (!exited) {
        kill(pid, SIGKILL);
        (void)waitpid(pid, &status, 0);
    }
    unlink(path);

    check(exited,
          "the shipped follow loop ends at the FINAL end of a REAL FIFO "
          "(the writer closed) -- it did not HANG");
    check(exited && WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "the follow ended at the FINAL end of a REAL FIFO with the "
          "STOP_EOF outcome -- not with an error and not with a hang");
}

/*
 * A REAL GROWING REGULAR FILE, AND A REAL SIGINT.
 *
 * Two properties in one test, because they are the two halves of the
 * defect:
 *
 *   1. the regular file's end-of-file is TRANSIENT, so the follow must
 *      NOT end there -- the child has to still be running after the
 *      file has been drained; and
 *   2. a REAL SIGINT must end the follow, cleanly.
 *
 * The child runs the SHIPPED loop with the SHIPPED handler, and
 * mirrors into a capture file so the parent can check that the data
 * that arrived AFTER the first drain was actually mirrored.
 */
static void test_a_real_file_waits_and_a_real_sigint_ends_it(void) {
    char path[256];
    char cap[256];
    tmp_path(path, sizeof(path), "file");
    tmp_path(cap, sizeof(cap), "cap");
    unlink(path);
    unlink(cap);

    FILE *w = fopen(path, "w");
    if (w == NULL) {
        check(false, "the regular file for the follow test could not be created");
        return;
    }
    fputs("first line\n", w);
    fclose(w);

    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) {
        check(false, "the child for the regular-file test could not be forked");
        unlink(path);
        return;
    }

    if (pid == 0) {
        /* THE CHILD: the follower. */
        FILE *fp = fopen(path, "r");
        FILE *sink = fopen(cap, "w");
        if (fp == NULL || sink == NULL) {
            _exit(20);
        }
        /*
         * THE CHILD DOES NOT INSTALL THE HANDLER ITSELF.  The shipped
         * loop installs it, because the install belongs to the code
         * that NEEDS it -- and this test is what proves that it does.
         */
        char line[256];
        latch_console_follow_options_t opt;
        opt.fp            = fp;
        opt.out           = sink;
        opt.follow        = true;
        opt.eof_is_final  = false;  /* a regular file's end is TRANSIENT */
        opt.poll_ns       = 20000000L; /* 20 ms */
        opt.line          = line;
        opt.line_size     = sizeof(line);

        latch_console_follow_result_t res = latch_console_follow_stream(&opt);
        fclose(sink);
        fclose(fp);
        /* 0 = the follow ended because of the signal. */
        _exit(res.outcome == LATCH_CONSOLE_STEP_STOP_SIGNAL ? 0 : 22);
    }

    /* THE PARENT. */
    struct timespec ts = { 0, 150000000L }; /* 150 ms */
    (void)nanosleep(&ts, NULL);

    /* 1. THE TRANSIENT END-OF-FILE DID NOT END THE FOLLOW. */
    check(kill(pid, 0) == 0,
          "the shipped follow loop is STILL RUNNING after the regular file "
          "was drained -- a regular file's end-of-file is TRANSIENT, and "
          "ending the follow there would lose the console");

    /* 2. MORE DATA ARRIVES AND IS MIRRORED. */
    FILE *w2 = fopen(path, "a");
    if (w2 != NULL) {
        fputs("second line\n", w2);
        fclose(w2);
    }
    (void)nanosleep(&ts, NULL);

    /* 3. THE OPERATOR'S Ctrl-C. */
    check(kill(pid, SIGINT) == 0,
          "the SIGINT was delivered to the child running the shipped loop");

    int status = 0;
    bool exited = wait_with_deadline(pid, &status, 10000L);
    if (!exited) {
        kill(pid, SIGKILL);
        (void)waitpid(pid, &status, 0);
    }
    unlink(path);

    check(exited,
          "a REAL SIGINT ends the shipped follow loop -- it did not HANG");
    check(exited && WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "a REAL SIGINT ends the shipped follow loop CLEANLY -- with the "
          "STOP_SIGNAL outcome");

    /* 4. THE DATA THAT ARRIVED AFTER THE FIRST DRAIN WAS MIRRORED. */
    FILE *c = fopen(cap, "r");
    bool saw_first = false;
    bool saw_second = false;
    if (c != NULL) {
        char buf[512];
        while (fgets(buf, sizeof(buf), c) != NULL) {
            if (strstr(buf, "first line") != NULL) {
                saw_first = true;
            }
            if (strstr(buf, "second line") != NULL) {
                saw_second = true;
            }
        }
        fclose(c);
    }
    unlink(cap);
    check(saw_first,
          "the backlog was mirrored -- the operator sees what the guest had "
          "already printed without waiting for a poll interval");
    check(saw_second,
          "the data that arrived AFTER the first drain was mirrored -- the "
          "follow really follows");
}

/*
 * THE BACKLOG IS MIRRORED IMMEDIATELY, AND A NON-FOLLOWING READ ENDS
 * AT THE END OF THE DATA.
 */
static void test_the_drain_only_mode(void) {
    char path[256];
    tmp_path(path, sizeof(path), "drain");
    unlink(path);

    FILE *w = fopen(path, "w");
    if (w == NULL) {
        check(false, "the file for the drain-only test could not be created");
        return;
    }
    fputs("one\ntwo\nthree\n", w);
    fclose(w);

    FILE *fp = fopen(path, "r");
    if (fp == NULL) {
        check(false, "the file for the drain-only test could not be opened");
        unlink(path);
        return;
    }
    char line[256];
    FILE *sink = fopen("/dev/null", "w");
    latch_console_follow_options_t opt;
    opt.fp            = fp;
    opt.out           = (sink != NULL) ? sink : stdout;
    opt.follow        = false;
    opt.eof_is_final  = false;  /* a regular file's end is TRANSIENT */
    opt.poll_ns       = 20000000L;
    opt.line          = line;
    opt.line_size     = sizeof(line);

    latch_console_follow_result_t res = latch_console_follow_stream(&opt);
    if (sink != NULL) {
        fclose(sink);
    }
    fclose(fp);
    unlink(path);

    check(res.outcome == LATCH_CONSOLE_STEP_STOP_EOF,
          "a NON-following read ends at the end of the data, whatever the "
          "source's type");
    check(res.lines == 3u,
          "every line of the backlog was mirrored");
}

/* THE LOOP REFUSES A NONSENSICAL REQUEST RATHER THAN CRASHING. */
static void test_the_loop_refuses_a_bad_request(void) {
    latch_console_follow_options_t opt;
    memset(&opt, 0, sizeof(opt));
    latch_console_follow_result_t res = latch_console_follow_stream(&opt);
    check(res.outcome == LATCH_CONSOLE_STEP_ERROR,
          "the loop refuses a request with no stream, rather than "
          "dereferencing it");
    check(res.err == EINVAL,
          "the refusal carries EINVAL");
}

/*
 * THE INSTALL WORKS, AND IT IS THE SHIPPED ONE.
 *
 * The install is exercised in a FORKED CHILD, so the test harness's own
 * signal disposition is untouched: the handler is process-wide, and a
 * test that changed the harness's disposition would make every later
 * test's behaviour depend on the order the tests ran in.
 */
static void test_the_install_works(void) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) {
        check(false, "the child for the install test could not be forked");
        return;
    }
    if (pid == 0) {
        _exit(latch_console_install_handler() ? 0 : 23);
    }
    int status = 0;
    bool exited = wait_with_deadline(pid, &status, 10000L);
    if (!exited) {
        kill(pid, SIGKILL);
        (void)waitpid(pid, &status, 0);
    }
    check(exited && WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "the shipped latch_console_install_handler() installs the handler "
          "with sigaction() -- and it SUCCEEDS");
}

/*
 * A REAL FIFO WHOSE WRITER CLOSES -- BUT ONLY AFTER THE FOLLOW HAS
 * STARTED.
 *
 * THIS IS THE CASE THE OTHER FIFO TEST MISSES.  In the other test the
 * writer closes immediately, so the backlog drain sees the final end and
 * the follow ends before it ever really started following.  Here the
 * writer writes a line, keeps the FIFO OPEN for a while, and closes
 * afterwards -- so the follow is genuinely running when the source
 * reaches its FINAL end.
 *
 * The property: the follow must END at that final end.  A follow that
 * waits for a byte that can never arrive is a hang, and the hang is
 * exactly what the QNX-documented final end of a FIFO exists to
 * prevent.
 */
static void test_a_fifo_that_closes_later_ends_the_follow(void) {
    char path[256];
    tmp_path(path, sizeof(path), "fifo-late");
    unlink(path);
    if (mkfifo(path, 0600) != 0) {
        check(false, "the FIFO for the late-close test could not be created");
        return;
    }

    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) {
        check(false, "the child for the late-close test could not be forked");
        unlink(path);
        return;
    }

    if (pid == 0) {
        FILE *fp = fopen(path, "r");
        FILE *sink = fopen("/dev/null", "w");
        if (fp == NULL || sink == NULL) {
            _exit(30);
        }
        char line[256];
        latch_console_follow_options_t opt;
        opt.fp            = fp;
        opt.out           = (sink != NULL) ? sink : stdout;
        opt.follow        = true;
        opt.eof_is_final  = true;   /* a FIFO's end IS final */
        opt.poll_ns       = 20000000L; /* 20 ms */
        opt.line          = line;
        opt.line_size     = sizeof(line);

        latch_console_follow_result_t res = latch_console_follow_stream(&opt);
        if (sink != NULL) {
            fclose(sink);
        }
        fclose(fp);
        /* 0 = the follow ended at the FINAL end of the source. */
        _exit(res.outcome == LATCH_CONSOLE_STEP_STOP_EOF ? 0 : 31);
    }

    /* THE PARENT: the writer. */
    FILE *w = fopen(path, "w");
    if (w == NULL) {
        check(false, "the FIFO could not be opened for writing");
        kill(pid, SIGKILL);
        (void)waitpid(pid, NULL, 0);
        unlink(path);
        return;
    }
    fputs("a line before the close\n", w);
    fflush(w);

    /* The writer stays OPEN, so the follow is genuinely running. */
    struct timespec ts = { 0, 150000000L }; /* 150 ms */
    (void)nanosleep(&ts, NULL);

    /* NOW the writer closes: the source reaches its FINAL end. */
    fclose(w);

    int status = 0;
    bool exited = wait_with_deadline(pid, &status, 10000L);
    if (!exited) {
        kill(pid, SIGKILL);
        (void)waitpid(pid, &status, 0);
    }
    unlink(path);

    check(exited,
          "the follow ENDS when a FIFO whose writer closes LATER reaches "
          "its final end -- it does not HANG waiting for a byte that can "
          "never arrive");
    check(exited && WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "the late-closing FIFO's final end is the STOP_EOF outcome -- "
          "not an error and not a hang");
}

/*
 * A SOURCE THAT CANNOT BE READ IS AN ERROR, NOT A HANG AND NOT A
 * SUCCESS.
 *
 * A DIRECTORY IS SUCH A SOURCE, and it is a REAL one: POSIX allows a
 * directory to be OPENED for reading, and the failure comes at the read
 * (`read()` on a directory fails with EISDIR).  So this is a genuine
 * read error, not a synthetic one.
 *
 * The property: the follow must REPORT the failure.  A follow that
 * swallowed the error would keep polling a source that can never produce
 * a byte -- which is a hang with a polite-looking face, and the
 * operator would never learn that the console died.
 */
static void test_an_unreadable_source_is_an_error(void) {
    char path[256];
    tmp_path(path, sizeof(path), "unreadable");
    unlink(path);
    if (mkdir(path, 0700) != 0) {
        check(false, "the directory for the unreadable-source test could "
                     "not be created");
        return;
    }

    FILE *fp = fopen(path, "r");
    if (fp == NULL) {
        /* Some platforms refuse to OPEN a directory.  That is a refusal
         * by the platform, not by the follow, and the property under
         * test cannot be exercised here. */
        check(true, "the platform refuses to open a directory for reading, "
                    "so the unreadable-source property is not exercised "
                    "here");
        rmdir(path);
        return;
    }

    char line[256];
    FILE *sink = fopen("/dev/null", "w");
    latch_console_follow_options_t opt;
    opt.fp            = fp;
    opt.out           = (sink != NULL) ? sink : stdout;
    opt.follow        = true;
    opt.eof_is_final  = false;
    opt.poll_ns       = 20000000L;
    opt.line          = line;
    opt.line_size     = sizeof(line);

    latch_console_follow_result_t res = latch_console_follow_stream(&opt);
    if (sink != NULL) {
        fclose(sink);
    }
    fclose(fp);
    rmdir(path);

    check(res.outcome == LATCH_CONSOLE_STEP_ERROR,
          "a source that CANNOT BE READ is an ERROR -- the follow reports "
          "the failure instead of polling a source that can never produce "
          "a byte");
    check(res.err != 0,
          "the error carries the errno that says WHY the read failed");
    check(latch_console_step_exit_status(res.outcome) != 0,
          "a source that cannot be read is NOT a successful exit -- the "
          "operator's script must be able to see that the console died");
}

int main(void) {
    printf("== LATCH guest console follow (host-sim) ==\n");

    test_the_sleep_decisions();
    test_the_read_decisions();
    test_the_outcomes();
    test_which_sources_have_a_final_end();
    test_a_real_fifo_ends_the_follow();
    test_a_fifo_that_closes_later_ends_the_follow();
    test_a_real_file_waits_and_a_real_sigint_ends_it();
    test_the_drain_only_mode();
    test_the_install_works();
    test_an_unreadable_source_is_an_error();
    test_the_loop_refuses_a_bad_request();

    printf("== %d checks, %d failures ==\n", g_checks, g_failures);
    return (g_failures == 0) ? 0 : 1;
}
