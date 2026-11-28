/*
 * latch_console_follow.h -- the guest console FOLLOW loop, and the
 * decisions that make it EXIT.
 *
 * WHY THIS EXISTS
 * ---------------
 * `latchctl console -f` mirrors the guest kernel console to the
 * operator's terminal.  It is the ONLY way to read what the guest
 * printed: the minimal IFS ships no `cat`, no `tail` and no `grep`.
 *
 * The old implementation was:
 *
 *     for (;;) {
 *         struct timespec ts = { .tv_sec = 0, .tv_nsec = 200000000L };
 *         (void)nanosleep(&ts, NULL);
 *         clearerr(fp);
 *         while (fgets(line, sizeof(line), fp) != NULL) { ... }
 *     }
 *     // NOTREACHED
 *
 * and that loop had FOUR defects, all of them the same shape:
 *
 *   1. IT NEVER EXITED.  There was no exit condition at all -- not a
 *      signal, not an end of input, nothing.  The only way out was for
 *      something to kill the process.
 *
 *   2. THE SLEEP'S RESULT WAS DISCARDED.  **SDP 8.0 HAS NO
 *      `SA_RESTART`**, so a signal interrupts a blocking call and the
 *      call returns -1 with `errno == EINTR`.  The QNX 8.0 C Library
 *      Reference says so for `nanosleep()`: "The nanosleep() function
 *      was interrupted by a signal (errno is set)", and `EINTR` is
 *      "The nanosleep() function was interrupted by a signal".  The old
 *      code threw that away, so a signal woke the sleep and the loop
 *      simply slept again: the loop could not be woken by a signal AT
 *      ALL, and once any handler was installed the command became
 *      un-interruptible.
 *
 *   3. A NULL FROM `fgets()` WAS READ AS "END OF FILE".  `fgets()`
 *      returns NULL for THREE different reasons: end of file, a read
 *      error, and an interrupted read (`errno == EINTR` -- the QNX 8.0
 *      `read()` reference: "If read() is interrupted by a signal before
 *      it reads any data, it returns -1 and sets errno to EINTR").  An
 *      interrupted read is NOT an end of file, and treating it as one
 *      would end a follow that still had data to deliver.
 *
 *   4. END OF FILE WAS TREATED AS FINAL, WHICH IS WRONG FOR THE
 *      SHIPPED SOURCE.  The QNX 8.0 `read()` reference says: "If the
 *      file is a device special file, the result of subsequent calls to
 *      read() will work, based on the then-current state of the device
 *      (that is, the end of file is transitory)", and for a regular
 *      file "If the starting position is at or after the end of file,
 *      read() returns zero" -- and the file may be appended to at any
 *      moment.  The shipped console IS a regular file under
 *      `/dev/shmem`, written by the hypervisor's `hostdev >` redirect,
 *      so its end-of-file is TRANSIENT: the follow must wait for more.
 *      By contrast, "When attempting to read from an empty pipe or
 *      FIFO: If no process has the pipe open for writing, read()
 *      returns 0 to indicate the end of file" -- that end IS final.
 *
 * THE SHAPE OF THE FIX
 * --------------------
 * The decisions live HERE, in a shipped header, and `qnx/latchctl.c`
 * CALLS them -- so a host test runs the operator's own code, not a copy
 * of it.  The header carries:
 *
 *   * the outcome enum, whose ZERO value is the UNKNOWN one, so an
 *     unassigned decision establishes NOTHING;
 *   * the decisions for a poll sleep and for a read that produced no
 *     line;
 *   * the rule that decides whether a source's end-of-file is final;
 *   * the signal handler, which sets a FLAG (a handler cannot do the
 *     work itself: it cannot print and it cannot close the stream);
 *   * and the follow loop itself.
 *
 * The host test `qnx/latch_console_follow_test.c` runs the loop against
 * a REAL FIFO and a REAL growing file, and interrupts a REAL child
 * process with a REAL SIGINT.
 *
 * THE INVARIANT, IN ONE SENTENCE
 * ------------------------------
 * **A FOLLOW LOOP THAT CANNOT BE INTERRUPTED IS A HANG, AND A FOLLOW
 * LOOP THAT EXITS ON A TRANSIENT END-OF-FILE LOSES THE CONSOLE.**
 */
#ifndef LATCH_CONSOLE_FOLLOW_H_
#define LATCH_CONSOLE_FOLLOW_H_

#include <errno.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>

/* -------------------------------------------------------------------------
 * 1. THE OUTCOME
 * -------------------------------------------------------------------------
 *
 * ONE enum for the whole follow, because the loop has exactly three
 * places where a decision is made (the sleep, the read, and the
 * termination check) and they all answer the same question: what does
 * the follow do next?
 *
 * THE ZERO VALUE IS `UNKNOWN`, AND THAT MATTERS.  An outcome variable
 * that was never assigned must establish NOTHING -- it must not be
 * mistaken for "keep going" and it must not be mistaken for "stop".
 * This is the same convention the guest-child lifecycle uses
 * (`qnx/latch_guest_child.h`), and the opposite of the guest-control
 * gate's `ALLOW = 0`; the difference is recorded in AGENTS.md.
 */
typedef enum {
    LATCH_CONSOLE_STEP_UNKNOWN   = 0, /* never assigned: establishes nothing */
    LATCH_CONSOLE_STEP_CONTINUE,      /* keep following */
    LATCH_CONSOLE_STEP_RETRY,         /* the call was interrupted: ask again */
    LATCH_CONSOLE_STEP_STOP_SIGNAL,   /* a termination signal arrived */
    LATCH_CONSOLE_STEP_STOP_EOF,      /* the source reached a FINAL end */
    LATCH_CONSOLE_STEP_ERROR          /* the source failed */
} latch_console_step_t;

/*
 * IS THIS OUTCOME A STOP?
 *
 * EXACTLY TWO of the outcomes stop the follow: the signal and the
 * final end of the source.  An interrupted call does NOT stop it (it
 * asks again), and an error does not stop it either -- an error is
 * reported, and a reported error is a stop, but the DECISION is made
 * by the caller on the error's own errno.
 */
static inline bool latch_console_step_stops(latch_console_step_t step) {
    return step == LATCH_CONSOLE_STEP_STOP_SIGNAL ||
           step == LATCH_CONSOLE_STEP_STOP_EOF;
}

/* DOES THIS OUTCOME MEAN "ASK AGAIN"? */
static inline bool latch_console_step_retries(latch_console_step_t step) {
    return step == LATCH_CONSOLE_STEP_RETRY;
}

/*
 * WHAT EXIT STATUS DOES THIS OUTCOME MEAN?
 *
 * ZERO for the TWO outcomes that mean "the follow ended as it should" --
 * the operator's signal, and the source's final end -- and NON-ZERO for
 * everything else.
 *
 * THE UNKNOWN OUTCOME IS NON-ZERO, AND THAT IS THE POINT.  An outcome
 * that was never established establishes NOTHING, so it must NOT be
 * reported as a success: a command that mirrors the console and then
 * exits 0 without ever establishing WHY it stopped would let a script
 * believe the follow completed normally when nothing established that.
 * FAILING CLOSED HERE COSTS NOTHING -- the two outcomes that mean
 * success are still zero -- and it removes the temptation to decide
 * "success" at the call site, which is where a second implementation
 * would drift away from this one.
 */
static inline int latch_console_step_exit_status(latch_console_step_t step) {
    if (step == LATCH_CONSOLE_STEP_STOP_SIGNAL) {
        return 0;
    }
    if (step == LATCH_CONSOLE_STEP_STOP_EOF) {
        return 0;
    }
    return 1;
}

/* -------------------------------------------------------------------------
 * 2. THE DECISIONS
 * -------------------------------------------------------------------------
 */

/*
 * AFTER THE POLL SLEEP.
 *
 * `sleep_rc == 0` means the interval elapsed.  `sleep_rc == -1` with
 * `errno == EINTR` means a signal interrupted it -- and on SDP 8.0,
 * where there is no `SA_RESTART`, that is the NORMAL way a signal
 * reaches a sleeping thread.  The interrupted sleep is a RETRY, not an
 * error and not a stop.
 *
 * A TERMINATION THAT IS ALREADY PENDING WINS.  The sleep was
 * interrupted BY the signal, so the flag is set: the follow must end
 * now rather than sleep again.
 */
static inline latch_console_step_t latch_console_sleep_decide(int sleep_rc,
                                                              int sleep_errno,
                                                              bool terminating) {
    if (terminating) {
        return LATCH_CONSOLE_STEP_STOP_SIGNAL;
    }
    if (sleep_rc == 0) {
        return LATCH_CONSOLE_STEP_CONTINUE;
    }
    if (sleep_errno == EINTR) {
        return LATCH_CONSOLE_STEP_RETRY;
    }
    return LATCH_CONSOLE_STEP_ERROR;
}

/*
 * AFTER A READ THAT PRODUCED NO LINE.
 *
 * `fgets()` returns NULL for three different reasons, and the caller
 * has to tell them apart with `feof()`, `ferror()` and the `errno`:
 *
 *   * END OF FILE (`at_eof`): the source has no more data RIGHT NOW.
 *     Whether that is FINAL depends on the source: a FIFO whose writer
 *     closed will never produce another byte, while a regular file or
 *     a device may be appended to at any moment.  That is what
 *     `stop_at_eof` carries -- the caller has already decided, from
 *     the source's TYPE, whether this end is final.
 *
 *   * AN ERROR (`at_error`): `errno` says which.  `EINTR` is the
 *     interrupted read, and it is a RETRY -- emphatically NOT an end of
 *     file, and emphatically not a stop.  Anything else is a real
 *     error and is reported as one.
 *
 *   * NEITHER: the stream produced nothing and reported no reason.
 *     That establishes nothing, so the only honest answer is to ask
 *     again.
 */
static inline latch_console_step_t latch_console_read_decide(bool at_eof,
                                                             bool at_error,
                                                             int read_errno,
                                                             bool stop_at_eof) {
    if (at_eof) {
        return stop_at_eof ? LATCH_CONSOLE_STEP_STOP_EOF
                           : LATCH_CONSOLE_STEP_CONTINUE;
    }
    if (at_error) {
        return (read_errno == EINTR) ? LATCH_CONSOLE_STEP_RETRY
                                      : LATCH_CONSOLE_STEP_ERROR;
    }
    return LATCH_CONSOLE_STEP_RETRY;
}

/*
 * IS THIS SOURCE'S END-OF-FILE FINAL?
 *
 * THE PLATFORM RULE, FROM THE QNX 8.0 `read()` REFERENCE:
 *
 *   * a PIPE OR FIFO: "If no process has the pipe open for writing,
 *     read() returns 0 to indicate the end of file" -- so the end is
 *     FINAL: no writer means no more bytes, ever.
 *   * a DEVICE SPECIAL FILE: "the end of file is transitory" -- so the
 *     end is NOT final; more may arrive.
 *   * a REGULAR FILE: read() returns zero at the end, and the file may
 *     be appended to at any moment -- so the end is NOT final.
 *
 * A SOCKET is treated like a FIFO: the peer closed.
 *
 * So the predicate is a property of the SOURCE, and the caller must
 * DERIVE it from the source's type rather than assume it.
 */
static inline bool latch_console_source_eof_is_final(mode_t st_mode) {
    return S_ISFIFO(st_mode) || S_ISSOCK(st_mode);
}

/* -------------------------------------------------------------------------
 * 3. THE TERMINATION FLAG AND THE HANDLER
 * -------------------------------------------------------------------------
 *
 * THE HANDLER CANNOT DO THE WORK ITSELF.  It cannot print (the
 * stdio functions are not async-signal-safe) and it cannot close the
 * stream.  So it sets a FLAG, and the ordinary code reads the flag.
 *
 * The flag is a `volatile sig_atomic_t` because POSIX says that is the
 * only kind of object a signal handler may refer to.
 *
 * THE SETTER AND THE READER ARE SEPARATE FUNCTIONS ON PURPOSE.  The
 * whole interrupt path is the pair: if the setter does not SET, the
 * signal is swallowed; if the reader does not READ, the signal is
 * swallowed.  Both halves are one line each, and both are checked, so
 * neither can be quietly broken.
 */
static volatile sig_atomic_t latch_console_terminate_flag = 0;

/* THE SETTER.  It SETS the flag to a NON-ZERO value. */
static inline void latch_console_terminate_request(void) {
    latch_console_terminate_flag = 1;
}

/* THE READER.  It READS the flag. */
static inline bool latch_console_terminate_requested(void) {
    return latch_console_terminate_flag != 0;
}

/* THE HANDLER ITSELF.  It does the LEAST it can. */
static inline void latch_console_signal_handler(int sig) {
    (void)sig;
    latch_console_terminate_request();
}

/*
 * INSTALL THE HANDLER.
 *
 * `sigaction()`, not `signal()`:
 *
 *   * the QNX 8.0 C Library Reference points new applications at
 *     `sigaction()` ("The sigaction() function provides a more
 *     comprehensive and reliable mechanism for controlling signals; new
 *     applications should use it instead of signal()");
 *   * it makes the handler's LIFETIME explicit -- the handler stays
 *     installed, so a SECOND Ctrl-C does the same thing as the first
 *     instead of reverting to the default action; and
 *   * `sa_flags = 0` is the honest spelling on SDP 8.0, where
 *     `SA_RESTART` DOES NOT EXIST at all (the installed `<signal.h>`
 *     carries "#define SA_RESTART      0x0040 (not supported yet)"
 *     COMMENTED OUT), so there is no restart to ask for and none is
 *     ever granted.
 *
 * SIGTERM IS INSTALLED FIRST, AND IT IS THE ONE THAT MATTERS.  Nothing
 * inherits SIGTERM as ignored, so it is the signal that GUARANTEES the
 * follow is interruptible -- and if it cannot be installed, the follow
 * has no reliable exit and the caller must refuse to start it.  SIGINT
 * is the operator's Ctrl-C and is installed second; a failure there is
 * not fatal, because SIGTERM already provides the interrupt path.
 *
 * MEASURED: on both SDP 8.0 and glibc, `sigaction(SIGINT, handler)`
 * REPLACES an inherited `SIG_IGN` disposition rather than failing with
 * EINVAL, so a command started from a script that ignores SIGINT gets
 * its Ctrl-C back.
 *
 * THE INSTALL LIVES HERE, AND THE FOLLOW LOOP CALLS IT -- NOT THE CLI.
 * That is a deliberate choice, and it is the difference between a
 * property that is GUARANTEED and one that is merely CHECKED.  If the
 * CLI owned the install, a CLI could forget it -- or could guard it
 * behind a condition that is false -- and the follow would silently
 * lose its only interrupt path while every structural check still saw
 * an `latch_console_install_handler()` call somewhere in the function.
 * One install path, in the code that needs it, is the only arrangement
 * that cannot drift.
 */
static inline bool latch_console_install_handler(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = latch_console_signal_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;              /* no SA_RESTART: SDP 8.0 has none */

    if (sigaction(SIGTERM, &sa, NULL) != 0) {
        return false;
    }
    (void)sigaction(SIGINT, &sa, NULL);
    return true;
}

/*
 * A NOTE ON THE SPELLING OF THESE DEFINITIONS (C-15).
 *
 * THE RETURN TYPE AND THE FUNCTION NAME ARE ON ONE LINE, and only the
 * PARAMETER LIST wraps.  That is the convention every shipped header in
 * this repository already follows (`qnx/latch_guest_child.h`,
 * `qnx/latch_ingest_start.h`), and it is not cosmetic: the
 * consistency gate reads a function body by MATCHING THE DEFINITION'S
 * HEAD -- the return type, the name and the open parenthesis -- and a
 * definition whose name starts on the NEXT line is not found by that
 * match.  A formatter that wraps the return type onto its own line
 * would therefore make the gate report "the shipped follow loop is
 * missing", and the failure would look like a missing implementation
 * rather than a reformat.
 *
 * The parameter list may wrap freely: the match ends at the open
 * parenthesis.
 */

/* -------------------------------------------------------------------------
 * 4. THE FOLLOW LOOP
 * -------------------------------------------------------------------------
 */

/* HOW LONG THE LOOP WAITS BETWEEN POLLS. */
#define LATCH_CONSOLE_POLL_NS 200000000L /* 200 ms */

/* WHAT THE LOOP NEEDS TO KNOW. */
typedef struct {
    /* The stream to follow. */
    FILE    *fp;
    /* Where the mirrored bytes go. */
    FILE    *out;
    /* TRUE to follow; FALSE to drain once and stop. */
    bool     follow;
    /* TRUE when this source's end-of-file is FINAL (a FIFO, a socket). */
    bool     eof_is_final;
    /* How long to wait between polls, in nanoseconds. */
    long     poll_ns;
    /* The read buffer, and its size. */
    char    *line;
    size_t   line_size;
} latch_console_follow_options_t;

/* WHAT THE LOOP ESTABLISHED. */
typedef struct {
    latch_console_step_t outcome;
    /* The errno behind the outcome (0 when there was none). */
    int                  err;
    /* How many lines were mirrored. */
    uint64_t             lines;
} latch_console_follow_result_t;

/*
 * DRAIN WHAT THE STREAM HAS, MIRRORING IT.
 *
 * Returns the step.  `lines` is incremented for every line mirrored,
 * and `err` carries the errno of a failure.
 */
static inline latch_console_step_t latch_console_drain(FILE *fp, FILE *out,
                                                        char *line,
                                                        size_t line_size,
                                                        bool stop_at_eof,
                                                        uint64_t *lines,
                                                        int *err) {
    for (;;) {
        errno = 0;
        char *got = fgets(line, (int)line_size, fp);
        if (got != NULL) {
            fputs(line, out);
            fflush(out);
            if (lines != NULL) {
                ++(*lines);
            }
            continue;
        }

        /* NO LINE.  The errno is read HERE, immediately after the call,
         * because it is the only thing that tells an interrupted read
         * from a real error. */
        int read_errno = errno;
        bool at_eof    = (feof(fp) != 0);
        bool at_error  = (ferror(fp) != 0);
        clearerr(fp);

        latch_console_step_t step =
            latch_console_read_decide(at_eof, at_error, read_errno, stop_at_eof);
        if (step == LATCH_CONSOLE_STEP_ERROR && err != NULL) {
            *err = read_errno;
        }
        return step;
    }
}

/*
 * THE FOLLOW LOOP.
 *
 * THE ORDER OF THE THREE CHECKS IS THE POINT:
 *
 *   1. the termination flag is checked FIRST, so a signal that
 *      arrived while we were mirroring is honoured at once;
 *   2. the sleep's result is DECIDED, not discarded, so a signal
 *      interrupts it and the loop wakes up;
 *   3. the drain's result is DECIDED, so an interrupted read is
 *      retried and a transient end-of-file does not end the follow.
 */
static inline latch_console_follow_result_t latch_console_follow_stream(
    const latch_console_follow_options_t *opt) {
    latch_console_follow_result_t res;
    res.outcome = LATCH_CONSOLE_STEP_UNKNOWN;
    res.err     = 0;
    res.lines   = 0u;

    if (opt == NULL || opt->fp == NULL || opt->out == NULL ||
        opt->line == NULL || opt->line_size == 0u) {
        res.outcome = LATCH_CONSOLE_STEP_ERROR;
        res.err     = EINVAL;
        return res;
    }

    /*
     * THE HANDLER IS INSTALLED HERE, NOT AT THE CALL SITE.
     *
     * The install belongs to the code that NEEDS it.  A CLI that owned
     * the install could forget it -- or could guard it behind a
     * condition that is false -- and the follow would silently lose its
     * only interrupt path while the source still showed an
     * `latch_console_install_handler()` call.  Here there is ONE install
     * path, and it is on the path the follow actually takes.
     *
     * The handler is installed ONLY when following: without `-f` the
     * command reads the backlog and returns, and there is nothing to
     * interrupt -- and changing the signal disposition of a one-shot
     * read would take the operator's Ctrl-C away from it.
     *
     * If the install FAILS, the follow refuses to start: a follow with
     * no reliable interrupt path is the hang this finding is about, so
     * it must not be entered at all.
     */
    if (opt->follow && !latch_console_install_handler()) {
        int install_errno = errno;
        res.outcome = LATCH_CONSOLE_STEP_ERROR;
        res.err     = install_errno;
        return res;
    }

    /*
     * THE BACKLOG IS MIRRORED FIRST, so the operator sees what the
     * guest has already printed instead of waiting a poll interval
     * for it.
     *
     * THE BACKLOG DRAIN'S END-OF-FILE DECISION IS CONDITIONED ON
     * `follow` -- AND NOT ON THE SOURCE'S PERMANENCE.  The two drains
     * have DIFFERENT JOBS:
     *
     *   * the BACKLOG drain answers "is there anything left to mirror
     *     RIGHT NOW?", and the answer for a following command is "no,
     *     not right now" -- a CONTINUE.  The follow keeps waiting;
     *   * the FOLLOW drain answers "has this source reached its FINAL
     *     end?", and that is the question the source's TYPE answers --
     *     a FIFO whose writer closed is finished, and a growing regular
     *     file is not.
     *
     * Conflating the two is how the in-loop final end becomes
     * unreachable: if the backlog drain consumed the final end, the
     * follow would have ended before it ever started following, and the
     * decision the source's type makes would never be exercised.
     */
    bool stop_at_eof = !opt->follow;
    latch_console_step_t step =
        latch_console_drain(opt->fp, opt->out, opt->line, opt->line_size,
                            stop_at_eof, &res.lines, &res.err);
    if (step == LATCH_CONSOLE_STEP_STOP_EOF) {
        res.outcome = step;
        return res;
    }
    if (step == LATCH_CONSOLE_STEP_ERROR) {
        res.outcome = step;
        return res;
    }

    if (!opt->follow) {
        /* Not following: the backlog is the whole job, and the end of
         * it is the end of the command. */
        res.outcome = LATCH_CONSOLE_STEP_STOP_EOF;
        return res;
    }

    for (;;) {
        /* 1. THE TERMINATION FLAG. */
        if (latch_console_terminate_requested()) {
            res.outcome = LATCH_CONSOLE_STEP_STOP_SIGNAL;
            return res;
        }

        /* 2. THE SLEEP.  Its result is DECIDED, not discarded. */
        struct timespec ts;
        ts.tv_sec  = 0;
        ts.tv_nsec = opt->poll_ns;
        errno = 0;
        int sleep_rc = nanosleep(&ts, NULL);
        int sleep_errno = errno;

        step = latch_console_sleep_decide(sleep_rc, sleep_errno,
                                           latch_console_terminate_requested());
        if (step == LATCH_CONSOLE_STEP_STOP_SIGNAL) {
            res.outcome = step;
            return res;
        }
        if (step == LATCH_CONSOLE_STEP_ERROR) {
            res.outcome = step;
            res.err     = sleep_errno;
            return res;
        }

        /* 3. THE DRAIN. */
        step = latch_console_drain(opt->fp, opt->out, opt->line, opt->line_size,
                                    opt->eof_is_final, &res.lines, &res.err);
        if (step == LATCH_CONSOLE_STEP_STOP_EOF) {
            res.outcome = step;
            return res;
        }
        if (step == LATCH_CONSOLE_STEP_ERROR) {
            res.outcome = step;
            return res;
        }
        /* CONTINUE (a transient end-of-file) or RETRY (an interrupted
         * read): both mean "there is nothing more RIGHT NOW", so go
         * back to the top and wait. */
    }
}

#endif /* LATCH_CONSOLE_FOLLOW_H_ */
