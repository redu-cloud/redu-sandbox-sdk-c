/*
 * redu sandbox SDK for C and C++: commands, run to their end (exec) or in the background.
 */
#ifndef REDU_SANDBOX_EXEC_H
#define REDU_SANDBOX_EXEC_H

#include "sandboxes.h"

#ifdef __cplusplus
extern "C" {
#endif

/* POST /v1/sandboxes/{id}/exec and /commands: exactly one of argv and command. */
struct redu_exec_input {
    const char *const *argv;            /* a program and its arguments, passed unchanged: 1 to 64 items */
    size_t argc;
    const char *command;                /* or a command line, run by /bin/sh -c: up to 16384 characters */
    const redu_kv *env;
    size_t env_count;
    const char *cwd;
    const char *stdin_text;             /* sent as "stdin": at most 64 KiB */
    redu_opt_int timeout_ms;            /* exec: 1000 to 30000 (default 30000); background: at most 3600000 */
};
typedef struct redu_exec_input redu_command_input;

/* One command's end. stdout and stderr are cut at 64 KiB each. */
struct redu_exec_result {
    int has_exit_code;
    int64_t exit_code;
    int has_signal;
    int64_t signal;
    const char *stdout_text;            /* the answer's "stdout" */
    size_t stdout_len;
    const char *stderr_text;            /* the answer's "stderr" */
    size_t stderr_len;
    int stdout_truncated;
    int stderr_truncated;
    int has_duration_ms;
    double duration_ms;
    int resumed;                        /* the command resumed the sandbox from suspend before it ran */
    /* The key it ran under, and how many requests it took (exec's answer only). */
    const char *idempotency_key;
    int attempts;
    /* 1 when it ran at the sandbox's own endpoint (direct commands: see redu_client_options.direct); its
     * idempotency_key is then "". */
    int direct;
    const redu_json *json;
};

typedef struct redu_exec_options {
    /* The command's Idempotency-Key. Default: a new random key per call; redu binds a key to the first command started
     * with it for about a day and answers a repeat from that command without running it again. */
    const char *idempotency_key;
    /* How many requests one call may send in all (repeats after a lost answer included). Default 4. */
    redu_opt_int max_attempts;
} redu_exec_options;

/*
 * POST /v1/sandboxes/{id}/exec: one command, answered with its exit code and output once it has ended (at most 30 s).
 * A 202, a lost connection or a proxy's page is sent again with the SAME key (never runs it twice); 502
 * exec_outcome_unknown once more; 502 exec_result_lost comes back with ran YES; 503 exec_not_started and 429
 * sandbox_busy are tried once more under a new key when the key is the client's own. Every error carries ran and
 * idempotency_key. A non-zero exit code is a result, not an error.
 */
redu_error *redu_sandboxes_exec(redu_client *client, const char *id, const redu_exec_input *input,
                                const redu_exec_options *options, redu_exec_result **out);

/* ---- background commands ----------------------------------------------------------------------------------------- */

/* A background command's state. status: "running", "exited" (exit_code, or signal when a signal ended it) or "lost". */
typedef struct redu_command {
    const char *id;
    const char *status;
    const char *cmdline;
    int has_pid;
    int64_t pid;
    int has_exit_code;
    int64_t exit_code;
    int has_signal;
    int64_t signal;
    const char *error;                  /* how it was lost */
    const char *started_at;
    const char *ended_at;
    int has_duration_ms;
    double duration_ms;
    int64_t stdout_bytes;
    int64_t stderr_bytes;
    /* A start's answer: the key it started under and how many requests it took (NULL and 0 otherwise). */
    const char *idempotency_key;
    int attempts;
    const redu_json *json;
} redu_command;

typedef struct redu_command_list {
    const redu_command *items;
    size_t count;
    const redu_json *json;
} redu_command_list;

/* GET /v1/sandboxes/{id}/commands/{command_id}: the command and its output from the offsets asked for. */
typedef struct redu_command_output {
    const redu_command *command;
    const char *stdout_text;
    size_t stdout_len;
    const char *stderr_text;
    size_t stderr_len;
    int64_t stdout_offset;              /* where this answer's stdout starts */
    int64_t stdout_next;                /* the offset to ask from next */
    int64_t stdout_lost;                /* bytes dropped before the offset asked for (only the last 1 MiB is kept) */
    int stdout_more;                    /* more is ready past stdout_next: ask again at once */
    int64_t stderr_offset;
    int64_t stderr_next;
    int64_t stderr_lost;
    int stderr_more;
    const redu_json *json;
} redu_command_output;

/* wait_for_command's answer: the command once it has ended, and all of its output read while following it. */
typedef struct redu_command_end {
    const redu_command *command;
    const char *stdout_text;
    size_t stdout_len;
    const char *stderr_text;
    size_t stderr_len;
    int64_t stdout_lost;
    int64_t stderr_lost;
} redu_command_end;

typedef struct redu_get_command_options {
    redu_opt_int stdout_offset;         /* bytes already read: the answer holds what follows (default 0) */
    redu_opt_int stderr_offset;
    redu_opt_int wait_ms;               /* 0 to 20000: wait up to this long for output past the offsets, or the end */
} redu_get_command_options;

typedef struct redu_follow_command_options {
    redu_opt_int stdout_offset;
    redu_opt_int stderr_offset;
    redu_opt_int wait_ms;               /* how long each read waits for output, 0 to 20000; default 20000 */
    redu_opt_int timeout_ms;            /* stop following after this long (wait_timeout; the command runs on) */
} redu_follow_command_options;

/* POST /v1/sandboxes/{id}/commands: a command started in the background (at most an hour), with exec's rules for a lost
 * answer and its Idempotency-Key. At most 16 run at once per sandbox (429 sandbox_busy). */
redu_error *redu_sandboxes_start_command(redu_client *client, const char *id, const redu_command_input *input,
                                         const redu_exec_options *options, redu_command **out);
/* GET /v1/sandboxes/{id}/commands: the running background commands and the last 32 that ended. */
redu_error *redu_sandboxes_list_commands(redu_client *client, const char *id, redu_command_list **out);
/* GET /v1/sandboxes/{id}/commands/{command_id}. options may be NULL. */
redu_error *redu_sandboxes_get_command(redu_client *client, const char *id, const char *command_id,
                                       const redu_get_command_options *options, redu_command_output **out);
/* DELETE /v1/sandboxes/{id}/commands/{command_id}: signal (NULL: "TERM"; or KILL, INT, HUP, QUIT, USR1, USR2). */
redu_error *redu_sandboxes_stop_command(redu_client *client, const char *id, const char *command_id,
                                        const char *signal, redu_command **out);

/* A command's output as it comes: each call reads the next answer that carries output, or the last one. */
typedef struct redu_command_follow redu_command_follow;
redu_error *redu_sandboxes_follow_command(redu_client *client, const char *id, const char *command_id,
                                          const redu_follow_command_options *options, redu_command_follow **out);
/* The next answer (*out, free with redu_free), or *out NULL once the command has ended and all output is read. */
redu_error *redu_command_follow_next(redu_command_follow *follow, redu_command_output **out);
/* Where the follow stands: the offsets to follow again from. */
void redu_command_follow_offsets(const redu_command_follow *follow, int64_t *stdout_offset, int64_t *stderr_offset);
void redu_command_follow_free(redu_command_follow *follow);

/* follow_command to the command's end, with its output joined. */
redu_error *redu_sandboxes_wait_for_command(redu_client *client, const char *id, const char *command_id,
                                            const redu_follow_command_options *options, redu_command_end **out);

#ifdef __cplusplus
}
#endif
#endif
