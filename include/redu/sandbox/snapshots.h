/*
 * redu sandbox SDK for C and C++: snapshots and fork: take, list, read and delete snapshots, and a sandbox copied while it runs.
 */
#ifndef REDU_SANDBOX_SNAPSHOTS_H
#define REDU_SANDBOX_SNAPSHOTS_H

#include "sandboxes.h"

#ifdef __cplusplus
extern "C" {
#endif

/* A snapshot's status: being taken, ready (sandboxes can start from it), being deleted, or failed. A later API may add
 * others: compare with strcmp and expect one you do not know. */
#define REDU_SNAPSHOT_CREATING "creating"
#define REDU_SNAPSHOT_AVAILABLE "available"
#define REDU_SNAPSHOT_DELETING "deleting"
#define REDU_SNAPSHOT_ERROR "error"

/* What a snapshot costs to keep, in GBP (a GB is 2^30 bytes, a month 730 hours). */
typedef struct redu_snapshot_price {
    const char *currency;               /* "GBP" */
    double per_gb_month;                /* the storage rate */
    int has_per_month;                  /* 0 while its size is not known: nothing is charged for it then */
    double per_month;                   /* a month of keeping it at its size */
    const redu_json *json;
} redu_snapshot_price;

/* A snapshot of a sandbox: its files, memory and running programs at one moment. It is kept until it is deleted, also
 * after the sandbox is gone, on the server the sandbox ran on: it is not a backup. */
struct redu_snapshot {
    const char *id;
    const char *name;                   /* the name given at its take, or NULL */
    const char *sandbox_id;             /* the sandbox it was taken of */
    const char *template_name;          /* the answer's "template": that sandbox's, and a sandbox made from it gets it */
    const char *status;                 /* REDU_SNAPSHOT_CREATING, _AVAILABLE, _DELETING, _ERROR, or a newer one */
    int has_vcpus;
    int64_t vcpus;
    int has_memory_mb;
    int64_t memory_mb;
    int has_disk_gb;
    int64_t disk_gb;
    int has_size_bytes;
    int64_t size_bytes;                 /* bytes it holds: its memory, and the blocks of its disk it used */
    const char *created_at;
    const redu_snapshot_price *price;   /* NULL before the API of 21 Nov 2026, which adds billing */
    const redu_json *json;
};

typedef struct redu_snapshot_list {
    const redu_snapshot *items;
    size_t count;
    const redu_json *json;
} redu_snapshot_list;

/* A take's input. NULL takes it with no name. */
typedef struct redu_take_snapshot_input {
    const char *name;                   /* 1 to 255 printable characters */
} redu_take_snapshot_input;

/* A take's options, as create's: an Idempotency-Key, and how a 202 is waited on. The client never sends a take twice
 * by itself: a take whose answer was lost may still be running, and may have taken the snapshot. */
typedef redu_create_options redu_take_snapshot_options;

/* A fork's input: the copy's own name, lifetime, env, spend cap and idle pause. Its template, size, public-ness and
 * egress rules are the original's. NULL sends {} (every default); every field left unset is not sent. */
typedef struct redu_fork_sandbox_input {
    const char *name;                   /* 1 to 255 printable characters */
    /* How long the copy lives: 60 up to the account's max_lifetime_s, 3600 by default. Never 0 (redu refuses it): an
     * extend of the copy with timeout_s 0 gives it no end once it runs. */
    redu_opt_int timeout_s;
    const redu_kv *env;                 /* the only env its commands get: the original's is not copied */
    size_t env_count;
    redu_opt_num max_spend;             /* the copy's own cap in GBP, 0.10 to 1000: the original's is not copied */
    redu_opt_int idle_pause_s;          /* 0 to 86400 (0 never pauses it); unset, the copy keeps the original's */
} redu_fork_sandbox_input;

/* A fork's options, as create's: an Idempotency-Key, and how a 202 is waited on. The client never sends a fork twice by
 * itself: a fork whose answer was lost may still be running, and a second one makes a second copy. */
typedef redu_create_options redu_fork_options;

/*
 * POST /v1/sandboxes/{id}/snapshots: a snapshot of a running or paused sandbox, once it is taken. The sandbox pauses for
 * about a second while it is written, then goes on. A 202 is waited on unless options->no_wait: then *pending gets the
 * 202 and *out stays NULL (pending may be NULL when no_wait is not set). The snapshot costs storage by its size until it
 * is deleted.
 *
 * Never sent twice by this client: a take whose answer never came (network_error) or that was not waited out
 * (wait_timeout) may still have taken the snapshot, and list_snapshots shows it once it is.
 * 409 sandbox_busy_for_snapshot: a command or a file transfer runs in it; take it between commands.
 * 409 snapshot_not_possible: it is not running or paused (resume a suspended one first).
 * 409 snapshot_limit_reached: the account holds the most snapshots it can; delete one.
 * 409 snapshot_in_progress: another take of this sandbox runs (one at a time); its hint names the request to wait for.
 * 409 sandbox_has_volumes: a sandbox with volumes cannot be snapshotted.
 * 503 snapshot_not_taken: nothing was kept; safe to take again.
 * 503 snapshot_outcome_unknown: the answer was lost and the snapshot MAY have been taken: if it was, it is never
 * listed (list_snapshots cannot show it), yet it counts against the snapshot limit. Wait a few minutes before you take
 * another; the error's hint says what to do if snapshot_limit_reached answers while fewer snapshots are listed.
 */
redu_error *redu_sandboxes_take_snapshot(redu_client *client, const char *id, const redu_take_snapshot_input *input,
                                         const redu_take_snapshot_options *options, redu_snapshot **out,
                                         redu_pending **pending);
/* GET /v1/sandboxes/snapshots: the caller's snapshots, oldest first, each with its status. */
redu_error *redu_sandboxes_list_snapshots(redu_client *client, redu_snapshot_list **out);
/* GET /v1/sandboxes/snapshots/{snapshot_id}: one snapshot. 404 snapshot_not_found when it is not yours or is gone. */
redu_error *redu_sandboxes_get_snapshot(redu_client *client, const char *snapshot_id, redu_snapshot **out);
/*
 * DELETE /v1/sandboxes/snapshots/{snapshot_id}: returns once the snapshot is gone. Sandboxes made from it keep running.
 * A 202 is waited on unless options->no_wait (then *pending gets it). 409 snapshot_deleting while it is still being
 * taken or another delete holds it: try again in a minute. Never sent twice by this client: call it again.
 */
redu_error *redu_sandboxes_delete_snapshot(redu_client *client, const char *snapshot_id,
                                           const redu_wait_options *options, redu_pending **pending);
/*
 * POST /v1/sandboxes/{id}/fork: a NEW sandbox, a running copy of a running or paused one as it is now (its files,
 * memory and running programs), at its template and size, once it runs. The original goes on, pausing a moment while
 * its memory is copied. The copy has its own id (forked_from names the original), and is public when the original is
 * (with no public names yet). Programs keep running in the copy, so anything they do outside happens twice. A 202 is
 * waited on unless options->no_wait (then *pending gets it and *out stays NULL).
 *
 * Never sent twice by this client: a fork whose answer was lost may still be running, and a second one makes a second
 * copy (list shows the first once it runs). 409 fork_not_now (a command or a file transfer runs in it: fork it between
 * commands), fork_unsupported, sandbox_not_running, sandbox_has_volumes; 503 fork_no_room (its server is full: try
 * again in a few minutes).
 */
redu_error *redu_sandboxes_fork(redu_client *client, const char *id, const redu_fork_sandbox_input *input,
                                const redu_fork_options *options, redu_sandbox **out, redu_pending **pending);

#ifdef __cplusplus
}
#endif
#endif
