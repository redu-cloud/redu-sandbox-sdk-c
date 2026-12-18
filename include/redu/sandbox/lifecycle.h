/*
 * redu sandbox SDK for C and C++: a sandbox's life: pause, suspend, resume, extend, its lifecycle settings, the account's
 * limits and ended sandboxes.
 */
#ifndef REDU_SANDBOX_LIFECYCLE_H
#define REDU_SANDBOX_LIFECYCLE_H

#include "sandboxes.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ---- pause, suspend, resume -------------------------------------------------------------------------------------- */

/*
 * The answer of a pause, a resume or a suspend.
 *  - paused: its CPUs stop and it keeps its memory; it runs no commands.
 *  - suspended: its memory and disk are saved and its memory freed; its next command or a resume brings it back.
 *  - running: it runs again (a resume).
 * A paused or suspended sandbox costs storage only: its memory at the storage rate, never CPU or memory by the hour
 * (redu_sandbox_price.paused_or_suspended_per_hour). It is still deleted at its expires_at and still counts against the
 * account's limits.
 */
struct redu_state_result {
    const char *id;
    const char *action;                 /* "pause", "resume" or "suspend" */
    const char *status;                 /* "running", "paused" or "suspended" */
    int already;                        /* it was in that state already: nothing changed */
    const char *from;                   /* "disk": a resume of a suspended sandbox came back from disk; else NULL */
    const char *expires_at;             /* when it is deleted by itself; NULL: no end. Direct: as this client last saw it */
    const char *via;                    /* "direct": done at the sandbox's own endpoint; NULL: through the API */
    const redu_json *json;
};

/*
 * POST /v1/sandboxes/{id}/pause: its CPUs stop and it keeps its memory, so everything in it carries on as it was after
 * resume. While paused it runs no commands (409 sandbox_not_running) and its public names do not answer. It costs
 * storage only, as a suspended sandbox does: its memory at the storage rate (its template's
 * price.paused_or_suspended_per_hour), never CPU or memory by the hour. It is still deleted at its expires_at. Pausing a
 * paused sandbox answers already. 409 sandbox_suspended (a suspended sandbox cannot be paused), 409 sandbox_state_busy
 * while another pause, suspend or resume of it runs.
 *
 * It goes to the sandbox's own endpoint first when its create gave this client a token that may pause it; anything else
 * goes to the API, which runs every check. Done at the sandbox's own endpoint (via "direct"), the sandbox still reads
 * running in redu_sandboxes_get and redu_sandboxes_list until it is resumed or paused through the API.
 *
 * No body and never an Idempotency-Key (redu keys its replay cache on the credential and the key whatever the route, so
 * a reused key would replay a pause's answer for a resume). Not repeated by the client on a lost answer: calling again
 * is safe. A 202 is waited on unless options->no_wait: then *pending gets it and *out stays NULL.
 */
redu_error *redu_sandboxes_pause(redu_client *client, const char *id, const redu_wait_options *options,
                                 redu_state_result **out, redu_pending **pending);

/*
 * POST /v1/sandboxes/{id}/resume: a paused or suspended sandbox runs again as it was (from "disk" after a suspend); its
 * names answer again, and it is billed again as a running sandbox: its memory by the hour, and its CPU while busy.
 * Resuming a running sandbox answers already. 409 sandbox_resume_unavailable: no room right now, it stays suspended with
 * its memory and files (try again in a few minutes). Needs an account that can pay, as a create does (402 otherwise).
 * Goes to the sandbox's own endpoint first, as a pause does; otherwise the same rules as a pause.
 */
redu_error *redu_sandboxes_resume(redu_client *client, const char *id, const redu_wait_options *options,
                                  redu_state_result **out, redu_pending **pending);

/*
 * POST /v1/sandboxes/{id}/suspend: its memory and disk are saved and its memory freed. While suspended it costs storage
 * only, as a paused sandbox does: its memory at the storage rate, never CPU or memory by the hour. Its programs stop and
 * its names do not answer until resume, or its next command (which resumes it first). It still counts against the
 * account's limits and is still deleted at its expires_at. 409 sandbox_cannot_suspend while a command or file transfer
 * runs in it, or a moment after its create (try again in a minute; if it keeps answering this, pause it instead).
 * Always through the API; otherwise the same rules as a pause.
 */
redu_error *redu_sandboxes_suspend(redu_client *client, const char *id, const redu_wait_options *options,
                                   redu_state_result **out, redu_pending **pending);

/* ---- extend ------------------------------------------------------------------------------------------------------ */

typedef struct redu_extend_options {
    /* Sent as Idempotency-Key. Leave it NULL for a keep-alive: redu replays the first answer to a repeated key for 24
     * hours, so an extend repeated under one key extends nothing. Extending again without a key is always safe. */
    const char *idempotency_key;
    int no_wait;
    redu_opt_int wait_timeout_ms;
} redu_extend_options;

/*
 * POST /v1/sandboxes/{id}/extend: the sandbox then lives timeout_s seconds from now, never less than it already would:
 * 60 up to the account's max_lifetime_s (redu_sandboxes_limits), and at most that long after it was created
 * (max_expires_at, NULL when there is no latest end; capped says the account's longest life cut the ask). The free
 * sandbox lives at most 30 days after its create: a timeout_s above 2592000 for it is a 400 validation_error. Answered
 * with the sandbox (has_extend set) and its new expires_at, previous_expires_at and extended (0 when it already lived
 * longer, or already had no end). A 202 is waited on unless options->no_wait.
 *
 * timeout_s 0 takes its end away (no end) where redu_sandboxes_limits answers no_end, for a sandbox with no volumes,
 * never the free sandbox: its expires_at is then NULL. 403 no_end_needs_card for an account with no card; 403
 * free_sandbox_options for the free sandbox; 503 no_end_unavailable when no end cannot be given right now (it keeps the
 * end it had). The value is sent as given: redu checks it.
 *
 * Safe to call again, so it works as a keep-alive. Not repeated by the client on a lost answer: call it again. 409
 * sandbox_deleting; 402 max_spend_reached or spend_cap_reached; 404 sandbox_not_found once it has ended.
 */
redu_error *redu_sandboxes_extend(redu_client *client, const char *id, int64_t timeout_s,
                                  const redu_extend_options *options, redu_sandbox **out, redu_pending **pending);

/* ---- lifecycle: idle pause, lifetime and spend cap in one place --------------------------------------------------- */

/* An API key's monthly sandbox spend cap and what its sandboxes and snapshots have cost this month, in GBP. */
typedef struct redu_key_spend_cap {
    double cap;
    double spent;
} redu_key_spend_cap;

/* What a lifecycle change did to the idle pause: has_from is 0 when none was set before. */
typedef struct redu_idle_pause_change {
    int has_from;
    int64_t from;
    int64_t to;
} redu_idle_pause_change;

/* What a lifecycle change did to the spend cap: a side with its has_* 0 had no cap. */
typedef struct redu_max_spend_change {
    int has_from;
    double from;
    int has_to;
    double to;
} redu_max_spend_change;

/* What a lifecycle change did to the end: from and to are NULL for no end. */
typedef struct redu_expires_at_change {
    const char *from;
    const char *to;
    int capped;
    int extended;
} redu_expires_at_change;

/* What a lifecycle change did, each part only when it changed it (NULL otherwise). */
typedef struct redu_lifecycle_changes {
    const redu_idle_pause_change *idle_pause_s;
    const redu_max_spend_change *max_spend;
    const redu_expires_at_change *expires_at;
    const redu_json *json;
} redu_lifecycle_changes;

/* What puts a sandbox to sleep and what ends it, in one place. A change's answer is the same view with changed set. */
struct redu_lifecycle {
    const char *id;
    const char *status;
    /* Seconds without activity before it is paused by itself; has_idle_pause_s 0 when none was set. 0 never pauses. */
    int has_idle_pause_s;
    int64_t idle_pause_s;
    int idle_pause_changeable;          /* whether redu_sandboxes_set_lifecycle can change its idle pause now */
    const char *created_at;
    const char *expires_at;             /* NULL: no end */
    const char *max_expires_at;         /* the latest it can live, however often it is extended; NULL: no latest end */
    double spend;                       /* GBP so far */
    int has_max_spend;
    double max_spend;                   /* its own spend cap, when it has one */
    const char *spend_updated_at;
    const redu_key_spend_cap *key_spend_cap;  /* the monthly cap of the API key that made it, or NULL */
    const redu_lifecycle_changes *changed;    /* a change's answer: what it did; NULL on a read */
    /* 1: the change was made but the read just after it failed, so this view is the platform's record. */
    int as_recorded;
    const redu_json *json;
};

/* PUT /v1/sandboxes/{id}/lifecycle: at least one field. A field left unset is not sent and stays as it is. */
typedef struct redu_lifecycle_input {
    /* It then lives this many seconds from now, as extend does: never less than it already would. 60 up to the
     * account's max_lifetime_s; never 0 here (no end is asked of extend). */
    redu_opt_int timeout_s;
    /* A new spend cap in GBP (0.10 to 1000), above what it has cost so far. */
    redu_opt_num max_spend;
    /* 1: sends max_spend null, which removes the cap. Not with max_spend. */
    int remove_max_spend;
    /* A new idle pause, 0 to 86400 seconds; 0 never pauses it, and wakes a sandbox asleep for idleness. */
    redu_opt_int idle_pause_s;
} redu_lifecycle_input;

/*
 * GET /v1/sandboxes/{id}/lifecycle: its idle pause (and whether it can be changed now), its end (expires_at,
 * max_expires_at) and its spend against its cap (spend, max_spend, and the API key's monthly cap). A read: a 202 or a
 * lost answer is read again (still_pending after three tries). 404 sandbox_not_found.
 */
redu_error *redu_sandboxes_get_lifecycle(redu_client *client, const char *id, redu_lifecycle **out);

/*
 * PUT /v1/sandboxes/{id}/lifecycle: changes what ends the sandbox in one place, each field by its own rule: timeout_s as
 * extend does, max_spend a new cap above what it has cost so far (remove_max_spend removes it), idle_pause_s a new idle
 * pause. Answered with the lifecycle after the change and changed. A 202 is waited on unless options->no_wait.
 *
 * Sending the same change again is safe; the client never sends it twice by itself, and never with an Idempotency-Key.
 * One change of a sandbox's lifecycle runs at a time: 409 lifecycle_busy. 409 max_spend_below_spend,
 * idle_pause_not_changeable, idle_pause_change_unsupported, sandbox_deleting; 402 max_spend_reached, spend_cap_reached;
 * 502 idle_pause_outcome_unknown. A change that failed after its idle pause or its cap was applied says so in the error's
 * details ("applied"). The free sandbox takes no max_spend (403 free_sandbox_options, a removal included), and lives at
 * most 30 days after its create (a timeout_s above 2592000 for it is a 400 validation_error).
 */
redu_error *redu_sandboxes_set_lifecycle(redu_client *client, const char *id, const redu_lifecycle_input *input,
                                         const redu_wait_options *options, redu_lifecycle **out,
                                         redu_pending **pending);

/* ---- the account's limits ---------------------------------------------------------------------------------------- */

typedef struct redu_sandbox_resource_counts {
    int64_t sandboxes;
    int64_t vcpus;
    int64_t memory_mb;
    int64_t disk_gb;
} redu_sandbox_resource_counts;

/* The counted sandboxes by state: starting is a sandbox being made. */
typedef struct redu_sandbox_status_counts {
    int64_t starting;
    int64_t running;
    int64_t paused;
    int64_t suspended;
} redu_sandbox_status_counts;

typedef struct redu_sandbox_snapshot_counts {
    int64_t limit;
    int64_t used;
} redu_sandbox_snapshot_counts;

/* Why the free sandbox cannot be had now, as redu answers a refusal. */
typedef struct redu_free_sandbox_reason {
    const char *code;
    const char *message;
    const char *hint;
} redu_free_sandbox_reason;

/*
 * The account's free sandbox and its hours this calendar month (UTC). Every field may be absent: a has_* flag of 0 or a
 * NULL says so, and nothing depends on any of them.
 */
typedef struct redu_free_sandbox_limits {
    int has_available;
    int available;                              /* whether the account can have it now */
    const redu_free_sandbox_reason *reason;     /* why it cannot (NULL: it can, or not said) */
    const redu_sandbox_size *size;              /* 1 vCPU and 1024 MB */
    int has_hours_per_month;
    double hours_per_month;
    int has_hours_used;
    double hours_used;                          /* running and paused time; suspended time does not count */
    int has_hours_left;
    double hours_left;
    const char *month;                          /* YYYY-MM (UTC) */
    const char *resets_at;                      /* the 1st of the next month, UTC */
    const char *sandbox_id;                     /* the live free sandbox's id, or NULL */
    const char *counted;
    const char *at_limit;
    /* The longest it lives after its create, extends included: 2592000 (30 days). It never has no end. */
    int has_max_lifetime_s;
    int64_t max_lifetime_s;
    const redu_json *json;
} redu_free_sandbox_limits;

/* GET /v1/sandboxes/limits: the account's sandbox limits and what counts against them now. */
typedef struct redu_sandbox_limits {
    redu_sandbox_resource_counts limits;
    redu_sandbox_resource_counts used;
    redu_sandbox_resource_counts available;     /* limits less used, never below 0 */
    redu_sandbox_status_counts by_status;
    redu_sandbox_snapshot_counts snapshots;
    const char *counted;                        /* what counts against the limits, in redu's words */
    const char *raise;                          /* how to have them raised, in redu's words */
    /* Whether this account may ask for a sandbox with no end now (timeout_s 0 at create or extend). */
    int has_no_end;
    int no_end;
    /* The largest timeout_s above 0 this account may give, in seconds. */
    int has_max_lifetime_s;
    int64_t max_lifetime_s;
    const redu_free_sandbox_limits *free_sandbox;  /* NULL when redu says nothing of it */
    const redu_json *json;
} redu_sandbox_limits;

/*
 * GET /v1/sandboxes/limits: the account's sandbox limits (sandboxes, vCPUs, memory, disk, snapshots), what counts
 * against them now and what is left; where the API says so, how long its sandboxes may live (max_lifetime_s), whether
 * it may ask for a sandbox with no end (no_end), and its free sandbox's hours and own longest life (free_sandbox). A
 * read: a 202 or a lost answer is read again.
 */
redu_error *redu_sandboxes_limits(redu_client *client, redu_sandbox_limits **out);

/* ---- ended sandboxes --------------------------------------------------------------------------------------------- */

/*
 * A sandbox that ended in the last 7 days, from redu's own record. end_reason: "deleted", "expired" (it reached its
 * expires_at), "max_spend" or "key_spend_cap" (its own cap, or its API key's monthly cap, ended it), "lost" (a sandbox
 * with no end that a hardware failure ended), or NULL when no reason was recorded.
 */
typedef struct redu_ended_sandbox {
    const char *id;
    const char *name;
    const char *template_name;          /* the answer's "template" */
    const char *status;                 /* "ended" */
    int has_vcpus;
    int64_t vcpus;
    int has_memory_mb;
    int64_t memory_mb;
    int has_disk_gb;
    int64_t disk_gb;
    const char *created_at;
    const char *ended_at;
    const char *end_reason;
    double spend;                       /* what it cost in all, in GBP */
    int has_max_spend;
    double max_spend;
    const char *readable_until;         /* 7 days after it ended */
    const char *from_snapshot;
    const char *forked_from;
    const char *network_id;
    const redu_json *json;
} redu_ended_sandbox;

/* One page of ended sandboxes, newest end first. next_cursor asks for the next page; NULL on the last one. */
typedef struct redu_ended_sandbox_page {
    const redu_ended_sandbox *sandboxes;
    size_t count;
    const char *next_cursor;
    const redu_json *json;
} redu_ended_sandbox_page;

typedef struct redu_ended_list_options {
    redu_opt_int limit;                 /* 1 to REDU_ENDED_PAGE_MAX_LIMIT per page; the server's default is 50 */
    const char *cursor;                 /* the last page's next_cursor */
} redu_ended_list_options;

/* GET /v1/sandboxes?state=ended: one page of the sandboxes that ended in the last 7 days. options may be NULL. */
redu_error *redu_sandboxes_list_ended(redu_client *client, const redu_ended_list_options *options,
                                      redu_ended_sandbox_page **out);
/* GET /v1/sandboxes/{id}?state=ended: one sandbox that ended in the last 7 days. 404 sandbox_not_found otherwise. */
redu_error *redu_sandboxes_get_ended(redu_client *client, const char *id, redu_ended_sandbox **out);

#ifdef __cplusplus
}
#endif
#endif
