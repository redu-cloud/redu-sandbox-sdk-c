/*
 * redu sandbox SDK for C and C++: egress and size: a running sandbox's egress rules changed, its connection log, and its
 * resize.
 */
#ifndef REDU_SANDBOX_EGRESS_H
#define REDU_SANDBOX_EGRESS_H

#include "sandboxes.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ---- a change of egress rules ------------------------------------------------------------------------------------ */

/* The answer to a change of egress rules: the sandbox's id, its rules as every read shows them from now on, and how
 * many of its open connections the new rules closed. */
struct redu_egress_changed {
    const char *id;
    redu_sandbox_egress egress;
    int has_connections_closed;         /* 0: the platform did not say */
    int64_t connections_closed;
    const redu_json *json;
};

/*
 * PUT /v1/sandboxes/{id}/egress: replaces the egress rules of a running or paused sandbox, live, with the same body,
 * rules and limits as egress at create (rules NULL: none, so default_action decides every connection; "allow" with no
 * rules removes every rule). Nothing restarts; the open connections the new rules refuse are closed. A 202 is waited on
 * unless options->no_wait: then *pending gets it and *out stays NULL.
 *
 * Sending the same rules again is safe, but the client never sends them twice by itself. One change of a sandbox's
 * rules runs at a time: 409 egress_change_busy. Also 409 egress_change_unavailable (create a sandbox with the rules you
 * need), egress_change_unsupported, egress_not_filtered, sandbox_suspended (resume it first), sandbox_changing (try
 * again in a moment), sandbox_ending, sandbox_not_running; 400 egress_rules_refused; 502 egress_change_outcome_unknown
 * (the change may have been made: send the same rules again).
 */
redu_error *redu_sandboxes_change_egress(redu_client *client, const char *id, const redu_egress_policy *policy,
                                         const redu_wait_options *options, redu_egress_changed **out,
                                         redu_pending **pending);

/* ---- the connection log ------------------------------------------------------------------------------------------ */

/* How many connections were refused before any rule saw them, for each reason, so far. */
typedef struct redu_egress_refusal_counts {
    int64_t too_many_open;
    int64_t too_fast;
    int64_t local_address;
} redu_egress_refusal_counts;

/*
 * One entry of a sandbox's connection log. type says which kind it is, and so which fields it has:
 *  - "connect": a connection the sandbox opened: host, claimed_host, address, requested_address, port, protocol.
 *  - "denied": a connection a rule denied: connect_seq, and rule (its number, 1 for the first) or rule_default.
 *  - "closed": a connection that closed: connect_seq, bytes_out, bytes_in, duration_ms.
 *  - "failed": a connection that failed: connect_seq.
 *  - "refused": connections refused before any rule saw them: reason, counts, and address and port when given.
 * A field the entry does not have is NULL, or its has_ flag is 0.
 */
typedef struct redu_egress_event {
    const char *type;
    int has_seq;
    int64_t seq;                        /* the log's own counter: a later event has a larger seq */
    const char *at;                     /* when it happened (ISO 8601, with milliseconds), or NULL */
    /* connect */
    const char *host;                   /* the name it carried (TLS or HTTP), when the sandbox's name lookup knows it */
    const char *claimed_host;           /* a name it carried that the lookup did not know: shown, never matched */
    const char *address;                /* connect; refused, when given */
    const char *requested_address;      /* the address asked for, when the name sent it to another of its addresses */
    int has_port;
    int64_t port;                       /* connect; refused, when given */
    const char *protocol;               /* "tls", "http" or "tcp" */
    /* denied, closed, failed */
    int has_connect_seq;
    int64_t connect_seq;
    /* denied */
    int rule_default;                   /* 1: no rule matched, and the default action denied it */
    int has_rule;
    int64_t rule;                       /* the number of the rule that denied it, 1 for the first */
    /* closed */
    int has_bytes_out;
    int64_t bytes_out;
    int has_bytes_in;
    int64_t bytes_in;
    int has_duration_ms;
    double duration_ms;
    /* refused */
    const char *reason;                 /* "too_many_open", "too_fast" or "local_address" */
    int has_counts;
    redu_egress_refusal_counts counts;
    const redu_json *json;
} redu_egress_event;

/* One page of a sandbox's connection log. */
typedef struct redu_egress_log_page {
    const redu_egress_event *events;
    size_t count;
    int64_t next_since;                 /* ask again with since = next_since for what comes after */
    int has_more;                       /* 0: the answer did not say */
    int more;                           /* 1: more of the log may follow next_since */
    const redu_json *json;
} redu_egress_log_page;

typedef struct redu_egress_log_options {
    /* The log's own counter to read after: 0 (the default) for its start, or the last page's next_since. */
    redu_opt_int since;
    /* At most this many events per page: 1 to REDU_EGRESS_LOG_MAX_LIMIT; the server's default is 200. */
    redu_opt_int limit;
} redu_egress_log_options;

/*
 * GET /v1/sandboxes/{id}/egress/log?since=&limit=: one page of the sandbox's outbound connections after since. Ask again
 * from next_since while more is 1. A page can be empty while more is 1: the log also holds what is not a connection,
 * which is never shown. A read changes nothing, so a 202, a lost answer or a 429 too_many_log_reads (after its
 * Retry-After) is read again (still_pending after three tries). options may be NULL.
 */
redu_error *redu_sandboxes_egress_log(redu_client *client, const char *id, const redu_egress_log_options *options,
                                      redu_egress_log_page **out);

/*
 * The sandbox's connection log from since to its end as it is now, page after page from each page's next_since, each
 * event in order. It ends at a page that says more is 0 (or, from an answer that does not say, at an empty page). It
 * never asks twice from the same place: a page whose next_since does not move past the one asked from ends it, and an
 * event at or before that point is never handed out again. To read on later, start from the last event's seq.
 */
typedef struct redu_egress_events redu_egress_events;
redu_error *redu_sandboxes_egress_events(redu_client *client, const char *id, const redu_egress_log_options *options,
                                         redu_egress_events **out);
/* The next event (*out), or *out NULL at the log's end. The event belongs to the iterator: it stays valid until the
 * next call or redu_egress_events_free. After an error the iterator stays where it was, and the next call reads the
 * same page again. */
redu_error *redu_egress_events_next(redu_egress_events *events, const redu_egress_event **out);
void redu_egress_events_free(redu_egress_events *events);

/* ---- resize ------------------------------------------------------------------------------------------------------ */

/* The size the running sandbox should have: either field or both. A target, never a step, so asking again for the same
 * size is safe. */
typedef struct redu_resize_input {
    redu_opt_int vcpus;                 /* 1 to 4 */
    redu_opt_int memory_mb;             /* up to 8192, within the range its template allows, in 2 MB steps */
} redu_resize_input;

/*
 * POST /v1/sandboxes/{id}/resize: a running sandbox's vCPUs and memory, live: nothing restarts, and its files and
 * programs stay. Answered with the sandbox at its new size, its resize (from and to) and its price at that size; it is
 * billed at the new size from then on. A 202 is waited on unless options->no_wait: then *pending gets it and *out stays
 * NULL.
 *
 * The client never sends it twice by itself, and never with an Idempotency-Key. 409 resize_not_available (its template
 * cannot be resized), resize_busy (one is under way), resize_refused (no room right now: try again in a minute),
 * sandbox_not_running (resume it first), quota_exceeded; 400 resize_out_of_range (outside its resize_range); 429
 * resize_limit_reached; 502 resize_failed (nothing changed), resize_incomplete and resize_outcome_unknown (get shows
 * the size it has, which is what it is billed at). 403 free_sandbox_size: the free sandbox keeps its size.
 */
redu_error *redu_sandboxes_resize(redu_client *client, const char *id, const redu_resize_input *input,
                                  const redu_wait_options *options, redu_sandbox **out, redu_pending **pending);

#ifdef __cplusplus
}
#endif
#endif
