/*
 * redu sandbox SDK for C and C++: the audit log, and the check of its hash chain.
 */
#ifndef REDU_SANDBOX_AUDIT_H
#define REDU_SANDBOX_AUDIT_H

#include "sandboxes.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Who wrote a record: the API, the network, a rule, the machine's own life, or the guest (from inside the sandbox). A
 * later API may add others: compare with strcmp and expect one you do not know. */
#define REDU_AUDIT_SOURCE_API "api"
#define REDU_AUDIT_SOURCE_NET "net"
#define REDU_AUDIT_SOURCE_RULE "rule"
#define REDU_AUDIT_SOURCE_ENGINE "engine"
#define REDU_AUDIT_SOURCE_GUEST "guest"

/* Why a record is answered withheld: it names the platform's own software, its text is over 250 KiB, or it holds a
 * number JSON cannot write. */
#define REDU_AUDIT_WITHHELD_PLATFORM_DETAIL "platform_detail"
#define REDU_AUDIT_WITHHELD_TOO_LARGE "too_large"
#define REDU_AUDIT_WITHHELD_NOT_JSON "not_json"

/*
 * An event of the audit log: a record as the sandbox service wrote it (withheld NULL), or a record withheld in its
 * place (withheld set: only seq, at, kind, source, trust, prev, h and bytes). trust "host": written by the host from
 * what it saw; trust "guest": reported from inside the sandbox, so a program with root there can stop or forge it.
 * t_ns and mono_ns are read exactly from the record's own text (they are past 2^53).
 */
typedef struct redu_audit_event {
    int has_seq;
    int64_t seq;
    const char *withheld;               /* NULL for a whole record, else REDU_AUDIT_WITHHELD_* or a newer reason */
    int has_t_ns;
    int64_t t_ns;                       /* the host's wall clock, in ns */
    int has_mono_ns;
    int64_t mono_ns;                    /* the host's monotonic clock, in ns */
    const char *sandbox_id;
    const char *source;                 /* REDU_AUDIT_SOURCE_* */
    const char *kind;                   /* exec.request, exec.result, file.write, egress.connect, proc.exec, ... */
    const char *trust;                  /* "host" or "guest" */
    const redu_json *data;
    const char *prev;                   /* the h of the record before it; 64 zeros for seq 1 */
    const char *h;                      /* the SHA-256 of this record without its h */
    const char *at;                     /* a withheld record: when it was written, ISO with milliseconds */
    int has_bytes;
    int64_t bytes;                      /* a withheld record: the size of its text */
    const redu_json *json;
} redu_audit_event;

/* One page of a sandbox's audit log, oldest first. */
typedef struct redu_audit_log_page {
    const redu_audit_event *events;
    /* Each event's own text as redu answered it, in the same order: exact, and what redu_verify_audit_chain checks. */
    const char *const *raw;
    size_t count;
    int64_t next_since;                 /* ask again with since = next_since for what comes after */
    int more;                           /* more of the log may follow next_since */
    const redu_json *json;
} redu_audit_log_page;

/* One event of redu_sandboxes_audit_events: the event, and its own text as redu answered it. */
typedef struct redu_audit_entry {
    redu_audit_event event;
    const char *raw;
} redu_audit_entry;

typedef struct redu_audit_log_options {
    /* The log's own counter to read after: 0 (the default) for its start, or the last page's next_since. */
    redu_opt_int since;
    /* At most this many records per page: 1 to REDU_AUDIT_LOG_MAX_LIMIT; the server's default is 200. */
    redu_opt_int limit;
    /* Only this kind, or family of kinds (exec, exec.request, file, file.write, egress, proc, rule, vm)... */
    const char *kind;
    /* ...or only these, up to 10 (give kind or kinds, not both). With either, the chain cannot be checked, only each
     * record's own h (redu_audit_chain_options.chain set to 0). */
    const char *const *kinds;
    size_t kinds_count;
} redu_audit_log_options;

/*
 * GET /v1/sandboxes/{id}/audit?since=&limit=&kind=: one page of the sandbox's own event log, oldest first: each command
 * and file read or write sent to it through the API, its outbound connections, the programs started and ended inside
 * it, the rule decisions that refuse something, and the machine's own life. Each event is a record passed through
 * unchanged with its chain fields (prev, h), or a record withheld in its place; raw holds each one's own text. Ask
 * again from next_since while more is set. A read changes nothing, so a 202, a lost answer or a 429
 * too_many_log_reads is read again, the 429 after its Retry-After (still_pending after three tries). 502
 * event_log_unreadable: the log cannot be read past that since. Read only while the sandbox exists. options may be
 * NULL.
 */
redu_error *redu_sandboxes_audit_log(redu_client *client, const char *id, const redu_audit_log_options *options,
                                     redu_audit_log_page **out);

/*
 * The sandbox's audit log from since to its end as it is now: audit_log page after page, from each page's
 * next_since, each event with its own text, in order. It ends at a page that says more 0. It never asks twice from
 * the same place: a page whose next_since does not move past the one asked from ends it, and an event at or before
 * that point is never given again. To read on later, start from the last event's seq.
 */
typedef struct redu_audit_events redu_audit_events;
redu_error *redu_sandboxes_audit_events(redu_client *client, const char *id, const redu_audit_log_options *options,
                                        redu_audit_events **out);
/* The next event (*out, free with redu_free), or *out NULL at the log's end. After an error, calling it again reads
 * the same page again. */
redu_error *redu_audit_events_next(redu_audit_events *events, redu_audit_entry **out);
void redu_audit_events_free(redu_audit_events *events);

/* ---- the hash chain ------------------------------------------------------------------------------------------------ */

/* 64 zeros: the prev of seq 1. */
#define REDU_AUDIT_CHAIN_START "0000000000000000000000000000000000000000000000000000000000000000"

/* What can break the chain:
 *  - not_a_record: the text is not a record (not a JSON object, or without a whole seq and a 64-hex h);
 *  - seq_gap: its seq is not the one after the record before it (1 at the start): a record is missing, or they are
 *    out of order;
 *  - prev_mismatch: its prev is not the h of the record before it (64 zeros for seq 1);
 *  - hash_mismatch: its h is not the SHA-256 of its own text as the chain defines it: the record was changed. */
#define REDU_AUDIT_CHAIN_NOT_A_RECORD "not_a_record"
#define REDU_AUDIT_CHAIN_SEQ_GAP "seq_gap"
#define REDU_AUDIT_CHAIN_PREV_MISMATCH "prev_mismatch"
#define REDU_AUDIT_CHAIN_HASH_MISMATCH "hash_mismatch"

/* A record's place in the chain: its seq and h. */
typedef struct redu_audit_chain_point {
    int64_t seq;
    char h[65];
} redu_audit_chain_point;

typedef struct redu_audit_chain_options {
    /* The record before the first one given: the last of the check of the page before. NULL: the first record must
     * be seq 1, whose prev is 64 zeros (read from since 0 to check from the start). */
    const redu_audit_chain_point *after;
    /* 0 for records read with a kind: the records of other kinds are not answered, so only each record's own h can be
     * checked, never seq or prev. Default 1. */
    redu_opt_bool chain;
} redu_audit_chain_options;

typedef struct redu_audit_chain_problem {
    size_t index;                       /* where in what was checked (0 for the first) */
    int has_seq;
    int64_t seq;
    const char *reason;                 /* REDU_AUDIT_CHAIN_* */
    const char *message;
} redu_audit_chain_problem;

typedef struct redu_audit_chain_result {
    int ok;                             /* no problem found */
    size_t checked;                     /* whole records whose own h was computed again and matched */
    /* withheld records: their own h cannot be checked; with chain, their seq and prev were, and the next record's
     * prev against their h */
    size_t withheld;
    /* The last record looked at (has_last 0 when none): give it as after to check the next page from there. It is a
     * copy, so it may outlive the result. */
    int has_last;
    redu_audit_chain_point last;
    const redu_audit_chain_problem *problem; /* the first problem found, where the check stopped; NULL when ok */
} redu_audit_chain_result;

/*
 * Checks the hash chain of audit log records, each given as its own text as redu answered it (a page's raw, or the
 * raw of the entries of redu_sandboxes_audit_events), and stops at the first problem: seq counts 1, 2, 3 without
 * gaps; prev is the h before it (64 zeros for seq 1); h is the SHA-256 of the record without its h, written as
 * Python's json.dumps(record, sort_keys=True, separators=(",", ":")) writes it. A withheld record's own h cannot be
 * checked, but the order across it is. The chain has no key or signature: it shows a record changed or removed in the
 * middle, not a log cut at its end or replaced as a whole. A NULL record is not_a_record. options may be NULL.
 */
redu_error *redu_verify_audit_chain(const char *const *records, size_t count, const redu_audit_chain_options *options,
                                    redu_audit_chain_result **out);

/* The text a record's h covers: the record without its h, as Python's json.dumps(record, sort_keys=True,
 * separators=(",", ":")) writes it (free with redu_free). invalid_argument when raw is not a JSON object's text. */
redu_error *redu_audit_canonical_text(const char *raw, char **out);
/* What a record's h should be, computed from its own text: its canonical text's SHA-256, in lowercase hex (free with
 * redu_free). */
redu_error *redu_audit_record_hash(const char *raw, char **out);

#ifdef __cplusplus
}
#endif
#endif
