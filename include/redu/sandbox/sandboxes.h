/*
 * redu sandbox SDK for C and C++: templates, sandboxes and their create, read and delete.
 *
 * Every function of the sandbox routes is named redu_sandboxes_<name>, after the TypeScript client's method of that
 * name in snake case (create, list, get, delete, exec, read_file, take_snapshot, ...).
 */
#ifndef REDU_SANDBOX_SANDBOXES_H
#define REDU_SANDBOX_SANDBOXES_H

#include "core.h"

#ifdef __cplusplus
extern "C" {
#endif

/* What a template's size costs, in GBP. The has_* fields need the API of 21 Nov 2026. */
typedef struct redu_sandbox_price {
    const char *currency;               /* "GBP" */
    double cpu_per_vcpu_hour_busy;      /* per vCPU-hour of busy CPU time: an idle CPU costs nothing */
    double memory_per_gb_hour;          /* per GB-hour of memory while it runs */
    double included_disk_gb;
    double idle_per_hour;               /* an hour running with its CPU idle */
    double busy_per_hour;               /* an hour with every vCPU busy */
    int has_storage_per_gb_month;
    double storage_per_gb_month;        /* GBP per GB-month: a paused or suspended sandbox's memory, a snapshot */
    int has_paused_or_suspended_per_hour;
    double paused_or_suspended_per_hour;
    int has_paused_or_suspended_per_month;
    double paused_or_suspended_per_month;
    const redu_json *json;
} redu_sandbox_price;

/* A template, as GET /v1/sandboxes/templates answers it: the size every sandbox made from it gets. */
typedef struct redu_template {
    const char *id;
    const char *name;
    int has_vcpus;
    int64_t vcpus;
    int has_memory_mb;
    int64_t memory_mb;
    int has_disk_gb;
    int64_t disk_gb;
    const redu_sandbox_price *price;    /* NULL before the API that adds billing */
    const redu_json *json;
} redu_template;

typedef struct redu_template_list {
    const redu_template *items;
    size_t count;
    const redu_json *json;
} redu_template_list;

/* A public name of a sandbox: its id (for remove_public_name), the name, the port it reaches. */
struct redu_public_name {
    const char *id;
    const char *domain;
    int64_t port;
    const char *url;
    const redu_json *json;
};

/* One egress rule: an action ("allow" or "deny") and what it matches: host names, or IPv4 networks (never both in one
 * rule), with ports or not, or ports alone. A port is a number ("443") or a range ("8000-8999"). The same struct is an
 * input (create's egress) and an output (a read's rules). */
typedef struct redu_egress_rule {
    const char *action;
    const char *const *hosts;
    size_t hosts_count;
    const char *const *cidrs;
    size_t cidrs_count;
    const char *const *ports;
    size_t ports_count;
} redu_egress_rule;

/* What a sandbox may connect out to: rules tried in order, the first match deciding, and default_action for the rest. */
typedef struct redu_egress_policy {
    const char *default_action;         /* "allow" or "deny" */
    const redu_egress_rule *rules;
    size_t rules_count;
} redu_egress_policy;

/* A sandbox's egress rules as every read answers them. updated_at NULL: it has had no rules. */
typedef struct redu_sandbox_egress {
    const char *default_action;
    const redu_egress_rule *rules;
    size_t rules_count;
    const char *updated_at;
    const redu_json *json;
} redu_sandbox_egress;

/* A volume attached to a sandbox. status: "attaching", "attached", "detaching" or "error". */
typedef struct redu_sandbox_volume {
    const char *volume_id;
    const char *mount_path;
    const char *status;
    const redu_json *json;
} redu_sandbox_volume;

/* A secret as redu shows it: its name and hosts, never its value. */
typedef struct redu_secret_view {
    const char *name;
    const char *const *hosts;
    size_t hosts_count;
} redu_secret_view;

/* The sizes a resize of a sandbox may ask: vcpus from min to max, memory_mb from min to max in steps from min. */
typedef struct redu_resize_range {
    int64_t min_vcpus;
    int64_t max_vcpus;
    int64_t min_memory_mb;
    int64_t max_memory_mb;
    int64_t memory_step_mb;
} redu_resize_range;

typedef enum redu_presence { REDU_ABSENT = 0, REDU_NULL = 1, REDU_PRESENT = 2 } redu_presence;

/* A sandbox's direct command endpoint. ops: what the token may do besides commands ("exec", "pause", "resume"). */
typedef struct redu_sandbox_direct {
    const char *address;                /* "<IPv4>:<port>" on the sandbox's private network */
    const char *token;                  /* a credential */
    const char *const *ops;
    size_t ops_count;
} redu_sandbox_direct;

/* A sandbox's vCPUs and memory: what a resize changes. */
typedef struct redu_sandbox_size {
    int64_t vcpus;
    int64_t memory_mb;
} redu_sandbox_size;

typedef struct redu_resize_change {
    redu_sandbox_size from;
    redu_sandbox_size to;
} redu_resize_change;

typedef struct redu_exec_result redu_exec_result;
typedef struct redu_exec_input redu_exec_input;

/* A sandbox as /v1/sandboxes answers it. */
struct redu_sandbox {
    const char *id;
    const char *name;
    const char *template_name;          /* the answer's "template" */
    const char *status;                 /* "running" once it can run commands */
    const char *created_at;
    const char *expires_at;             /* NULL: no end (made or extended with timeout_s 0) */
    int has_vcpus;
    int64_t vcpus;
    int has_memory_mb;
    int64_t memory_mb;
    int has_disk_gb;
    int64_t disk_gb;
    const char *network_id;
    const char *ip_address;
    int is_public;                      /* the answer's "public" */
    const char *public_address;
    const redu_public_name *dns;
    size_t dns_count;
    int has_spend;
    double spend;                       /* GBP so far */
    int has_max_spend;
    double max_spend;                   /* its own spend cap, when it has one */
    const char *spend_updated_at;
    const char *max_expires_at;
    const char *from_snapshot;
    const char *forked_from;
    const redu_sandbox_egress *egress;  /* NULL before the API with egress rules */
    const redu_sandbox_volume *volumes;
    size_t volumes_count;
    redu_presence resize_range_presence; /* REDU_NULL: the platform says it cannot be resized */
    redu_resize_range resize_range;
    int has_idle_pause_s;
    int64_t idle_pause_s;
    const redu_secret_view *secrets;
    size_t secrets_count;
    int has_secrets;                    /* 0: the platform said nothing of secrets */
    int is_free;                        /* the account's free sandbox */
    /* Its direct command endpoint: only in its create's answer, only to an API key that may run commands. The token is
     * a credential: this client keeps it in memory for exec and never logs it. NULL otherwise. */
    const redu_sandbox_direct *direct;
    /* A create's first command (create's exec), when it ran to its end; or exec_error when it did not run or its
     * result is not known (the sandbox WAS made: never create it again for its command). */
    const redu_exec_result *exec;
    const redu_error *exec_error;
    /* An extend's answer: when it would have ended before (NULL: no end, or not said), whether the account's longest
     * life cut the ask, whether its end changed. has_extend is 0 on any other answer. */
    int has_extend;
    const char *previous_expires_at;
    int capped;
    int extended;
    /* A resize's answer: the size before and after, and the price at the new size (NULL on any other answer). */
    const redu_resize_change *resize;
    const redu_sandbox_price *price;
    const redu_json *json;
};

typedef struct redu_sandbox_list {
    const redu_sandbox *items;
    size_t count;
    const redu_json *json;
} redu_sandbox_list;

/* One of your volumes to attach and mount at create. format: default true (a blank volume is formatted). */
typedef struct redu_volume_input {
    const char *id;
    const char *mount_path;
    redu_opt_bool format;
} redu_volume_input;

/* One secret bound to hosts: an env variable name, its value (never echoed by this client) and the hosts it may go to. */
typedef struct redu_secret_input {
    const char *name;
    const char *value;
    const char *const *hosts;
    size_t hosts_count;
} redu_secret_input;

/* POST /v1/sandboxes: exactly one of template_name and snapshot. Every field left unset is not sent. */
typedef struct redu_create_sandbox_input {
    const char *template_name;          /* a template's name or id from redu_sandboxes_templates */
    const char *snapshot;               /* or a snapshot id: then no vcpus, memory_mb, disk_gb or volumes */
    const char *name;                   /* 1 to 255 printable characters */
    redu_opt_int timeout_s;             /* 60 up to the account's max_lifetime_s, 3600 by default; 0: no end */
    const redu_kv *env;
    size_t env_count;
    redu_opt_bool is_public;            /* sent as "public"; not with network_id */
    const char *network_id;
    redu_opt_num max_spend;             /* GBP, 0.10 to 1000 */
    const redu_egress_policy *egress;
    redu_opt_int vcpus;                 /* 1 to 4 */
    redu_opt_int memory_mb;             /* 1024, 2048, 4096 or 8192 */
    redu_opt_int disk_gb;               /* 1 to 10 */
    const redu_volume_input *volumes;
    size_t volumes_count;
    redu_opt_int idle_pause_s;          /* 0 to 86400; 0 never pauses it */
    const redu_secret_input *secrets;
    size_t secrets_count;
    redu_opt_bool free_sandbox;         /* sent as "free" */
    /* A first command run in the sandbox as part of its create (the API of 3 Dec 2026): its result comes back on the
     * sandbox (exec, or exec_error). */
    const redu_exec_input *exec;
} redu_create_sandbox_input;

/* A create's options: an Idempotency-Key, and how a 202 is waited on. */
typedef struct redu_create_options {
    /* Sent as Idempotency-Key: redu keeps a create's first 2xx answer under it for 24 hours. The client never repeats a
     * create by itself. */
    const char *idempotency_key;
    int no_wait;
    redu_opt_int wait_timeout_ms;
} redu_create_options;

/* GET /v1/sandboxes/templates. */
redu_error *redu_sandboxes_templates(redu_client *client, redu_template_list **out);
/* GET /v1/sandboxes: the caller's live sandboxes. */
redu_error *redu_sandboxes_list(redu_client *client, redu_sandbox_list **out);
/* GET /v1/sandboxes/{id}. 404 sandbox_not_found once it is deleted or has ended. */
redu_error *redu_sandboxes_get(redu_client *client, const char *id, redu_sandbox **out);
/*
 * POST /v1/sandboxes: a sandbox, once it is running. A 202 (still being made after about 40 s) is waited on, unless
 * options->no_wait: then *pending gets the 202 and *out stays NULL (pending may be NULL when no_wait is not set).
 */
redu_error *redu_sandboxes_create(redu_client *client, const redu_create_sandbox_input *input,
                                  const redu_create_options *options, redu_sandbox **out, redu_pending **pending);
/* DELETE /v1/sandboxes/{id}: returns once it is gone (a 202 is waited on unless options->no_wait). */
redu_error *redu_sandboxes_delete(redu_client *client, const char *id, const redu_wait_options *options,
                                  redu_pending **pending);

#ifdef __cplusplus
}
#endif
#endif
