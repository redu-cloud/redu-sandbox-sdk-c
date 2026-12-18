/*
 * redu sandbox SDK for C and C++: ways in: public names, the web terminal, terminals and SSH through the platform, SSH keys, and secrets bound to hosts.
 *
 * Every call that may answer 202 waits on it unless asked not to (no_wait): *pending then gets the 202 and the result
 * stays NULL. pending may be NULL when no_wait is not set.
 */
#ifndef REDU_SANDBOX_ACCESS_H
#define REDU_SANDBOX_ACCESS_H

#include "sandboxes.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ---- public names ------------------------------------------------------------------------------------------------ */

/* POST /v1/sandboxes/{id}/dns. */
typedef struct redu_public_name_input {
    int64_t port;                       /* 1 to 65535: the port the name forwards plain HTTP (and WebSockets) to */
    const char *domain;                 /* a domain verified for your account; NULL: a name under redu.cloud */
} redu_public_name_input;

/* add_public_name's options, as create's: an Idempotency-Key, and how a 202 is waited on. */
typedef redu_create_options redu_add_public_name_options;

/*
 * POST /v1/sandboxes/{id}/dns: a public https name for one port of a sandbox made with is_public, once it serves. The
 * program must listen on 0.0.0.0:{port}. 409 sandbox_not_public, 409 port_already_named.
 */
redu_error *redu_sandboxes_add_public_name(redu_client *client, const char *id, const redu_public_name_input *input,
                                           const redu_add_public_name_options *options, redu_public_name **out,
                                           redu_pending **pending);
/* DELETE /v1/sandboxes/{id}/dns/{dns_id}: one public name removed (dns_id is a public name's id); returns once it no
 * longer serves. Also works on a deleted sandbox that kept a name. 404 sandbox_dns_not_found. */
redu_error *redu_sandboxes_remove_public_name(redu_client *client, const char *id, const char *dns_id,
                                              const redu_wait_options *options, redu_pending **pending);

/* ---- terminals --------------------------------------------------------------------------------------------------- */

/* POST /v1/sandboxes/{id}/terminal's size and idle time (the web terminal ignores them). Unset fields are not sent. */
typedef struct redu_terminal_input {
    redu_opt_int cols;                  /* 1 to 1000; 80 by default */
    redu_opt_int rows;                  /* 1 to 1000; 24 by default */
    redu_opt_int idle_timeout_s;        /* 60 to 3600 seconds with no byte either way before it closes */
} redu_terminal_input;

/* A sandbox's web terminal: a root shell in the browser at url, behind HTTP basic auth with username and password.
 * Anyone with the url and the password has the shell. */
struct redu_terminal {
    const char *kind;                   /* "web", or NULL from an API from before the field */
    const char *dns_id;                 /* the id of the terminal's public name (port 7681): close_terminal removes it */
    const char *domain;
    int64_t port;
    const char *url;
    const char *username;
    /* Answered once, by the open, and kept nowhere by redu: open the terminal again for a new one (the old one stops
     * working, the url stays). NULL in a request's end read with redu_get_request. */
    const char *password;
    const char *note;
    const redu_json *json;
};

/* The 202 of a web terminal's open: the request's id, and the username and password, answered here and only here. */
typedef redu_pending redu_pending_terminal;

/*
 * A session through the platform's websocket: open url within 60 seconds, once, offering subprotocols (or with token as
 * a bearer token). The token is a credential, answered once: this client never logs it or puts it in an error.
 */
typedef struct redu_stream_session {
    const char *id;
    const char *kind;                   /* "websocket" */
    const char *session_id;
    const char *url;
    const char *token;
    const char *protocol;
    const char *const *subprotocols;    /* the protocol, and one that carries the token */
    size_t subprotocols_count;
    const char *expires_at;
    int64_t idle_timeout_s;
    const char *note;
    const redu_json *json;
} redu_stream_session;

/* A root shell over the platform's websocket: any live sandbox, private ones included. */
typedef redu_stream_session redu_terminal_session;

typedef enum redu_terminal_kind {
    REDU_TERMINAL_WEB = 1,              /* terminal is set: the web terminal of a public sandbox */
    REDU_TERMINAL_WEBSOCKET = 2         /* session is set: a session through the platform's websocket */
} redu_terminal_kind;

/* What open_terminal answers: one of the two, by kind. */
typedef struct redu_opened_terminal {
    redu_terminal_kind kind;
    const redu_terminal *terminal;
    const redu_terminal_session *session;
    /* The answer's JSON (a web terminal's whose 202 was waited on: the request's end, which has no password). */
    const redu_json *json;
} redu_opened_terminal;

/* What DELETE /v1/sandboxes/{id}/terminal found. */
struct redu_terminal_closed {
    const char *id;
    /* "stopped": a running terminal was stopped. "none": none was running. "not_stopped": it could not be stopped: its
     * name is removed, but it may run again with its old password once the sandbox runs (close it again then, or delete
     * the sandbox). */
    const char *terminal;
    int stopped;
    const char *dns_id;                 /* the public name removed, or NULL when it had none */
    const char *note;
    const char *hint;
    /* The terminals opened through the platform: "ended" (how many in platform_terminals_ended) or "not_closed" (they
     * end when their connection closes, after their idle time, or when the sandbox is deleted). NULL from an API from
     * before them. */
    const char *platform_terminals;
    int has_platform_terminals_ended;
    int64_t platform_terminals_ended;
    const char *platform_terminals_note;
    const redu_json *json;
};

/*
 * POST /v1/sandboxes/{id}/terminal: a root shell in the sandbox. input may be NULL (no body is sent).
 *
 * Where the platform offers terminals over its websocket, any live sandbox gets one (kind REDU_TERMINAL_WEBSOCKET), with
 * a one-time token good for 60 seconds and one session. A 202 means redu kept no token for later, so the open is sent
 * again, up to REDU_SESSION_OPEN_ATTEMPTS requests in all (then 202 still_pending); no_wait hands the 202 back.
 *
 * Elsewhere, a sandbox made with is_public gets the web terminal (kind REDU_TERMINAL_WEB) with its url, username and
 * password. On a 202 the password comes with the 202 and the url with the request's end: the client waits and joins
 * the two; no_wait hands back the 202 holding the password (redu_pending_terminal). Never sent again on a lost answer,
 * no Idempotency-Key is sent, and neither the password nor a token is ever put in an error. 409 sandbox_not_public,
 * 409 terminal_busy while it is being opened or closed.
 */
redu_error *redu_sandboxes_open_terminal(redu_client *client, const char *id, const redu_terminal_input *input,
                                         const redu_wait_options *options, redu_opened_terminal **out,
                                         redu_pending **pending);
/* DELETE /v1/sandboxes/{id}/terminal: the terminal stopped and its public name removed, answered with what the stop
 * found. */
redu_error *redu_sandboxes_close_terminal(redu_client *client, const char *id, const redu_wait_options *options,
                                          redu_terminal_closed **out, redu_pending **pending);

/* ---- secrets bound to hosts -------------------------------------------------------------------------------------- */

/* The secrets a sandbox has now: names and hosts, never a value. */
struct redu_sandbox_secrets {
    const char *id;
    const redu_secret_view *secrets;
    size_t secrets_count;
    const redu_json *json;
};

/*
 * PUT /v1/sandboxes/{id}/secrets: the sandbox's secrets replaced by these, values included (the whole list each time;
 * count 0 removes them all). A value is never echoed by this client, in a result or an error. One change at a time:
 * 409 secrets_change_busy. 502 secrets_failed, secrets_outcome_unknown: send the same list again.
 */
redu_error *redu_sandboxes_set_secrets(redu_client *client, const char *id, const redu_secret_input *secrets,
                                       size_t count, const redu_wait_options *options, redu_sandbox_secrets **out,
                                       redu_pending **pending);
/* DELETE /v1/sandboxes/{id}/secrets: every secret removed, whatever the account's billing state. */
redu_error *redu_sandboxes_remove_secrets(redu_client *client, const char *id, const redu_wait_options *options,
                                          redu_sandbox_secrets **out, redu_pending **pending);

/* ---- SSH --------------------------------------------------------------------------------------------------------- */

/* One authorized key of a sandbox (public data). */
typedef struct redu_ssh_key {
    const char *type;
    const char *fingerprint;            /* SHA256, as ssh-keygen -lf prints it: remove_ssh_key takes it */
    const char *comment;
    const redu_json *json;
} redu_ssh_key;

typedef struct redu_ssh_host_key {
    const char *type;
    const char *fingerprint;
    const char *key;
    const redu_json *json;
} redu_ssh_host_key;

/* How to connect over SSH through the platform. */
typedef struct redu_ssh_connect {
    const char *user;                   /* "root" */
    const char *host_key_alias;
    const char *ssh;                    /* the ssh command, with ssh_config's block in ~/.ssh/config */
    const char *ssh_config;             /* a block whose ProxyCommand opens a new session for each connection */
    const char *note;
    const redu_json *json;
} redu_ssh_connect;

/* A sandbox's SSH: its server, keys, host keys and how to connect. */
struct redu_sandbox_ssh {
    const char *id;
    const char *server;                 /* "running" or "stopped" */
    const redu_ssh_key *keys;
    size_t keys_count;
    const redu_ssh_host_key *host_keys;
    size_t host_keys_count;
    const char *const *known_hosts;     /* the known_hosts lines that pin its host keys */
    size_t known_hosts_count;
    redu_ssh_connect connect;
    const redu_json *json;
};

/* POST /v1/sandboxes/{id}/ssh's idle time. Unset: not sent. */
typedef struct redu_ssh_session_input {
    redu_opt_int idle_timeout_s;        /* 60 to 3600 seconds with no byte either way before it closes */
} redu_ssh_session_input;

/* open_ssh's options: no_wait hands a 202 back instead of opening the session again. */
typedef struct redu_open_ssh_options {
    int no_wait;
} redu_open_ssh_options;

/* One SSH connection through the platform: a session (its token a credential, as redu_stream_session's) and how to use
 * it. */
typedef struct redu_ssh_session {
    const char *id;
    const char *kind;                   /* "websocket" */
    const char *session_id;
    const char *url;
    const char *token;
    const char *protocol;
    const char *const *subprotocols;
    size_t subprotocols_count;
    const char *expires_at;
    int64_t idle_timeout_s;
    const char *note;
    const char *user;                   /* "root" */
    const char *host_key_alias;
    const char *const *known_hosts;
    size_t known_hosts_count;
    const char *ssh;                    /* a ready ssh command for this one connection (it needs websocat) */
    const redu_json *json;
} redu_ssh_session;

/* GET /v1/sandboxes/{id}/ssh: a read (a 202 or a lost answer is read again). 409 ssh_unavailable. */
redu_error *redu_sandboxes_get_ssh(redu_client *client, const char *id, redu_sandbox_ssh **out);
/* POST /v1/sandboxes/{id}/ssh/keys: one public key (one line of a .pub file) added, and the SSH server started with it.
 * A key already there is answered as it is. An API key needs sandbox:ssh. 409 ssh_keys_busy, ssh_unsupported; 400
 * ssh_key_refused; 502 ssh_failed, ssh_outcome_unknown (get_ssh, then add it again). */
redu_error *redu_sandboxes_add_ssh_key(redu_client *client, const char *id, const char *key,
                                       const redu_wait_options *options, redu_sandbox_ssh **out,
                                       redu_pending **pending);
/* DELETE /v1/sandboxes/{id}/ssh/keys?fingerprint=: one key removed by its SHA256 fingerprint. */
redu_error *redu_sandboxes_remove_ssh_key(redu_client *client, const char *id, const char *fingerprint,
                                          const redu_wait_options *options, redu_sandbox_ssh **out,
                                          redu_pending **pending);
/* DELETE /v1/sandboxes/{id}/ssh/keys?all=true: every key removed and the SSH server stopped, which also ends the SSH
 * sessions open through the platform. */
redu_error *redu_sandboxes_remove_all_ssh_keys(redu_client *client, const char *id, const redu_wait_options *options,
                                               redu_sandbox_ssh **out, redu_pending **pending);
/*
 * POST /v1/sandboxes/{id}/ssh: ONE SSH connection through the platform, any live sandbox of yours. The sandbox's SSH
 * server still asks for one of its keys (add_ssh_key). A 202 is opened again, up to REDU_SESSION_OPEN_ATTEMPTS requests
 * in all (then 202 still_pending), unless options->no_wait. input and options may be NULL. An API key needs
 * sandbox:ssh_connect. The token is never put in an error. 409 ssh_unavailable, sandbox_not_running.
 */
redu_error *redu_sandboxes_open_ssh(redu_client *client, const char *id, const redu_ssh_session_input *input,
                                    const redu_open_ssh_options *options, redu_ssh_session **out,
                                    redu_pending **pending);

#ifdef __cplusplus
}
#endif
#endif
