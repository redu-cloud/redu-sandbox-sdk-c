/*
 * redu sandbox SDK for C and C++: the client, errors, memory, JSON values and requests.
 *
 * Conventions every function of this SDK follows:
 *  - A call returns NULL on success, or a redu_error (free it with redu_free).
 *  - Results come back through out-parameters; each result is one allocation, freed with redu_free. Everything a result
 *    points to (strings, lists, nested objects, its JSON) lives until that redu_free.
 *  - Optional inputs: a NULL string or pointer is "not given"; an optional number is a redu_opt_int / redu_opt_num.
 *  - Optional outputs: a NULL string is "absent or null"; a number that can be absent has a has_* flag.
 *  - Every object result keeps the answer's JSON in `json`, so a field this version does not model can still be read.
 *  - A client is safe to use from many threads at once.
 */
#ifndef REDU_SANDBOX_CORE_H
#define REDU_SANDBOX_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define REDU_SDK_VERSION "0.1.0"
#define REDU_DEFAULT_BASE_URL "https://console.redu.cloud"

/* ---- memory ------------------------------------------------------------------------------------------------------ */

/* Frees anything this SDK handed back: a result, an error, a string. NULL is ignored. */
void redu_free(void *result);

/* ---- optional inputs --------------------------------------------------------------------------------------------- */

typedef struct redu_opt_int { int set; int64_t value; } redu_opt_int;
typedef struct redu_opt_num { int set; double value; } redu_opt_num;
typedef struct redu_opt_bool { int set; int value; } redu_opt_bool;

#ifdef __cplusplus
#define REDU_INT(v) (redu_opt_int{1, (int64_t)(v)})
#define REDU_NUM(v) (redu_opt_num{1, (double)(v)})
#define REDU_BOOL(v) (redu_opt_bool{1, (v) ? 1 : 0})
#else
#define REDU_INT(v) ((redu_opt_int){1, (int64_t)(v)})
#define REDU_NUM(v) ((redu_opt_num){1, (double)(v)})
#define REDU_BOOL(v) ((redu_opt_bool){1, (v) ? 1 : 0})
#endif

/* A name and a value (environment variables). */
typedef struct redu_kv { const char *name; const char *value; } redu_kv;

/* ---- JSON values (read only) ------------------------------------------------------------------------------------- */

typedef struct redu_json redu_json;
typedef enum redu_json_type {
    REDU_JSON_NULL, REDU_JSON_BOOL, REDU_JSON_NUMBER, REDU_JSON_STRING, REDU_JSON_ARRAY, REDU_JSON_OBJECT
} redu_json_type;

/* The type of a value; a NULL value reads as REDU_JSON_NULL. */
redu_json_type redu_json_type_of(const redu_json *v);
/* An object's member by name, or NULL. */
const redu_json *redu_json_get(const redu_json *obj, const char *key);
/* How many items an array has, or how many members an object has; 0 for anything else. */
size_t redu_json_size(const redu_json *v);
/* An array's item, or an object's member value, by position; NULL past the end. */
const redu_json *redu_json_at(const redu_json *v, size_t i);
/* An object's member name by position; NULL past the end. */
const char *redu_json_key_at(const redu_json *obj, size_t i);
/* A string's text (UTF-8, NUL-terminated; len gets its length, which counts an embedded NUL), or NULL. */
const char *redu_json_string(const redu_json *v, size_t *len);
/* A number as a double (0 for anything else). */
double redu_json_number(const redu_json *v);
/* A number as a whole number: 1 when it is one and fits, else 0. */
int redu_json_int64(const redu_json *v, int64_t *out);
/* A number's text as the answer wrote it, or NULL. */
const char *redu_json_number_text(const redu_json *v);
/* 1 for true, 0 for anything else. */
int redu_json_bool(const redu_json *v);
/* The value written as compact JSON text (free it with redu_free), or NULL for a NULL value. */
char *redu_json_text(const redu_json *v);

/* ---- errors ------------------------------------------------------------------------------------------------------ */

/* Whether a command ran, as far as its answer says. Set only on errors of exec and command starts. */
typedef enum redu_ran { REDU_RAN_UNSET = 0, REDU_RAN_YES, REDU_RAN_NO, REDU_RAN_UNKNOWN } redu_ran;

/*
 * A refusal or a failure.
 *  - status: the HTTP status, or 0 when no answer came back (code "network_error") or the call was refused before
 *    anything was sent (code "invalid_argument").
 *  - code: redu's stable code ("sandbox_not_found", "quota_exceeded", ...) or one of this client's own:
 *    "network_error", "wait_timeout", "still_pending", "unexpected_answer", "invalid_argument".
 *  - message, hint: redu's own sentences, unchanged (hint may be NULL).
 *  - details: the rest of redu's error object (a validation error's issues), or NULL.
 *  - workflow_id: set when the error is how a request that answered 202 ended.
 *  - ran, idempotency_key: set on a command's error, so a caller knows whether running it again is safe.
 */
typedef struct redu_error {
    int status;
    const char *code;
    const char *message;
    const char *hint;
    const redu_json *details;
    int has_retry_after_s;
    double retry_after_s;
    const char *workflow_id;
    redu_ran ran;
    const char *idempotency_key;
    const char *method;
    const char *path;
} redu_error;

/* ---- the client -------------------------------------------------------------------------------------------------- */

/* A function that returns a fresh bearer token for each request (a session token expires); NULL means none. */
typedef const char *(*redu_token_fn)(void *ctx);

typedef struct redu_client_options {
    /* An API key, sent as x-api-key. Default: REDU_API_KEY from the environment when no token is given. A key reaches
     * sandboxes only when it was granted sandbox:* or the route's own sandbox:<action>. */
    const char *api_key;
    /* A signed-in session's access token, sent as Authorization: Bearer. Give an api_key or a token, not both. */
    const char *token;
    /* Or a function that gives a fresh token for each request (with token_ctx). */
    redu_token_fn token_fn;
    void *token_ctx;
    /* Where the API is. Default: REDU_API_BASE from the environment, else https://console.redu.cloud. */
    const char *base_url;
    /* How long one HTTP request may take, in ms. Default 120000 (redu holds a request up to about 40 s). A read of a
     * request that answered 202 is never cut before 60000 ms, whatever this says. */
    redu_opt_int request_timeout_ms;
    /* How often a request that answered 202 is read again, in ms. Default 5000. */
    redu_opt_int poll_interval_ms;
    /* How many times a 429 rate_limited is sent again after its Retry-After. Default 2. */
    redu_opt_int max_rate_limit_retries;
    /* Sent as User-Agent. Default "redu-sandbox-sdk-c/<version>". */
    const char *user_agent;
    /* Direct commands (see exec.h): 0 turns them off; default on, unless REDU_DIRECT is 0, false, off or no. */
    redu_opt_bool direct;
} redu_client_options;

/* A client keeps its connection to the API between calls (an idle one is closed after 75 s, before the API's edge
 * closes it), follows a redirect only to the same host (the credential never goes anywhere else), and sends a request
 * again only where the call's own rules say so: a create, a write or a delete whose answer was lost is never repeated
 * behind the caller's back. Numbers are read and written with a decimal point whatever locale the program set. */

typedef struct redu_client redu_client;

/* A client. options may be NULL (every default, the key from REDU_API_KEY). */
redu_error *redu_client_new(const redu_client_options *options, redu_client **out);
void redu_client_free(redu_client *client);
/* The base URL the client calls (owned by the client). */
const char *redu_client_base_url(const redu_client *client);

/* GET /v1/capabilities: what the API offers this caller. *out is its JSON (free with redu_free). */
redu_error *redu_capabilities(redu_client *client, redu_json **out);
/* Whether sandboxes are on for this caller's account (GET /v1/capabilities, its sandboxes block). */
redu_error *redu_sandboxes_enabled(redu_client *client, int *enabled);

/* ---- any route --------------------------------------------------------------------------------------------------- */

typedef struct redu_response {
    int status;
    /* The body's bytes, NUL-terminated (len does not count the NUL). */
    const char *body;
    size_t len;
    /* The body parsed as JSON, or NULL when it was empty or not JSON. */
    const redu_json *json;
} redu_response;

/* One request to any route of the API (path starts with /v1/), with an optional JSON body, sent with the client's
 * credential and its rate-limit retries. A status of 400 or more comes back as an error. */
redu_error *redu_request(redu_client *client, const char *method, const char *path, const char *json_body,
                         redu_response **out);

/* ---- requests that answer 202 ------------------------------------------------------------------------------------ */

/* The 202 of a request with no answer within redu's wait (about 40 s), given back when a call is asked not to wait. */
typedef struct redu_pending {
    const char *status; /* "pending" */
    const char *workflow_id;
    const char *message;
    /* A terminal's open: its username and password, answered here and only here (NULL otherwise). */
    const char *username;
    const char *password;
    const char *note;
    const redu_json *json;
} redu_pending;

/* How a call that may answer 202 waits. NULL: wait, for as long as that kind of request can run. */
typedef struct redu_wait_options {
    /* 1: hand the 202 back as a redu_pending instead of waiting on it. */
    int no_wait;
    /* How long to wait for the request to end, in ms. Default: the longest that kind of request can run. */
    redu_opt_int wait_timeout_ms;
} redu_wait_options;

/* What a request is, from its workflow id. */
typedef enum redu_request_kind {
    REDU_REQUEST_UNKNOWN = 0,
    REDU_REQUEST_CREATE, REDU_REQUEST_DELETE, REDU_REQUEST_ADD_PUBLIC_NAME, REDU_REQUEST_REMOVE_PUBLIC_NAME,
    REDU_REQUEST_TERMINAL, REDU_REQUEST_EXTEND, REDU_REQUEST_STATE, REDU_REQUEST_FORK, REDU_REQUEST_TAKE_SNAPSHOT,
    REDU_REQUEST_DELETE_SNAPSHOT, REDU_REQUEST_RESIZE, REDU_REQUEST_CHANGE_EGRESS, REDU_REQUEST_LIFECYCLE,
    REDU_REQUEST_SECRETS, REDU_REQUEST_SSH_KEYS, REDU_REQUEST_TEMPLATE_BUILD, REDU_REQUEST_DELETE_TEMPLATE,
    /* Only as how a request ended (a terminal's open and close share one id, REDU_REQUEST_TERMINAL). */
    REDU_REQUEST_OPEN_TERMINAL, REDU_REQUEST_CLOSE_TERMINAL
} redu_request_kind;

redu_request_kind redu_request_kind_of(const char *workflow_id);
/* The kind's name as the other redu SDKs write it ("create", "take_snapshot", ...). */
const char *redu_request_kind_name(redu_request_kind kind);
/* The longest a kind of request can run, in ms (the API's own limits). */
int64_t redu_request_limit_ms(redu_request_kind kind);

typedef struct redu_sandbox redu_sandbox;
typedef struct redu_public_name redu_public_name;
typedef struct redu_terminal redu_terminal;
typedef struct redu_terminal_closed redu_terminal_closed;
typedef struct redu_state_result redu_state_result;
typedef struct redu_snapshot redu_snapshot;
typedef struct redu_egress_changed redu_egress_changed;
typedef struct redu_lifecycle redu_lifecycle;
typedef struct redu_sandbox_secrets redu_sandbox_secrets;
typedef struct redu_sandbox_ssh redu_sandbox_ssh;
typedef struct redu_template_build redu_template_build;

/*
 * One read of a request: still running (done 0), or how it ended (done 1, kind says which pointer is set). A request
 * that ended in a failure comes back as the error it ended with, with workflow_id set.
 */
typedef struct redu_request_state {
    int done;
    redu_request_kind kind;
    const char *workflow_id;
    const char *message;                  /* while it runs */
    const redu_sandbox *sandbox;          /* create, fork, extend, resize */
    const redu_public_name *name;         /* add_public_name */
    const redu_terminal *terminal;        /* open_terminal (no password: that came once, with the open's 202) */
    const redu_terminal_closed *closed;   /* close_terminal */
    const redu_state_result *state;       /* state (pause, suspend, resume) */
    const redu_snapshot *snapshot;        /* take_snapshot */
    const redu_egress_changed *changed;   /* change_egress */
    const redu_lifecycle *lifecycle;      /* lifecycle */
    const redu_sandbox_secrets *secrets;  /* secrets */
    const redu_sandbox_ssh *ssh;          /* ssh_keys */
    const redu_template_build *build;     /* template_build */
    const redu_json *json;                /* the answer's body, or NULL */
} redu_request_state;

/* GET /v1/sandboxes/requests/{workflow_id}, read once. */
redu_error *redu_get_request(redu_client *client, const char *workflow_id, redu_request_state **out);
/* redu_get_request until the request has ended. timeout_ms 0 or less: the longest that kind of request can run. */
redu_error *redu_wait_for_request(redu_client *client, const char *workflow_id, int64_t timeout_ms,
                                  redu_request_state **out);

/* ---- limits the API sets ----------------------------------------------------------------------------------------- */

#define REDU_REQUEST_READ_MIN_TIMEOUT_MS 60000
#define REDU_FILE_READ_MAX_BYTES (8 * 1024 * 1024)
#define REDU_FILE_WRITE_MAX_BYTES (12 * 1024 * 1024 - 64 * 1024)
#define REDU_COMMAND_WAIT_MAX_MS 20000
#define REDU_EGRESS_LOG_MAX_LIMIT 500
#define REDU_AUDIT_LOG_MAX_LIMIT 500
#define REDU_SANDBOX_VOLUMES_MAX 2
#define REDU_ENDED_PAGE_MAX_LIMIT 100
#define REDU_SESSION_OPEN_ATTEMPTS 3

/* Whether a code is one the sandbox routes answer a failure of their own with (a 5xx with one is redu's answer). */
int redu_is_sandbox_answer_code(const char *code);

#ifdef __cplusplus
}
#endif
#endif
