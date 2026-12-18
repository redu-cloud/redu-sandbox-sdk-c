/*
 * redu sandbox SDK for C and C++: templates built from container images: build, list, read, cancel, delete.
 */
#ifndef REDU_SANDBOX_TEMPLATES_H
#define REDU_SANDBOX_TEMPLATES_H

#include "snapshots.h"

#ifdef __cplusplus
extern "C" {
#endif

/* A template build's status: under way (queued to registering), or ended (done or failed). A later API may add
 * others: compare with strcmp and expect one you do not know. */
#define REDU_TEMPLATE_BUILD_QUEUED "queued"
#define REDU_TEMPLATE_BUILD_PULLING "pulling"
#define REDU_TEMPLATE_BUILD_UNPACKING "unpacking"
#define REDU_TEMPLATE_BUILD_BUILDING "building"
#define REDU_TEMPLATE_BUILD_UPLOADING "uploading"
#define REDU_TEMPLATE_BUILD_REGISTERING "registering"
#define REDU_TEMPLATE_BUILD_DONE "done"
#define REDU_TEMPLATE_BUILD_FAILED "failed"

/* The credentials of a private image's registry, used for one build and kept nowhere. */
typedef struct redu_registry_auth {
    const char *username;
    const char *password;               /* a password, or an access token where the registry takes one */
} redu_registry_auth;

/* A build's input. Every field left unset is not sent. */
typedef struct redu_template_build_input {
    /* The template's name: 1 to 100 letters, digits, '.', '_' and '-', starting with a letter or a digit. */
    const char *name;
    /* The container image: [registry/]repository[:tag][@sha256:digest], Docker Hub when no registry is named, such as
     * python:3.12 or ghcr.io/owner/app:1.0. Never credentials in it: they go in registry_auth. */
    const char *image;
    redu_opt_int vcpus;                 /* its sandboxes' default vCPUs, 1 to 4 */
    redu_opt_int memory_mb;             /* its sandboxes' default memory: 1024, 2048, 4096 or 8192 (1024 by default) */
    redu_opt_int disk_gb;               /* its sandboxes' default disk, 1 to 10 GB: it must hold the unpacked image */
    /* For a private image only: used for this one build, never stored, logged or answered, and never echoed by this
     * client, in a result or an error. */
    const redu_registry_auth *registry_auth;
} redu_template_build_input;

/* A template build as redu answers it. */
struct redu_template_build {
    const char *id;
    const char *name;
    const char *image;
    const char *status;                 /* REDU_TEMPLATE_BUILD_* */
    const char *template_id;            /* the template it made, once done: create a sandbox with it as template_name */
    const char *digest;
    const char *error;                  /* why it failed, when it did */
    int has_size_bytes;
    int64_t size_bytes;                 /* the size of the template it made: what it is billed for while kept */
    int has_vcpus;
    int64_t vcpus;
    int has_memory_mb;
    int64_t memory_mb;
    int has_disk_gb;
    int64_t disk_gb;
    int cancel_requested;
    const char *created_at;
    const char *started_at;
    const char *finished_at;
    /* What a month of keeping its template costs: a built template is billed as a snapshot is, until it is deleted. */
    const redu_snapshot_price *price;
    const char *log;                    /* its log, on redu_sandboxes_get_template_build only */
    const redu_json *json;
};

typedef struct redu_template_build_list {
    const redu_template_build *items;
    size_t count;
    const redu_json *json;
} redu_template_build_list;

/* What a cancel did. */
#define REDU_TEMPLATE_CANCEL_FORGOTTEN "forgotten"   /* a build that had ended is no longer listed; its template stays */
#define REDU_TEMPLATE_CANCEL_CANCELLING "cancelling" /* a running build stops at its next step, then reads failed */
#define REDU_TEMPLATE_CANCEL_FINISHING "finishing"   /* too late to stop: it is registering its template */
#define REDU_TEMPLATE_CANCEL_PENDING "pending"       /* redu had no answer within its wait: cancel it again soon */

typedef struct redu_template_build_cancel {
    const char *id;
    const char *status;                 /* REDU_TEMPLATE_CANCEL_* */
    const char *message;
    const char *hint;
    const char *workflow_id;            /* on pending: the request's id (not read as a request: cancel again instead) */
    const redu_json *json;              /* the answer's body; NULL for forgotten */
} redu_template_build_cancel;

/*
 * POST /v1/sandboxes/templates/builds: a private template of your account built from a container image. Answered with
 * the build (status queued) once redu has accepted it; it then goes on by itself (pulling, unpacking, building,
 * uploading, registering) to done, with its template_id, or failed, with its error: get_template_build reads it with
 * its log. A 202 is waited on unless options->no_wait: then *pending gets the 202 and *out stays NULL (pending may be
 * NULL when no_wait is not set). Once it is done, a create with template_name set to its template_id makes sandboxes
 * from it.
 *
 * A built template is billed as stored data, as a snapshot is, from when its build is done until delete_template
 * deletes it; the build itself costs nothing. registry_auth is sent once, for this build. One build runs at a time per
 * account (409 template_build_in_progress), so a repeat never starts two; the client never repeats it by itself. 409
 * template_name_taken, template_limit_reached, template_builds_unavailable; 429 template_build_rate_limited; 400
 * template_build_refused; 402 spend_cap_reached.
 */
redu_error *redu_sandboxes_build_template(redu_client *client, const redu_template_build_input *input,
                                          const redu_wait_options *options, redu_template_build **out,
                                          redu_pending **pending);
/* GET /v1/sandboxes/templates/builds: your template builds, newest first, as redu last recorded them. */
redu_error *redu_sandboxes_list_template_builds(redu_client *client, redu_template_build_list **out);
/* GET /v1/sandboxes/templates/builds/{build_id}: one build as it is now, with its log. 404 template_build_not_found. */
redu_error *redu_sandboxes_get_template_build(redu_client *client, const char *build_id, redu_template_build **out);
/*
 * DELETE /v1/sandboxes/templates/builds/{build_id}: a build still running is cancelled (cancelling: it stops at its
 * next step, cleans up and then reads failed; cancel it again to forget it), one that is registering its template can
 * no longer be stopped (finishing), and one that ended is forgotten (forgotten: no longer listed; the template it made
 * stays, billed until delete_template deletes it). pending: redu had no answer within its wait; cancel it again in a
 * moment (list_template_builds shows the build until it is forgotten). 404 template_build_not_found.
 */
redu_error *redu_sandboxes_cancel_template_build(redu_client *client, const char *build_id,
                                                 redu_template_build_cancel **out);
/*
 * DELETE /v1/sandboxes/templates/{template_id}: one of your built templates deleted, and its storage charge ended.
 * Sandboxes made from it keep running. Returns once it is gone; a 202 is waited on unless options->no_wait (then
 * *pending gets it). 404 template_not_found for a template your account did not build; 409 template_in_use while
 * snapshots need it (the error's details has snapshots, which names them: delete those first).
 */
redu_error *redu_sandboxes_delete_template(redu_client *client, const char *template_id,
                                           const redu_wait_options *options, redu_pending **pending);

#ifdef __cplusplus
}
#endif
#endif
