/*
 * redu sandbox SDK for C and C++: direct commands. A sandbox this client creates on one of your private networks
 * answers its create with its own endpoint (redu_sandbox.direct). redu_sandboxes_exec then sends its commands there,
 * and redu_sandboxes_pause and redu_sandboxes_resume too when the endpoint's ops allow it, instead of through the API.
 * Whatever ran nothing there goes to the API. Off with redu_client_options.direct = REDU_BOOL(0), or REDU_DIRECT=0 (or
 * false, off, no) in the environment. These are the times and limits the client keeps to.
 */
#ifndef REDU_SANDBOX_DIRECT_H
#define REDU_SANDBOX_DIRECT_H

/* A connection to a sandbox's endpoint not made within this long: the command goes to the API (nothing was sent). */
#define REDU_DIRECT_CONNECT_TIMEOUT_MS 300
/* After a connection that could not be made, the endpoint is tried again on a command this long later, at the first, */
#define REDU_DIRECT_RETRY_FIRST_MS 1000
/* doubled each time it fails again, never longer than this. A command that reaches the endpoint starts it over. */
#define REDU_DIRECT_RETRY_MAX_MS 30000
/* Added to a command's own timeout_ms (30000 when it gives none) for its answer to come back. */
#define REDU_DIRECT_ANSWER_MARGIN_MS 15000
/* An idle connection to an endpoint is not used after this long (the endpoint closes one idle for 30 s). */
#define REDU_DIRECT_IDLE_MS 25000
/* A direct pause or resume not answered within this long goes to the API (it is safe to repeat). */
#define REDU_DIRECT_STATE_ANSWER_MS 2000
/* Connections to one endpoint at once, at most: the endpoint runs 16 commands at once and answers 429 to more. */
#define REDU_DIRECT_MAX_SOCKETS 16

#endif
