# How this SDK is built

The C SDK has the features and semantics of the other redu sandbox SDKs (TypeScript, Python, Go, Rust, Java, .NET, PHP,
Ruby). The TypeScript client (redu-sandbox-sdk-ts) is the reference: every function here is one of its methods, every
rule about retries, waits and keys is its rule, and the tests run against its own fake API.

## Names

- A method of the TypeScript client's `sandboxes` becomes `redu_sandboxes_<method in snake case>`:
  `takeSnapshot` is `redu_sandboxes_take_snapshot`, `readFileRange` is `redu_sandboxes_read_file_range`.
- A TypeScript type becomes `redu_<snake case>`: `Snapshot` is `redu_snapshot`, `SandboxLifecycle` is
  `redu_lifecycle`. An input type keeps its name (`redu_take_snapshot_input`); options become
  `redu_<method>_options` when the method has its own.
- A field keeps its API name unless C or C++ forbids it: `template` is `template_name`, `public` is `is_public`,
  `free` is `free_sandbox`, `stdout` and `stderr` are `stdout_text` and `stderr_text`, `stdin` is `stdin_text`.
- Constants: `REDU_<NAME>` (`REDU_FILE_READ_MAX_BYTES`).

## Calls, results and memory

- Every call returns `redu_error *`: NULL on success. A result comes back through the last out-parameters.
- Each result (and each error) is ONE allocation: an arena with a header, freed with `redu_free`. Strings, arrays and
  nested structs of a result live in its arena and are freed with it. Never free a part of a result.
- Inside the library, an answer (`redu__resp`) has its own arena. A result made from it is created IN that arena with
  `redu__result_in(r->arena, sizeof *res)`, filled by parsing `r->json` (whose strings already live there), and the
  answer's shell is then dropped with `redu__resp_release(r)`. On an error path, `redu__resp_free(r)`.
- A call that may answer 202 takes `const redu_wait_options *` (or its own options struct with `no_wait` and
  `wait_timeout_ms`) and a last `redu_pending **pending`. Without no_wait it waits through `redu_wait_for_request`;
  the request state's typed pointer is then copied into a result made in the state's arena
  (`redu__result_in(redu__result_arena(st), ...)`, see `redu_sandboxes_create`), never freeing the state separately.
- Optional input numbers are `redu_opt_int`, `redu_opt_num`, `redu_opt_bool` (`REDU_INT(600)`); optional strings and
  pointers are NULL when not given. Lists are a pointer and a count. A field that is not given is not sent.
- Optional output numbers have a `has_` flag; a string that is absent or null is NULL; every object keeps its JSON in
  `json` so a field this version does not model can still be read with `redu_json_get`.
- An input the TypeScript client refuses before sending (a TypeError or RangeError there) is an error with status 0
  and code `invalid_argument` here, and nothing is sent.

## Rules every module follows

- Reads go through `redu__read` (a 202 pending, an answer that never came, 429 sandbox_busy and too_many_log_reads
  are read again, three tries). Changes go through `redu__request` (429 rate_limited retried after its Retry-After).
  Command starts go through `redu__keyed`.
- Paths are built with `redu__path("/v1/sandboxes/%s/...", id)` (each `%s` percent-encoded) and checked with
  `redu__check_seg`. Bodies are written with the `redu__jw_*` writer.
- An answer the client does not recognise is `redu__unexpected(r, method, path, what)`.
- Each module parses the answer shapes it owns in its own file, including the `redu__parse_*` function the request
  state calls (`src/request_fill.c`).

## Tests

- `tests/test_<module>.c`, one TEST per behaviour, named after the TypeScript test it ports. The harness (`tests/t.h`)
  starts the TypeScript fake (`tests/fake/fake-redu.ts`, unchanged) with Node.js 22.6 or later, gives each test a new
  fake, and lets a test drive it with `t_eval("fake.pendingReads.create = 2")`.
- Build and run: `cmake -S . -B build && cmake --build build && ctest --test-dir build --output-on-failure`.
  With sanitizers: `-DREDU_SANITIZE=ON -DREDU_BUILD_SHARED=OFF`.
