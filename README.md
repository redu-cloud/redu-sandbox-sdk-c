# redu sandbox SDK for C and C++

Start isolated sandboxes on [redu.cloud](https://redu.cloud) and run commands in them: files, background commands,
pause and resume, snapshots and forks. A C11 library on libcurl, and a header-only C++17 wrapper on top of it. It has
the features and semantics of the TypeScript, Python, Go and Rust clients.

- C11 and libcurl 7.68 or later, tested on Linux; C++17 for the wrapper. A client is safe to use from many threads.
- License: Apache-2.0 (see `LICENSE`). Repository: https://github.com/redu-cloud/redu-sandbox-sdk-c
- Documentation: [docs/reference.md](docs/reference.md) and https://docs.redu.cloud/Services/sandboxes

## Install

```sh
git clone https://github.com/redu-cloud/redu-sandbox-sdk-c && cd redu-sandbox-sdk-c
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DREDU_BUILD_TESTS=OFF
cmake --build build && sudo cmake --install build
cc app.c $(pkg-config --cflags --libs redu-sandbox) -lcurl -lpthread -o app
```

In a CMake project, `add_subdirectory(redu-sandbox-sdk-c)` (or FetchContent) and link `redu::sandbox`.

## Quick start (C)

```c
#include <redu/sandbox.h>
#include <stdio.h>

int main(void) {
    redu_client *client;
    redu_error *err = redu_client_new(NULL, &client); /* reads REDU_API_KEY */
    if (err) { fprintf(stderr, "%s: %s\n", err->code, err->message); redu_free(err); return 1; }

    redu_create_sandbox_input in = {.template_name = "ubuntu-node", .timeout_s = REDU_INT(600)};
    redu_sandbox *sb;
    err = redu_sandboxes_create(client, &in, NULL, &sb, NULL);
    if (!err) {
        redu_exec_input cmd = {.command = "echo hello"};
        redu_exec_result *out;
        err = redu_sandboxes_exec(client, sb->id, &cmd, NULL, &out);
        if (!err) { printf("%lld %s", (long long)out->exit_code, out->stdout_text); redu_free(out); }
        redu_free(redu_sandboxes_delete(client, sb->id, NULL, NULL)); /* always, even after a failure */
        redu_free(sb);
    }
    if (err) { fprintf(stderr, "%s: %s\n", err->code, err->message); redu_free(err); }
    redu_client_free(client);
    return err ? 1 : 0;
}
```

Every call returns NULL or a `redu_error`, and hands its result back through its last arguments. Each result is one
allocation: free it with `redu_free`, and everything it points to goes with it.

## Quick start (C++)

```cpp
#include <redu/sandbox.hpp>
#include <iostream>

int main() {
    redu::Client client; // reads REDU_API_KEY
    auto sb = client.create("ubuntu-node", 600);
    try {
        auto out = client.exec(sb->id, "echo hello");
        std::cout << out->exit_code << " " << out->stdout_text;
        client.write_file(sb->id, "/tmp/note.txt", "hi");
        std::cout << client.read_file(sb->id, "/tmp/note.txt") << "\n";
    } catch (const redu::Error &e) {
        std::cerr << e.code << ": " << e.what() << "\n";
    }
    client.remove(sb->id); // always, even when the work above failed
}
```

Results are `redu::Ptr<T>` (the C struct, freed by itself); a failure is a thrown `redu::Error`.

## API key

Create a key in the redu console with the scope `sandbox:*` (or the `sandbox:<action>` scopes you need) and set
`REDU_API_KEY`, or pass `api_key` in `redu_client_options`. A full-access `*` key does not include sandboxes. A
signed-in session's token goes in `token` (or `token_fn` for a fresh one per request). `REDU_API_BASE` changes the
address (default `https://console.redu.cloud`).

## What it covers

| Area | Functions (`redu_sandboxes_...`) |
|---|---|
| Sandboxes | `create`, `get`, `list`, `delete`, `templates`, `limits`, `extend`, `resize`, `list_ended`, `get_ended` |
| Commands | `exec` (waits for the result), `start_command`, `follow_command`, `wait_for_command`, `stop_command` |
| Files | `write_file`, `read_file`, `read_file_range`, `read_file_ranges`, `read_large_file` |
| Pause and resume | `pause`, `resume`, `suspend`, `get_lifecycle`, `set_lifecycle` |
| Snapshots and forks | `take_snapshot`, `list_snapshots`, `get_snapshot`, `delete_snapshot`, `fork` |
| Network | `change_egress`, `egress_log`, `add_public_name`, `remove_public_name` |
| Access | `set_secrets`, `remove_secrets`, `open_terminal`, `close_terminal`, `open_ssh`, `get_ssh`, `add_ssh_key` |
| Audit and templates | `audit_log`, `build_template`, `list_template_builds`, `delete_template` |

In C++ they are methods of `redu::Client` with the same names (`remove` for delete).

## Errors

A `redu_error` has `status`, `code` (redu's stable code, such as `sandbox_not_found`), `message` and `hint`. A command's
error also says whether it `ran`: `REDU_RAN_NO` is safe to send again; after `REDU_RAN_YES` or `REDU_RAN_UNKNOWN`,
check its effects first. A `429` is sent again by itself after its Retry-After; a request that answers `202` is waited
on (`no_wait` hands it back). Every detail is in [docs/reference.md](docs/reference.md).

## Development

```sh
cmake -S . -B build && cmake --build build && ctest --test-dir build --output-on-failure
```

The tests run against the TypeScript client's own fake redu API, so they need Node.js 22.6 or later; add
`-DREDU_SANITIZE=ON -DREDU_BUILD_SHARED=OFF` for AddressSanitizer and UndefinedBehaviorSanitizer.

License: Apache-2.0. Copyright 2026 REDU CLOUD LTD.
