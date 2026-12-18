// The fake redu API (fake-redu.ts, the TypeScript client's own test fake) for the C tests, behind a small control
// server on 127.0.0.1. Prints "CONTROL http://127.0.0.1:<port>" once it listens. Needs Node.js 22.6 or later (it
// runs the TypeScript file directly).
//   POST /reset   a new fake (the last one stopped): answers {"url": "<the fake's base URL>"}
//   POST /eval    the body is the body of an async function of (fake, ANSWERS): answers {"ok": true, "value": ...}
//                 or {"ok": false, "error": "..."}
//   POST /stop    stops everything
import { createServer } from "node:http";
import { fileURLToPath, pathToFileURL } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const { FakeRedu, ANSWERS } = await import(pathToFileURL(join(here, "fake-redu.ts")).href);
const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;

let fake = null;

function body(req) {
    return new Promise((resolve, reject) => {
        const parts = [];
        req.on("data", (c) => parts.push(c));
        req.on("end", () => resolve(Buffer.concat(parts).toString("utf8")));
        req.on("error", reject);
    });
}

function send(res, status, value) {
    const text = JSON.stringify(value);
    res.writeHead(status, { "content-type": "application/json", "content-length": Buffer.byteLength(text) });
    res.end(text);
}

const control = createServer(async (req, res) => {
    try {
        const text = await body(req);
        if (req.url === "/reset") {
            if (fake) await fake.stop();
            fake = new FakeRedu();
            await fake.start();
            return send(res, 200, { url: fake.url });
        }
        if (req.url === "/eval") {
            try {
                const fn = new AsyncFunction("fake", "ANSWERS", text);
                const value = await fn(fake, ANSWERS);
                return send(res, 200, { ok: true, value: value === undefined ? null : value });
            } catch (e) {
                return send(res, 200, { ok: false, error: e && e.stack ? e.stack : String(e) });
            }
        }
        if (req.url === "/stop") {
            send(res, 200, { ok: true });
            if (fake) await fake.stop();
            control.close();
            setTimeout(() => process.exit(0), 10);
            return;
        }
        send(res, 404, { error: "no such control route" });
    } catch (e) {
        send(res, 500, { error: String(e) });
    }
});

control.listen(0, "127.0.0.1", () => {
    process.stdout.write(`CONTROL http://127.0.0.1:${control.address().port}\n`);
});
// the test program's end closes stdin: stop with it
process.stdin.on("end", () => process.exit(0));
process.stdin.resume();
