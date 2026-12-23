import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { once } from "node:events";
import { json } from "node:stream/consumers";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { Galleton, GalletonError, ManagedResponse } from "./dist/index.js";

test("rejects remote daemon URLs and credential-bearing URLs", () => {
  for (const baseURL of ["https://example.com", "http://localhost:8766", "http://user:pass@127.0.0.1:8766", "http://127.0.0.1:8766/path"]) {
    assert.throws(() => new Galleton({ token: "local", baseURL }));
  }
});
test("accepts literal loopback URLs", () => {
  new Galleton({ token: "local" });
  new Galleton({ token: "local", baseURL: "http://[::1]:8766" });
});
test("rejects invalid IDs without a network request", () => {
  const c = new Galleton({ token: "local" });
  assert.throws(() => c.status("../other"));
});
test("response preserves binary and JSON bodies", () => {
  const body = new TextEncoder().encode('{"ok":true}');
  const r = new ManagedResponse(200, {}, body, 1);
  assert.equal(r.ok, true); assert.deepEqual(r.json(), { ok: true });
});
test("does not accept newline-bearing API tokens", () => {
  assert.throws(() => new Galleton({ token: "bad\r\ninjection" }));
});

// Exercise actual HTTP responses instead of replacing the SDK's fetch implementation.
async function withDaemon(handler, run) {
  const server = createServer(handler);
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const client = new Galleton({token: "local", baseURL: `http://127.0.0.1:${server.address().port}`});
  try { await run(client); }
  finally { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); }
}

test("body-read failures preserve status and uncertain completion", async () => {
  await withDaemon((_request, response) => {
    response.writeHead(200, {"Content-Length": "100"});
    response.write("{");
    // The headers reach the real client before the stream is interrupted.
    setImmediate(() => response.destroy());
  }, client => assert.rejects(client.refresh("account"), error => {
    assert.ok(error instanceof GalletonError);
    assert.equal(error.code, "daemon_unavailable");
    assert.equal(error.status, 200);
    assert.match(error.message, /may already have completed/);
    return true;
  }));
});

test("response limit cancels an HTTP stream before it finishes", {timeout: 15000}, async () => {
  let chunks = 0;
  let closed;
  await withDaemon((_request, response) => {
    closed = once(response, "close");
    response.writeHead(200);
    const chunk = Buffer.alloc(1024 * 1024);
    function sendChunk() {
      if (response.destroyed) return;
      if (chunks === 160) { response.end(); return; }
      chunks++;
      response.write(chunk, () => setImmediate(sendChunk));
    }
    sendChunk();
  }, async client => {
    await assert.rejects(client.status("account"), error => {
      assert.ok(error instanceof GalletonError);
      assert.equal(error.code, "invalid_response");
      assert.equal(error.status, 200);
      return true;
    });
    await closed;
    assert.ok(chunks < 160, "the client must cancel before the whole response is sent");
  });
});

test("non-JSON HTTP errors use daemon_error", async () => {
  await withDaemon((_request, response) => {
    response.writeHead(503);
    response.end("upstream unavailable");
  }, client => assert.rejects(client.status("account"), error => {
    assert.ok(error instanceof GalletonError);
    assert.equal(error.code, "daemon_error");
    assert.equal(error.status, 503);
    return true;
  }));
});

test("JSON requests replace case-variant content-type headers", async () => {
  let sent;
  await withDaemon(async (request, response) => {
    sent = await json(request);
    response.writeHead(200, {"Content-Type": "application/json"});
    response.end(JSON.stringify({status: 200, headers: {}, body_base64: "", revision: 1}));
  }, client => client.request("account", "https://example.test/data", {
    headers: {"content-type": "text/plain", "X-Test": "ok"},
    json: {ok: true},
  }));
  assert.deepEqual(sent.headers, {"X-Test": "ok", "Content-Type": "application/json"});
});

test("provider pause, resume and list use the documented routes", async () => {
  const seen = [];
  await withDaemon(async (request, response) => {
    const body = request.method === "POST" ? await json(request) : undefined;
    seen.push([request.method, request.url, body]);
    response.writeHead(200, {"Content-Type": "application/json"});
    if (request.url === "/v1/providers") response.end(JSON.stringify({providers: [{name: "x", kind: "k", origins: [], proxied: false}]}));
    else response.end(JSON.stringify({provider: "x", paused_until: "2026-01-01T00:00:00Z"}));
  }, async client => {
    assert.equal((await client.providers())[0].name, "x");
    assert.equal((await client.pause("x", 60)).provider, "x");
    await client.resume("x");
  });
  assert.deepEqual(seen, [
    ["GET", "/v1/providers", undefined],
    ["POST", "/v1/providers/x/pause", {seconds: 60}],
    ["DELETE", "/v1/providers/x/pause", undefined],
  ]);
});

test("invalid provider names and seconds throw without a network request", () => {
  const c = new Galleton({token: "local", baseURL: "http://127.0.0.1:1"});
  assert.throws(() => c.pause("../x", 60), TypeError);
  assert.throws(() => c.resume("a/b"), TypeError);
  for (const s of [0, 86401, 1.5, NaN]) assert.throws(() => c.pause("x", s), TypeError);
});

test("open installs a checked download, shares the daemon and restarts it", {timeout: 120000}, async () => {
  const temp = mkdtempSync(join(tmpdir(), "galleton-sdk-"));
  const suffix = process.platform === "win32" ? ".exe" : "";
  const built = join(temp, "built" + suffix);
  const dir = join(temp, "state");
  execFileSync("go", ["build", "-o", built, "./cmd/galleton"], {cwd: new URL("../../", import.meta.url)});
  const bytes = readFileSync(built);
  const site = createServer((request, response) => {
    if (request.url === "/galleton") response.end(bytes);
    else response.end(request.headers.cookie ?? "");
  });
  site.listen(0, "127.0.0.1");
  await once(site, "listening");
  const origin = `http://127.0.0.1:${site.address().port}`;
  const os = process.platform === "win32" ? "windows" : process.platform;
  const platform = `${os}-${process.arch === "x64" ? "amd64" : process.arch}`;
  const release = sha256 => ({version: "0.2.0", files: {[platform]: {url: origin + "/galleton", sha256}}});
  const provider = {name: "shop", kind: "static", origins: [origin], allow_http_loopback: true};
  const stop = () => execFileSync(built, ["shutdown", "--dir", dir], {stdio: "ignore"});
  try {
    await assert.rejects(Galleton.open({dir, release: release("0".repeat(64)), providers: [provider]}), /checksum/);
    const options = {dir, release: release(createHash("sha256").update(bytes).digest("hex")), providers: [provider]};
    const first = await Galleton.open(options);
    await first.connect("me", {provider: "shop", cookie_origin: origin, cookie_header: "sid=1"});
    // The second program finds the installed copy and needs no download.
    const second = await Galleton.open({dir, release: {version: "0.2.0", files: {}}});
    assert.equal((await second.request("me", origin + "/")).text(), "sid=1");
    await assert.rejects(second.unregister("shop"), error => error instanceof GalletonError && error.status === 409);

    stop();
    // While it stops, the old daemon may still answer or cut a call off.
    await sleep(1000);
    assert.equal((await first.status("me")).status, "ready");
    assert.equal((await second.request("me", origin + "/")).text(), "sid=1");
  } finally {
    try { stop(); } catch {}
    site.closeAllConnections(); site.close();
    await sleep(500);
    rmSync(temp, {recursive: true, force: true, maxRetries: 20});
  }
});
