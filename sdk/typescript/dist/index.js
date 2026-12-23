/** Server-side client for an authenticated, loopback-only Galleton daemon. */
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";
import { access, mkdtemp, readFile, rm } from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
export class GalletonError extends Error {
    code;
    status;
    retryAt;
    constructor(code, message, status = 0, retryAt) {
        super(message);
        this.code = code;
        this.status = status;
        this.retryAt = retryAt;
        this.name = "GalletonError";
    }
}
export class ManagedResponse {
    status;
    headers;
    body;
    revision;
    constructor(status, headers, body, revision) {
        this.status = status;
        this.headers = headers;
        this.body = body;
        this.revision = revision;
    }
    get ok() { return this.status >= 200 && this.status < 300; }
    text() { return new TextDecoder().decode(this.body); }
    json() { return JSON.parse(this.text()); }
}
function encode64(bytes) {
    let binary = "";
    for (let start = 0; start < bytes.length; start += 8192) {
        binary += String.fromCharCode(...bytes.subarray(start, start + 8192));
    }
    return btoa(binary);
}
function decode64(value) {
    return Uint8Array.from(atob(value), char => char.charCodeAt(0));
}
function checkName(value, label) {
    if (!/^[A-Za-z0-9_-]{1,64}$/.test(value))
        throw new TypeError(`Invalid ${label}`);
    return value;
}
function sessionPath(id) { return `/v1/sessions/${checkName(id, "session ID")}`; }
async function responseText(response) {
    const reader = response.body?.getReader();
    if (!reader)
        return "";
    const decoder = new TextDecoder();
    let size = 0;
    let text = "";
    try {
        while (true) {
            const { done, value } = await reader.read();
            if (done)
                break;
            size += value.byteLength;
            if (size > 128 * 1024 * 1024) {
                await reader.cancel().catch(() => { });
                throw new GalletonError("invalid_response", "Oversized daemon response.", response.status);
            }
            text += decoder.decode(value, { stream: true });
        }
        return text + decoder.decode();
    }
    finally {
        reader.releaseLock();
    }
}
/** The state directory that all programs of a user share. Matches Go's os.UserConfigDir. */
export function defaultDir() {
    if (process.platform === "win32") {
        if (!process.env.APPDATA)
            throw new GalletonError("not_installed", "%APPDATA% is not set.");
        return join(process.env.APPDATA, "galleton");
    }
    if (process.platform === "darwin")
        return join(homedir(), "Library", "Application Support", "galleton");
    return join(process.env.XDG_CONFIG_HOME || join(homedir(), ".config"), "galleton");
}
/** Exit status of `galleton up` when it does not meet --min-version. */
const updateRequired = 3;
/** Runs `galleton up`; undefined means that a newer Galleton is needed. */
async function runUp(program, dir, minimum) {
    const args = ["up", "--dir", dir, ...(minimum ? ["--min-version", minimum] : [])];
    const output = await new Promise((resolve, reject) => {
        execFile(program, args, { windowsHide: true }, (error, stdout, stderr) => {
            if (!error)
                resolve(stdout);
            else if (error.code === updateRequired)
                resolve(undefined);
            else
                reject(new GalletonError("daemon_unavailable", stderr.trim() || error.message));
        });
    });
    if (output === undefined)
        return undefined;
    const endpoint = JSON.parse(output);
    return { baseURL: endpoint.url, token: (await readFile(endpoint.token_file, "utf8")).trim() };
}
async function download(release, target) {
    const os = process.platform === "win32" ? "windows" : process.platform;
    const platform = `${os}-${process.arch === "x64" ? "amd64" : process.arch}`;
    const file = release.files[platform];
    if (!file)
        throw new GalletonError("download_failed", `Galleton ${release.version} has no build for ${platform}.`);
    const url = new URL(file.url);
    if (url.protocol !== "https:" && !isLoopback(url.hostname)) {
        throw new GalletonError("download_failed", "Galleton is only downloaded over HTTPS.");
    }
    let bytes;
    try {
        const response = await fetch(url, { signal: AbortSignal.timeout(300_000) });
        if (!response.ok)
            throw new Error(`HTTP ${response.status}`);
        bytes = new Uint8Array(await response.arrayBuffer());
    }
    catch (error) {
        throw new GalletonError("download_failed", `Could not download Galleton: ${error.message}`);
    }
    if (createHash("sha256").update(bytes).digest("hex") !== file.sha256.toLowerCase()) {
        throw new GalletonError("download_failed", "The Galleton download does not match its checksum; nothing was installed.");
    }
    // Not async: a process that starts meanwhile would inherit the open file, and
    // Linux does not run a file that is open for writing.
    writeFileSync(target, bytes, { mode: 0o700 });
}
async function up(dir, { release, executable }) {
    // Without --min-version there is always an endpoint or an error.
    if (executable)
        return (await runUp(executable, dir));
    if (!release)
        throw new TypeError("open needs release or executable");
    const name = process.platform === "win32" ? "galleton.exe" : "galleton";
    const installed = join(dir, "bin", name);
    if (await access(installed).then(() => true, () => false)) {
        const endpoint = await runUp(installed, dir, release.version);
        if (endpoint)
            return endpoint;
    }
    const temp = await mkdtemp(join(tmpdir(), "galleton-"));
    try {
        const program = join(temp, name);
        await download(release, program);
        return (await runUp(program, dir));
    }
    finally {
        await rm(temp, { recursive: true, force: true });
    }
}
function isLoopback(host) {
    return host === "[::1]" ||
        /^127(?:\.[0-9]{1,3}){3}$/.test(host) && host.split(".").every(n => +n <= 255);
}
/** Node.js and Bun name a refused connection differently. */
function wasRefused(error) {
    const { code, cause } = error;
    return ["ECONNREFUSED", "ConnectionRefused"].includes(cause?.code ?? code ?? "");
}
export class Galleton {
    base;
    token;
    timeoutMs;
    /** Set by open: how to reach the daemon again after it stopped or moved. */
    shared;
    /** Connects to the user's shared daemon. Installs and starts Galleton if needed
     *  and registers the given providers. The daemon stops when nobody calls it for
     *  a while; the client then starts it again by itself. */
    static async open(options) {
        const dir = options.dir ?? defaultDir();
        const client = new Galleton({ ...await up(dir, options), timeoutMs: options.timeoutMs });
        client.shared = { dir, up: () => up(dir, options) };
        for (const provider of options.providers ?? [])
            await client.register(provider, options.replace);
        return client;
    }
    constructor(options) {
        this.use({ token: options.token, baseURL: options.baseURL ?? "http://127.0.0.1:8766" });
        this.timeoutMs = options.timeoutMs ?? 300_000;
        if (!Number.isFinite(this.timeoutMs) || this.timeoutMs <= 0)
            throw new TypeError("Invalid timeout");
    }
    use(endpoint) {
        const url = new URL(endpoint.baseURL);
        if (!isLoopback(url.hostname) || url.protocol !== "http:" || url.username || url.password ||
            url.search || url.hash || url.pathname !== "/") {
            throw new TypeError("Galleton requires a literal loopback HTTP origin");
        }
        this.base = url.origin;
        this.token = endpoint.token.trim();
        if (!this.token || /[\r\n]/.test(this.token))
            throw new TypeError("Invalid local API token");
    }
    /** Whether the daemon stopped, as it does when idle, or listens elsewhere now.
     *  Another program may have its old port, and must not be sent the token. */
    async moved(dir) {
        try {
            const { url } = JSON.parse(await readFile(join(dir, "endpoint.json"), "utf8"));
            return url !== this.base;
        }
        catch {
            return true;
        }
    }
    send(method, path, body) {
        return fetch(this.base + path, {
            method,
            headers: { Authorization: `Bearer ${this.token}`, "Content-Type": "application/json" },
            body: body === undefined ? undefined : JSON.stringify(body),
            redirect: "manual", signal: AbortSignal.timeout(this.timeoutMs),
        });
    }
    async call(method, path, body) {
        let response;
        try {
            if (this.shared && await this.moved(this.shared.dir))
                this.use(await this.shared.up());
            response = await this.send(method, path, body).catch(async (error) => {
                // The daemon crashed. Nothing was sent, so the call can be made again.
                if (!this.shared || !wasRefused(error))
                    throw error;
                this.use(await this.shared.up());
                return this.send(method, path, body);
            });
        }
        catch (error) {
            if (error instanceof GalletonError)
                throw error;
            throw new GalletonError("daemon_unavailable", "Galleton is unavailable or the local request timed out.");
        }
        let text;
        try {
            text = await responseText(response);
        }
        catch (error) {
            if (error instanceof GalletonError)
                throw error;
            throw new GalletonError("daemon_unavailable", "Galleton response was interrupted; the request may already have completed.", response.status);
        }
        let decoded;
        try {
            decoded = JSON.parse(text);
        }
        catch {
            if (!response.ok)
                throw new GalletonError("daemon_error", "Galleton request failed.", response.status);
            throw new GalletonError("invalid_response", "Expected a JSON daemon response.", response.status);
        }
        if (!response.ok) {
            const error = decoded.error;
            throw new GalletonError(error?.code ?? "daemon_error", error?.message ?? "Galleton request failed.", response.status, error?.retry_at);
        }
        return decoded;
    }
    connect(id, credentials) {
        return this.call("PUT", sessionPath(id), credentials);
    }
    status(id) { return this.call("GET", sessionPath(id)); }
    async list() {
        return (await this.call("GET", "/v1/sessions")).sessions;
    }
    refresh(id) { return this.call("POST", sessionPath(id) + "/refresh", {}); }
    async headers(id, url) {
        return (await this.call("POST", sessionPath(id) + "/headers", { url })).headers;
    }
    capture(id, url, setCookie) {
        return this.call("POST", sessionPath(id) + "/cookies", { url, set_cookie: setCookie });
    }
    async forget(id) { await this.call("DELETE", sessionPath(id)); }
    /** Adds or updates a provider in the running daemon. If saved sessions use it,
     *  another credential definition or proxy fails with provider_conflict unless
     *  replace is set. */
    register(provider, replace = false) {
        return this.call("PUT", `/v1/providers/${checkName(provider.name, "provider name")}`, { provider, replace });
    }
    /** Removes a registered provider that no session uses. */
    async unregister(provider) {
        await this.call("DELETE", `/v1/providers/${checkName(provider, "provider name")}`);
    }
    /** Moves the sessions of another state directory here, without a new login.
     *  Register their provider first and stop the daemon that uses the directory. */
    adopt(dir) { return this.call("POST", "/v1/adopt", { dir }); }
    async providers() {
        return (await this.call("GET", "/v1/providers")).providers;
    }
    /** Pauses managed requests and renewals for a provider; only extends an existing pause. */
    pause(provider, seconds) {
        const path = `/v1/providers/${checkName(provider, "provider name")}/pause`;
        if (!Number.isInteger(seconds) || seconds < 1 || seconds > 86400)
            throw new TypeError("Invalid pause seconds");
        return this.call("POST", path, { seconds });
    }
    resume(provider) {
        return this.call("DELETE", `/v1/providers/${checkName(provider, "provider name")}/pause`);
    }
    /** Buffered request with automatic Cookie/Authorization injection and Set-Cookie capture.
     *  Resource calls are never automatically retried. Non-2xx upstream statuses are returned. */
    async request(id, url, options = {}) {
        if (options.body !== undefined && options.json !== undefined)
            throw new TypeError("Use body or json, not both");
        const headers = { ...options.headers };
        let body = options.body;
        if (options.json !== undefined) {
            body = JSON.stringify(options.json);
            for (const name of Object.keys(headers)) {
                if (name.toLowerCase() === "content-type")
                    delete headers[name];
            }
            headers["Content-Type"] = "application/json";
        }
        const bytes = typeof body === "string" ? new TextEncoder().encode(body) : body ?? new Uint8Array();
        if (bytes.length > 64 * 1024 * 1024)
            throw new TypeError("Request body exceeds 64 MiB");
        const wire = await this.call("POST", sessionPath(id) + "/request", {
            url, method: options.method ?? "GET", headers, body_base64: encode64(bytes),
        });
        return new ManagedResponse(wire.status, wire.headers, decode64(wire.body_base64), wire.revision);
    }
}
