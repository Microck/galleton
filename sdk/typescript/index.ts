/** Server-side client for an authenticated, loopback-only Galleton daemon. */
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";
import { access, mkdtemp, readFile, rm } from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";

export interface ImportCookie {
  name: string; value: string; domain?: string; host_only?: boolean; path?: string;
  expires?: string; secure?: boolean; http_only?: boolean; same_site?: string;
}
export interface Credentials {
  provider: string;
  cookie_origin?: string;
  cookie_header?: string;
  set_cookies?: string[];
  cookies?: ImportCookie[];
  access_token?: string;
  refresh_token?: string;
  access_expires_at?: string;
  secrets?: Record<string, string>;
  replace?: boolean;
  expected_revision?: number;
}
export interface Problem { code: string; message: string; retry_at?: string }
export interface SessionStatus {
  id: string; provider: string; status: string; revision: number;
  created_at: string; last_refresh?: string; next_refresh?: string;
  access_expires_at?: string; cookie_count: number; error?: Problem;
}
export interface ProviderInfo {
  name: string; kind: string; origins: string[]; proxied: boolean; paused_until?: string;
}
/** One published version, as in the galleton.json of its GitHub release. Keep
 *  that file in your repository, so your program only ever runs that build. */
export interface Release {
  version: string;
  files: Record<string, { url: string; sha256: string }>;
}
/** A provider in the format of docs/ADAPTERS.md. */
export type ProviderConfig = { name: string } & Record<string, unknown>;
export interface OpenOptions {
  /** Downloaded when this user has no Galleton yet, or only an older one.
   *  Required unless executable is set. */
  release?: Release;
  /** Used instead of a download, for programs that ship Galleton. */
  executable?: string;
  /** Registered on every open; repeating one changes nothing. */
  providers?: ProviderConfig[];
  /** Allows changing a provider that saved sessions already use. */
  replace?: boolean;
  /** State directory. Leave it out to share the user's daemon. */
  dir?: string;
  timeoutMs?: number;
}
/** Sessions that stayed carry a reason: provider_not_registered,
 *  provider_differs, id_in_use or session_limit. */
export interface Adoption { adopted: string[]; kept: { id: string; reason: string }[] }
export class GalletonError extends Error {
  constructor(public readonly code: string, message: string,
              public readonly status = 0, public readonly retryAt?: string) {
    super(message); this.name = "GalletonError";
  }
}
export interface RequestOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: Uint8Array | string;
  json?: unknown;
}
export class ManagedResponse {
  constructor(public readonly status: number,
              public readonly headers: Record<string, string[]>,
              public readonly body: Uint8Array,
              public readonly revision: number) {}
  get ok(): boolean { return this.status >= 200 && this.status < 300; }
  text(): string { return new TextDecoder().decode(this.body); }
  json<T = unknown>(): T { return JSON.parse(this.text()) as T; }
}
function encode64(bytes: Uint8Array): string {
  let binary = "";
  for (let start = 0; start < bytes.length; start += 8192) {
    binary += String.fromCharCode(...bytes.subarray(start, start + 8192));
  }
  return btoa(binary);
}
function decode64(value: string): Uint8Array {
  return Uint8Array.from(atob(value), char => char.charCodeAt(0));
}
function checkName(value: string, label: string): string {
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(value)) throw new TypeError(`Invalid ${label}`);
  return value;
}
function sessionPath(id: string): string { return `/v1/sessions/${checkName(id, "session ID")}`; }
async function responseText(response: Response): Promise<string> {
  const reader = response.body?.getReader();
  if (!reader) return "";
  const decoder = new TextDecoder();
  let size = 0;
  let text = "";
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > 128 * 1024 * 1024) {
        await reader.cancel().catch(() => {});
        throw new GalletonError("invalid_response", "Oversized daemon response.", response.status);
      }
      text += decoder.decode(value, { stream: true });
    }
    return text + decoder.decode();
  } finally {
    reader.releaseLock();
  }
}
/** The state directory that all programs of a user share. Matches Go's os.UserConfigDir. */
export function defaultDir(): string {
  if (process.platform === "win32") {
    if (!process.env.APPDATA) throw new GalletonError("not_installed", "%APPDATA% is not set.");
    return join(process.env.APPDATA, "galleton");
  }
  if (process.platform === "darwin") return join(homedir(), "Library", "Application Support", "galleton");
  return join(process.env.XDG_CONFIG_HOME || join(homedir(), ".config"), "galleton");
}
interface Endpoint { baseURL: string; token: string }
/** Exit status of `galleton up` when it does not meet --min-version. */
const updateRequired = 3;
/** Runs `galleton up`; undefined means that a newer Galleton is needed. */
async function runUp(program: string, dir: string, minimum?: string): Promise<Endpoint | undefined> {
  const args = ["up", "--dir", dir, ...(minimum ? ["--min-version", minimum] : [])];
  const output = await new Promise<string | undefined>((resolve, reject) => {
    execFile(program, args, { windowsHide: true }, (error, stdout, stderr) => {
      if (!error) resolve(stdout);
      else if (error.code === updateRequired) resolve(undefined);
      else reject(new GalletonError("daemon_unavailable", stderr.trim() || error.message));
    });
  });
  if (output === undefined) return undefined;
  const endpoint = JSON.parse(output) as { url: string; token_file: string };
  return { baseURL: endpoint.url, token: (await readFile(endpoint.token_file, "utf8")).trim() };
}
async function download(release: Release, target: string): Promise<void> {
  const os = process.platform === "win32" ? "windows" : process.platform;
  const platform = `${os}-${process.arch === "x64" ? "amd64" : process.arch}`;
  const file = release.files[platform];
  if (!file) throw new GalletonError("download_failed", `Galleton ${release.version} has no build for ${platform}.`);
  const url = new URL(file.url);
  if (url.protocol !== "https:" && !isLoopback(url.hostname)) {
    throw new GalletonError("download_failed", "Galleton is only downloaded over HTTPS.");
  }
  let bytes: Uint8Array;
  try {
    const response = await fetch(url, { signal: AbortSignal.timeout(300_000) });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    bytes = new Uint8Array(await response.arrayBuffer());
  } catch (error) {
    throw new GalletonError("download_failed", `Could not download Galleton: ${(error as Error).message}`);
  }
  if (createHash("sha256").update(bytes).digest("hex") !== file.sha256.toLowerCase()) {
    throw new GalletonError("download_failed", "The Galleton download does not match its checksum; nothing was installed.");
  }
  // Not async: a process that starts meanwhile would inherit the open file, and
  // Linux does not run a file that is open for writing.
  writeFileSync(target, bytes, { mode: 0o700 });
}
async function up(dir: string, { release, executable }: OpenOptions): Promise<Endpoint> {
  // Without --min-version there is always an endpoint or an error.
  if (executable) return (await runUp(executable, dir))!;
  if (!release) throw new TypeError("open needs release or executable");
  const name = process.platform === "win32" ? "galleton.exe" : "galleton";
  const installed = join(dir, "bin", name);
  if (await access(installed).then(() => true, () => false)) {
    const endpoint = await runUp(installed, dir, release.version);
    if (endpoint) return endpoint;
  }
  const temp = await mkdtemp(join(tmpdir(), "galleton-"));
  try {
    const program = join(temp, name);
    await download(release, program);
    return (await runUp(program, dir))!;
  } finally {
    await rm(temp, { recursive: true, force: true });
  }
}
function isLoopback(host: string): boolean {
  return host === "[::1]" ||
    /^127(?:\.[0-9]{1,3}){3}$/.test(host) && host.split(".").every(n => +n <= 255);
}
/** Node.js and Bun name a refused connection differently. */
function wasRefused(error: unknown): boolean {
  const { code, cause } = error as { code?: string; cause?: { code?: string } };
  return ["ECONNREFUSED", "ConnectionRefused"].includes(cause?.code ?? code ?? "");
}
export class Galleton {
  private base!: string;
  private token!: string;
  private readonly timeoutMs: number;
  /** Set by open: how to reach the daemon again after it stopped or moved. */
  private shared?: { dir: string; up: () => Promise<Endpoint> };
  /** Connects to the user's shared daemon. Installs and starts Galleton if needed
   *  and registers the given providers. The daemon stops when nobody calls it for
   *  a while; the client then starts it again by itself. */
  static async open(options: OpenOptions): Promise<Galleton> {
    const dir = options.dir ?? defaultDir();
    const client = new Galleton({ ...await up(dir, options), timeoutMs: options.timeoutMs });
    client.shared = { dir, up: () => up(dir, options) };
    for (const provider of options.providers ?? []) await client.register(provider, options.replace);
    return client;
  }
  constructor(options: { token: string; baseURL?: string; timeoutMs?: number }) {
    this.use({ token: options.token, baseURL: options.baseURL ?? "http://127.0.0.1:8766" });
    this.timeoutMs = options.timeoutMs ?? 300_000;
    if (!Number.isFinite(this.timeoutMs) || this.timeoutMs <= 0) throw new TypeError("Invalid timeout");
  }
  private use(endpoint: Endpoint): void {
    const url = new URL(endpoint.baseURL);
    if (!isLoopback(url.hostname) || url.protocol !== "http:" || url.username || url.password ||
        url.search || url.hash || url.pathname !== "/") {
      throw new TypeError("Galleton requires a literal loopback HTTP origin");
    }
    this.base = url.origin;
    this.token = endpoint.token.trim();
    if (!this.token || /[\r\n]/.test(this.token)) throw new TypeError("Invalid local API token");
  }
  /** Whether the daemon stopped, as it does when idle, or listens elsewhere now.
   *  Another program may have its old port, and must not be sent the token. */
  private async moved(dir: string): Promise<boolean> {
    try {
      const { url } = JSON.parse(await readFile(join(dir, "endpoint.json"), "utf8")) as { url: string };
      return url !== this.base;
    } catch { return true; }
  }
  private send(method: string, path: string, body?: unknown): Promise<Response> {
    return fetch(this.base + path, {
      method,
      headers: { Authorization: `Bearer ${this.token}`, "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
      redirect: "manual", signal: AbortSignal.timeout(this.timeoutMs),
    });
  }
  private async call<T>(method: string, path: string, body?: unknown): Promise<T> {
    let response: Response;
    try {
      if (this.shared && await this.moved(this.shared.dir)) this.use(await this.shared.up());
      response = await this.send(method, path, body).catch(async error => {
        // The daemon crashed. Nothing was sent, so the call can be made again.
        if (!this.shared || !wasRefused(error)) throw error;
        this.use(await this.shared.up());
        return this.send(method, path, body);
      });
    } catch (error) {
      if (error instanceof GalletonError) throw error;
      throw new GalletonError("daemon_unavailable", "Galleton is unavailable or the local request timed out.");
    }
    let text: string;
    try { text = await responseText(response); }
    catch (error) {
      if (error instanceof GalletonError) throw error;
      throw new GalletonError("daemon_unavailable", "Galleton response was interrupted; the request may already have completed.", response.status);
    }
    let decoded: unknown;
    try { decoded = JSON.parse(text); }
    catch {
      if (!response.ok) throw new GalletonError("daemon_error", "Galleton request failed.", response.status);
      throw new GalletonError("invalid_response", "Expected a JSON daemon response.", response.status);
    }
    if (!response.ok) {
      const error = (decoded as { error?: Problem }).error;
      throw new GalletonError(error?.code ?? "daemon_error",
        error?.message ?? "Galleton request failed.", response.status, error?.retry_at);
    }
    return decoded as T;
  }
  connect(id: string, credentials: Credentials): Promise<SessionStatus> {
    return this.call("PUT", sessionPath(id), credentials);
  }
  status(id: string): Promise<SessionStatus> { return this.call("GET", sessionPath(id)); }
  async list(): Promise<SessionStatus[]> {
    return (await this.call<{ sessions: SessionStatus[] }>("GET", "/v1/sessions")).sessions;
  }
  refresh(id: string): Promise<SessionStatus> { return this.call("POST", sessionPath(id) + "/refresh", {}); }
  async headers(id: string, url: string): Promise<Record<string, string>> {
    return (await this.call<{ headers: Record<string, string> }>(
      "POST", sessionPath(id) + "/headers", { url })).headers;
  }
  capture(id: string, url: string, setCookie: string[]): Promise<SessionStatus> {
    return this.call("POST", sessionPath(id) + "/cookies", { url, set_cookie: setCookie });
  }
  async forget(id: string): Promise<void> { await this.call("DELETE", sessionPath(id)); }
  /** Adds or updates a provider in the running daemon. If saved sessions use it,
   *  another credential definition or proxy fails with provider_conflict unless
   *  replace is set. */
  register(provider: ProviderConfig, replace = false): Promise<ProviderInfo> {
    return this.call("PUT", `/v1/providers/${checkName(provider.name, "provider name")}`, { provider, replace });
  }
  /** Removes a registered provider that no session uses. */
  async unregister(provider: string): Promise<void> {
    await this.call("DELETE", `/v1/providers/${checkName(provider, "provider name")}`);
  }
  /** Moves the sessions of another state directory here, without a new login.
   *  Register their provider first and stop the daemon that uses the directory. */
  adopt(dir: string): Promise<Adoption> { return this.call("POST", "/v1/adopt", { dir }); }
  async providers(): Promise<ProviderInfo[]> {
    return (await this.call<{ providers: ProviderInfo[] }>("GET", "/v1/providers")).providers;
  }
  /** Pauses managed requests and renewals for a provider; only extends an existing pause. */
  pause(provider: string, seconds: number): Promise<{ provider: string; paused_until: string }> {
    const path = `/v1/providers/${checkName(provider, "provider name")}/pause`;
    if (!Number.isInteger(seconds) || seconds < 1 || seconds > 86400) throw new TypeError("Invalid pause seconds");
    return this.call("POST", path, { seconds });
  }
  resume(provider: string): Promise<{ provider: string }> {
    return this.call("DELETE", `/v1/providers/${checkName(provider, "provider name")}/pause`);
  }
  /** Buffered request with automatic Cookie/Authorization injection and Set-Cookie capture.
   *  Resource calls are never automatically retried. Non-2xx upstream statuses are returned. */
  async request(id: string, url: string, options: RequestOptions = {}): Promise<ManagedResponse> {
    if (options.body !== undefined && options.json !== undefined) throw new TypeError("Use body or json, not both");
    const headers = { ...options.headers };
    let body = options.body;
    if (options.json !== undefined) {
      body = JSON.stringify(options.json);
      for (const name of Object.keys(headers)) {
        if (name.toLowerCase() === "content-type") delete headers[name];
      }
      headers["Content-Type"] = "application/json";
    }
    const bytes = typeof body === "string" ? new TextEncoder().encode(body) : body ?? new Uint8Array();
    if (bytes.length > 64 * 1024 * 1024) throw new TypeError("Request body exceeds 64 MiB");
    const wire = await this.call<{
      status: number; headers: Record<string, string[]>; body_base64: string; revision: number;
    }>("POST", sessionPath(id) + "/request", {
      url, method: options.method ?? "GET", headers, body_base64: encode64(bytes),
    });
    return new ManagedResponse(wire.status, wire.headers, decode64(wire.body_base64), wire.revision);
  }
}
