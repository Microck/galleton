export interface ImportCookie {
    name: string;
    value: string;
    domain?: string;
    host_only?: boolean;
    path?: string;
    expires?: string;
    secure?: boolean;
    http_only?: boolean;
    same_site?: string;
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
export interface Problem {
    code: string;
    message: string;
    retry_at?: string;
}
export interface SessionStatus {
    id: string;
    provider: string;
    status: string;
    revision: number;
    created_at: string;
    last_refresh?: string;
    next_refresh?: string;
    access_expires_at?: string;
    cookie_count: number;
    error?: Problem;
}
export interface ProviderInfo {
    name: string;
    kind: string;
    origins: string[];
    proxied: boolean;
    paused_until?: string;
}
/** One published version, as in the galleton.json of its GitHub release. Keep
 *  that file in your repository, so your program only ever runs that build. */
export interface Release {
    version: string;
    files: Record<string, {
        url: string;
        sha256: string;
    }>;
}
/** A provider in the format of docs/ADAPTERS.md. */
export type ProviderConfig = {
    name: string;
} & Record<string, unknown>;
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
export interface Adoption {
    adopted: string[];
    kept: {
        id: string;
        reason: string;
    }[];
}
export declare class GalletonError extends Error {
    readonly code: string;
    readonly status: number;
    readonly retryAt?: string | undefined;
    constructor(code: string, message: string, status?: number, retryAt?: string | undefined);
}
export interface RequestOptions {
    method?: string;
    headers?: Record<string, string>;
    body?: Uint8Array | string;
    json?: unknown;
}
export declare class ManagedResponse {
    readonly status: number;
    readonly headers: Record<string, string[]>;
    readonly body: Uint8Array;
    readonly revision: number;
    constructor(status: number, headers: Record<string, string[]>, body: Uint8Array, revision: number);
    get ok(): boolean;
    text(): string;
    json<T = unknown>(): T;
}
/** The state directory that all programs of a user share. Matches Go's os.UserConfigDir. */
export declare function defaultDir(): string;
export declare class Galleton {
    private base;
    private token;
    private readonly timeoutMs;
    /** Set by open: how to reach the daemon again after it stopped or moved. */
    private shared?;
    /** Connects to the user's shared daemon. Installs and starts Galleton if needed
     *  and registers the given providers. The daemon stops when nobody calls it for
     *  a while; the client then starts it again by itself. */
    static open(options: OpenOptions): Promise<Galleton>;
    constructor(options: {
        token: string;
        baseURL?: string;
        timeoutMs?: number;
    });
    private use;
    /** Whether the daemon stopped, as it does when idle, or listens elsewhere now.
     *  Another program may have its old port, and must not be sent the token. */
    private moved;
    private send;
    private call;
    connect(id: string, credentials: Credentials): Promise<SessionStatus>;
    status(id: string): Promise<SessionStatus>;
    list(): Promise<SessionStatus[]>;
    refresh(id: string): Promise<SessionStatus>;
    headers(id: string, url: string): Promise<Record<string, string>>;
    capture(id: string, url: string, setCookie: string[]): Promise<SessionStatus>;
    forget(id: string): Promise<void>;
    /** Adds or updates a provider in the running daemon. If saved sessions use it,
     *  another credential definition or proxy fails with provider_conflict unless
     *  replace is set. */
    register(provider: ProviderConfig, replace?: boolean): Promise<ProviderInfo>;
    /** Removes a registered provider that no session uses. */
    unregister(provider: string): Promise<void>;
    /** Moves the sessions of another state directory here, without a new login.
     *  Register their provider first and stop the daemon that uses the directory. */
    adopt(dir: string): Promise<Adoption>;
    providers(): Promise<ProviderInfo[]>;
    /** Pauses managed requests and renewals for a provider; only extends an existing pause. */
    pause(provider: string, seconds: number): Promise<{
        provider: string;
        paused_until: string;
    }>;
    resume(provider: string): Promise<{
        provider: string;
    }>;
    /** Buffered request with automatic Cookie/Authorization injection and Set-Cookie capture.
     *  Resource calls are never automatically retried. Non-2xx upstream statuses are returned. */
    request(id: string, url: string, options?: RequestOptions): Promise<ManagedResponse>;
}
