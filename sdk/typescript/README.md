# galleton (TypeScript / JavaScript)

Node.js 20+ is required. The package includes ESM JavaScript and TypeScript declarations, with no runtime npm dependencies.

```sh
npm install galleton
```

Copy `galleton.json` from a [Galleton release](https://github.com/Microck/galleton/releases) into your project. It pins one version and its checksums.

```ts
import { readFile } from "node:fs/promises";
import { Galleton } from "galleton";

const release = JSON.parse(await readFile(new URL("./galleton.json", import.meta.url), "utf8"));
const sessions = await Galleton.open({
  release,
  providers: [{ name: "shop", kind: "static", origins: ["https://shop.example.com"] }],
});
const result = await sessions.request("account", "https://shop.example.com/me");
```

`open` connects to the daemon that all programs of the user share. It downloads and checks Galleton if the user does not have it, starts it if needed, and registers your providers. The daemon stops when it is idle; the client starts it again by itself. Nothing is downloaded when the package is installed.

For a daemon you run yourself, use `new Galleton({ token, baseURL })`. Read its API token from the protected file; never put it in source code or command arguments.

`connect`, `status`, `list`, `refresh`, `headers`, `capture`, `forget`, and `request` share the language-neutral daemon API. `request` attaches authentication and captures replacement cookies. It returns buffered `ManagedResponse` data and never automatically retries the upstream operation.

`register`, `unregister` and `adopt` manage the providers and sessions of the shared daemon. `Credentials` accepts structured `cookies` (`ImportCookie[]`). `providers()`, `pause(provider, seconds)` and `resume(provider)` list providers and pause or resume their managed requests and renewals; a pause survives a daemon restart. `GalletonError` may carry the daemon codes `upstream_blocked` or `provider_paused` with `retryAt` set.

This is not a browser client. Do not expose the daemon API token to a frontend. See the root Galleton README and SECURITY.md for adapters, setup, and limitations. Provider validity is not guaranteed by the client.
