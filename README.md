<p align="center">
  <img src="https://litter.catbox.moe/cwz7k3o9ywknb7td.png" alt="galleton" width="240">
</p>

<p align="center">
  <a href="https://github.com/Microck/galleton"><img src="https://img.shields.io/badge/source-github-000000?style=flat-square" alt="source"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-see%20file-000000?style=flat-square" alt="license"></a>
</p>

---

`galleton` is a language-independent session-renewal daemon. it lets applications in TypeScript/JavaScript, Python, Go, Rust, or any language that can use HTTP/JSON make authenticated requests after you import authorized credentials once. the daemon renews supported sessions, stores rotated credentials, and keeps provider rules out of application code.

## why

- one Go daemon serves clients written in any language, and one running copy serves every program of a user
- it needs no setup by hand: a program installs and starts it on first use
- OAuth refresh and configured HTTP renewal adapters share one service
- encrypted local storage persists credentials and rotation checkpoints
- managed requests coordinate per-session use and save response cookies
- no FFI or mandatory Node.js runtime

the daemon cannot extend a provider's token lifetime or bypass revocation, reauthentication, or provider limits. it is a single-host, single-trust-domain service, not a multi-tenant authorization layer.

## use it from a CLI

every program of a user shares one daemon. your program brings two things: its provider, in the [adapter format](docs/ADAPTERS.md), and `galleton.json` from a [release](https://github.com/Microck/galleton/releases), which names one version and its checksums. commit both and open the daemon:

```go
//go:embed galleton.json
var pinned []byte

//go:embed provider.json
var provider []byte

var release client.Release
if err := json.Unmarshal(pinned, &release); err != nil { return err }
sessions, err := client.Open(ctx, client.Options{
	Release:   release,
	Providers: []client.ProviderConfig{provider},
})
```

```ts
const sessions = await Galleton.open({ release, providers: [provider] });
```

`open` uses the installed Galleton, or downloads and checks the one you pinned. it starts the daemon if needed, registers the provider and returns a client. your users install and configure nothing.

- the newest version that any program brings along wins, and saved sessions stay
- the daemon picks a free port, and stops after 10 minutes without calls. the client starts it again by itself
- `galleton service install` keeps it running from login on, so sessions are renewed while no program is in use. offer this if your provider's logins expire within days. it uses systemd on Linux, launchd on macOS and a scheduled task on Windows, without administrator rights
- `adopt` moves the sessions of a private state directory into the shared daemon, without a new login. register the provider first, with the same definition
- a daemon that someone runs by hand with `serve` is used too, but never replaced
- pass `executable` if you ship Galleton with your program instead of downloading it

### from any other language

1. look for `bin/galleton` (`bin\galleton.exe` on Windows) in the user's state directory: `~/.config/galleton` on Linux (or under `$XDG_CONFIG_HOME`), `~/Library/Application Support/galleton` on macOS, `%AppData%\galleton` on Windows.
2. if it is there, run `galleton up --min-version VERSION`. if it is missing, or `up` exits with status 3, download the file for the user's system from `galleton.json`, check its SHA-256 and run `up` with that file. it installs itself.
3. `up` prints `url` and `token_file` as JSON. send the token in that file as `Authorization: Bearer`.
4. register your provider with `PUT /v1/providers/{name}`. repeating it changes nothing, so do it on every start. then use the rest of the [API](docs/openapi.json).
5. the daemon removes `endpoint.json` from the state directory when it stops. if you hold the address for longer than one command, check before a call that the file still has your `url`; if not, or if a connection is refused, run `up` again.

the Python and Rust SDKs take the address and token from step 3.

## try it

build the daemon and disposable demo provider with Go:

```sh
go build -trimpath -o bin/galleton ./cmd/galleton
go build -trimpath -o bin/demo-provider ./cmd/demo-provider
```

run the demo provider in one terminal:

```sh
./bin/demo-provider --ttl 10s
```

run a private daemon in another, with its own state directory and a configuration file:

```sh
./bin/galleton init --dir ./state
./bin/galleton serve --dir ./state --config ./examples/adapters.demo.json
```

connect a disposable account and make a managed request in a third:

```sh
./bin/galleton connect --dir ./state demo < examples/credentials.demo.oauth.json
./bin/galleton request --dir ./state --url http://127.0.0.1:9909/me demo
./bin/galleton status --dir ./state demo
```

connect promptly after starting the demo provider. its initial refresh credentials expire after 30 seconds. demo credentials are public test data, never production credentials.

## clients

the TypeScript / JavaScript SDK is available on npm. the other SDKs are available in this repository:

| language | path | requirements |
| --- | --- | --- |
| TypeScript / JavaScript | `sdk/typescript` | Node.js 20+ |
| Python | `sdk/python` | Python 3.10+ |
| Go | `client` | Go 1.23+ source/API minimum |
| Rust | `sdk/rust` | see `sdk/rust/Cargo.toml` |
| other languages | HTTP/JSON API | see [OpenAPI](docs/openapi.json) |

for example, install the TypeScript SDK:

```sh
npm install galleton
```

```ts
import { readFile } from "node:fs/promises";
import { Galleton } from "galleton";

const token = (await readFile("./state/api.token", "utf8")).trim();
const sessions = new Galleton({ token });
const response = await sessions.request("demo", "http://127.0.0.1:9909/me");
if (!response.ok) throw new Error(`Upstream HTTP ${response.status}`);
console.log(response.json());
```

this connects to the private daemon above, on the default port 8766. programs that share the user's daemon use `open` instead.

the daemon API token grants access to every profile in its state directory. keep it server-side; do not expose it to browsers or end users.

## configure a provider

a program registers its provider in the running daemon. for a daemon you run yourself, put providers in a file and pass it with `serve --config`; those win over registered ones.

start with [the adapter template](examples/adapters.template.json). its endpoints are examples, not live integrations. configure only provider-approved renewal endpoints and allowlist only the exact trusted origins that need credential access.

cookie adapters require an endpoint that returns replacement `Set-Cookie` values. for OAuth adapters, a refresh token issued for the registered client is required; an access token alone is not enough. a `static` provider has nothing to renew: it only keeps a login and the cookies the site replaces. see the [adapter reference](docs/ADAPTERS.md) for supported fields and templates.

every provider can opt into a few extras, all off by default:

- an egress `proxy` (http, https, socks5, socks5h) that fails closed and never falls back to a direct connection
- `block_signatures`, so a bot-protection challenge page means "try later" instead of "log in again", including one served with HTTP 200
- a `cookie_domain` shared by listed origins, and `protected_cookies` that only renewal may replace
- `min_interval_ms` between upstream calls, plus a pause any client can set with `POST /v1/providers/{name}/pause` (or `serve --pause` at start) that survives a restart
- `keep_alive` for managed requests and per-adapter request/response size limits

[`examples/adapters.vinted.json`](examples/adapters.vinted.json) uses most of them for a Vinted web session.

import real credentials through a protected onboarding flow or stdin. do not put them in shell history, committed files, or logs. `connect` also reads browser cookie exports locally: Netscape `cookies.txt`, Cookie-Editor / EditThisCookie JSON, or a `Cookie:` header. the format is detected, `--format` overrides it, and cookies outside the provider's origins are dropped:

```sh
./bin/galleton connect --dir ./state --provider vinted --cookies ./cookies.txt account
```

## security and limits

the daemon binds to literal loopback addresses and requires a local bearer token. it encrypts stored credentials with AES-256-GCM. the default key and data are stored together, so restrict the state directory to its owning OS user. the daemon token has administrator-level access to all profiles.

managed requests are buffered, limited by default to 1 MiB request bodies and 4 MiB responses (adapters can raise both to 64 MiB), and are not automatically retried. restarting with an unfinished rotation checkpoint pauses that session for review instead of replaying a potentially consumed token. the daemon does not provide multi-tenant access control, streaming, browser-equivalent cookie behavior, or protection from other local processes running as the same user.

see [SECURITY.md](SECURITY.md) for the full security model and limitations.

## tests

```sh
make test
make integration
python tests/service.py   # installs and removes the login service; for disposable machines
cargo test --manifest-path sdk/rust/Cargo.toml
```

## documentation

- [adapter reference](docs/ADAPTERS.md)
- [OpenAPI description](docs/openapi.json)
- [security model](SECURITY.md)
- [verification status](docs/VERIFICATION.md)

## license

see [LICENSE](LICENSE).
