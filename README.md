# BadTower

An invitation-gated opaque mailbox and blind-room relay on Cloudflare
Workers: one Worker in front of SQLite-backed Durable Objects (`Mailbox`
and `BlindRoom`), one permanent mailbox per mailbox id. Undelivered
packets never expire — a stored packet leaves only on the recipient's
settle or on revocation.

The protocol-neutral core (`@badtower/station-core`,
`packages/station-core`) serves a native Reserve → Submit → Claim → Settle
HTTP contract and Pactium-backed `BlindRoomStore` on its own; the
Cordinary compatibility plugin (`@badtower/plugin-cordinary`,
`packages/plugin-cordinary`) implements both the `cordinary.mailbox.v1`
and `cordinary.room.v1` WebSocket listeners; `apps/station` composes them
into the deployable Worker, and `badtower` exposes the operator CLI and
unified library re-exports.

## Properties

- **Opaque**: the Worker routes 32-byte delivery handles to mailboxes; it
  never sees plaintext, identities, sessions or sizes beyond packet bytes.
- **Invitation-gated**: a mailbox exists after the first valid `btm1`
  admission credential binds. Credentials are minted offline by the
  `badtower` operator CLI (`scripts/station.mjs`); the only operator
  mailbox mutation endpoint is `POST /v1/revoke`, which verifies a
  fixed-size offline-HMAC body.
- **Idle cost**: hibernatable WebSockets — client pings never wake the
  object, so an idle connection costs zero requests and zero object time.

## Packages & Operator CLI

| Package | Scope |
| --- | --- |
| `badtower` | Operator CLI (`badtower <command>`) and unified library re-exports (`badtower`, `badtower/station-core`, `badtower/node-sqlite`, `badtower/plugin-cordinary`) |
| `@badtower/station-core` | Protocol-neutral mailbox & blind-room core (`"."` for Workers/Node, `"./node-sqlite"` for Node `node:sqlite`) |
| `@badtower/plugin-cordinary` | Cordinary `cordinary.mailbox.v1` and `cordinary.room.v1` WebSocket compatibility listeners |

Install the operator CLI globally or run it directly with `npx`:

```sh
npm install -g badtower
badtower init --dir <private-dir>

# or without global installation:
npx badtower init --dir <private-dir>
```

## Deploy to Cloudflare

```sh
npx badtower init --dir <private-dir>
npx badtower cloudflare-deploy --dir <private-dir> [--domain <name>]
```

Or from a local checkout:

```sh
npm ci
npm run station -- init --dir <private-dir>
npm run station -- cloudflare-deploy --dir <private-dir> [--domain <name>]
```

`init` creates the 32-byte station key, the metrics-only key and
`.dev.vars` in your private directory; `cloudflare-deploy` uploads
them as the `BADTOWER_STATION_KEY` and `BADTOWER_METRICS_KEY` secrets
and deploys the Worker in one step.

Or deploy with the button:

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/Sublica/BadTower)

The button flow requires both `BADTOWER_STATION_KEY` and
`BADTOWER_METRICS_KEY` secrets (each a 32-byte base64url string —
`badtower init` generates both).

Or run it self-hosted in the container: see `docs/OPERATIONS.md`.

## Wire (summary)

Native: `https://<station>/v1/native/{reserve,submit,claim,settle}` with
`Authorization: Bearer btm1.<…>` and fixed binary bodies. The native
contract is version `1.0`; `GET /v1/native/version` returns
`major(u16) ‖ minor(u16) ‖ revision(u16) ‖ reserved(u16)`. Cordinary:
`wss://<station>/v1/mailbox` with `Sec-WebSocket-Protocol:
cordinary.mailbox.v1`; frames are deterministic-CBOR closed maps:
CHALLENGE/HELLO/READY, SEND/RESULT, DELIVER/ACK, DRAINED. Full contracts
in `docs/API.md`; contract change rules in `docs/NATIVE-CONTRACT.md`;
semantics in `ARCHITECTURE.md`.

## Operations

`badtower <command>` (or `npx badtower <command>`, or `npm run station -- <command>` from source):
`init`, `check-config`, `invite`, `metrics-key`, `revocation-mint`, `revoke`,
`native`, `room`, `tls`, `cloudflare-deploy`, `docker-deploy`, `health`, `metrics`.
Private material stays in an operator directory you pass with `--dir`;
nothing private is tracked. See `docs/OPERATIONS.md`.

## Development

```sh
npm ci
npm run check   # version + build + typecheck + script lint + generated types + vitest + wrangler dry-run
```

`npm run interop` runs the two-endpoint Cordinary (`cordinary.mailbox.v1`)
scenario against a local Station; it needs the published `cordinary-client 0.3.0` binary and
`openssl`. CI runs the same script.

## Documentation

Start with `docs/PRODUCT.md`, `docs/CONTEXT.md` and `docs/STATUS.md`.
The wire contract is `docs/API.md`; its version and change rules are
`docs/NATIVE-CONTRACT.md`. Cost and abuse/capacity documentation are in
`docs/`.

License: AGPL-3.0-or-later. See `SECURITY.md` for disclosure.
