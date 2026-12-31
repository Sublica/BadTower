# @badtower/station-core

Protocol-neutral mailbox and blind-room station core for [BadTower](https://github.com/Sublica/BadTower):

- `StationCredentials` — constant-time `btm1` admission credential, `btr1` revocation, and operator/metrics bearer verification.
- `MailboxStore` & `handleNativeRequest` — SQLite-backed permanent mailbox storage and the native `1.0` HTTP contract (`reserve`, `submit`, `claim`, `settle`, `capacity`, `version`).
- `BlindRoomStore` — verifiable Pactium-backed blind-room Hash-DAG and snapshot commitment store with zero decryption authority.
- `@badtower/station-core/node-sqlite` — Node.js `node:sqlite` (`DatabaseSync`) storage adapter for self-hosted and container deployments while keeping the main `@badtower/station-core` entrypoint free of `node:*` imports for Cloudflare Workers (`workerd`).

## Install

```sh
npm install @badtower/station-core
```

## License

AGPL-3.0-or-later. See [`LICENSE`](./LICENSE).
