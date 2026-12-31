# @badtower/plugin-cordinary

Cordinary compatibility WebSocket listeners (`cordinary.mailbox.v1` and `cordinary.room.v1`) for [BadTower](https://github.com/Sublica/BadTower):

- Deterministic-CBOR closed integer-map frame codecs (`CborReader`, `CborWriter`, `encodeClientFrame`, `decodeClientFrame`, `encodeStationFrame`, `decodeStationFrame`, `encodeRoomClientFrame`, `decodeRoomClientFrame`, `encodeRoomStationFrame`, `decodeRoomStationFrame`).
- `CordinaryMailbox` — hibernatable `cordinary.mailbox.v1` WebSocket session with Ed25519 challenge-response binding and coalesced batch submission/settlement over `@badtower/station-core`.
- `CordinaryRoom` — hibernatable `cordinary.room.v1` WebSocket session driving `BlindRoomStore` over `@badtower/station-core`.

## Install

```sh
npm install @badtower/plugin-cordinary @badtower/station-core
```

## License

AGPL-3.0-or-later. See [`LICENSE`](./LICENSE).
