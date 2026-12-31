/**
 * The `cordinary.room.v1` hibernatable WebSocket listener: drives the
 * protocol-neutral `BlindRoomStore` in `station-core` with deterministic-CBOR
 * frames (`ROOM_HELLO/ROOM_READY`, `ROOM_APPEND/ROOM_RESULT/ROOM_EVENT`,
 * `ROOM_SYNC_REQ/ROOM_SYNC_DONE`, `ROOM_SNAPSHOT_COMMIT/ROOM_SNAPSHOT`,
 * `ROOM_ACK`).
 *
 * All durable per-socket state lives in the WebSocket attachment so the
 * Durable Object hibernates cleanly at zero idle compute cost.
 */
import type { BlindRoomFailureClass, BlindRoomStore } from "@badtower/station-core";
import { toHex } from "@badtower/station-core";
import { CborError } from "./transport/cbor.js";
import {
  createHibernatableWebSocketPair,
  createWebSocketUpgradeResponse,
  type HibernatableDurableObjectStateLike,
  type HibernatableWebSocketLike,
} from "./transport/ws.js";
import {
  ROOM_FAILURE_CLASS,
  ROOM_OUTCOME,
  decodeRoomClientFrame,
  encodeRoomStationFrame,
  type RoomClientFrame,
  type RoomStationFrame,
} from "./room-frames.js";

export const ROOM_SUBPROTOCOL = "cordinary.room.v1";
export const CORDINARY_ROOM_TOKEN_DOMAIN = new TextEncoder().encode(
  "CORDINARY-V1/EPOCH/BLIND-TOKEN\0",
);

const MAX_OUTSTANDING_OPS = 16;
const CLOSE_MALFORMED = 1002;
const CLOSE_POLICY = 1008;
const CLOSE_MESSAGE_TOO_BIG = 1009;
const CLOSE_REVOKED = 4001;
const MAX_WS_MESSAGE_BYTES = 1_048_576;

function decodeRoomAttachment(raw: unknown): RoomAttachment {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("corrupt room websocket attachment");
  }
  const state: unknown = Reflect.get(raw, "state");
  const roomIdHex: unknown = Reflect.get(raw, "roomIdHex");
  if (typeof roomIdHex !== "string" || roomIdHex.length === 0) {
    throw new Error("corrupt room websocket attachment roomIdHex");
  }
  if (state === "awaiting-hello") {
    const caller = Reflect.get(raw, "callerMailboxIdHex");
    if (caller === undefined) return { state, roomIdHex };
    if (typeof caller !== "string" || !/^[0-9a-f]{32}$/u.test(caller)) {
      throw new Error("corrupt room websocket caller");
    }
    return { state, roomIdHex, callerMailboxIdHex: caller };
  }
  if (state === "ready") {
    const lastAckSeq: unknown = Reflect.get(raw, "lastAckSeq");
    const readOnly: unknown = Reflect.get(raw, "readOnly");
    if (typeof lastAckSeq !== "number" || !Number.isSafeInteger(lastAckSeq) || lastAckSeq < 0) {
      throw new Error("corrupt room websocket attachment lastAckSeq");
    }
    if (readOnly !== undefined && typeof readOnly !== "boolean") {
      throw new Error("corrupt room websocket attachment readOnly");
    }
    return {
      state: "ready",
      roomIdHex,
      lastAckSeq,
      ...(readOnly !== undefined ? { readOnly } : {}),
    };
  }
  throw new Error("unknown room websocket attachment state");
}

type RoomAttachment =
  | { state: "awaiting-hello"; roomIdHex: string; callerMailboxIdHex?: string }
  | { state: "ready"; roomIdHex: string; lastAckSeq: number; readOnly?: boolean };

export interface CordinaryRoomDeps {
  readonly ctx: HibernatableDurableObjectStateLike;
  readonly store: BlindRoomStore;
  roomId(): Uint8Array;
}

export function isRoomUpgrade(request: Request): boolean {
  if (request.headers.get("Upgrade") !== "websocket") return false;
  const protocols = request.headers.get("Sec-WebSocket-Protocol") ?? "";
  return protocols.split(",").map((part) => part.trim()).includes(ROOM_SUBPROTOCOL);
}

function mapFailureClass(failure: BlindRoomFailureClass): number {
  switch (failure) {
    case "invalid-request":
      return ROOM_FAILURE_CLASS.invalidRequest;
    case "invalid-blind-token":
      return ROOM_FAILURE_CLASS.invalidBlindToken;
    case "epoch-mismatch":
      return ROOM_FAILURE_CLASS.epochMismatch;
    case "fork-or-parent-conflict":
      return ROOM_FAILURE_CLASS.forkOrParentConflict;
    case "invalid-proof":
      return ROOM_FAILURE_CLASS.invalidProof;
    case "payload-too-large":
      return ROOM_FAILURE_CLASS.payloadTooLarge;
    case "internal-unavailable":
      return ROOM_FAILURE_CLASS.internalUnavailable;
  }
}

export class CordinaryRoom {
  private pendingOps = 0;

  constructor(private readonly deps: CordinaryRoomDeps) {}

  private attachment(ws: HibernatableWebSocketLike): RoomAttachment {
    return decodeRoomAttachment(ws.deserializeAttachment());
  }

  private tryAttachment(ws: HibernatableWebSocketLike): RoomAttachment | null {
    try {
      return this.attachment(ws);
    } catch {
      this.close(ws, CLOSE_POLICY);
      return null;
    }
  }

  private send(ws: HibernatableWebSocketLike, frame: RoomStationFrame): void {
    try {
      ws.send(encodeRoomStationFrame(frame));
    } catch {
      this.close(ws, 1011);
    }
  }

  private close(ws: HibernatableWebSocketLike, code: number): void {
    try {
      ws.close(code, "");
    } catch {
      // Already closed.
    }
  }

  private broadcast(frame: RoomStationFrame, exclude?: HibernatableWebSocketLike): void {
    const encoded = encodeRoomStationFrame(frame);
    for (const ws of this.deps.ctx.getWebSockets()) {
      if (ws === exclude) continue;
      const att = this.tryAttachment(ws);
      if (att === null || att.state !== "ready") continue;
      try {
        ws.send(encoded);
      } catch {
        this.close(ws, 1011);
      }
    }
  }

  accept(callerMailboxIdHex?: string): Response {
    const [client, server] = createHibernatableWebSocketPair();
    this.deps.ctx.acceptWebSocket(server, [ROOM_SUBPROTOCOL]);
    server.serializeAttachment({
      state: "awaiting-hello",
      ...(callerMailboxIdHex !== undefined ? { callerMailboxIdHex } : {}),
      roomIdHex: toHex(this.deps.roomId()),
    } satisfies RoomAttachment);
    return createWebSocketUpgradeResponse(client, ROOM_SUBPROTOCOL);
  }

  revoked(): void {
    for (const ws of this.deps.ctx.getWebSockets()) {
      this.close(ws, CLOSE_REVOKED);
    }
  }

  async onMessage(ws: HibernatableWebSocketLike, message: string | ArrayBuffer): Promise<void> {
    if (typeof message === "string") {
      this.close(ws, CLOSE_MALFORMED);
      return;
    }
    if (message.byteLength > MAX_WS_MESSAGE_BYTES) {
      this.close(ws, CLOSE_MESSAGE_TOO_BIG);
      return;
    }
    let frame: RoomClientFrame;
    try {
      frame = decodeRoomClientFrame(new Uint8Array(message));
    } catch (error) {
      this.close(ws, error instanceof CborError ? CLOSE_MALFORMED : CLOSE_POLICY);
      return;
    }
    try {
      const att = this.attachment(ws);
      if (att.state === "awaiting-hello") {
        await this.onAwaitingHello(ws, att, frame);
      } else {
        await this.onReady(ws, att, frame);
      }
    } catch {
      this.close(ws, CLOSE_POLICY);
    }
  }

  private async onAwaitingHello(
    ws: HibernatableWebSocketLike,
    att: RoomAttachment & { state: "awaiting-hello" },
    frame: RoomClientFrame,
  ): Promise<void> {
    if (frame.kind !== "room_hello") {
      this.close(ws, CLOSE_POLICY);
      return;
    }
    if (toHex(frame.roomId) !== att.roomIdHex) {
      this.close(ws, CLOSE_POLICY);
      return;
    }
    const admitted = await this.deps.store.admitHello({
      roomId: frame.roomId,
      ...(att.callerMailboxIdHex !== undefined ? { callerMailboxIdHex: att.callerMailboxIdHex } : {}),
      epoch: frame.epoch,
      stateRoot: frame.stateRoot,
      blindToken: frame.blindToken,
    });
    if (!admitted.ok) {
      this.close(ws, admitted.reason === "room revoked" ? CLOSE_REVOKED : CLOSE_POLICY);
      return;
    }
    ws.serializeAttachment({
      state: "ready",
      roomIdHex: att.roomIdHex,
      lastAckSeq: 0,
      ...(admitted.readOnly === true ? { readOnly: true } : {}),
    } satisfies RoomAttachment);
    this.send(ws, {
      kind: "room_ready",
      roomId: frame.roomId,
      ...(att.callerMailboxIdHex !== undefined ? { callerMailboxIdHex: att.callerMailboxIdHex } : {}),
      epoch: admitted.epoch,
      headHashes: admitted.headHashes,
      stateRoot: admitted.stateRoot,
    });
  }

  private async onReady(
    ws: HibernatableWebSocketLike,
    att: RoomAttachment & { state: "ready" },
    frame: RoomClientFrame,
  ): Promise<void> {
    if (frame.kind === "room_ack") {
      if (frame.deliverySequence > att.lastAckSeq) {
        ws.serializeAttachment({
          ...att,
          lastAckSeq: frame.deliverySequence,
        } satisfies RoomAttachment);
      }
      return;
    }

    const active = this.pendingOps++;
    if (active >= MAX_OUTSTANDING_OPS) {
      this.pendingOps -= 1;
      this.close(ws, CLOSE_POLICY);
      return;
    }
    try {
      switch (frame.kind) {
        case "room_append": {
          if (att.readOnly === true) {
            this.send(ws, {
              kind: "room_result",
              requestId: frame.requestId,
              outcome: ROOM_OUTCOME.rejected,
              failureClass: ROOM_FAILURE_CLASS.epochMismatch,
            });
            return;
          }
          const outcome = await this.deps.store.appendBinaryEvent({
            epoch: frame.epoch,
            blindToken: frame.blindToken,
            parentHashes: frame.parentHashes,
            payloadCid: frame.payloadCid,
            encryptedEvent: frame.encryptedEvent,
            ...(frame.pactiumEnvelopeJson !== undefined
              ? { pactiumEnvelopeJson: frame.pactiumEnvelopeJson }
              : {}),
          });
          if (!outcome.ok) {
            this.send(ws, {
              kind: "room_result",
              requestId: frame.requestId,
              outcome:
                outcome.failure === "internal-unavailable"
                  ? ROOM_OUTCOME.transient
                  : ROOM_OUTCOME.rejected,
              failureClass: mapFailureClass(outcome.failure),
            });
            return;
          }
          this.send(ws, {
            kind: "room_result",
            requestId: frame.requestId,
            outcome: ROOM_OUTCOME.accepted,
            eventHash: outcome.event.eventHash,
            stateRoot: outcome.stateRoot,
            deliverySequence: outcome.event.deliverySequence,
          });
          this.broadcast(
            {
              kind: "room_event",
              deliverySequence: outcome.event.deliverySequence,
              eventHash: outcome.event.eventHash,
              epoch: outcome.event.epoch,
              parentHashes: [...outcome.event.parentHashes],
              payloadCid: outcome.event.payloadCid,
              encryptedEvent: outcome.event.encryptedEvent,
              stateRoot: outcome.event.stateRoot,
              ...(outcome.event.pactiumEnvelopeJson !== undefined
                ? { pactiumEnvelopeJson: outcome.event.pactiumEnvelopeJson }
                : {}),
            },
            ws,
          );
          return;
        }
        case "room_sync_req": {
          const synced = await this.deps.store.syncBinary({
            knownHeads: frame.knownHeads,
            fromEpoch: frame.fromEpoch,
            limit: frame.limit,
          });
          if (synced.snapshot !== null) {
            this.send(ws, {
              kind: "room_snapshot",
              epoch: synced.snapshot.epoch,
              prevStateRoot: synced.snapshot.prevStateRoot,
              deltaMerkleRoot: synced.snapshot.deltaMerkleRoot,
              nextStateRoot: synced.snapshot.nextStateRoot,
              snapshotCid: synced.snapshot.snapshotCid,
              encryptedSnapshot: synced.snapshot.encryptedSnapshot,
              pactiumProofJson: synced.snapshot.pactiumProofJson,
            });
          }
          for (const ev of synced.events) {
            this.send(ws, {
              kind: "room_event",
              deliverySequence: ev.deliverySequence,
              eventHash: ev.eventHash,
              epoch: ev.epoch,
              parentHashes: [...ev.parentHashes],
              payloadCid: ev.payloadCid,
              encryptedEvent: ev.encryptedEvent,
              stateRoot: ev.stateRoot,
              ...(ev.pactiumEnvelopeJson !== undefined
                ? { pactiumEnvelopeJson: ev.pactiumEnvelopeJson }
                : {}),
            });
          }
          this.send(ws, {
            kind: "room_sync_done",
            requestId: frame.requestId,
            headHashes: synced.headHashes,
            stateRoot: synced.stateRoot,
            hasMore: synced.hasMore,
          });
          return;
        }
        case "room_snapshot_commit": {
          if (att.readOnly === true) {
            this.send(ws, {
              kind: "room_result",
              requestId: frame.requestId,
              outcome: ROOM_OUTCOME.rejected,
              failureClass: ROOM_FAILURE_CLASS.epochMismatch,
            });
            return;
          }
          const outcome = await this.deps.store.commitBinarySnapshot({
            epoch: frame.epoch,
            blindToken: frame.blindToken,
            prevStateRoot: frame.prevStateRoot,
            deltaMerkleRoot: frame.deltaMerkleRoot,
            nextStateRoot: frame.nextStateRoot,
            snapshotCid: frame.snapshotCid,
            encryptedSnapshot: frame.encryptedSnapshot,
            pactiumProofJson: frame.pactiumProofJson,
          });
          if (!outcome.ok) {
            this.send(ws, {
              kind: "room_result",
              requestId: frame.requestId,
              outcome:
                outcome.failure === "internal-unavailable"
                  ? ROOM_OUTCOME.transient
                  : ROOM_OUTCOME.rejected,
              failureClass: mapFailureClass(outcome.failure),
            });
            return;
          }
          this.send(ws, {
            kind: "room_result",
            requestId: frame.requestId,
            outcome: ROOM_OUTCOME.accepted,
            eventHash: outcome.snapshot.snapshotCid,
            stateRoot: outcome.stateRoot,
          });
          this.broadcast(
            {
              kind: "room_snapshot",
              epoch: outcome.snapshot.epoch,
              prevStateRoot: outcome.snapshot.prevStateRoot,
              deltaMerkleRoot: outcome.snapshot.deltaMerkleRoot,
              nextStateRoot: outcome.snapshot.nextStateRoot,
              snapshotCid: outcome.snapshot.snapshotCid,
              encryptedSnapshot: outcome.snapshot.encryptedSnapshot,
              pactiumProofJson: outcome.snapshot.pactiumProofJson,
            },
            ws,
          );
          return;
        }
        default:
          this.close(ws, CLOSE_POLICY);
      }
    } finally {
      this.pendingOps -= 1;
    }
  }
}
