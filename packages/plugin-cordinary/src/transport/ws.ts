/**
 * Structural Cloudflare Durable Object Hibernatable WebSocket types so
 * `@badtower/plugin-cordinary` compiles and ships self-contained `.d.ts`
 * declarations usable in both Cloudflare Workers and Node.js hosts.
 */
export interface HibernatableWebSocketLike {
  send(message: ArrayBuffer | ArrayBufferView | string): void;
  close(code?: number, reason?: string): void;
  serializeAttachment(attachment: unknown): void;
  deserializeAttachment(): unknown;
}

export interface HibernatableDurableObjectStateLike {
  acceptWebSocket(ws: HibernatableWebSocketLike, tags?: string[]): void;
  getWebSockets(tag?: string): HibernatableWebSocketLike[];
}

interface WebSocketPairConstructor {
  new (): { 0: HibernatableWebSocketLike; 1: HibernatableWebSocketLike };
}

function isWebSocketPairConstructor(value: unknown): value is WebSocketPairConstructor {
  return typeof value === "function";
}

export function createHibernatableWebSocketPair(): readonly [
  HibernatableWebSocketLike,
  HibernatableWebSocketLike,
] {
  const ctor: unknown = Reflect.get(globalThis, "WebSocketPair");
  if (!isWebSocketPairConstructor(ctor)) {
    throw new Error("WebSocketPair runtime global is unavailable outside Workers");
  }
  const pair = new ctor();
  return [pair[0], pair[1]];
}

export function createWebSocketUpgradeResponse(
  client: HibernatableWebSocketLike,
  subprotocol: string,
): Response {
  const init: ResponseInit = {
    status: 101,
    headers: { "Sec-WebSocket-Protocol": subprotocol },
  };
  Reflect.set(init, "webSocket", client);
  return new Response(null, init);
}
