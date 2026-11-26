import { DurableObject } from "cloudflare:workers";

/**
 * Signaling-only Cloudflare Worker + SQLite-backed Durable Object using the
 * WebSocket Hibernation API (0 idle compute cost, works on Workers Free Plan).
 *
 * Security & Privacy:
 * - Never reads or logs client IP headers (CF-Connecting-IP / X-Forwarded-For).
 * - Authenticates every socket via HMAC-SHA256 challenge-response keyed by
 *   `env.P2P_GROUP_SECRET` (set via `wrangler secret put P2P_GROUP_SECRET`).
 * - Ignores binary frames (no video relay), keeping traffic tiny (bytes/call)
 *   while peers stream at up to 32 Mbps / 120 fps over Direct E2EE UDP.
 */
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith("/yfp2p")) {
      return new Response("Not Found", { status: 404 });
    }
    if ((request.headers.get("Upgrade") || "").toLowerCase() !== "websocket") {
      return new Response("Expected WebSocket upgrade", { status: 426 });
    }
    if (!env.P2P_GROUP_SECRET) {
      return new Response("Missing P2P_GROUP_SECRET", { status: 500 });
    }

    // Optional `?room=<room_id>` shards each room into its own Durable Object;
    // falls back to "global" for full compatibility with existing clients.
    const shard = url.searchParams.get("room") || "global";
    const id = env.ROOMS.idFromName(shard);
    return env.ROOMS.get(id).fetch(request);
  },
};

const VALID_ROLES = new Set(["call", "screen_share", "screen_watch"]);
const VALID_KINDS = new Set(["screen", "camera"]);

export class SignalingRoom extends DurableObject {
  async fetch() {
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);

    const nonceBytes = new Uint8Array(16);
    crypto.getRandomValues(nonceBytes);
    const nonce = bytesToHex(nonceBytes);

    this.ctx.acceptWebSocket(server);
    server.serializeAttachment({
      authed: false,
      nonce,
      conn_id: crypto.randomUUID(),
      room_id: null,
      user_id: null,
      role: null,
      pubkey: null,
      streaming: false,
      filming: false,
      watching_streamer: null,
    });

    sendJson(server, { type: "challenge", nonce });
    return new Response(null, { status: 101, webSocket: client });
  }

  async webSocketMessage(ws, message) {
    // Signaling-only worker: drop any binary relay frames so video traffic can
    // never consume free-tier request quota.
    if (typeof message !== "string") {
      return;
    }

    let msg;
    try {
      msg = JSON.parse(message);
    } catch {
      return;
    }
    if (!msg || typeof msg.type !== "string") {
      return;
    }

    const state = ws.deserializeAttachment();
    if (!state) {
      safeClose(ws, 4002, "missing state");
      return;
    }

    if (!state.authed) {
      if (msg.type !== "auth") {
        sendJson(ws, { type: "auth_error", reason: "expected auth message" });
        safeClose(ws, 4001, "expected auth");
        return;
      }

      const { room_id, user_id, role, pubkey, auth_tag } = msg;
      if (
        typeof room_id !== "string" ||
        !room_id ||
        typeof user_id !== "string" ||
        !user_id ||
        !VALID_ROLES.has(role) ||
        typeof pubkey !== "string" ||
        !pubkey ||
        typeof auth_tag !== "string"
      ) {
        sendJson(ws, { type: "auth_error", reason: "malformed auth payload" });
        safeClose(ws, 4001, "malformed auth");
        return;
      }

      const expected = await computeAuthTag(
        this.env.P2P_GROUP_SECRET,
        state.nonce,
        room_id,
        user_id,
        role,
        pubkey,
      );
      if (!constantTimeEqual(expected, auth_tag.toLowerCase())) {
        sendJson(ws, {
          type: "auth_error",
          reason: "invalid authentication tag",
        });
        safeClose(ws, 4001, "unauthorized");
        return;
      }

      // Close any previous socket for the exact same (room_id, user_id, role).
      for (const other of this.ctx.getWebSockets()) {
        if (other === ws) continue;
        const otherState = other.deserializeAttachment();
        if (
          otherState?.authed &&
          otherState.room_id === room_id &&
          otherState.user_id === user_id &&
          otherState.role === role
        ) {
          otherState.replaced = true;
          other.serializeAttachment(otherState);
          safeClose(other, 4000, "replaced");
        }
      }

      state.authed = true;
      state.room_id = room_id;
      state.user_id = user_id;
      state.role = role;
      state.pubkey = pubkey;
      state.streaming = role === "screen_share";
      state.filming = false;
      state.watching_streamer = null;
      ws.serializeAttachment(state);

      const { peers, viewers } = this.#roomSnapshot(room_id);
      sendJson(ws, { type: "auth_ok", peers, viewers });

      if (role === "call" || role === "screen_share") {
        const peer = this.#peerEntry(room_id, user_id);
        if (peer) {
          this.#broadcastExcept(room_id, ws, { type: "peer_state", ...peer });
        }
      }
      return;
    }

    switch (msg.type) {
      case "update_state": {
        if (typeof msg.streaming === "boolean") {
          state.streaming = msg.streaming;
        }
        if (typeof msg.filming === "boolean") {
          state.filming = msg.filming;
        }
        ws.serializeAttachment(state);

        const peer = this.#peerEntry(state.room_id, state.user_id);
        if (peer) {
          this.#broadcastExcept(state.room_id, ws, {
            type: "peer_state",
            ...peer,
          });
        }
        break;
      }

      case "watch_request": {
        if (typeof msg.to_user !== "string" || !VALID_KINDS.has(msg.kind)) {
          return;
        }
        const targetRole = msg.kind === "screen" ? "screen_share" : "call";
        if (msg.kind === "screen" && state.role === "screen_watch") {
          state.watching_streamer = msg.to_user;
          ws.serializeAttachment(state);
          this.#broadcastViewers(state.room_id, msg.to_user);
        }
        // Forward the exact raw JSON string to preserve full 64-bit u64
        // `session_id` values (JS JSON.parse rounds integers > 2^53 - 1).
        this.#sendRawTo(state.room_id, msg.to_user, targetRole, message);
        break;
      }

      case "watch_accept":
      case "watch_reject": {
        if (typeof msg.to_user !== "string" || !VALID_KINDS.has(msg.kind)) {
          return;
        }
        const targetRole = msg.kind === "screen" ? "screen_watch" : "call";
        this.#sendRawTo(state.room_id, msg.to_user, targetRole, message);
        break;
      }

      case "stop_watch": {
        if (typeof msg.to_user !== "string" || !VALID_KINDS.has(msg.kind)) {
          return;
        }
        const targetRole = msg.kind === "screen" ? "screen_share" : "call";
        if (
          msg.kind === "screen" &&
          state.role === "screen_watch" &&
          state.watching_streamer
        ) {
          const prev = state.watching_streamer;
          state.watching_streamer = null;
          ws.serializeAttachment(state);
          this.#broadcastViewers(state.room_id, prev);
        }
        this.#sendRawTo(state.room_id, msg.to_user, targetRole, message);
        break;
      }

      default:
        break;
    }
  }

  webSocketClose(ws) {
    this.#handleDisconnect(ws);
  }

  webSocketError(ws) {
    this.#handleDisconnect(ws);
  }

  #handleDisconnect(ws) {
    const state = ws.deserializeAttachment();
    if (!state?.authed || state.replaced) {
      return;
    }
    state.replaced = true;
    ws.serializeAttachment(state);

    const { room_id, user_id, role, watching_streamer } = state;

    // Only emit peer_left if no newer socket took over the same slot.
    let stillHasSlot = false;
    for (const other of this.ctx.getWebSockets()) {
      if (other === ws) continue;
      const s = other.deserializeAttachment();
      if (
        s?.authed &&
        !s.replaced &&
        s.room_id === room_id &&
        s.user_id === user_id &&
        s.role === role
      ) {
        stillHasSlot = true;
        break;
      }
    }

    if (!stillHasSlot) {
      this.#broadcastExcept(room_id, ws, {
        type: "peer_left",
        user_id,
        role,
      });
    }

    if (watching_streamer) {
      this.#broadcastViewers(room_id, watching_streamer, ws);
    }
  }

  #roomSockets(roomId, excludeWs = null) {
    const out = [];
    for (const sock of this.ctx.getWebSockets()) {
      if (sock === excludeWs) continue;
      const s = sock.deserializeAttachment();
      if (s?.authed && !s.replaced && s.room_id === roomId) {
        out.push({ sock, state: s });
      }
    }
    return out;
  }

  #peerEntry(roomId, userId, excludeWs = null) {
    let pubkey = null;
    let hasCall = false;
    let hasShare = false;
    let streaming = false;
    let filming = false;

    for (const { state } of this.#roomSockets(roomId, excludeWs)) {
      if (state.user_id !== userId) continue;
      pubkey = state.pubkey;
      if (state.role === "call") {
        hasCall = true;
        if (state.filming) filming = true;
      } else if (state.role === "screen_share") {
        hasShare = true;
        if (state.streaming) streaming = true;
      }
    }

    if (!hasCall && !hasShare) {
      return null;
    }
    return {
      user_id: userId,
      pubkey: pubkey || "",
      streaming: hasShare && streaming,
      filming: hasCall && filming,
    };
  }

  #roomSnapshot(roomId) {
    const userIds = new Set();
    const viewersByStreamer = new Map();

    for (const { state } of this.#roomSockets(roomId)) {
      if (state.role === "call" || state.role === "screen_share") {
        userIds.add(state.user_id);
      }
      if (state.role === "screen_watch" && state.watching_streamer) {
        let set = viewersByStreamer.get(state.watching_streamer);
        if (!set) {
          set = new Set();
          viewersByStreamer.set(state.watching_streamer, set);
        }
        set.add(state.user_id);
      }
    }

    const peers = [];
    for (const uid of userIds) {
      const peer = this.#peerEntry(roomId, uid);
      if (peer) peers.push(peer);
    }

    const viewers = {};
    for (const [streamer, set] of viewersByStreamer.entries()) {
      viewers[streamer] = Array.from(set).sort();
    }

    return { peers, viewers };
  }

  #broadcastExcept(roomId, excludeWs, payload) {
    const text = JSON.stringify(payload);
    for (const { sock } of this.#roomSockets(roomId, excludeWs)) {
      try {
        sock.send(text);
      } catch {
        // Ignore broken sockets; webSocketClose/Error will clean them up.
      }
    }
  }

  #broadcastViewers(roomId, streamerUserId, excludeWs = null) {
    const set = new Set();
    for (const { state } of this.#roomSockets(roomId, excludeWs)) {
      if (
        state.role === "screen_watch" &&
        state.watching_streamer === streamerUserId
      ) {
        set.add(state.user_id);
      }
    }
    const text = JSON.stringify({
      type: "viewers",
      streamer_user_id: streamerUserId,
      viewers: Array.from(set).sort(),
    });
    for (const { sock } of this.#roomSockets(roomId, excludeWs)) {
      try {
        sock.send(text);
      } catch {
        // Ignore broken sockets.
      }
    }
  }

  #sendRawTo(roomId, targetUserId, targetRole, text) {
    for (const { sock, state } of this.#roomSockets(roomId)) {
      if (state.user_id === targetUserId && state.role === targetRole) {
        try {
          sock.send(text);
        } catch {
          // Ignore broken sockets.
        }
      }
    }
  }
}

function sendJson(ws, payload) {
  try {
    ws.send(JSON.stringify(payload));
  } catch {
    // Ignore send errors on closing sockets.
  }
}

function safeClose(ws, code, reason) {
  try {
    ws.close(code, reason);
  } catch {
    // Ignore already closed sockets.
  }
}

function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

async function computeAuthTag(secret, challenge, roomId, userId, role, pubkey) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const input =
    "yapfast-p2p-auth-v1:" +
    [challenge, roomId, userId, role, pubkey].join("\x1f") +
    "\x1f";
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(input));
  return bytesToHex(new Uint8Array(sig));
}

function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}
