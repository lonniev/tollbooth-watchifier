import { DurableObject } from "cloudflare:workers";
import { createApnsClient } from "./apns";
import { createHub, handleRequest, parseRelayList, publishToRelay, relayFetchUrl, type Hub, type HubKv } from "./hub";
import { SERVICE, WATCH_BUNDLE_ID, type Env, type NostrEvent } from "./types";

const apns = createApnsClient();

function storageKv(storage: DurableObjectStorage): HubKv {
  return {
    get: (key) => storage.get(key),
    put: (key, value) => storage.put(key, value),
    delete: async (key) => {
      await storage.delete(key);
    },
    list: (prefix) => storage.list({ prefix }),
  };
}

export class WatchifierHub extends DurableObject<Env> {
  private readonly hub: Hub;
  private readonly sockets = new Map<string, { ws: WebSocket; filterKey: string }>();

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.hub = createHub(storageKv(ctx.storage), {
      bundleId: env.APNS_DEFAULT_BUNDLE_ID || WATCH_BUNDLE_ID,
      sendPush: (target) => apns.send({
        keyP8: env.APNS_KEY_P8,
        keyId: env.APNS_KEY_ID,
        teamId: env.APNS_TEAM_ID,
      }, target),
      relay: (url, frame) => publishToRelay(url, frame),
    });
  }

  async fetch(request: Request): Promise<Response> {
    const response = await handleRequest(request, this.hub);
    if (new URL(request.url).pathname === "/register") this.ctx.waitUntil(this.syncRelays());
    this.ctx.waitUntil(this.ctx.storage.setAlarm(Date.now() + 60_000));
    return response;
  }

  async alarm(): Promise<void> {
    try {
      await this.hub.prune();
      await this.syncRelays();
    } finally {
      await this.ctx.storage.setAlarm(Date.now() + 60_000);
    }
  }

  /** REQ only `{ kinds:[1059], "#p":[registered], "#t":["dpyc-approval"] }`. */
  private async syncRelays(): Promise<void> {
    const filter = await this.hub.subscriptionFilter();
    const relays = await this.hub.relayUrls(parseRelayList(this.env.NOSTR_RELAYS));
    if (!filter) {
      for (const url of this.sockets.keys()) this.drop(url);
      return;
    }
    const filterKey = JSON.stringify(filter);
    for (const url of relays) {
      const open = this.sockets.get(url);
      if (open?.ws.readyState === WebSocket.OPEN && open.filterKey === filterKey) continue;
      if (open?.ws.readyState === WebSocket.OPEN) {
        open.ws.send(JSON.stringify(["CLOSE", "watchifier"]));
        open.ws.send(JSON.stringify(["REQ", "watchifier", filter]));
        open.filterKey = filterKey;
        continue;
      }
      this.drop(url);
      await this.openRelay(url, filter, filterKey);
    }
    for (const url of this.sockets.keys()) if (!relays.includes(url)) this.drop(url);
  }

  private async openRelay(url: string, filter: unknown, filterKey: string): Promise<void> {
    try {
      const response = await fetch(relayFetchUrl(url), { headers: { Upgrade: "websocket" } });
      const ws = response.webSocket;
      if (!ws) return;
      ws.accept();
      ws.addEventListener("message", (message) => {
        this.ctx.waitUntil(this.onRelayMessage(message.data));
      });
      ws.addEventListener("close", () => {
        if (this.sockets.get(url)?.ws === ws) this.sockets.delete(url);
      });
      ws.send(JSON.stringify(["REQ", "watchifier", filter]));
      this.sockets.set(url, { ws, filterKey });
    } catch (error) {
      const detail = error instanceof Error ? `${error.name}: ${error.message}` : String(error);
      console.error(JSON.stringify({ msg: "relay-connect-failed", relay: url, error: detail }));
    }
  }

  private async onRelayMessage(data: unknown): Promise<void> {
    let message: unknown;
    try { message = JSON.parse(String(data)); } catch { return; }
    if (!Array.isArray(message) || message[0] !== "EVENT" || typeof message[2] !== "object" || !message[2]) return;
    await this.hub.ingest(message[2] as NostrEvent);
  }

  private drop(url: string): void {
    const open = this.sockets.get(url);
    this.sockets.delete(url);
    try { open?.ws.close(); } catch { /* already closed */ }
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (request.method === "GET" && new URL(request.url).pathname === "/health") {
      return Response.json({ ok: true, service: SERVICE });
    }
    const id = env.WATCHIFIER_HUB.idFromName("hub");
    return env.WATCHIFIER_HUB.get(id).fetch(request);
  },
} satisfies ExportedHandler<Env>;
