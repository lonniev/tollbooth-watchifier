import { DurableObject } from "cloudflare:workers";
import { createApnsClient } from "./apns";
import { createHub, handleRequest, parseRelayList, publishToRelay, relayFetchUrl, type Hub, type HubKv } from "./hub";
import { SERVICE, WATCH_BUNDLE_ID, type Env, type NostrEvent } from "./types";

const apns = createApnsClient();

/** Safety-net cadence. Outbound sockets die on eviction; this alarm brings them back. */
export const RELAY_ALARM_MS = 5 * 60 * 1000;

const RECONNECT_BASE_MS = 1_000;
const RECONNECT_MAX_MS = 60_000;

/** 1s, 2s, 4s, … capped at 60s. `attempt` 0 is the first retry. */
export function relayReconnectDelayMs(attempt: number): number {
  const steps = Math.min(Math.max(0, Math.floor(attempt)), 6);
  return Math.min(RECONNECT_MAX_MS, RECONNECT_BASE_MS * 2 ** steps);
}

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
  private readonly retryAttempt = new Map<string, number>();
  private readonly retryTimers = new Map<string, ReturnType<typeof setTimeout>>();
  private readonly connecting = new Set<string>();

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
    // Do not move an alarm that is already set. A fetch must not shorten the
    // safety net, and an idle hub (no registrations) must not gain one.
    this.ctx.waitUntil(this.ensureAlarm());
    return response;
  }

  async alarm(): Promise<void> {
    try {
      await this.hub.prune();
      await this.syncRelays();
    } finally {
      if (await this.hub.subscriptionFilter()) {
        await this.ctx.storage.setAlarm(Date.now() + RELAY_ALARM_MS);
      }
    }
  }

  /**
   * Arm the safety net once. Outbound relay sockets are not restored after
   * eviction unless something wakes the object; the alarm is that wake, so
   * it stays scheduled for as long as a registration exists.
   */
  private async ensureAlarm(): Promise<void> {
    if (await this.ctx.storage.getAlarm() !== null) return;
    if (!(await this.hub.subscriptionFilter())) return;
    await this.ctx.storage.setAlarm(Date.now() + RELAY_ALARM_MS);
  }

  /** REQ only `{ kinds:[1059], "#p":[registered], "#t":["dpyc-approval"] }`. */
  private async syncRelays(): Promise<void> {
    const filter = await this.hub.subscriptionFilter();
    const relays = await this.hub.relayUrls(parseRelayList(this.env.NOSTR_RELAYS));
    if (!filter) {
      this.dropAll();
      return;
    }
    const filterKey = JSON.stringify(filter);
    for (const url of relays) {
      const open = this.sockets.get(url);
      if (open?.ws.readyState === WebSocket.OPEN && open.filterKey === filterKey) {
        // Still up at the safety-net tick: the next drop can retry promptly.
        this.retryAttempt.delete(url);
        continue;
      }
      if (open?.ws.readyState === WebSocket.OPEN) {
        this.retryAttempt.delete(url);
        open.ws.send(JSON.stringify(["CLOSE", "watchifier"]));
        open.ws.send(JSON.stringify(["REQ", "watchifier", filter]));
        open.filterKey = filterKey;
        continue;
      }
      this.drop(url);
      await this.openRelay(url, filter, filterKey);
    }
    for (const url of this.trackedUrls()) if (!relays.includes(url)) this.drop(url);
  }

  private async openRelay(url: string, filter: unknown, filterKey: string): Promise<void> {
    if (this.connecting.has(url)) return;
    this.connecting.add(url);
    try {
      const response = await fetch(relayFetchUrl(url), { headers: { Upgrade: "websocket" } });
      const ws = response.webSocket;
      if (!ws) {
        this.scheduleReconnect(url);
        return;
      }
      ws.accept();
      ws.addEventListener("message", (message) => {
        this.ctx.waitUntil(this.onRelayMessage(message.data));
      });
      ws.addEventListener("close", () => this.onSocketDown(url, ws, false));
      ws.addEventListener("error", () => this.onSocketDown(url, ws, true));
      ws.send(JSON.stringify(["REQ", "watchifier", filter]));
      this.sockets.set(url, { ws, filterKey });
      this.cancelTimer(url);
    } catch (error) {
      const detail = error instanceof Error ? `${error.name}: ${error.message}` : String(error);
      console.error(JSON.stringify({ msg: "relay-connect-failed", relay: url, error: detail }));
      this.scheduleReconnect(url);
    } finally {
      this.connecting.delete(url);
    }
  }

  private onSocketDown(url: string, ws: WebSocket, closeIt: boolean): void {
    if (this.sockets.get(url)?.ws !== ws) return;
    this.sockets.delete(url);
    if (closeIt) {
      try { ws.close(); } catch { /* already closed */ }
    }
    this.scheduleReconnect(url);
  }

  /** Prompt retry while this isolate is alive. Eviction loses the timer; the alarm covers that. */
  private scheduleReconnect(url: string): void {
    if (this.retryTimers.has(url)) return;
    const attempt = this.retryAttempt.get(url) ?? 0;
    const delay = relayReconnectDelayMs(attempt);
    this.retryAttempt.set(url, attempt + 1);
    const timer = setTimeout(() => {
      if (this.retryTimers.get(url) !== timer) return;
      this.retryTimers.delete(url);
      this.ctx.waitUntil(this.reconnect(url));
    }, delay);
    this.retryTimers.set(url, timer);
  }

  private async reconnect(url: string): Promise<void> {
    const filter = await this.hub.subscriptionFilter();
    if (!filter) {
      this.resetBackoff(url);
      return;
    }
    const relays = await this.hub.relayUrls(parseRelayList(this.env.NOSTR_RELAYS));
    if (!relays.includes(url)) {
      this.drop(url);
      return;
    }
    const filterKey = JSON.stringify(filter);
    const open = this.sockets.get(url);
    if (open?.ws.readyState === WebSocket.OPEN && open.filterKey === filterKey) return;
    if (open) this.detach(url);
    await this.openRelay(url, filter, filterKey);
  }

  private async onRelayMessage(data: unknown): Promise<void> {
    let message: unknown;
    try { message = JSON.parse(String(data)); } catch { return; }
    if (!Array.isArray(message) || message[0] !== "EVENT" || typeof message[2] !== "object" || !message[2]) return;
    await this.hub.ingest(message[2] as NostrEvent);
  }

  private trackedUrls(): string[] {
    return [...new Set([...this.sockets.keys(), ...this.retryTimers.keys(), ...this.retryAttempt.keys()])];
  }

  private dropAll(): void {
    for (const url of this.trackedUrls()) this.drop(url);
  }

  private drop(url: string): void {
    this.resetBackoff(url);
    this.detach(url);
  }

  private detach(url: string): void {
    const open = this.sockets.get(url);
    this.sockets.delete(url);
    try { open?.ws.close(); } catch { /* already closed */ }
  }

  private cancelTimer(url: string): void {
    const timer = this.retryTimers.get(url);
    if (timer === undefined) return;
    clearTimeout(timer);
    this.retryTimers.delete(url);
  }

  private resetBackoff(url: string): void {
    this.cancelTimer(url);
    this.retryAttempt.delete(url);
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
