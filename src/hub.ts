import { verifyEventSignature, verifyNip98 } from "./nip98";
import {
  APPROVAL_TAG,
  DEFAULT_RELAYS,
  GIFT_WRAP_KIND,
  IOS_BUNDLE_ID,
  PENDING_TTL_MS,
  SEEN_MAX_MS,
  SERVICE,
  WATCH_BUNDLE_ID,
  type ApnsEnvironment,
  type DevicePlatform,
  type DeviceRecord,
  type NostrEvent,
  type PendingRecord,
  type PushTarget,
} from "./types";

const TOKEN_RE = /^[0-9a-f]{64,200}$/;
const BUNDLE_RE = /^[A-Za-z0-9][A-Za-z0-9.-]{2,200}$/;
const MAX_DEVICES = 8;

export interface HubKv {
  get<T>(key: string): Promise<T | undefined>;
  put(key: string, value: unknown): Promise<void>;
  delete(key: string): Promise<void>;
  list<T>(prefix: string): Promise<Map<string, T>>;
}

export class MemoryKv implements HubKv {
  private readonly rows = new Map<string, unknown>();
  async get<T>(key: string): Promise<T | undefined> { return this.rows.get(key) as T | undefined; }
  async put(key: string, value: unknown): Promise<void> { this.rows.set(key, value); }
  async delete(key: string): Promise<void> { this.rows.delete(key); }
  async list<T>(prefix: string): Promise<Map<string, T>> {
    const out = new Map<string, T>();
    for (const [key, value] of this.rows) if (key.startsWith(prefix)) out.set(key, value as T);
    return out;
  }
}

export interface HubDeps {
  now?: () => number;
  bundleId?: string;
  sendPush: (target: PushTarget) => Promise<void>;
  relay: (url: string, frame: unknown[]) => Promise<unknown>;
}

export interface IngestResult {
  pushed: string[];
  ignored?: "shape" | "signature" | "filter" | "unregistered" | "duplicate" | "expired";
}

function fail(error: string, status: number): Error & { status: number } {
  return Object.assign(new Error(error), { status });
}

function isFail(error: unknown): error is Error & { status: number } {
  return error instanceof Error && typeof (error as { status?: unknown }).status === "number";
}

/** Rejects non-wss URLs, localhost, loopback, and private IP literals (SSRF). */
export function relayUrlError(raw: unknown): string | null {
  if (typeof raw !== "string" || !raw) return "invalid relay url";
  let url: URL;
  try { url = new URL(raw); } catch { return "invalid relay url"; }
  if (url.protocol !== "wss:") return "relay must be wss";
  if (url.username || url.password) return "relay credentials rejected";
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (!host || host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local")) return "relay host rejected";
  if (isBlockedIp(host)) return "relay host rejected";
  return null;
}

export function normalizeWss(raw: string): string {
  const url = new URL(raw);
  url.hash = "";
  url.search = "";
  url.username = "";
  url.password = "";
  const href = url.href;
  return url.pathname === "/" && href.endsWith("/") ? href.slice(0, -1) : href;
}

/**
 * Workers `fetch()` rejects `ws:` and `wss:` (`fetch_refuses_unknown_protocols`).
 * The handshake is still `Upgrade: websocket`; only the scheme passed to `fetch()` changes.
 * Callers keep the original `wss://` string for logs, maps, and relay identity.
 */
export function relayFetchUrl(relayUrl: string): string {
  const match = /^(wss?):/i.exec(relayUrl);
  if (!match) return relayUrl;
  const httpScheme = match[1].toLowerCase() === "wss" ? "https:" : "http:";
  return httpScheme + relayUrl.slice(match[0].length);
}

function isBlockedIp(host: string): boolean {
  // IPv4-mapped literals are a common loopback bypass (`::ffff:127.0.0.1`).
  if (host.includes("::ffff:")) return true;
  const ipv4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (ipv4) {
    const n = ipv4.slice(1).map(Number);
    if (n.some((part) => part > 255)) return true;
    const [a, b] = n;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }
  if (!host.includes(":")) return false;
  if (host === "::" || host === "::1") return true;
  const head = host.split(":")[0] ?? "";
  if (head.startsWith("fc") || head.startsWith("fd")) return true;
  // fe80::/10 link-local (fe80:: through febf::).
  if (/^[0-9a-f]{1,4}$/.test(head)) {
    const value = Number.parseInt(head, 16);
    if (value >= 0xfe80 && value <= 0xfebf) return true;
  }
  return false;
}

export function parseRelayList(raw: string | undefined): string[] {
  const source = raw?.trim() ? raw : DEFAULT_RELAYS.join(",");
  return source.split(",").map((part) => part.trim()).filter(Boolean);
}

export function buildApprovalFilter(pubkeys: string[]): { kinds: number[]; "#p": string[]; "#t": string[] } | null {
  if (pubkeys.length === 0) return null;
  return { kinds: [GIFT_WRAP_KIND], "#p": [...new Set(pubkeys)].sort(), "#t": [APPROVAL_TAG] };
}

/** First NIP-40 `expiration` tag, as unix seconds. Anything else is ignored. */
function expirationUnix(tags: string[][]): number | null {
  const raw = tags.find((entry) => entry[0] === "expiration")?.[1];
  if (typeof raw !== "string" || !/^[0-9]{1,12}$/.test(raw)) return null;
  return Number(raw);
}

/**
 * Absolute expiry for a `seen:` row. The relay holds the gift wrap until its
 * NIP-40 expiration (often about an hour), which outlives the pending queue.
 * Retention never exceeds a day.
 */
function seenUntil(nowMs: number, expirationSec: number | null): number {
  const pendingUntil = nowMs + PENDING_TTL_MS;
  const taggedUntil = expirationSec === null ? pendingUntil : expirationSec * 1000;
  return Math.min(Math.max(pendingUntil, taggedUntil), nowMs + SEEN_MAX_MS);
}

/** Legacy rows are the receipt time. New rows are `{ until }` in epoch ms. */
function seenActive(seen: unknown, nowMs: number): boolean {
  if (typeof seen === "number") return nowMs - seen <= PENDING_TTL_MS;
  if (!seen || typeof seen !== "object") return false;
  const until = (seen as { until?: unknown }).until;
  return typeof until === "number" && nowMs <= until;
}

function deviceToken(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const token = value.toLowerCase();
  return TOKEN_RE.test(token) && token.length % 2 === 0 ? token : null;
}

/** Missing `platform` is a Watch token stored before iOS registration existed. */
export function devicePlatform(record: DeviceRecord): DevicePlatform {
  return record.platform === "ios" || record.platform === "ipados" ? record.platform : "watchos";
}

export function isBackgroundWakeDevice(record: DeviceRecord): boolean {
  const platform = devicePlatform(record);
  return platform === "ios" || platform === "ipados";
}

function parsePlatform(value: unknown): DevicePlatform {
  if (value === undefined || value === null || value === "") return "watchos";
  if (value === "watchos" || value === "ios" || value === "ipados") return value;
  throw fail("invalid platform", 400);
}

/** `development` is the name Pricing Studio uses for the APNs sandbox. */
function parseEnvironment(value: unknown): ApnsEnvironment {
  if (value === undefined || value === null || value === "") return "production";
  if (value === "production") return "production";
  if (value === "sandbox" || value === "development") return "sandbox";
  throw fail("invalid environment", 400);
}

function giftWrapRecipients(event: NostrEvent): string[] {
  if (!event || event.kind !== GIFT_WRAP_KIND || !Array.isArray(event.tags)) return [];
  return [...new Set(
    event.tags
      .filter((entry) => entry[0] === "p" && /^[0-9a-f]{64}$/i.test(entry[1] ?? ""))
      .map((entry) => entry[1].toLowerCase()),
  )];
}

function objectBody(body: unknown): Record<string, unknown> | null {
  if (!body || typeof body !== "object" || Array.isArray(body)) return null;
  return body as Record<string, unknown>;
}

/**
 * Reads `camel` or `snake`. CamelCase is used when both are present.
 * Unequal values are rejected. `foldCase` treats hex strings as equal
 * aside from case, which is how device tokens and event ids are stored.
 */
function aliased(body: unknown, camel: string, snake: string, conflict: string, foldCase = false): unknown {
  const row = objectBody(body);
  if (!row) return undefined;
  const hasCamel = Object.hasOwn(row, camel);
  const hasSnake = Object.hasOwn(row, snake);
  if (hasCamel && hasSnake && !aliasAgrees(row[camel], row[snake], foldCase)) throw fail(conflict, 400);
  if (hasCamel) return row[camel];
  if (hasSnake) return row[snake];
  return undefined;
}

function aliasAgrees(a: unknown, b: unknown, foldCase: boolean): boolean {
  if (foldCase && typeof a === "string" && typeof b === "string") return a.toLowerCase() === b.toLowerCase();
  return Object.is(a, b);
}

export function createHub(kv: HubKv, deps: HubDeps) {
  const now = () => deps.now?.() ?? Date.now();
  const defaultBundle = deps.bundleId || WATCH_BUNDLE_ID;
  const regKey = (pubkey: string, token: string) => `reg:${pubkey}:${token}`;
  const pendingKey = (pubkey: string, eventId: string) => `pending:${pubkey}:${eventId}`;

  async function devices(pubkey: string): Promise<DeviceRecord[]> {
    return [...(await kv.list<DeviceRecord>(`reg:${pubkey}:`)).values()];
  }

  async function loadPubkeys(): Promise<string[]> {
    const pubkeys = new Set<string>();
    for (const key of await kv.list("reg:")) {
      const pubkey = key[0].split(":")[1];
      if (pubkey) pubkeys.add(pubkey);
    }
    return [...pubkeys].sort();
  }

  async function prune(): Promise<void> {
    const cutoff = now();
    for (const [key, row] of await kv.list<PendingRecord>("pending:")) {
      if (cutoff - row.receivedAt > PENDING_TTL_MS) await kv.delete(key);
    }
    for (const [key, seen] of await kv.list("seen:")) {
      if (!seenActive(seen, cutoff)) await kv.delete(key);
    }
  }

  /**
   * After a relay `OK`, wake Pricing Studio on iPhone and iPad when the
   * published kind-1059 `#p` names a patron who registered an iOS/iPadOS
   * token. Watch consent wraps are self-DMs (`#p` is the patron). Failures
   * stay in the log; the caller still returns the publish receipt.
   */
  async function wakeIosOnPublish(event: NostrEvent): Promise<void> {
    const recipients = giftWrapRecipients(event);
    if (recipients.length === 0) return;
    const registered = new Set(await loadPubkeys());
    const targets = recipients.filter((recipient) => registered.has(recipient));
    if (targets.length === 0) return;
    let pushes = 0;
    for (const recipient of targets) {
      for (const device of await devices(recipient)) {
        if (!isBackgroundWakeDevice(device)) continue;
        try {
          await deps.sendPush({
            kind: "background",
            deviceToken: device.deviceToken,
            environment: device.environment,
            bundleId: device.bundleId,
          });
          pushes += 1;
        } catch (error) {
          console.error(JSON.stringify({ msg: "apns-failed", status: error instanceof Error ? error.message : "error" }));
        }
      }
    }
    if (pushes > 0) {
      console.log(JSON.stringify({
        msg: "consent-wake",
        eventId: event.id.toLowerCase().slice(0, 8),
        recipients: targets.length,
        pushes,
      }));
    }
  }

  return {
    async register(pubkey: string, body: unknown): Promise<void> {
      const input = objectBody(body);
      const token = deviceToken(aliased(body, "deviceToken", "device_token", "conflicting device token", true));
      if (!token) throw fail("invalid device token", 400);
      const environment = parseEnvironment(input?.environment);
      const platform = parsePlatform(input?.platform);
      const bundleFallback = platform === "watchos" ? defaultBundle : IOS_BUNDLE_ID;
      const namedBundle = aliased(body, "bundleId", "bundle_id", "conflicting bundle id");
      const topic = input && Object.hasOwn(input, "topic") ? input.topic : undefined;
      if (namedBundle !== undefined && topic !== undefined && namedBundle !== topic) {
        throw fail("conflicting bundle id", 400);
      }
      const bundleId = namedBundle ?? topic ?? bundleFallback;
      if (typeof bundleId !== "string" || !BUNDLE_RE.test(bundleId)) throw fail("invalid bundle id", 400);
      const relays: string[] = [];
      if (input?.relays !== undefined) {
        if (!Array.isArray(input.relays)) throw fail("invalid relays", 400);
        for (const relay of input.relays) {
          const error = relayUrlError(relay);
          if (error) throw fail(error, 400);
          relays.push(normalizeWss(relay as string));
        }
      }
      const existing = await devices(pubkey);
      if (existing.length >= MAX_DEVICES && !existing.some((device) => device.deviceToken === token)) {
        throw fail("too many devices", 400);
      }
      const record: DeviceRecord = {
        deviceToken: token,
        environment,
        bundleId,
        relays: [...new Set(relays)],
        updatedAt: now(),
        platform,
      };
      await kv.put(regKey(pubkey, token), record);
      console.log(JSON.stringify({
        msg: "register-served",
        pubkey_prefix: pubkey.slice(0, 8),
        token_suffix: token.slice(-8),
      }));
    },

    /** Omit `deviceToken` to drop every token and the pending cache (full opt-out). */
    async unregister(pubkey: string, deviceTokenValue?: string): Promise<void> {
      if (deviceTokenValue === undefined) {
        for (const key of await kv.list(`reg:${pubkey}:`)) await kv.delete(key[0]);
        for (const key of await kv.list(`pending:${pubkey}:`)) await kv.delete(key[0]);
        return;
      }
      const token = deviceToken(deviceTokenValue);
      if (!token) throw fail("invalid device token", 400);
      await kv.delete(regKey(pubkey, token));
    },

    async pending(pubkey: string): Promise<NostrEvent[]> {
      await prune();
      const rows = [...(await kv.list<PendingRecord>(`pending:${pubkey}:`)).values()];
      return rows.sort((a, b) => b.receivedAt - a.receivedAt).map((row) => row.event);
    },

    async publish(pubkey: string, body: unknown): Promise<{ eventId: string; relay: string }> {
      const input = objectBody(body);
      const error = relayUrlError(input?.relay);
      if (error) throw fail(error, 400);
      const event = input?.event as NostrEvent | undefined;
      if (!event || !verifyEventSignature(event)) throw fail("invalid event", 400);
      // A 64-char hex id names one pending wrap. WatchifierClient sends a
      // boolean instead (`resolve_event_id: true`) and has no id to name.
      const resolveRaw = aliased(body, "resolveEventId", "resolve_event_id", "conflicting resolveEventId", true);
      let resolveId: string | undefined;
      if (resolveRaw !== undefined && resolveRaw !== "" && resolveRaw !== true && resolveRaw !== false) {
        if (typeof resolveRaw !== "string" || !/^[0-9a-f]{64}$/i.test(resolveRaw)) {
          throw fail("invalid resolveEventId", 400);
        }
        resolveId = resolveRaw.toLowerCase();
      }
      const relay = normalizeWss(input?.relay as string);
      let reply: unknown;
      try {
        reply = await deps.relay(relay, ["EVENT", event]);
      } catch {
        throw fail("relay unreachable", 502);
      }
      const accepted = Array.isArray(reply) && reply[0] === "OK" && reply[1] === event.id && reply[2] === true;
      if (!accepted) throw fail("relay rejected event", 502);
      if (resolveId) await kv.delete(pendingKey(pubkey, resolveId));
      // Best-effort. A failed APNs call must not change the publish receipt:
      // the relay already accepted the wrap, and Pricing Studio can still
      // drain on the next foreground open or BGAppRefresh.
      await wakeIosOnPublish(event);
      return { eventId: event.id, relay };
    },

    async ingest(event: NostrEvent): Promise<IngestResult> {
      if (!event || event.kind !== GIFT_WRAP_KIND || !Array.isArray(event.tags)) return { pushed: [], ignored: "shape" };
      if (!verifyEventSignature(event)) return { pushed: [], ignored: "signature" };
      const approved = event.tags.some((entry) => entry[0] === "t" && entry[1] === APPROVAL_TAG);
      const recipients = giftWrapRecipients(event);
      if (!approved || recipients.length === 0) return { pushed: [], ignored: "filter" };

      const id = event.id.toLowerCase();
      const stamp = now();
      const expiration = expirationUnix(event.tags);
      if (expiration !== null && expiration <= Math.floor(stamp / 1000)) {
        return { pushed: [], ignored: "expired" };
      }
      if (seenActive(await kv.get(`seen:${id}`), stamp)) return { pushed: [], ignored: "duplicate" };
      const registered = new Set<string>();
      for (const key of await kv.list("reg:")) {
        const pubkey = key[0].split(":")[1];
        if (pubkey) registered.add(pubkey);
      }
      const targets = recipients.filter((pubkey) => registered.has(pubkey));
      if (targets.length === 0) return { pushed: [], ignored: "unregistered" };

      // Pending returns this object. Its `id` is lowercase hex so it matches
      // `dpyc.eventId` on the wake (`GET /pending` → `events[].id`).
      const stored: NostrEvent = event.id === id ? event : { ...event, id };
      const pushed: string[] = [];
      for (const pubkey of targets) {
        await kv.put(pendingKey(pubkey, id), { event: stored, receivedAt: stamp } satisfies PendingRecord);
      }
      await kv.put(`seen:${id}`, { until: seenUntil(stamp, expiration) });
      for (const pubkey of targets) {
        for (const device of await devices(pubkey)) {
          // iOS/iPadOS tokens are silent background wakes after `POST /publish`.
          // An approval-request alert belongs on the Watch.
          if (isBackgroundWakeDevice(device)) continue;
          try {
            // `recipient` is this iteration's registered pubkey (lowercase hex,
            // the NIP-98 id the Watch registers under — not an npub). A token
            // registered for several recipients gets one push per match.
            await deps.sendPush({
              kind: "alert",
              deviceToken: device.deviceToken,
              environment: device.environment,
              bundleId: device.bundleId,
              eventId: id,
              recipient: pubkey,
            });
            pushed.push(device.deviceToken);
          } catch (error) {
            console.error(JSON.stringify({ msg: "apns-failed", status: error instanceof Error ? error.message : "error" }));
          }
        }
      }
      console.log(JSON.stringify({ msg: "approval-wake", eventId: id, recipients: targets.length, pushes: pushed.length }));
      return { pushed };
    },

    async registeredPubkeys(): Promise<string[]> {
      return loadPubkeys();
    },

    async relayUrls(defaults: string[]): Promise<string[]> {
      const urls = new Set<string>();
      for (const relay of defaults) if (!relayUrlError(relay)) urls.add(normalizeWss(relay));
      for (const record of (await kv.list<DeviceRecord>("reg:")).values()) {
        for (const relay of record.relays) urls.add(relay);
      }
      return [...urls].sort();
    },

    async subscriptionFilter() {
      return buildApprovalFilter(await loadPubkeys());
    },

    prune,
  };
}

export type Hub = ReturnType<typeof createHub>;

export async function handleRequest(request: Request, hub: Hub): Promise<Response> {
  const url = new URL(request.url);
  if (request.method === "GET" && url.pathname === "/health") {
    return Response.json({ ok: true, service: SERVICE });
  }
  try {
    const auth = await verifyNip98(request);
    if (!auth.ok) {
      // Prefix only. The Authorization header, signature, and full pubkey stay out of the log.
      console.error(JSON.stringify({
        event: "nip98-auth-failed",
        method: request.method,
        path: url.pathname,
        reason: auth.error,
        pubkey_prefix: auth.pubkeyPrefix,
      }));
      return Response.json({ error: auth.error }, { status: 401 });
    }
    const { pubkey } = auth;

    if (url.pathname === "/register" && request.method === "POST") {
      await hub.register(pubkey, await readJson(request));
      return Response.json({ ok: true });
    }
    if (url.pathname === "/register" && request.method === "DELETE") {
      // Query `deviceToken` is the original opt-out of one device. The Watch
      // client sends `{ device_token }` in the body instead. Neither means
      // drop every token and the pending cache.
      let token: string | undefined;
      if (url.searchParams.has("deviceToken")) {
        token = url.searchParams.get("deviceToken") ?? "";
      } else {
        const text = await request.text();
        if (text) {
          const parsed: unknown = JSON.parse(text);
          if (!objectBody(parsed)) throw fail("invalid json", 400);
          const picked = aliased(parsed, "deviceToken", "device_token", "conflicting device token", true);
          if (picked !== undefined) token = typeof picked === "string" ? picked : "";
        }
      }
      await hub.unregister(pubkey, token);
      return Response.json({ ok: true });
    }
    if (url.pathname === "/pending" && request.method === "GET") {
      const events = await hub.pending(pubkey);
      console.log(JSON.stringify({
        msg: "pending-served",
        pubkey_prefix: pubkey.slice(0, 8),
        count: events.length,
        id_prefixes: events.map((event) => event.id.slice(0, 8)),
      }));
      return Response.json({ events });
    }
    if (url.pathname === "/publish" && request.method === "POST") {
      const published = await hub.publish(pubkey, await readJson(request));
      return Response.json({ ok: true, event_id: published.eventId, relay: published.relay });
    }
    return Response.json({ error: "not found" }, { status: 404 });
  } catch (error) {
    if (isFail(error)) return Response.json({ error: error.message }, { status: error.status });
    if (error instanceof SyntaxError) return Response.json({ error: "invalid json" }, { status: 400 });
    console.error(JSON.stringify({ msg: "request-failed" }));
    return Response.json({ error: "internal error" }, { status: 500 });
  }
}

async function readJson(request: Request): Promise<unknown> {
  const text = await request.text();
  if (!text) throw fail("invalid json", 400);
  return JSON.parse(text);
}

/** One-shot `["EVENT", event]` publish. Resolves with the relay's `OK` frame. */
export function publishToRelay(url: string, frame: unknown[], fetchImpl: typeof fetch = fetch): Promise<unknown> {
  const eventId = (frame[1] as NostrEvent | undefined)?.id;
  return fetchImpl(relayFetchUrl(url), { headers: { Upgrade: "websocket" } }).then((response) => {
    const ws = response.webSocket;
    if (!ws) throw new Error("relay upgrade failed");
    ws.accept();
    return new Promise((resolve, reject) => {
      let settled = false;
      const finish = (fn: () => void) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        fn();
      };
      const timer = setTimeout(() => finish(() => { try { ws.close(); } catch { /* closed */ } reject(new Error("relay timeout")); }), 10_000);
      ws.addEventListener("message", (message) => {
        try {
          const parsed = JSON.parse(String(message.data));
          if (Array.isArray(parsed) && parsed[0] === "OK" && parsed[1] === eventId) {
            finish(() => { try { ws.close(); } catch { /* closed */ } resolve(parsed); });
          }
        } catch { /* notice or non-json */ }
      });
      ws.addEventListener("error", () => finish(() => reject(new Error("relay error"))));
      ws.addEventListener("close", () => finish(() => reject(new Error("relay closed"))));
      ws.send(JSON.stringify(frame));
    });
  });
}
