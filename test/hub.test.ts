import { describe, expect, it, vi } from "vitest";
import { APNS_WAKE, approvalWakePayload, createApnsClient } from "../src/apns";
import {
  MemoryKv,
  buildApprovalFilter,
  createHub,
  handleRequest,
  publishToRelay,
  relayUrlError,
  type Hub,
} from "../src/hub";
import { bytesToHex, signNostrEvent } from "../src/nip98";
import { IOS_BUNDLE_ID, NIP98_KIND, PENDING_TTL_MS, WATCH_BUNDLE_ID, type NostrEvent, type PushTarget } from "../src/types";
import { TOKEN_A, TOKEN_B, TOKEN_C, TOKEN_D, authed, giftWrap, keypair } from "./support";

const BASE = "https://watch.example";

function setup() {
  const kv = new MemoryKv();
  const pushes: PushTarget[] = [];
  const relays: { url: string; frame: unknown[] }[] = [];
  let clock = 1_700_000_000_000;
  const relay = vi.fn(async (url: string, frame: unknown[]) => {
    relays.push({ url, frame });
    return ["OK", (frame[1] as NostrEvent).id, true, ""];
  });
  const hub = createHub(kv, {
    now: () => clock,
    sendPush: async (target) => { pushes.push(target); },
    relay,
  });
  return {
    kv, hub, pushes, relays, relay,
    setClock: (value: number) => { clock = value; },
    advance: (ms: number) => { clock += ms; },
  };
}

async function register(hub: Hub, sk: Uint8Array, body: unknown, path = "/register") {
  const url = `${BASE}${path}`;
  return handleRequest(authed(url, "POST", sk, body), hub);
}

describe("registration", () => {
  it("stores a hex token and drops it again", async () => {
    const { hub } = setup();
    const patron = keypair();
    const created = await register(hub, patron.sk, {
      deviceToken: TOKEN_A.toUpperCase(),
      environment: "sandbox",
      relays: ["wss://relay.example/path"],
    });
    expect(created.status).toBe(200);
    expect(await hub.registeredPubkeys()).toEqual([patron.pk]);
    expect(await hub.relayUrls(["wss://nos.lol"])).toContain("wss://relay.example/path");
    const removed = await handleRequest(
      authed(`${BASE}/register?deviceToken=${TOKEN_A}`, "DELETE", patron.sk),
      hub,
    );
    expect(removed.status).toBe(200);
    expect(await hub.registeredPubkeys()).toEqual([]);
  });

  it("rejects a bad token and a non-wss relay", async () => {
    const { hub, relay } = setup();
    const patron = keypair();
    expect((await register(hub, patron.sk, { deviceToken: "zzzz" })).status).toBe(400);
    expect((await register(hub, patron.sk, { deviceToken: TOKEN_A, relays: ["https://relay.example"] })).status).toBe(400);
    expect((await register(hub, patron.sk, { deviceToken: TOKEN_A, relays: ["wss://127.0.0.1/ws"] })).status).toBe(400);
    expect(relay).not.toHaveBeenCalled();
    expect(await hub.registeredPubkeys()).toEqual([]);
  });

  it("opt-out deletes every token and the pending cache for that patron only", async () => {
    const { hub, kv } = setup();
    const a = keypair();
    const b = keypair();
    await register(hub, a.sk, { deviceToken: TOKEN_A });
    await register(hub, a.sk, { deviceToken: TOKEN_C });
    await register(hub, b.sk, { deviceToken: TOKEN_B });
    await hub.ingest(giftWrap(a.pk, { content: "cipher-a" }));
    await hub.ingest(giftWrap(b.pk, { content: "cipher-b" }));

    const optOut = await handleRequest(authed(`${BASE}/register`, "DELETE", a.sk), hub);
    expect(optOut.status).toBe(200);
    expect(await kv.list(`reg:${a.pk}:`)).toEqual(new Map());
    expect(await kv.list(`pending:${a.pk}:`)).toEqual(new Map());
    expect([...(await kv.list(`reg:${b.pk}:`)).keys()]).toHaveLength(1);
    expect(await hub.pending(b.pk)).toHaveLength(1);

    const pushes: string[] = [];
    const again = createHub(kv, {
      sendPush: async (target) => { pushes.push(target.deviceToken); },
      relay: async () => ["OK", "x", true],
    });
    await again.ingest(giftWrap(a.pk));
    expect(pushes).toEqual([]);
  });
});

describe("patron isolation", () => {
  it("wakes only the #p patron and hides the wrap from everyone else", async () => {
    const { hub } = setup();
    const a = keypair();
    const b = keypair();
    await register(hub, a.sk, { deviceToken: TOKEN_A, environment: "production" });
    await register(hub, b.sk, { deviceToken: TOKEN_B, environment: "sandbox", bundleId: "com.example.other" });

    const wrap = giftWrap(a.pk, { content: `npub-secret-nonce-operator-${b.pk}` });
    const result = await hub.ingest(wrap);
    expect(result.pushed).toEqual([TOKEN_A]);

    const pendingA = await handleRequest(authed(`${BASE}/pending`, "GET", a.sk), hub);
    const pendingB = await handleRequest(authed(`${BASE}/pending`, "GET", b.sk), hub);
    expect(await pendingA.json()).toEqual({ events: [wrap] });
    expect(await pendingB.json()).toEqual({ events: [] });

    const stolen = await handleRequest(authed(`${BASE}/register?deviceToken=${TOKEN_A}`, "DELETE", b.sk), hub);
    expect(stolen.status).toBe(200);
    const second = await hub.ingest(giftWrap(a.pk, { idSalt: "still-a" }));
    expect(second.pushed).toEqual([TOKEN_A]);
  });

  it("does not wake a registered author who is not the #p recipient", async () => {
    const { hub, pushes } = setup();
    const author = keypair();
    const recipient = keypair();
    await register(hub, author.sk, { deviceToken: TOKEN_A });
    await register(hub, recipient.sk, { deviceToken: TOKEN_B });
    const wrap = signNostrEvent({
      kind: 1059,
      created_at: 1_700_000_000,
      tags: [["p", recipient.pk], ["t", "dpyc-approval"]],
      content: "opaque",
    }, author.sk);
    expect((await hub.ingest(wrap)).pushed).toEqual([TOKEN_B]);
    expect(pushes.map((push) => push.deviceToken)).toEqual([TOKEN_B]);
    expect(await hub.pending(author.pk)).toEqual([]);
  });
});

describe("approval filter", () => {
  it("subscribes only to kind 1059 approval wraps for registered pubkeys", async () => {
    const { hub, pushes } = setup();
    const a = keypair();
    const b = keypair();
    await register(hub, a.sk, { deviceToken: TOKEN_A, relays: ["wss://relay.example"] });
    await register(hub, b.sk, { deviceToken: TOKEN_B });
    expect(await hub.subscriptionFilter()).toEqual({
      kinds: [1059],
      "#p": [a.pk, b.pk].sort(),
      "#t": ["dpyc-approval"],
    });
    expect(buildApprovalFilter([])).toBeNull();

    const ordinary = giftWrap(a.pk, { tag: "dm" });
    const wrongKind = giftWrap(a.pk, { kind: 4, tag: "dpyc-approval" });
    const wrongCase = giftWrap(a.pk, { tag: "DPYC-approval" });
    expect((await hub.ingest(ordinary)).ignored).toBe("filter");
    expect((await hub.ingest(wrongKind)).ignored).toBe("shape");
    expect((await hub.ingest(wrongCase)).ignored).toBe("filter");
    expect(pushes).toEqual([]);

    const wrap = giftWrap(a.pk);
    expect((await hub.ingest(wrap)).pushed).toEqual([TOKEN_A]);
    expect((await hub.ingest(wrap)).ignored).toBe("duplicate");
    expect(pushes).toHaveLength(1);
  });

  it("drops pending wraps older than 15 minutes", async () => {
    const ctx = setup();
    const a = keypair();
    await register(ctx.hub, a.sk, { deviceToken: TOKEN_A });
    await ctx.hub.ingest(giftWrap(a.pk));
    ctx.advance(PENDING_TTL_MS);
    expect(await ctx.hub.pending(a.pk)).toHaveLength(1);
    ctx.advance(1);
    expect(await ctx.hub.pending(a.pk)).toEqual([]);
  });
});

describe("seen dedupe window", () => {
  const started = 1_700_000_000_000;

  it("pushes a wrap with no expiration again once the 15 minute seen stamp is pruned", async () => {
    const ctx = setup();
    const patron = keypair();
    await register(ctx.hub, patron.sk, { deviceToken: TOKEN_A });
    const wrap = giftWrap(patron.pk, { idSalt: "no-expiration" });
    expect((await ctx.hub.ingest(wrap)).pushed).toEqual([TOKEN_A]);

    ctx.advance(PENDING_TTL_MS);
    await ctx.hub.prune();
    expect((await ctx.hub.ingest(wrap)).ignored).toBe("duplicate");
    expect(ctx.pushes).toHaveLength(1);

    ctx.advance(1);
    await ctx.hub.prune();
    expect((await ctx.hub.ingest(wrap)).pushed).toEqual([TOKEN_A]);
    expect(ctx.pushes).toHaveLength(2);
    expect(await ctx.hub.pending(patron.pk)).toEqual([wrap]);
  });

  it("treats a numeric seen stamp as a duplicate until the pending window, then forgets it", async () => {
    const ctx = setup();
    const patron = keypair();
    await register(ctx.hub, patron.sk, { deviceToken: TOKEN_A });
    const wrap = giftWrap(patron.pk, { idSalt: "legacy-seen" });
    await ctx.kv.put(`seen:${wrap.id}`, started);

    expect((await ctx.hub.ingest(wrap)).ignored).toBe("duplicate");
    expect(ctx.pushes).toEqual([]);
    expect(await ctx.hub.pending(patron.pk)).toEqual([]);

    ctx.advance(PENDING_TTL_MS);
    await ctx.hub.prune();
    expect(await ctx.kv.get(`seen:${wrap.id}`)).toBe(started);
    expect((await ctx.hub.ingest(wrap)).ignored).toBe("duplicate");

    ctx.advance(1);
    await ctx.hub.prune();
    expect(await ctx.kv.get(`seen:${wrap.id}`)).toBeUndefined();
    expect((await ctx.hub.ingest(wrap)).pushed).toEqual([TOKEN_A]);
  });

  it("still queues a signed wrap that carries a future expiration tag", async () => {
    const ctx = setup();
    const patron = keypair();
    await register(ctx.hub, patron.sk, { deviceToken: TOKEN_A });
    const wrap = giftWrap(patron.pk, {
      idSalt: "future-expiration",
      expiration: Math.floor(started / 1000) + 60 * 60,
      content: "ciphertext-keep",
    });
    expect((await ctx.hub.ingest(wrap)).pushed).toEqual([TOKEN_A]);
    expect(await ctx.hub.pending(patron.pk)).toEqual([wrap]);
    expect((await ctx.hub.ingest(wrap)).ignored).toBe("duplicate");
    expect(ctx.pushes).toHaveLength(1);
  });

  it("ignores a malformed expiration tag and forgets the wrap with the pending window", async () => {
    const ctx = setup();
    const patron = keypair();
    await register(ctx.hub, patron.sk, { deviceToken: TOKEN_A });
    const wrap = giftWrap(patron.pk, { idSalt: "bad-expiration", expiration: "soon" });
    expect((await ctx.hub.ingest(wrap)).pushed).toEqual([TOKEN_A]);

    ctx.advance(PENDING_TTL_MS + 1);
    await ctx.hub.prune();
    expect((await ctx.hub.ingest(wrap)).pushed).toEqual([TOKEN_A]);
    expect(ctx.pushes).toHaveLength(2);
  });
});

describe("relay redelivery", () => {
  const started = 1_700_000_000_000;
  const dayMs = 24 * 60 * 60 * 1000;

  it("does not re-push or re-queue when a reconnect re-delivers a wrap still inside its expiration", async () => {
    const ctx = setup();
    const patron = keypair();
    await register(ctx.hub, patron.sk, { deviceToken: TOKEN_A });
    const expiration = Math.floor(started / 1000) + 60 * 60;
    const wrap = giftWrap(patron.pk, { idSalt: "reconnect", expiration, content: "relay-still-holds-this" });
    expect((await ctx.hub.ingest(wrap)).pushed).toEqual([TOKEN_A]);
    expect(await ctx.kv.get(`seen:${wrap.id}`)).toEqual({ until: expiration * 1000 });

    ctx.advance(PENDING_TTL_MS + 1);
    await ctx.hub.prune();
    expect(await ctx.hub.pending(patron.pk)).toEqual([]);

    const again = await ctx.hub.ingest(wrap);
    expect(again).toEqual({ pushed: [], ignored: "duplicate" });
    expect(ctx.pushes).toHaveLength(1);
    expect(await ctx.hub.pending(patron.pk)).toEqual([]);
    expect(await ctx.kv.get<{ receivedAt: number }>(`pending:${patron.pk}:${wrap.id}`)).toBeUndefined();
  });

  it("keeps seen through the pending window when the expiration tag is sooner", async () => {
    const ctx = setup();
    const patron = keypair();
    await register(ctx.hub, patron.sk, { deviceToken: TOKEN_A });
    const expiration = Math.floor(started / 1000) + 10 * 60;
    const wrap = giftWrap(patron.pk, { idSalt: "short-expiration", expiration });
    await ctx.hub.ingest(wrap);
    expect(await ctx.kv.get(`seen:${wrap.id}`)).toEqual({ until: started + PENDING_TTL_MS });

    ctx.advance(12 * 60 * 1000);
    await ctx.hub.prune();
    expect(await ctx.kv.get(`seen:${wrap.id}`)).toEqual({ until: started + PENDING_TTL_MS });
    expect((await ctx.hub.ingest(wrap)).ignored).toBe("expired");
    expect(ctx.pushes).toHaveLength(1);
    expect(await ctx.kv.get<{ receivedAt: number }>(`pending:${patron.pk}:${wrap.id}`)).toMatchObject({
      receivedAt: started,
    });
  });

  it("drops seen at 24 hours when the expiration tag is later", async () => {
    const ctx = setup();
    const patron = keypair();
    await register(ctx.hub, patron.sk, { deviceToken: TOKEN_A });
    const expiration = Math.floor(started / 1000) + 48 * 60 * 60;
    const wrap = giftWrap(patron.pk, { idSalt: "capped", expiration });
    await ctx.hub.ingest(wrap);
    expect(await ctx.kv.get(`seen:${wrap.id}`)).toEqual({ until: started + dayMs });

    ctx.advance(dayMs);
    await ctx.hub.prune();
    expect((await ctx.hub.ingest(wrap)).ignored).toBe("duplicate");
    expect(await ctx.hub.pending(patron.pk)).toEqual([]);
    expect(ctx.pushes).toHaveLength(1);

    ctx.advance(1);
    await ctx.hub.prune();
    expect((await ctx.hub.ingest(wrap)).pushed).toEqual([TOKEN_A]);
    expect(ctx.pushes).toHaveLength(2);
    expect(await ctx.hub.pending(patron.pk)).toEqual([wrap]);
  });

  it("re-accepts a wrap with no expiration after the window before prune runs", async () => {
    const ctx = setup();
    const patron = keypair();
    await register(ctx.hub, patron.sk, { deviceToken: TOKEN_A });
    const wrap = giftWrap(patron.pk, { idSalt: "unread-deadline" });
    await ctx.hub.ingest(wrap);
    ctx.advance(PENDING_TTL_MS + 1);
    expect((await ctx.hub.ingest(wrap)).pushed).toEqual([TOKEN_A]);
    expect(ctx.pushes).toHaveLength(2);
  });

  it("skips a wrap whose expiration has already passed", async () => {
    const ctx = setup();
    const patron = keypair();
    await register(ctx.hub, patron.sk, { deviceToken: TOKEN_A });
    const stale = giftWrap(patron.pk, {
      idSalt: "already-expired",
      expiration: Math.floor(started / 1000) - 1,
      content: "do-not-buzz",
    });
    expect(await ctx.hub.ingest(stale)).toEqual({ pushed: [], ignored: "expired" });
    expect(ctx.pushes).toEqual([]);
    expect(await ctx.hub.pending(patron.pk)).toEqual([]);
    expect(await ctx.kv.get(`seen:${stale.id}`)).toBeUndefined();
    expect([...(await ctx.kv.list(`pending:${patron.pk}:`)).keys()]).toEqual([]);

    const now = giftWrap(patron.pk, { idSalt: "expires-this-second", expiration: Math.floor(started / 1000) });
    expect((await ctx.hub.ingest(now)).ignored).toBe("expired");
    expect(ctx.pushes).toEqual([]);

    const nextSecond = giftWrap(patron.pk, {
      idSalt: "one-more-second",
      expiration: Math.floor(started / 1000) + 1,
    });
    expect((await ctx.hub.ingest(nextSecond)).pushed).toEqual([TOKEN_A]);
    expect(await ctx.hub.pending(patron.pk)).toEqual([nextSecond]);
  });
});

describe("served logs", () => {
  function dumped(spy: { mock: { calls: unknown[][] } }): string {
    return spy.mock.calls.map((call) => call.map((part) => String(part)).join(" ")).join("\n");
  }

  it("logs pending-served with an 8-hex pubkey, a count, and id prefixes", async () => {
    const ctx = setup();
    const patron = keypair();
    await register(ctx.hub, patron.sk, { deviceToken: TOKEN_A.toUpperCase(), relays: ["wss://relay.example/path"] });
    const older = giftWrap(patron.pk, { idSalt: "older", content: "secret-older-ciphertext" });
    const newer = giftWrap(patron.pk, { idSalt: "newer", content: "secret-newer-ciphertext" });
    await ctx.hub.ingest(older);
    ctx.advance(1);
    await ctx.hub.ingest(newer);

    const request = authed(`${BASE}/pending`, "GET", patron.sk);
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      const response = await handleRequest(request, ctx.hub);
      expect(response.status).toBe(200);
      expect(await response.json()).toEqual({ events: [newer, older] });
      expect(logSpy).toHaveBeenCalledTimes(1);
      const logged = JSON.parse(String(logSpy.mock.calls[0][0]));
      expect(logged).toEqual({
        msg: "pending-served",
        pubkey_prefix: patron.pk.slice(0, 8),
        count: 2,
        id_prefixes: [newer.id.slice(0, 8), older.id.slice(0, 8)],
      });
      expect(logged.pubkey_prefix).toHaveLength(8);
      expect(logged.id_prefixes).toEqual([expect.stringMatching(/^[0-9a-f]{8}$/), expect.stringMatching(/^[0-9a-f]{8}$/)]);
      const text = `${dumped(logSpy)}\n${dumped(errorSpy)}`;
      const authorization = request.headers.get("Authorization");
      expect(authorization).toBeTruthy();
      for (const secret of [
        patron.pk,
        newer.id,
        older.id,
        newer.content,
        older.content,
        newer.sig,
        older.sig,
        TOKEN_A,
        TOKEN_A.toUpperCase(),
        authorization,
        "relay.example",
        "secret-older-ciphertext",
        "secret-newer-ciphertext",
      ]) {
        expect(text).not.toContain(secret);
      }
    } finally {
      logSpy.mockRestore();
      errorSpy.mockRestore();
    }
  });

  it("logs an empty pending list and stays quiet when the request is refused", async () => {
    const ctx = setup();
    const patron = keypair();
    await register(ctx.hub, patron.sk, { deviceToken: TOKEN_A });
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      const empty = await handleRequest(authed(`${BASE}/pending`, "GET", patron.sk), ctx.hub);
      expect(await empty.json()).toEqual({ events: [] });
      expect(JSON.parse(String(logSpy.mock.calls[0][0]))).toEqual({
        msg: "pending-served",
        pubkey_prefix: patron.pk.slice(0, 8),
        count: 0,
        id_prefixes: [],
      });

      const denied = await handleRequest(new Request(`${BASE}/pending`), ctx.hub);
      expect(denied.status).toBe(401);
      expect(logSpy).toHaveBeenCalledTimes(1);
      expect(dumped(logSpy)).not.toContain(TOKEN_A);
      expect(dumped(errorSpy)).not.toContain("pending-served");
      expect(dumped(errorSpy)).not.toContain(patron.pk);
    } finally {
      logSpy.mockRestore();
      errorSpy.mockRestore();
    }
  });

  it("logs register-served with the pubkey prefix and token suffix only", async () => {
    const { hub } = setup();
    const patron = keypair();
    const request = authed(`${BASE}/register`, "POST", patron.sk, {
      device_token: TOKEN_A.toUpperCase(),
      environment: "sandbox",
      bundle_id: "com.tollbooth.dpyc.PricingStudio.watchkitapp",
      relays: ["wss://relay.example/path"],
    });
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      const created = await handleRequest(request, hub);
      expect(created.status).toBe(200);
      expect(await created.json()).toEqual({ ok: true });
      expect(logSpy).toHaveBeenCalledTimes(1);
      const logged = JSON.parse(String(logSpy.mock.calls[0][0]));
      expect(logged).toEqual({
        msg: "register-served",
        pubkey_prefix: patron.pk.slice(0, 8),
        token_suffix: TOKEN_A.slice(-8),
      });
      expect(logged.pubkey_prefix).toHaveLength(8);
      expect(logged.token_suffix).toHaveLength(8);
      expect(logged.token_suffix).toBe(logged.token_suffix.toLowerCase());
      const text = `${dumped(logSpy)}\n${dumped(errorSpy)}`;
      const authorization = request.headers.get("Authorization");
      for (const secret of [patron.pk, TOKEN_A, TOKEN_A.toUpperCase(), authorization, "sandbox", "relay.example", "watchkitapp"]) {
        expect(text).not.toContain(secret);
      }

      const rejected = await handleRequest(
        authed(`${BASE}/register`, "POST", patron.sk, { deviceToken: "zzzz" }),
        hub,
      );
      expect(rejected.status).toBe(400);
      expect(logSpy).toHaveBeenCalledTimes(1);
      expect(dumped(logSpy)).not.toContain("zzzz");
    } finally {
      logSpy.mockRestore();
      errorSpy.mockRestore();
    }
  });
});

describe("publish", () => {
  it("forwards a signed event and resolves only that patron's pending id", async () => {
    const { hub, relays } = setup();
    const a = keypair();
    const b = keypair();
    await register(hub, a.sk, { deviceToken: TOKEN_A });
    await register(hub, b.sk, { deviceToken: TOKEN_B });
    const pendingA = giftWrap(a.pk, { idSalt: "a" });
    const pendingB = giftWrap(b.pk, { idSalt: "b" });
    await hub.ingest(pendingA);
    await hub.ingest(pendingB);
    const outbound = signNostrEvent({
      kind: 1059,
      created_at: 1_700_000_100,
      tags: [["p", b.pk]],
      content: "wrapped-reply",
    }, a.sk);

    const response = await handleRequest(authed(`${BASE}/publish`, "POST", a.sk, {
      event: outbound,
      relay: "wss://relay.damus.io/",
      resolveEventId: pendingA.id,
    }), hub);
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      ok: true,
      event_id: outbound.id,
      relay: "wss://relay.damus.io",
    });
    expect(relays).toEqual([{ url: "wss://relay.damus.io", frame: ["EVENT", outbound] }]);
    expect(await hub.pending(a.pk)).toEqual([]);
    const cross = await handleRequest(authed(`${BASE}/publish`, "POST", a.sk, {
      event: outbound,
      relay: "wss://nos.lol",
      resolveEventId: pendingB.id,
    }), hub);
    expect(cross.status).toBe(200);
    expect(await hub.pending(b.pk)).toEqual([pendingB]);
  });

  it("keeps the pending wrap when the relay rejects the event", async () => {
    const kv = new MemoryKv();
    const a = keypair();
    const accepting = createHub(kv, {
      sendPush: async () => {},
      relay: async (_url, frame) => ["OK", (frame[1] as NostrEvent).id, true, ""],
    });
    await register(accepting, a.sk, { deviceToken: TOKEN_A });
    const pending = giftWrap(a.pk);
    await accepting.ingest(pending);
    const outbound = signNostrEvent({ kind: 1, created_at: 1_700_000_100, tags: [], content: "nope" }, a.sk);
    const rejecting = createHub(kv, {
      sendPush: async () => {},
      relay: async () => ["OK", outbound.id, false, "blocked"],
    });
    const response = await handleRequest(authed(`${BASE}/publish`, "POST", a.sk, {
      event: outbound,
      relay: "wss://nos.lol",
      resolveEventId: pending.id,
    }), rejecting);
    expect(response.status).toBe(502);
    expect(await accepting.pending(a.pk)).toEqual([pending]);
  });

  it("refuses non-wss, localhost, loopback, and private relay literals", async () => {
    const { hub, relay } = setup();
    const a = keypair();
    const outbound = signNostrEvent({ kind: 1, created_at: 1_700_000_100, tags: [], content: "" }, a.sk);
    const blocked = [
      "https://relay.damus.io",
      "ws://relay.damus.io",
      "wss://localhost/ws",
      "wss://127.0.0.1/",
      "wss://10.1.2.3/ws",
      "wss://192.168.1.9/",
      "wss://172.16.0.4/",
      "wss://169.254.1.1/",
      "wss://[::1]/",
      "wss://[fe90::1]/",
      "wss://[::ffff:127.0.0.1]/",
      "wss://2130706433/",
      "wss://user:pass@relay.damus.io",
    ];
    for (const target of blocked) {
      expect(relayUrlError(target)).toBeTruthy();
      const response = await handleRequest(authed(`${BASE}/publish`, "POST", a.sk, { event: outbound, relay: target }), hub);
      expect(response.status).toBe(400);
    }
    expect(relay).not.toHaveBeenCalled();
    const unsigned = { ...outbound, sig: "00".repeat(64) };
    const bad = await handleRequest(authed(`${BASE}/publish`, "POST", a.sk, { event: unsigned, relay: "wss://nos.lol" }), hub);
    expect(bad.status).toBe(400);
  });
});

describe("WatchifierClient snake_case", () => {
  function outboundFrom(sk: Uint8Array) {
    return signNostrEvent({
      kind: 1059,
      created_at: 1_700_000_100,
      tags: [],
      content: "wrapped-reply",
    }, sk);
  }

  it("registers the Watch body: device_token, bundle_id, environment, relays", async () => {
    const { hub, pushes } = setup();
    const patron = keypair();
    const created = await register(hub, patron.sk, {
      device_token: TOKEN_A.toUpperCase(),
      environment: "sandbox",
      bundle_id: "com.tollbooth.dpyc.PricingStudio.watchkitapp",
      relays: ["wss://relay.example"],
    });
    expect(created.status).toBe(200);
    expect(await created.json()).toEqual({ ok: true });
    await hub.ingest(giftWrap(patron.pk));
    expect(pushes[0]).toMatchObject({
      deviceToken: TOKEN_A,
      environment: "sandbox",
      bundleId: "com.tollbooth.dpyc.PricingStudio.watchkitapp",
    });
  });

  it("uses camelCase when both spellings match and rejects a conflict", async () => {
    const { hub, kv } = setup();
    const patron = keypair();
    const created = await register(hub, patron.sk, {
      deviceToken: TOKEN_A,
      device_token: TOKEN_A.toUpperCase(),
      bundleId: "com.example.watch",
      bundle_id: "com.example.watch",
      environment: "production",
    });
    expect(created.status).toBe(200);
    expect([...(await kv.list(`reg:${patron.pk}:`)).keys()]).toEqual([`reg:${patron.pk}:${TOKEN_A}`]);

    const tokenClash = await register(hub, patron.sk, { deviceToken: TOKEN_A, device_token: TOKEN_B });
    expect(tokenClash.status).toBe(400);
    expect(await tokenClash.json()).toEqual({ error: "conflicting device token" });

    const bundleClash = await register(hub, patron.sk, {
      device_token: TOKEN_C,
      bundleId: "com.example.one",
      bundle_id: "com.example.two",
    });
    expect(bundleClash.status).toBe(400);
    expect(await bundleClash.json()).toEqual({ error: "conflicting bundle id" });
    expect([...(await kv.list(`reg:${patron.pk}:`)).keys()]).toEqual([`reg:${patron.pk}:${TOKEN_A}`]);
  });

  it("deletes one token from a device_token body and still opt-outs with no token", async () => {
    const { hub, kv } = setup();
    const patron = keypair();
    await register(hub, patron.sk, { device_token: TOKEN_A });
    await register(hub, patron.sk, { deviceToken: TOKEN_C });
    await hub.ingest(giftWrap(patron.pk, { idSalt: "keep" }));

    const removed = await handleRequest(
      authed(`${BASE}/register`, "DELETE", patron.sk, { device_token: TOKEN_A.toUpperCase() }),
      hub,
    );
    expect(removed.status).toBe(200);
    expect([...(await kv.list(`reg:${patron.pk}:`)).keys()]).toEqual([`reg:${patron.pk}:${TOKEN_C}`]);
    expect(await hub.pending(patron.pk)).toHaveLength(1);

    const removedCamel = await handleRequest(
      authed(`${BASE}/register`, "DELETE", patron.sk, {
        deviceToken: TOKEN_C,
        device_token: TOKEN_C.toUpperCase(),
      }),
      hub,
    );
    expect(removedCamel.status).toBe(200);
    expect(await hub.registeredPubkeys()).toEqual([]);

    await register(hub, patron.sk, { device_token: TOKEN_A });
    await register(hub, patron.sk, { device_token: TOKEN_B });
    const clash = await handleRequest(
      authed(`${BASE}/register`, "DELETE", patron.sk, { deviceToken: TOKEN_A, device_token: TOKEN_B }),
      hub,
    );
    expect(clash.status).toBe(400);
    expect(await clash.json()).toEqual({ error: "conflicting device token" });
    expect([...(await kv.list(`reg:${patron.pk}:`)).keys()].sort()).toEqual([
      `reg:${patron.pk}:${TOKEN_A}`,
      `reg:${patron.pk}:${TOKEN_B}`,
    ]);

    const bad = await handleRequest(
      authed(`${BASE}/register`, "DELETE", patron.sk, { device_token: "zzzz" }),
      hub,
    );
    expect(bad.status).toBe(400);
    expect(await bad.json()).toEqual({ error: "invalid device token" });

    const optOut = await handleRequest(authed(`${BASE}/register`, "DELETE", patron.sk, {}), hub);
    expect(optOut.status).toBe(200);
    expect(await kv.list(`reg:${patron.pk}:`)).toEqual(new Map());
    expect(await kv.list(`pending:${patron.pk}:`)).toEqual(new Map());
  });

  it("publishes when resolve_event_id is true and returns the Watch receipt", async () => {
    const { hub, relays } = setup();
    const patron = keypair();
    await register(hub, patron.sk, { device_token: TOKEN_A });
    const pending = giftWrap(patron.pk, { idSalt: "still-queued" });
    await hub.ingest(pending);
    const outbound = outboundFrom(patron.sk);

    const response = await handleRequest(authed(`${BASE}/publish`, "POST", patron.sk, {
      event: outbound,
      relay: "wss://relay.damus.io/",
      resolve_event_id: true,
    }), hub);
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      ok: true,
      event_id: outbound.id,
      relay: "wss://relay.damus.io",
    });
    expect(relays).toEqual([{ url: "wss://relay.damus.io", frame: ["EVENT", outbound] }]);
    expect(await hub.pending(patron.pk)).toEqual([pending]);

    const declined = await handleRequest(authed(`${BASE}/publish`, "POST", patron.sk, {
      event: outbound,
      relay: "wss://nos.lol",
      resolve_event_id: false,
    }), hub);
    expect(declined.status).toBe(200);
    expect(await declined.json()).toEqual({ ok: true, event_id: outbound.id, relay: "wss://nos.lol" });
    expect(await hub.pending(patron.pk)).toEqual([pending]);
  });

  it("resolves a snake_case event id and rejects any other resolve_event_id", async () => {
    const { hub } = setup();
    const patron = keypair();
    await register(hub, patron.sk, { device_token: TOKEN_A });
    const pending = giftWrap(patron.pk, { idSalt: "named" });
    await hub.ingest(pending);
    const outbound = outboundFrom(patron.sk);

    const resolved = await handleRequest(authed(`${BASE}/publish`, "POST", patron.sk, {
      event: outbound,
      relay: "wss://nos.lol",
      resolve_event_id: pending.id.toUpperCase(),
    }), hub);
    expect(resolved.status).toBe(200);
    expect(await hub.pending(patron.pk)).toEqual([]);

    const again = giftWrap(patron.pk, { idSalt: "named-again" });
    await hub.ingest(again);
    const both = await handleRequest(authed(`${BASE}/publish`, "POST", patron.sk, {
      event: outbound,
      relay: "wss://nos.lol",
      resolveEventId: again.id.toUpperCase(),
      resolve_event_id: again.id,
    }), hub);
    expect(both.status).toBe(200);
    expect(await hub.pending(patron.pk)).toEqual([]);

    for (const resolve_event_id of ["nope", "true", 1, null, { id: again.id }]) {
      const bad = await handleRequest(authed(`${BASE}/publish`, "POST", patron.sk, {
        event: outbound,
        relay: "wss://nos.lol",
        resolve_event_id,
      }), hub);
      expect(bad.status).toBe(400);
      expect(await bad.json()).toEqual({ error: "invalid resolveEventId" });
    }

    const clash = await handleRequest(authed(`${BASE}/publish`, "POST", patron.sk, {
      event: outbound,
      relay: "wss://nos.lol",
      resolveEventId: again.id,
      resolve_event_id: true,
    }), hub);
    expect(clash.status).toBe(400);
    expect(await clash.json()).toEqual({ error: "conflicting resolveEventId" });
    expect(await hub.pending(patron.pk)).toEqual([]);
  });
});

describe("content-free dispatch", () => {
  it("keeps the alert and names the pending event and registered recipient", async () => {
    const calls: { url: string; body: string }[] = [];
    const apns = createApnsClient({
      sign: async () => "hdr.pay.sig",
      fetchImpl: async (url, init) => {
        calls.push({ url: String(url), body: String(init?.body) });
        return new Response(null, { status: 200 });
      },
    });
    const hub = createHub(new MemoryKv(), {
      sendPush: (target) => apns.send({ keyP8: "k", keyId: "id", teamId: "team" }, target),
      relay: async () => ["OK", "", true],
    });
    const patron = keypair();
    await register(hub, patron.sk, { deviceToken: TOKEN_A, environment: "sandbox" });
    const secret = `npub1example nonce=${"ab".repeat(16)} operator ciphertext`;
    const wrap = giftWrap(patron.pk, { content: secret });
    await hub.ingest(wrap);
    const pending = await handleRequest(authed(`${BASE}/pending`, "GET", patron.sk), hub);
    expect(await pending.json()).toEqual({ events: [wrap] });
    expect(calls).toHaveLength(1);
    expect(calls[0].url).toBe(`https://api.sandbox.push.apple.com/3/device/${TOKEN_A}`);
    expect(JSON.parse(calls[0].body)).toEqual(approvalWakePayload(wrap.id, patron.pk));
    expect(calls[0].body).toBe(JSON.stringify({
      ...APNS_WAKE,
      dpyc: { eventId: wrap.id, recipient: patron.pk },
    }));
    expect((await hub.pending(patron.pk))[0].id).toBe(wrap.id);
    for (const hidden of [secret, "npub", "nonce", "operator", "ciphertext", TOKEN_A]) {
      expect(calls[0].body.includes(hidden)).toBe(false);
    }
  });

  it("lowercases the event id so the push matches the pending row", async () => {
    const { hub, pushes } = setup();
    const patron = keypair();
    await register(hub, patron.sk, { deviceToken: TOKEN_A });
    const wrap = giftWrap(patron.pk, { idSalt: "case" });
    wrap.id = wrap.id.toUpperCase();
    await hub.ingest(wrap);
    const pendingId = (await hub.pending(patron.pk))[0].id;
    expect(pendingId).toBe(wrap.id.toLowerCase());
    expect(pushes[0]).toMatchObject({ kind: "alert", eventId: pendingId, recipient: patron.pk });
  });

  it("sends each matching recipient when one token is registered for several", async () => {
    const { hub, pushes } = setup();
    const a = keypair();
    const b = keypair();
    const author = keypair();
    await register(hub, a.sk, { deviceToken: TOKEN_A });
    await register(hub, b.sk, { deviceToken: TOKEN_A });
    const both = signNostrEvent({
      kind: 1059,
      created_at: 1_700_000_000,
      tags: [["p", a.pk], ["p", b.pk], ["t", "dpyc-approval"]],
      content: "opaque",
    }, author.sk);
    await hub.ingest(both);
    expect(pushes.map((push) => ({
      token: push.deviceToken,
      recipient: push.kind === "alert" ? push.recipient : null,
      eventId: push.kind === "alert" ? push.eventId : null,
    }))).toEqual([
      { token: TOKEN_A, recipient: a.pk, eventId: both.id },
      { token: TOKEN_A, recipient: b.pk, eventId: both.id },
    ]);

    const onlyA = signNostrEvent({
      kind: 1059,
      created_at: 1_700_000_001,
      tags: [["p", a.pk], ["t", "dpyc-approval"]],
      content: "only-a",
    }, author.sk);
    await hub.ingest(onlyA);
    expect(pushes.slice(2).map((push) => push.kind === "alert" ? push.recipient : null)).toEqual([a.pk]);
    expect(pushes[2]).toMatchObject({ kind: "alert", eventId: onlyA.id, deviceToken: TOKEN_A });
  });
});

describe("NIP-98 auth failure log", () => {
  function logText(spy: { mock: { calls: unknown[][] } }): string {
    return spy.mock.calls.map((call) => call.map((part) => String(part)).join(" ")).join("\n");
  }

  it("logs a bad signature with the claimed pubkey prefix and no secret material", async () => {
    const { hub } = setup();
    const { sk, pk } = keypair();
    const now = 1_700_000_000;
    const event = signNostrEvent({
      kind: NIP98_KIND,
      created_at: now,
      tags: [["u", `${BASE}/pending`], ["method", "GET"]],
      content: "",
    }, sk);
    event.sig = `${event.sig.slice(0, -1)}${event.sig.endsWith("0") ? "1" : "0"}`;
    const token = btoa(JSON.stringify(event));
    const header = `Nostr ${token}`;
    const request = new Request(`${BASE}/pending`, { method: "GET", headers: { Authorization: header } });
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    try {
      const response = await handleRequest(request, hub);
      expect(response.status).toBe(401);
      expect(await response.json()).toEqual({ error: "bad signature" });
      expect(errorSpy).toHaveBeenCalledTimes(1);
      expect(JSON.parse(String(errorSpy.mock.calls[0][0]))).toEqual({
        event: "nip98-auth-failed",
        method: "GET",
        path: "/pending",
        reason: "bad signature",
        pubkey_prefix: pk.slice(0, 12),
      });
      const dumped = `${logText(errorSpy)}\n${logText(logSpy)}`;
      expect(dumped).not.toContain(header);
      expect(dumped).not.toContain(token);
      expect(dumped).not.toContain(event.sig);
      expect(dumped).not.toContain(pk);
      expect(dumped).not.toContain(bytesToHex(sk));
      expect(dumped).not.toContain("Authorization");
    } finally {
      errorSpy.mockRestore();
      logSpy.mockRestore();
    }
  });

  it("logs a missing or malformed Authorization header with a null pubkey prefix", async () => {
    const { hub } = setup();
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const secret = "super-secret-token-value";
    try {
      const missing = await handleRequest(
        new Request(`${BASE}/register?deviceToken=${TOKEN_A}`, { method: "POST" }),
        hub,
      );
      expect(missing.status).toBe(401);
      expect(await missing.json()).toEqual({ error: "missing authorization" });
      expect(JSON.parse(String(errorSpy.mock.calls[0][0]))).toEqual({
        event: "nip98-auth-failed",
        method: "POST",
        path: "/register",
        reason: "missing authorization",
        pubkey_prefix: null,
      });

      const malformed = await handleRequest(new Request(`${BASE}/pending`, {
        method: "GET",
        headers: { Authorization: `Nostr ${secret}` },
      }), hub);
      expect(malformed.status).toBe(401);
      expect(await malformed.json()).toEqual({ error: "bad signature" });
      expect(JSON.parse(String(errorSpy.mock.calls[1][0]))).toEqual({
        event: "nip98-auth-failed",
        method: "GET",
        path: "/pending",
        reason: "bad signature",
        pubkey_prefix: null,
      });
      const dumped = logText(errorSpy);
      expect(dumped).not.toContain(secret);
      expect(dumped).not.toContain(TOKEN_A);
      expect(dumped).not.toContain("Authorization");
      expect(dumped).not.toContain("deviceToken");
    } finally {
      errorSpy.mockRestore();
    }
  });
});

describe("health and auth gate", () => {
  it("answers health without a signature and locks every other route", async () => {
    const { hub } = setup();
    const health = await handleRequest(new Request(`${BASE}/health`), hub);
    expect(await health.json()).toEqual({ ok: true, service: "tollbooth-watchifier" });
    const pending = await handleRequest(new Request(`${BASE}/pending`), hub);
    expect(pending.status).toBe(401);
  });

  it("uses the default watch bundle id", async () => {
    const { hub, pushes } = setup();
    const patron = keypair();
    await register(hub, patron.sk, { deviceToken: TOKEN_A });
    await hub.ingest(giftWrap(patron.pk));
    expect(pushes[0]).toMatchObject({ bundleId: WATCH_BUNDLE_ID, environment: "production", deviceToken: TOKEN_A });
  });
});

describe("relay websocket", () => {
  it("sends EVENT and resolves on OK", async () => {
    const sent: string[] = [];
    const listeners = new Map<string, Array<(event: { data: string }) => void>>();
    const ws = {
      accept() {},
      send(data: string) { sent.push(data); },
      close() {},
      addEventListener(type: string, fn: (event: { data: string }) => void) {
        listeners.set(type, [...(listeners.get(type) ?? []), fn]);
      },
    };
    const event = signNostrEvent({ kind: 1, created_at: 10, tags: [], content: "hi" }, keypair().sk);
    const pending = publishToRelay("wss://nos.lol", ["EVENT", event], async () => ({ webSocket: ws }) as unknown as Response);
    await vi.waitFor(() => expect(sent).toHaveLength(1));
    expect(JSON.parse(sent[0])).toEqual(["EVENT", event]);
    for (const fn of listeners.get("message") ?? []) fn({ data: JSON.stringify(["OK", event.id, true, ""]) });
    await expect(pending).resolves.toEqual(["OK", event.id, true, ""]);
  });
});

describe("iOS background wake", () => {
  function consentWrap(patronPk: string, authorSk: Uint8Array) {
    return signNostrEvent({
      kind: 1059,
      created_at: 1_700_000_100,
      tags: [["p", patronPk], ["kind", "payment_approval_consent"], ["request_id", "req-1"]],
      content: "wrapped-consent",
    }, authorSk);
  }

  it("registers iPhone and iPad tokens without changing the Watch default", async () => {
    const { hub, kv, pushes } = setup();
    const patron = keypair();
    const watch = await register(hub, patron.sk, { device_token: TOKEN_A });
    expect(watch.status).toBe(200);
    const phone = await register(hub, patron.sk, {
      deviceToken: TOKEN_B,
      platform: "ios",
      environment: "development",
    });
    expect(phone.status).toBe(200);
    const pad = await register(hub, patron.sk, {
      device_token: TOKEN_C,
      platform: "ipados",
      topic: IOS_BUNDLE_ID,
      environment: "sandbox",
    });
    expect(pad.status).toBe(200);

    const rows = [...(await kv.list(`reg:${patron.pk}:`)).values()] as Array<{
      deviceToken: string;
      platform?: string;
      bundleId: string;
      environment: string;
    }>;
    expect(rows).toEqual(expect.arrayContaining([
      expect.objectContaining({ deviceToken: TOKEN_A, platform: "watchos", bundleId: WATCH_BUNDLE_ID, environment: "production" }),
      expect.objectContaining({ deviceToken: TOKEN_B, platform: "ios", bundleId: IOS_BUNDLE_ID, environment: "sandbox" }),
      expect.objectContaining({ deviceToken: TOKEN_C, platform: "ipados", bundleId: IOS_BUNDLE_ID, environment: "sandbox" }),
    ]));

    await hub.ingest(giftWrap(patron.pk));
    expect(pushes).toEqual([
      expect.objectContaining({ kind: "alert", deviceToken: TOKEN_A, bundleId: WATCH_BUNDLE_ID }),
    ]);
  });

  it("rejects an unknown platform and a topic that disagrees with bundleId", async () => {
    const { hub } = setup();
    const patron = keypair();
    const badPlatform = await register(hub, patron.sk, { deviceToken: TOKEN_A, platform: "macos" });
    expect(badPlatform.status).toBe(400);
    expect(await badPlatform.json()).toEqual({ error: "invalid platform" });

    const clash = await register(hub, patron.sk, {
      deviceToken: TOKEN_B,
      platform: "ios",
      bundleId: IOS_BUNDLE_ID,
      topic: "com.example.other",
    });
    expect(clash.status).toBe(400);
    expect(await clash.json()).toEqual({ error: "conflicting bundle id" });
    expect(await hub.registeredPubkeys()).toEqual([]);
  });

  it("treats a stored row with no platform as a Watch token", async () => {
    const { hub, kv, pushes } = setup();
    const patron = keypair();
    await kv.put(`reg:${patron.pk}:${TOKEN_A}`, {
      deviceToken: TOKEN_A,
      environment: "production",
      bundleId: WATCH_BUNDLE_ID,
      relays: [],
      updatedAt: 1_700_000_000_000,
    });
    await hub.ingest(giftWrap(patron.pk));
    expect(pushes).toEqual([
      expect.objectContaining({ kind: "alert", deviceToken: TOKEN_A }),
    ]);

    const outbound = consentWrap(patron.pk, patron.sk);
    const published = await handleRequest(authed(`${BASE}/publish`, "POST", patron.sk, {
      event: outbound,
      relay: "wss://nos.lol",
    }), hub);
    expect(published.status).toBe(200);
    expect(pushes).toHaveLength(1);
  });

  it("wakes every registered iPhone and iPad after a kind-1059 publish whose #p matches", async () => {
    const { hub, pushes } = setup();
    const patron = keypair();
    const other = keypair();
    await register(hub, patron.sk, { deviceToken: TOKEN_A });
    await register(hub, patron.sk, { deviceToken: TOKEN_B, platform: "ios", bundleId: IOS_BUNDLE_ID });
    await register(hub, patron.sk, { deviceToken: TOKEN_C, platform: "ipados", bundleId: IOS_BUNDLE_ID, environment: "sandbox" });
    await register(hub, other.sk, { deviceToken: TOKEN_D, platform: "ios" });

    const outbound = consentWrap(patron.pk, patron.sk);
    const response = await handleRequest(authed(`${BASE}/publish`, "POST", patron.sk, {
      event: outbound,
      relay: "wss://relay.damus.io/",
    }), hub);
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      ok: true,
      event_id: outbound.id,
      relay: "wss://relay.damus.io",
    });
    expect(pushes).toEqual([
      { kind: "background", deviceToken: TOKEN_B, environment: "production", bundleId: IOS_BUNDLE_ID },
      { kind: "background", deviceToken: TOKEN_C, environment: "sandbox", bundleId: IOS_BUNDLE_ID },
    ]);
  });

  it("does not wake iOS for a non-1059 publish, a missing #p, or a relay rejection", async () => {
    const { hub, pushes, relay } = setup();
    const patron = keypair();
    await register(hub, patron.sk, { deviceToken: TOKEN_B, platform: "ios" });

    const note = signNostrEvent({ kind: 1, created_at: 1_700_000_100, tags: [["p", patron.pk]], content: "nope" }, patron.sk);
    expect((await handleRequest(authed(`${BASE}/publish`, "POST", patron.sk, {
      event: note,
      relay: "wss://nos.lol",
    }), hub)).status).toBe(200);

    const untagged = signNostrEvent({ kind: 1059, created_at: 1_700_000_100, tags: [], content: "opaque" }, patron.sk);
    expect((await handleRequest(authed(`${BASE}/publish`, "POST", patron.sk, {
      event: untagged,
      relay: "wss://nos.lol",
    }), hub)).status).toBe(200);
    expect(pushes).toEqual([]);

    relay.mockImplementationOnce(async () => ["OK", untagged.id, false, "blocked"]);
    const rejected = consentWrap(patron.pk, patron.sk);
    const failed = await handleRequest(authed(`${BASE}/publish`, "POST", patron.sk, {
      event: rejected,
      relay: "wss://nos.lol",
    }), hub);
    expect(failed.status).toBe(502);
    expect(pushes).toEqual([]);
  });

  it("still returns the publish receipt when the iOS APNs call fails", async () => {
    const kv = new MemoryKv();
    const patron = keypair();
    const hub = createHub(kv, {
      sendPush: async (target) => {
        if (target.kind === "background") throw new Error("apns 503");
      },
      relay: async (_url, frame) => ["OK", (frame[1] as NostrEvent).id, true, ""],
    });
    await register(hub, patron.sk, { deviceToken: TOKEN_B, platform: "ios" });
    const outbound = consentWrap(patron.pk, patron.sk);
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      const response = await handleRequest(authed(`${BASE}/publish`, "POST", patron.sk, {
        event: outbound,
        relay: "wss://nos.lol",
      }), hub);
      expect(response.status).toBe(200);
      expect(await response.json()).toEqual({ ok: true, event_id: outbound.id, relay: "wss://nos.lol" });
      expect(errorSpy).toHaveBeenCalled();
      expect(JSON.parse(String(errorSpy.mock.calls[0][0]))).toEqual({ msg: "apns-failed", status: "apns 503" });
    } finally {
      errorSpy.mockRestore();
    }
  });

  it("sends the Pricing Studio background payload through the APNs client", async () => {
    const calls: { url: string; headers: Record<string, string>; body: string }[] = [];
    const apns = createApnsClient({
      sign: async () => "hdr.pay.sig",
      fetchImpl: async (url, init) => {
        calls.push({
          url: String(url),
          headers: init?.headers as Record<string, string>,
          body: String(init?.body),
        });
        return new Response(null, { status: 200 });
      },
    });
    const hub = createHub(new MemoryKv(), {
      sendPush: (target) => apns.send({ keyP8: "k", keyId: "id", teamId: "team" }, target),
      relay: async (_url, frame) => ["OK", (frame[1] as NostrEvent).id, true, ""],
    });
    const patron = keypair();
    await register(hub, patron.sk, {
      deviceToken: TOKEN_B,
      platform: "ios",
      environment: "sandbox",
      bundleId: IOS_BUNDLE_ID,
    });
    const outbound = consentWrap(patron.pk, patron.sk);
    const response = await handleRequest(authed(`${BASE}/publish`, "POST", patron.sk, {
      event: outbound,
      relay: "wss://nos.lol",
    }), hub);
    expect(response.status).toBe(200);
    expect(calls).toHaveLength(1);
    expect(calls[0].url).toBe(`https://api.sandbox.push.apple.com/3/device/${TOKEN_B}`);
    expect(calls[0].headers["apns-push-type"]).toBe("background");
    expect(calls[0].headers["apns-priority"]).toBe("5");
    expect(calls[0].headers["apns-topic"]).toBe(IOS_BUNDLE_ID);
    expect(JSON.parse(calls[0].body)).toEqual({
      aps: { "content-available": 1 },
      courier_bridge: "wake",
      reason: "payment_approval_consent",
    });
    for (const hidden of [outbound.content, outbound.sig, patron.pk, TOKEN_B, "npub", "nonce"]) {
      expect(calls[0].body.includes(hidden)).toBe(false);
    }
  });
});
