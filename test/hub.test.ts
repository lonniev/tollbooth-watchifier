import { describe, expect, it, vi } from "vitest";
import { APNS_WAKE, createApnsClient } from "../src/apns";
import {
  MemoryKv,
  buildApprovalFilter,
  createHub,
  handleRequest,
  publishToRelay,
  relayUrlError,
  type Hub,
} from "../src/hub";
import { signNostrEvent } from "../src/nip98";
import { PENDING_TTL_MS, WATCH_BUNDLE_ID, type NostrEvent, type PushTarget } from "../src/types";
import { TOKEN_A, TOKEN_B, TOKEN_C, authed, giftWrap, keypair } from "./support";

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

describe("content-free dispatch", () => {
  it("the APNs body stays the fixed wake when the wrap is full of secrets", async () => {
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
    const secret = `npub1example nonce=${"ab".repeat(16)} operator ciphertext ${patron.pk}`;
    await hub.ingest(giftWrap(patron.pk, { content: secret }));
    expect(calls).toHaveLength(1);
    expect(calls[0].url).toBe(`https://api.sandbox.push.apple.com/3/device/${TOKEN_A}`);
    expect(calls[0].body).toBe(JSON.stringify(APNS_WAKE));
    expect(calls[0].body.includes(patron.pk)).toBe(false);
    expect(calls[0].body.includes("npub")).toBe(false);
    expect(calls[0].body.includes("nonce")).toBe(false);
    expect(calls[0].body.includes("operator")).toBe(false);
    expect(calls[0].body.includes("ciphertext")).toBe(false);
    expect(calls[0].body.includes(TOKEN_A)).toBe(false);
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
