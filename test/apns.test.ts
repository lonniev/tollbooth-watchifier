import { describe, expect, it, vi } from "vitest";
import { APNS_BACKGROUND_WAKE, APNS_WAKE, approvalWakePayload, createApnsClient, signEs256Jwt, type ApnsCredentials } from "../src/apns";
import { IOS_BUNDLE_ID, JWT_TTL_SEC, WATCH_BUNDLE_ID } from "../src/types";

const creds: ApnsCredentials = { keyP8: "unused", keyId: "KEYID12345", teamId: "TEAMID1234" };
const token = "ab".repeat(32);

function captureFetch() {
  const calls: { url: string; init: RequestInit }[] = [];
  const fetchImpl = vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    calls.push({ url: String(url), init: init ?? {} });
    return new Response(null, { status: 200 });
  });
  return { calls, fetchImpl };
}

describe("APNs wake", () => {
  it("sends the fixed content-free alert to production or sandbox", async () => {
    const { calls, fetchImpl } = captureFetch();
    const sign = vi.fn(async () => "hdr.pay.sig");
    const client = createApnsClient({ fetchImpl, sign, now: () => 1_700_000_000_000 });
    const wake = { eventId: "ab".repeat(32), recipient: "cd".repeat(32) };
    await client.send(creds, { kind: "alert", deviceToken: token, environment: "production", bundleId: WATCH_BUNDLE_ID, ...wake });
    await client.send(creds, { kind: "alert", deviceToken: token, environment: "sandbox", bundleId: WATCH_BUNDLE_ID, ...wake });

    expect(calls[0].url).toBe(`https://api.push.apple.com/3/device/${token}`);
    expect(calls[1].url).toBe(`https://api.sandbox.push.apple.com/3/device/${token}`);
    for (const call of calls) {
      const headers = call.init.headers as Record<string, string>;
      expect(headers.authorization).toBe("bearer hdr.pay.sig");
      expect(headers["apns-push-type"]).toBe("alert");
      expect(headers["apns-priority"]).toBe("10");
      expect(headers["apns-topic"]).toBe(WATCH_BUNDLE_ID);
      expect(call.init.body).toBe(JSON.stringify(approvalWakePayload(wake.eventId, wake.recipient)));
      const parsed = JSON.parse(String(call.init.body)) as ReturnType<typeof approvalWakePayload>;
      expect(parsed.aps).toEqual(APNS_WAKE.aps);
      expect(parsed.watchifier).toBe("wake");
      expect(parsed.courier_bridge).toBe("wake");
      expect(parsed.dpyc).toEqual(wake);
    }
    expect(sign).toHaveBeenCalledTimes(1);
  });

  it("refreshes the ES256 JWT after 50 minutes", async () => {
    let nowMs = 1_700_000_000_000;
    const sign = vi.fn(async () => `tok-${sign.mock.calls.length}`);
    const client = createApnsClient({
      fetchImpl: async () => new Response(null, { status: 200 }),
      sign,
      now: () => nowMs,
    });
    const target = {
      kind: "alert" as const,
      deviceToken: token,
      environment: "production" as const,
      bundleId: WATCH_BUNDLE_ID,
      eventId: "11".repeat(32),
      recipient: "22".repeat(32),
    };
    await client.send(creds, target);
    await client.send(creds, target);
    nowMs += JWT_TTL_SEC * 1000;
    await client.send(creds, target);
    expect(sign).toHaveBeenCalledTimes(2);
  });

  it("payload has no pubkey, npub, nonce, ciphertext, or operator", () => {
    expect(APNS_WAKE.aps.alert.title).toBe("Tollbooth DPYC...");
    expect(APNS_WAKE.aps.alert.body).toBe("Tap to review request");
    expect(APNS_WAKE.aps).not.toHaveProperty("category");
    const wire = JSON.parse(JSON.stringify(APNS_WAKE)) as { aps: { category?: string } };
    expect(wire.aps.category).toBeUndefined();
    expect(APNS_WAKE).toEqual({
      aps: {
        alert: { title: "Tollbooth DPYC...", body: "Tap to review request" },
        sound: "default",
      },
      watchifier: "wake",
      courier_bridge: "wake",
    });
    const encoded = JSON.stringify(APNS_WAKE);
    for (const secret of ["npub", "nonce", "ciphertext", "operator", "aabbcc", "sec-key"]) {
      expect(encoded.includes(secret)).toBe(false);
    }
  });

  it("sends a silent content-free background wake for Pricing Studio", async () => {
    const { calls, fetchImpl } = captureFetch();
    const client = createApnsClient({
      fetchImpl,
      sign: async () => "hdr.pay.sig",
      now: () => 1_700_000_000_000,
    });
    await client.send(creds, {
      kind: "background",
      deviceToken: token,
      environment: "sandbox",
      bundleId: IOS_BUNDLE_ID,
    });
    expect(calls).toHaveLength(1);
    expect(calls[0].url).toBe(`https://api.sandbox.push.apple.com/3/device/${token}`);
    const headers = calls[0].init.headers as Record<string, string>;
    expect(headers.authorization).toBe("bearer hdr.pay.sig");
    expect(headers["apns-push-type"]).toBe("background");
    expect(headers["apns-priority"]).toBe("5");
    expect(headers["apns-topic"]).toBe(IOS_BUNDLE_ID);
    expect(calls[0].init.body).toBe(JSON.stringify(APNS_BACKGROUND_WAKE));
    const parsed = JSON.parse(String(calls[0].init.body)) as typeof APNS_BACKGROUND_WAKE;
    expect(parsed).toEqual({
      aps: { "content-available": 1 },
      courier_bridge: "wake",
      reason: "payment_approval_consent",
    });
    expect(parsed).not.toHaveProperty("watchifier");
    expect(parsed).not.toHaveProperty("dpyc");
    expect(parsed.aps).not.toHaveProperty("alert");
    expect(parsed.aps).not.toHaveProperty("sound");
    const encoded = String(calls[0].init.body);
    for (const secret of ["npub", "nonce", "ciphertext", "operator", token]) {
      expect(encoded.includes(secret)).toBe(false);
    }
  });

  it("signs an ES256 JWT with crypto.subtle", async () => {
    const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]) as CryptoKeyPair;
    const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey) as ArrayBuffer);
    let binary = "";
    for (const byte of pkcs8) binary += String.fromCharCode(byte);
    const pem = `-----BEGIN PRIVATE KEY-----\n${btoa(binary)}\n-----END PRIVATE KEY-----\n`;
    const jwt = await signEs256Jwt({ keyP8: pem, keyId: "KEYID12345", teamId: "TEAMID1234" }, 1_700_000_000);
    const [h, p, s] = jwt.split(".");
    const decode = (part: string) => {
      const pad = part.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (part.length % 4)) % 4);
      return JSON.parse(atob(pad));
    };
    expect(decode(h)).toEqual({ alg: "ES256", kid: "KEYID12345" });
    expect(decode(p)).toEqual({ iss: "TEAMID1234", iat: 1_700_000_000 });
    const padded = s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4);
    const sig = Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
    const ok = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      pair.publicKey,
      sig,
      new TextEncoder().encode(`${h}.${p}`),
    );
    expect(ok).toBe(true);
  });
});
