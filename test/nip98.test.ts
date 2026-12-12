import { describe, expect, it } from "vitest";
import { bytesToHex, signNostrEvent, verifyEventSignature, verifyNip98 } from "../src/nip98";
import { NIP98_KIND } from "../src/types";
import { authHeader, authed, keypair } from "./support";

const URL = "https://watch.example/register";

describe("NIP-98", () => {
  it("accepts a fresh signature and returns the signer's pubkey", async () => {
    const { sk, pk } = keypair();
    const now = 1_700_000_000;
    const request = authed(URL, "POST", sk, { deviceToken: "ab".repeat(32) }, now);
    const result = await verifyNip98(request, now);
    expect(result).toEqual({ ok: true, pubkey: pk });
  });

  it("rejects a bad signature", async () => {
    const { sk } = keypair();
    const event = signNostrEvent({
      kind: NIP98_KIND,
      created_at: 1_700_000_000,
      tags: [["u", URL], ["method", "POST"]],
      content: "",
    }, sk);
    event.sig = `${event.sig.slice(0, -1)}${event.sig.endsWith("0") ? "1" : "0"}`;
    const request = new Request(URL, {
      method: "POST",
      headers: { Authorization: `Nostr ${btoa(JSON.stringify(event))}` },
    });
    expect(await verifyNip98(request, event.created_at)).toEqual({ ok: false, error: "bad signature" });
    expect(verifyEventSignature(event)).toBe(false);
  });

  it("rejects a mismatched method or URL", async () => {
    const { sk } = keypair();
    const now = 1_700_000_000;
    const header = authHeader(sk, URL, "POST", now);
    const wrongMethod = new Request(URL, { method: "DELETE", headers: { Authorization: header } });
    const wrongUrl = new Request("https://watch.example/pending", { method: "POST", headers: { Authorization: header } });
    expect(await verifyNip98(wrongMethod, now)).toEqual({ ok: false, error: "method mismatch" });
    expect(await verifyNip98(wrongUrl, now)).toEqual({ ok: false, error: "url mismatch" });
  });

  it("rejects timestamps outside ±60 seconds and accepts the boundary", async () => {
    const { sk, pk } = keypair();
    const now = 1_700_000_000;
    const at = (createdAt: number) => verifyNip98(authed(URL, "GET", sk, undefined, createdAt), now);
    expect(await at(now - 61)).toEqual({ ok: false, error: "stale authorization" });
    expect(await at(now + 61)).toEqual({ ok: false, error: "stale authorization" });
    expect(await at(now - 60)).toEqual({ ok: true, pubkey: pk });
    expect(await at(now + 60)).toEqual({ ok: true, pubkey: pk });
  });

  it("rejects a missing header and a payload hash that does not match the body", async () => {
    expect(await verifyNip98(new Request(URL))).toEqual({ ok: false, error: "missing authorization" });
    const { sk } = keypair();
    const now = 1_700_000_000;
    const event = signNostrEvent({
      kind: NIP98_KIND,
      created_at: now,
      tags: [["u", URL], ["method", "POST"], ["payload", "00".repeat(32)]],
      content: "",
    }, sk);
    const request = new Request(URL, {
      method: "POST",
      headers: { Authorization: `Nostr ${btoa(JSON.stringify(event))}` },
      body: "not-the-hashed-body",
    });
    expect(await verifyNip98(request, now)).toEqual({ ok: false, error: "payload mismatch" });
    expect(bytesToHex(new Uint8Array([1]))).toBe("01");
  });
});
