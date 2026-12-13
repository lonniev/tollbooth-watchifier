import { describe, expect, it } from "vitest";
import { bytesToHex, claimedPubkeyPrefix, signNostrEvent, verifyEventSignature, verifyNip98 } from "../src/nip98";
import { NIP98_KIND } from "../src/types";
import { authHeader, authed, keypair } from "./support";

const URL = "https://watch.example/register";

function denied(error: string, pubkey?: string) {
  return { ok: false as const, error, pubkeyPrefix: claimedPubkeyPrefix(pubkey) };
}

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
    expect(await verifyNip98(request, event.created_at)).toEqual(denied("bad signature", event.pubkey));
    expect(verifyEventSignature(event)).toBe(false);
  });

  it("rejects a mismatched method or URL", async () => {
    const { sk, pk } = keypair();
    const now = 1_700_000_000;
    const header = authHeader(sk, URL, "POST", now);
    const wrongMethod = new Request(URL, { method: "DELETE", headers: { Authorization: header } });
    const wrongUrl = new Request("https://watch.example/pending", { method: "POST", headers: { Authorization: header } });
    expect(await verifyNip98(wrongMethod, now)).toEqual(denied("method mismatch", pk));
    expect(await verifyNip98(wrongUrl, now)).toEqual(denied("url mismatch", pk));
  });

  it("rejects timestamps outside ±60 seconds and accepts the boundary", async () => {
    const { sk, pk } = keypair();
    const now = 1_700_000_000;
    const at = (createdAt: number) => verifyNip98(authed(URL, "GET", sk, undefined, createdAt), now);
    expect(await at(now - 61)).toEqual(denied("stale authorization", pk));
    expect(await at(now + 61)).toEqual(denied("stale authorization", pk));
    expect(await at(now - 60)).toEqual({ ok: true, pubkey: pk });
    expect(await at(now + 60)).toEqual({ ok: true, pubkey: pk });
  });

  it("rejects a missing header and a payload hash that does not match the body", async () => {
    expect(await verifyNip98(new Request(URL))).toEqual(denied("missing authorization"));
    const { sk, pk } = keypair();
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
    expect(await verifyNip98(request, now)).toEqual(denied("payload mismatch", pk));
    expect(bytesToHex(new Uint8Array([1]))).toBe("01");
  });

  it("returns a 12-hex pubkey prefix for a bad signature and null when the header cannot be decoded", async () => {
    const { sk, pk } = keypair();
    const now = 1_700_000_000;
    const event = signNostrEvent({
      kind: NIP98_KIND,
      created_at: now,
      tags: [["u", URL], ["method", "POST"]],
      content: "",
    }, sk);
    event.pubkey = pk.toUpperCase();
    event.sig = `${event.sig.slice(0, -1)}${event.sig.endsWith("0") ? "1" : "0"}`;
    const header = `Nostr ${btoa(JSON.stringify(event))}`;
    const request = new Request(URL, { method: "POST", headers: { Authorization: header } });
    const result = await verifyNip98(request, now);
    expect(result).toEqual({ ok: false, error: "bad signature", pubkeyPrefix: pk.slice(0, 12) });
    expect(pk.slice(0, 12)).toHaveLength(12);

    expect(await verifyNip98(new Request(URL, { method: "GET" }))).toEqual(denied("missing authorization"));
    const malformed = new Request(URL, { headers: { Authorization: "Nostr not-valid-base64!!!" } });
    expect(await verifyNip98(malformed)).toEqual(denied("bad signature"));
    const bearer = new Request(URL, { headers: { Authorization: "Bearer secret-token" } });
    expect(await verifyNip98(bearer)).toEqual(denied("missing authorization"));

    const odd = { pubkey: { leak: "secret-object" }, sig: event.sig, id: event.id };
    const oddRequest = new Request(URL, {
      headers: { Authorization: `Nostr ${btoa(JSON.stringify(odd))}` },
    });
    expect(await verifyNip98(oddRequest, now)).toEqual(denied("bad signature"));
    expect(claimedPubkeyPrefix("abcd")).toBeNull();
    expect(claimedPubkeyPrefix(pk)).toBe(pk.slice(0, 12));
  });
});
