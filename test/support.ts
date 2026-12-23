import { schnorr, secp256k1 } from "@noble/curves/secp256k1";
import { bytesToHex, signNostrEvent } from "../src/nip98";
import { NIP98_KIND, type NostrEvent } from "../src/types";

export function keypair(): { sk: Uint8Array; pk: string } {
  const sk = secp256k1.utils.randomPrivateKey();
  return { sk, pk: bytesToHex(schnorr.getPublicKey(sk)) };
}

export function authHeader(sk: Uint8Array, url: string, method: string, createdAt = Math.floor(Date.now() / 1000)): string {
  const event = signNostrEvent({
    kind: NIP98_KIND,
    created_at: createdAt,
    tags: [["u", url], ["method", method]],
    content: "",
  }, sk);
  return `Nostr ${btoa(JSON.stringify(event))}`;
}

export function authed(url: string, method: string, sk: Uint8Array, body?: unknown, createdAt?: number): Request {
  return new Request(url, {
    method,
    headers: { Authorization: authHeader(sk, url, method, createdAt) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

/** Kind-1059 gift wrap. The author is a throwaway key; delivery is by `#p`. */
export function giftWrap(
  recipient: string,
  opts: { tag?: string; kind?: number; content?: string; idSalt?: string; expiration?: number | string } = {},
): NostrEvent {
  const author = keypair();
  const tags: string[][] = [["p", recipient], ["t", opts.tag ?? "dpyc-approval"]];
  if (opts.expiration !== undefined) tags.push(["expiration", String(opts.expiration)]);
  return signNostrEvent({
    kind: opts.kind ?? 1059,
    created_at: 1_700_000_000,
    tags,
    content: opts.content ?? `ciphertext-${opts.idSalt ?? "x"}`,
  }, author.sk);
}

export const TOKEN_A = "ab".repeat(32);
export const TOKEN_B = "cd".repeat(32);
export const TOKEN_C = "ef".repeat(32);
export const TOKEN_D = "12".repeat(32);
