import { schnorr } from "@noble/curves/secp256k1";
import { sha256 } from "@noble/hashes/sha256";
import { NIP98_KIND, NIP98_SKEW_SEC, type NostrEvent } from "./types";

const HEX64 = /^[0-9a-f]{64}$/;
const HEX128 = /^[0-9a-f]{128}$/;

export type AuthResult =
  | { ok: true; pubkey: string }
  | { ok: false; error: string; pubkeyPrefix: string | null };

const utf8 = (value: string) => new TextEncoder().encode(value);

export function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (const byte of bytes) hex += byte.toString(16).padStart(2, "0");
  return hex;
}

export function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function eventDigest(event: Pick<NostrEvent, "pubkey" | "created_at" | "kind" | "tags" | "content">): Uint8Array {
  return sha256(utf8(JSON.stringify([0, event.pubkey, event.created_at, event.kind, event.tags, event.content])));
}

/** True when `id` and `sig` commit to this event under the event's own pubkey. */
export function verifyEventSignature(event: NostrEvent): boolean {
  try {
    const pubkey = event.pubkey?.toLowerCase();
    const id = event.id?.toLowerCase();
    const sig = event.sig?.toLowerCase();
    if (!HEX64.test(pubkey) || !HEX64.test(id) || !HEX128.test(sig)) return false;
    if (typeof event.created_at !== "number" || !Array.isArray(event.tags) || typeof event.content !== "string") return false;
    const digest = eventDigest({ ...event, pubkey });
    if (bytesToHex(digest) !== id) return false;
    return schnorr.verify(hexToBytes(sig), digest, hexToBytes(pubkey));
  } catch {
    return false;
  }
}

export function signNostrEvent(
  partial: Omit<NostrEvent, "id" | "sig" | "pubkey">,
  secretKey: Uint8Array,
): NostrEvent {
  const pubkey = bytesToHex(schnorr.getPublicKey(secretKey));
  const draft = { ...partial, pubkey };
  const id = bytesToHex(eventDigest(draft));
  const sig = bytesToHex(schnorr.sign(hexToBytes(id), secretKey));
  return { ...draft, id, sig };
}

function tag(event: NostrEvent, name: string): string | undefined {
  return event.tags.find((entry) => entry[0] === name)?.[1];
}

/** First 12 hex chars of a claimed pubkey. Non-hex or missing values stay out of logs. */
export function claimedPubkeyPrefix(pubkey: unknown): string | null {
  if (typeof pubkey !== "string") return null;
  const prefix = /^[0-9a-f]{12}/i.exec(pubkey);
  return prefix ? prefix[0].toLowerCase() : null;
}

function rejectAuth(error: string, pubkey?: unknown): AuthResult {
  return { ok: false, error, pubkeyPrefix: claimedPubkeyPrefix(pubkey) };
}

function decodeEvent(token: string): NostrEvent | null {
  try {
    const pad = token.replace(/-/g, "+").replace(/_/g, "/");
    const padded = pad + "=".repeat((4 - (pad.length % 4)) % 4);
    const parsed = JSON.parse(atob(padded)) as NostrEvent;
    return parsed && typeof parsed === "object" ? parsed : null;
  } catch {
    return null;
  }
}

/**
 * NIP-98 (`kind: 27235`). The patron pubkey is taken only from the verified
 * event — callers must not trust a pubkey supplied any other way.
 * `u` must equal the absolute request URL (query string included).
 */
export async function verifyNip98(request: Request, nowSec = Math.floor(Date.now() / 1000)): Promise<AuthResult> {
  const header = request.headers.get("Authorization")?.trim() ?? "";
  const token = /^Nostr\s+(\S+)$/i.exec(header)?.[1];
  if (!token) return rejectAuth("missing authorization");
  const event = decodeEvent(token);
  const claimed = event && typeof event === "object" ? event.pubkey : undefined;
  if (!event || !verifyEventSignature(event)) return rejectAuth("bad signature", claimed);
  if (event.kind !== NIP98_KIND) return rejectAuth("bad signature", claimed);
  if (Math.abs(nowSec - event.created_at) > NIP98_SKEW_SEC) return rejectAuth("stale authorization", claimed);

  const signedUrl = tag(event, "u");
  let signedHref: string | undefined;
  let requestHref: string;
  try {
    signedHref = signedUrl ? new URL(signedUrl).href : undefined;
    requestHref = new URL(request.url).href;
  } catch {
    return rejectAuth("url mismatch", claimed);
  }
  if (signedHref !== requestHref) return rejectAuth("url mismatch", claimed);
  if ((tag(event, "method") ?? "").toUpperCase() !== request.method.toUpperCase()) {
    return rejectAuth("method mismatch", claimed);
  }

  const payload = tag(event, "payload");
  if (payload !== undefined) {
    const digest = bytesToHex(sha256(new Uint8Array(await request.clone().arrayBuffer())));
    if (digest !== payload.toLowerCase()) return rejectAuth("payload mismatch", claimed);
  }
  return { ok: true, pubkey: event.pubkey.toLowerCase() };
}
