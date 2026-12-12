import { JWT_TTL_SEC, type PushTarget } from "./types";

/** Fixed wake. Identity, scope, npub, nonce, and ciphertext are not fields here. */
export const APNS_WAKE = {
  aps: {
    alert: { title: "Allow Access", body: "Tap to review request" },
    category: "courier-proof-approval",
    sound: "default",
  },
  watchifier: "wake",
  courier_bridge: "wake",
} as const;

export interface ApnsCredentials {
  keyP8: string;
  keyId: string;
  teamId: string;
}

export interface ApnsClientOptions {
  fetchImpl?: typeof fetch;
  now?: () => number;
  sign?: (creds: ApnsCredentials, iat: number) => Promise<string>;
}

const utf8 = (value: string) => new TextEncoder().encode(value);

function b64url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/g, "");
}

function pkcs8FromPem(pem: string): Uint8Array {
  const b64 = pem.replace(/-----[A-Z0-9 ]+-----/g, "").replace(/\s+/g, "");
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

export async function signEs256Jwt(creds: ApnsCredentials, iat: number): Promise<string> {
  const key = await crypto.subtle.importKey(
    "pkcs8",
    pkcs8FromPem(creds.keyP8),
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  );
  const signingInput = `${b64url(utf8(JSON.stringify({ alg: "ES256", kid: creds.keyId })))}.${b64url(utf8(JSON.stringify({ iss: creds.teamId, iat })))}`;
  const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, utf8(signingInput));
  return `${signingInput}.${b64url(new Uint8Array(signature))}`;
}

export function apnsHost(environment: PushTarget["environment"]): string {
  return environment === "sandbox" ? "https://api.sandbox.push.apple.com" : "https://api.push.apple.com";
}

export function createApnsClient(options: ApnsClientOptions = {}) {
  const fetchImpl = options.fetchImpl ?? fetch;
  const now = options.now ?? (() => Date.now());
  const sign = options.sign ?? signEs256Jwt;
  let cache: { token: string; until: number; keyId: string } | null = null;

  return {
    async send(creds: ApnsCredentials, target: PushTarget): Promise<void> {
      const iat = Math.floor(now() / 1000);
      if (!cache || cache.until <= iat || cache.keyId !== creds.keyId) {
        cache = { token: await sign(creds, iat), until: iat + JWT_TTL_SEC, keyId: creds.keyId };
      }
      const response = await fetchImpl(`${apnsHost(target.environment)}/3/device/${target.deviceToken}`, {
        method: "POST",
        headers: {
          authorization: `bearer ${cache.token}`,
          "apns-topic": target.bundleId,
          "apns-push-type": "alert",
          "apns-priority": "10",
        },
        body: JSON.stringify(APNS_WAKE),
      });
      await response.body?.cancel();
      if (!response.ok) throw new Error(`apns ${response.status}`);
    },
  };
}
