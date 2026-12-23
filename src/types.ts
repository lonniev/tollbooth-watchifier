/** Ciphertext-only approval wake bridge. No nsec, no decrypted DM, ever. */

export const SERVICE = "tollbooth-watchifier";
export const WATCH_BUNDLE_ID = "com.tollbooth.dpyc.PricingStudio.watchkitapp";
/** Pricing Studio on iPhone and iPad. APNs topic for the silent background wake. */
export const IOS_BUNDLE_ID = "com.tollbooth.dpyc.PricingStudio";
export const APPROVAL_TAG = "dpyc-approval";
export const GIFT_WRAP_KIND = 1059;
export const NIP98_KIND = 27235;
export const NIP98_SKEW_SEC = 60;
export const PENDING_TTL_MS = 15 * 60 * 1000;
/** `seen:` retention cap. A NIP-40 expiration later than this is clipped. */
export const SEEN_MAX_MS = 24 * 60 * 60 * 1000;
export const JWT_TTL_SEC = 50 * 60;

export const DEFAULT_RELAYS = [
  "wss://relay.primal.net",
  "wss://relay.damus.io",
  "wss://nos.lol",
];

export interface NostrEvent {
  id: string;
  pubkey: string;
  created_at: number;
  kind: number;
  tags: string[][];
  content: string;
  sig: string;
}

export type ApnsEnvironment = "production" | "sandbox";

/**
 * `watchos` is the Watch alert token. `ios` and `ipados` are Pricing Studio
 * background-wake tokens. A stored row with no `platform` is a Watch token
 * from before this field existed.
 */
export type DevicePlatform = "watchos" | "ios" | "ipados";

export interface DeviceRecord {
  deviceToken: string;
  environment: ApnsEnvironment;
  bundleId: string;
  relays: string[];
  updatedAt: number;
  platform?: DevicePlatform;
}

export interface PendingRecord {
  event: NostrEvent;
  receivedAt: number;
}

/**
 * What a push is allowed to know. The gift-wrap content never crosses this
 * boundary.
 *
 * `alert` wakes the Watch. `eventId` and `recipient` name which pending wrap
 * to open. `background` is the silent iOS/iPadOS Courier Bridge wake: Pricing
 * Studio drains relays itself and pays a Watch `payment_approval_consent`.
 */
export type PushTarget =
  | {
    kind: "alert";
    deviceToken: string;
    environment: ApnsEnvironment;
    bundleId: string;
    /** Lowercase hex gift-wrap id. Same string as `GET /pending` `events[].id`. */
    eventId: string;
    /** Lowercase hex pubkey this push matched. NIP-98 registration id, not an npub. */
    recipient: string;
  }
  | {
    kind: "background";
    deviceToken: string;
    environment: ApnsEnvironment;
    bundleId: string;
  };

/**
 * Worker bindings. `WATCHIFIER_HUB` is the wrangler binding; everything else
 * is a secret set with `wrangler secret put` and is absent from the repo.
 */
export interface Env {
  WATCHIFIER_HUB: DurableObjectNamespace;
  APNS_KEY_P8: string;
  APNS_KEY_ID: string;
  APNS_TEAM_ID: string;
  APNS_DEFAULT_BUNDLE_ID?: string;
  NOSTR_RELAYS?: string;
}
