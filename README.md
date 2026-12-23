# Tollbooth Watchifier

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

Standalone APNs approval-wake bridge and HTTPS ciphertext relay for Pricing Studio Watch (`com.tollbooth.dpyc.PricingStudio.watchkitapp`), plus a silent iOS/iPadOS wake so Pricing Studio (`com.tollbooth.dpyc.PricingStudio`) can drain a Watch `payment_approval_consent` without waiting for foreground open or `BGAppRefresh`.

The bridge never holds a Nostr private key. It sees only what a public relay already sees: a recipient `#p` pubkey, an opaque kind-1059 gift wrap, the outer tag `#t: dpyc-approval`, and a timestamp. Ordinary DMs do not wake the Watch. watchOS reaches the bridge over HTTPS only (TN3135 — no Watch WebSockets).

## Architecture

```
Nostr relays                         Watchifier                         Apple Watch
wss://relay.primal.net  --kind 1059-->  Durable Object  --APNs alert-->  tap to review
wss://relay.damus.io       #p + #t      (one hub)            (no content)
wss://nos.lol            dpyc-approval        |
                                              |  GET /pending   ciphertext stays encrypted
                                              |  POST /publish  ["EVENT", signed wrap]
                                              |       |
                                              |       +-- silent APNs background --> iPhone / iPad
                                         Watch HTTPS                         drain relays, pay
```

One Durable Object, `WATCHIFIER_HUB`, holds every registration. Relay sockets subscribe only to:

```json
{ "kinds": [1059], "#p": ["<registered pubkeys>"], "#t": ["dpyc-approval"] }
```

A matching wrap sends **one** high-priority alert per registered Watch token of each matching `#p` patron. The alert is unchanged so an older Watch build still shows it. `dpyc` is extra; builds that do not read it ignore the key.

```json
{
  "aps": {
    "alert": { "title": "Tollbooth DPYC...", "body": "Tap to review request" },
    "sound": "default"
  },
  "watchifier": "wake",
  "courier_bridge": "wake",
  "dpyc": {
    "eventId": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "recipient": "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
  }
}
```

| `dpyc` field | Format | Same value as |
| --- | --- | --- |
| `eventId` | 64-character lowercase hex | `GET /pending` → `events[].id`, which Pricing Studio Watch decodes as `WatchifierWrappedEvent.id` |
| `recipient` | 64-character lowercase hex pubkey | the NIP-98 pubkey stored at `POST /register` (the Watch does not send an npub; `WatchifierClient.register` sends the device token, environment, bundle id, and relays) |

`recipient` is the `#p` tag that selected that registration. A device token registered for several recipients gets one push per match, and each push names the recipient that matched. The alert text still has no npub, nonce, scope, or ciphertext. The Watch then calls `GET /pending` for the raw gift wrap and `POST /publish` to hand an already-signed reply to a pinned `wss://` relay.

When that publish is a kind-1059 wrap whose `#p` names a patron who registered an iPhone or iPad token, Watchifier also sends one silent background push per such token. Apple requires `apns-push-type: background` and `apns-priority: 5`. The body is the content-free Courier Bridge wake Pricing Studio already accepts in `didReceiveRemoteNotification`:

```json
{
  "aps": { "content-available": 1 },
  "courier_bridge": "wake",
  "reason": "payment_approval_consent"
}
```

`watchifier` and `dpyc` stay off this payload: Pricing Studio rejects unknown root keys. APNs failure is logged and does not change the `/publish` receipt. Watch tokens are not sent this background push, and iOS/iPadOS tokens are not sent the Watch alert.

Relay sockets reconnect when they close or error, waiting 1s, then 2s, 4s, and so on up to 60s. A 5-minute alarm is the safety net: it prunes pending wraps and reopens sockets after the Durable Object is evicted. The alarm is set on the first registration, it is not moved on later requests, and it is not scheduled again once the last registration is gone.

Every route except `GET /health` requires a [NIP-98](https://github.com/nostr-protocol/nips/blob/master/98.md) header, `Authorization: Nostr <base64-json>` (`kind: 27235`). The signature is checked with Schnorr/secp256k1. `u` must be the absolute request URL, `method` must match, and `created_at` must be within ±60 seconds. The patron id is `event.pubkey` from that verified event. Patron A cannot read, register, delete, or clear pending events for patron B.

| Method | Path | Body / query | Result |
| --- | --- | --- | --- |
| `GET` | `/health` | — | `{ ok, service }` |
| `POST` | `/register` | `deviceToken` or `device_token`, optional `environment`, `bundleId` or `bundle_id` or `topic`, `platform`, `relays` | stores the token under the verified pubkey and refreshes the relay subscription |
| `DELETE` | `/register` | optional `?deviceToken=`, or JSON `deviceToken` or `device_token` | drops that token, or every token and the pending cache when the query and the token are both omitted |
| `GET` | `/pending` | — | `{ events }` of raw kind-1059 wraps from the last 15 minutes |
| `POST` | `/publish` | `event`, `relay`, optional `resolveEventId` or `resolve_event_id` | publishes `["EVENT", event]` to that `wss://` relay. A 64-char hex id drops that pending wrap on `OK`. `true` or `false` publishes without naming a wrap. Answers `{ ok, event_id, relay }`. After `OK`, a kind-1059 `#p` that matches a registered patron sends the silent iOS/iPadOS wake above |

CamelCase and snake_case are both accepted on those fields. When both names are present they must match (device tokens and event ids ignore case) and the camelCase value is used. `resolve_event_id: true` is what Pricing Studio Watch sends; it is not an event id.

### iPhone and iPad registration

Watch clients omit `platform`. That stores a Watch token, same as today. Pricing Studio on iPhone or iPad registers its own APNs token with NIP-98 as the patron pubkey:

```json
{
  "deviceToken": "<64+ hex chars, even length>",
  "platform": "ios",
  "environment": "sandbox",
  "bundleId": "com.tollbooth.dpyc.PricingStudio",
  "relays": ["wss://relay.primal.net"]
}
```

| Field | Required | Values |
| --- | --- | --- |
| `deviceToken` / `device_token` | yes | hex APNs token |
| `platform` | no | `watchos` (default), `ios`, `ipados` |
| `environment` | no | `production` (default), `sandbox`, or `development` (stored as `sandbox`) |
| `bundleId` / `bundle_id` / `topic` | no | APNs topic. Watch default: `com.tollbooth.dpyc.PricingStudio.watchkitapp`. iOS/iPadOS default: `com.tollbooth.dpyc.PricingStudio` |
| `relays` | no | `wss://` URLs this hub should subscribe to |

`DELETE /register` is unchanged: name the token to drop one device, or omit it to drop every token for that patron. A stored row with no `platform` is treated as `watchos`.

`relay` must be `wss://`. `localhost`, loopback, and private IP literals are rejected.

## Shared deployment

This is the deployment Lonnie runs for the official Watch build. It follows the same Cloudflare shape as [tollbooth-shortlinks](https://github.com/lonniev/tollbooth-shortlinks): `wrangler.toml`, secrets outside git, and `.github/workflows/deploy-worker.yml` on `main`.

The workflow needs repo secrets `CLOUDFLARE_API_TOKEN` (Workers Scripts edit) and `CLOUDFLARE_ACCOUNT_ID`. APNs secrets are stored on the Worker, not in GitHub. A code deploy does not clear them.

```bash
npm ci
npx wrangler login

# Paste the PKCS#8 PEM, or: npx wrangler secret put APNS_KEY_P8 < AuthKey_XXXXXXXXXX.p8
npx wrangler secret put APNS_KEY_P8
npx wrangler secret put APNS_KEY_ID
npx wrangler secret put APNS_TEAM_ID
npx wrangler secret put APNS_DEFAULT_BUNDLE_ID
# value: com.tollbooth.dpyc.PricingStudio.watchkitapp

npx wrangler secret put NOSTR_RELAYS
# value: wss://relay.primal.net,wss://relay.damus.io,wss://nos.lol

npx wrangler deploy
```

`APNS_KEY_P8` is the Apple auth key for the team that signs `com.tollbooth.dpyc.PricingStudio.watchkitapp`. Pushes to that binary only succeed with that team's key. `NOSTR_RELAYS` and `APNS_DEFAULT_BUNDLE_ID` have the defaults above when the secret is unset.

To pin a hostname the way shortlinks pins `go.tollbooth-dpyc.com`, set `routes` in `wrangler.toml` and `workers_dev = false`, then deploy again.

## Patron self-hosting

A patron can run the same Worker in their own Cloudflare account. The Watch's bridge base URL must point at that deployment (`https://tollbooth-watchifier.<account>.workers.dev`, or a custom domain).

```bash
git clone https://github.com/lonniev/tollbooth-watchifier.git
cd tollbooth-watchifier
npm ci
npx wrangler login
npx wrangler secret put APNS_KEY_P8
npx wrangler secret put APNS_KEY_ID
npx wrangler secret put APNS_TEAM_ID
npx wrangler secret put APNS_DEFAULT_BUNDLE_ID
npx wrangler secret put NOSTR_RELAYS
npx wrangler deploy
```

Use your own Apple key, team id, and bundle id when the Watch binary is signed by you. The official Pricing Studio Watch build will not accept pushes from a different Apple team.

Local development reads `.dev.vars` (gitignored) with the same names. `npm test` and `npm run typecheck` do not need those secrets.

## Development

```bash
npm ci
npm test
npm run typecheck
npx wrangler dev
```

## License

Apache-2.0. See [LICENSE](LICENSE). Copyright 2026 Lonnie VanZandt.
