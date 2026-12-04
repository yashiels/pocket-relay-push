# Hermex relay

A Cloudflare Worker that relays the [plugin's sealed events](../plugin/README.md) to paired iPhones. Implements [hermex#556](https://github.com/uzairansaruzi/hermex/issues/556). Nothing here provisions or deploys itself during tests.

## Run locally

Requires Node 22 or newer (CI uses Node 24).

```sh
cd relay
npm ci
npm run check
npm run deploy:dry-run
npm run dev
```

Tests execute in Cloudflare's Workers runtime with local KV and Durable Objects. APNs calls are mocked; JWT tests generate disposable P-256 keys and verify the signatures with WebCrypto. No Apple or Cloudflare credentials are needed. A local dev server can use a gitignored `.dev.vars` containing `APNS_PRIVATE_KEY`, but tests do not need it. Never use a real install key in local URLs or logs.

## Storage and coordination

The public Worker validates requests, hashes the 64-character lowercase hexadecimal install capability with SHA-256, and forwards only the hash and parsed command to one Durable Object per install. The raw capability is never persisted or forwarded to APNs.

Device records live in the `hermex_relay` KV binding under `installs:<sha256(install_key)>:devices:<device_token>:<revision>`. Immutable revisions avoid KV's one-write-per-key-per-second limit. The Durable Object stores the authoritative device-to-revision index, activity tokens/timing, ten-minute receipts for banner events, and a time-ordered index of when each stored row is next due (`due:<ms>:<key>`), so no request or alarm lists every receipt or activity. Registry updates replace the pointer before removing the previous revision; deletion removes the pointer before deleting KV data. Beside each pointer the Durable Object keeps a SHA-256 digest of the record together with the revision it describes (`digest:<device_token>`), written in the same call and removed on revocation, so registering an identical record again writes nothing to KV. Fan-out never uses an eventually consistent KV list. An unavailable referenced KV record fails closed with a retryable 503.

Durable Objects are necessary because [KV is eventually consistent and limits writes to the same key](https://developers.cloudflare.com/kv/api/write-key-value-pairs/). They serialize registration, revocation, notification delivery, and alarms within each install, including concurrent requests at different edges. Each install has one persistent alarm, set to the earliest index entry: held activity updates flush at their exact due time and survive object eviction, while expiry sweeps round up to the next minute so a busy install's receipts share an alarm. There is no separate server to operate.

Limits per install: 32 devices, 64 activity registrations per device, 4,096 banner-event receipts during a ten-minute window (a counter row, not a list, enforces it). Activity registrations expire after eight hours; end markers after fifteen minutes. Expiry is exact on read; the alarm deletes expired rows in batches up to a minute later. The first alarm after an upgrade indexes state written by earlier versions and recounts receipts; its marker is an expired `event:` row that earlier versions delete, so the pass also reruns after a rollback and redeploy. A Worker interruption between a KV write and its index update can leave an unused KV revision; it cannot restore a revoked device. Such orphaned revisions may be removed during owner maintenance by comparing KV records with the durable device index.

## HTTP contract

Jarvis sends `POST /_beat` with `Authorization: Bearer <BEAT_TOKEN>`. Set the Worker secrets `BEAT_TOKEN` and `DISCORD_WEBHOOK` to authenticate beats and send Discord alerts. Every five minutes, the relay checks for a beat older than 35 minutes and alerts once until beats resume. Alerting is unarmed until the first beat.

All write bodies are JSON (`Content-Type: application/json`), capped at 16 KiB. HTTPS is required except on loopback. Routes return JSON and `Cache-Control: no-store`; they never redirect. The install key is the authentication capability: anyone holding it can manage that install. Device and activity tokens are lowercase even-length hex, 32–512 characters; session IDs are UTF-8 strings up to 256 characters, encoded as one URL path segment.

| Method | Route | Body |
| --- | --- | --- |
| POST | `/installs/{key}/devices` | `{device_token, bundle_id, environment, prefs?}` |
| DELETE | `/installs/{key}/devices/{device_token}` | None; idempotent |
| POST | `/installs/{key}/notify` | Plugin event, below |
| PUT | `/installs/{key}/devices/{device_token}/activities/{session_id}` | `{activity_token}`; device must be registered |
| DELETE | `/installs/{key}/devices/{device_token}/activities/{session_id}` | None; idempotent |
| GET | `/health` | None; liveness only, not an APNs credential check |

The only supported bundle ID is `com.yashiel.pocketrelay`; Live Activity topics are derived as `com.yashiel.pocketrelay.push-type.liveactivity`. `environment` is explicitly `sandbox` or `production`. The checked-in `APNS_HOST` pins both banners and Live Activities to production APNs; remove that override for per-device environment routing during local development. Register again to replace preferences or update the environment; an identical registration still returns `ok` but stores nothing. On a device token change, register the new token and delete the old one.

Device preference defaults:

```json
{
  "replies": true,
  "mute_subagents": true,
  "previews": true,
  "presence_suppression": false,
  "active_session_id": null,
  "active_until": 0
}
```

Presence suppression is opt-in. The foreground app can renew `active_until` (Unix seconds) using device registration; the relay caps it at two minutes from receipt. Only replies to that active session are suppressed. Approval, clarification, and error banners still request attention. Activity updates continue regardless of banner preferences.

Notifications use the authoritative V1 contract in [`plugin/hermex_push/payload.py`](../plugin/hermex_push/payload.py): `v`, `kind` (`reply`, `approval`, `clarify`, `turn_error`), `event_id`, `thread_id`, `collapse_id`, `session_id`, `source`, `is_subagent`, `sent_at`, `sealed`. IDs are 32-character hexadecimal HMACs. `sealed` is base64 or null. Progress uses `kind: progress` and `status`, `tool`, `tool_calls`, `started_at` instead of `sealed`/`collapse_id`. Tool names may contain letters, numbers, `_`, `.`, `:`, `/`, `-`; arguments/results are never accepted. Unknown kinds receive `200 {"result":"ignored"}` for forward compatibility. Known events with unsupported versions or extra plaintext fields are rejected.

A successful request returns 200 with `ok`, `accepted`, `deduplicated`, `ignored`, or `no_activity`. `no_activity` answers progress when no registered device has a Live Activity for its `session_id`; the plugin then slows that session's routine progress, and an older plugin reads it as success. Invalid requests return 400, oversized requests 413, unmatched routes 404, unsupported methods 405, registration limits 409, and receipt capacity 429. Transient storage/APNs errors and APNs configuration rejections return 503 so the plugin's retries can recover. Successful banner recipients are retained in the receipt and skipped on retries; a retried progress event skips devices whose activity already applied it. APNs invalid-token responses revoke only the affected device or activity.

## Delivery and iOS integration

[`src/policy.ts`](src/policy.ts) is the pure per-device policy. Replies use interruption level `active`; approval, clarification, and turn errors use `time-sensitive`. Every banner has `apns-collapse-id` and `aps.thread-id`, the generic alert “Hermex / New activity”, and `mutable-content: 1`. Routing fields outside `aps` are `v`, `kind`, `event_id`, `install_hash`, `session_id`, `source`, `is_subagent`, `sealed`. The notification extension uses `install_hash` to select its server-scoped preview key. Disabled previews omit ciphertext (`sealed: null`); oversized encrypted previews also fall back to a generic banner to stay within APNs' 4 KiB limit. `apns-expiration` lets APNs hold a banner for a phone that is offline, measured from the relay's clock: approvals for five minutes (the host's approval timeout), questions, replies and turn errors for an hour; APNs keeps only the latest one per app.

A registered activity suppresses reply and turn-error banners for its session; approval and clarification banners still go out (with the usual subagent and preview preferences), because the activity's `waiting` update is silent. Progress events store no receipt: each activity's latest `started_at`/`sent_at` pair orders them, an older pair is dropped, and an equal pair is a replay only when it repeats the event already sent or held, so a same-second status change still goes out. Routine progress is coalesced to the latest state at most once per second; status transitions bypass the hold at APNs priority 10, routine updates use priority 5. Every activity push sets a fifteen-minute stale date. `done` and `failed` send `event: end`, which APNs holds for an offline phone until that stale date; all others send `update` with `apns-expiration: 0`, so APNs never stores them. The `end` carries a `dismissal-date` five minutes out for `done` and thirty seconds for `failed`, matching the app's own local end. The run's end alerts once in place of the banner the activity replaced: before the `end`, and awaited so the relay sends them in order, the device gets an `update` with the same final state, held the same way, plus `alert` “Hermex” / `loc-key` `Response complete` or `Response failed` and `sound: default`. `done` alerts under the reply rules (Replies on, not a muted subagent, not presence-suppressed); `failed` only under the subagent mute. A device that should not alert gets only the silent `end`. The alert is reserved before it is sent, so a plugin retry after a failed `end` sends only the `end`. APNs stores only the latest push for an offline phone, so a phone that is offline when the run ends gets the `end` without the alert. The plugin reports an interrupted turn as `done`, so a run stopped from another device alerts `Response complete`. The iOS app bundles both loc-keys in all its languages. The topic is `<bundle_id>.push-type.liveactivity`. There is no push-to-start.

The iOS activity's Codable content state must match this wire shape (the iOS implementation is a separate slice):

```json
{
  "v": 1,
  "status": "running",
  "tool": "terminal",
  "tool_calls": 3,
  "started_at": 1800000000,
  "updated_at": 1800000042
}
```

Times are Unix seconds, status remains a string, tool is nullable. `updated_at` is when the relay sent this state, so the widget can say how fresh it is; ActivityKit does not expose the APNs `timestamp` to the widget. The phone should tolerate unknown versions/statuses. The relay retains a short completion marker because the plugin emits the end update before its reply. Deleting an ended activity erases its token but retains that marker; a new turn clears it. A subsequent turn needs a fresh phone-created activity/token. Deleting an active activity cancels pending progress and restores banners immediately.

Banner event receipts are reserved before sending, preventing concurrent or post-restart replays from repeating confirmed recipients. Like any external push API, there is no transaction spanning storage and APNs: a crash after reservation can lose a push, and a network timeout after Apple accepted a request can make a retry ambiguous. This is not an exactly-once delivery guarantee. Held progress gets up to two alarm retries; later status changes supersede stale held progress. APNs acceptance also does not prove device display.

## Owner provisioning and deployment checklist

These steps touch Apple credentials and the live Cloudflare account; the owner performs them or explicitly authorizes them. The implementation has not deployed a Worker, changed the existing KV namespace, uploaded a key, or sent a physical-device push.

1. Enable Push Notifications for `com.yashiel.pocketrelay` in Apple Developer team `3ZD88GJ8SJ`. Create an APNs signing key and keep its `.p8` outside this repository.
2. From `relay/`, run `npx wrangler kv namespace create hermex_relay`. Replace the account and KV namespace `REPLACE_ME` values in `wrangler.jsonc` with this owner's account and the returned namespace ID. Set `APNS_KEY_ID` to the matching Apple Key ID. `APNS_HOST` is `api.push.apple.com` for production tokens.
3. Keep the `INSTALLS` binding and the original `v1` SQLite migration. The first deployment creates the Durable Object namespace automatically; no separate create command or existing namespace ID is needed.
4. Run `npm ci` and `npm run check` before an authorized deployment. Set `APNS_PRIVATE_KEY` with `npx wrangler secret put APNS_PRIVATE_KEY < /absolute/private/path/AuthKey.p8`. Deploy using `npm run deploy` only when authorized.
5. Terraform owns `relay.pocketrelay.dev`. Keep routes and custom domains out of Wrangler. The plugin defaults to `https://relay.pocketrelay.dev`; `HERMEX_PUSH_RELAY_URL` can override it. Leave observability disabled: request URLs contain install capabilities, and device-management URLs contain device tokens. Do not enable URL/body logging or `wrangler tail` with real traffic.

### APNs environment check

Production/TestFlight tokens require production APNs. For a dedicated development test, use sandbox tokens and override `APNS_HOST` locally to `api.sandbox.push.apple.com`, or remove it to route by the registered environment. Inspect the built app's signed `aps-environment` entitlement: `development` maps to sandbox and `production` maps to production. The relay does not retry another host on an environment mismatch.

### Physical-device acceptance (still required)

- Pair a dedicated Debug app on a physical iPhone with `environment: sandbox`. Trigger one plugin reply while suspended, then while terminated; repeat on LAN and through the supported tunnel. Confirm exactly one generic/decrypted banner and correct session routing.
- Confirm `com.yashiel.pocketrelay` with its signed environment. Re-send the same `event_id` within ten minutes and observe no duplicate. Register two phones, revoke one, and verify only the remaining phone receives the next event.
- Start a phone-created activity and register its update token. Verify routine progress, immediate waiting/done/failed transitions, exactly one end alert and no duplicate banner, the finished activity leaving the Lock Screen at its dismissal date, and the stale state after fifteen minutes of silence. Confirm token deletion stops future updates.
- Capture a **synthetic** sealed event at the relay boundary in a local test (never dump real request URLs, tokens, or keys). Verify titles, bodies, profile, and request IDs exist only inside ciphertext. The checked-in sender/privacy tests inspect the outgoing payload without enabling production logging. Production packet capture has not been performed.

## Key rotation

For an APNs signing-key rotation, create the replacement in Apple Developer, retain the old key for rollback, update `APNS_KEY_ID` in the configuration and stage the matching new `APNS_PRIVATE_KEY` secret together before routing traffic to the new version. With Wrangler's version workflow, use `wrangler versions upload`, `wrangler versions secret put APNS_PRIVATE_KEY` on that latest version, then `wrangler versions deploy` after confirming both values belong to the same key. Verify a sandbox push and the required production topic, then revoke the old key in Apple Developer. Do not do a gradual split across mismatched credentials. JWTs are signed using WebCrypto ES256 and shared across installs in an isolate and cached for fifty minutes; a new deployment constructs fresh senders.

An install-key compromise is separate: generate a new pairing on the host, revoke devices under the old capability, and re-pair every phone. Preview-key rotation must be coordinated with the plugin and phone; the relay never receives or rotates that key. Removing a preview key without re-pairing prevents decryption.
