# Pocket Relay Push

Push notifications for [Hermex](https://github.com/uzairansaruzi/hermex), the iPhone client for a self-hosted Hermes agent. Two pieces, one repo:

- `plugin/` — a `hermes-agent` platform plugin (`hermex`). On each turn boundary it posts a sealed, content-free-by-default event to the relay. Previews are encrypted on the host with AES-256-GCM; plaintext never leaves the machine. Install identifier: `https://github.com/yashiels/pocket-relay-push.git/plugin`.
- [`relay/`](relay/README.md) — an open-source relay on a Cloudflare Worker with KV. It fans events out to paired iPhones over APNs and stores devices under a hash of the install key, never the key or any plaintext. This fork serves Pocket Relay at `https://relay.pocketrelay.dev`; the original relay and plugin are by Uzair Ansar.

Design and decisions live in the Hermex issue tracker: the push epic is [hermex#490](https://github.com/uzairansaruzi/hermex/issues/490). The plugin is [hermex#555](https://github.com/uzairansaruzi/hermex/issues/555) and the relay is [hermex#556](https://github.com/uzairansaruzi/hermex/issues/556).

MIT licensed.
