# Roviix Relay

English · [简体中文](README.zh-CN.md) · [Run both services](../README.md)

The relay connects devices over WebSocket. It forwards encrypted frames, queues eligible messages until acknowledgement or expiry and can send wake-up notifications. It has no conversation archive.

## Run locally

Use Node.js 22 from this directory. Set `HOST` explicitly for a local test. The standalone relay otherwise listens on all interfaces.

```sh
npm ci
npm test
HOST=127.0.0.1 PORT=8787 npm start
```

In another terminal, run `curl -fsS http://127.0.0.1:8787/healthz`. The response includes `caps`, persistence settings, queue sizes and drop counts. Restrict access to this endpoint if you want to keep operational details private.

## Remote access

The relay speaks plain WebSocket. With the [Compose configuration](../compose.yaml), a Caddy server on the same host can provide TLS for both services. Point your DNS records at the host and replace the example domains.

```caddyfile
relay.example.com {
    reverse_proxy 127.0.0.1:8787
}

pds.example.com {
    reverse_proxy 127.0.0.1:8790
}
```

Keep the PDS private during [initial registration](../pds/README.md). For a trusted proxy that sets `X-Forwarded-For`, use `TRUST_PROXY=1` as in Compose. Keep direct access to the backend restricted. Without a trusted proxy, leave this option off. Review access logs separately.

## Delivery and limits

A device declares its peers in `hello`. Sending a frame also adds the recipient to the sender's known peers. Ordinary traffic requires a sender known to the recipient. Pairing envelopes from unknown senders can be forwarded live without queueing or push.

- `exp` is an expiry time in Unix seconds. Omit it for 15 minutes of storage. The maximum is 72 hours. `exp: 0` or `pri: 0` requests live delivery only.
- An acknowledgement covers frames from the same sender through the given sequence number. A newer frame with the same sender, recipient and `slot` replaces the older one. Frames with `pri: 1` are discarded first under pressure.
- Delivery can be interrupted, delayed or repeated. A relay acknowledgement does not confirm that a command ran.

| Resource | Default |
| --- | --- |
| Mailbox per device | 256 frames or 1 MiB |
| Mailbox recipients per IP | 32 (`RELAY_MAILBOX_PER_IP`) |
| Total mailbox recipients | 1,024 (`RELAY_MAILBOX_RECIPIENTS`) |
| Total mailbox size | 16 MiB (`RELAY_MAILBOX_TOTAL_BYTES`) |
| Peers per device | 64 |
| Known device cleanup threshold | 16,384 (`RELAY_KNOWN_DEVICES`) |
| Connections per IP | 64 |
| Frames per connection | 6,000 per minute, burst of 1,200 |
| Frame size | 256 KiB, WebSocket hard limit of 1 MiB |

The cleanup threshold can be exceeded by online devices, devices registered for push and devices with unexpired mail. The relay can evict an offline mailbox without push registration to make room for a registered device. Monitor memory and dropped frames.

## Data and persistence

The relay sees device IDs, peers, IP addresses, message sizes, timing, sequence numbers, expiration, routing and notification hints. It has no device keys to read encrypted content.

[Compose](../compose.yaml) stores push registrations and peer lists in `PUSH_TOKENS_FILE` and queued envelopes in `MAILBOX_FILE`. Restrict access to the volume and backups. Without these paths the corresponding state is lost on restart.

## Phone notifications

- iOS push and Live Activities need APNs credentials authorized for the client app. Configure `APNS_BUNDLE_ID`, `APNS_TEAM_ID`, `APNS_KEY_ID` and `APNS_KEY_FILE` only for an app you control. The official app's credentials are not distributed.
- Android supports `FCM_SERVICE_ACCOUNT_FILE` for a matching Firebase project or a registered UnifiedPush endpoint. Set `UNIFIED_PUSH=0` to disable UnifiedPush.
- Mount key files read-only, outside the build context. Push providers can see delivery metadata. When the encrypted payload does not fit, the device may receive a generic notification.

Live connections and mailbox delivery work independently of notifications. See [relay.mjs](relay.mjs) for the implementation.
