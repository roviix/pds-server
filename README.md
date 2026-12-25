# Roviix Relay and Personal Data Server

English · [简体中文](README.zh-CN.md)

Run the services that deliver encrypted messages between Roviix devices and keep encrypted records available when a device is offline. You can run either service independently.

| Service | What it does | What the operator can see |
| --- | --- | --- |
| [Relay](relay/README.md) | Forwards WebSocket messages, queues eligible messages for up to 72 hours and can wake a phone. | IP addresses, device IDs, peer relationships, timing, sizes, delivery hints and registered push tokens. |
| [Personal Data Server (PDS)](pds/README.md) | Stores encrypted records, file chunks and wrapped keys. Checks device signatures, membership and versions. | Membership and roles, public keys, object IDs, versions, request times and sizes. |

Devices encrypt the content of conversations, approvals and files before sending it. Service operators can still observe metadata and disrupt delivery. The [protocol and test vectors](https://github.com/roviix/pds-server/tree/main/spec) describe what you can check. This repository covers the two servers. The Roviix apps, device software and hosted operations are outside its scope.

## Try both services locally

With Docker and Compose installed, run the following in a terminal.

```sh
git clone https://github.com/roviix/pds-server.git
cd pds-server
docker compose up -d --build
docker compose ps
curl -fsS http://127.0.0.1:8787/healthz
curl -fsS http://127.0.0.1:8790/healthz
```

Wait for both services to report `healthy`. Each endpoint should return JSON with `"ok":true`. Run `docker compose down` to stop the services and keep both data volumes.

## Before connecting devices

- [Compose](compose.yaml) publishes both ports on loopback. Use a TLS reverse proxy for remote access. Forward WebSocket upgrades and preserve the PDS request path and query exactly.
- **Restrict access during setup.** The default PDS accepts the first valid device group on an empty volume. Keep access private until your group is registered. Back up the volumes and protect your recovery material separately.
- Starting the servers leaves existing device settings unchanged. The desktop daemon accepts `roviix daemon --relay wss://relay.example.com`. In the current Mac and iPhone settings, entering a custom relay or PDS address is unavailable. Changing the relay does not move stored records.
- The official app's push credentials are not included. See [phone notifications](relay/README.md#phone-notifications) before relying on background alerts.

## Tests and reporting

Use Node.js 22.x (22.13 or newer) from the repository root.

```sh
(cd relay && npm ci && npm test)
(cd pds && npm test)
```

Read the [security policy](SECURITY.md) to report a problem privately. For connectors and examples, see [Roviix Community](https://github.com/roviix/community).

## License

Server code is licensed under [AGPL-3.0-only](LICENSE). The public protocol documents and test vectors in `spec/` are licensed under [Apache-2.0](https://github.com/roviix/pds-server/blob/main/spec/LICENSE).
