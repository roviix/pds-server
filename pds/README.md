# Roviix Personal Data Server

English · [简体中文](README.zh-CN.md) · [Run both services](../README.md)

Devices connect directly to the PDS over HTTP or HTTPS. It checks signatures and membership, stores encrypted objects and tracks versions. A successful write confirms storage. Only the receiving device can confirm that it read or acted on the data.

## Run locally

The server uses Node's built-in SQLite support. Use Node.js 22.13 or later in the 22.x line. No npm installation is needed.

```sh
npm test
PDS_DIR="$(mktemp -d)" HOST=127.0.0.1 PORT=8790 npm start
```

In another terminal, run `curl -fsS http://127.0.0.1:8790/healthz`. Use a persistent directory for real data. The [Compose configuration](../compose.yaml) mounts a named volume at `/data`.

## Initial registration

`PDS_NEW_HOMES=first` accepts the first valid device group on an empty store. Keep the endpoint private until your devices have registered. `closed` blocks new groups. Use `open` only if you intend to accept more groups. Existing members still need signed requests.

Use a [TLS reverse proxy](../relay/README.md#remote-access) for remote access. Preserve the exact path and query string. Keep clocks synchronized. Device requests sign the method, path with query, timestamp and body digest.

| Setting | Default | Purpose |
| --- | --- | --- |
| `PDS_QUOTA_BYTES` | 2 GiB | Base storage per group |
| `PDS_MEDIA_QUOTA_BYTES` | 8 GiB | Media storage per group |
| `PDS_OBJECT_MAX` | 16 MiB | Maximum object size |
| `PDS_MIN_FREE_BYTES` | 1 GiB | Disk space to reserve |

Self-hosting does not require a hosted subscription. Protect the whole data directory, including SQLite files, when backing it up. Stop writes before copying it. Keep recovery material separately.

## Code guide

- [HTTP routes and authorization](pds.mjs), [request signatures](auth.mjs) and [membership changes](members.mjs)
- [Signature checks](ed25519.mjs) and [optional quota grants](entitlement.mjs)
- [Storage](store.mjs), [project files](projects_v2.mjs) and [encrypted ledger](ledger_v1.mjs)
