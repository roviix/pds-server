import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, createHmac, generateKeyPairSync, sign, X509Certificate } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer as createNetServer, connect as netConnect } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer as createTlsServer, connect as tlsConnect, TLSSocket } from "node:tls";
import { PassThrough } from "node:stream";
import WebSocket from "ws";
import { startServer, deviceId, deriveDoorSlug, parseTlsClientHello, expandTurnUrls, issueTurnIceServers } from "../relay.mjs";

function device() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pub = publicKey.export({ format: "der", type: "spki" }).subarray(-32);
  return { pub, privateKey, id: deviceId(pub) };
}

function connectWs(url, dev) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url);
    const inbox = [];
    const waiters = [];
    const push = (m) => {
      const w = waiters.shift();
      if (w) w(m);
      else inbox.push(m);
    };
    const next = () => (inbox.length ? Promise.resolve(inbox.shift()) : new Promise((r) => waiters.push(r)));
    ws.on("error", reject);
    ws.on("message", (raw) => {
      const m = JSON.parse(raw.toString());
      if (m.t === "challenge") {
        const msg = Buffer.concat([Buffer.from("roviix-relay-hello-v1"), Buffer.from(m.nonce)]);
        ws.send(
          JSON.stringify({
            t: "hello",
            id: dev.id,
            pub: dev.pub.toString("base64url"),
            sig: sign(null, msg, dev.privateKey).toString("base64url"),
            peers: [],
          }),
        );
        return;
      }
      if (m.t === "welcome") {
        resolve({ ws, next, onFrame: (fn) => ws.on("message", (r) => fn(JSON.parse(r.toString()))), welcome: m, send: (o) => ws.send(JSON.stringify(o)) });
        return;
      }
      push(m);
    });
  });
}

function makeSelfSignedCert(hostname) {
  const dir = mkdtempSync(join(tmpdir(), "roviix-door-cert-"));
  try {
    const keyPath = join(dir, "key.pem");
    const certPath = join(dir, "cert.pem");
    execFileSync(
      "openssl",
      [
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-keyout",
        keyPath,
        "-out",
        certPath,
        "-days",
        "1",
        "-nodes",
        "-subj",
        `/CN=${hostname}`,
        "-addext",
        `subjectAltName=DNS:${hostname}`,
      ],
      { stdio: "ignore" },
    );
    return {
      key: readFileSync(keyPath),
      cert: readFileSync(certPath),
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** 构造一条最小合法的 TLS ClientHello 握手体，用来测半包与跨记录分片。 */
function syntheticClientHello({ sni, alpn = [], paddingBytes = 0 }) {
  const exts = [];
  if (sni) {
    const hostBuf = Buffer.from(sni, "ascii");
    const entry = Buffer.alloc(3 + hostBuf.length);
    entry[0] = 0x00;
    entry.writeUInt16BE(hostBuf.length, 1);
    hostBuf.copy(entry, 3);
    const sniExt = Buffer.alloc(6 + entry.length);
    sniExt.writeUInt16BE(0x0000, 0);
    sniExt.writeUInt16BE(2 + entry.length, 2);
    sniExt.writeUInt16BE(entry.length, 4);
    entry.copy(sniExt, 6);
    exts.push(sniExt);
  }
  if (alpn.length > 0) {
    const items = alpn.map((p) => {
      const b = Buffer.from(p, "utf8");
      return Buffer.concat([Buffer.from([b.length]), b]);
    });
    const list = Buffer.concat(items);
    const alpnExt = Buffer.alloc(6 + list.length);
    alpnExt.writeUInt16BE(0x0010, 0);
    alpnExt.writeUInt16BE(2 + list.length, 2);
    alpnExt.writeUInt16BE(list.length, 4);
    list.copy(alpnExt, 6);
    exts.push(alpnExt);
  }
  if (paddingBytes > 0) {
    const padExt = Buffer.alloc(4 + paddingBytes);
    padExt.writeUInt16BE(0x0015, 0); // padding extension
    padExt.writeUInt16BE(paddingBytes, 2);
    exts.push(padExt);
  }
  const extBlock = Buffer.concat(exts);
  const body = Buffer.alloc(2 + 32 + 1 + 4 + 2 + 2 + extBlock.length);
  let p = 0;
  body.writeUInt16BE(0x0303, p);
  p += 2 + 32; // random zeroed
  body[p++] = 0; // session_id len
  body.writeUInt16BE(2, p);
  p += 2;
  body.writeUInt16BE(0x1301, p); // TLS_AES_128_GCM_SHA256
  p += 2;
  body[p++] = 1; // compression methods len
  body[p++] = 0; // null compression
  body.writeUInt16BE(extBlock.length, p);
  p += 2;
  extBlock.copy(body, p);

  const hs = Buffer.alloc(4 + body.length);
  hs[0] = 0x01; // ClientHello
  hs[1] = (body.length >> 16) & 0xff;
  hs[2] = (body.length >> 8) & 0xff;
  hs[3] = body.length & 0xff;
  body.copy(hs, 4);
  return hs;
}

function wrapTlsRecords(hs, splitAt = null) {
  const parts = splitAt ? [hs.subarray(0, splitAt), hs.subarray(splitAt)] : [hs];
  return Buffer.concat(
    parts.map((frag) => {
      const hdr = Buffer.from([0x16, 0x03, 0x01, (frag.length >> 8) & 0xff, frag.length & 0xff]);
      return Buffer.concat([hdr, frag]);
    }),
  );
}

test("parseTlsClientHello：逐字节半包、跨记录分片、ALPN 与非法明文识别", () => {
  const hs = syntheticClientHello({
    sni: "D-AbCdEf0123456789abcdef01.Door.Roviix.COM",
    alpn: ["acme-tls/1", "http/1.1"],
    paddingBytes: 1800,
  });
  // 切成两条 0x16 TLS 记录（模拟后量子大握手分片）
  const wire = wrapTlsRecords(hs, 700);
  for (const cut of [1, 4, 12, 705, wire.length - 1]) {
    assert.deepEqual(parseTlsClientHello(wire.subarray(0, cut)), { status: "need_more" });
  }
  const parsed = parseTlsClientHello(wire);
  assert.deepEqual(parsed, {
    status: "ok",
    sni: "d-abcdef0123456789abcdef01.door.roviix.com",
    alpn: ["acme-tls/1", "http/1.1"],
  });

  // 明文 HTTP 立即拒绝
  assert.deepEqual(parseTlsClientHello(Buffer.from("GET /mcp HTTP/1.1\r\nHost: x\r\n\r\n")), {
    status: "invalid",
  });

  // 确定性门前缀：同设备同盐恒定，换设备或换盐必异
  const s1 = deriveDoorSlug("a".repeat(32), "salt_one_12345");
  assert.equal(s1, deriveDoorSlug("a".repeat(32), "salt_one_12345"));
  assert.match(s1, /^d-[0-9a-f]{24}$/);
  assert.notEqual(s1, deriveDoorSlug("b".repeat(32), "salt_one_12345"));
  assert.notEqual(s1, deriveDoorSlug("a".repeat(32), "salt_two_12345"));
});

test("密文门端到端：中继零私钥盲转 SNI，TLS 在设备端终结并完成大载荷往返与流上限保护", async () => {
  const logs = [];
  const srv = await startServer({
    port: 0,
    doorPort: 0,
    doorDomain: "door.roviix.test",
    host: "127.0.0.1",
    log: { info: (s) => logs.push(s), warn: (s) => logs.push(s) },
    limits: { doorConnsPerDevice: 2, doorChunkBytes: 4096 },
  });
  try {
    const dev = device();
    const daemonWs = await connectWs(`ws://127.0.0.1:${srv.port}`, dev);
    assert.ok(daemonWs.welcome.caps.includes("door"), "开启 doorDomain 时 welcome.caps 含 door");

    daemonWs.send({ t: "door_bind", salt: "local_salt_secret_01" });
    const bound = await daemonWs.next();
    assert.equal(bound.t, "door_bound");
    assert.equal(bound.door, deriveDoorSlug(dev.id, "local_salt_secret_01"));
    assert.equal(bound.host, `${bound.door}.door.roviix.test`);

    // 设备本机自持证书与私钥（中继完全不知道这份证书与私钥）
    const { key, cert } = makeSelfSignedCert(bound.host);
    const certFingerprint = new X509Certificate(cert).fingerprint256;

    // 模拟 daemon 侧的 door.rs：用 Duplex 流把 door_open / door_data / door_close 喂进本机 TLSSocket(isServer=true)
    const { Duplex } = await import("node:stream");
    const activeStreams = new Map();
    const seenOpens = [];
    const earlyData = new Map();
    daemonWs.ws.on("message", (raw) => {
      const m = JSON.parse(raw.toString());
      if (m.t === "door_open") {
        seenOpens.push({ conn: m.conn, sni: m.sni, alpn: m.alpn });
        const fromNet = new PassThrough();
        const sockLike = new Duplex({
          read() {},
          write(chunk, _enc, cb) {
            daemonWs.send({ t: "door_data", conn: m.conn, b: Buffer.from(chunk).toString("base64") });
            cb();
          },
          final(cb) {
            daemonWs.send({ t: "door_close", conn: m.conn });
            cb();
          },
        });
        fromNet.on("data", (c) => sockLike.push(c));
        fromNet.on("end", () => sockLike.push(null));
        const tlsSrv = new TLSSocket(sockLike, {
          isServer: true,
          key,
          cert,
          ALPNProtocols: ["http/1.1"],
        });
        let reqBuf = Buffer.alloc(0);
        tlsSrv.on("data", (plain) => {
          reqBuf = Buffer.concat([reqBuf, plain]);
          const marker = reqBuf.indexOf("\r\n\r\n");
          if (marker >= 0) {
            const headerText = reqBuf.subarray(0, marker).toString("utf8");
            const lenMatch = /content-length:\s*(\d+)/i.exec(headerText);
            const bodyLen = lenMatch ? Number(lenMatch[1]) : 0;
            if (reqBuf.length >= marker + 4 + bodyLen) {
              const body = reqBuf.subarray(marker + 4, marker + 4 + bodyLen);
              const sha = createHash("sha256").update(body).digest("hex");
              const replyBody = JSON.stringify({ echoedBytes: body.length, sha256: sha });
              tlsSrv.end(
                `HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(replyBody)}\r\nConnection: close\r\n\r\n${replyBody}`,
              );
            }
          }
        });
        tlsSrv.on("error", () => sockLike.destroy());
        activeStreams.set(m.conn, { fromNet, tlsSrv, sockLike });
        const pending = earlyData.get(m.conn);
        if (pending) {
          earlyData.delete(m.conn);
          for (const c of pending) fromNet.write(c);
        }
      } else if (m.t === "door_data") {
        const buf = Buffer.from(m.b, "base64");
        const st = activeStreams.get(m.conn);
        if (st) st.fromNet.write(buf);
        else {
          const list = earlyData.get(m.conn) ?? [];
          list.push(buf);
          earlyData.set(m.conn, list);
        }
      } else if (m.t === "door_close") {
        const st = activeStreams.get(m.conn);
        if (st) {
          activeStreams.delete(m.conn);
          st.fromNet.end();
        }
      }
    });

    // 1. 外部云客户端（如 OpenAI Dots）连入 relay.doorPort，校验证书必须是设备自己的那张！
    const bigPayload = Buffer.alloc(20_000, 0x5a); // 跨越 5 个 4KB door_data 分片
    const expectedSha = createHash("sha256").update(bigPayload).digest("hex");
    const responseText = await new Promise((resolve, reject) => {
      const cli = tlsConnect(
        {
          host: "127.0.0.1",
          port: srv.doorPort,
          servername: bound.host,
          ca: [cert],
          ALPNProtocols: ["h2", "http/1.1"],
        },
        () => {
          // 证明无 MITM：客户端看到的叶子证书指纹与设备私钥签出的完全一致
          assert.equal(cli.getPeerX509Certificate().fingerprint256, certFingerprint);
          assert.equal(cli.alpnProtocol, "http/1.1");
          cli.write(
            `POST /b/dots/mcp HTTP/1.1\r\nHost: ${bound.host}\r\nContent-Length: ${bigPayload.length}\r\n\r\n`,
          );
          cli.write(bigPayload);
        },
      );
      const chunks = [];
      cli.on("data", (c) => chunks.push(c));
      cli.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
      cli.on("error", reject);
    });
    assert.equal(seenOpens.length, 1);
    assert.equal(seenOpens[0].sni, bound.host);
    assert.deepEqual(seenOpens[0].alpn, ["h2", "http/1.1"]);
    const jsonStart = responseText.indexOf("{");
    const parsedResp = JSON.parse(responseText.slice(jsonStart));
    assert.deepEqual(parsedResp, { echoedBytes: 20_000, sha256: expectedSha });

    // 2. 未知 SNI 与明文垃圾：立即被掐断并计入 dropped
    await new Promise((resolve) => {
      const s = netConnect(srv.doorPort, "127.0.0.1", () => {
        s.write("GET / HTTP/1.1\r\n\r\n");
      });
      s.on("close", resolve);
      s.on("error", () => {});
    });
    await new Promise((resolve) => {
      const s = netConnect(srv.doorPort, "127.0.0.1", () => {
        s.write(wrapTlsRecords(syntheticClientHello({ sni: "d-000000000000000000000000.door.roviix.test" })));
      });
      s.on("close", resolve);
      s.on("error", () => {});
    });
    const st = srv.relay.stats();
    assert.equal(st.doors, 1);
    assert.equal(st.dropped.door_bad_hello, 1);
    assert.equal(st.dropped.door_unroutable, 1);
  } finally {
    await srv.close();
  }
});

test("dynamic TURN credentials issue RFC 5389 HMAC-SHA1 tokens on welcome and turn_refresh", async () => {
  const secret = "coturn-shared-test-secret-2026";
  const urls = "turn:turn.roviix.test:3478?transport=udp, turns:turn.roviix.test:443?transport=tcp";
  let fakeNow = 1_765_000_000_000;
  const direct = issueTurnIceServers({ urls, secret, ttlSecs: 3600 }, "abcdef0123456789fedcba9876543210", fakeNow);
  assert.equal(direct.length, 1);
  assert.deepEqual(direct[0].urls, [
    "turn:turn.roviix.test:3478?transport=udp",
    "turns:turn.roviix.test:443?transport=tcp",
  ]);
  assert.equal(direct[0].exp, 1_765_000_000 + 3600);
  assert.equal(direct[0].username, `${1_765_000_000 + 3600}:abcdef012345`);
  assert.equal(
    direct[0].credential,
    createHmac("sha1", secret).update(direct[0].username).digest("base64"),
  );

  const srv = await startServer({
    port: 0,
    host: "127.0.0.1",
    turnUrls: urls,
    turnSecret: secret,
    turnTtlSecs: 7200,
    now: () => fakeNow,
    log: {},
  });
  try {
    const dev = device();
    const conn = await connectWs(`ws://127.0.0.1:${srv.port}`, dev);
    assert.ok(conn.welcome.caps.includes("turn"));
    assert.equal(conn.welcome.turn.length, 1);
    const firstExp = conn.welcome.turn[0].exp;
    assert.equal(firstExp, 1_765_000_000 + 7200);

    fakeNow += 1800_000;
    conn.send({ t: "turn_refresh" });
    const refreshed = await conn.next();
    assert.equal(refreshed.t, "turn");
    assert.equal(refreshed.turn.length, 1);
    assert.equal(refreshed.turn[0].exp, firstExp + 1800);
    assert.equal(
      refreshed.turn[0].credential,
      createHmac("sha1", secret).update(refreshed.turn[0].username).digest("base64"),
    );
    conn.ws.close();
  } finally {
    await srv.close();
  }
});

test("TURN over TLS 443 防封锁穿透：自动补齐 UDP/TCP/TURNS 候选且与密文门同口零冲突分流", async () => {
  const expanded = expandTurnUrls("turn:turn.roviix.test:3478", {
    tlsHost: "turn.door.roviix.test",
    tlsPort: 443,
  });
  assert.deepEqual(expanded, [
    "turn:turn.roviix.test:3478?transport=udp",
    "turn:turn.roviix.test:3478?transport=tcp",
    "turns:turn.door.roviix.test:443?transport=tcp",
  ]);

  // 启动一个本地模拟 coturn TLS 5349 后端（支持 ALPN stun.turn）
  const turnHost = "turn.door.roviix.test";
  const { key: turnKey, cert: turnCert } = makeSelfSignedCert(turnHost);
  const turnFingerprint = new X509Certificate(turnCert).fingerprint256;
  const mockCoturn = createTlsServer(
    {
      key: turnKey,
      cert: turnCert,
      ALPNProtocols: ["stun.turn", "stun.nat-discovery"],
    },
    (tlsSock) => {
      tlsSock.on("data", (buf) => {
        // 回写带 magic 0x2112a442 标记的响应包验证双向字节完整透传
        tlsSock.end(Buffer.concat([Buffer.from("TURN443-OK:"), buf]));
      });
    },
  );
  await new Promise((r) => mockCoturn.listen(0, "127.0.0.1", r));
  const coturnPort = mockCoturn.address().port;

  const srv = await startServer({
    port: 0,
    doorPort: 0,
    doorDomain: "door.roviix.test",
    turnUrls: "turn:turn.roviix.test:3478",
    turnSecret: "turn-443-secret",
    turnTlsUpstream: `127.0.0.1:${coturnPort}`,
    host: "127.0.0.1",
    log: {},
  });
  try {
    // 1. 校验设备握手拿到的动态 TURN 列表已自动补上 443 TLS 穿透地址
    const dev = device();
    const conn = await connectWs(`ws://127.0.0.1:${srv.port}`, dev);
    assert.equal(conn.welcome.turn.length, 1);
    assert.deepEqual(conn.welcome.turn[0].urls, [
      "turn:turn.roviix.test:3478?transport=udp",
      "turn:turn.roviix.test:3478?transport=tcp",
      `turns:${turnHost}:443?transport=tcp`,
    ]);

    // 2. 通过同一个 doorPort 发起 ALPN=stun.turn 的 TLS 握手，必须零篡改直通后端 mockCoturn
    const echoed = await new Promise((resolve, reject) => {
      const cli = tlsConnect(
        {
          host: "127.0.0.1",
          port: srv.doorPort,
          servername: turnHost,
          ca: [turnCert],
          ALPNProtocols: ["stun.turn"],
        },
        () => {
          assert.equal(cli.getPeerX509Certificate().fingerprint256, turnFingerprint);
          assert.equal(cli.alpnProtocol, "stun.turn");
          cli.write(Buffer.from("ALLOCATE-H265-60FPS"));
        },
      );
      const chunks = [];
      cli.on("data", (c) => chunks.push(c));
      cli.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
      cli.on("error", reject);
    });
    assert.equal(echoed, "TURN443-OK:ALLOCATE-H265-60FPS");
    assert.equal(srv.relay.stats().turnTlsTotal, 1);
    conn.ws.close();
  } finally {
    await srv.close();
    await new Promise((r) => mockCoturn.close(r));
  }
});
