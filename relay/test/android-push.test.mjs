import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { createServer } from "node:http";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import WebSocket from "ws";
import { androidSealedPayload, deviceId, startServer } from "../relay.mjs";

function makeDevice() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pubRaw = publicKey.export({ format: "der", type: "spki" }).subarray(-32);
  return {
    id: deviceId(pubRaw),
    pub: pubRaw.toString("base64url"),
    signHello(nonce) {
      const msg = Buffer.concat([Buffer.from("roviix-relay-hello-v1"), Buffer.from(nonce)]);
      return sign(null, msg, privateKey).toString("base64url");
    },
  };
}

async function connectDevice(port, dev, peers = []) {
  const ws = new WebSocket(`ws://127.0.0.1:${port}`);
  const inbox = [];
  await new Promise((resolve, reject) => {
    ws.once("error", reject);
    ws.on("message", (raw) => {
      const m = JSON.parse(raw.toString());
      if (m.t === "challenge") {
        ws.send(JSON.stringify({ t: "hello", id: dev.id, pub: dev.pub, sig: dev.signHello(m.nonce), peers }));
      } else if (m.t === "welcome") {
        resolve(m);
      } else {
        inbox.push(m);
      }
    });
  });
  return { ws, inbox };
}

test("androidSealedPayload keeps only ciphertext envelope and drops oversized payloads cleanly", () => {
  const env = { seq: 7, from: "desk1", to: "phone1", nonce: "bm9uY2U", ct: "Y2lwaGVydGV4dA" };
  const small = androidSealedPayload({
    body: "有一条待审批",
    kind: "permission",
    requestId: "req-42",
    env,
    state: { z: "sealed-state", pri: 2 },
  });
  assert.equal(small.kind, "permission");
  assert.equal(small.request_id, "req-42");
  assert.deepEqual(JSON.parse(small.env), env);
  assert.deepEqual(JSON.parse(small.state), { z: "sealed-state", pri: 2 });

  const hugeEnv = { ...env, ct: "A".repeat(5000) };
  const trimmed = androidSealedPayload({
    body: "有一条待审批",
    kind: "permission",
    requestId: "req-43",
    env: hugeEnv,
  });
  assert.equal(trimmed.env, undefined, "超 4KB 密文不塞入推送帧，留给 App 从信箱拉取");
  assert.equal(trimmed.request_id, "req-43");
});

test("Android FCM and UnifiedPush tokens persist, deliver zero-plaintext wake & Live Capsule updates, and prune dead tokens", async () => {
  const dir = mkdtempSync(join(tmpdir(), "roviix-relay-android-"));
  const tokensFile = join(dir, "tokens.json");

  const upDeliveries = [];
  let upNextStatus = 201;
  const upServer = createServer((req, res) => {
    let body = "";
    req.setEncoding("utf8");
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      upDeliveries.push({ url: req.url, headers: req.headers, body: JSON.parse(body) });
      res.writeHead(upNextStatus);
      res.end("ok");
    });
  });
  await new Promise((r) => upServer.listen(0, "127.0.0.1", r));
  const upPort = upServer.address().port;

  const fcmAlerts = [];
  const fcmActivities = [];
  let fcmUnregistered = false;

  const srv = await startServer({
    port: 0,
    host: "127.0.0.1",
    log: {},
    pushTokensFile: tokensFile,
    pushCooldownMs: 0,
    pushFcm: async (args) => {
      if (fcmUnregistered) throw new Error("fcm 404 UNREGISTERED");
      fcmAlerts.push(args);
    },
    pushFcmActivity: async (args) => {
      fcmActivities.push(args);
    },
  });

  try {
    const desk = makeDevice();
    const androidPhone = makeDevice();

    // 1. Android 手机上线登记 FCM token 与本机 UnifiedPush 端点，随后切后台离线
    const phoneConn = await connectDevice(srv.port, androidPhone, [desk.id]);
    const fcmTok = "fcm_reg_token_pixel9_pro_1234567890abcdef";
    const upUrl = `http://127.0.0.1:${upPort}/up/roviix-box-1`;
    phoneConn.ws.send(JSON.stringify({ t: "push", fcm: fcmTok, up: upUrl }));
    phoneConn.ws.send(JSON.stringify({ t: "bg" }));
    await new Promise((r) => setTimeout(r, 80));
    phoneConn.ws.close();
    await new Promise((r) => setTimeout(r, 50));

    srv.relay.flushSync();
    const saved = JSON.parse(readFileSync(tokensFile, "utf8"));
    assert.equal(saved[androidPhone.id].fcm, fcmTok);
    assert.equal(saved[androidPhone.id].up, upUrl);

    // 2. 电脑上线向离线 Android 手机发送带密文信封的审批卡 + Live Capsule 更新
    const deskConn = await connectDevice(srv.port, desk, [androidPhone.id]);
    deskConn.ws.send(
      JSON.stringify({
        t: "frame",
        to: androidPhone.id,
        seq: 1,
        nonce: "bm9uY2UxMjM0NTY3ODkwMTIzNA",
        ct: "ZW5jcnlwdGVkX2NhcmRfcGF5bG9hZA",
        hint: {
          kind: "permission",
          priority: "high",
          prefer: "card",
          request_id: "card-android-1",
          act: { pri: 2, state: { z: "sealed_capsule_v1" } },
        },
      }),
    );
    await new Promise((r) => setTimeout(r, 100));

    assert.equal(fcmAlerts.length, 1);
    assert.equal(fcmAlerts[0].to, fcmTok);
    assert.equal(fcmAlerts[0].requestId, "card-android-1");
    assert.equal(fcmAlerts[0].env.ct, "ZW5jcnlwdGVkX2NhcmRfcGF5bG9hZA");

    assert.equal(upDeliveries.length, 1);
    assert.equal(upDeliveries[0].body.kind, "permission");
    assert.equal(upDeliveries[0].body.request_id, "card-android-1");
    assert.equal(JSON.parse(upDeliveries[0].body.env).ct, "ZW5jcnlwdGVkX2NhcmRfcGF5bG9hZA");

    // 3. 电脑发送 `hint.kind = "activity"` 驱动 Android Live Capsule 实况岛进度更新与收起
    deskConn.ws.send(
      JSON.stringify({
        t: "frame",
        to: androidPhone.id,
        seq: 2,
        exp: 0,
        nonce: "bm9uY2UyMjM0NTY3ODkwMTIzNA",
        ct: "ZXBoZW1lcmFs",
        hint: {
          kind: "activity",
          act: { event: "update", pri: 1, urgent: true, state: { z: "sealed_progress_50" } },
        },
      }),
    );
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(fcmActivities.length, 1);
    assert.equal(fcmActivities[0].event, "update");
    assert.equal(upDeliveries.length, 2);
    assert.equal(upDeliveries[1].body.kind, "activity");
    assert.equal(upDeliveries[1].body.event, "update");

    // 4. 当 FCM 返回 404 UNREGISTERED 且 UnifiedPush 返回 410 Gone 时，自动清理失效登记
    fcmUnregistered = true;
    upNextStatus = 410;
    deskConn.ws.send(
      JSON.stringify({
        t: "frame",
        to: androidPhone.id,
        seq: 3,
        nonce: "bm9uY2UzMjM0NTY3ODkwMTIzNA",
        ct: "ZW5jcnlwdGVkMl9wYXlsb2Fk",
        hint: { kind: "permission", priority: "high", request_id: "card-android-2" },
      }),
    );
    await new Promise((r) => setTimeout(r, 100));
    assert.equal(srv.relay.stats().pushTokens, 0, "全部推送端点失效后应自动清理");

    deskConn.ws.close();
  } finally {
    await srv.close();
    await new Promise((r) => upServer.close(r));
  }
});
