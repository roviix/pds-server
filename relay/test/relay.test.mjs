import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign, verify } from "node:crypto";
import { once } from "node:events";
import { existsSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import WebSocket from "ws";
import {
  startServer, deviceId, verifyHello, apnsJwt, apnsAlertPayload, liveActivityStartPayload, liveActivityUpdatePayload, apnsTry, apnsOtherHost,
  APNS_MAX, PROTOCOL_VERSION,
} from "../relay.mjs";

function device() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pub = publicKey.export({ format: "der", type: "spki" }).subarray(-32);
  return { pub, privateKey, id: deviceId(pub) };
}

/**
 * 连上、过握手，返回一个能收帧的小客户端。
 * `opts.v` 进 hello（不给就不带这个字段——今天的 daemon 与控制端都不带）；`opts.headers` 给按 IP 的上限用。
 */
function connect(url, dev, peers = [], opts = {}) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url, opts.headers ? { headers: opts.headers } : undefined);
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
            peers,
            ...(opts.v === undefined ? {} : { v: opts.v }),
          }),
        );
        return;
      }
      if (m.t === "welcome") {
        resolve({ ws, next, welcome: m, send: (o) => ws.send(JSON.stringify(o)) });
        return;
      }
      push(m);
    });
  });
}

/** 试着连一下，握手成了还是被挡了都返回，不 reject——按 IP 的上限就是要看它被挡。 */
function attempt(url, dev, headers) {
  return new Promise((resolve) => {
    const ws = new WebSocket(url, headers ? { headers } : undefined);
    const done = (r) => resolve({ ...r, ws });
    ws.on("error", () => {});
    ws.on("close", (code) => done({ ok: false, closeCode: code }));
    ws.on("message", (raw) => {
      const m = JSON.parse(raw.toString());
      if (m.t === "challenge") {
        const msg = Buffer.concat([Buffer.from("roviix-relay-hello-v1"), Buffer.from(m.nonce)]);
        ws.send(
          JSON.stringify({ t: "hello", id: dev.id, pub: dev.pub.toString("base64url"), sig: sign(null, msg, dev.privateKey).toString("base64url"), peers: [] }),
        );
      }
      if (m.t === "welcome") done({ ok: true });
      if (m.t === "error") done({ ok: false, error: m.code });
    });
  });
}

/** 起一台中继、跑一段、关掉。日志收进数组，测试断言里能看见中继到底说了什么。 */
/** 测试里那台手机的 APNs 设备 token（十六进制，中继只认这一种；11-05 之前还有 RN 版的 Expo token）。 */
const PHONE_APNS = "aa".repeat(32);

async function withRelay(opts, fn) {
  const logs = [];
  const srv = await startServer({
    port: 0,
    host: "127.0.0.1",
    log: { info: (s) => logs.push(s), warn: (s) => logs.push(s) },
    pushAlert: async () => {},
    pushCooldownMs: 0,
    ...opts,
  });
  try {
    return await fn(srv, `ws://127.0.0.1:${srv.port}`, logs);
  } finally {
    await srv.close();
  }
}

test("hello 验签：id 必须是公钥的哈希，签名必须对", () => {
  const d = device();
  const nonce = "n0nce";
  const msg = Buffer.concat([Buffer.from("roviix-relay-hello-v1"), Buffer.from(nonce)]);
  const sig = sign(null, msg, d.privateKey).toString("base64url");
  assert.equal(verifyHello(nonce, d.pub.toString("base64url"), sig, d.id), true);
  assert.equal(verifyHello("other", d.pub.toString("base64url"), sig, d.id), false);
  assert.equal(verifyHello(nonce, d.pub.toString("base64url"), sig, "00".repeat(16)), false);
});

test("转发、在线通知、ack、离线推送", async () => {
  const pushes = [];
  const srv = await startServer({ port: 0, host: "127.0.0.1", log: {}, pushAlert: async (p) => void pushes.push(p), pushCooldownMs: 0 });
  const url = `ws://127.0.0.1:${srv.port}`;
  try {
    const desk = device();
    const phone = device();

    // 电脑先上线，关心手机
    const a = await connect(url, desk, [phone.id]);
    assert.deepEqual(a.welcome.online, []);

    // 手机上线 → 电脑收到 peer online；手机 welcome 里看到电脑在线
    const b = await connect(url, phone, [desk.id]);
    assert.deepEqual(b.welcome.online, [desk.id]);
    assert.deepEqual(await a.next(), { t: "peer", id: phone.id, online: true });

    // 电脑发一帧给手机：中继补 from，原样转发
    a.send({ t: "frame", to: phone.id, seq: 1, nonce: "nn", ct: "cc", hint: { kind: "permission", priority: "high" } });
    const got = await b.next();
    assert.equal(got.t, "frame");
    assert.equal(got.from, desk.id);
    assert.equal(got.ct, "cc");
    assert.equal(pushes.length, 0, "在线时不推送");

    // 手机 ack
    b.send({ t: "ack", to: desk.id, seq: 1 });
    assert.deepEqual(await a.next(), { t: "ack", from: phone.id, seq: 1 });

    // 手机登记 APNs 设备 token、退到后台（socket 还活着）→ 带 hint 的帧照样转发，但也推送
    b.send({ t: "push", apns: PHONE_APNS });
    b.send({ t: "bg" });
    await new Promise((r) => setTimeout(r, 30));
    a.send({ t: "frame", to: phone.id, seq: 10, nonce: "nn", ct: "bg", hint: { kind: "permission", priority: "high" } });
    assert.equal((await b.next()).ct, "bg", "后台也照样收到帧");
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(pushes.length, 1, "后台时推送");
    // 回到前台 → 不再推送（15 秒冷却之内也不会重复，所以换一个手机 id 验证前台不推：这里只验证不新增）
    b.send({ t: "fg" });
    await new Promise((r) => setTimeout(r, 30));
    a.send({ t: "frame", to: phone.id, seq: 11, nonce: "nn", ct: "fg", hint: { kind: "permission", priority: "high" } });
    assert.equal((await b.next()).ct, "fg");
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(pushes.length, 1, "前台不推送");
    pushes.length = 0;
    // 下线 → 电脑收到 offline；再发带 hint 的帧 → 推送，正文只说有一条待审批
    b.ws.close();
    assert.deepEqual(await a.next(), { t: "peer", id: phone.id, online: false });
    a.send({ t: "frame", to: phone.id, seq: 2, nonce: "nn", ct: "cc", hint: { kind: "permission", priority: "high" } });
    a.send({ t: "frame", to: phone.id, seq: 3, nonce: "nn", ct: "cc" });
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(pushes.length, 1);
    assert.equal(pushes[0].to, PHONE_APNS);
    assert.equal(pushes[0].body, "有一条待审批", "看得见的那一句只说有一条待审批");
    assert.equal(pushes[0].env.ct, "cc", "带的是这一帧原样的密文：通知扩展自己拆，中继看不懂");
    a.ws.close();
  } finally {
    await srv.close();
  }
});

test("prefer=card 先起锁屏卡、紧跟一条普通推送；prefer=push、缺省、不是要人决定的那两种只发普通推送", async () => {
  const pushes = [];
  const cards = [];
  const srv = await startServer({
    port: 0,
    host: "127.0.0.1",
    log: {},
    pushAlert: async (p) => void pushes.push(p),
    pushLiveActivity: async (p) => void cards.push(p),
    pushCooldownMs: 0,
  });
  const url = `ws://127.0.0.1:${srv.port}`;
  try {
    const desk = device();
    const phone = device();
    const a = await connect(url, desk, [phone.id]);
    const b = await connect(url, phone, [desk.id]);
    await a.next(); // peer online
    const la = "ab".repeat(32);
    // 形状不对的 la 当没有；对的记下来
    b.send({ t: "push", apns: PHONE_APNS, la: "not-hex!" });
    b.send({ t: "push", apns: PHONE_APNS, la: la.toUpperCase() });
    b.ws.close();
    await a.next(); // peer offline

    // ① prefer=card + 有 la + 要人决定 → 先起卡（不出声），紧跟一条普通推送（响的是它）
    a.send({ t: "frame", to: phone.id, seq: 1, nonce: "n", ct: "SECRET", hint: { kind: "permission", priority: "high", prefer: "card" } });
    await new Promise((r) => setTimeout(r, 40));
    assert.deepEqual([cards.length, pushes.length], [1, 1], "起了卡，紧跟着一条普通推送");
    assert.equal(cards[0].to, la, "小写归一的 push-to-start token");
    assert.equal(cards[0].kind, "permission");
    assert.equal(cards[0].sound, false, "卡不出声");
    assert.equal(cards[0].env.ct, "SECRET", "卡里带的是密文，被它拉起来的 App 拆");

    // ② prefer=push（daemon 二十秒没等到 seen 的那次升级）→ 只发普通推送
    a.send({ t: "frame", to: phone.id, seq: 2, nonce: "n", ct: "SECRET", hint: { kind: "permission", priority: "high", prefer: "push" } });
    await new Promise((r) => setTimeout(r, 40));
    assert.deepEqual([cards.length, pushes.length], [1, 2], "升级那次不再起第二张卡");
    assert.equal(pushes[1].body, "有一条待审批");

    // ③ 缺省（不带 prefer）→ 只发普通推送
    a.send({ t: "frame", to: phone.id, seq: 3, nonce: "n", ct: "SECRET", hint: { kind: "permission", priority: "high" } });
    await new Promise((r) => setTimeout(r, 40));
    assert.deepEqual([cards.length, pushes.length], [1, 3], "不带 prefer 的走普通推送");

    // ④ prefer=card 但不是要人决定的那两种 → 只发普通推送
    a.send({ t: "frame", to: phone.id, seq: 4, nonce: "n", ct: "SECRET", hint: { kind: "idle", priority: "normal", prefer: "card" } });
    await new Promise((r) => setTimeout(r, 40));
    assert.deepEqual([cards.length, pushes.length], [1, 4], "idle 不起卡，照样推送");
    assert.equal(pushes[3].body, "有会话在等你");
    a.ws.close();
  } finally {
    await srv.close();
  }

  // 载荷：Apple 的 push-to-start 必填项 + 手机 `LiveActivityAttributes` 的 Attributes / ContentState 形状 + App 里的活动名。
  const p = liveActivityStartPayload({ body: "有一条待审批", kind: "permission" }, 1_700_000_000_000);
  assert.equal(p.aps.event, "start");
  assert.equal(p.aps.timestamp, 1_700_000_000);
  assert.equal(p.aps["attributes-type"], "LiveActivityAttributes");
  assert.equal(p.aps["content-state"].name, "InboxActivity");
  const props = JSON.parse(p.aps["content-state"].props);
  // 与 iOS 实时活动的 InboxActivityProps 同一个形状（键集一字不差）；通用态 pending=true、没有键、正文是形状词。
  assert.deepEqual(Object.keys(props).sort(), [
    "agent", "canAllow", "cmdMiddle", "cmdProgram", "cmdTarget", "cmdVerb", "count", "expiresAt", "highRisk", "kind", "pending", "project", "startedAt", "why",
  ]);
  assert.equal(props.cmdVerb, "有一条待审批");
  assert.equal(props.agent, "Roviix");
  assert.deepEqual([props.pending, props.canAllow, props.highRisk, props.kind], [true, false, false, "permission"]);
  assert.equal(props.startedAt, 1_700_000_000_000);
  assert.equal(props.expiresAt, 0, "中继不知道到期时刻：0 = 不画圆环");
  assert.equal(JSON.parse(liveActivityStartPayload({ body: "它有个问题要问你", kind: "elicitation" }).aps["content-state"].props).kind, "question");
  assert.equal(p.aps.alert.body, "有一条待审批");
  assert.equal(p.aps.alert.sound, "default", "sound 缺省出声；中继自己起卡时一律不出声，响的是紧跟着的通知");

  // 中继起卡时：alert 照样要有（没有它 Apple 不起卡），只是不出声；props 里带这一帧的密文（App 被卡拉起来时拆），装不下 4KB 就不带。
  const env = { seq: 7, from: "f".repeat(32), to: "t".repeat(32), nonce: "NONCE", ct: "CT", hint: { kind: "permission" }, exp: 9 };
  const sealed = liveActivityStartPayload({ body: "有一条待审批", kind: "permission", requestId: "req-1", sound: false, env });
  assert.deepEqual(sealed.aps.alert, { title: "Roviix", body: "有一条待审批" });
  assert.deepEqual(JSON.parse(sealed.aps["content-state"].props).env, { seq: 7, from: "f".repeat(32), to: "t".repeat(32), nonce: "NONCE", ct: "CT" });
  const huge = liveActivityStartPayload({ body: "有一条待审批", kind: "permission", sound: false, env: { ...env, ct: "x".repeat(4000) } });
  assert.equal("env" in JSON.parse(huge.aps["content-state"].props), false, "装不下就照通用态起卡");
  assert.ok(Buffer.byteLength(JSON.stringify(sealed)) <= APNS_MAX);
});

test("hint 带 request_id：进普通推送与锁屏卡，手机点开直达那一条；不带就不出现", async () => {
  const pushes = [];
  const cards = [];
  const srv = await startServer({
    port: 0,
    host: "127.0.0.1",
    log: {},
    pushAlert: async (p) => void pushes.push(p),
    pushLiveActivity: async (p) => void cards.push(p),
    pushCooldownMs: 0,
  });
  const url = `ws://127.0.0.1:${srv.port}`;
  try {
    const desk = device();
    const phone = device();
    const a = await connect(url, desk, [phone.id]);
    const b = await connect(url, phone, [desk.id]);
    await a.next(); // peer online
    b.send({ t: "push", apns: PHONE_APNS, la: "ab".repeat(32) });
    b.ws.close();
    await a.next(); // peer offline

    a.send({ t: "frame", to: phone.id, seq: 1, nonce: "n", ct: "SECRET", hint: { kind: "permission", priority: "high", request_id: "req-42" } });
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(pushes.length, 1);
    assert.equal(pushes[0].requestId, "req-42");
    assert.equal(pushes[0].kind, "permission");

    // 锁屏卡那条路带同一个 id（紧跟着的那条普通推送也带）
    a.send({ t: "frame", to: phone.id, seq: 2, nonce: "n", ct: "SECRET", hint: { kind: "permission", priority: "high", prefer: "card", request_id: "req-42" } });
    await new Promise((r) => setTimeout(r, 40));
    assert.deepEqual([cards.length, pushes.length], [1, 2]);
    assert.equal(cards[0].requestId, "req-42");
    assert.equal(pushes[1].requestId, "req-42");

    // 不带：推送里没有它，手机退回首页
    a.send({ t: "frame", to: phone.id, seq: 3, nonce: "n", ct: "SECRET", hint: { kind: "permission", priority: "high" } });
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(pushes.length, 3);
    assert.equal(pushes[2].requestId, undefined);
    a.ws.close();
  } finally {
    await srv.close();
  }

  // 起卡的载荷：id 进 content-state 的 props，App 认领这张卡后据它直达；不带 id 时键集和从前一样。
  const withId = liveActivityStartPayload({ body: "有一条待审批", kind: "permission", requestId: "req-42" }, 1_700_000_000_000);
  assert.equal(JSON.parse(withId.aps["content-state"].props).requestId, "req-42");
  assert.equal(withId.aps.attributes.url, "roviix://request/req-42");
  const without = liveActivityStartPayload({ body: "有一条待审批", kind: "permission" }, 1_700_000_000_000);
  assert.equal("requestId" in JSON.parse(without.aps["content-state"].props), false);
  assert.equal(without.aps.attributes.url, "roviix://");
});

test("prefer=card 但起不了卡（没登记 la）就退回普通推送；冷却对两种叫醒是同一道闸", async () => {
  const pushes = [];
  const cards = [];
  const srv = await startServer({
    port: 0,
    host: "127.0.0.1",
    log: {},
    pushAlert: async (p) => void pushes.push(p),
    pushLiveActivity: async (p) => void cards.push(p),
    pushCooldownMs: 60,
  });
  const url = `ws://127.0.0.1:${srv.port}`;
  try {
    const desk = device();
    const phone = device();
    const a = await connect(url, desk, [phone.id]);
    const b = await connect(url, phone, [desk.id]);
    await a.next(); // peer online
    b.send({ t: "push", apns: PHONE_APNS }); // 只有 APNs 设备 token，没有 push-to-start token
    b.ws.close();
    await a.next(); // peer offline

    a.send({ t: "frame", to: phone.id, seq: 1, nonce: "n", ct: "c", hint: { kind: "permission", priority: "high", prefer: "card" } });
    await new Promise((r) => setTimeout(r, 30));
    assert.deepEqual([cards.length, pushes.length], [0, 1], "没有 la 的手机起不了卡，得到普通推送");

    // 冷却之内的第二次叫醒（无论哪一种）都被吃掉：daemon 的升级间隔必须比它长，今天是 20s > 15s。
    a.send({ t: "frame", to: phone.id, seq: 2, nonce: "n", ct: "c", hint: { kind: "permission", priority: "high", prefer: "push" } });
    await new Promise((r) => setTimeout(r, 30));
    assert.deepEqual([cards.length, pushes.length], [0, 1], "冷却之内不重复叫醒");

    await new Promise((r) => setTimeout(r, 60));
    a.send({ t: "frame", to: phone.id, seq: 3, nonce: "n", ct: "c", hint: { kind: "permission", priority: "high", prefer: "push" } });
    await new Promise((r) => setTimeout(r, 30));
    assert.deepEqual([cards.length, pushes.length], [0, 2], "过了冷却，升级那一次照发");
    a.ws.close();
  } finally {
    await srv.close();
  }
});

test("锁屏卡被 APNs 当场拒了：这一次就退回普通推送；400/410 的 la 忘掉，下次连上重新登记", async () => {
  const pushes = [];
  let cardCalls = 0;
  const srv = await startServer({
    port: 0,
    host: "127.0.0.1",
    log: {},
    pushAlert: async (p) => void pushes.push(p),
    pushLiveActivity: async () => {
      cardCalls++;
      throw new Error('apns 410 {"reason":"Unregistered"}');
    },
    pushCooldownMs: 0,
  });
  const url = `ws://127.0.0.1:${srv.port}`;
  try {
    const desk = device();
    const phone = device();
    const a = await connect(url, desk, [phone.id]);
    const b = await connect(url, phone, [desk.id]);
    await a.next();
    b.send({ t: "push", apns: PHONE_APNS, la: "cd".repeat(32) });
    b.ws.close();
    await a.next();
    a.send({ t: "frame", to: phone.id, seq: 1, nonce: "n", ct: "c", hint: { kind: "permission", priority: "high", prefer: "card" } });
    await new Promise((r) => setTimeout(r, 40));
    assert.deepEqual([cardCalls, pushes.length], [1, 1], "卡试过一次、失败，当场发了普通推送");
    // la 已被忘掉：再来一次 prefer=card 直接走普通推送，不再碰 APNs
    a.send({ t: "frame", to: phone.id, seq: 2, nonce: "n", ct: "c", hint: { kind: "permission", priority: "high", prefer: "card" } });
    await new Promise((r) => setTimeout(r, 40));
    assert.deepEqual([cardCalls, pushes.length], [1, 2]);
    a.ws.close();
  } finally {
    await srv.close();
  }
});

test("APNs 的 JWT：ES256、裸 R||S 签名、能用公钥验回来、50 分钟内复用", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const dir = mkdtempSync(join(tmpdir(), "apns-"));
  const keyFile = join(dir, "AuthKey_TEST.p8");
  writeFileSync(keyFile, privateKey.export({ format: "pem", type: "pkcs8" }));
  const cfg = { keyFile, keyId: "KEYID12345", teamId: "TEAM123456" };
  const t0 = 1_700_000_000_000;
  const jwt = apnsJwt(cfg, t0);
  const [h, c, s] = jwt.split(".");
  assert.deepEqual(JSON.parse(Buffer.from(h, "base64url")), { alg: "ES256", kid: "KEYID12345", typ: "JWT" });
  assert.deepEqual(JSON.parse(Buffer.from(c, "base64url")), { iss: "TEAM123456", iat: 1_700_000_000 });
  const sig = Buffer.from(s, "base64url");
  assert.equal(sig.length, 64, "JOSE 要 64 字节的 R||S");
  assert.equal(verify("sha256", Buffer.from(`${h}.${c}`), { key: publicKey, dsaEncoding: "ieee-p1363" }, sig), true);
  assert.equal(apnsJwt(cfg, t0 + 49 * 60_000), jwt, "50 分钟内复用同一枚");
  assert.notEqual(apnsJwt(cfg, t0 + 51 * 60_000), jwt, "过了就换");
});

test("只给认得的发件人转发与推送：陌生人的帧被丢，配对信封放行，回过话的就算认得", async () => {
  const pushes = [];
  const srv = await startServer({ port: 0, host: "127.0.0.1", log: {}, pushAlert: async (p) => void pushes.push(p), pushCooldownMs: 0 });
  const url = `ws://127.0.0.1:${srv.port}`;
  try {
    const desk = device();
    const phone = device();
    const stranger = device();

    const a = await connect(url, desk, []); // 电脑还没配对任何手机
    const b = await connect(url, phone, [desk.id]); // 手机只认电脑
    b.send({ t: "push", apns: PHONE_APNS });
    b.send({ t: "bg" });
    await new Promise((r) => setTimeout(r, 30));

    // 陌生人知道手机 id，发带 hint 的帧：不转发、不推送
    const s = await connect(url, stranger, [phone.id]);
    s.send({ t: "frame", to: phone.id, seq: 1, nonce: "nn", ct: "spam", hint: { kind: "permission", priority: "high" } });
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(pushes.length, 0, "陌生人触发不了推送");

    // 手机给电脑发配对信封（带 pk）：电脑还不认得手机，但配对信封放行
    b.send({ t: "frame", to: desk.id, seq: 1, nonce: "nn", ct: "pair", pk: "phone-x25519" });
    assert.equal((await a.next()).ct, "pair");
    // 手机紧接着发一帧普通帧：电脑还没回话 → 仍是陌生人 → 丢
    b.send({ t: "frame", to: desk.id, seq: 2, nonce: "nn", ct: "too-early" });
    // 电脑回 pair_ok → 从此认得手机
    a.send({ t: "frame", to: phone.id, seq: 1, nonce: "nn", ct: "pair_ok" });
    assert.equal((await b.next()).ct, "pair_ok");
    b.send({ t: "frame", to: desk.id, seq: 3, nonce: "nn", ct: "get-inbox" });
    assert.equal((await a.next()).ct, "get-inbox", "配对后手机的普通帧能到电脑；之前那帧 too-early 已被丢");

    // 电脑给（后台的）手机发带 hint 的帧：认得 → 推送
    a.send({ t: "frame", to: phone.id, seq: 2, nonce: "nn", ct: "req", hint: { kind: "permission", priority: "high" } });
    assert.equal((await b.next()).ct, "req");
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(pushes.length, 1);
    assert.equal(pushes[0].to, PHONE_APNS);
    a.ws.close();
    b.ws.close();
    s.ws.close();
  } finally {
    await srv.close();
  }
});

test("信箱：对方不在线的帧替它保管，连上就按序补送，ack 到哪删到哪；临时帧与已过期的不保管", async () => {
  let clock = 1_700_000_000_000;
  const now = () => clock;
  const srv = await startServer({ port: 0, host: "127.0.0.1", log: {}, pushAlert: async () => {}, pushCooldownMs: 0, now });
  const url = `ws://127.0.0.1:${srv.port}`;
  const box = srv.relay._internals.mailbox;
  try {
    const desk = device();
    const phone = device();
    const a = await connect(url, desk, [phone.id]);
    const b = await connect(url, phone, [desk.id]);
    await a.next(); // peer online
    b.ws.close();
    await a.next(); // peer offline

    // 手机不在：三帧都进信箱；第二帧是临时帧（exp: 0）不保管；第四帧写了已过期的 exp 也不保管
    a.send({ t: "frame", to: phone.id, seq: 1, nonce: "n", ct: "req-1", hint: { kind: "permission", priority: "high" }, exp: Math.floor(clock / 1000) + 600 });
    a.send({ t: "frame", to: phone.id, seq: 2, nonce: "n", ct: "presence", exp: 0 });
    a.send({ t: "frame", to: phone.id, seq: 3, nonce: "n", ct: "resolved" });
    a.send({ t: "frame", to: phone.id, seq: 4, nonce: "n", ct: "stale", exp: Math.floor(clock / 1000) - 1 });
    await new Promise((r) => setTimeout(r, 30));
    assert.deepEqual(
      box.get(phone.id).map((e) => e.env.ct),
      ["req-1", "resolved"],
      "临时帧与已过期的不进信箱",
    );
    assert.equal(srv.relay.stats().queued, 2);

    // 手机回来：welcome 之后先收到积压的两帧，按序，带 from
    const b2 = await connect(url, phone, [desk.id]);
    const f1 = await b2.next();
    const f2 = await b2.next();
    assert.deepEqual([f1.ct, f2.ct], ["req-1", "resolved"]);
    assert.equal(f1.from, desk.id);
    assert.equal(f1.exp, Math.floor(clock / 1000) + 600, "exp 原样转给收件人");
    assert.equal(box.get(phone.id).length, 2, "送过了还留着，等 ack");

    // ack 是累积的：ack seq=1 只删第一封；ack seq=3 清空
    b2.send({ t: "ack", to: desk.id, seq: 1 });
    await new Promise((r) => setTimeout(r, 30));
    assert.deepEqual(box.get(phone.id).map((e) => e.env.ct), ["resolved"]);
    b2.send({ t: "ack", to: desk.id, seq: 3 });
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(box.has(phone.id), false, "全 ack 了就没有这个收件人的条目");
    assert.equal(srv.relay.stats().queued, 0);

    // 在线时的帧也先进信箱、ack 后才出来——投递靴子只有这一双
    a.send({ t: "frame", to: phone.id, seq: 5, nonce: "n", ct: "live" });
    assert.equal((await b2.next()).ct, "live");
    assert.equal(box.get(phone.id).length, 1, "当场送到了，但要等 ack 才删");
    b2.send({ t: "ack", to: desk.id, seq: 5 });
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(box.has(phone.id), false);

    // 反方向同样成立：电脑不在时手机的决定被保管，电脑回来就收到——这就是「点了允许、随手锁屏」不再丢的那一条
    a.ws.close();
    await b2.next(); // peer offline
    b2.send({ t: "frame", to: desk.id, seq: 7, nonce: "n", ct: "decide", exp: Math.floor(clock / 1000) + 120 });
    await new Promise((r) => setTimeout(r, 30));
    assert.deepEqual(box.get(desk.id).map((e) => e.env.ct), ["decide"]);
    b2.ws.close(); // 手机随手锁屏了
    const a2 = await connect(url, desk, [phone.id]);
    assert.equal((await a2.next()).ct, "decide", "手机早已不在线，决定照样到电脑");

    // 过期：时钟拨过 exp，清扫后信箱里没有它
    clock += 121_000;
    srv.relay.sweep();
    assert.equal(box.has(desk.id), false, "过了 exp 的帧被清掉");
    a2.ws.close();
  } finally {
    await srv.close();
  }
});

test("信箱：缺省保管一刻钟；陌生发件人的帧不保管；落盘后重启还在，过期的不载入", async () => {
  let clock = 1_700_000_000_000;
  const now = () => clock;
  const dir = mkdtempSync(join(tmpdir(), "relay-mailbox-"));
  const mailboxFile = join(dir, "mailbox.json");
  const desk = device();
  const phone = device();
  const stranger = device();

  let srv = await startServer({ port: 0, host: "127.0.0.1", log: {}, pushAlert: async () => {}, pushCooldownMs: 0, now, mailboxFile });
  try {
    const url = `ws://127.0.0.1:${srv.port}`;
    const a = await connect(url, desk, [phone.id]);
    const b = await connect(url, phone, [desk.id]);
    await a.next();
    b.ws.close();
    await a.next();
    a.send({ t: "frame", to: phone.id, seq: 1, nonce: "n", ct: "default-ttl" }); // 没写 exp
    a.send({ t: "frame", to: phone.id, seq: 2, nonce: "n", ct: "short", exp: Math.floor(clock / 1000) + 60 });
    // 陌生人给手机的帧：不转发（前面的测试已验）、也不保管
    const s = await connect(url, stranger, [phone.id]);
    s.send({ t: "frame", to: phone.id, seq: 1, nonce: "n", ct: "spam" });
    await new Promise((r) => setTimeout(r, 300)); // 等信箱落盘（200 ms 合并写）
    const box = srv.relay._internals.mailbox.get(phone.id);
    assert.deepEqual(box.map((e) => e.env.ct), ["default-ttl", "short"]);
    assert.equal(box[0].exp, clock + 15 * 60_000, "缺省一刻钟");
    a.ws.close();
    s.ws.close();
  } finally {
    await srv.close();
  }

  // 重启，时钟已过 61 秒：短命的那封不载入，缺省那封还在，手机连上就收到
  clock += 61_000;
  srv = await startServer({ port: 0, host: "127.0.0.1", log: {}, pushAlert: async () => {}, pushCooldownMs: 0, now, mailboxFile });
  try {
    assert.equal(srv.relay.stats().queued, 1);
    const b2 = await connect(`ws://127.0.0.1:${srv.port}`, phone, [desk.id]);
    assert.equal((await b2.next()).ct, "default-ttl", "中继重启也没丢");
    b2.ws.close();
  } finally {
    await srv.close();
  }
});

test("被打的时候不让内存长：每台设备的信箱、全局收件人数与字节、同一个 IP 的连接数、每条连接的帧速率", async (t) => {
  const desk = device();

  // ① 一台设备的信箱满了，丢它自己最旧的——丢的只是它自己的。
  await withRelay({ limits: { mailboxPerDevice: 3 } }, async (srv, url) => {
    const phone = device();
    const a = await connect(url, desk, [phone.id]);
    const b = await connect(url, phone, [desk.id]);
    await a.next();
    b.ws.close();
    await a.next();
    for (let i = 1; i <= 5; i++) a.send({ t: "frame", to: phone.id, seq: i, nonce: "n", ct: `req-${i}` });
    await new Promise((r) => setTimeout(r, 50));
    assert.deepEqual(
      srv.relay._internals.mailbox.get(phone.id).map((e) => e.env.ct),
      ["req-3", "req-4", "req-5"],
      "只留最近 3 封",
    );
    t.diagnostic(`每台设备上限：5 封进 3 封留，dropped.overflow=${srv.relay.stats().dropped.overflow}`);
    assert.equal(srv.relay.stats().dropped.overflow, 2);
    a.ws.close();
  });

  // ② 全局收件人数满了：不给新收件人开信箱，也不去挤已经在的那个——挤掉别人正等着的决定正是攻击者要的。
  await withRelay({ limits: { mailboxRecipients: 1 } }, async (srv, url, logs) => {
    const p1 = device();
    const p2 = device();
    const a = await connect(url, desk, [p1.id, p2.id]);
    for (const p of [p1, p2]) {
      const c = await connect(url, p, [desk.id]);
      c.ws.close();
      await a.next(); // peer online / offline 各一条，下面只数信箱
    }
    await new Promise((r) => setTimeout(r, 30));
    a.send({ t: "frame", to: p1.id, seq: 1, nonce: "n", ct: "first" });
    a.send({ t: "frame", to: p2.id, seq: 1, nonce: "n", ct: "second" });
    await new Promise((r) => setTimeout(r, 50));
    const box = srv.relay._internals.mailbox;
    assert.equal(box.size, 1, "只给得下一个收件人");
    assert.deepEqual(box.get(p1.id).map((e) => e.env.ct), ["first"], "先来的那个原样留着，没被挤掉");
    assert.equal(box.has(p2.id), false);
    t.diagnostic(logs.find((l) => l.includes("收件人已满")));
    a.ws.close();
  });

  // ③ 全局字节满了：拒这一封，先来的照样留着。
  await withRelay({ limits: { mailboxTotalBytes: 400 } }, async (srv, url, logs) => {
    const phone = device();
    const a = await connect(url, desk, [phone.id]);
    const b = await connect(url, phone, [desk.id]);
    await a.next();
    b.ws.close();
    await a.next();
    for (let i = 1; i <= 4; i++) a.send({ t: "frame", to: phone.id, seq: i, nonce: "n", ct: "x".repeat(150) });
    await new Promise((r) => setTimeout(r, 50));
    const s = srv.relay.stats();
    assert.ok(s.queuedBytes <= 400, `信箱字节不超过上限，实际 ${s.queuedBytes}`);
    assert.ok(s.queued >= 1 && s.queued < 4, `装得下的留下、装不下的拒掉，实际 ${s.queued} 封`);
    t.diagnostic(`全局字节上限 400：留下 ${s.queued} 封 / ${s.queuedBytes} 字节，dropped.overflow=${s.dropped.overflow}`);
    t.diagnostic(logs.find((l) => l.includes("总字节已满")));
    a.ws.close();
  });

  // ④ 同一个 IP 的连接数：第三条被挡在门外，另一个 IP 不受影响。
  await withRelay({ limits: { connectionsPerIp: 2 }, trustProxy: true }, async (srv, url, logs) => {
    const mine = { "x-forwarded-for": "203.0.113.7" };
    const first = await attempt(url, device(), mine);
    const second = await attempt(url, device(), mine);
    const third = await attempt(url, device(), mine);
    assert.deepEqual([first.ok, second.ok, third.ok], [true, true, false], "同一个 IP 的第三条被挡");
    assert.equal(third.error, "too_many_connections");
    const elsewhere = await attempt(url, device(), { "x-forwarded-for": "198.51.100.9" });
    assert.equal(elsewhere.ok, true, "别的 IP 不受牵连");
    t.diagnostic(`按 IP 的连接数：${logs.find((l) => l.includes("连接数超了"))}｜dropped.conns=${srv.relay.stats().dropped.conns}`);
    // 断开后名额还回来
    first.ws.close();
    await new Promise((r) => setTimeout(r, 50));
    const again = await attempt(url, device(), mine);
    assert.equal(again.ok, true, "有人走了，名额就还回来");
    for (const c of [second, third, elsewhere, again]) c.ws.close();
  });

  // ⑤ 每条连接的帧速率：hello 也算一帧，超了丢这一帧、不断连接（断连接会让一个 bug 变成拒绝服务）。
  await withRelay({ limits: { framesPerMinute: 4 } }, async (srv, url, logs) => {
    const phone = device();
    const b = await connect(url, phone, [desk.id]);
    const a = await connect(url, desk, [phone.id]);
    await b.next(); // peer online
    for (let i = 1; i <= 6; i++) a.send({ t: "frame", to: phone.id, seq: i, nonce: "n", ct: `f${i}` });
    await new Promise((r) => setTimeout(r, 80));
    const got = [];
    while (true) {
      const m = await Promise.race([b.next(), new Promise((r) => setTimeout(() => r(null), 30))]);
      if (!m) break;
      got.push(m.ct);
    }
    assert.deepEqual(got, ["f1", "f2", "f3"], "hello 占掉 1 帧，这一分钟还剩 3 帧的额度");
    assert.equal(srv.relay.stats().dropped.rate, 3);
    assert.equal(a.ws.readyState, a.ws.OPEN, "超速不断连接");
    t.diagnostic(`帧速率：6 帧发出 3 帧到达，${logs.find((l) => l.includes("每分钟超过"))}`);
    a.ws.close();
    b.ws.close();
  });

  // ⑤b 单帧太大：丢这一帧、回发件人一句 too_big，不断连接，之后的帧照常到。09-27 之前是 WebSocket 层直接掐连接（1009）：
  // daemon 发了一份 283 KB 的会话快照被掐，重连后手机再要同一份又被掐，一天断了两百多次（reach-16）。
  await withRelay({}, async (srv, url, logs) => {
    const phone = device();
    const b = await connect(url, phone, [desk.id]);
    const a = await connect(url, desk, [phone.id]);
    await b.next(); // peer online
    const closed = [];
    a.ws.on("close", (code) => closed.push(code));
    a.send({ t: "frame", to: phone.id, seq: 1, nonce: "n", ct: "x".repeat(300 * 1024), exp: 0 });
    const err = await a.next();
    assert.equal(err.t, "error");
    assert.equal(err.code, "too_big");
    a.send({ t: "frame", to: phone.id, seq: 2, nonce: "n", ct: "small", exp: 0 });
    const got = await b.next();
    assert.equal(got.ct, "small", "大帧没到，之后的小帧照常到");
    assert.deepEqual(closed, [], "不断连接");
    assert.equal(a.ws.readyState, a.ws.OPEN);
    assert.equal(srv.relay.stats().dropped.too_big, 1);
    t.diagnostic(`单帧太大：${logs.find((l) => l.includes("超过"))}`);
    a.ws.close();
    b.ws.close();
  });

  // ⑥ 从没连过这台中继的收件人：只转发，不替它开信箱、不叫醒——不然编一串设备 id 就能让中继一直替它攒帧。
  await withRelay({}, async (srv, url) => {
    const pushes = [];
    await srv.close(); // 换一台带 push 探针的
    const srv2 = await startServer({ port: 0, host: "127.0.0.1", log: {}, pushAlert: async (p) => void pushes.push(p), pushCooldownMs: 0 });
    try {
      const ghost = device(); // 它从没连上来过
      const a = await connect(`ws://127.0.0.1:${srv2.port}`, desk, [ghost.id]);
      a.send({ t: "frame", to: ghost.id, seq: 1, nonce: "n", ct: "spam", hint: { kind: "permission", priority: "high" } });
      await new Promise((r) => setTimeout(r, 60));
      const s = srv2.relay.stats();
      assert.equal(s.queued, 0, "不给从没露过面的收件人开信箱");
      assert.equal(pushes.length, 0, "也叫不醒它——中继根本没有它的 token");
      assert.equal(s.dropped.unseen, 1);
      t.diagnostic(`陌生收件人：queued=${s.queued}，dropped.unseen=${s.dropped.unseen}`);
      a.ws.close();
    } finally {
      await srv2.close();
    }
  });
});

test("版本与能力：welcome 报 v 与 caps，不带 v 的照常握手；读不懂的帧丢掉只计数；/healthz 报版本与两个落盘开关", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "relay-ver-"));
  await withRelay({ mailboxFile: join(dir, "mailbox.json") }, async (srv, url) => {
    const desk = device();
    const phone = device();

    // 新 daemon 带 v：welcome 回本机版本与能力清单
    const a = await connect(url, desk, [phone.id], { v: PROTOCOL_VERSION });
    assert.equal(a.welcome.t, "welcome");
    assert.equal(a.welcome.id, desk.id);
    assert.equal(a.welcome.v, PROTOCOL_VERSION);
    assert.deepEqual(a.welcome.caps, ["mailbox", "slot"], "没配 APNs 就没有 card 这一项");
    assert.deepEqual(a.welcome.online, []);
    t.diagnostic(`welcome = ${JSON.stringify({ ...a.welcome, id: `${a.welcome.id.slice(0, 8)}…` })}`);

    // 不带 v：照常握手，welcome 形状一模一样——daemon 的 `Wire::Welcome { online, .. }`
    // 与 App 的 `switch (m.t)` 都只读 online，多出来的字段两边都不看。
    const b = await connect(url, phone, [desk.id]);
    assert.equal(b.welcome.v, PROTOCOL_VERSION);
    assert.deepEqual(b.welcome.online, [desk.id]);
    await a.next(); // peer online

    // 读不懂的帧：丢掉、计数，不回错、不断连接，后面的帧照常走
    b.send({ t: "from-the-future", whatever: 1 });
    b.send({ t: "frame", to: desk.id, seq: 1, nonce: "n", ct: "still-here" });
    assert.equal((await a.next()).ct, "still-here", "未知帧之后一切照旧");
    assert.equal(b.ws.readyState, b.ws.OPEN);

    const health = await fetch(`http://127.0.0.1:${srv.port}/healthz`).then((r) => r.json());
    assert.equal(health.ok, true);
    assert.equal(health.version, PROTOCOL_VERSION);
    assert.deepEqual(health.caps, ["mailbox", "slot"]);
    assert.deepEqual(health.persist, { pushTokens: false, mailbox: true }, "两个落盘开关分别报");
    assert.equal(health.dropped.unknown, 1);
    t.diagnostic(`/healthz = ${JSON.stringify(health)}`);
    a.ws.close();
    b.ws.close();
  });

  // 配了 APNs（这里用一个假的 pushLiveActivity 代替）→ caps 里多一项 card：对方据它决定值不值得先起锁屏卡。
  await withRelay({ pushLiveActivity: async () => {} }, async (srv, url) => {
    const c = await connect(url, device(), []);
    assert.deepEqual(c.welcome.caps, ["mailbox", "slot", "card"]);
    c.ws.close();
  });
});

test("信箱：同一个 slot 新的压过旧的；pri 1 满了先丢、每对至多 lossyPerSender 封，卡不被挤掉；pri 0 不保管", async () => {
  const desk = device();
  const phone = device();
  await withRelay({ limits: { mailboxPerDevice: 4, lossyPerSender: 2 } }, async (srv, url) => {
    const a = await connect(url, desk, [phone.id]);
    const b = await connect(url, phone, [desk.id]);
    await a.next();
    b.ws.close();
    await a.next();
    const box = () => srv.relay._internals.mailbox.get(phone.id).map((e) => e.env.ct);
    a.send({ t: "frame", to: phone.id, seq: 1, nonce: "n", ct: "card-1" });
    a.send({ t: "frame", to: phone.id, seq: 2, nonce: "n", ct: "glance-a1", slot: "glanceA", pri: 1 });
    a.send({ t: "frame", to: phone.id, seq: 3, nonce: "n", ct: "glance-a2", slot: "glanceA", pri: 1 });
    await new Promise((r) => setTimeout(r, 50));
    assert.deepEqual(box(), ["card-1", "glance-a2"], "同一条会话的「一眼」只留最新的");

    a.send({ t: "frame", to: phone.id, seq: 4, nonce: "n", ct: "glance-b", slot: "glanceB", pri: 1 });
    a.send({ t: "frame", to: phone.id, seq: 5, nonce: "n", ct: "glance-c", slot: "glanceC", pri: 1 });
    await new Promise((r) => setTimeout(r, 50));
    assert.deepEqual(box(), ["card-1", "glance-b", "glance-c"], "可丢的每对至多两封，丢最旧的那封");

    a.send({ t: "frame", to: phone.id, seq: 6, nonce: "n", ct: "card-2" });
    a.send({ t: "frame", to: phone.id, seq: 7, nonce: "n", ct: "card-3" });
    await new Promise((r) => setTimeout(r, 50));
    assert.deepEqual(box(), ["card-1", "glance-c", "card-2", "card-3"], "信箱满了先丢可丢的，卡一封不丢");

    a.send({ t: "frame", to: phone.id, seq: 8, nonce: "n", ct: "live", pri: 0 });
    a.send({ t: "frame", to: phone.id, seq: 9, nonce: "n", ct: "bad-slot", slot: "has space", pri: 1 });
    await new Promise((r) => setTimeout(r, 50));
    assert.ok(!box().includes("live"), "pri 0 不进信箱");
    assert.ok(box().includes("bad-slot"), "认不得的 slot 当没写，帧照样保管");
    a.ws.close();
  });
});

test("落盘是异步的，退出前同步写一次：关服务后文件里是最后那一份", async () => {
  const dir = mkdtempSync(join(tmpdir(), "relay-persist-"));
  const mailboxFile = join(dir, "mailbox.json");
  const pushTokensFile = join(dir, "push-tokens.json");
  const desk = device();
  const phone = device();
  const srv = await startServer({ port: 0, host: "127.0.0.1", log: {}, pushAlert: async () => {}, pushCooldownMs: 0, mailboxFile, pushTokensFile });
  const url = `ws://127.0.0.1:${srv.port}`;
  const a = await connect(url, desk, [phone.id]);
  const b = await connect(url, phone, [desk.id]);
  await a.next();
  b.send({ t: "push", apns: PHONE_APNS, la: "ef".repeat(32) });
  b.ws.close();
  await a.next();
  a.send({ t: "frame", to: phone.id, seq: 1, nonce: "n", ct: "keep-me" });
  await new Promise((r) => setTimeout(r, 30)); // 中继收下了，但攒写的那 200 ms 还没到点
  assert.equal(existsSync(mailboxFile), false, "写盘是攒着异步做的，不挡转发");
  a.ws.close();
  await srv.close(); // 关服务前同步写一次，攒着的那一份不能丢

  const box = JSON.parse(readFileSync(mailboxFile, "utf8"));
  assert.deepEqual(box[phone.id].map((e) => e.env.ct), ["keep-me"], "没等到攒写就关了，同步那一次把它写下去了");
  const tokens = JSON.parse(readFileSync(pushTokensFile, "utf8"));
  assert.deepEqual([tokens[phone.id].apns, tokens[phone.id].la], [PHONE_APNS, "ef".repeat(32)]);
  assert.equal("token" in tokens[phone.id], false, "不再写 RN 版的 Expo token");
  assert.deepEqual(tokens[phone.id].peers, [desk.id], "peers 与 token 同在这一份里，一起活过重启");
  assert.deepEqual(
    readdirSync(dir).filter((f) => f.includes(".tmp")),
    [],
    "没留下写了一半的临时文件",
  );
});

test("坏的 hello 被拒", async () => {
  const srv = await startServer({ port: 0, host: "127.0.0.1", log: {} });
  try {
    const ws = new WebSocket(`ws://127.0.0.1:${srv.port}`);
    const closed = new Promise((r) => ws.on("close", (code) => r(code)));
    ws.on("message", (raw) => {
      const m = JSON.parse(raw.toString());
      if (m.t === "challenge") ws.send(JSON.stringify({ t: "hello", id: "x", pub: "AAAA", sig: "BBBB" }));
    });
    assert.equal(await closed, 4003);
  } finally {
    await srv.close();
  }
});

test("普通推送直连 APNs、带着这一帧的密文让通知扩展自己拆；被拒 410 就忘掉那台手机，下次连上重新登记", async () => {
  const pushes = [];
  const alerts = [];
  let reject = false;
  const srv = await startServer({
    port: 0,
    host: "127.0.0.1",
    log: {},
    pushAlert: async (p) => {
      pushes.push(p);
      if (reject) throw new Error("apns 410 Unregistered");
      alerts.push(p);
    },
    pushCooldownMs: 0,
  });
  const url = `ws://127.0.0.1:${srv.port}`;
  try {
    const desk = device();
    const phone = device();
    const a = await connect(url, desk, [phone.id]);
    const b = await connect(url, phone, [desk.id]);
    await a.next();
    const apns = "cd".repeat(32);
    b.send({ t: "push", token: "ExponentPushToken[test]", apns: apns.toUpperCase() });
    b.ws.close();
    await a.next();
    a.send({ t: "frame", to: phone.id, seq: 7, nonce: "N0NCE", ct: "SEALED", hint: { kind: "permission", priority: "high", request_id: "req-1" } });
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(alerts.length, 1);
    assert.equal(alerts[0].to, apns);
    assert.equal(alerts[0].env.ct, "SEALED", "密文原样交给 APNs 那一路");
    assert.equal(alerts[0].env.from, desk.id);
    assert.equal(alerts[0].priority, "high");
    reject = true;
    a.send({ t: "frame", to: phone.id, seq: 8, nonce: "N0NCE", ct: "SEALED", hint: { kind: "permission", priority: "high" } });
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(pushes.length, 2, "APNs 拒了 410：这一次没送到，也没有别的路可退");
    assert.equal(srv.relay._internals.pushTokens.has(phone.id), false, "坏掉的 APNs token 连同那台手机的登记一起忘掉");
    reject = false;
    a.send({ t: "frame", to: phone.id, seq: 9, nonce: "N0NCE", ct: "SEALED", hint: { kind: "permission", priority: "high" } });
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(pushes.length, 2, "忘掉之后不再推，等它连上重新登记");
    a.ws.close();
  } finally {
    await srv.close();
  }
  // 载荷：mutable-content、Time Sensitive、信封装得下才带；正文只是那句通用的话。
  const env = { seq: 1, from: "d", to: "p", nonce: "n", ct: "c" };
  const p = apnsAlertPayload({ body: "有一条待审批", kind: "permission", requestId: "r", env });
  assert.equal(p.aps["mutable-content"], 1);
  assert.equal(p.aps["interruption-level"], "time-sensitive");
  assert.equal(p.aps.category, "ROVIIX_CARD");
  assert.deepEqual(p.roviix, { kind: "permission", request_id: "r", env });
  const big = apnsAlertPayload({ body: "有一条待审批", kind: "permission", env: { ...env, ct: "x".repeat(APNS_MAX) } });
  assert.equal(big.roviix.env, undefined, "装不下 4KB 就不带密文");
  assert.equal(apnsAlertPayload({ body: "有会话在等你", kind: "idle" }).aps["interruption-level"], "active");
});

test("原生手机端同时登记了 APNs 与 la：prefer=card 时先起锁屏卡、紧接着发带密文的 APNs 唤醒通知扩展解密填卡", async () => {
  const order = [];
  const srv = await startServer({
    port: 0,
    host: "127.0.0.1",
    log: {},
    pushLiveActivity: async (p) => void order.push({ kind: "la", p }),
    pushAlert: async (p) => void order.push({ kind: "alert", p }),
    pushCooldownMs: 0,
  });
  const url = `ws://127.0.0.1:${srv.port}`;
  try {
    const desk = device();
    const phone = device();
    const a = await connect(url, desk, [phone.id]);
    const b = await connect(url, phone, [desk.id]);
    await a.next();
    b.send({ t: "push", apns: "ab".repeat(32), la: "cd".repeat(32) });
    b.ws.close();
    await a.next();
    a.send({
      t: "frame",
      to: phone.id,
      seq: 1,
      nonce: "N",
      ct: "CARD_CIPHERTEXT",
      hint: { kind: "permission", priority: "high", prefer: "card", request_id: "req-99" },
    });
    await new Promise((r) => setTimeout(r, 40));
    assert.deepEqual(
      order.map((x) => x.kind),
      ["la", "alert"],
      "先起锁屏卡，紧接着发带密文的 APNs 唤醒通知扩展",
    );
    assert.equal(order[0].p.sound, false, "有 APNs 通知跟在后面、响的是它：锁屏卡不出声");
    assert.equal(order[0].p.env.ct, "CARD_CIPHERTEXT", "锁屏卡也带上这一帧的密文，被它拉起来的 App 拆开");
    assert.equal(order[1].p.env.ct, "CARD_CIPHERTEXT", "通知扩展拿到完整密文当场拆开");
    a.ws.close();
  } finally {
    await srv.close();
  }
});

const pause = (ms) => new Promise((r) => setTimeout(r, ms));

test("帧速率是一只桶：一条一直在流的连接只慢到补的那个速率、不整段黑掉；丢了回发件人一声 rate", async () => {
  // 桶深 5、每分钟补 600（一秒 10 个）。钟由测试拨。
  let clock = 1_800_000_000_000;
  await withRelay({ limits: { framesPerMinute: 600, framesBurst: 5 }, now: () => clock }, async (srv, url) => {
    const desk = device();
    const phone = device();
    const b = await connect(url, phone, [desk.id]);
    const a = await connect(url, desk, [phone.id]);
    await b.next(); // peer online
    // 到了手机的帧另记一份（`next()` 等不到时留下的那个等候者会吃掉下一帧）。
    const arrived = [];
    b.ws.on("message", (raw) => {
      const m = JSON.parse(raw.toString());
      if (m.t === "frame") arrived.push(m.ct);
    });
    const drain = async () => {
      await pause(60);
      return arrived.splice(0);
    };
    // hello 占掉 1 个：一口气 6 帧，头 4 帧到、后 2 帧丢，发件人听到一声 rate（不是每丢一帧一声）。
    for (let i = 1; i <= 6; i++) a.send({ t: "frame", to: phone.id, seq: i, nonce: "n", ct: `f${i}`, exp: 0 });
    assert.deepEqual(await drain(), ["f1", "f2", "f3", "f4"]);
    const said = await a.next();
    assert.deepEqual([said.t, said.code], ["error", "rate"]);
    assert.equal(srv.relay.stats().dropped.rate, 2);
    // 过了 300 毫秒补回 3 个：接着发 4 帧，到 3 帧。之前那一版要等这一分钟过完，这中间每一帧都丢。
    clock += 300;
    for (let i = 7; i <= 10; i++) a.send({ t: "frame", to: phone.id, seq: i, nonce: "n", ct: `f${i}`, exp: 0 });
    assert.deepEqual(await drain(), ["f7", "f8", "f9"]);
    // 歇够了桶也只攒到 5 个。
    clock += 60_000;
    for (let i = 11; i <= 17; i++) a.send({ t: "frame", to: phone.id, seq: i, nonce: "n", ct: `f${i}`, exp: 0 });
    assert.deepEqual(await drain(), ["f11", "f12", "f13", "f14", "f15"]);
    assert.equal(a.ws.readyState, a.ws.OPEN, "超速不断连接");
    a.ws.close();
    b.ws.close();
  });
  // 缺省的桶装得下一条 25 帧每秒在流的会话连同手机每帧回的那一声 ack：一分钟 1500 帧，一帧不丢。
  await withRelay({}, async (srv, url) => {
    const desk = device();
    const phone = device();
    const b = await connect(url, phone, [desk.id]);
    const a = await connect(url, desk, [phone.id]);
    await b.next();
    let got = 0;
    b.ws.on("message", () => (got += 1));
    for (let i = 1; i <= 1100; i++) a.send({ t: "frame", to: phone.id, seq: i, nonce: "n", ct: "t", exp: 0 });
    await pause(300);
    assert.equal(srv.relay.stats().dropped.rate, 0);
    assert.equal(got, 1100);
    a.ws.close();
    b.ws.close();
  });
});

test("APNs localization keys accompany encrypted content and preserve caller-supplied bodies", () => {
  const env = { seq: 7, from: "computer", to: "phone", nonce: "nonce", ct: "ciphertext" };
  const alert = apnsAlertPayload({ kind: "permission", locKey: "ROVIIX_PUSH_CARD", requestId: "req-7", env });
  assert.deepEqual(alert.aps.alert, { title: "Roviix", "loc-key": "ROVIIX_PUSH_CARD" });
  assert.deepEqual(alert.roviix.env, env);
  assert.equal(alert.roviix.request_id, "req-7");
  assert.equal(apnsAlertPayload({ kind: "elicitation" }).aps.alert["loc-key"], "ROVIIX_PUSH_CARD");
  assert.equal(apnsAlertPayload({ kind: "idle" }).aps.alert["loc-key"], "ROVIIX_PUSH_NOTICE");
  assert.deepEqual(apnsAlertPayload({ body: "Custom message", kind: "idle" }).aps.alert, {
    title: "Roviix", body: "Custom message",
  });
  assert.deepEqual(apnsAlertPayload({ body: "有会话在等你", kind: "idle" }).aps.alert, {
    title: "Roviix", body: "有会话在等你",
  });

  const live = liveActivityStartPayload({ kind: "permission", sound: false, env });
  assert.deepEqual(live.aps.alert, { title: "Roviix", "loc-key": "ROVIIX_LIVE_ACTIVITY" });
  const props = JSON.parse(live.aps["content-state"].props);
  assert.equal(props.pending, true);
  assert.equal(props.cmdVerb, "");
  assert.equal(props.why, "");
  assert.deepEqual(props.env, env);
  assert.deepEqual(liveActivityStartPayload({
    kind: "permission", locKey: "ROVIIX_LIVE_ACTIVITY", body: "Custom message",
  }).aps.alert, { title: "Roviix", "loc-key": "ROVIIX_LIVE_ACTIVITY", body: "Custom message", sound: "default" });
});

test("锁屏上那张卡由电脑改：手机登记它的更新 token，电脑带 hint.kind=activity 的帧在手机没看着时变成一次 update / end；不叫人", async () => {
  const acts = [];
  const pushes = [];
  const cards = [];
  const srv = await startServer({
    port: 0,
    host: "127.0.0.1",
    log: {},
    pushAlert: async (p) => void pushes.push(p),
    pushLiveActivity: async (p) => void cards.push(p),
    pushActivityUpdate: async (p) => void acts.push(p),
    pushCooldownMs: 0,
  });
  const url = `ws://127.0.0.1:${srv.port}`;
  const state = (mode, extra = {}) => ({ mode, z: "SEALED-BY-THE-DESK", startedAt: 1, updatedAt: 2, ...extra });
  const act = (seq, a) => ({ t: "frame", seq, nonce: "n", ct: `row${seq}`, exp: 0, hint: { kind: "activity", priority: "low", act: a } });
  try {
    const desk = device();
    const other = device();
    const phone = device();
    const a = await connect(url, desk, [phone.id]);
    assert.ok(a.welcome.caps.includes("act"), "认得 activity 的中继在 caps 里说一声：daemon 见到才发");
    const o = await connect(url, other, [phone.id]);
    const b = await connect(url, phone, [desk.id, other.id]);
    await a.next(); // peer online
    await o.next();
    const lau = "cd".repeat(40);
    b.send({ t: "push", apns: PHONE_APNS, la: "ab".repeat(32), lau: lau.toUpperCase() });
    await pause(30);
    assert.equal(srv.relay.stats().activities, 1);

    // ① 推一次 update，token 是那张卡自己的那一枚；不出声、不叫人。手机的连接还「在前台」也推：电脑只在手机把卡交给它之后
    //    才发，而手机刚被挂起、没来得及说 `bg` 的那一阵，连接要等心跳才被认出是死的——那 30–60 秒里卡不能不动。
    a.send({ ...act(1, { event: "update", pri: 1, state: state("running"), stale: 1_900_000_000 }), to: phone.id });
    assert.equal((await b.next()).ct, "row1");
    await pause(30);
    assert.equal(acts.length, 1);
    assert.deepEqual([acts[0].to, acts[0].event, acts[0].urgent, acts[0].stale], [lau, "update", false, 1_900_000_000]);
    assert.equal(acts[0].state.z, "SEALED-BY-THE-DESK", "卡面里封着的那一截原样带过去：中继拆不开");
    assert.deepEqual([pushes.length, cards.length], [0, 0], "改锁屏卡不是叫人");
    assert.equal(srv.relay.stats().activitiesDriven, 1);

    // ② 手机说在后台（挂起前 socket 还活着）：一样推。
    b.send({ t: "bg" });
    await pause(20);
    a.send({ ...act(2, { event: "update", pri: 1, urgent: true, state: state("running", { updatedAt: 9 }) }), to: phone.id });
    await b.next();
    await pause(30);
    assert.equal(acts.length, 2);
    acts.shift();

    // ③ 不急的改一秒里不重复；急的（换了一种）照发。
    a.send({ ...act(3, { event: "update", pri: 1, state: state("running", { updatedAt: 3 }) }), to: phone.id });
    await b.next();
    await pause(30);
    assert.equal(acts.length, 1, "紧跟着的不急的那一下不推");
    a.send({ ...act(4, { event: "update", pri: 0, urgent: true, state: state("completed") }), to: phone.id });
    await b.next();
    await pause(30);
    assert.equal(acts.length, 2);
    assert.deepEqual([acts[1].urgent, acts[1].state.mode], [true, "completed"]);

    // ④ 另一台电脑：它那一份不比占着这张卡的那台要紧，不盖；更要紧（来了卡）才接手。
    o.send({ ...act(1, { event: "update", pri: 0, urgent: true, state: state("completed", { z: "FROM-OTHER" }) }), to: phone.id });
    await b.next();
    await pause(30);
    assert.equal(acts.length, 2, "一样要紧的不盖别的电脑正改着的那一份");
    o.send({ ...act(2, { event: "update", pri: 2, urgent: true, state: state("card", { z: "FROM-OTHER" }) }), to: phone.id });
    await b.next();
    await pause(30);
    assert.equal(acts.length, 3);
    assert.equal(acts[2].state.z, "FROM-OTHER");

    // ⑤ 收了（end）：带着留到几时；那枚 token 从此忘掉，之后的改不再推。
    o.send({ ...act(3, { event: "end", pri: 0, state: state("completed"), dismiss: 1_900_000_100 }), to: phone.id });
    await b.next();
    await pause(30);
    assert.equal(acts.length, 4);
    assert.deepEqual([acts[3].event, acts[3].dismiss], ["end", 1_900_000_100]);
    assert.equal(srv.relay.stats().activities, 0);
    a.send({ ...act(5, { event: "update", pri: 1, urgent: true, state: state("running") }), to: phone.id });
    await b.next();
    await pause(30);
    assert.equal(acts.length, 4, "没有卡可改了");

    // ⑥ 手机明说那张卡收了（`lau: null`）也一样；不带 `lau` 的登记不动它。
    b.send({ t: "push", apns: PHONE_APNS, lau });
    await pause(20);
    b.send({ t: "push", apns: PHONE_APNS });
    await pause(20);
    assert.equal(srv.relay.stats().activities, 1, "不带 lau 的登记照旧留着");
    b.send({ t: "push", apns: PHONE_APNS, lau: null });
    await pause(20);
    assert.equal(srv.relay.stats().activities, 0);
    a.ws.close();
    o.ws.close();
    b.ws.close();
  } finally {
    await srv.close();
  }
});

test("改着锁屏卡的那台电脑掉了线没回来：中继照它最后那一份补一声过时（只多一枚明文的 frozen）；回来了、等你拍板的那一张都不补", async () => {
  const acts = [];
  const srv = await startServer({
    port: 0,
    host: "127.0.0.1",
    log: {},
    pushAlert: async () => {},
    pushActivityUpdate: async (p) => void acts.push(p),
    pushCooldownMs: 0,
    activityOrphanMs: 80,
  });
  const url = `ws://127.0.0.1:${srv.port}`;
  const frame = (to, seq, a) => ({ t: "frame", to, seq, nonce: "n", ct: "row", exp: 0, hint: { kind: "activity", priority: "low", act: a } });
  try {
    const desk = device();
    const phone = device();
    let a = await connect(url, desk, [phone.id]);
    const b = await connect(url, phone, [desk.id]);
    await a.next();
    const lau = "ee".repeat(40);
    b.send({ t: "push", apns: PHONE_APNS, lau });
    await pause(20);
    b.ws.close();
    await a.next(); // peer offline

    // 在跑的那一张：电脑掉线 80 毫秒没回来 → 补一份 frozen，密文原样、过时时刻是此刻。
    a.send(frame(phone.id, 1, { event: "update", pri: 1, state: { mode: "running", z: "SEALED", updatedAt: 111 } }));
    await pause(30);
    assert.equal(acts.length, 1);
    a.ws.close();
    await pause(160);
    assert.equal(acts.length, 2);
    assert.deepEqual([acts[1].event, acts[1].state.frozen, acts[1].state.z, acts[1].state.updatedAt], ["update", true, "SEALED", 111]);
    assert.ok(acts[1].stale > 0);
    assert.equal(srv.relay.stats().activitiesDriven, 0);

    // 它回来再改一次，盖掉那一份；又掉线、很快回来：不补。
    a = await connect(url, desk, [phone.id]);
    a.send(frame(phone.id, 2, { event: "update", pri: 1, urgent: true, state: { mode: "running", z: "AGAIN", updatedAt: 222 } }));
    await pause(30);
    assert.equal(acts.length, 3);
    a.ws.close();
    await pause(20);
    a = await connect(url, desk, [phone.id]);
    await pause(160);
    assert.equal(acts.length, 3, "回来了就不补：它自己会再说");

    // 等你拍板的那一张不补：它有自己的到期。
    a.send(frame(phone.id, 3, { event: "update", pri: 2, urgent: true, state: { mode: "card", z: "CARD" } }));
    await pause(30);
    assert.equal(acts.length, 4);
    a.ws.close();
    await pause(160);
    assert.equal(acts.length, 4);
  } finally {
    await srv.close();
  }
});

test("来了卡：锁屏上有一张这台电脑正改着的卡就不另起（它自己紧跟着把那一张改成卡）；没有才起，起的那一张带着电脑封好的卡面", async () => {
  const order = [];
  const srv = await startServer({
    port: 0,
    host: "127.0.0.1",
    log: {},
    pushAlert: async (p) => void order.push({ kind: "alert", p }),
    pushLiveActivity: async (p) => void order.push({ kind: "start", p }),
    pushActivityUpdate: async (p) => void order.push({ kind: "act", p }),
    pushCooldownMs: 0,
  });
  const url = `ws://127.0.0.1:${srv.port}`;
  const cardState = { mode: "card", z: "SEALED-CARD", requestId: "req-7", startedAt: 1, expiresAt: 2 };
  const card = (to, seq) => ({
    t: "frame", to, seq, nonce: "N", ct: "CARD_CIPHERTEXT",
    hint: { kind: "permission", priority: "high", prefer: "card", request_id: "req-7", act: { event: "update", pri: 2, state: cardState, stale: 1_900_000_000 } },
  });
  try {
    const desk = device();
    const other = device();
    const phone = device();
    const a = await connect(url, desk, [phone.id]);
    const o = await connect(url, other, [phone.id]);
    const b = await connect(url, phone, [desk.id, other.id]);
    await a.next();
    await o.next();
    b.send({ t: "push", apns: PHONE_APNS, la: "ab".repeat(32) });
    await pause(20);
    b.ws.close();
    await a.next();
    await o.next();

    // ① 锁屏上没有卡：照旧起一张（push-to-start），卡面是电脑封好的那一份；紧跟那一条会响的通知。
    a.send(card(phone.id, 1));
    await pause(40);
    assert.deepEqual(order.map((x) => x.kind), ["start", "alert"]);
    assert.deepEqual(order[0].p.state, cardState);
    assert.equal(order[0].p.env.ct, "CARD_CIPHERTEXT");

    // ② 手机被那张卡拉起来、登记了它的更新 token，这台电脑接着改它（在跑）；再来一张卡：不另起——响一声，它自己紧跟着把那一张改成卡。
    order.length = 0;
    const b2 = await connect(url, phone, [desk.id, other.id]);
    await a.next();
    await o.next();
    b2.send({ t: "push", apns: PHONE_APNS, la: "ab".repeat(32), lau: "cd".repeat(40) });
    await pause(20);
    b2.ws.close();
    await a.next();
    await o.next();
    const activity = (seq, act) => ({ t: "frame", to: phone.id, seq, nonce: "n", ct: "row", exp: 0, hint: { kind: "activity", priority: "low", act } });
    a.send(activity(2, { event: "update", pri: 1, state: { mode: "running", z: "RUN" } }));
    await pause(30);
    a.send(card(phone.id, 3));
    await pause(40);
    assert.deepEqual(order.map((x) => x.kind), ["act", "alert"], "不另起一张：只响一声");
    a.send(activity(4, { event: "update", pri: 2, urgent: true, state: cardState, stale: 1_900_000_000 }));
    await pause(30);
    assert.deepEqual(order.map((x) => x.kind), ["act", "alert", "act"]);
    assert.deepEqual([order[2].p.to, order[2].p.event, order[2].p.urgent, order[2].p.stale], ["cd".repeat(40), "update", true, 1_900_000_000]);
    assert.deepEqual(order[2].p.state, cardState);

    // ③ 另一台电脑的卡：正改着那张卡的不是它，它不知道那张卡——照旧另起一张。
    order.length = 0;
    o.send({ ...card(phone.id, 1), ct: "OTHER_CARD" });
    await pause(40);
    assert.deepEqual(order.map((x) => x.kind), ["start", "alert"]);
    assert.equal(order[0].p.env.ct, "OTHER_CARD");
    a.ws.close();
    o.ws.close();
  } finally {
    await srv.close();
  }

  // 载荷：改与收的形状、装不下时去掉封着的那一截。
  const up = liveActivityUpdatePayload({ event: "update", state: { mode: "running", z: "Z", startedAt: 5 }, stale: 1_900_000_000.9 }, 1_700_000_000_000);
  assert.deepEqual(Object.keys(up.aps).sort(), ["content-state", "event", "stale-date", "timestamp"]);
  assert.deepEqual([up.aps.event, up.aps.timestamp, up.aps["stale-date"]], ["update", 1_700_000_000, 1_900_000_000]);
  assert.equal(up.aps["content-state"].name, "InboxActivity");
  assert.deepEqual(JSON.parse(up.aps["content-state"].props), { mode: "running", z: "Z", startedAt: 5 });
  const end = liveActivityUpdatePayload({ event: "end", state: { mode: "completed" }, dismiss: 1_900_000_100 });
  assert.deepEqual([end.aps.event, end.aps["dismissal-date"]], ["end", 1_900_000_100]);
  assert.equal("dismissal-date" in liveActivityUpdatePayload({ event: "update", state: {}, dismiss: 9 }).aps, false, "留到几时只对收有用");
  const fat = liveActivityUpdatePayload({ event: "update", state: { mode: "running", startedAt: 5, z: "x".repeat(APNS_MAX) } });
  assert.deepEqual(JSON.parse(fat.aps["content-state"].props), { mode: "running", startedAt: 5 }, "装不下就只带那几样明文的码");
  assert.equal(liveActivityUpdatePayload({ event: "update", state: { mode: "x".repeat(APNS_MAX) } }), null, "还装不下就不发");
  // 起卡：卡面与那一帧的密文一起装不下时先留卡面（它一出来就是真的），再不行才是通用的那一份。
  const env = { seq: 7, from: "f".repeat(32), to: "t".repeat(32), nonce: "NONCE", ct: "c".repeat(2600) };
  const both = liveActivityStartPayload({ body: "有一条待审批", kind: "permission", sound: false, env: { ...env, ct: "CT" }, state: cardState });
  assert.deepEqual(JSON.parse(both.aps["content-state"].props), { ...cardState, env: { ...env, ct: "CT" } });
  const tight = liveActivityStartPayload({ body: "有一条待审批", kind: "permission", sound: false, env, state: { ...cardState, z: "z".repeat(1400) } });
  const kept = JSON.parse(tight.aps["content-state"].props);
  assert.deepEqual(["env" in kept, kept.z.length], [false, 1400]);
  const none = liveActivityStartPayload({ body: "有一条待审批", kind: "permission", sound: false, state: { ...cardState, z: "z".repeat(APNS_MAX) } });
  assert.equal(JSON.parse(none.aps["content-state"].props).pending, true);
  for (const p of [both, tight, none]) assert.ok(Buffer.byteLength(JSON.stringify(p)) <= APNS_MAX);
});

test("连接看着在线不等于那一头真的在：带提示的帧交给了前台的连接却等不到 ack，过一会儿照没人在线推一次；ack 了就不推", async () => {
  const pushes = [];
  const srv = await startServer({
    port: 0,
    host: "127.0.0.1",
    log: {},
    pushAlert: async (p) => void pushes.push(p),
    pushCooldownMs: 0,
    wakeUnackedMs: 60,
  });
  const url = `ws://127.0.0.1:${srv.port}`;
  const card = (seq, extra = {}) => ({ t: "frame", seq, nonce: "n", ct: `card${seq}`, hint: { kind: "permission", priority: "high" }, ...extra });
  try {
    const desk = device();
    const phone = device();
    const a = await connect(url, desk, [phone.id]);
    const b = await connect(url, phone, [desk.id]);
    await a.next(); // peer online
    b.send({ t: "push", apns: PHONE_APNS });
    await pause(20);

    // ① 手机在前台、收到就 ack：不推。
    a.send({ ...card(1), to: phone.id });
    assert.equal((await b.next()).ct, "card1");
    b.send({ t: "ack", to: desk.id, seq: 1 });
    await a.next();
    await pause(120);
    assert.equal(pushes.length, 0, "ack 了的不推");

    // ② 连接还在、那一头没出声（挂起了、没信号了）：过了那一会儿推一次。临时帧（中继不保管）也一样等 ack。
    a.send({ ...card(2), to: phone.id });
    assert.equal((await b.next()).ct, "card2");
    await pause(20);
    assert.equal(pushes.length, 0, "先等它 ack");
    await pause(120);
    assert.equal(pushes.length, 1);
    assert.equal(pushes[0].env.ct, "card2", "推的就是没等到 ack 的那一帧");
    assert.equal(srv.relay.stats().unackedWakes, 1);
    a.send({ ...card(3, { exp: 0 }), to: phone.id });
    await b.next();
    await pause(120);
    assert.equal(pushes.length, 2, "带提示的临时帧（交还的那一声）没 ack 也补推");

    // ③ ack 是累积的：到 5 为止的都算到了。
    a.send({ ...card(4), to: phone.id });
    a.send({ ...card(5, { exp: 0 }), to: phone.id });
    await b.next();
    await b.next();
    b.send({ t: "ack", to: desk.id, seq: 5 });
    await pause(120);
    assert.equal(pushes.length, 2);
    assert.equal(srv.relay.stats().unackedWakes, 2);
    a.ws.close();
    b.ws.close();
  } finally {
    await srv.close();
  }
});

test("开发包的 token 发到生产环境被拒（400 BadDeviceToken）：换 sandbox 再发一次、成了记住；两边都不认才算坏 token", async () => {
  const PROD = "https://api.push.apple.com";
  const SANDBOX = "https://api.sandbox.push.apple.com";
  assert.equal(apnsOtherHost(PROD), SANDBOX);
  assert.equal(apnsOtherHost(SANDBOX), PROD);
  assert.equal(apnsOtherHost("https://example.test"), null, "不是 Apple 的那两个环境就没有另一个可换");
  const bad = () => Object.assign(new Error('apns 400 {"reason":"BadDeviceToken"}'));
  const known = new Map();

  // ① 生产环境认它：只发一次，不记。
  let calls = [];
  await apnsTry(async (host) => void calls.push(host), "tok-prod", PROD, known);
  assert.deepEqual(calls, [PROD]);
  assert.equal(known.size, 0);

  // ② 开发包的 token：生产拒了，换 sandbox 成了，记住；下一推直接走 sandbox。
  calls = [];
  const dev = async (host) => {
    calls.push(host);
    if (host === PROD) throw bad();
  };
  await apnsTry(dev, "tok-dev", PROD, known);
  assert.deepEqual(calls, [PROD, SANDBOX]);
  assert.equal(known.get("tok-dev"), SANDBOX);
  calls = [];
  await apnsTry(dev, "tok-dev", PROD, known);
  assert.deepEqual(calls, [SANDBOX], "记住了：不再先撞一次生产");

  // ③ 记着 sandbox 的那一枚后来换成了生产的包（同一枚 token 不会，但记错了也回得来）：sandbox 拒了换回生产。
  calls = [];
  known.set("tok-back", SANDBOX);
  await apnsTry(async (host) => {
    calls.push(host);
    if (host === SANDBOX) throw bad();
  }, "tok-back", PROD, known);
  assert.deepEqual(calls, [SANDBOX, PROD]);
  assert.equal(known.get("tok-back"), PROD);

  // ④ 两个环境都不认：抛出去（上面据它忘掉那台手机的登记），不记。
  calls = [];
  await assert.rejects(
    apnsTry(async (host) => {
      calls.push(host);
      throw bad();
    }, "tok-dead", PROD, known),
    /apns 400/,
  );
  assert.deepEqual(calls, [PROD, SANDBOX]);
  assert.equal(known.has("tok-dead"), false);

  // ⑤ 别的错（410 注销了、500、断线）不换环境。
  for (const msg of ['apns 410 {"reason":"Unregistered"}', 'apns 400 {"reason":"BadTopic"}', "apns 500", "socket hang up"]) {
    calls = [];
    await assert.rejects(
      apnsTry(async (host) => {
        calls.push(host);
        throw new Error(msg);
      }, "tok-x", PROD, known),
    );
    assert.deepEqual(calls, [PROD], msg);
  }
});

test("离线设备零明文唤醒回调：只对已认得且进信箱的离线帧触发，受冷却保护，上线后自动补投信箱", async () => {
  const wakes = [];
  let fakeNow = 1_700_000_000_000;
  const srv = await startServer({
    port: 0,
    log: {},
    now: () => fakeNow,
    deviceWakeCooldownMs: 5_000,
    wakeDevice: async (payload) => {
      wakes.push(payload);
    },
  });
  const url = `ws://127.0.0.1:${srv.port}`;
  try {
    const phone = device();
    const box = device();

    // 1. 双向握手认人后让对端节点下线
    const cPhone = await connect(url, phone, [box.id]);
    const cBox1 = await connect(url, box, [phone.id]);
    await cPhone.next(); // peer online
    cBox1.ws.close();
    await cPhone.next(); // peer offline

    // 2. 临时帧（exp: 0）不进信箱，不触发离线唤醒回调
    cPhone.send({ t: "frame", to: box.id, seq: 1, exp: 0, nonce: "n0", ct: "ephemeral" });
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(wakes.length, 0);

    // 3. 正式指令帧进信箱并触发零明文唤醒（不含 ct/nonce），冷却窗内连发只触发一次
    cPhone.send({ t: "frame", to: box.id, seq: 2, nonce: "n1", ct: "say-hello-1" });
    cPhone.send({ t: "frame", to: box.id, seq: 3, nonce: "n2", ct: "say-hello-2" });
    await new Promise((r) => setTimeout(r, 30));
    assert.deepEqual(wakes, [{ deviceId: box.id }]);

    // 4. 跨过冷却窗后再发触发第二次唤醒；节点重连后按序收齐三封信封
    fakeNow += 6_000;
    cPhone.send({ t: "frame", to: box.id, seq: 4, nonce: "n3", ct: "say-hello-3" });
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(wakes.length, 2);

    const cBox2 = await connect(url, box, [phone.id]);
    const f1 = await cBox2.next();
    const f2 = await cBox2.next();
    const f3 = await cBox2.next();
    assert.deepEqual([f1.ct, f2.ct, f3.ct], ["say-hello-1", "say-hello-2", "say-hello-3"]);

    cPhone.ws.close();
    cBox2.ws.close();
  } finally {
    await srv.close();
  }
});

test("防占坑与内存封顶：单 IP 信箱配额、过期槽即时回收、已登记推送真机驱逐匿名槽及过客关系表 LRU", async () => {
  let fakeNow = 1_700_000_000_000;
  const srv = await startServer({
    port: 0,
    log: {},
    now: () => fakeNow,
    trustProxy: true,
    limits: {
      mailboxRecipients: 2,
      mailboxRecipientsPerIp: 1,
      peersPerDevice: 4,
      knownDevices: 3,
    },
  });
  const url = `ws://127.0.0.1:${srv.port}`;
  try {
    const ipAttacker = { "x-forwarded-for": "203.0.113.10" };
    const ipOther = { "x-forwarded-for": "198.51.100.20" };
    const ipRealPhone = { "x-forwarded-for": "192.0.2.30" };

    // 1. 单 IP 只能占 1 个离线信箱槽位（防单机脚本零成本占满全局槽位），且超长 peers 自动截断、断开后空 watchers 自动回收
    const aSender = device();
    const aRecv1 = device();
    const aRecv2 = device();
    const manyPeers = Array.from({ length: 12 }, () => device().id);

    const cR1 = await connect(url, aRecv1, [aSender.id, ...manyPeers], { headers: ipAttacker });
    assert.equal(srv.relay._internals.lastPeers.get(aRecv1.id).size, 4, "hello.peers 按 peersPerDevice 截断");
    cR1.ws.close();
    const cR2 = await connect(url, aRecv2, [aSender.id], { headers: ipAttacker });
    cR2.ws.close();
    await new Promise((r) => setTimeout(r, 30));
    for (const p of manyPeers) {
      assert.equal(srv.relay._internals.watchers.has(p), false, "下线后空 watcher 集合不滞留内存");
    }

    const cASend = await connect(url, aSender, [aRecv1.id, aRecv2.id], { headers: ipAttacker });
    cASend.send({ t: "frame", to: aRecv1.id, seq: 1, exp: Math.floor((fakeNow + 10_000) / 1000), nonce: "n1", ct: "squat-1" });
    cASend.send({ t: "frame", to: aRecv2.id, seq: 1, exp: Math.floor((fakeNow + 10_000) / 1000), nonce: "n2", ct: "squat-2" });
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(srv.relay._internals.mailbox.has(aRecv1.id), true, "首个信箱正常建槽");
    assert.equal(srv.relay._internals.mailbox.has(aRecv2.id), false, "同一公网 IP 超出 mailboxRecipientsPerIp 被拦截");
    cASend.ws.close();

    // 2. 另一个 IP 占满第 2 个槽位后，已登记推送 token 的真实手机离线收卡时可驱逐无推送 token 的匿名占坑槽，且绝不误驱真手机
    const bSender = device();
    const bAnon = device();
    const cBAnon = await connect(url, bAnon, [bSender.id], { headers: ipOther });
    cBAnon.ws.close();
    const cBSend = await connect(url, bSender, [bAnon.id], { headers: ipOther });
    cBSend.send({ t: "frame", to: bAnon.id, seq: 1, exp: Math.floor((fakeNow + 60_000) / 1000), nonce: "nb", ct: "anon-2" });
    await new Promise((r) => setTimeout(r, 30));
    cBSend.ws.close();
    assert.equal(srv.relay._internals.mailbox.size, 2, "全局 2 个槽位已满");

    const realDesk = device();
    const realPhone = device();
    const cPhone = await connect(url, realPhone, [realDesk.id], { headers: ipRealPhone });
    cPhone.send({ t: "push", apns: "a".repeat(64) });
    await new Promise((r) => setTimeout(r, 20));
    cPhone.ws.close();
    await new Promise((r) => setTimeout(r, 20));

    const cDesk = await connect(url, realDesk, [realPhone.id], { headers: ipRealPhone });
    cDesk.send({ t: "frame", to: realPhone.id, seq: 1, nonce: "nr", ct: "real-card" });
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(srv.relay._internals.mailbox.has(realPhone.id), true, "已登记推送的真手机成功驱逐匿名占坑槽并收下离线卡");
    assert.equal(srv.relay._internals.mailbox.size, 2);

    // 3. 剩余匿名槽过期但尚未等到 30s 心跳时，新收件人写入前自动清扫过期僵尸槽；过客刷握手不会冲掉真手机与有信箱设备的 lastPeers
    fakeNow += 70_000; // bAnon (60s) 已过期，realPhone (缺省 15m) 仍有效
    for (let i = 0; i < 6; i++) {
      const passerby = device();
      const cp = await connect(url, passerby, [device().id], { headers: { "x-forwarded-for": `198.18.0.${i + 1}` } });
      cp.ws.close();
    }
    await new Promise((r) => setTimeout(r, 30));
    assert.ok(srv.relay._internals.lastPeers.size <= 3, `lastPeers 受 knownDevices 封顶，实际 ${srv.relay._internals.lastPeers.size}`);
    assert.equal(srv.relay._internals.lastPeers.has(realPhone.id), true, "已登记推送的真手机不被过客冲掉");

    const freshPeer = device();
    const cFresh = await connect(url, freshPeer, [realDesk.id], { headers: ipOther });
    cFresh.ws.close();
    await new Promise((r) => setTimeout(r, 20));
    const cDesk2 = await connect(url, realDesk, [realPhone.id, freshPeer.id], { headers: ipOther });
    cDesk.ws.close();
    cDesk2.send({ t: "frame", to: freshPeer.id, seq: 1, nonce: "nf", ct: "after-expire" });
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(srv.relay._internals.mailbox.has(freshPeer.id), true, "未等 30s 定时器也能即时回收已过期僵尸槽");
    assert.equal(srv.relay._internals.mailbox.has(realPhone.id), true, "未过期的真手机信箱完好保留");
    cDesk2.ws.close();
  } finally {
    await srv.close();
  }
});

test("腾出一个信箱仍放不下新帧时，保留原信箱", { timeout: 5000 }, async () => {
  const desk = device();
  const anonymous = device();
  const registered = device();
  const incoming = device();
  const frame = (to, ct) => ({ t: "frame", to: to.id, seq: 1, nonce: "nonce", ct });
  const oldFrame = frame(anonymous, "old");
  const protectedFrame = frame(registered, "kept".repeat(20));
  const bytes = (message) => JSON.stringify({ ...message, from: desk.id }).length;
  const limits = { mailboxRecipients: 2, mailboxTotalBytes: bytes(oldFrame) + bytes(protectedFrame) };
  await withRelay({ limits }, async (srv, url) => {
    const sender = await connect(url, desk, [anonymous.id, registered.id, incoming.id]);
    for (const recipient of [anonymous, registered, incoming]) {
      const receiver = await connect(url, recipient, [desk.id]);
      await sender.next();
      if (recipient !== anonymous) receiver.send({ t: "push", apns: PHONE_APNS });
      receiver.ws.close();
      await sender.next();
    }
    sender.send(oldFrame);
    sender.send(protectedFrame);
    sender.send(frame(incoming, "too large for the vacated mailbox"));
    const pong = once(sender.ws, "pong");
    sender.ws.ping();
    await pong;

    const { mailbox } = srv.relay._internals;
    assert.deepEqual([...mailbox.keys()], [anonymous.id, registered.id]);
    assert.equal(srv.relay.stats().queuedBytes, limits.mailboxTotalBytes);
    assert.equal(srv.relay.stats().dropped.overflow, 1);
  });
});
