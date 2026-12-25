import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { authorization } from "../auth.mjs";
import { b64url, signingKeys } from "../ed25519.mjs";
import { issuerKid, parseIssuerPubs, signEntitlement, verifyEntitlement } from "../entitlement.mjs";
import { deviceIdOf, memberMessage, recordHash } from "../members.mjs";
import { startServer } from "../pds.mjs";

const AFTER = "2026-09-30T08:00:00Z";

function makeGenesisHome(seedByte = 0x31) {
  const keys = signingKeys(Buffer.alloc(32, seedByte));
  const ed = keys.ed.toString("hex");
  const id = deviceIdOf(ed);
  const x = Buffer.alloc(32, seedByte ^ 0xff).toString("hex");
  const g = {
    seq: 1,
    op: "genesis",
    home_id: "",
    prev: "",
    device: id,
    ed,
    x,
    name: "iPhone",
    role: "phone",
    ts: AFTER,
    by: id,
    sig: "",
  };
  g.sig = b64url(keys.sign(memberMessage(g)));
  const homeId = recordHash(g).slice(0, 32);
  return { keys, device: id, homeId, chainText: `${JSON.stringify(g)}\n` };
}

async function signedFetch(baseUrl, keys, device, method, path, body = Buffer.alloc(0), t = Date.now()) {
  const buf = Buffer.isBuffer(body) ? body : Buffer.from(body);
  const auth = authorization(keys, device, method, path, t, buf);
  const res = await fetch(`${baseUrl}${path}`, {
    method,
    headers: { authorization: auth },
    body: method === "GET" || method === "DELETE" ? undefined : buf,
  });
  const ct = res.headers.get("content-type") || "";
  if (ct.includes("application/json")) {
    const text = await res.text();
    return { status: res.status, json: text ? JSON.parse(text) : null };
  }
  const bytes = Buffer.from(await res.arrayBuffer());
  return { status: res.status, bytes };
}

test("HomeEntitlement：离线验签、防篡改、防降级重放、过期回落且不锁已存数据读取", async () => {
  const dir = mkdtempSync(join(tmpdir(), "pds-ent-"));
  const issuerSeed = Buffer.alloc(32, 0x42);
  const wrongSeed = Buffer.alloc(32, 0x99);
  const issuer = signingKeys(issuerSeed);

  let clock = Date.parse("2026-11-26T12:00:00Z");
  const srv = await startServer({
    port: 0,
    dir,
    newHomes: "open",
    quotaBytes: 2048,
    mediaQuotaBytes: 1024,
    issuerPubs: issuer.ed.toString("hex"),
    now: () => clock,
    log: {},
  });
  const base = `http://127.0.0.1:${srv.port}`;

  try {
    const { keys, device, homeId, chainText } = makeGenesisHome(0x31);

    // 1. 未验签票据不可用来探测不存在的家（先回 401，不回 404）
    const fakeRes = await fetch(`${base}/homes/${"a".repeat(32)}/entitlement`, {
      method: "PUT",
      body: JSON.stringify({ v: 1 }),
    });
    assert.equal(fakeRes.status, 401);

    // 2. 建家：默认走基础免费配额（plan = "free", quota = 2048）
    const created = await signedFetch(base, keys, device, "PUT", `/homes/${homeId}/chain`, chainText, clock);
    assert.equal(created.status, 201);

    const u0 = await signedFetch(base, keys, device, "GET", `/homes/${homeId}/usage`, "", clock + 1);
    assert.equal(u0.status, 200);
    assert.equal(u0.json.plan, "free");
    assert.equal(u0.json.quota, 2048);
    assert.equal(u0.json.media_quota, 1024);

    // 3. 写入超过免费配额 2048 字节的对象被 507 over_quota 拦下
    const bigPayload = Buffer.alloc(3000, 0x61);
    const over = await signedFetch(base, keys, device, "PUT", `/homes/${homeId}/judgments/j1`, bigPayload, clock + 2);
    assert.equal(over.status, 507);
    assert.equal(over.json.code, "over_quota");

    // 4. 非授信私钥签发的票据被 401 拒绝；篡改 quota 的票据也被 401 拒绝
    const wrongTicket = signEntitlement(wrongSeed, {
      home: homeId,
      plan: "pro",
      quota: 65536,
      media_quota: 65536,
      iat: clock + 10,
      exp: clock + 60_000,
    });
    const rWrong = await fetch(`${base}/homes/${homeId}/entitlement`, {
      method: "PUT",
      body: JSON.stringify(wrongTicket),
    });
    assert.equal(rWrong.status, 401);

    const goodTicket = signEntitlement(issuerSeed, {
      home: homeId,
      plan: "pro",
      quota: 65536,
      media_quota: 131072,
      iat: clock + 20,
      exp: clock + 60_000,
    });
    const rTampered = await fetch(`${base}/homes/${homeId}/entitlement`, {
      method: "PUT",
      body: JSON.stringify({ ...goodTicket, quota: 999999 }),
    });
    assert.equal(rTampered.status, 401);

    // 5. 推送合法 HomeEntitlement → 配额即时提升且不占用用户 bytes/objects
    const rOk = await fetch(`${base}/homes/${homeId}/entitlement`, {
      method: "PUT",
      body: JSON.stringify(goodTicket),
    });
    assert.equal(rOk.status, 200);

    // 同一张票幂等重推仍回 200
    const rIdem = await fetch(`${base}/homes/${homeId}/entitlement`, {
      method: "PUT",
      body: JSON.stringify(goodTicket),
    });
    assert.equal(rIdem.status, 200);

    // 更旧 iat 的票据重放被 409 stale_entitlement 拦截
    const olderTicket = signEntitlement(issuerSeed, {
      home: homeId,
      plan: "free",
      quota: 1024,
      media_quota: 1024,
      iat: clock + 15,
      exp: clock + 60_000,
    });
    const rStale = await fetch(`${base}/homes/${homeId}/entitlement`, {
      method: "PUT",
      body: JSON.stringify(olderTicket),
    });
    assert.equal(rStale.status, 409);
    assert.equal((await rStale.json()).code, "stale_entitlement");

    const u1 = await signedFetch(base, keys, device, "GET", `/homes/${homeId}/usage`, "", clock + 3);
    assert.equal(u1.json.plan, "pro");
    assert.equal(u1.json.quota, 65536);
    assert.equal(u1.json.media_quota, 131072);
    assert.equal(u1.json.objects, 0);
    assert.equal(u1.json.bytes, u0.json.bytes);

    const eGet = await signedFetch(base, keys, device, "GET", `/homes/${homeId}/entitlement`, "", clock + 4);
    assert.equal(eGet.status, 200);
    assert.equal(eGet.json.plan, "pro");
    assert.equal(eGet.json.entitlement.kid, issuerKid(issuer.ed));

    // 6. 此时 3000 字节对象顺利写入
    const okWrite = await signedFetch(base, keys, device, "PUT", `/homes/${homeId}/judgments/j1`, bigPayload, clock + 5);
    assert.equal(okWrite.status, 201);

    // 7. 票据到期后：自动回退免费配额（新写入超额被拒），但已存历史密文照常完整可读（绝不扣留用户数据）
    clock += 120_000;
    const uExpired = await signedFetch(base, keys, device, "GET", `/homes/${homeId}/usage`, "", clock);
    assert.equal(uExpired.json.plan, "free");
    assert.equal(uExpired.json.quota, 2048);

    const deniedAfterExp = await signedFetch(
      base,
      keys,
      device,
      "PUT",
      `/homes/${homeId}/judgments/j2`,
      Buffer.alloc(512, 0x62),
      clock + 1,
    );
    assert.equal(deniedAfterExp.status, 507);

    const readOld = await signedFetch(base, keys, device, "GET", `/homes/${homeId}/judgments/j1`, "", clock + 2);
    assert.equal(readOld.status, 200);
    assert.equal(readOld.bytes.length, 3000);
  } finally {
    await srv.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("parseIssuerPubs 与 verifyEntitlement 支持多公钥轮换并拒小阶点", () => {
  const s1 = Buffer.alloc(32, 1);
  const s2 = Buffer.alloc(32, 2);
  const k1 = signingKeys(s1);
  const k2 = signingKeys(s2);
  const map = parseIssuerPubs(`${k1.ed.toString("hex")},${b64url(k2.ed)}`);
  assert.equal(map.size, 2);
  assert.ok(map.has(issuerKid(k1.ed)));
  assert.ok(map.has(issuerKid(k2.ed)));

  const t = signEntitlement(s2, {
    home: "f".repeat(32),
    plan: "max",
    quota: 1024,
    media_quota: 2048,
    iat: 100,
    exp: 200,
  });
  assert.ok(verifyEntitlement(t, map).value);

  // 单位元（小阶点 01 00...00）必须被拒
  assert.throws(() => parseIssuerPubs(`01${"00".repeat(31)}`));
});
