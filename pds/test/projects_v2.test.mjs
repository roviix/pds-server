// Roviix FS v2.2 (/v2/projects/*) 端到端 HTTP 与安全不变量集成测试（覆盖 F11 / F12 / D10 / S04 / S05 / S09 / S10 / S11 / S12）。
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { request } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { authorization } from "../auth.mjs";
import { b64url, signingKeys } from "../ed25519.mjs";
import { deviceIdOf, memberMessage, recordHash } from "../members.mjs";
import { startServer } from "../pds.mjs";

const AFTER = "2026-10-01T08:00:00Z";
const quiet = { info() {}, error() {} };
const sha256Hex = (b) => createHash("sha256").update(b).digest("hex");

function device(seed, role) {
  const keys = signingKeys(Buffer.alloc(32, seed));
  const ed = keys.ed.toString("hex");
  return { keys, ed, id: deviceIdOf(ed), x: Buffer.alloc(32, seed ^ 0x55).toString("hex"), role };
}

const deskA = device(0x31, "desk");
const deskC = device(0x32, "desk");
const phone = device(0x33, "phone");
const agentBox = device(0x34, "agent");

function sign(r, by) {
  r.sig = b64url(by.keys.sign(memberMessage(r)));
  return r;
}

class Chain {
  constructor(founder) {
    const g = sign(
      {
        seq: 1,
        op: "genesis",
        home_id: "",
        prev: "",
        device: founder.id,
        ed: founder.ed,
        x: founder.x,
        name: "创始",
        role: founder.role,
        ts: AFTER,
        by: founder.id,
        sig: "",
      },
      founder,
    );
    this.records = [g];
    this.head = recordHash(g);
    this.home = this.head.slice(0, 32);
  }
  get len() {
    return this.records.length;
  }
  next(fields, by) {
    const r = sign(
      {
        seq: this.len + 1,
        home_id: this.home,
        prev: this.head,
        ed: "",
        x: "",
        name: "",
        role: "",
        ts: AFTER,
        by: by.id,
        sig: "",
        ...fields,
      },
      by,
    );
    this.records.push(r);
    this.head = recordHash(r);
    return r;
  }
  admit(by, who) {
    return this.next({ op: "admit", device: who.id, ed: who.ed, x: who.x, name: who.role, role: who.role }, by);
  }
  revoke(by, who) {
    return this.next({ op: "revoke", device: who.id }, by);
  }
  jsonl(from = 0) {
    return this.records
      .slice(from)
      .map((r) => `${JSON.stringify(r)}\n`)
      .join("");
  }
}

let tick = 0;
function call(port, method, target, { as, body, clockMs, headers = {} } = {}) {
  const buf =
    body === undefined ? Buffer.alloc(0) : Buffer.isBuffer(body) ? body : Buffer.from(typeof body === "string" ? body : JSON.stringify(body));
  const h = { ...headers };
  if (as) h.authorization = authorization(as.keys, as.id, method, target, clockMs + ++tick, buf);
  return new Promise((resolve, reject) => {
    const req = request({ host: "127.0.0.1", port, method, path: target, headers: { "content-length": buf.length, ...h } }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        const raw = Buffer.concat(chunks);
        let json = null;
        if ((res.headers["content-type"] || "").includes("application/json")) {
          json = JSON.parse(raw.toString("utf8"));
        }
        resolve({ status: res.statusCode, headers: res.headers, raw, json });
      });
    });
    req.on("error", reject);
    req.end(buf);
  });
}

test("FS v2.2 全链路：顶级项目命名空间、Pack Range 与整包读取计划、幂等 CAS 发布、撤销链防伪与软删/备份冻结屏障", async () => {
  const dir = mkdtempSync(join(tmpdir(), "pds-v2-test-"));
  let nowMs = Date.parse("2026-10-01T10:00:00Z");
  const srv = await startServer({
    port: 0,
    dir,
    log: quiet,
    newHomes: "open",
    now: () => nowMs,
    physicalGcEnabled: false, // 首版默认关闭永久物理删除
  });

  try {
    const chain = new Chain(deskA);
    chain.admit(deskA, phone);
    chain.admit(phone, deskC);
    chain.admit(phone, agentBox);

    const opened = await call(srv.port, "PUT", `/homes/${chain.home}/chain`, {
      as: deskA,
      body: chain.jsonl(),
      clockMs: nowMs,
    });
    assert.equal(opened.status, 201);

    const projId = "0123456789abcdef0123456789abcdef";

    // 1. agent 受限节点严禁创建或篡改项目 keyring / main
    const agentAttempt = await call(srv.port, "PUT", `/v2/projects/${projId}/keyring?home=${chain.home}&v=1&prev=0`, {
      as: agentBox,
      body: { active_epoch: 1, epochs: [{ key_epoch: 1, bound_home_read_key_seq: 1 }] },
      clockMs: nowMs,
    });
    assert.equal(agentAttempt.status, 403);

    // 2. 合法桌面端创建项目 keyring
    const kr1 = await call(srv.port, "PUT", `/v2/projects/${projId}/keyring?home=${chain.home}&v=1&prev=0`, {
      as: deskA,
      body: { active_epoch: 1, epochs: [{ key_epoch: 1, bound_home_read_key_seq: 2 }] },
      clockMs: nowMs,
    });
    assert.equal(kr1.status, 200);

    // 3. 创建上传租约 + 分配一个包含 2 个逻辑对象的 Pack 与 1 个独立提交对象
    const leaseRes = await call(srv.port, "POST", `/v2/projects/${projId}/uploads`, { as: deskA, clockMs: nowMs });
    assert.equal(leaseRes.status, 201);
    const leaseId = leaseRes.json.lease_id;

    const packUid = "aaaa0000111122223333444455556666";
    const obj1Bytes = Buffer.from("RVX2_FAKE_OBJ_1_PAYLOAD_0001");
    const obj2Bytes = Buffer.from("RVX2_FAKE_OBJ_2_PAYLOAD_0002_LONGER");
    const packBuf = Buffer.concat([obj1Bytes, obj2Bytes]);
    const packHash = sha256Hex(packBuf);

    const commitBuf = Buffer.from("RVX2_COMMIT_1_PAYLOAD");
    const commitHash = sha256Hex(commitBuf);

    const oid1 = "11".repeat(32);
    const oid2 = "22".repeat(32);
    const commitOid = "cc".repeat(32);

    const alloc1 = await call(srv.port, "POST", `/v2/projects/${projId}/blobs:alloc`, {
      as: deskA,
      clockMs: nowMs,
      body: {
        lease_id: leaseId,
        objects: [
          {
            object_id: oid1,
            pack_storage_uid: packUid,
            pack_offset: 0,
            frame_len: obj1Bytes.length,
            pack_total_size: packBuf.length,
            pack_sha256: packHash,
          },
          {
            object_id: oid2,
            pack_storage_uid: packUid,
            pack_offset: obj1Bytes.length,
            frame_len: obj2Bytes.length,
            pack_total_size: packBuf.length,
            pack_sha256: packHash,
          },
          {
            object_id: commitOid,
            frame_len: commitBuf.length,
            cipher_sha256: commitHash,
          },
        ],
      },
    });
    assert.equal(alloc1.status, 200);
    assert.equal(alloc1.json.exists.length, 0);
    assert.equal(alloc1.json.upload_targets.length, 2);
    const commitTarget = alloc1.json.upload_targets.find((t) => !t.is_pack);

    // S11：未实际上传物理对象前直接调 refs:publish，必被 HeadObject 物理完备性门禁 422 拦截！
    const prematurePub = await call(srv.port, "POST", `/v2/projects/${projId}/refs:publish`, {
      as: deskA,
      clockMs: nowMs,
      body: {
        idempotency_key: "idem-premature",
        lease_id: leaseId,
        ref_name: "main",
        expected_ref_seq: 0,
        expected_ref_hash: "0".repeat(64),
        expected_home_chain_seq: chain.len,
        expected_home_chain_head: chain.head,
        commit_object_id: commitOid,
        reachable_object_ids: [oid1, oid2, commitOid],
        signed_ref_b64: "c2lnbmVkX3JlZl8x",
        new_ref_hash: "a1".repeat(32),
      },
    });
    assert.equal(prematurePub.status, 422);

    // S11：篡改 1 字节上传必被 SHA-256 校验拦截
    const badPack = Buffer.from(packBuf);
    badPack[0] ^= 0xff;
    const badPut = await call(srv.port, "PUT", `/v2/projects/${projId}/blobs/${packUid}`, {
      as: deskA,
      body: badPack,
      clockMs: nowMs,
    });
    assert.equal(badPut.status, 422);

    // 正常上传真实字节
    assert.equal(
      (await call(srv.port, "PUT", `/v2/projects/${projId}/blobs/${packUid}`, { as: deskA, body: packBuf, clockMs: nowMs }))
        .status,
      201,
    );
    assert.equal(
      (
        await call(srv.port, "PUT", commitTarget.upload_path, {
          as: deskA,
          body: commitBuf,
          clockMs: nowMs,
        })
      ).status,
      201,
    );

    // 发布 main v1
    const pub1Body = {
      idempotency_key: "idem-pub-1",
      lease_id: leaseId,
      ref_name: "main",
      expected_ref_seq: 0,
      expected_ref_hash: "0".repeat(64),
      expected_home_chain_seq: chain.len,
      expected_home_chain_head: chain.head,
      commit_object_id: commitOid,
      reachable_object_ids: [oid1, oid2, commitOid],
      signed_ref_b64: "c2lnbmVkX3JlZl8x",
      new_ref_hash: "a1".repeat(32),
    };
    const pub1 = await call(srv.port, "POST", `/v2/projects/${projId}/refs:publish`, {
      as: deskA,
      clockMs: nowMs,
      body: pub1Body,
    });
    assert.equal(pub1.status, 200);
    assert.equal(pub1.json.seq, 1);

    // S10：相同 idempotency_key 重发直接幂等返回 seq=1，不产生 seq=2 或报错
    const pub1Retry = await call(srv.port, "POST", `/v2/projects/${projId}/refs:publish`, {
      as: deskA,
      clockMs: nowMs,
      body: pub1Body,
    });
    assert.equal(pub1Retry.status, 200);
    assert.equal(pub1Retry.json.seq, 1);

    // 不允许把普通发布的回执挪作移动回执，也不允许在普通端点忽略目标条件。
    const moveUrl = `/v2/projects/${projId}/refs:publish-move`;
    const destination = "af".repeat(16);
    const targetKey = await call(srv.port, "PUT", `/v2/projects/${destination}/keyring?home=${chain.home}&v=1&prev=0`, {
      as: deskA, clockMs: nowMs, body: { active_epoch: 1, epochs: [{ key_epoch: 1, bound_home_read_key_seq: 2 }] },
    });
    assert.equal(targetKey.status, 200);
    const move = { ...pub1Body, move_destination: { proj_id: destination, seq: 1, ref_hash: "fa".repeat(32) } };
    const post = (body, url = moveUrl) => call(srv.port, "POST", url, { as: deskA, clockMs: nowMs, body });
    assert.equal((await post(pub1Body)).status, 400);
    assert.equal((await post(move, `/v2/projects/${projId}/refs:publish`)).status, 400);
    assert.equal((await post(move)).json.code, "id_reuse");
    const missing = await post({ ...move, idempotency_key: "check-missing-target" });
    assert.equal(missing.status, 409);
    assert.equal(missing.json.code, "move_destination_changed");

    // 测试 Range 切片读取与 read-plan 放大比控制
    const planSmall = await call(srv.port, "POST", `/v2/projects/${projId}/blobs:read-plan`, {
      as: phone,
      clockMs: nowMs,
      body: { object_ids: [oid2], whole_pack_min_ratio_bps: 9000 },
    });
    assert.equal(planSmall.status, 200);
    assert.equal(planSmall.json.plans[0].strategy, "ranges");
    const r0 = planSmall.json.plans[0].ranges[0];
    const rangeGet = await call(srv.port, "GET", `/v2/projects/${projId}/blobs/${packUid}`, {
      as: phone,
      clockMs: nowMs,
      headers: { range: `bytes=${r0.start}-${r0.end_inclusive}` },
    });
    assert.equal(rangeGet.status, 206);
    assert.deepEqual(rangeGet.raw, obj2Bytes);

    // 4. S04 & S05：手机撤销设备 deskC -> deskC 立即失去访问权；且未轮换新读钥前禁止向旧读钥升级 Epoch 2！
    chain.revoke(phone, deskC);
    const appRev = await call(srv.port, "POST", `/homes/${chain.home}/chain?len=${chain.len - 1}`, {
      as: phone,
      body: chain.jsonl(chain.len - 1),
      clockMs: nowMs,
    });
    assert.equal(appRev.status, 200);

    // S05：被撤销的 deskC 试图继续提交并伪造旧 expected_home_chain_seq，当场 403 not_member！
    const revokedPub = await call(srv.port, "POST", `/v2/projects/${projId}/refs:publish`, {
      as: deskC,
      clockMs: nowMs,
      body: { ...pub1Body, idempotency_key: "idem-evil" },
    });
    assert.equal(revokedPub.status, 403);

    // F11 / S04：此时最新 revoke seq = chain.len (5)。若试图用 bound_home_read_key_seq = 2 (<= 5) 升级 Epoch 2，服务端硬拒 409！
    const staleKeyring = await call(srv.port, "PUT", `/v2/projects/${projId}/keyring?v=2&prev=1`, {
      as: phone,
      clockMs: nowMs,
      body: {
        active_epoch: 2,
        epochs: [
          { key_epoch: 1, bound_home_read_key_seq: 2 },
          { key_epoch: 2, bound_home_read_key_seq: 2 },
        ],
      },
    });
    assert.equal(staleKeyring.status, 409);
    assert.equal(staleKeyring.json.code, "stale_read_key_after_revoke");

    // 轮换新读钥 (seq = 6 > 5) 后升级 Epoch 2 正常放行
    const okKeyring = await call(srv.port, "PUT", `/v2/projects/${projId}/keyring?v=2&prev=1`, {
      as: phone,
      clockMs: nowMs,
      body: {
        active_epoch: 2,
        epochs: [
          { key_epoch: 1, bound_home_read_key_seq: 2 },
          { key_epoch: 2, bound_home_read_key_seq: 6 },
        ],
      },
    });
    assert.equal(okKeyring.status, 200);

    // 5. S09：备份与恢复元数据 SQLite 后，gc_frozen 必须自动置为 true 阻止未核验回收，核验通过后才解冻
    const backupFile = join(dir, "backup-projects.sqlite");
    await srv.projectsV2.exportMetadataBackup(backupFile);
    await srv.projectsV2.restoreMetadataBackup(backupFile);
    assert.equal(srv.projectsV2.isGcFrozen(), true);

    const frozenGc = await call(srv.port, "POST", `/v2/projects/${projId}/gc`, { as: deskA, clockMs: nowMs });
    assert.equal(frozenGc.status, 200);
    assert.equal(frozenGc.json.skipped, "gc_frozen");

    const recon = await srv.projectsV2.reconcileAndUnfreezeGc();
    assert.equal(recon.ok, true);
    assert.equal(srv.projectsV2.isGcFrozen(), false);
  } finally {
    await srv.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("D10 物理删除屏障：Pack 含部分存活对象时绝不误删物理包，进入 DELETE_CLAIMED 后禁止查重复用", async () => {
  const dir = mkdtempSync(join(tmpdir(), "pds-v2-gc-"));
  let nowMs = Date.parse("2026-10-02T10:00:00Z");
  const srv = await startServer({
    port: 0,
    dir,
    log: quiet,
    newHomes: "open",
    now: () => nowMs,
    physicalGcEnabled: true,
    historyRetentionMs: 1_000,
    quarantineGraceMs: 1_000,
  });

  try {
    const chain = new Chain(deskA);
    await call(srv.port, "PUT", `/homes/${chain.home}/chain`, { as: deskA, body: chain.jsonl(), clockMs: nowMs });
    const projId = "fedcba9876543210fedcba9876543210";
    await call(srv.port, "PUT", `/v2/projects/${projId}/keyring?home=${chain.home}&v=1&prev=0`, {
      as: deskA,
      body: { active_epoch: 1, epochs: [{ key_epoch: 1, bound_home_read_key_seq: 1 }] },
      clockMs: nowMs,
    });

    // Pack P 同时包含 A（即将淘汰）和 C（始终存活）；独立 Blob D 将完全淘汰
    const lease1 = (await call(srv.port, "POST", `/v2/projects/${projId}/uploads`, { as: deskA, clockMs: nowMs })).json.lease_id;
    const packUid = "bbbb0000111122223333444455556666";
    const packBytes = Buffer.from("OBJ_A_BYTES|OBJ_C_BYTES");
    const blobDBytes = Buffer.from("STANDALONE_DEAD_BLOB_D");
    const c1Bytes = Buffer.from("COMMIT_1");
    const oidA = "aa".repeat(32);
    const oidC = "cc".repeat(32);
    const oidD = "dd".repeat(32);
    const c1Id = "01".repeat(32);

    const alloc1 = await call(srv.port, "POST", `/v2/projects/${projId}/blobs:alloc`, {
      as: deskA,
      clockMs: nowMs,
      body: {
        lease_id: lease1,
        objects: [
          { object_id: oidA, pack_storage_uid: packUid, pack_offset: 0, frame_len: 11, pack_total_size: packBytes.length, pack_sha256: sha256Hex(packBytes) },
          { object_id: oidC, pack_storage_uid: packUid, pack_offset: 12, frame_len: 11, pack_total_size: packBytes.length, pack_sha256: sha256Hex(packBytes) },
          { object_id: oidD, frame_len: blobDBytes.length, cipher_sha256: sha256Hex(blobDBytes) },
          { object_id: c1Id, frame_len: c1Bytes.length, cipher_sha256: sha256Hex(c1Bytes) },
        ],
      },
    });
    for (const t of alloc1.json.upload_targets) {
      const b = t.is_pack ? packBytes : t.expected_size === blobDBytes.length ? blobDBytes : c1Bytes;
      await call(srv.port, "PUT", t.upload_path, { as: deskA, body: b, clockMs: nowMs });
    }
    await call(srv.port, "POST", `/v2/projects/${projId}/refs:publish`, {
      as: deskA,
      clockMs: nowMs,
      body: {
        idempotency_key: "p1",
        lease_id: lease1,
        ref_name: "main",
        expected_ref_seq: 0,
        expected_ref_hash: "0".repeat(64),
        expected_home_chain_seq: chain.len,
        expected_home_chain_head: chain.head,
        commit_object_id: c1Id,
        reachable_object_ids: [oidA, oidC, oidD, c1Id],
        signed_ref_b64: "c1",
        new_ref_hash: "11".repeat(32),
      },
    });

    // 发布 main v2：仅保留 oidC（淘汰了同包的 oidA 以及独立块 oidD）
    nowMs += 5_000;
    const lease2 = (await call(srv.port, "POST", `/v2/projects/${projId}/uploads`, { as: deskA, clockMs: nowMs })).json.lease_id;
    const c2Bytes = Buffer.from("COMMIT_2_NEW");
    const c2Id = "02".repeat(32);
    const alloc2 = await call(srv.port, "POST", `/v2/projects/${projId}/blobs:alloc`, {
      as: deskA,
      clockMs: nowMs,
      body: {
        lease_id: lease2,
        objects: [
          { object_id: oidC, frame_len: 11, cipher_sha256: sha256Hex(packBytes) },
          { object_id: c2Id, frame_len: c2Bytes.length, cipher_sha256: sha256Hex(c2Bytes) },
        ],
      },
    });
    assert.deepEqual(alloc2.json.exists, [oidC]);
    await call(srv.port, "PUT", alloc2.json.upload_targets[0].upload_path, { as: deskA, body: c2Bytes, clockMs: nowMs });
    await call(srv.port, "POST", `/v2/projects/${projId}/refs:publish`, {
      as: deskA,
      clockMs: nowMs,
      body: {
        idempotency_key: "p2",
        lease_id: lease2,
        ref_name: "main",
        expected_ref_seq: 1,
        expected_ref_hash: "11".repeat(32),
        expected_home_chain_seq: chain.len,
        expected_home_chain_head: chain.head,
        commit_object_id: c2Id,
        reachable_object_ids: [oidC, c2Id],
        signed_ref_b64: "c2",
        new_ref_hash: "22".repeat(32),
      },
    });

    // 第 1 次 GC：oidA、oidD、c1Id 进入 QUARANTINED
    nowMs += 5_000;
    const gc1 = await call(srv.port, "POST", `/v2/projects/${projId}/gc`, { as: deskA, clockMs: nowMs });
    assert.equal(gc1.json.quarantined, 3);
    assert.equal(gc1.json.physically_deleted, 0);

    // 过隔离宽限期后第 2 次 GC：独立块 oidD 与 c1Id 被物理删除，但包含存活对象 oidC 的 Pack P 绝对不被物理删除！
    nowMs += 5_000;
    const gc2 = await call(srv.port, "POST", `/v2/projects/${projId}/gc`, { as: deskA, clockMs: nowMs });
    assert.equal(gc2.json.physically_deleted, 2);

    const packStillReadable = await call(srv.port, "GET", `/v2/projects/${projId}/blobs/${packUid}`, {
      as: deskA,
      clockMs: nowMs,
    });
    assert.equal(packStillReadable.status, 200);
    assert.deepEqual(packStillReadable.raw, packBytes);

    // 已物理删除的 oidD 再次调 blobs:alloc 时不得误报 exists，必须重新分配全新 storage_uid 上传！
    const lease3 = (await call(srv.port, "POST", `/v2/projects/${projId}/uploads`, { as: deskA, clockMs: nowMs })).json.lease_id;
    const alloc3 = await call(srv.port, "POST", `/v2/projects/${projId}/blobs:alloc`, {
      as: deskA,
      clockMs: nowMs,
      body: {
        lease_id: lease3,
        objects: [{ object_id: oidD, frame_len: blobDBytes.length, cipher_sha256: sha256Hex(blobDBytes) }],
      },
    });
    assert.equal(alloc3.json.exists.length, 0);
    assert.equal(alloc3.json.upload_targets.length, 1);
  } finally {
    await srv.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("F11 撤销后强制换钥与「仅限此电脑」服务端冻结：未换 ProjectKey / 复用旧读钥禁发布、idempotency_key 禁篡改复用、冻结拦截离线旧机续传", async () => {
  const dir = mkdtempSync(join(tmpdir(), "pds-v2-f11-freeze-"));
  let nowMs = Date.parse("2026-10-03T10:00:00Z");
  const srv = await startServer({
    port: 0,
    dir,
    log: quiet,
    newHomes: "open",
    now: () => nowMs,
  });

  try {
    const chain = new Chain(deskA);
    chain.admit(deskA, phone);
    chain.admit(phone, deskC);
    chain.next({ op: "pds", device: "", name: "https://pds.roviix.test", x: "aa".repeat(32) }, phone); // seq = 4
    await call(srv.port, "PUT", `/homes/${chain.home}/chain`, { as: deskA, body: chain.jsonl(), clockMs: nowMs });

    const projId = "99887766554433221100ffeeddccbbaa";
    assert.equal(
      (
        await call(srv.port, "PUT", `/v2/projects/${projId}/keyring?home=${chain.home}&v=1&prev=0`, {
          as: deskA,
          body: { active_epoch: 1, epochs: [{ key_epoch: 1, bound_home_read_key_seq: 4 }] },
          clockMs: nowMs,
        })
      ).status,
      200,
    );

    const uploadCommit = async (tag) => {
      const lease = (await call(srv.port, "POST", `/v2/projects/${projId}/uploads`, { as: deskA, clockMs: nowMs })).json.lease_id;
      const bytes = Buffer.from(`COMMIT_${tag}`);
      const oid = sha256Hex(bytes);
      const alloc = await call(srv.port, "POST", `/v2/projects/${projId}/blobs:alloc`, {
        as: deskA,
        clockMs: nowMs,
        body: { lease_id: lease, objects: [{ object_id: oid, frame_len: bytes.length, cipher_sha256: oid }] },
      });
      await call(srv.port, "PUT", alloc.json.upload_targets[0].upload_path, { as: deskA, body: bytes, clockMs: nowMs });
      return { lease, oid };
    };

    const c1 = await uploadCommit("V1");
    const pub1 = await call(srv.port, "POST", `/v2/projects/${projId}/refs:publish`, {
      as: deskA,
      clockMs: nowMs,
      body: {
        idempotency_key: "idem-strict-1",
        lease_id: c1.lease,
        ref_name: "main",
        expected_ref_seq: 0,
        expected_ref_hash: "0".repeat(64),
        expected_home_chain_seq: chain.len,
        expected_home_chain_head: chain.head,
        commit_object_id: c1.oid,
        reachable_object_ids: [c1.oid],
        signed_ref_b64: "c2lnMQ",
        new_ref_hash: "11".repeat(32),
      },
    });
    assert.equal(pub1.status, 200);

    // 复用同一 idempotency_key 但篡改 new_ref_hash 必须回 409 id_reuse
    const badReuse = await call(srv.port, "POST", `/v2/projects/${projId}/refs:publish`, {
      as: deskA,
      clockMs: nowMs,
      body: {
        idempotency_key: "idem-strict-1",
        ref_name: "main",
        expected_ref_seq: 0,
        expected_ref_hash: "0".repeat(64),
        expected_home_chain_seq: chain.len,
        expected_home_chain_head: chain.head,
        commit_object_id: c1.oid,
        reachable_object_ids: [c1.oid],
        signed_ref_b64: "c2lnMQ",
        new_ref_hash: "22".repeat(32),
      },
    });
    assert.equal(badReuse.status, 409);
    assert.equal(badReuse.json.code, "id_reuse");

    // 1. 撤销读权电脑 deskC（seq = 5）：未换家庭读钥前，在册的 deskA 也禁止用旧钥继续向该项目发布新版本！
    const c2 = await uploadCommit("V2");
    chain.revoke(phone, deskC); // seq = 5
    await call(srv.port, "POST", `/homes/${chain.home}/chain?len=${chain.len - 1}`, {
      as: phone,
      body: chain.jsonl(chain.len - 1),
      clockMs: nowMs,
    });

    const pubBeforeHomeRotate = await call(srv.port, "POST", `/v2/projects/${projId}/refs:publish`, {
      as: deskA,
      clockMs: nowMs,
      body: {
        idempotency_key: "idem-before-rotate",
        lease_id: c2.lease,
        ref_name: "main",
        expected_ref_seq: 1,
        expected_ref_hash: "11".repeat(32),
        expected_home_chain_seq: chain.len,
        expected_home_chain_head: chain.head,
        commit_object_id: c2.oid,
        reachable_object_ids: [c2.oid],
        signed_ref_b64: "c2lnMg",
        new_ref_hash: "22".repeat(32),
      },
    });
    assert.equal(pubBeforeHomeRotate.status, 409);
    assert.equal(pubBeforeHomeRotate.json.code, "stale_read_key_after_revoke");

    // 2. 若企图只推高链序号（seq = 6）却复用旧读钥公钥字节 "aa"*32，keyring 升级与发布同样被拒！
    chain.next({ op: "pds", device: "", name: "https://pds.roviix.test", x: "aa".repeat(32) }, phone); // seq = 6 (reused!)
    await call(srv.port, "POST", `/homes/${chain.home}/chain?len=${chain.len - 1}`, {
      as: phone,
      body: chain.jsonl(chain.len - 1),
      clockMs: nowMs,
    });
    const fakeRotateKr = await call(srv.port, "PUT", `/v2/projects/${projId}/keyring?v=2&prev=1`, {
      as: phone,
      clockMs: nowMs,
      body: {
        active_epoch: 2,
        epochs: [
          { key_epoch: 1, bound_home_read_key_seq: 4 },
          { key_epoch: 2, bound_home_read_key_seq: 6 },
        ],
      },
    });
    assert.equal(fakeRotateKr.status, 409);
    assert.equal(fakeRotateKr.json.why, "reused_read_key_material");

    // 3. 真正更换新家庭读钥 "bb"*32（seq = 7），但尚未轮换项目 ProjectKey 时，refs:publish 仍被拦下，直到项目 keyring 也升至 Epoch 2
    chain.next({ op: "pds", device: "", name: "https://pds.roviix.test", x: "bb".repeat(32) }, phone); // seq = 7
    await call(srv.port, "POST", `/homes/${chain.home}/chain?len=${chain.len - 1}`, {
      as: phone,
      body: chain.jsonl(chain.len - 1),
      clockMs: nowMs,
    });
    const pubWithoutProjRotate = await call(srv.port, "POST", `/v2/projects/${projId}/refs:publish`, {
      as: deskA,
      clockMs: nowMs,
      body: {
        idempotency_key: "idem-no-proj-rotate",
        lease_id: c2.lease,
        ref_name: "main",
        expected_ref_seq: 1,
        expected_ref_hash: "11".repeat(32),
        expected_home_chain_seq: chain.len,
        expected_home_chain_head: chain.head,
        commit_object_id: c2.oid,
        reachable_object_ids: [c2.oid],
        signed_ref_b64: "c2lnMg",
        new_ref_hash: "22".repeat(32),
      },
    });
    assert.equal(pubWithoutProjRotate.status, 409);
    assert.equal(pubWithoutProjRotate.json.code, "stale_read_key_after_revoke");

    assert.equal(
      (
        await call(srv.port, "PUT", `/v2/projects/${projId}/keyring?v=2&prev=1`, {
          as: phone,
          clockMs: nowMs,
          body: {
            active_epoch: 2,
            epochs: [
              { key_epoch: 1, bound_home_read_key_seq: 4 },
              { key_epoch: 2, bound_home_read_key_seq: 7 },
            ],
          },
        })
      ).status,
      200,
    );

    const pubAfterFullRotate = await call(srv.port, "POST", `/v2/projects/${projId}/refs:publish`, {
      as: deskA,
      clockMs: nowMs,
      body: {
        idempotency_key: "idem-after-full-rotate",
        lease_id: c2.lease,
        ref_name: "main",
        expected_ref_seq: 1,
        expected_ref_hash: "11".repeat(32),
        expected_home_chain_seq: chain.len,
        expected_home_chain_head: chain.head,
        commit_object_id: c2.oid,
        reachable_object_ids: [c2.oid],
        signed_ref_b64: "c2lnMg",
        new_ref_hash: "22".repeat(32),
      },
    });
    assert.equal(pubAfterFullRotate.status, 200);
    assert.equal(pubAfterFullRotate.json.seq, 2);

    // 4. 切换为「仅限此电脑」：普通 desk 无权冻结；手机控制端冻结后（fence_epoch=1），离线电脑醒来上传立即收到 409 project_frozen
    assert.equal(
      (
        await call(srv.port, "POST", `/v2/projects/${projId}/freeze`, {
          as: deskA,
          clockMs: nowMs,
          body: { frozen: true, fence_epoch: 1, keep_device_id: deskA.id },
        })
      ).status,
      403,
    );
    const freezeRes = await call(srv.port, "POST", `/v2/projects/${projId}/freeze`, {
      as: phone,
      clockMs: nowMs,
      body: { frozen: true, fence_epoch: 1, keep_device_id: deskA.id },
    });
    assert.equal(freezeRes.status, 200);
    assert.equal(freezeRes.json.frozen, true);

    const blockedUpload = await call(srv.port, "POST", `/v2/projects/${projId}/uploads`, { as: deskA, clockMs: nowMs });
    assert.equal(blockedUpload.status, 409);
    assert.equal(blockedUpload.json.code, "project_frozen");

    // 重新开启同步必须递增 fence_epoch=2，且携带过期 expected_fence_epoch=0 的旧提交被拒
    assert.equal(
      (
        await call(srv.port, "POST", `/v2/projects/${projId}/freeze`, {
          as: phone,
          clockMs: nowMs,
          body: { frozen: false, fence_epoch: 2 },
        })
      ).status,
      200,
    );
    const c3 = await uploadCommit("V3");
    const staleEpochPub = await call(srv.port, "POST", `/v2/projects/${projId}/refs:publish`, {
      as: deskA,
      clockMs: nowMs,
      body: {
        idempotency_key: "idem-stale-fence",
        lease_id: c3.lease,
        ref_name: "main",
        expected_fence_epoch: 0,
        expected_ref_seq: 2,
        expected_ref_hash: "22".repeat(32),
        expected_home_chain_seq: chain.len,
        expected_home_chain_head: chain.head,
        commit_object_id: c3.oid,
        reachable_object_ids: [c3.oid],
        signed_ref_b64: "c2lnMw",
        new_ref_hash: "33".repeat(32),
      },
    });
    assert.equal(staleEpochPub.status, 409);
    assert.equal(staleEpochPub.json.code, "stale_fence_epoch");
  } finally {
    await srv.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
