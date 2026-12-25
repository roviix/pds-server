// 个人加密账本 v1 服务端全链路集成测试（真实 HTTP 服务 + SQLite WAL 持久化 + 角色/换钥/批量前缀提交/冷启动分页门禁）。
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { request } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { authorization } from "../auth.mjs";
import { b64url, signingKeys } from "../ed25519.mjs";
import {
  computeCursorHash,
  encodeCheckpointHeader,
  encodeOpHeader,
  STREAM_CATALOG,
  STREAM_CONFIG,
  STREAM_KNOWLEDGE,
  STREAM_PROJECTS,
  STREAM_ROSTER,
  ZERO_HASH,
} from "../ledger_v1.mjs";
import { deviceIdOf, memberMessage, recordHash } from "../members.mjs";
import { startServer } from "../pds.mjs";

const AFTER = "2026-12-18T08:00:00Z";
const clock = { t: Date.parse("2026-12-18T09:00:00Z") };
const quiet = { info() {}, error() {} };

function makeDevice(seed, role) {
  const keys = signingKeys(Buffer.alloc(32, seed));
  const ed = keys.ed.toString("hex");
  return {
    keys,
    ed,
    id: deviceIdOf(ed),
    x: Buffer.alloc(32, seed ^ 0xa5).toString("hex"),
    role,
  };
}

const desk = makeDevice(0x31, "desk");
const phone = makeDevice(0x32, "phone");
const mac = makeDevice(0x33, "mac");
const companionWatch = makeDevice(0x34, "companion");
const cloudAgent = makeDevice(0x35, "agent");
const recovery = makeDevice(0x36, "recovery");

const READ_KEY_1 = "1c4312e6f729068d45a0ec4043a1ee3310628862b4ce47c8f49693501713da5b";
const READ_KEY_2 = "8e7712e6f729068d45a0ec4043a1ee3310628862b4ce47c8f49693501713da99";

function signMember(rec, by) {
  rec.sig = b64url(by.keys.sign(memberMessage(rec)));
  return rec;
}

class ChainBuilder {
  constructor(founder) {
    const g = signMember(
      {
        seq: 1,
        op: "genesis",
        home_id: "",
        prev: "",
        device: founder.id,
        ed: founder.ed,
        x: founder.x,
        name: "创始电脑",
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
  hashAt(seq) {
    return recordHash(this.records[seq - 1]);
  }
  next(fields, by) {
    const r = signMember(
      {
        seq: this.len + 1,
        home_id: this.home,
        prev: this.head,
        device: "",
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
    return this.next(
      {
        op: "admit",
        device: who.id,
        ed: who.ed,
        x: who.role === "recovery" ? "" : who.x,
        name: who.role,
        role: who.role,
      },
      by,
    );
  }
  revoke(by, who) {
    return this.next({ op: "revoke", device: who.id }, by);
  }
  setPds(by, url, readKeyPubHex) {
    return this.next({ op: "pds", name: url, x: readKeyPubHex }, by);
  }
  jsonl(from = 0) {
    return this.records
      .slice(from)
      .map((r) => `${JSON.stringify(r)}\n`)
      .join("");
  }
}

let tick = 0;
function call(port, method, target, { as, body } = {}) {
  const buf =
    body === undefined
      ? Buffer.alloc(0)
      : typeof body === "string" || Buffer.isBuffer(body)
        ? Buffer.from(body)
        : Buffer.from(JSON.stringify(body), "utf8");
  const headers = {};
  if (as) {
    headers.authorization = authorization(as.keys, as.id, method, target, clock.t + (tick++ % 5000), buf);
  }
  if (buf.length) {
    headers["content-length"] = buf.length;
    headers["content-type"] = "application/json";
  }
  return new Promise((resolve, reject) => {
    const req = request({ host: "127.0.0.1", port, method, path: target, headers }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        const raw = Buffer.concat(chunks);
        let json;
        try {
          json = JSON.parse(raw.toString("utf8"));
        } catch {
          json = undefined;
        }
        resolve({ status: res.statusCode, raw, json });
      });
    });
    req.on("error", reject);
    req.end(buf);
  });
}

async function withPds(opts, fn) {
  const ownDir = !opts.dir;
  const dir = opts.dir ?? mkdtempSync(join(tmpdir(), "roviix-ledger-pds-"));
  const srv = await startServer({ port: 0, host: "127.0.0.1", log: quiet, now: () => clock.t, ...opts, dir });
  const api = (method, target, o) => call(srv.port, method, target, o);
  try {
    return await fn(api, { dir, port: srv.port, close: srv.close });
  } finally {
    await srv.close();
    if (ownDir) rmSync(dir, { recursive: true, force: true });
  }
}

/** 构造合法外层格式的 RVXL v1 测试帧（PDS 零明文仅校验外层帧魔数、plain_len 与 Ed25519 签名）。 */
function makeSyntheticRvxlB64(plainByteLen = 64) {
  const frame = Buffer.alloc(66 + plainByteLen + 16, 0x42);
  frame.write("RVXL", 0, "ascii");
  frame[4] = 0x01;
  frame[5] = 0x00; // Raw codec: cipherPayloadLen === plainLen
  frame.writeUInt32BE(plainByteLen, 6);
  return b64url(frame);
}

function signOp(signer, draft, plainLen = 64) {
  const sealed = makeSyntheticRvxlB64(plainLen);
  const sub = { ...draft, sealed, sig: "" };
  const encoded = encodeOpHeader(sub);
  assert.equal(encoded.err, undefined, `encodeOpHeader failed: ${encoded.err}`);
  const sealedBytes = Buffer.from(
    sealed.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (sealed.length % 4)) % 4),
    "base64",
  );
  const sha = createHash("sha256").update(sealedBytes).digest();
  const msg = Buffer.concat([encoded.header, sha]);
  const sigBytes = signer.keys.sign(msg);
  sub.sig = b64url(sigBytes);
  const recHash = createHash("sha256").update(Buffer.concat([msg, sigBytes])).digest("hex");
  return { sub, recHash };
}

function signCp(signer, draft, plainLen = 128) {
  const sealed = makeSyntheticRvxlB64(plainLen);
  const cp = { ...draft, sealed, sig: "" };
  const encoded = encodeCheckpointHeader(cp);
  assert.equal(encoded.err, undefined, `encodeCheckpointHeader failed: ${encoded.err}`);
  const sealedBytes = Buffer.from(
    sealed.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (sealed.length % 4)) % 4),
    "base64",
  );
  const sha = createHash("sha256").update(sealedBytes).digest();
  const msg = Buffer.concat([encoded.header, sha]);
  const sigBytes = signer.keys.sign(msg);
  cp.sig = b64url(sigBytes);
  const cpHash = createHash("sha256").update(Buffer.concat([msg, sigBytes])).digest("hex");
  return { cp, cpHash };
}

test("PDS 账本 v1：单笔/批量前缀提交、跨流 guards、角色与控制端检查点边界、撤销换钥硬门禁全闭环", async () => {
  await withPds({}, async (api) => {
    const chain = new ChainBuilder(desk);
    chain.admit(desk, phone);
    chain.admit(phone, mac);
    chain.admit(phone, cloudAgent);
    chain.admit(phone, recovery);
    const pdsRec = chain.setPds(phone, "https://pds.roviix.com", READ_KEY_1);

    const putChain = await api("PUT", `/homes/${chain.home}/chain`, { as: desk, body: chain.jsonl() });
    assert.equal(putChain.status, 201);

    const basePath = `/v2/homes/${chain.home}/ledger`;

    // 1. capabilities 与受限外设 403 门禁
    const caps = await api("GET", `${basePath}/capabilities`, { as: phone });
    assert.equal(caps.status, 200);
    assert.equal(caps.json.v, 1);
    assert.equal(caps.json.max_batch_ops, 64);

    assert.equal((await api("GET", `${basePath}/capabilities`, { as: cloudAgent })).status, 403);
    assert.equal((await api("GET", `${basePath}/capabilities`, { as: recovery })).status, 403);

    // 接纳 companion 手表：链序号推进至 7，但手表直连账本一律 403，且此前按 seq=6 签好的提交不受影响
    const prevLen = chain.len;
    const chainSeq6 = prevLen;
    const chainHead6 = chain.head;
    chain.admit(phone, companionWatch);
    assert.equal(
      (await api("POST", `/homes/${chain.home}/chain?len=${prevLen}`, { as: phone, body: chain.jsonl(prevLen) }))
        .status,
      200,
    );
    assert.equal((await api("GET", `${basePath}/capabilities`, { as: companionWatch })).status, 403);

    // 2. 重复 JSON 键硬拒
    const dupRes = await api("POST", `${basePath}/ops`, {
      as: phone,
      body: '{"v":1,"v":1}',
    });
    assert.equal(dupRes.status, 400);

    // 3. desk 禁止写 0000 配置流（403 controller_required），phone 控制端按旧前缀 (chainSeq6, chainHead6) 提交成功
    const { sub: badDeskCfg } = signOp(desk, {
      v: 1,
      home_id: chain.home,
      author: desk.id,
      op_id: "01000000000000000000000000000001",
      stream_id: STREAM_CONFIG,
      generation: 1,
      min_compat_generation: 1,
      chain_seq: chainSeq6,
      chain_head: chainHead6,
      read_key_seq: pdsRec.seq,
      base: { seq: 0, hash: ZERO_HASH },
      guards: [],
    });
    const deskCfgRes = await api("POST", `${basePath}/ops`, { as: desk, body: badDeskCfg });
    assert.equal(deskCfgRes.status, 403);
    assert.equal(deskCfgRes.json.code, "controller_required");

    const { sub: cfgOp1, recHash: cfgHash1 } = signOp(phone, {
      v: 1,
      home_id: chain.home,
      author: phone.id,
      op_id: "10000000000000000000000000000001",
      stream_id: STREAM_CONFIG,
      generation: 1,
      min_compat_generation: 1,
      chain_seq: chainSeq6,
      chain_head: chainHead6,
      read_key_seq: pdsRec.seq,
      base: { seq: 0, hash: ZERO_HASH },
      guards: [],
    });
    const cfgRes = await api("POST", `${basePath}/ops`, { as: phone, body: cfgOp1 });
    assert.equal(cfgRes.status, 201);
    assert.equal(cfgRes.json.cursor, 1);
    assert.equal(cfgRes.json.prev_cursor_hash, ZERO_HASH);
    assert.equal(
      cfgRes.json.cursor_hash,
      computeCursorHash(chain.home, 1, STREAM_CONFIG, 1, cfgHash1, ZERO_HASH),
    );

    // 同 op_id 同 hash 重传幂等回 200；同 op_id 异 hash 回 409 id_reuse；GET /receipts/{op_id} 精确可查
    const cfgReplay = await api("POST", `${basePath}/ops`, { as: phone, body: cfgOp1 });
    assert.equal(cfgReplay.status, 200);
    assert.deepEqual(cfgReplay.json, cfgRes.json);

    const { sub: reusedIdMutated } = signOp(phone, {
      ...cfgOp1,
      sealed: "",
      sig: "",
    }, 96);
    const idReuseRes = await api("POST", `${basePath}/ops`, { as: phone, body: reusedIdMutated });
    assert.equal(idReuseRes.status, 409);
    assert.equal(idReuseRes.json.code, "id_reuse");

    const getRec = await api("GET", `${basePath}/receipts/${cfgOp1.op_id}`, { as: desk });
    assert.equal(getRec.status, 200);
    assert.deepEqual(getRec.json, cfgRes.json);
    assert.equal((await api("GET", `${basePath}/receipts/ffffffffffffffffffffffffffffffff`, { as: desk })).status, 404);

    // 4. POST /ops:batch 单事务串联落账 + 中途 409 stopped_at 前缀保留
    const { sub: mem1, recHash: memHash1 } = signOp(phone, {
      v: 1,
      home_id: chain.home,
      author: phone.id,
      op_id: "20000000000000000000000000000001",
      stream_id: STREAM_KNOWLEDGE,
      generation: 1,
      chain_seq: chain.len,
      chain_head: chain.head,
      read_key_seq: pdsRec.seq,
      base: { seq: 0, hash: ZERO_HASH },
      guards: [],
    });
    const { sub: mem2, recHash: memHash2 } = signOp(phone, {
      v: 1,
      home_id: chain.home,
      author: phone.id,
      op_id: "20000000000000000000000000000002",
      stream_id: STREAM_KNOWLEDGE,
      generation: 1,
      chain_seq: chain.len,
      chain_head: chain.head,
      read_key_seq: pdsRec.seq,
      base: { seq: 1, hash: memHash1 },
      guards: [],
    });
    const batchOk = await api("POST", `${basePath}/ops:batch`, {
      as: phone,
      body: { ops: [mem1, mem2] },
    });
    assert.equal(batchOk.status, 200);
    assert.equal(batchOk.json.receipts.length, 2);
    assert.equal(batchOk.json.receipts[1].seq, 2);
    assert.equal(batchOk.json.receipts[1].cursor, 3);

    // 构造中途 409：第 0 条写 0003 成功，第 1 条对 0002 使用过时的 base.seq=1（当前已是 2）触发 409 stopped_at=1
    const { sub: proj1, recHash: projHash1 } = signOp(desk, {
      v: 1,
      home_id: chain.home,
      author: desk.id,
      op_id: "30000000000000000000000000000001",
      stream_id: STREAM_PROJECTS,
      generation: 1,
      chain_seq: chain.len,
      chain_head: chain.head,
      read_key_seq: pdsRec.seq,
      base: { seq: 0, hash: ZERO_HASH },
      guards: [],
    });
    const { sub: staleMem } = signOp(desk, {
      v: 1,
      home_id: chain.home,
      author: desk.id,
      op_id: "30000000000000000000000000000002",
      stream_id: STREAM_KNOWLEDGE,
      generation: 1,
      chain_seq: chain.len,
      chain_head: chain.head,
      read_key_seq: pdsRec.seq,
      base: { seq: 1, hash: memHash1 },
      guards: [],
    });
    const batchConflict = await api("POST", `${basePath}/ops:batch`, {
      as: desk,
      body: { ops: [proj1, staleMem] },
    });
    assert.equal(batchConflict.status, 409);
    assert.equal(batchConflict.json.code, "stale_base");
    assert.equal(batchConflict.json.stopped_at, 1);
    assert.equal(batchConflict.json.receipts.length, 1);
    assert.equal(batchConflict.json.receipts[0].hash, projHash1);
    assert.deepEqual(batchConflict.json.stream_head, { seq: 2, hash: memHash2 });

    // 5. 跨流 guards 校验：命中真实流头时 201，守卫流头不符时 409 stale_base
    const taskStream = "a7000000000000000000000000000001";
    const { sub: badGuardedTask } = signOp(desk, {
      v: 1,
      home_id: chain.home,
      author: desk.id,
      op_id: "40000000000000000000000000000001",
      stream_id: taskStream,
      generation: 1,
      chain_seq: chain.len,
      chain_head: chain.head,
      read_key_seq: pdsRec.seq,
      base: { seq: 0, hash: ZERO_HASH },
      guards: [{ stream_id: STREAM_PROJECTS, seq: 0, hash: ZERO_HASH }],
    });
    const guardFail = await api("POST", `${basePath}/ops`, { as: desk, body: badGuardedTask });
    assert.equal(guardFail.status, 409);
    assert.equal(guardFail.json.conflict_guard_stream_id, STREAM_PROJECTS);

    const { sub: okGuardedTask } = signOp(desk, {
      v: 1,
      home_id: chain.home,
      author: desk.id,
      op_id: "40000000000000000000000000000002",
      stream_id: taskStream,
      generation: 1,
      chain_seq: chain.len,
      chain_head: chain.head,
      read_key_seq: pdsRec.seq,
      base: { seq: 0, hash: ZERO_HASH },
      guards: [{ stream_id: STREAM_PROJECTS, seq: 1, hash: projHash1 }],
    });
    const guardOk = await api("POST", `${basePath}/ops`, { as: desk, body: okGuardedTask });
    assert.equal(guardOk.status, 201);
    assert.equal(guardOk.json.cursor, 5);

    // 6. 检查点安全边界：0000 禁设检查点；desk 禁写 0001/0002 检查点；0004 必须锚定真实 cursor_hash
    assert.equal(
      (await api("PUT", `${basePath}/streams/${STREAM_CONFIG}/checkpoints/1`, { as: phone, body: {} })).status,
      400,
    );

    const { cp: deskKnowledgeCp } = signCp(desk, {
      v: 1,
      home_id: chain.home,
      author: desk.id,
      stream_id: STREAM_KNOWLEDGE,
      generation: 1,
      chain_seq: chain.len,
      chain_head: chain.head,
      read_key_seq: pdsRec.seq,
      at: { seq: 2, hash: memHash2 },
      fold_version: 1,
    });
    const deskCpRes = await api("PUT", `${basePath}/streams/${STREAM_KNOWLEDGE}/checkpoints/2`, {
      as: desk,
      body: deskKnowledgeCp,
    });
    assert.equal(deskCpRes.status, 403);
    assert.equal(deskCpRes.json.code, "controller_required");

    const { cp: phoneKnowledgeCp } = signCp(phone, {
      ...deskKnowledgeCp,
      author: phone.id,
    });
    assert.equal(
      (
        await api("PUT", `${basePath}/streams/${STREAM_KNOWLEDGE}/checkpoints/2`, {
          as: phone,
          body: phoneKnowledgeCp,
        })
      ).status,
      201,
    );

    // 0004 检查点若伪造 at.hash != cursor_hash(5) 必回 409 checkpoint_target_mismatch
    const { cp: fakeCatalogCp } = signCp(desk, {
      v: 1,
      home_id: chain.home,
      author: desk.id,
      stream_id: STREAM_CATALOG,
      generation: 1,
      chain_seq: chain.len,
      chain_head: chain.head,
      read_key_seq: pdsRec.seq,
      at: { seq: 5, hash: projHash1 },
      fold_version: 1,
    });
    const fakeCatRes = await api("PUT", `${basePath}/streams/${STREAM_CATALOG}/checkpoints/5`, {
      as: desk,
      body: fakeCatalogCp,
    });
    assert.equal(fakeCatRes.status, 409);
    assert.equal(fakeCatRes.json.code, "checkpoint_target_mismatch");

    const { cp: validCatalogCp } = signCp(desk, {
      v: 1,
      home_id: chain.home,
      author: desk.id,
      stream_id: STREAM_CATALOG,
      generation: 1,
      chain_seq: chain.len,
      chain_head: chain.head,
      read_key_seq: pdsRec.seq,
      at: { seq: 5, hash: guardOk.json.cursor_hash },
      fold_version: 1,
    });
    assert.equal(
      (await api("PUT", `${basePath}/streams/${STREAM_CATALOG}/checkpoints/5`, { as: desk, body: validCatalogCp }))
        .status,
      201,
    );

    // 7. 撤销读权设备 desk 后：未换读钥拒绝；复用旧读钥公钥材料仍拒绝；换新读钥公钥后恢复提交
    const lenBeforeRevoke = chain.len;
    chain.revoke(phone, desk);
    assert.equal(
      (
        await api("POST", `/homes/${chain.home}/chain?len=${lenBeforeRevoke}`, {
          as: phone,
          body: chain.jsonl(lenBeforeRevoke),
        })
      ).status,
      200,
    );
    assert.equal((await api("GET", `${basePath}/capabilities`, { as: desk })).status, 403);

    const { sub: preRotateOp } = signOp(phone, {
      v: 1,
      home_id: chain.home,
      author: phone.id,
      op_id: "50000000000000000000000000000001",
      stream_id: STREAM_KNOWLEDGE,
      generation: 1,
      chain_seq: chain.len,
      chain_head: chain.head,
      read_key_seq: pdsRec.seq,
      base: { seq: 2, hash: memHash2 },
      guards: [],
    });
    const staleKeyRes = await api("POST", `${basePath}/ops`, { as: phone, body: preRotateOp });
    assert.equal(staleKeyRes.status, 409);
    assert.equal(staleKeyRes.json.code, "stale_read_key");

    // 企图只推 pds seq 但复用旧 READ_KEY_1 公钥材料：必须同样被拦截
    const lenBeforeFakeRotate = chain.len;
    const reusedPdsRec = chain.setPds(phone, "https://pds.roviix.com", READ_KEY_1);
    assert.equal(
      (
        await api("POST", `/homes/${chain.home}/chain?len=${lenBeforeFakeRotate}`, {
          as: phone,
          body: chain.jsonl(lenBeforeFakeRotate),
        })
      ).status,
      200,
    );
    const { sub: reusedMatOp } = signOp(phone, {
      v: 1,
      home_id: chain.home,
      author: phone.id,
      op_id: "50000000000000000000000000000002",
      stream_id: STREAM_KNOWLEDGE,
      generation: 1,
      chain_seq: chain.len,
      chain_head: chain.head,
      read_key_seq: reusedPdsRec.seq,
      base: { seq: 2, hash: memHash2 },
      guards: [],
    });
    const reusedMatRes = await api("POST", `${basePath}/ops`, { as: phone, body: reusedMatOp });
    assert.equal(reusedMatRes.status, 409);
    assert.equal(reusedMatRes.json.why, "reused_read_key_material");

    // 换上全新 READ_KEY_2 公钥材料后，控制端立即可正常写入
    const lenBeforeRealRotate = chain.len;
    const freshPdsRec = chain.setPds(mac, "https://pds.roviix.com", READ_KEY_2);
    assert.equal(
      (
        await api("POST", `/homes/${chain.home}/chain?len=${lenBeforeRealRotate}`, {
          as: mac,
          body: chain.jsonl(lenBeforeRealRotate),
        })
      ).status,
      200,
    );
    const { sub: postRotateOp } = signOp(mac, {
      v: 1,
      home_id: chain.home,
      author: mac.id,
      op_id: "50000000000000000000000000000003",
      stream_id: STREAM_KNOWLEDGE,
      generation: 1,
      chain_seq: chain.len,
      chain_head: chain.head,
      read_key_seq: freshPdsRec.seq,
      base: { seq: 2, hash: memHash2 },
      guards: [],
    });
    assert.equal((await api("POST", `${basePath}/ops`, { as: mac, body: postRotateOp })).status, 201);
  });
});

test("PDS 账本 v1：分层冷启动 batch-read、多页归档流字典序枚举与服务重启后配额/游标无损恢复", async () => {
  const dir = mkdtempSync(join(tmpdir(), "roviix-ledger-restart-"));
  try {
    const chain = new ChainBuilder(desk);
    chain.admit(desk, phone);
    const pdsRec = chain.setPds(phone, "https://pds.roviix.com", READ_KEY_1);
    const basePath = `/v2/homes/${chain.home}/ledger`;
    let savedUsageBytes = 0;
    let latestCursorHash = "";

    await withPds({ dir }, async (api) => {
      assert.equal((await api("PUT", `/homes/${chain.home}/chain`, { as: desk, body: chain.jsonl() })).status, 201);

      // 启用 0000
      const { sub: cfg } = signOp(phone, {
        v: 1,
        home_id: chain.home,
        author: phone.id,
        op_id: "10000000000000000000000000000001",
        stream_id: STREAM_CONFIG,
        generation: 1,
        min_compat_generation: 1,
        chain_seq: chain.len,
        chain_head: chain.head,
        read_key_seq: pdsRec.seq,
        base: { seq: 0, hash: ZERO_HASH },
        guards: [],
      });
      assert.equal((await api("POST", `${basePath}/ops`, { as: phone, body: cfg })).status, 201);

      // 通过 3 批 ops:batch 快速创建 150 条独立历史会话流（模拟大量归档流）
      for (let b = 0; b < 3; b++) {
        const ops = [];
        for (let i = 0; i < 50; i++) {
          const idx = b * 50 + i;
          const sid = `9000000000000000000000000000${idx.toString(16).padStart(4, "0")}`;
          const oid = `a000000000000000000000000000${idx.toString(16).padStart(4, "0")}`;
          ops.push(
            signOp(desk, {
              v: 1,
              home_id: chain.home,
              author: desk.id,
              op_id: oid,
              stream_id: sid,
              generation: 1,
              chain_seq: chain.len,
              chain_head: chain.head,
              read_key_seq: pdsRec.seq,
              base: { seq: 0, hash: ZERO_HASH },
              guards: [],
            }).sub,
          );
        }
        const bRes = await api("POST", `${basePath}/ops:batch`, { as: desk, body: { ops } });
        assert.equal(bRes.status, 200);
        latestCursorHash = bRes.json.receipts[bRes.json.receipts.length - 1].cursor_hash;
      }

      // 写入 0004 热目录检查点（through_cursor = 151）
      const { cp: hotCp } = signCp(desk, {
        v: 1,
        home_id: chain.home,
        author: desk.id,
        stream_id: STREAM_CATALOG,
        generation: 1,
        chain_seq: chain.len,
        chain_head: chain.head,
        read_key_seq: pdsRec.seq,
        at: { seq: 151, hash: latestCursorHash },
        fold_version: 1,
      });
      assert.equal(
        (await api("PUT", `${basePath}/streams/${STREAM_CATALOG}/checkpoints/151`, { as: desk, body: hotCp })).status,
        201,
      );

      const usageBefore = await api("GET", `/homes/${chain.home}/usage`, { as: phone });
      assert.equal(usageBefore.status, 200);
      assert.ok(usageBefore.json.bytes > 50_000);
      savedUsageBytes = usageBefore.json.bytes;
    });

    // 重启 PDS 实例：核验 SQLite WAL 持久化、usage 配额重算、首屏 batch-read 与 GET /streams 字典序完整分页
    await withPds({ dir }, async (api) => {
      const usageAfter = await api("GET", `/homes/${chain.home}/usage`, { as: phone });
      assert.equal(usageAfter.status, 200);
      assert.equal(usageAfter.json.bytes, savedUsageBytes);

      // 首屏 1 次 batch-read 拉取 0000..0004
      const coldRead = await api("POST", `${basePath}/streams:batch-read`, {
        as: phone,
        body: {
          streams: [
            { stream_id: STREAM_CONFIG, after_seq: 0, want_checkpoint: false },
            { stream_id: STREAM_ROSTER, after_seq: 0, want_checkpoint: true },
            { stream_id: STREAM_KNOWLEDGE, after_seq: 0, want_checkpoint: true },
            { stream_id: STREAM_PROJECTS, after_seq: 0, want_checkpoint: true },
            { stream_id: STREAM_CATALOG, after_seq: 0, want_checkpoint: true },
          ],
        },
      });
      assert.equal(coldRead.status, 200);
      assert.equal(coldRead.json.through, 151);
      assert.equal(coldRead.json.truncated, false);
      assert.equal(coldRead.json.streams[0].ops.length, 1);
      assert.equal(coldRead.json.streams[4].checkpoint.at.hash, latestCursorHash);

      // GET /changes 分页连续校验累计 cursor_hash 链
      let afterCursor = 0;
      let prevCh = ZERO_HASH;
      let totalChanges = 0;
      while (true) {
        const chPage = await api("GET", `${basePath}/changes?after=${afterCursor}&limit=60`, { as: phone });
        assert.equal(chPage.status, 200);
        for (const r of chPage.json.items) {
          assert.equal(r.prev_cursor_hash, prevCh);
          assert.equal(
            computeCursorHash(r.home_id, r.cursor, r.stream_id, r.seq, r.hash, r.prev_cursor_hash),
            r.cursor_hash,
          );
          prevCh = r.cursor_hash;
          totalChanges += 1;
        }
        if (chPage.json.next === null) break;
        afterCursor = chPage.json.next;
      }
      assert.equal(totalChanges, 151);
      assert.equal(prevCh, latestCursorHash);

      // GET /streams 字典序分页枚举全部 151 条流（1 条 0000 + 150 条会话流），零重复零遗漏
      const allStreamIds = [];
      let afterId = "";
      while (true) {
        const q = afterId ? `through=151&after_id=${afterId}&limit=45` : "through=151&limit=45";
        const stPage = await api("GET", `${basePath}/streams?${q}`, { as: phone });
        assert.equal(stPage.status, 200);
        for (const item of stPage.json.items) {
          if (allStreamIds.length > 0) {
            assert.ok(item.stream_id > allStreamIds[allStreamIds.length - 1]);
          }
          allStreamIds.push(item.stream_id);
        }
        if (stPage.json.next_id === null) break;
        afterId = stPage.json.next_id;
      }
      assert.equal(allStreamIds.length, 151);
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("大记录按字节分页，批量与单流都从上一页的末条继续", async () => {
  const chain = new ChainBuilder(desk);
  chain.admit(desk, phone);
  const pdsRec = chain.setPds(phone, "https://pds.roviix.com", READ_KEY_1);
  const base = `/v2/homes/${chain.home}/ledger`;
  await withPds({}, async (api) => {
    assert.equal((await api("PUT", `/homes/${chain.home}/chain`, { as: desk, body: chain.jsonl() })).status, 201);
    const draft = {
      v: 1, home_id: chain.home, author: phone.id, generation: 1, chain_seq: chain.len,
      chain_head: chain.head, read_key_seq: pdsRec.seq, base: { seq: 0, hash: ZERO_HASH }, guards: [],
    };
    const config = signOp(phone, {
      ...draft, op_id: "1".repeat(32), stream_id: STREAM_CONFIG, min_compat_generation: 1,
    });
    assert.equal((await api("POST", `${base}/ops`, { as: phone, body: config.sub })).status, 201);
    const sid = "9".repeat(32);
    for (let i = 1; i <= 3; i++) {
      const op = signOp(phone, { ...draft, op_id: String(i + 1).repeat(32), stream_id: sid }, 2 * 1024 * 1024);
      assert.equal((await api("POST", `${base}/ops`, { as: phone, body: op.sub })).status, 201);
      draft.base = { seq: i, hash: op.recHash };
    }
    for (const batch of [false, true]) {
      let after = 0;
      const seen = [];
      for (let page = 0; page < 2; page++) {
        const reply = batch
          ? await api("POST", `${base}/streams:batch-read`, { as: phone,
              body: { streams: [{ stream_id: sid, after_seq: after, want_checkpoint: false }] } })
          : await api("GET", `${base}/streams/${sid}/ops?after_seq=${after}`, { as: phone });
        assert.equal(reply.status, 200);
        const result = batch ? reply.json.streams[0] : reply.json;
        const ops = batch ? result.ops : result.items;
        assert.equal(ops.length, page === 0 ? 2 : 1);
        seen.push(...ops.map((op) => op.base.seq));
        after = result.next_after_seq;
        assert.equal(after, page === 0 ? 2 : batch ? 3 : null);
        if (batch) assert.equal(reply.json.truncated, page === 0);
      }
      assert.deepEqual(seen, [0, 1, 2]);
    }
  });
});
