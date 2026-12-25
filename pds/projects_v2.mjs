// Roviix FS v2.2 项目文件与闪记控制面 + 物理存储验证引擎（Node 22 原生 node:sqlite WAL，零外部依赖）。
//
// 严格落实 F11 / F12 与 S04 ~ S12 服务端安全不变量：
// 1. 顶级独立命名空间 `/v2/projects/<proj_id_32hex>/...`，授权实时绑定 `owner_home_id` 的权威 `chain.jsonl`；
// 2. F11 撤销硬隔离校验：若成员链发生过读权限成员撤销，`keyring` 新增 Epoch 绑定的 `bound_home_read_key_seq` 必须大于最新撤销序号；
// 3. D10 双层状态机分离：`logical_objects` 与 `physical_blobs` 独立维护 `UPLOADING -> VERIFIED -> ACTIVE -> QUARANTINED -> DELETE_CLAIMED -> DELETED`，
//    一旦进入 `DELETE_CLAIMED` 严禁被 `blobs:alloc` 重新激活；Pack 仅在内部 0 存活逻辑对象时才可进入 `DELETE_CLAIMED`；
// 4. 默认关闭自动永久物理删除（`physicalGcEnabled = false`，仅入 `QUARANTINED` 软隔离）；从元数据备份恢复后自动置 `gc_frozen = 1`；
// 5. `refs:publish` 原子校验实时 `chain.head` 与设备未撤销态（防伪造旧 `chain_seq`）、校验物理对象 `HeadObject` 长度与 SHA-256、
//    保证幂等 `idempotency_key` 并持久化轻量 `SignedRefEnvelope` 历史头链。

import { createHash, randomBytes } from "node:crypto";
import { mkdir, open, rename, stat, unlink, copyFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { pipeline } from "node:stream/promises";

const ID32 = /^[0-9a-f]{32}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const REF_NAME_RE = /^(?:main|live\/[0-9a-f]{32})$/;
const LEASE_TTL_MS = 24 * 3600_000;
const DEFAULT_HISTORY_RETENTION_MS = 30 * 24 * 3600_000;
const DEFAULT_QUARANTINE_GRACE_MS = 72 * 3600_000;

const sha256Hex = (buf) => createHash("sha256").update(buf).digest("hex");

/** 将升序排列的 64 位正整数 `obj_seq` 数组编码为紧凑的差分 Varint（Delta-ULEB128）字节串，零 32 位上限债务。 */
export function encodeSeqSet(seqs) {
  const unique = Array.from(new Set(seqs.map((n) => BigInt(n)))).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const out = [];
  let prev = 0n;
  for (const cur of unique) {
    let delta = cur - prev;
    prev = cur;
    do {
      let byte = Number(delta & 0x7fn);
      delta >>= 7n;
      if (delta > 0n) byte |= 0x80;
      out.push(byte);
    } while (delta > 0n);
  }
  return Buffer.from(out);
}

export function decodeSeqSet(buf) {
  if (!buf || buf.length === 0) return [];
  const out = [];
  let prev = 0n;
  let shift = 0n;
  let acc = 0n;
  for (let i = 0; i < buf.length; i++) {
    const b = buf[i];
    acc |= BigInt(b & 0x7f) << shift;
    if ((b & 0x80) === 0) {
      prev += acc;
      out.push(Number(prev));
      acc = 0n;
      shift = 0n;
    } else {
      shift += 7n;
    }
  }
  return out;
}

/** 默认本地原子物理块存储后端（生产环境可注入 S3/R2 Presigned + HeadObject 后端，接口完全一致）。 */
export function createLocalBlobBackend(rootDir) {
  const blobsRoot = join(rootDir, "v2_blobs");
  const fileOf = (projId, storageUid) => join(blobsRoot, projId, `${storageUid}.bin`);

  return {
    mode: "local_direct",

    async putStream(projId, storageUid, bytes) {
      const target = fileOf(projId, storageUid);
      const dir = dirname(target);
      await mkdir(dir, { recursive: true });
      const tmp = join(dir, `.tmp-${process.pid}-${randomBytes(6).toString("hex")}`);
      const fh = await open(tmp, "wx");
      try {
        await fh.writeFile(bytes);
        await fh.sync();
      } catch (e) {
        await fh.close().catch(() => {});
        await unlink(tmp).catch(() => {});
        throw e;
      }
      await fh.close();
      await rename(tmp, target);
    },

    /** 对应官方 S3/R2 的 `HeadObject` 物理存在性、精确长度与 SHA-256 验真。 */
    async verifyPhysical(projId, storageUid, expectedSize, expectedSha256) {
      const target = fileOf(projId, storageUid);
      let fh;
      try {
        fh = await open(target, "r");
      } catch (e) {
        if (e.code === "ENOENT") return { ok: false, reason: "missing" };
        throw e;
      }
      try {
        const st = await fh.stat();
        if (st.size !== expectedSize) {
          return { ok: false, reason: "size_mismatch", actualSize: st.size };
        }
        const buf = await fh.readFile();
        const actualHash = sha256Hex(buf);
        if (actualHash !== expectedSha256) {
          return { ok: false, reason: "checksum_mismatch", actualSha256: actualHash };
        }
        return { ok: true, size: st.size, sha256: actualHash };
      } finally {
        await fh.close();
      }
    },

    async openRange(projId, storageUid) {
      const target = fileOf(projId, storageUid);
      try {
        const fh = await open(target, "r");
        const st = await fh.stat();
        return { fh, size: st.size };
      } catch (e) {
        if (e.code === "ENOENT") return null;
        throw e;
      }
    },

    async deletePhysical(projId, storageUid) {
      try {
        await unlink(fileOf(projId, storageUid));
        return true;
      } catch (e) {
        if (e.code === "ENOENT") return false;
        throw e;
      }
    },
  };
}

export function routeV2(method, url, fail, bad) {
  const qi = url.indexOf("?");
  const rawPath = qi < 0 ? url : url.slice(0, qi);
  const qs = qi < 0 ? "" : url.slice(qi + 1);
  const segs = rawPath.split("/").slice(1);
  // /v2/projects/<proj_id>/...
  if (segs[0] !== "v2" || segs[1] !== "projects" || segs.length < 4) {
    throw fail(404, "not_found");
  }
  const projId = segs[2];
  if (!ID32.test(projId)) throw bad("proj_id 必须是 32 位小写十六进制（128-bit）");

  const params = new URLSearchParams(qs);
  const tail = segs.slice(3);

  if (tail.length === 1 && tail[0] === "keyring") {
    if (method === "GET") return { op: "v2.keyring.get", projId };
    if (method === "PUT") {
      const v = Number(params.get("v"));
      const prev = Number(params.get("prev"));
      const home = params.get("home") ?? "";
      if (!Number.isSafeInteger(v) || !Number.isSafeInteger(prev) || v < 1 || prev < 0 || v <= prev) {
        throw bad("keyring 版本参数 v / prev 不合法");
      }
      if (prev === 0 && !ID32.test(home)) throw bad("创建项目 keyring 时必须指定合法的 home 参数");
      return { op: "v2.keyring.put", projId, v, prev, home: home || null };
    }
    throw fail(405, "bad_request", { why: `keyring 不支持 ${method}` });
  }

  if (tail.length === 1 && tail[0] === "uploads") {
    if (method !== "POST") throw fail(405, "bad_request", { why: "uploads 仅支持 POST" });
    return { op: "v2.uploads.create", projId };
  }

  if (tail.length === 1 && tail[0] === "blobs:alloc") {
    if (method !== "POST") throw fail(405, "bad_request", { why: "blobs:alloc 仅支持 POST" });
    return { op: "v2.blobs.alloc", projId };
  }

  if (tail.length === 1 && tail[0] === "blobs:read-plan") {
    if (method !== "POST") throw fail(405, "bad_request", { why: "blobs:read-plan 仅支持 POST" });
    return { op: "v2.blobs.read_plan", projId };
  }

  if (tail.length === 2 && tail[0] === "blobs") {
    const storageUid = tail[1];
    if (!ID32.test(storageUid)) throw bad("storage_uid 必须是 32 位小写十六进制");
    if (method === "PUT") return { op: "v2.blobs.put", projId, storageUid };
    if (method === "GET") return { op: "v2.blobs.get", projId, storageUid };
    throw fail(405, "bad_request", { why: `blobs 不支持 ${method}` });
  }

  if (tail.length === 1 && ["refs:publish", "refs:publish-move"].includes(tail[0])) {
    if (method !== "POST") throw fail(405, "bad_request", { why: "refs:publish 仅支持 POST" });
    return { op: "v2.refs.publish", projId, moving: tail[0] === "refs:publish-move" };
  }

  if (tail.length === 1 && tail[0] === "refs:log") {
    if (method !== "GET") throw fail(405, "bad_request", { why: "refs:log 仅支持 GET" });
    const refName = params.get("ref") ?? "main";
    const fromSeq = Number(params.get("from_seq") ?? "1");
    if (!REF_NAME_RE.test(refName) || !Number.isSafeInteger(fromSeq) || fromSeq < 1) {
      throw bad("refs:log 查询参数不合法");
    }
    return { op: "v2.refs.log", projId, refName, fromSeq };
  }

  if (tail.length >= 2 && tail[0] === "refs") {
    const refName = tail.slice(1).join("/");
    if (!REF_NAME_RE.test(refName)) throw bad("非法 ref 名称");
    if (method === "GET") return { op: "v2.refs.get", projId, refName };
    throw fail(405, "bad_request", { why: `refs 不支持 ${method}` });
  }

  if (tail.length === 1 && tail[0] === "gc") {
    if (method !== "POST") throw fail(405, "bad_request", { why: "gc 仅支持 POST" });
    return { op: "v2.gc.run", projId };
  }

  if (tail.length === 1 && tail[0] === "freeze") {
    if (method === "GET") return { op: "v2.freeze.get", projId };
    if (method === "POST") return { op: "v2.freeze.post", projId };
    throw fail(405, "bad_request", { why: `freeze 不支持 ${method}` });
  }

  throw fail(404, "not_found");
}

export function createProjectsV2({
  dir,
  blobBackend = createLocalBlobBackend(dir),
  getHome,
  memberOf,
  fullReader,
  isController,
  reserveMedia,
  releaseMedia,
  fail,
  bad,
  send,
  now = () => Date.now(),
  physicalGcEnabled = false,
  historyRetentionMs = DEFAULT_HISTORY_RETENTION_MS,
  quarantineGraceMs = DEFAULT_QUARANTINE_GRACE_MS,
}) {
  const dbPath = join(dir, "projects_v2.sqlite");
  let db = null;

  function ensureDb() {
    if (db) return db;
    db = new DatabaseSync(dbPath);
    db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = NORMAL;
      PRAGMA foreign_keys = ON;

      CREATE TABLE IF NOT EXISTS meta_config (
        key TEXT PRIMARY KEY,
        val TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS projects (
        proj_id TEXT PRIMARY KEY,
        owner_home_id TEXT NOT NULL,
        storage_mode TEXT NOT NULL DEFAULT 'official',
        keyring_v INTEGER NOT NULL,
        keyring_json TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS next_obj_seq (
        proj_id TEXT PRIMARY KEY,
        last_seq INTEGER NOT NULL DEFAULT 0
      );

      CREATE TABLE IF NOT EXISTS physical_blobs (
        proj_id TEXT NOT NULL,
        storage_uid TEXT NOT NULL,
        is_pack INTEGER NOT NULL DEFAULT 0,
        enc_size INTEGER NOT NULL,
        cipher_sha256 TEXT NOT NULL,
        state TEXT NOT NULL, -- UPLOADING | VERIFIED | ACTIVE | QUARANTINED | DELETE_CLAIMED | DELETED
        quota_charged INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        quarantined_at INTEGER,
        PRIMARY KEY (proj_id, storage_uid)
      );

      CREATE TABLE IF NOT EXISTS logical_objects (
        proj_id TEXT NOT NULL,
        obj_seq INTEGER NOT NULL,
        object_id TEXT NOT NULL,
        storage_uid TEXT NOT NULL,
        pack_offset INTEGER NOT NULL DEFAULT 0,
        frame_len INTEGER NOT NULL,
        state TEXT NOT NULL, -- UPLOADING | VERIFIED | ACTIVE | QUARANTINED | DELETE_CLAIMED | DELETED
        created_at INTEGER NOT NULL,
        quarantined_at INTEGER,
        PRIMARY KEY (proj_id, obj_seq),
        UNIQUE (proj_id, object_id)
      );

      CREATE TABLE IF NOT EXISTS upload_leases (
        lease_id TEXT PRIMARY KEY,
        proj_id TEXT NOT NULL,
        device_id TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        closed INTEGER NOT NULL DEFAULT 0
      );

      CREATE TABLE IF NOT EXISTS lease_pins (
        lease_id TEXT NOT NULL,
        proj_id TEXT NOT NULL,
        obj_seq INTEGER NOT NULL,
        PRIMARY KEY (lease_id, proj_id, obj_seq)
      );

      CREATE TABLE IF NOT EXISTS refs (
        proj_id TEXT NOT NULL,
        ref_name TEXT NOT NULL,
        seq INTEGER NOT NULL,
        ref_hash TEXT NOT NULL,
        accepted_chain_seq INTEGER NOT NULL,
        accepted_chain_head TEXT NOT NULL,
        commit_object_id TEXT NOT NULL,
        is_sparse INTEGER NOT NULL DEFAULT 0,
        reach_seqs BLOB NOT NULL,
        signed_ref_b64 TEXT NOT NULL,
        updated_by TEXT NOT NULL,
        updated_at INTEGER NOT NULL,
        PRIMARY KEY (proj_id, ref_name)
      );

      CREATE TABLE IF NOT EXISTS ref_history_log (
        proj_id TEXT NOT NULL,
        ref_name TEXT NOT NULL,
        seq INTEGER NOT NULL,
        ref_hash TEXT NOT NULL,
        accepted_chain_seq INTEGER NOT NULL,
        accepted_chain_head TEXT NOT NULL,
        commit_object_id TEXT NOT NULL,
        reach_seqs BLOB NOT NULL,
        signed_ref_b64 TEXT NOT NULL,
        published_at INTEGER NOT NULL,
        PRIMARY KEY (proj_id, ref_name, seq)
      );

      CREATE TABLE IF NOT EXISTS idempotency_receipts (
        proj_id TEXT NOT NULL,
        idempotency_key TEXT NOT NULL,
        req_sha256 TEXT,
        response_json TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        PRIMARY KEY (proj_id, idempotency_key)
      );

      CREATE TABLE IF NOT EXISTS project_fences (
        proj_id TEXT PRIMARY KEY,
        frozen INTEGER NOT NULL DEFAULT 0,
        fence_epoch INTEGER NOT NULL DEFAULT 0,
        keep_device_id TEXT,
        updated_by TEXT NOT NULL,
        updated_at INTEGER NOT NULL
      );
    `);
    const cols = db.prepare("PRAGMA table_info(idempotency_receipts)").all();
    if (!cols.some((c) => c.name === "req_sha256")) {
      db.exec("ALTER TABLE idempotency_receipts ADD COLUMN req_sha256 TEXT");
    }
    return db;
  }

  function isGcFrozen() {
    const row = ensureDb().prepare("SELECT val FROM meta_config WHERE key = 'gc_frozen'").get();
    return row?.val === "1";
  }

  function setGcFrozen(frozen) {
    ensureDb()
      .prepare("INSERT INTO meta_config(key, val) VALUES('gc_frozen', ?) ON CONFLICT(key) DO UPDATE SET val = excluded.val")
      .run(frozen ? "1" : "0");
  }

  function getProjectRow(projId) {
    return ensureDb().prepare("SELECT * FROM projects WHERE proj_id = ?").get(projId) ?? null;
  }

  /**
   * 实时加载并核验请求设备在项目所属 `owner_home_id` 的权威成员链上是否此刻在册且未撤销。
   */
  async function authorizeProjectDevice(projId, candidateHomeId, authDevice, requireFullReader = true) {
    const proj = getProjectRow(projId);
    const homeId = proj ? proj.owner_home_id : candidateHomeId;
    if (!homeId) throw fail(404, "not_found");
    const home = await getHome(homeId);
    if (!home) throw fail(404, "no_home");
    const me = memberOf(home.chain, authDevice);
    if (!me) throw fail(403, "not_member");
    if (requireFullReader && !fullReader(me.role)) throw fail(403, "forbidden");
    return { proj, home, me };
  }

  /** F11 服务端双保险：找出成员链上最后一次撤销具备读全家权限成员的记录序号，以及该次撤销前出现过的历史读钥集合。 */
  function lastReaderRevokeSeq(home) {
    let maxSeq = 0;
    const readerRoles = new Set(["phone", "mac", "desk", "recovery"]);
    const roleByDevice = new Map();
    for (const rec of home.records) {
      if ((rec.op === "genesis" || rec.op === "admit") && rec.device) {
        roleByDevice.set(rec.device, rec.role || (rec.op === "genesis" ? "desk" : ""));
      } else if (rec.op === "revoke" && rec.device) {
        const r = roleByDevice.get(rec.device);
        if (r && readerRoles.has(r) && rec.seq > maxSeq) maxSeq = rec.seq;
      }
    }
    return maxSeq;
  }

  function retiredReadKeysBeforeRevoke(home, revSeq) {
    const out = new Set();
    if (revSeq <= 0) return out;
    for (const rec of home.records) {
      if (rec.op === "pds" && rec.seq <= revSeq && rec.x) out.add(rec.x);
    }
    return out;
  }

  function assertHomeReadKeyRotatedAfterRevoke(home, revSeq) {
    if (revSeq <= 0 || !home.chain.pds) return;
    if (home.chain.pds.seq <= revSeq) {
      throw fail(409, "stale_read_key_after_revoke", {
        last_revoke_seq: revSeq,
        active_home_read_key_seq: home.chain.pds.seq,
      });
    }
    const retired = retiredReadKeysBeforeRevoke(home, revSeq);
    if (retired.has(home.chain.pds.read_key)) {
      throw fail(409, "stale_read_key_after_revoke", {
        last_revoke_seq: revSeq,
        why: "reused_read_key_material",
      });
    }
  }

  function activeKeyringBoundSeq(keyringObj) {
    if (!keyringObj || !Array.isArray(keyringObj.epochs) || keyringObj.epochs.length === 0) return 0;
    const activeEpoch = keyringObj.active_epoch;
    const matched =
      keyringObj.epochs.find((e) => e && e.key_epoch === activeEpoch) ?? keyringObj.epochs[keyringObj.epochs.length - 1];
    return typeof matched?.bound_home_read_key_seq === "number" ? matched.bound_home_read_key_seq : 0;
  }

  function getProjectFence(d, projId) {
    return d.prepare("SELECT * FROM project_fences WHERE proj_id = ?").get(projId) ?? null;
  }

  function assertProjectNotFrozen(d, projId) {
    const fence = getProjectFence(d, projId);
    if (fence && Number(fence.frozen) === 1) {
      throw fail(409, "project_frozen", {
        fence_epoch: Number(fence.fence_epoch),
        ...(fence.keep_device_id ? { keep_device_id: fence.keep_device_id } : {}),
      });
    }
    return fence;
  }

  function allocObjSeq(d, projId) {
    d.prepare("INSERT INTO next_obj_seq(proj_id, last_seq) VALUES(?, 0) ON CONFLICT(proj_id) DO NOTHING").run(projId);
    d.prepare("UPDATE next_obj_seq SET last_seq = last_seq + 1 WHERE proj_id = ?").run(projId);
    return Number(d.prepare("SELECT last_seq FROM next_obj_seq WHERE proj_id = ?").get(projId).last_seq);
  }

  async function handleAuthenticated(r, auth, req, res, body) {
    const d = ensureDb();
    const at = now();

    if (r.op === "v2.keyring.put") {
      const { proj, home, me } = await authorizeProjectDevice(r.projId, r.home, auth.device, true);
      if (me.role === "recovery") throw fail(403, "forbidden");
      assertProjectNotFrozen(d, r.projId);
      const haveV = proj ? Number(proj.keyring_v) : 0;
      if (r.prev !== haveV) throw fail(409, "stale", { v: haveV });
      let parsed;
      try {
        parsed = JSON.parse(body.toString("utf8"));
      } catch {
        throw bad("keyring 正文不是合法 JSON");
      }
      // F11 校验：若发生过读成员撤销，家庭读钥必须已实际更换，且新激活 Epoch 绑定的读钥序号必须严格大于最近一次撤销序号
      const revSeq = lastReaderRevokeSeq(home);
      if (revSeq > 0) {
        assertHomeReadKeyRotatedAfterRevoke(home, revSeq);
        const boundSeq = activeKeyringBoundSeq(parsed);
        if (boundSeq <= revSeq || (home.chain.pds && boundSeq !== home.chain.pds.seq)) {
          throw fail(409, "stale_read_key_after_revoke", {
            last_revoke_seq: revSeq,
            bound_home_read_key_seq: boundSeq,
          });
        }
      }
      const storageMode = parsed.storage_mode === "byos" ? "byos" : "official";
      if (!proj) {
        d.prepare(
          "INSERT INTO projects(proj_id, owner_home_id, storage_mode, keyring_v, keyring_json, created_at, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?)",
        ).run(r.projId, home.id, storageMode, r.v, JSON.stringify(parsed), at, at);
      } else {
        d.prepare("UPDATE projects SET storage_mode = ?, keyring_v = ?, keyring_json = ?, updated_at = ? WHERE proj_id = ?").run(
          storageMode,
          r.v,
          JSON.stringify(parsed),
          at,
          r.projId,
        );
      }
      return send(res, 200, { ok: true, v: r.v });
    }

    const { proj, home, me } = await authorizeProjectDevice(r.projId, null, auth.device, r.op !== "v2.blobs.get");
    if (!proj) throw fail(404, "not_found");

    if (r.op === "v2.keyring.get") {
      return send(res, 200, JSON.parse(proj.keyring_json), { "x-roviix-v": String(proj.keyring_v) });
    }

    if (r.op === "v2.freeze.get") {
      const fence = getProjectFence(d, r.projId);
      return send(res, 200, {
        proj_id: r.projId,
        frozen: Boolean(fence && Number(fence.frozen) === 1),
        fence_epoch: fence ? Number(fence.fence_epoch) : 0,
        keep_device_id: fence?.keep_device_id ?? null,
      });
    }

    if (r.op === "v2.freeze.post") {
      let hasAnyController = false;
      for (const m of home.chain.members.values()) {
        if (isController(m.role)) {
          hasAnyController = true;
          break;
        }
      }
      if (!isController(me.role) && !(hasAnyController === false && me.role === "desk")) {
        throw fail(403, "forbidden", { why: "项目本地化冻结与解冻仅限本人控制端签署" });
      }
      let reqJson;
      try {
        reqJson = JSON.parse(body.toString("utf8") || "{}");
      } catch {
        throw bad("freeze 请求正文不是合法 JSON");
      }
      if (typeof reqJson.frozen !== "boolean") throw bad("缺少布尔字段 frozen");
      const nextEpoch = Number(reqJson.fence_epoch);
      if (!Number.isSafeInteger(nextEpoch) || nextEpoch < 1) throw bad("fence_epoch 必须是正整数");
      const keepDeviceId =
        reqJson.keep_device_id === undefined || reqJson.keep_device_id === null ? null : String(reqJson.keep_device_id);
      if (keepDeviceId !== null && !ID32.test(keepDeviceId)) throw bad("keep_device_id 必须是 32 位小写十六进制");

      const curFence = getProjectFence(d, r.projId);
      const curEpoch = curFence ? Number(curFence.fence_epoch) : 0;
      if (
        curFence &&
        nextEpoch === curEpoch &&
        Boolean(Number(curFence.frozen) === 1) === reqJson.frozen &&
        (curFence.keep_device_id ?? null) === keepDeviceId
      ) {
        return send(res, 200, {
          ok: true,
          proj_id: r.projId,
          frozen: reqJson.frozen,
          fence_epoch: curEpoch,
          keep_device_id: keepDeviceId,
        });
      }
      if (nextEpoch <= curEpoch) {
        throw fail(409, "stale", { fence_epoch: curEpoch });
      }
      d.prepare(
        `INSERT INTO project_fences(proj_id, frozen, fence_epoch, keep_device_id, updated_by, updated_at)
         VALUES(?, ?, ?, ?, ?, ?)
         ON CONFLICT(proj_id) DO UPDATE SET
           frozen = excluded.frozen,
           fence_epoch = excluded.fence_epoch,
           keep_device_id = excluded.keep_device_id,
           updated_by = excluded.updated_by,
           updated_at = excluded.updated_at`,
      ).run(r.projId, reqJson.frozen ? 1 : 0, nextEpoch, keepDeviceId, me.id, at);
      return send(res, 200, {
        ok: true,
        proj_id: r.projId,
        frozen: reqJson.frozen,
        fence_epoch: nextEpoch,
        keep_device_id: keepDeviceId,
      });
    }

    if (r.op === "v2.uploads.create") {
      assertProjectNotFrozen(d, r.projId);
      const leaseId = `lease_${randomBytes(12).toString("hex")}`;
      const expiresAt = at + LEASE_TTL_MS;
      d.prepare("INSERT INTO upload_leases(lease_id, proj_id, device_id, expires_at, closed) VALUES(?, ?, ?, ?, 0)").run(
        leaseId,
        r.projId,
        me.id,
        expiresAt,
      );
      return send(res, 201, { ok: true, lease_id: leaseId, expires_at: expiresAt });
    }

    if (r.op === "v2.blobs.alloc") {
      assertProjectNotFrozen(d, r.projId);
      let reqJson;
      try {
        reqJson = JSON.parse(body.toString("utf8"));
      } catch {
        throw bad("blobs:alloc 请求不是合法 JSON");
      }
      const lease = d
        .prepare("SELECT * FROM upload_leases WHERE lease_id = ? AND proj_id = ? AND closed = 0")
        .get(reqJson.lease_id ?? "", r.projId);
      if (!lease || Number(lease.expires_at) < at) throw fail(410, "lease_expired");
      if (!Array.isArray(reqJson.objects)) throw bad("缺少 objects 数组");

      const exists = [];
      const uploadTargets = [];
      const isByos = proj.storage_mode === "byos" || reqJson.mode === "byos";

      d.exec("BEGIN IMMEDIATE");
      try {
        // 顺手续期活跃租约
        d.prepare("UPDATE upload_leases SET expires_at = ? WHERE lease_id = ?").run(at + LEASE_TTL_MS, lease.lease_id);

        // 支持同一个 Pack 内多个逻辑对象共享同一个物理 pack entry
        const pendingPacks = new Map();
        for (const item of reqJson.objects) {
          const oid = String(item.object_id ?? "");
          if (!HEX64.test(oid)) throw bad(`非法 object_id: ${oid}`);
          const frameLen = Number(item.frame_len ?? item.declared_size ?? 0);
          if (!Number.isSafeInteger(frameLen) || frameLen <= 0) throw bad("frame_len 必须为正整数");

          const cur = d.prepare("SELECT * FROM logical_objects WHERE proj_id = ? AND object_id = ?").get(r.projId, oid);
          if (cur) {
            const phys = d
              .prepare("SELECT * FROM physical_blobs WHERE proj_id = ? AND storage_uid = ?")
              .get(r.projId, cur.storage_uid);
            // D10 铁律：仅 ACTIVE 或 QUARANTINED（且物理包同样未进入 DELETE_CLAIMED）的对象才可查重激活复用！
            if (
              (cur.state === "ACTIVE" || cur.state === "QUARANTINED") &&
              phys &&
              (phys.state === "ACTIVE" || phys.state === "QUARANTINED")
            ) {
              if (cur.state === "QUARANTINED") {
                d.prepare("UPDATE logical_objects SET state = 'ACTIVE', quarantined_at = NULL WHERE proj_id = ? AND obj_seq = ?").run(
                  r.projId,
                  cur.obj_seq,
                );
              }
              if (phys.state === "QUARANTINED") {
                d.prepare(
                  "UPDATE physical_blobs SET state = 'ACTIVE', quarantined_at = NULL WHERE proj_id = ? AND storage_uid = ?",
                ).run(r.projId, cur.storage_uid);
              }
              d.prepare("INSERT OR IGNORE INTO lease_pins(lease_id, proj_id, obj_seq) VALUES(?, ?, ?)").run(
                lease.lease_id,
                r.projId,
                cur.obj_seq,
              );
              exists.push(oid);
              continue;
            }
          }

          // 需要新上传（或原实例已进入 DELETE_CLAIMED / DELETED 不可复用，分配全新 storage_uid）
          const isPack = Boolean(item.pack_storage_uid);
          const storageUid = isPack ? String(item.pack_storage_uid) : randomBytes(16).toString("hex");
          if (!ID32.test(storageUid)) throw bad("pack_storage_uid 必须是 32 位小写 hex");
          const packOffset = isPack ? Number(item.pack_offset ?? 0) : 0;
          const physSize = isPack ? Number(item.pack_total_size ?? frameLen) : frameLen;
          const cipherSha256 = String(item.pack_sha256 ?? item.cipher_sha256 ?? "");
          if (!HEX64.test(cipherSha256)) throw bad("缺少 64 位小写 hex 的 cipher_sha256");

          if (!pendingPacks.has(storageUid)) {
            const existingPhys = d
              .prepare("SELECT * FROM physical_blobs WHERE proj_id = ? AND storage_uid = ?")
              .get(r.projId, storageUid);
            if (!existingPhys) {
              const charge = isByos ? 0 : physSize;
              if (charge > 0) reserveMedia(home, charge);
              d.prepare(
                "INSERT INTO physical_blobs(proj_id, storage_uid, is_pack, enc_size, cipher_sha256, state, quota_charged, created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
              ).run(r.projId, storageUid, isPack ? 1 : 0, physSize, cipherSha256, isByos ? "VERIFIED" : "UPLOADING", charge, at);
            }
            pendingPacks.set(storageUid, {
              storage_uid: storageUid,
              is_pack: isPack,
              expected_size: physSize,
              cipher_sha256: cipherSha256,
              upload_path: isByos ? null : `/v2/projects/${r.projId}/blobs/${storageUid}`,
              mode: isByos ? "client_byos_sigv4" : blobBackend.mode,
            });
          }

          let objSeq;
          if (cur) {
            objSeq = Number(cur.obj_seq);
            d.prepare(
              "UPDATE logical_objects SET storage_uid = ?, pack_offset = ?, frame_len = ?, state = ?, quarantined_at = NULL WHERE proj_id = ? AND obj_seq = ?",
            ).run(storageUid, packOffset, frameLen, isByos ? "VERIFIED" : "UPLOADING", r.projId, objSeq);
          } else {
            objSeq = allocObjSeq(d, r.projId);
            d.prepare(
              "INSERT INTO logical_objects(proj_id, obj_seq, object_id, storage_uid, pack_offset, frame_len, state, created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
            ).run(r.projId, objSeq, oid, storageUid, packOffset, frameLen, isByos ? "VERIFIED" : "UPLOADING", at);
          }
          d.prepare("INSERT OR IGNORE INTO lease_pins(lease_id, proj_id, obj_seq) VALUES(?, ?, ?)").run(
            lease.lease_id,
            r.projId,
            objSeq,
          );
        }
        uploadTargets.push(...pendingPacks.values());
        d.exec("COMMIT");
      } catch (e) {
        d.exec("ROLLBACK");
        throw e;
      }

      return send(res, 200, { ok: true, exists, upload_targets: uploadTargets });
    }

    if (r.op === "v2.blobs.put") {
      assertProjectNotFrozen(d, r.projId);
      const phys = d
        .prepare("SELECT * FROM physical_blobs WHERE proj_id = ? AND storage_uid = ?")
        .get(r.projId, r.storageUid);
      if (!phys) throw fail(404, "not_found");
      if (phys.state === "DELETE_CLAIMED" || phys.state === "DELETED") throw fail(410, "gone");
      if (body.length !== Number(phys.enc_size)) {
        throw fail(422, "length_mismatch", { expected: Number(phys.enc_size), actual: body.length });
      }
      const actualHash = sha256Hex(body);
      if (actualHash !== phys.cipher_sha256) {
        throw fail(422, "checksum_mismatch", { expected: phys.cipher_sha256, actual: actualHash });
      }
      await blobBackend.putStream(r.projId, r.storageUid, body);
      d.exec("BEGIN IMMEDIATE");
      try {
        d.prepare("UPDATE physical_blobs SET state = CASE WHEN state = 'ACTIVE' THEN 'ACTIVE' ELSE 'VERIFIED' END WHERE proj_id = ? AND storage_uid = ?").run(
          r.projId,
          r.storageUid,
        );
        d.prepare(
          "UPDATE logical_objects SET state = CASE WHEN state = 'ACTIVE' THEN 'ACTIVE' ELSE 'VERIFIED' END WHERE proj_id = ? AND storage_uid = ? AND state = 'UPLOADING'",
        ).run(r.projId, r.storageUid);
        d.exec("COMMIT");
      } catch (e) {
        d.exec("ROLLBACK");
        throw e;
      }
      return send(res, 201, { ok: true, storage_uid: r.storageUid, size: body.length });
    }

    if (r.op === "v2.blobs.get") {
      const phys = d
        .prepare("SELECT * FROM physical_blobs WHERE proj_id = ? AND storage_uid = ?")
        .get(r.projId, r.storageUid);
      if (!phys || phys.state === "DELETE_CLAIMED" || phys.state === "DELETED") throw fail(404, "not_found");
      const opened = await blobBackend.openRange(r.projId, r.storageUid);
      if (!opened) throw fail(404, "not_found");
      try {
        const rangeHdr = req.headers["range"];
        if (typeof rangeHdr === "string" && rangeHdr.startsWith("bytes=")) {
          const m = /^bytes=([0-9]+)-([0-9]*)$/.exec(rangeHdr.trim());
          if (!m) throw fail(416, "bad_range");
          const start = Number(m[1]);
          const end = m[2] ? Number(m[2]) : opened.size - 1;
          if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start > end || end >= opened.size) {
            throw fail(416, "bad_range");
          }
          const sliceLen = end - start + 1;
          res.writeHead(206, {
            "content-type": "application/octet-stream",
            "content-length": sliceLen,
            "content-range": `bytes ${start}-${end}/${opened.size}`,
          });
          await pipeline(opened.fh.createReadStream({ start, end, autoClose: false }), res);
          return;
        }
        res.writeHead(200, { "content-type": "application/octet-stream", "content-length": opened.size });
        if (opened.size === 0) res.end();
        else await pipeline(opened.fh.createReadStream({ start: 0, end: opened.size - 1, autoClose: false }), res);
      } finally {
        await opened.fh.close();
      }
      return;
    }

    if (r.op === "v2.blobs.read_plan") {
      let reqJson;
      try {
        reqJson = JSON.parse(body.toString("utf8"));
      } catch {
        throw bad("blobs:read-plan 请求不是合法 JSON");
      }
      const wantedIds = Array.isArray(reqJson.object_ids) ? reqJson.object_ids : [];
      const minRatioBps = Number.isSafeInteger(reqJson.whole_pack_min_ratio_bps) ? reqJson.whole_pack_min_ratio_bps : 3500;
      const gapBytes = Number.isSafeInteger(reqJson.coalesce_gap_bytes) ? reqJson.coalesce_gap_bytes : 16384;

      const byStorage = new Map();
      const missing = [];
      for (const oid of wantedIds) {
        const row = d
          .prepare(
            `SELECT l.object_id, l.storage_uid, l.pack_offset, l.frame_len, p.is_pack, p.enc_size, p.state AS pstate
             FROM logical_objects l
             JOIN physical_blobs p ON p.proj_id = l.proj_id AND p.storage_uid = l.storage_uid
             WHERE l.proj_id = ? AND l.object_id = ? AND l.state IN ('VERIFIED', 'ACTIVE', 'QUARANTINED')`,
          )
          .get(r.projId, String(oid));
        if (!row || row.pstate === "DELETE_CLAIMED" || row.pstate === "DELETED") {
          missing.push(oid);
          continue;
        }
        let group = byStorage.get(row.storage_uid);
        if (!group) {
          group = {
            storage_uid: row.storage_uid,
            is_pack: Boolean(row.is_pack),
            total_bytes: Number(row.enc_size),
            path: proj.storage_mode === "byos" ? null : `/v2/projects/${r.projId}/blobs/${row.storage_uid}`,
            slices: [],
          };
          byStorage.set(row.storage_uid, group);
        }
        group.slices.push({
          object_id: row.object_id,
          offset: Number(row.pack_offset),
          frame_len: Number(row.frame_len),
        });
      }

      const plans = [];
      for (const g of byStorage.values()) {
        g.slices.sort((a, b) => a.offset - b.offset);
        const neededBytes = g.slices.reduce((acc, s) => acc + s.frame_len, 0);
        if (!g.is_pack || neededBytes * 10_000 >= g.total_bytes * minRatioBps) {
          plans.push({
            storage_uid: g.storage_uid,
            path: g.path,
            strategy: "whole",
            total_bytes: g.total_bytes,
            slices: g.slices,
          });
        } else {
          const ranges = [];
          for (const s of g.slices) {
            const endInc = s.offset + s.frame_len - 1;
            const last = ranges[ranges.length - 1];
            if (last && s.offset <= last.end_inclusive + gapBytes + 1) {
              last.end_inclusive = Math.max(last.end_inclusive, endInc);
            } else {
              ranges.push({ start: s.offset, end_inclusive: endInc });
            }
          }
          if (ranges.length > 8) {
            plans.push({
              storage_uid: g.storage_uid,
              path: g.path,
              strategy: "whole",
              total_bytes: g.total_bytes,
              slices: g.slices,
            });
          } else {
            plans.push({
              storage_uid: g.storage_uid,
              path: g.path,
              strategy: "ranges",
              ranges,
              slices: g.slices,
            });
          }
        }
      }
      return send(res, 200, { ok: true, missing, plans });
    }

    if (r.op === "v2.refs.publish") {
      let reqJson;
      try {
        reqJson = JSON.parse(body.toString("utf8"));
      } catch {
        throw bad("refs:publish 正文不是合法 JSON");
      }
      const idemKey = String(reqJson.idempotency_key ?? "");
      if (!idemKey || idemKey.length > 128) throw bad("缺少合法的 idempotency_key");

      const refName = String(reqJson.ref_name ?? "");
      if (!REF_NAME_RE.test(refName)) throw bad("非法 ref_name");
      if (refName.startsWith("live/") && refName !== `live/${me.id}`) {
        throw fail(403, "forbidden", { why: "只能更新本设备自己的 live 现场指针" });
      }
      if (me.role === "recovery") throw fail(403, "forbidden");
      const fence = assertProjectNotFrozen(d, r.projId);
      if (
        fence &&
        Number(fence.fence_epoch) > 0 &&
        reqJson.expected_fence_epoch !== undefined &&
        Number(reqJson.expected_fence_epoch) !== Number(fence.fence_epoch)
      ) {
        throw fail(409, "stale_fence_epoch", { fence_epoch: Number(fence.fence_epoch) });
      }

      // 单独的路径保证不认识移动条件的旧服务只能拒绝，不能把它当成普通删除。
      const dest = reqJson.move_destination;
      if (r.moving) {
        if (refName !== "main" || !dest || typeof dest.proj_id !== "string" || !ID32.test(dest.proj_id)
            || dest.proj_id === r.projId || !Number.isSafeInteger(dest.seq) || dest.seq < 1
            || typeof dest.ref_hash !== "string" || !HEX64.test(dest.ref_hash)) {
          throw bad("移动需要另一项目已核实的 main 版本");
        }
        if (getProjectRow(dest.proj_id)?.owner_home_id !== home.id) throw fail(404, "not_found");
        assertProjectNotFrozen(d, dest.proj_id);
      } else if (dest !== undefined) {
        throw bad("移动请使用 refs:publish-move");
      }
      const idemDigest = sha256Hex(
        JSON.stringify({
          by: me.id,
          ref_name: refName,
          expected_ref_seq: reqJson.expected_ref_seq ?? null,
          expected_ref_hash: reqJson.expected_ref_hash ?? null,
          commit_object_id: reqJson.commit_object_id ?? null,
          new_ref_hash: reqJson.new_ref_hash ?? null,
          signed_ref_b64: reqJson.signed_ref_b64 ?? null,
          ...(r.moving ? { move_destination: [dest.proj_id, dest.seq, dest.ref_hash] } : {}),
        }),
      );

      // S10：返回旧回执前已校验当前在册权限与非冻结态，且核对原请求摘要（同键异内容硬拒 409 id_reuse）
      const cachedReceipt = d
        .prepare("SELECT req_sha256, response_json FROM idempotency_receipts WHERE proj_id = ? AND idempotency_key = ?")
        .get(r.projId, idemKey);
      if (cachedReceipt) {
        if (cachedReceipt.req_sha256 && cachedReceipt.req_sha256 !== idemDigest) {
          throw fail(409, "id_reuse");
        }
        return send(res, 200, JSON.parse(cachedReceipt.response_json));
      }

      // F11：若发生过读权设备撤销，家庭读钥与本项目 ProjectKey 均必须已升级至撤销后的新代才允许继续发布
      const revSeq = lastReaderRevokeSeq(home);
      if (revSeq > 0) {
        assertHomeReadKeyRotatedAfterRevoke(home, revSeq);
        let krObj = null;
        try {
          krObj = JSON.parse(proj.keyring_json);
        } catch {
          krObj = null;
        }
        const boundSeq = activeKeyringBoundSeq(krObj);
        if (boundSeq <= revSeq) {
          throw fail(409, "stale_read_key_after_revoke", {
            last_revoke_seq: revSeq,
            bound_home_read_key_seq: boundSeq,
          });
        }
      }

      // S05 / F12.1：强制核验此刻权威成员链位置与作者未撤销身份（绝不信任客户端自报的旧 chain_seq）
      if (
        reqJson.expected_home_chain_seq !== home.chain.len ||
        reqJson.expected_home_chain_head !== home.chain.head
      ) {
        throw fail(409, "chain_stale", {
          chain_seq: home.chain.len,
          chain_head: home.chain.head,
        });
      }

      const commitOid = String(reqJson.commit_object_id ?? "");
      if (!HEX64.test(commitOid)) throw bad("缺少合法的 commit_object_id");
      const signedRefB64 = String(reqJson.signed_ref_b64 ?? "");
      const newRefHash = String(reqJson.new_ref_hash ?? "");
      if (!signedRefB64 || !HEX64.test(newRefHash)) throw bad("缺少 signed_ref_b64 或 new_ref_hash");

      const declaredReachIds = Array.isArray(reqJson.reachable_object_ids) ? reqJson.reachable_object_ids.map(String) : [];
      if (!declaredReachIds.includes(commitOid)) declaredReachIds.push(commitOid);

      // F12.4 / S11：在开启 SQLite 写事务之前，对本项目中仍处于 UPLOADING 态的物理对象执行 HeadObject 验真！
      if (proj.storage_mode !== "byos") {
        const unverifiedPhys = d
          .prepare(
            `SELECT DISTINCT p.storage_uid, p.enc_size, p.cipher_sha256
             FROM physical_blobs p
             JOIN logical_objects l ON l.proj_id = p.proj_id AND l.storage_uid = p.storage_uid
             WHERE p.proj_id = ? AND p.state = 'UPLOADING'`,
          )
          .all(r.projId);
        for (const p of unverifiedPhys) {
          const check = await blobBackend.verifyPhysical(r.projId, p.storage_uid, Number(p.enc_size), p.cipher_sha256);
          if (check.ok) {
            d.prepare("UPDATE physical_blobs SET state = 'VERIFIED' WHERE proj_id = ? AND storage_uid = ? AND state = 'UPLOADING'").run(
              r.projId,
              p.storage_uid,
            );
            d.prepare("UPDATE logical_objects SET state = 'VERIFIED' WHERE proj_id = ? AND storage_uid = ? AND state = 'UPLOADING'").run(
              r.projId,
              p.storage_uid,
            );
          }
        }
      }

      let receipt;
      d.exec("BEGIN IMMEDIATE");
      try {
        if (r.moving) {
          assertProjectNotFrozen(d, r.projId);
          if (getProjectRow(dest.proj_id)?.owner_home_id !== home.id) throw fail(404, "not_found");
          assertProjectNotFrozen(d, dest.proj_id);
          const target = d.prepare("SELECT seq, ref_hash FROM refs WHERE proj_id = ? AND ref_name = 'main'").get(dest.proj_id);
          if (!target || Number(target.seq) !== dest.seq || target.ref_hash !== dest.ref_hash) {
            throw fail(409, "move_destination_changed");
          }
        }
        const curRef = d.prepare("SELECT * FROM refs WHERE proj_id = ? AND ref_name = ?").get(r.projId, refName);
        const curSeq = curRef ? Number(curRef.seq) : 0;
        const curHash = curRef ? curRef.ref_hash : "0".repeat(64);
        const curChainSeq = curRef ? Number(curRef.accepted_chain_seq) : 0;

        if (Number(reqJson.expected_ref_seq ?? -1) !== curSeq || String(reqJson.expected_ref_hash ?? "") !== curHash) {
          throw fail(409, "ref_stale", { seq: curSeq, ref_hash: curHash });
        }
        if (home.chain.len < curChainSeq) {
          throw fail(409, "chain_regression");
        }

        // 解析可达对象的 obj_seq 集合并确认 100% 已处于 VERIFIED / ACTIVE / QUARANTINED
        const seqSet = new Set();
        const isSparse = Boolean(reqJson.is_sparse);
        if (isSparse) {
          const baseRefName = String(reqJson.base_ref_name ?? refName);
          const baseSeq = Number(reqJson.base_ref_seq ?? curSeq);
          if (baseSeq > 0) {
            if (curRef && baseRefName === refName && baseSeq === curSeq) {
              for (const s of decodeSeqSet(curRef.reach_seqs)) seqSet.add(s);
            } else {
              const baseRow = d
                .prepare("SELECT reach_seqs FROM ref_history_log WHERE proj_id = ? AND ref_name = ? AND seq = ?")
                .get(r.projId, baseRefName, baseSeq);
              if (!baseRow) throw fail(422, "missing_base_snapshot", { base_ref_seq: baseSeq });
              for (const s of decodeSeqSet(baseRow.reach_seqs)) seqSet.add(s);
            }
          }
        }

        const missingObjects = [];
        const storageUidsToActivate = new Set();
        for (const oid of declaredReachIds) {
          const row = d
            .prepare("SELECT obj_seq, storage_uid, state FROM logical_objects WHERE proj_id = ? AND object_id = ?")
            .get(r.projId, oid);
          if (!row || (row.state !== "VERIFIED" && row.state !== "ACTIVE" && row.state !== "QUARANTINED")) {
            missingObjects.push(oid);
          } else {
            seqSet.add(Number(row.obj_seq));
            storageUidsToActivate.add(row.storage_uid);
          }
        }
        if (missingObjects.length > 0) {
          throw fail(422, "missing_or_unverified_objects", { missing: missingObjects });
        }

        for (const s of seqSet) {
          d.prepare("UPDATE logical_objects SET state = 'ACTIVE', quarantined_at = NULL WHERE proj_id = ? AND obj_seq = ?").run(
            r.projId,
            s,
          );
        }
        for (const uid of storageUidsToActivate) {
          d.prepare("UPDATE physical_blobs SET state = 'ACTIVE', quarantined_at = NULL WHERE proj_id = ? AND storage_uid = ?").run(
            r.projId,
            uid,
          );
        }

        const newSeq = curSeq + 1;
        const encodedReach = encodeSeqSet(Array.from(seqSet));

        d.prepare(
          `INSERT INTO refs(proj_id, ref_name, seq, ref_hash, accepted_chain_seq, accepted_chain_head, commit_object_id, is_sparse, reach_seqs, signed_ref_b64, updated_by, updated_at)
           VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(proj_id, ref_name) DO UPDATE SET
             seq = excluded.seq,
             ref_hash = excluded.ref_hash,
             accepted_chain_seq = excluded.accepted_chain_seq,
             accepted_chain_head = excluded.accepted_chain_head,
             commit_object_id = excluded.commit_object_id,
             is_sparse = excluded.is_sparse,
             reach_seqs = excluded.reach_seqs,
             signed_ref_b64 = excluded.signed_ref_b64,
             updated_by = excluded.updated_by,
             updated_at = excluded.updated_at`,
        ).run(
          r.projId,
          refName,
          newSeq,
          newRefHash,
          home.chain.len,
          home.chain.head,
          commitOid,
          isSparse ? 1 : 0,
          encodedReach,
          signedRefB64,
          me.id,
          at,
        );

        d.prepare(
          `INSERT INTO ref_history_log(proj_id, ref_name, seq, ref_hash, accepted_chain_seq, accepted_chain_head, commit_object_id, reach_seqs, signed_ref_b64, published_at)
           VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        ).run(
          r.projId,
          refName,
          newSeq,
          newRefHash,
          home.chain.len,
          home.chain.head,
          commitOid,
          encodedReach,
          signedRefB64,
          at,
        );

        if (reqJson.lease_id) {
          d.prepare("DELETE FROM lease_pins WHERE lease_id = ? AND proj_id = ?").run(String(reqJson.lease_id), r.projId);
          d.prepare("UPDATE upload_leases SET closed = 1 WHERE lease_id = ? AND proj_id = ?").run(
            String(reqJson.lease_id),
            r.projId,
          );
        }

        receipt = {
          ok: true,
          proj_id: r.projId,
          ref_name: refName,
          seq: newSeq,
          ref_hash: newRefHash,
          accepted_home_chain_seq: home.chain.len,
          accepted_home_chain_head: home.chain.head,
        };
        d.prepare(
          "INSERT INTO idempotency_receipts(proj_id, idempotency_key, req_sha256, response_json, created_at) VALUES(?, ?, ?, ?, ?)",
        ).run(
          r.projId,
          idemKey,
          idemDigest,
          JSON.stringify(receipt),
          at,
        );
        d.exec("COMMIT");
      } catch (e) {
        d.exec("ROLLBACK");
        throw e;
      }

      return send(res, 200, receipt);
    }

    if (r.op === "v2.refs.get") {
      const row = d.prepare("SELECT * FROM refs WHERE proj_id = ? AND ref_name = ?").get(r.projId, r.refName);
      if (!row) throw fail(404, "not_found");
      return send(res, 200, {
        proj_id: r.projId,
        ref_name: row.ref_name,
        seq: Number(row.seq),
        ref_hash: row.ref_hash,
        accepted_home_chain_seq: Number(row.accepted_chain_seq),
        accepted_home_chain_head: row.accepted_chain_head,
        commit_object_id: row.commit_object_id,
        is_sparse: Boolean(row.is_sparse),
        signed_ref_b64: row.signed_ref_b64,
        updated_by: row.updated_by,
        updated_at: Number(row.updated_at),
      });
    }

    if (r.op === "v2.refs.log") {
      const rows = d
        .prepare(
          `SELECT seq, ref_hash, accepted_chain_seq, accepted_chain_head, commit_object_id, signed_ref_b64, published_at
           FROM ref_history_log
           WHERE proj_id = ? AND ref_name = ? AND seq >= ?
           ORDER BY seq ASC
           LIMIT 1000`,
        )
        .all(r.projId, r.refName, r.fromSeq);
      return send(res, 200, {
        proj_id: r.projId,
        ref_name: r.refName,
        items: rows.map((x) => ({
          seq: Number(x.seq),
          ref_hash: x.ref_hash,
          accepted_home_chain_seq: Number(x.accepted_chain_seq),
          accepted_home_chain_head: x.accepted_chain_head,
          commit_object_id: x.commit_object_id,
          signed_ref_b64: x.signed_ref_b64,
          published_at: Number(x.published_at),
        })),
      });
    }

    if (r.op === "v2.gc.run") {
      if (!isController(me.role) && me.role !== "desk") throw fail(403, "forbidden");
      const out = await runGc(r.projId, home);
      return send(res, 200, out);
    }

    throw fail(404, "not_found");
  }

  /**
   * 执行单个项目的保守两阶段回收（F12.4 / D10 / S09 / S12）：
   * 1. `gc_frozen == 1` 时拒绝任何清理；
   * 2. 存活闭包 = `refs/main` ∪ 仍在册活跃设备的 `refs/live/*` ∪ 保留期内的 `ref_history_log` ∪ 未过期 `lease_pins`；
   * 3. 不在存活闭包的 `ACTIVE` 对象及过期弃传的 `UPLOADING` 对象先移入 `QUARANTINED`；
   * 4. 仅当 `physicalGcEnabled === true` 且隔离期满 `quarantineGraceMs` 时，才将逻辑对象升至 `DELETE_CLAIMED`，
   *    且仅当物理 `Pack` 内部 0 存活逻辑对象时才认领删除物理文件并退还 `mediaBytes` 配额。
   */
  async function runGc(projId, home) {
    if (isGcFrozen()) {
      return { ok: true, skipped: "gc_frozen", quarantined: 0, physically_deleted: 0, freed_media_bytes: 0 };
    }
    const d = ensureDb();
    const at = now();
    const historyCutoff = at - historyRetentionMs;

    const toPhysicalDelete = [];
    let quarantinedCount = 0;

    d.exec("BEGIN IMMEDIATE");
    try {
      // 清理过期关闭租约
      const expiredLeases = d
        .prepare("SELECT lease_id FROM upload_leases WHERE proj_id = ? AND (closed = 1 OR expires_at < ?)")
        .all(projId, at);
      for (const l of expiredLeases) {
        d.prepare("DELETE FROM lease_pins WHERE lease_id = ? AND proj_id = ?").run(l.lease_id, projId);
        d.prepare("UPDATE upload_leases SET closed = 1 WHERE lease_id = ?").run(l.lease_id);
      }

      const liveSeqs = new Set();

      // 1. 当前指针（main + 仍未撤销成员的 live/*）
      const refRows = d.prepare("SELECT ref_name, reach_seqs FROM refs WHERE proj_id = ?").all(projId);
      for (const r of refRows) {
        if (r.ref_name === "main") {
          for (const s of decodeSeqSet(r.reach_seqs)) liveSeqs.add(s);
        } else if (r.ref_name.startsWith("live/")) {
          const dev = r.ref_name.slice(5);
          if (memberOf(home.chain, dev)) {
            for (const s of decodeSeqSet(r.reach_seqs)) liveSeqs.add(s);
          }
        }
      }

      // 2. 30 天保留窗口内的历史快照
      const histRows = d
        .prepare("SELECT reach_seqs FROM ref_history_log WHERE proj_id = ? AND published_at >= ?")
        .all(projId, historyCutoff);
      for (const h of histRows) {
        for (const s of decodeSeqSet(h.reach_seqs)) liveSeqs.add(s);
      }

      // 3. 活跃上传租约钉住集
      const pinned = d.prepare("SELECT obj_seq FROM lease_pins WHERE proj_id = ?").all(projId);
      for (const p of pinned) liveSeqs.add(Number(p.obj_seq));

      // 将不在存活集的对象转入 QUARANTINED
      const candidates = d
        .prepare("SELECT obj_seq, state FROM logical_objects WHERE proj_id = ? AND state IN ('UPLOADING', 'VERIFIED', 'ACTIVE')")
        .all(projId);
      for (const c of candidates) {
        if (!liveSeqs.has(Number(c.obj_seq))) {
          d.prepare("UPDATE logical_objects SET state = 'QUARANTINED', quarantined_at = ? WHERE proj_id = ? AND obj_seq = ?").run(
            at,
            projId,
            c.obj_seq,
          );
          quarantinedCount += 1;
        }
      }

      // 物理 Pack / Blob 若其名下全部逻辑对象均处于 QUARANTINED，则物理记录也标为 QUARANTINED
      const activePhys = d
        .prepare("SELECT storage_uid FROM physical_blobs WHERE proj_id = ? AND state IN ('UPLOADING', 'VERIFIED', 'ACTIVE')")
        .all(projId);
      for (const p of activePhys) {
        const stillLive = d
          .prepare(
            "SELECT 1 FROM logical_objects WHERE proj_id = ? AND storage_uid = ? AND state IN ('UPLOADING', 'VERIFIED', 'ACTIVE') LIMIT 1",
          )
          .get(projId, p.storage_uid);
        if (!stillLive) {
          d.prepare("UPDATE physical_blobs SET state = 'QUARANTINED', quarantined_at = ? WHERE proj_id = ? AND storage_uid = ?").run(
            at,
            projId,
            p.storage_uid,
          );
        }
      }

      // 阶段二：仅当显式开启 physicalGcEnabled 且满隔离宽限期时，才进入不可逆 DELETE_CLAIMED！
      if (physicalGcEnabled) {
        const quarantineCutoff = at - quarantineGraceMs;
        d.prepare(
          "UPDATE logical_objects SET state = 'DELETE_CLAIMED' WHERE proj_id = ? AND state = 'QUARANTINED' AND quarantined_at <= ?",
        ).run(projId, quarantineCutoff);

        const claimablePhys = d
          .prepare("SELECT storage_uid, quota_charged FROM physical_blobs WHERE proj_id = ? AND state = 'QUARANTINED' AND quarantined_at <= ?")
          .all(projId, quarantineCutoff);
        for (const cp of claimablePhys) {
          // 再次严验该物理 Pack 内 0 个逻辑对象处于 UPLOADING / VERIFIED / ACTIVE / QUARANTINED！
          const blocking = d
            .prepare(
              "SELECT 1 FROM logical_objects WHERE proj_id = ? AND storage_uid = ? AND state IN ('UPLOADING', 'VERIFIED', 'ACTIVE', 'QUARANTINED') LIMIT 1",
            )
            .get(projId, cp.storage_uid);
          if (!blocking) {
            d.prepare("UPDATE physical_blobs SET state = 'DELETE_CLAIMED' WHERE proj_id = ? AND storage_uid = ?").run(
              projId,
              cp.storage_uid,
            );
            toPhysicalDelete.push({ storageUid: cp.storage_uid, quotaCharged: Number(cp.quota_charged) });
          }
        }
      }

      d.exec("COMMIT");
    } catch (e) {
      d.exec("ROLLBACK");
      throw e;
    }

    let physicallyDeleted = 0;
    let freedMediaBytes = 0;
    for (const item of toPhysicalDelete) {
      await blobBackend.deletePhysical(projId, item.storageUid);
      d.exec("BEGIN IMMEDIATE");
      try {
        d.prepare("UPDATE physical_blobs SET state = 'DELETED', quota_charged = 0 WHERE proj_id = ? AND storage_uid = ?").run(
          projId,
          item.storageUid,
        );
        d.prepare("UPDATE logical_objects SET state = 'DELETED' WHERE proj_id = ? AND storage_uid = ? AND state = 'DELETE_CLAIMED'").run(
          projId,
          item.storageUid,
        );
        if (item.quotaCharged > 0) {
          releaseMedia(home, item.quotaCharged);
          freedMediaBytes += item.quotaCharged;
        }
        physicallyDeleted += 1;
        d.exec("COMMIT");
      } catch (e) {
        d.exec("ROLLBACK");
        throw e;
      }
    }

    return {
      ok: true,
      physical_gc_enabled: physicalGcEnabled,
      quarantined: quarantinedCount,
      physically_deleted: physicallyDeleted,
      freed_media_bytes: freedMediaBytes,
    };
  }

  /** S09：导出与恢复项目元数据 SQLite 备份；恢复后强制锁定 `gc_frozen = true` 直至完成物理桶一致性核验。 */
  async function exportMetadataBackup(destFile) {
    const d = ensureDb();
    d.exec("PRAGMA wal_checkpoint(TRUNCATE);");
    await copyFile(dbPath, destFile);
  }

  async function restoreMetadataBackup(srcFile) {
    if (db) {
      db.close();
      db = null;
    }
    await copyFile(srcFile, dbPath);
    for (const suffix of ["-wal", "-shm"]) {
      await unlink(`${dbPath}${suffix}`).catch(() => {});
    }
    setGcFrozen(true);
  }

  async function reconcileAndUnfreezeGc() {
    const d = ensureDb();
    const rows = d
      .prepare("SELECT proj_id, storage_uid, enc_size, cipher_sha256 FROM physical_blobs WHERE state IN ('VERIFIED', 'ACTIVE', 'QUARANTINED')")
      .all();
    const missing = [];
    for (const row of rows) {
      const proj = getProjectRow(row.proj_id);
      if (proj?.storage_mode === "byos") continue;
      const check = await blobBackend.verifyPhysical(row.proj_id, row.storage_uid, Number(row.enc_size), row.cipher_sha256);
      if (!check.ok) missing.push({ proj_id: row.proj_id, storage_uid: row.storage_uid, reason: check.reason });
    }
    if (missing.length === 0) {
      setGcFrozen(false);
    }
    return { ok: missing.length === 0, gc_frozen: isGcFrozen(), missing };
  }

  function close() {
    if (db) {
      db.close();
      db = null;
    }
  }

  return {
    handleAuthenticated,
    getProjectOwnerHomeId: (projId) => getProjectRow(projId)?.owner_home_id ?? null,
    isGcFrozen,
    setGcFrozen,
    exportMetadataBackup,
    restoreMetadataBackup,
    reconcileAndUnfreezeGc,
    close,
  };
}
