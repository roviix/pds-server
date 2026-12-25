// Roviix 个人加密账本 v1 服务端引擎（Node 22 原生 node:sqlite WAL，零外部依赖，零明文仲裁）。
//
// 严格对齐 spec/ledger/README.md · spec/ledger/ledger.schema.json · spec/fixtures/ledger/v1.json：
// 1. 零明文 CAS 与防分叉游标链：仅核验外层路由头、RVXL 帧魔数、Ed25519 verifyStrict 签名、成员链前缀、读钥轮换代次与跨流 guards，
//    服务端单库单写者串行分配 cursor = 1, 2, ... 并确定性生成 roviix-ledger-cursor-v1 累计哈希链 (prev_cursor_hash, cursor_hash)；
// 2. 角色与检查点安全边界：companion / agent / recovery 一律 403 forbidden；0000 禁设检查点；0000 与 0001 操作、0001 与 0002 检查点
//    均强制要求本人控制端（phone / mac，零控制端引导期除外），彻底阻断普通电脑借检查点遗漏撤销记录维持旧权限；
// 3. 撤销换钥硬门禁：一旦具备读权成员被撤销，active_read_key_seq 必须严格大于最近一次此类撤销序号，且读钥公钥字节不得复用历史旧钥；
// 4. POST /ops:batch 单事务前缀提交：按序处理 1..64 条操作，遇首条 409 条件冲突时保留已落账前缀 receipts 并返回 stopped_at 与冲突流头；
// 5. 分层冷启动与十万流归档分页：POST /streams:batch-read（带响应字节预算与 truncated 续拉）+ GET /changes + GET /streams 字典序分页。

import { createHash } from "node:crypto";
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { b64url, unb64url, verifyStrict } from "./ed25519.mjs";
import { bootstrapping, recordHash } from "./members.mjs";

export const STREAM_CONFIG = "00000000000000000000000000000000";
export const STREAM_ROSTER = "00000000000000000000000000000001";
export const STREAM_KNOWLEDGE = "00000000000000000000000000000002";
export const STREAM_PROJECTS = "00000000000000000000000000000003";
export const STREAM_CATALOG = "00000000000000000000000000000004";
export const ZERO_HASH = "0000000000000000000000000000000000000000000000000000000000000000";

const RESERVED_PREFIX = "000000000000000000000000000000";
const ID32 = /^[0-9a-f]{32}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const UINT_STR = /^(?:0|[1-9][0-9]{0,15})$/;

const MAX_GUARDS = 64;
const MAX_PLAIN_BYTES = 4 * 1024 * 1024;
const MAX_SEALED_BYTES = 5 * 1024 * 1024;
const MAX_BATCH_OPS = 64;
const MAX_BATCH_STREAMS = 64;
const MAX_PAGE_ITEMS = 1000;
const BATCH_READ_BUDGET_BYTES = 8 * 1024 * 1024;

const OP_TAG = Buffer.from("roviix-ledger-op-v1", "utf8");
const CP_TAG = Buffer.from("roviix-ledger-cp-v1", "utf8");
const CURSOR_TAG = Buffer.from("roviix-ledger-cursor-v1", "utf8");

const sha256Buf = (buf) => createHash("sha256").update(buf).digest();
const sha256Hex = (buf) => createHash("sha256").update(buf).digest("hex");

function u32be(n) {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n >>> 0, 0);
  return b;
}

function u64be(n) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(BigInt(n), 0);
  return b;
}

function parseUintParam(raw) {
  if (typeof raw !== "string" || !UINT_STR.test(raw)) return undefined;
  const n = Number(raw);
  return Number.isSafeInteger(n) && n >= 0 ? n : undefined;
}

function parsePosParam(raw) {
  const n = parseUintParam(raw);
  return n !== undefined && n >= 1 ? n : undefined;
}

/** 扫描原始 JSON 文本，拒绝任何同一对象层级的重复键（RFC 8259 / Spec §3）。 */
export function hasDuplicateJsonKeys(text) {
  let i = 0;
  const n = text.length;
  const skipWs = () => {
    while (i < n) {
      const c = text.charCodeAt(i);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) i++;
      else break;
    }
  };
  const readString = () => {
    if (text[i] !== '"') return null;
    const start = i;
    i++;
    while (i < n) {
      const ch = text[i];
      if (ch === "\\") {
        i += 2;
        continue;
      }
      if (ch === '"') {
        i++;
        try {
          return JSON.parse(text.slice(start, i));
        } catch {
          return null;
        }
      }
      i++;
    }
    return null;
  };
  const scanValue = () => {
    skipWs();
    if (i >= n) return false;
    const ch = text[i];
    if (ch === "{") {
      i++;
      skipWs();
      if (i < n && text[i] === "}") {
        i++;
        return false;
      }
      const seen = new Set();
      while (i < n) {
        skipWs();
        const key = readString();
        if (key === null) return false;
        if (seen.has(key)) return true;
        seen.add(key);
        skipWs();
        if (text[i] !== ":") return false;
        i++;
        if (scanValue()) return true;
        skipWs();
        if (text[i] === ",") {
          i++;
          continue;
        }
        if (text[i] === "}") {
          i++;
          return false;
        }
        return false;
      }
      return false;
    }
    if (ch === "[") {
      i++;
      skipWs();
      if (i < n && text[i] === "]") {
        i++;
        return false;
      }
      while (i < n) {
        if (scanValue()) return true;
        skipWs();
        if (text[i] === ",") {
          i++;
          continue;
        }
        if (text[i] === "]") {
          i++;
          return false;
        }
        return false;
      }
      return false;
    }
    if (ch === '"') return readString() === null ? false : false;
    while (i < n && !",}] \t\r\n".includes(text[i])) i++;
    return false;
  };
  return scanValue();
}

function hasExactKeys(obj, required, optional = []) {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return false;
  const allowed = new Set([...required, ...optional]);
  for (const k of Object.keys(obj)) {
    if (!allowed.has(k)) return false;
  }
  for (const k of required) {
    if (!Object.hasOwn(obj, k)) return false;
  }
  return true;
}

function validSafePos(n) {
  return typeof n === "number" && Number.isSafeInteger(n) && n >= 1;
}

function validSafeUint(n) {
  return typeof n === "number" && Number.isSafeInteger(n) && n >= 0;
}

function validVersion(v, allowZero) {
  if (!hasExactKeys(v, ["seq", "hash"])) return false;
  if (!validSafeUint(v.seq) || typeof v.hash !== "string" || !HEX64.test(v.hash)) return false;
  if (v.seq === 0) return allowZero && v.hash === ZERO_HASH;
  return v.hash !== ZERO_HASH;
}

export function isAllowedOpStream(streamId) {
  if (typeof streamId !== "string" || !ID32.test(streamId)) return false;
  if (!streamId.startsWith(RESERVED_PREFIX)) return true;
  return (
    streamId === STREAM_CONFIG ||
    streamId === STREAM_ROSTER ||
    streamId === STREAM_KNOWLEDGE ||
    streamId === STREAM_PROJECTS
  );
}

export function isAllowedCheckpointStream(streamId) {
  return streamId === STREAM_CATALOG || (isAllowedOpStream(streamId) && streamId !== STREAM_CONFIG);
}

export function validateGuards(targetStream, guards) {
  if (!Array.isArray(guards) || guards.length > MAX_GUARDS) return "too_many_guards";
  let prev = "";
  for (const g of guards) {
    if (!hasExactKeys(g, ["stream_id", "seq", "hash"])) return "bad_guard_shape";
    if (typeof g.stream_id !== "string" || !ID32.test(g.stream_id)) return "bad_guard_stream";
    if (g.stream_id === targetStream) return "self_guard";
    if (
      g.stream_id === STREAM_CATALOG ||
      (g.stream_id.startsWith(RESERVED_PREFIX) && !isAllowedOpStream(g.stream_id))
    ) {
      return "reserved_guard_stream";
    }
    if (!validVersion({ seq: g.seq, hash: g.hash }, true)) return "bad_guard_version";
    if (prev !== "" && g.stream_id <= prev) return "guards_not_strictly_ascending";
    prev = g.stream_id;
  }
  return null;
}

export function computeCursorHash(homeId, cursor, streamId, seq, recordHashHex, prevCursorHashHex) {
  const step = Buffer.concat([
    CURSOR_TAG,
    Buffer.from(homeId, "hex"),
    u64be(cursor),
    Buffer.from(streamId, "hex"),
    u64be(seq),
    Buffer.from(recordHashHex, "hex"),
    Buffer.from(prevCursorHashHex, "hex"),
  ]);
  return sha256Hex(step);
}

function validateRvxlOuterEnvelope(sealedStr, maxSealedBytes) {
  if (typeof sealedStr !== "string" || sealedStr.length < 110) return null;
  const raw = unb64url(sealedStr);
  if (!raw || b64url(raw) !== sealedStr) return null;
  if (raw.length < 83 || raw.length > maxSealedBytes) return null;
  // "RVXL\x01"
  if (raw[0] !== 0x52 || raw[1] !== 0x56 || raw[2] !== 0x58 || raw[3] !== 0x4c || raw[4] !== 0x01) return null;
  const codec = raw[5];
  if (codec !== 0x00 && codec !== 0x02) return null;
  const plainLen = raw.readUInt32BE(6);
  if (plainLen < 1 || plainLen > MAX_PLAIN_BYTES) return null;
  const cipherPayloadLen = raw.length - 66 - 16;
  if (cipherPayloadLen < 1) return null;
  if (codec === 0x00 && cipherPayloadLen !== plainLen) return null;
  if (codec === 0x02 && cipherPayloadLen >= plainLen) return null;
  return raw;
}

export function encodeOpHeader(s) {
  if (
    !hasExactKeys(
      s,
      [
        "v",
        "home_id",
        "author",
        "op_id",
        "stream_id",
        "generation",
        "chain_seq",
        "chain_head",
        "read_key_seq",
        "base",
        "guards",
        "sealed",
        "sig",
      ],
      ["min_compat_generation"],
    )
  ) {
    return { err: "bad_submission_shape" };
  }
  if (s.v !== 1) return { err: "bad_version" };
  if (typeof s.home_id !== "string" || !ID32.test(s.home_id)) return { err: "bad_home_id" };
  if (typeof s.author !== "string" || !ID32.test(s.author)) return { err: "bad_author" };
  if (typeof s.op_id !== "string" || !ID32.test(s.op_id)) return { err: "bad_op_id" };
  if (!isAllowedOpStream(s.stream_id)) return { err: "bad_stream_id" };
  if (!validSafePos(s.generation)) return { err: "bad_generation" };
  if (!validSafePos(s.chain_seq)) return { err: "bad_chain_seq" };
  if (typeof s.chain_head !== "string" || !HEX64.test(s.chain_head) || s.chain_head === ZERO_HASH) {
    return { err: "bad_chain_head" };
  }
  if (!validSafePos(s.read_key_seq)) return { err: "bad_read_key_seq" };
  if (!validVersion(s.base, true)) return { err: "bad_base" };
  const guardErr = validateGuards(s.stream_id, s.guards);
  if (guardErr) return { err: guardErr };

  let minCompat = 0;
  if (s.stream_id === STREAM_CONFIG) {
    if (!Object.hasOwn(s, "min_compat_generation") || !validSafePos(s.min_compat_generation)) {
      return { err: "missing_min_compat_generation" };
    }
    if (s.min_compat_generation > s.generation || s.generation !== s.base.seq + 1) {
      return { err: "bad_config_generation" };
    }
    minCompat = s.min_compat_generation;
  } else if (Object.hasOwn(s, "min_compat_generation")) {
    return { err: "unexpected_min_compat_generation" };
  }

  const ver = (v) => Buffer.concat([u64be(v.seq), Buffer.from(v.hash, "hex")]);
  const parts = [
    OP_TAG,
    Buffer.from(s.home_id, "hex"),
    Buffer.from(s.author, "hex"),
    Buffer.from(s.op_id, "hex"),
    Buffer.from(s.stream_id, "hex"),
    u64be(s.generation),
    u64be(minCompat),
    u64be(s.chain_seq),
    Buffer.from(s.chain_head, "hex"),
    u64be(s.read_key_seq),
    ver(s.base),
    u32be(s.guards.length),
  ];
  for (const g of s.guards) {
    parts.push(Buffer.from(g.stream_id, "hex"), ver(g));
  }
  return { header: Buffer.concat(parts) };
}

export function encodeCheckpointHeader(cp) {
  if (
    !hasExactKeys(cp, [
      "v",
      "home_id",
      "author",
      "stream_id",
      "generation",
      "chain_seq",
      "chain_head",
      "read_key_seq",
      "at",
      "fold_version",
      "sealed",
      "sig",
    ])
  ) {
    return { err: "bad_checkpoint_shape" };
  }
  if (cp.v !== 1) return { err: "bad_version" };
  if (typeof cp.home_id !== "string" || !ID32.test(cp.home_id)) return { err: "bad_home_id" };
  if (typeof cp.author !== "string" || !ID32.test(cp.author)) return { err: "bad_author" };
  if (!isAllowedCheckpointStream(cp.stream_id)) return { err: "checkpoint_forbidden_on_stream" };
  if (!validSafePos(cp.generation)) return { err: "bad_generation" };
  if (!validSafePos(cp.chain_seq)) return { err: "bad_chain_seq" };
  if (typeof cp.chain_head !== "string" || !HEX64.test(cp.chain_head) || cp.chain_head === ZERO_HASH) {
    return { err: "bad_chain_head" };
  }
  if (!validSafePos(cp.read_key_seq)) return { err: "bad_read_key_seq" };
  if (!validVersion(cp.at, false)) return { err: "bad_checkpoint_at" };
  if (!validSafePos(cp.fold_version)) return { err: "bad_fold_version" };

  const ver = (v) => Buffer.concat([u64be(v.seq), Buffer.from(v.hash, "hex")]);
  return {
    header: Buffer.concat([
      CP_TAG,
      Buffer.from(cp.home_id, "hex"),
      Buffer.from(cp.author, "hex"),
      Buffer.from(cp.stream_id, "hex"),
      u64be(cp.generation),
      u64be(cp.chain_seq),
      Buffer.from(cp.chain_head, "hex"),
      u64be(cp.read_key_seq),
      ver(cp.at),
      u64be(cp.fold_version),
    ]),
  };
}

/** 解析 `/v2/homes/{home_id}/ledger/...` 路由（路径与查询均纳入 PDS 请求签名）。 */
export function routeLedgerV1(method, url, fail, bad) {
  const qi = url.indexOf("?");
  const pathname = qi < 0 ? url : url.slice(0, qi);
  const rawQuery = qi < 0 ? "" : url.slice(qi + 1);
  const segs = pathname.split("/").slice(1);
  // ["v2", "homes", homeId, "ledger", ...]
  if (segs.length < 5 || segs[0] !== "v2" || segs[1] !== "homes" || segs[3] !== "ledger") {
    throw fail(404, "not_found");
  }
  const home = segs[2];
  if (!ID32.test(home)) throw bad("家的 id 不是 32 位小写十六进制");

  const parseStrictQuery = (spec) => {
    const out = {};
    if (rawQuery !== "") {
      for (const part of rawQuery.split("&")) {
        const eq = part.indexOf("=");
        const k = eq < 0 ? part : part.slice(0, eq);
        if (eq <= 0 || !Object.hasOwn(spec, k)) throw bad(`不认识的查询参数 ${k || part}`);
        if (Object.hasOwn(out, k)) throw bad(`查询参数 ${k} 重复`);
        const rawVal = part.slice(eq + 1);
        const kind = spec[k];
        let parsed;
        if (kind === "uint") parsed = parseUintParam(rawVal);
        else if (kind === "pos") parsed = parsePosParam(rawVal);
        else if (kind === "limit") {
          const n = parsePosParam(rawVal);
          parsed = n !== undefined && n <= MAX_PAGE_ITEMS ? n : undefined;
        } else if (kind === "id") {
          parsed = ID32.test(rawVal) ? rawVal : undefined;
        }
        if (parsed === undefined) throw bad(`查询参数 ${k} 的值不合法`);
        out[k] = parsed;
      }
    }
    return out;
  };

  const tail = segs.slice(4);
  if (tail.length === 1 && tail[0] === "capabilities") {
    if (method !== "GET") throw fail(405, "bad_request", { why: "capabilities 仅支持 GET" });
    parseStrictQuery({});
    return { op: "ledger.capabilities", home };
  }
  if (tail.length === 1 && tail[0] === "ops") {
    if (method !== "POST") throw fail(405, "bad_request", { why: "ops 仅支持 POST" });
    parseStrictQuery({});
    return { op: "ledger.ops.submit", home };
  }
  if (tail.length === 1 && tail[0] === "ops:batch") {
    if (method !== "POST") throw fail(405, "bad_request", { why: "ops:batch 仅支持 POST" });
    parseStrictQuery({});
    return { op: "ledger.ops.batch", home };
  }
  if (tail.length === 2 && tail[0] === "receipts") {
    if (method !== "GET") throw fail(405, "bad_request", { why: "receipts 仅支持 GET" });
    if (!ID32.test(tail[1])) throw bad("op_id 不是 32 位小写十六进制");
    parseStrictQuery({});
    return { op: "ledger.receipts.get", home, opId: tail[1] };
  }
  if (tail.length === 1 && tail[0] === "changes") {
    if (method !== "GET") throw fail(405, "bad_request", { why: "changes 仅支持 GET" });
    const q = parseStrictQuery({ after: "uint", through: "uint", limit: "limit" });
    return { op: "ledger.changes.list", home, after: q.after ?? 0, through: q.through, limit: q.limit ?? MAX_PAGE_ITEMS };
  }
  if (tail.length === 1 && tail[0] === "streams:batch-read") {
    if (method !== "POST") throw fail(405, "bad_request", { why: "streams:batch-read 仅支持 POST" });
    parseStrictQuery({});
    return { op: "ledger.streams.batch_read", home };
  }
  if (tail.length === 1 && tail[0] === "streams") {
    if (method !== "GET") throw fail(405, "bad_request", { why: "streams 仅支持 GET" });
    const q = parseStrictQuery({ through: "uint", after_id: "id", limit: "limit" });
    return {
      op: "ledger.streams.list",
      home,
      through: q.through,
      afterId: q.after_id ?? "",
      limit: q.limit ?? MAX_PAGE_ITEMS,
    };
  }
  if (tail.length === 3 && tail[0] === "streams" && tail[2] === "ops") {
    if (method !== "GET") throw fail(405, "bad_request", { why: "streams/{id}/ops 仅支持 GET" });
    if (!ID32.test(tail[1])) throw bad("stream_id 不是 32 位小写十六进制");
    const q = parseStrictQuery({ after_seq: "uint", through: "uint", limit: "limit" });
    return {
      op: "ledger.stream.ops",
      home,
      streamId: tail[1],
      afterSeq: q.after_seq ?? 0,
      through: q.through,
      limit: q.limit ?? MAX_PAGE_ITEMS,
    };
  }
  if (tail.length === 4 && tail[0] === "streams" && tail[2] === "checkpoints") {
    if (!ID32.test(tail[1])) throw bad("stream_id 不是 32 位小写十六进制");
    if (tail[3] === "latest") {
      if (method !== "GET") throw fail(405, "bad_request", { why: "checkpoints/latest 仅支持 GET" });
      parseStrictQuery({});
      return { op: "ledger.checkpoint.latest", home, streamId: tail[1] };
    }
    const seq = parsePosParam(tail[3]);
    if (seq === undefined) throw bad("checkpoint seq 必须是正整数");
    if (method !== "PUT") throw fail(405, "bad_request", { why: "checkpoints/{seq} 仅支持 PUT" });
    parseStrictQuery({});
    return { op: "ledger.checkpoint.put", home, streamId: tail[1], seq };
  }
  throw fail(404, "not_found");
}

export function createLedgerV1({
  dir,
  objectMax = 16 * 1024 * 1024,
  isController,
  memberOf,
  withHomeLock,
  reserve,
  release,
  fail,
  bad,
  send,
  now = Date.now,
}) {
  mkdirSync(dir, { recursive: true });
  const dbPath = join(dir, "ledger_v1.sqlite");
  let db = null;

  function ensureDb() {
    if (db) return db;
    db = new DatabaseSync(dbPath);
    db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = NORMAL;
      PRAGMA foreign_keys = ON;
      PRAGMA busy_timeout = 5000;

      CREATE TABLE IF NOT EXISTS ledger_homes (
        home_id TEXT PRIMARY KEY,
        current_generation INTEGER NOT NULL DEFAULT 0,
        min_compat_generation INTEGER NOT NULL DEFAULT 0,
        latest_cursor INTEGER NOT NULL DEFAULT 0,
        latest_cursor_hash TEXT NOT NULL DEFAULT '${ZERO_HASH}',
        min_retained_cursor INTEGER NOT NULL DEFAULT 1,
        bytes_used INTEGER NOT NULL DEFAULT 0,
        objects_used INTEGER NOT NULL DEFAULT 0
      );

      CREATE TABLE IF NOT EXISTS ledger_streams (
        home_id TEXT NOT NULL,
        stream_id TEXT NOT NULL,
        head_seq INTEGER NOT NULL,
        head_hash TEXT NOT NULL,
        head_op_id TEXT NOT NULL,
        head_cursor INTEGER NOT NULL,
        head_prev_cursor_hash TEXT NOT NULL,
        head_cursor_hash TEXT NOT NULL,
        updated_at_ms INTEGER NOT NULL,
        PRIMARY KEY (home_id, stream_id)
      );

      CREATE TABLE IF NOT EXISTS ledger_ops (
        home_id TEXT NOT NULL,
        cursor INTEGER NOT NULL,
        stream_id TEXT NOT NULL,
        seq INTEGER NOT NULL,
        op_id TEXT NOT NULL,
        record_hash TEXT NOT NULL,
        prev_cursor_hash TEXT NOT NULL,
        cursor_hash TEXT NOT NULL,
        submission_json TEXT NOT NULL,
        byte_size INTEGER NOT NULL,
        created_at_ms INTEGER NOT NULL,
        PRIMARY KEY (home_id, cursor),
        UNIQUE (home_id, op_id),
        UNIQUE (home_id, stream_id, seq)
      );

      CREATE INDEX IF NOT EXISTS idx_ledger_ops_stream_cursor
        ON ledger_ops (home_id, stream_id, cursor);

      CREATE TABLE IF NOT EXISTS ledger_checkpoints (
        home_id TEXT NOT NULL,
        stream_id TEXT NOT NULL,
        at_seq INTEGER NOT NULL,
        at_hash TEXT NOT NULL,
        read_key_seq INTEGER NOT NULL,
        cp_hash TEXT NOT NULL,
        checkpoint_json TEXT NOT NULL,
        byte_size INTEGER NOT NULL,
        created_at_ms INTEGER NOT NULL,
        PRIMARY KEY (home_id, stream_id, at_seq)
      );
    `);
    return db;
  }

  const maxSealedBytes = Math.min(objectMax, MAX_SEALED_BYTES);

  function getHomeUsage(homeId) {
    const d = ensureDb();
    const row = d.prepare("SELECT bytes_used, objects_used FROM ledger_homes WHERE home_id = ?").get(homeId);
    return row ? { bytes: Number(row.bytes_used), objects: Number(row.objects_used) } : { bytes: 0, objects: 0 };
  }

  /** 账本层只允许持有家庭读权的本人控制端（phone / mac）与受信任桌面（desk）访问；companion / agent / recovery 一律 403。 */
  function assertLedgerMember(home, deviceId) {
    const me = memberOf(home.chain, deviceId);
    if (!me) throw fail(403, "not_member");
    if (!isController(me.role) && me.role !== "desk") {
      throw fail(403, "forbidden", { role: me.role });
    }
    return me;
  }

  function chainRevokeAndReadKeyState(home) {
    let lastReaderRevokeSeq = 0;
    const readerRoles = new Set(["phone", "mac", "desk", "recovery"]);
    const roleByDevice = new Map();
    for (const rec of home.records) {
      if ((rec.op === "genesis" || rec.op === "admit") && rec.device) {
        roleByDevice.set(rec.device, rec.role || (rec.op === "genesis" ? "desk" : ""));
      } else if (rec.op === "revoke" && rec.device) {
        const r = roleByDevice.get(rec.device);
        if (r && readerRoles.has(r) && rec.seq > lastReaderRevokeSeq) {
          lastReaderRevokeSeq = rec.seq;
        }
      }
    }
    const retiredReadKeys = new Set();
    if (lastReaderRevokeSeq > 0) {
      for (const rec of home.records) {
        if (rec.op === "pds" && rec.seq <= lastReaderRevokeSeq && rec.x) {
          retiredReadKeys.add(rec.x);
        }
      }
    }
    const activePds = home.chain.pds && home.chain.pds.read_key ? home.chain.pds : null;
    return {
      lastReaderRevokeSeq,
      retiredReadKeys,
      activeReadKeySeq: activePds ? activePds.seq : 0,
      activeReadKeyPub: activePds ? activePds.read_key : "",
      boot: bootstrapping(home.chain),
    };
  }

  function chainHashAt(home, seq) {
    if (!Number.isSafeInteger(seq) || seq < 1 || seq > home.records.length) return null;
    const rec = home.records[seq - 1];
    if (!rec || rec.seq !== seq) return null;
    return recordHash(rec);
  }

  function parseJsonStrict(body) {
    const text = body.toString("utf8");
    if (!text.isWellFormed()) throw bad("JSON 不是合法 UTF-8");
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch {
      throw bad("请求正文不是合法 JSON");
    }
    if (hasDuplicateJsonKeys(text)) throw bad("JSON 含有重复字段");
    return parsed;
  }

  // 回执读取只需要这些列，不把整页 submission_json 从 SQLite 拷进 JS。
  const receiptColumns = "home_id, op_id, stream_id, seq, record_hash, cursor, prev_cursor_hash, cursor_hash";

  function receiptFromRow(row) {
    return {
      v: 1,
      home_id: row.home_id,
      op_id: row.op_id,
      stream_id: row.stream_id,
      seq: Number(row.seq),
      hash: row.record_hash,
      cursor: Number(row.cursor),
      prev_cursor_hash: row.prev_cursor_hash,
      cursor_hash: row.cursor_hash,
    };
  }

  function getHomeState(d, homeId) {
    const row = d.prepare("SELECT * FROM ledger_homes WHERE home_id = ?").get(homeId);
    if (row) {
      return {
        current_generation: Number(row.current_generation),
        min_compat_generation: Number(row.min_compat_generation),
        latest_cursor: Number(row.latest_cursor),
        latest_cursor_hash: row.latest_cursor_hash,
        min_retained_cursor: Number(row.min_retained_cursor),
      };
    }
    return {
      current_generation: 0,
      min_compat_generation: 0,
      latest_cursor: 0,
      latest_cursor_hash: ZERO_HASH,
      min_retained_cursor: 1,
    };
  }

  function getStreamHead(d, homeId, streamId) {
    const row = d
      .prepare("SELECT head_seq, head_hash FROM ledger_streams WHERE home_id = ? AND stream_id = ?")
      .get(homeId, streamId);
    return row ? { seq: Number(row.head_seq), hash: row.head_hash } : { seq: 0, hash: ZERO_HASH };
  }

  /** 预核验单条 Submission 的结构、RVXL 外层帧头与 Ed25519 严格签名，并计算 record_hash。 */
  function verifySubmissionEnvelope(home, callerMe, s) {
    const encoded = encodeOpHeader(s);
    if (encoded.err) throw bad(`操作头不合法：${encoded.err}`);
    if (s.home_id !== home.id) throw bad("home_id 与请求路径不一致");
    if (s.author !== callerMe.id) throw fail(403, "author_mismatch");

    const sealedBytes = validateRvxlOuterEnvelope(s.sealed, maxSealedBytes);
    if (!sealedBytes) throw bad("sealed 不是合法的 RVXL v1 加密帧");
    const sigBytes = unb64url(s.sig);
    if (!sigBytes || sigBytes.length !== 64 || b64url(sigBytes) !== s.sig) {
      throw fail(401, "bad_signature");
    }

    const msg = Buffer.concat([encoded.header, sha256Buf(sealedBytes)]);
    if (!verifyStrict(Buffer.from(callerMe.ed, "hex"), msg, sigBytes)) {
      throw fail(401, "bad_signature");
    }
    const recHash = sha256Hex(Buffer.concat([msg, sigBytes]));
    const canonicalJson = JSON.stringify(s);
    return {
      submission: s,
      recordHash: recHash,
      canonicalJson,
      byteSize: Buffer.byteLength(canonicalJson, "utf8"),
    };
  }

  /** 在 home 级互斥锁内按权威最新成员链与 SQLite 状态执行单笔提交；返回 `{ status: 200|201, receipt }` 或抛 HttpError。 */
  function applyVerifiedOpInLock(d, home, prepared) {
    const s = prepared.submission;
    const me = assertLedgerMember(home, s.author);
    const chainState = chainRevokeAndReadKeyState(home);
    const allowBootDesk = chainState.boot && me.role === "desk";

    if ((s.stream_id === STREAM_CONFIG || s.stream_id === STREAM_ROSTER) && !isController(me.role) && !allowBootDesk) {
      throw fail(403, "controller_required", { stream_id: s.stream_id });
    }

    // 1. 操作号幂等查重（在在册读权有效前提下）
    const existing = d.prepare(`SELECT ${receiptColumns} FROM ledger_ops WHERE home_id = ? AND op_id = ?`).get(home.id, s.op_id);
    if (existing) {
      if (existing.record_hash === prepared.recordHash) {
        return { status: 200, receipt: receiptFromRow(existing) };
      }
      throw fail(409, "id_reuse", { op_id: s.op_id });
    }

    // 2. 成员链前缀与读钥轮换硬门禁
    if (s.chain_seq < me.admitted_seq) {
      throw fail(409, "stale_authority", { why: "chain_before_admit", chain_len: home.chain.len, chain_head: home.chain.head });
    }
    if (chainHashAt(home, s.chain_seq) !== s.chain_head) {
      throw fail(409, "stale_authority", { chain_len: home.chain.len, chain_head: home.chain.head });
    }
    if (chainState.activeReadKeySeq <= 0) {
      throw fail(409, "stale_read_key", { why: "no_read_key" });
    }
    if (chainState.lastReaderRevokeSeq > 0) {
      if (chainState.activeReadKeySeq <= chainState.lastReaderRevokeSeq) {
        throw fail(409, "stale_read_key", {
          last_revoke_seq: chainState.lastReaderRevokeSeq,
          active_read_key_seq: chainState.activeReadKeySeq,
        });
      }
      if (chainState.retiredReadKeys.has(chainState.activeReadKeyPub)) {
        throw fail(409, "stale_read_key", { why: "reused_read_key_material" });
      }
    }
    if (s.read_key_seq !== chainState.activeReadKeySeq) {
      throw fail(409, "stale_read_key", { active_read_key_seq: chainState.activeReadKeySeq });
    }

    // 3. 代次校验
    const hs = getHomeState(d, home.id);
    if (s.stream_id === STREAM_CONFIG) {
      if (s.generation !== hs.current_generation + 1) {
        throw fail(409, "stale_generation", {
          current_generation: hs.current_generation,
          min_compat_generation: hs.min_compat_generation,
        });
      }
    } else if (
      hs.current_generation === 0 ||
      s.generation < hs.min_compat_generation ||
      s.generation > hs.current_generation
    ) {
      throw fail(409, "stale_generation", {
        current_generation: hs.current_generation,
        min_compat_generation: hs.min_compat_generation,
      });
    }

    // 4. 目标流与跨流 guards 原子 CAS
    const curHead = getStreamHead(d, home.id, s.stream_id);
    if (curHead.seq !== s.base.seq || curHead.hash !== s.base.hash) {
      throw fail(409, "stale_base", {
        stream_id: s.stream_id,
        stream_head: curHead,
      });
    }
    for (const g of s.guards) {
      const gh = getStreamHead(d, home.id, g.stream_id);
      if (gh.seq !== g.seq || gh.hash !== g.hash) {
        throw fail(409, "stale_base", {
          stream_id: s.stream_id,
          stream_head: curHead,
          conflict_guard_stream_id: g.stream_id,
          conflict_guard_head: gh,
        });
      }
    }

    // 5. 配额预占 + 累计游标哈希链 + SQLite 单事务落盘
    const nextSeq = curHead.seq + 1;
    const nextCursor = hs.latest_cursor + 1;
    const prevCursorHash = nextCursor === 1 ? ZERO_HASH : hs.latest_cursor_hash;
    const cursorHash = computeCursorHash(home.id, nextCursor, s.stream_id, nextSeq, prepared.recordHash, prevCursorHash);
    const nextGen = s.stream_id === STREAM_CONFIG ? s.generation : hs.current_generation;
    const nextMinCompat = s.stream_id === STREAM_CONFIG ? s.min_compat_generation : hs.min_compat_generation;
    const tsMs = now();

    reserve(home, prepared.byteSize, 1);
    d.exec("SAVEPOINT ledger_op_sp");
    try {
      d.prepare(
        `INSERT INTO ledger_homes (
          home_id, current_generation, min_compat_generation, latest_cursor, latest_cursor_hash, min_retained_cursor, bytes_used, objects_used
        ) VALUES (?, ?, ?, ?, ?, 1, ?, 1)
        ON CONFLICT(home_id) DO UPDATE SET
          current_generation = excluded.current_generation,
          min_compat_generation = excluded.min_compat_generation,
          latest_cursor = excluded.latest_cursor,
          latest_cursor_hash = excluded.latest_cursor_hash,
          bytes_used = ledger_homes.bytes_used + excluded.bytes_used,
          objects_used = ledger_homes.objects_used + 1`,
      ).run(home.id, nextGen, nextMinCompat, nextCursor, cursorHash, prepared.byteSize);

      d.prepare(
        `INSERT INTO ledger_ops (
          home_id, cursor, stream_id, seq, op_id, record_hash, prev_cursor_hash, cursor_hash, submission_json, byte_size, created_at_ms
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).run(
        home.id,
        nextCursor,
        s.stream_id,
        nextSeq,
        s.op_id,
        prepared.recordHash,
        prevCursorHash,
        cursorHash,
        prepared.canonicalJson,
        prepared.byteSize,
        tsMs,
      );

      d.prepare(
        `INSERT INTO ledger_streams (
          home_id, stream_id, head_seq, head_hash, head_op_id, head_cursor, head_prev_cursor_hash, head_cursor_hash, updated_at_ms
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(home_id, stream_id) DO UPDATE SET
          head_seq = excluded.head_seq,
          head_hash = excluded.head_hash,
          head_op_id = excluded.head_op_id,
          head_cursor = excluded.head_cursor,
          head_prev_cursor_hash = excluded.head_prev_cursor_hash,
          head_cursor_hash = excluded.head_cursor_hash,
          updated_at_ms = excluded.updated_at_ms`,
      ).run(home.id, s.stream_id, nextSeq, prepared.recordHash, s.op_id, nextCursor, prevCursorHash, cursorHash, tsMs);

      d.exec("RELEASE SAVEPOINT ledger_op_sp");
    } catch (e) {
      d.exec("ROLLBACK TO SAVEPOINT ledger_op_sp");
      d.exec("RELEASE SAVEPOINT ledger_op_sp");
      release(home, prepared.byteSize, 1);
      throw e;
    }

    return {
      status: 201,
      receipt: {
        v: 1,
        home_id: home.id,
        op_id: s.op_id,
        stream_id: s.stream_id,
        seq: nextSeq,
        hash: prepared.recordHash,
        cursor: nextCursor,
        prev_cursor_hash: prevCursorHash,
        cursor_hash: cursorHash,
      },
    };
  }

  async function handleAuthenticated(r, home, me, res, body) {
    assertLedgerMember(home, me.id);
    const d = ensureDb();

    if (r.op === "ledger.capabilities") {
      return send(res, 200, {
        v: 1,
        max_guards: MAX_GUARDS,
        max_sealed_bytes: maxSealedBytes,
        max_plain_bytes: MAX_PLAIN_BYTES,
        max_batch_ops: MAX_BATCH_OPS,
        max_batch_streams: MAX_BATCH_STREAMS,
        max_page_items: MAX_PAGE_ITEMS,
      });
    }

    if (r.op === "ledger.ops.submit") {
      const payload = parseJsonStrict(body);
      const prepared = verifySubmissionEnvelope(home, me, payload);
      const outcome = await withHomeLock(home.id, async () => applyVerifiedOpInLock(d, home, prepared));
      return send(res, outcome.status, outcome.receipt);
    }

    if (r.op === "ledger.ops.batch") {
      const payload = parseJsonStrict(body);
      if (!hasExactKeys(payload, ["ops"]) || !Array.isArray(payload.ops)) {
        throw bad("ops:batch 必须仅含 ops 数组");
      }
      if (payload.ops.length < 1 || payload.ops.length > MAX_BATCH_OPS) {
        throw bad(`ops:batch 条数必须在 1..${MAX_BATCH_OPS} 之间`);
      }
      const preparedList = payload.ops.map((item) => verifySubmissionEnvelope(home, me, item));

      const batchResult = await withHomeLock(home.id, async () => {
        const receipts = [];
        let reservedBytes = 0;
        let reservedCount = 0;
        d.exec("BEGIN IMMEDIATE");
        try {
          for (let idx = 0; idx < preparedList.length; idx++) {
            try {
              const out = applyVerifiedOpInLock(d, home, preparedList[idx]);
              if (out.status === 201) {
                reservedBytes += preparedList[idx].byteSize;
                reservedCount += 1;
              }
              receipts.push(out.receipt);
            } catch (err) {
              if (err && typeof err.status === "number" && err.status === 409) {
                d.exec("COMMIT");
                return {
                  conflict: true,
                  status: 409,
                  body: {
                    code: err.code,
                    ...err.extra,
                    stopped_at: idx,
                    receipts,
                  },
                };
              }
              throw err;
            }
          }
          d.exec("COMMIT");
          return { conflict: false, status: 200, body: { receipts } };
        } catch (err) {
          try {
            d.exec("ROLLBACK");
          } catch {
            // ignore rollback error
          }
          // 若前面几笔新写入在内存 usage 已 reserve，回滚事务时精确退还内存 usage
          if (reservedCount > 0) release(home, reservedBytes, reservedCount);
          throw err;
        }
      });

      return send(res, batchResult.status, batchResult.body);
    }

    if (r.op === "ledger.receipts.get") {
      const row = d.prepare(`SELECT ${receiptColumns} FROM ledger_ops WHERE home_id = ? AND op_id = ?`).get(home.id, r.opId);
      if (!row) throw fail(404, "not_found");
      return send(res, 200, receiptFromRow(row));
    }

    if (r.op === "ledger.changes.list") {
      const hs = getHomeState(d, home.id);
      if (hs.latest_cursor > 0 && r.after < hs.min_retained_cursor - 1) {
        throw fail(410, "cursor_pruned", {
          min_retained_cursor: hs.min_retained_cursor,
          latest_cursor: hs.latest_cursor,
        });
      }
      const targetThrough = r.through !== undefined ? Math.min(r.through, hs.latest_cursor) : hs.latest_cursor;
      if (targetThrough <= r.after || hs.latest_cursor === 0) {
        return send(res, 200, { through: targetThrough, next: null, items: [] });
      }
      const rows = d
        .prepare(
          `SELECT ${receiptColumns} FROM ledger_ops WHERE home_id = ? AND cursor > ? AND cursor <= ? ORDER BY cursor ASC LIMIT ?`,
        )
        .all(home.id, r.after, targetThrough, r.limit + 1);
      const hasMore = rows.length > r.limit;
      const slice = hasMore ? rows.slice(0, r.limit) : rows;
      const items = slice.map(receiptFromRow);
      return send(res, 200, {
        through: targetThrough,
        next: hasMore ? items[items.length - 1].cursor : null,
        items,
      });
    }

    if (r.op === "ledger.streams.batch_read") {
      const payload = parseJsonStrict(body);
      if (!hasExactKeys(payload, ["streams"], ["through"]) || !Array.isArray(payload.streams)) {
        throw bad("streams:batch-read 请求格式错误");
      }
      if (payload.streams.length < 1 || payload.streams.length > MAX_BATCH_STREAMS) {
        throw bad(`streams:batch-read 流数量必须在 1..${MAX_BATCH_STREAMS} 之间`);
      }
      if (payload.through !== undefined && !validSafePos(payload.through)) {
        throw bad("through 必须是正整数");
      }
      for (const reqItem of payload.streams) {
        if (
          !hasExactKeys(reqItem, ["stream_id", "after_seq", "want_checkpoint"]) ||
          typeof reqItem.stream_id !== "string" ||
          !ID32.test(reqItem.stream_id) ||
          !validSafeUint(reqItem.after_seq) ||
          typeof reqItem.want_checkpoint !== "boolean"
        ) {
          throw bad("streams:batch-read 条目格式错误");
        }
      }

      const hs = getHomeState(d, home.id);
      const through = payload.through !== undefined ? Math.min(payload.through, hs.latest_cursor) : hs.latest_cursor;
      let usedBytes = 0;
      let truncated = false;
      const outStreams = [];

      for (const reqItem of payload.streams) {
        const sid = reqItem.stream_id;
        if (sid === STREAM_CATALOG) {
          let cpObj = null;
          let cpSeq = 0;
          let cpHash = ZERO_HASH;
          if (reqItem.want_checkpoint) {
            const cpRow = d
              .prepare(
                "SELECT at_seq, at_hash, checkpoint_json, byte_size FROM ledger_checkpoints WHERE home_id = ? AND stream_id = ? AND at_seq <= ? ORDER BY at_seq DESC LIMIT 1",
              )
              .get(home.id, STREAM_CATALOG, through);
            if (cpRow) {
              cpSeq = Number(cpRow.at_seq);
              cpHash = cpRow.at_hash;
              if (cpSeq > reqItem.after_seq) {
                const sz = Number(cpRow.byte_size);
                if (usedBytes > 0 && usedBytes + sz > BATCH_READ_BUDGET_BYTES) {
                  truncated = true;
                  break;
                }
                usedBytes += sz;
                cpObj = JSON.parse(cpRow.checkpoint_json);
              }
            }
          }
          outStreams.push({
            stream_id: STREAM_CATALOG,
            head: { seq: cpSeq, hash: cpHash },
            checkpoint: cpObj,
            ops: [],
            next_after_seq: cpSeq,
          });
          continue;
        }

        const headOpRow = d
          .prepare(
            "SELECT seq, record_hash FROM ledger_ops WHERE home_id = ? AND stream_id = ? AND cursor <= ? ORDER BY seq DESC LIMIT 1",
          )
          .get(home.id, sid, through);
        const head = headOpRow
          ? { seq: Number(headOpRow.seq), hash: headOpRow.record_hash }
          : { seq: 0, hash: ZERO_HASH };

        let cpObj = null;
        let effectiveAfter = reqItem.after_seq;
        if (reqItem.want_checkpoint && head.seq > 0 && sid !== STREAM_CONFIG) {
          const cpRow = d
            .prepare(
              "SELECT at_seq, checkpoint_json, byte_size FROM ledger_checkpoints WHERE home_id = ? AND stream_id = ? AND at_seq <= ? ORDER BY at_seq DESC LIMIT 1",
            )
            .get(home.id, sid, head.seq);
          if (cpRow && Number(cpRow.at_seq) > effectiveAfter) {
            const sz = Number(cpRow.byte_size);
            if (usedBytes > 0 && usedBytes + sz > BATCH_READ_BUDGET_BYTES) {
              truncated = true;
              break;
            }
            usedBytes += sz;
            cpObj = JSON.parse(cpRow.checkpoint_json);
            effectiveAfter = Number(cpRow.at_seq);
          }
        }

        const ops = [];
        let lastSeq = effectiveAfter;
        if (head.seq > effectiveAfter) {
          const opRows = d
            .prepare(
              "SELECT seq, submission_json, byte_size FROM ledger_ops WHERE home_id = ? AND stream_id = ? AND seq > ? AND seq <= ? ORDER BY seq ASC",
            )
            .iterate(home.id, sid, effectiveAfter, head.seq);
          for (const opRow of opRows) {
            const sz = Number(opRow.byte_size);
            if (usedBytes > 0 && usedBytes + sz > BATCH_READ_BUDGET_BYTES) {
              truncated = true;
              break;
            }
            usedBytes += sz;
            ops.push(JSON.parse(opRow.submission_json));
            lastSeq = Number(opRow.seq);
          }
        }

        outStreams.push({
          stream_id: sid,
          head,
          checkpoint: cpObj,
          ops,
          next_after_seq: lastSeq,
        });
        if (truncated) break;
      }

      return send(res, 200, {
        through,
        truncated,
        streams: outStreams,
      });
    }

    if (r.op === "ledger.streams.list") {
      const hs = getHomeState(d, home.id);
      const through = r.through !== undefined ? Math.min(r.through, hs.latest_cursor) : hs.latest_cursor;
      if (through === 0) {
        return send(res, 200, { through: 0, next_id: null, items: [] });
      }

      let items;
      let hasMore;
      if (through === hs.latest_cursor) {
        const rows = d
          .prepare(
            "SELECT * FROM ledger_streams WHERE home_id = ? AND stream_id > ? ORDER BY stream_id ASC LIMIT ?",
          )
          .all(home.id, r.afterId, r.limit + 1);
        hasMore = rows.length > r.limit;
        const slice = hasMore ? rows.slice(0, r.limit) : rows;
        items = slice.map((sRow) => ({
          v: 1,
          home_id: sRow.home_id,
          op_id: sRow.head_op_id,
          stream_id: sRow.stream_id,
          seq: Number(sRow.head_seq),
          hash: sRow.head_hash,
          cursor: Number(sRow.head_cursor),
          prev_cursor_hash: sRow.head_prev_cursor_hash,
          cursor_hash: sRow.head_cursor_hash,
        }));
      } else {
        const rows = d
          .prepare(
            `SELECT o.home_id, o.op_id, o.stream_id, o.seq, o.record_hash, o.cursor, o.prev_cursor_hash, o.cursor_hash FROM ledger_ops o
             INNER JOIN (
               SELECT stream_id, MAX(seq) AS max_seq
               FROM ledger_ops
               WHERE home_id = ? AND cursor <= ? AND stream_id > ?
               GROUP BY stream_id
               ORDER BY stream_id ASC
               LIMIT ?
             ) m
             ON o.home_id = ? AND o.stream_id = m.stream_id AND o.seq = m.max_seq
             ORDER BY o.stream_id ASC`,
          )
          .all(home.id, through, r.afterId, r.limit + 1, home.id);
        hasMore = rows.length > r.limit;
        const slice = hasMore ? rows.slice(0, r.limit) : rows;
        items = slice.map(receiptFromRow);
      }

      return send(res, 200, {
        through,
        next_id: hasMore ? items[items.length - 1].stream_id : null,
        items,
      });
    }

    if (r.op === "ledger.stream.ops") {
      const curHead = getStreamHead(d, home.id, r.streamId);
      const maxSeq = r.through !== undefined ? Math.min(r.through, curHead.seq) : curHead.seq;
      if (maxSeq <= r.afterSeq || curHead.seq === 0) {
        return send(res, 200, {
          stream_id: r.streamId,
          head: curHead,
          next_after_seq: null,
          items: [],
        });
      }
      const rows = d
        .prepare(
          "SELECT seq, submission_json, byte_size FROM ledger_ops WHERE home_id = ? AND stream_id = ? AND seq > ? AND seq <= ? ORDER BY seq ASC LIMIT ?",
        )
        .iterate(home.id, r.streamId, r.afterSeq, maxSeq, r.limit + 1);
      const items = [];
      let usedBytes = 0;
      let lastSeq = r.afterSeq;
      let hasMore = false;
      for (const row of rows) {
        const bytes = Number(row.byte_size);
        if (items.length >= r.limit || (items.length > 0 && usedBytes + bytes > BATCH_READ_BUDGET_BYTES)) {
          hasMore = true;
          break;
        }
        items.push(JSON.parse(row.submission_json));
        usedBytes += bytes;
        lastSeq = Number(row.seq);
      }
      return send(res, 200, {
        stream_id: r.streamId,
        head: curHead,
        next_after_seq: hasMore ? lastSeq : null,
        items,
      });
    }

    if (r.op === "ledger.checkpoint.latest") {
      if (!isAllowedCheckpointStream(r.streamId)) {
        throw bad("该流不支持检查点");
      }
      const row = d
        .prepare(
          "SELECT checkpoint_json FROM ledger_checkpoints WHERE home_id = ? AND stream_id = ? ORDER BY at_seq DESC LIMIT 1",
        )
        .get(home.id, r.streamId);
      if (!row) throw fail(404, "not_found");
      return send(res, 200, JSON.parse(row.checkpoint_json));
    }

    if (r.op === "ledger.checkpoint.put") {
      if (r.streamId === STREAM_CONFIG || !isAllowedCheckpointStream(r.streamId)) {
        throw bad("该流禁止写入检查点");
      }
      const cp = parseJsonStrict(body);
      const encoded = encodeCheckpointHeader(cp);
      if (encoded.err) throw bad(`检查点头不合法：${encoded.err}`);
      if (cp.home_id !== home.id || cp.stream_id !== r.streamId || cp.at.seq !== r.seq) {
        throw bad("检查点路径参数与正文不一致");
      }
      if (cp.author !== me.id) throw fail(403, "author_mismatch");

      const sealedBytes = validateRvxlOuterEnvelope(cp.sealed, maxSealedBytes);
      if (!sealedBytes) throw bad("sealed 不是合法的 RVXL v1 加密帧");
      const sigBytes = unb64url(cp.sig);
      if (!sigBytes || sigBytes.length !== 64 || b64url(sigBytes) !== cp.sig) {
        throw fail(401, "bad_signature");
      }
      const msg = Buffer.concat([encoded.header, sha256Buf(sealedBytes)]);
      if (!verifyStrict(Buffer.from(me.ed, "hex"), msg, sigBytes)) {
        throw fail(401, "bad_signature");
      }
      const cpHash = sha256Hex(Buffer.concat([msg, sigBytes]));
      const canonicalJson = JSON.stringify(cp);
      const byteSize = Buffer.byteLength(canonicalJson, "utf8");

      const status = await withHomeLock(home.id, async () => {
        const curMe = assertLedgerMember(home, cp.author);
        const chainState = chainRevokeAndReadKeyState(home);
        const allowBootDesk = chainState.boot && curMe.role === "desk";
        if (
          (cp.stream_id === STREAM_ROSTER || cp.stream_id === STREAM_KNOWLEDGE) &&
          !isController(curMe.role) &&
          !allowBootDesk
        ) {
          throw fail(403, "controller_required", { stream_id: cp.stream_id });
        }

        if (cp.chain_seq < curMe.admitted_seq || chainHashAt(home, cp.chain_seq) !== cp.chain_head) {
          throw fail(409, "stale_authority", { chain_len: home.chain.len, chain_head: home.chain.head });
        }
        if (chainState.activeReadKeySeq <= 0) {
          throw fail(409, "stale_read_key", { why: "no_read_key" });
        }
        if (chainState.lastReaderRevokeSeq > 0) {
          if (chainState.activeReadKeySeq <= chainState.lastReaderRevokeSeq) {
            throw fail(409, "stale_read_key", {
              last_revoke_seq: chainState.lastReaderRevokeSeq,
              active_read_key_seq: chainState.activeReadKeySeq,
            });
          }
          if (chainState.retiredReadKeys.has(chainState.activeReadKeyPub)) {
            throw fail(409, "stale_read_key", { why: "reused_read_key_material" });
          }
        }
        if (cp.read_key_seq !== chainState.activeReadKeySeq) {
          throw fail(409, "stale_read_key", { active_read_key_seq: chainState.activeReadKeySeq });
        }

        const hs = getHomeState(d, home.id);
        if (
          hs.current_generation === 0 ||
          cp.generation < hs.min_compat_generation ||
          cp.generation > hs.current_generation
        ) {
          throw fail(409, "stale_generation", {
            current_generation: hs.current_generation,
            min_compat_generation: hs.min_compat_generation,
          });
        }

        const existingCp = d
          .prepare("SELECT cp_hash, read_key_seq FROM ledger_checkpoints WHERE home_id = ? AND stream_id = ? AND at_seq = ?")
          .get(home.id, cp.stream_id, cp.at.seq);
        if (existingCp) {
          if (existingCp.cp_hash === cpHash && Number(existingCp.read_key_seq) === cp.read_key_seq) {
            return 200;
          }
          throw fail(409, "checkpoint_conflict", { stream_id: cp.stream_id, seq: cp.at.seq });
        }

        // 锚点真实性核对：0004 检查点的 at 必须匹配已落账的 (cursor, cursor_hash)；普通流检查点的 at 必须匹配本流已落账的 (seq, record_hash)
        if (cp.stream_id === STREAM_CATALOG) {
          const cursorRow = d
            .prepare("SELECT cursor_hash FROM ledger_ops WHERE home_id = ? AND cursor = ?")
            .get(home.id, cp.at.seq);
          if (!cursorRow || cursorRow.cursor_hash !== cp.at.hash) {
            throw fail(409, "checkpoint_target_mismatch", {
              stream_id: cp.stream_id,
              at: cp.at,
            });
          }
        } else {
          const opRow = d
            .prepare("SELECT record_hash FROM ledger_ops WHERE home_id = ? AND stream_id = ? AND seq = ?")
            .get(home.id, cp.stream_id, cp.at.seq);
          if (!opRow || opRow.record_hash !== cp.at.hash) {
            throw fail(409, "checkpoint_target_mismatch", {
              stream_id: cp.stream_id,
              at: cp.at,
            });
          }
        }

        reserve(home, byteSize, 1);
        try {
          d.prepare(
            `INSERT INTO ledger_checkpoints (
              home_id, stream_id, at_seq, at_hash, read_key_seq, cp_hash, checkpoint_json, byte_size, created_at_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          ).run(home.id, cp.stream_id, cp.at.seq, cp.at.hash, cp.read_key_seq, cpHash, canonicalJson, byteSize, now());
          d.prepare(
            "UPDATE ledger_homes SET bytes_used = bytes_used + ?, objects_used = objects_used + 1 WHERE home_id = ?",
          ).run(byteSize, home.id);
        } catch (e) {
          release(home, byteSize, 1);
          throw e;
        }
        return 201;
      });

      return send(res, status, { ok: true, stream_id: r.streamId, seq: r.seq, hash: cpHash });
    }

    throw fail(404, "not_found");
  }

  function close() {
    if (db) {
      try {
        db.close();
      } catch {
        // ignore close error
      }
      db = null;
    }
  }

  return {
    handleAuthenticated,
    getHomeUsage,
    close,
  };
}
