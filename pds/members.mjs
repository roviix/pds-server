// 家的成员链在 PDS 里的重放——与设备端的成员链实现逐条对照，
// 同一组样本在 spec/fixtures/pds/chains.json（Rust 造，这里与手机照着重放，结局一字不差）。
//
// PDS 只信链：一个请求算不算数，看签它的那台是不是链上还在册的成员、角色动不动得了那一格。
// 被签的字节：`"roviix-member-v1" ‖ seq(u64 BE) ‖ lp(home_id) ‖ lp(op) ‖ lp(prev) ‖ lp(device) ‖ lp(ed) ‖ lp(x) ‖ lp(name) ‖ lp(role) ‖ lp(ts) ‖ lp(by)`，
// `lp(s)` = 4 字节大端长度 + UTF-8；记录哈希 = `hex(sha256(message ‖ sig))`；`home_id` = 出生记录哈希的前 32 位。
//
// 两边判得必须一样——差一处，PDS 就会放进一个 daemon 永远不认的成员——所以连读不懂的地方也照 Rust 的读法：
// 签名照 dalek 的 `verify_strict`（ed25519.mjs）；时刻照 `time` crate 的 RFC 3339（读不懂的算新规矩）；
// 一条记录照 serde 的类型（该是字串的不是字串、seq 不是整数，整条链不成立）。

import { createHash } from "node:crypto";
import { unb64url, verifyStrict } from "./ed25519.mjs";

const TAG = Buffer.from("roviix-member-v1");

/** 从这一刻起链上的记录照新规矩签（members.rs `RULES_SINCE`）：接纳只由控制端、恢复钥签，引导时你的电脑也签得了；撤销只由控制端、恢复钥签，或者自己退出。 */
export const RULES_SINCE = "2026-09-29T00:00:00Z";

/** 控制端：手机与 Mac 壳。 */
export function isController(role) {
  return role === "phone" || role === "mac";
}

/** 链不成立。`message` 是与 Rust 一字不差的那句话（「第 N 条：…」）。 */
export class ChainError extends Error {}

function lp(s) {
  const b = Buffer.from(s, "utf8");
  const len = Buffer.alloc(4);
  len.writeUInt32BE(b.length, 0);
  return Buffer.concat([len, b]);
}

function u64be(n) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(BigInt(n), 0);
  return b;
}

/** 被签的字节。 */
export function memberMessage(r) {
  return Buffer.concat([
    TAG,
    u64be(r.seq),
    ...[r.home_id, r.op, r.prev, r.device, r.ed, r.x, r.name, r.role, r.ts, r.by].map((s) => lp(s ?? "")),
  ]);
}

/** 记录哈希：`hex(sha256(message ‖ sig))`。sig 解不开时按空串算（与 Rust 的 `unwrap_or_default` 一样）。 */
export function recordHash(r) {
  return createHash("sha256")
    .update(memberMessage(r))
    .update(unb64url(r.sig) ?? Buffer.alloc(0))
    .digest("hex");
}

/** 设备 id：`hex(sha256(ed_pub))[..32]`。 */
export function deviceIdOf(edHex) {
  return createHash("sha256").update(Buffer.from(edHex, "hex")).digest("hex").slice(0, 32);
}

/** 流 / 设备一类的 id（`roviix_pds::valid_id`）：`[A-Za-z0-9._:-]`、不以 `.` 开头、≤ 128 字符。 */
export function validId(s) {
  return typeof s === "string" && /^(?!\.)[A-Za-z0-9._:-]{1,128}$/.test(s);
}

const HEX64 = /^[0-9a-f]{64}$/;
/** 当面钥：SEC1 未压缩的 P-256 点，`04` 开头的 130 个小写十六进制字符（与 members.rs `valid_face_key` 同一条）。 */
const FACE_KEY = /^04[0-9a-f]{128}$/;

/** PDS 的地址（members.rs `valid_pds_url`）：`http(s)://` 开头、只有可见的 ASCII、不以 `/` 结尾、至多 256 个字节。 */
export function validPdsUrl(url) {
  return (url.startsWith("https://") || url.startsWith("http://")) && url.length <= 256 && !url.endsWith("/") && /^[\x21-\x7e]+$/.test(url);
}

function verifySig(r, edHex) {
  const sig = unb64url(r.sig);
  if (!sig || sig.length !== 64) return false;
  return verifyStrict(Buffer.from(edHex, "hex"), memberMessage(r), sig);
}

// ---------- 读一条记录：照 serde 的类型 ----------

// MemberRecord 的字段，按 Rust 序列化出来的次序：落盘、回给客户端都照这个次序写。
const REQUIRED = ["op", "home_id", "prev", "device"];
const DEFAULTED = ["ed", "x", "name", "role"]; // `#[serde(default)]`：缺了是空串
const REQUIRED_TAIL = ["ts", "by", "sig"];

/** 一条记录照 `MemberRecord` 的类型读成固定次序的新对象；读不懂抛 `ChainError`（`where` 是「第 N 行」这一类）。 */
export function readRecord(v, where = "一条记录") {
  const bad = (why) => new ChainError(`${where}读不懂：${why}`);
  if (!v || typeof v !== "object" || Array.isArray(v)) throw bad("不是对象");
  if (!Number.isSafeInteger(v.seq) || v.seq < 0) throw bad("seq 不是非负整数");
  const out = { seq: v.seq };
  const str = (k, fallback) => {
    const s = v[k] === undefined ? fallback : v[k];
    // 落单的代理项：JS 读得进来，serde 读不进来——两边会判得不一样，这里就不认。
    if (typeof s !== "string" || !s.isWellFormed()) throw bad(`${k} 不是字串`);
    out[k] = s;
  };
  for (const k of REQUIRED) str(k, undefined);
  for (const k of DEFAULTED) str(k, "");
  for (const k of REQUIRED_TAIL) str(k, undefined);
  return out;
}

/** 解析 `devices/log.jsonl` 那样的文本：一行一条，空行跳过；任何一行读不懂整条链不成立。 */
export function parseLog(text) {
  const out = [];
  const lines = String(text).split("\n");
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line.trim()) continue;
    let v;
    try {
      v = JSON.parse(line);
    } catch {
      throw new ChainError(`第 ${i + 1} 行读不懂：不是 JSON`);
    }
    out.push(readRecord(v, `第 ${i + 1} 行`));
  }
  return out;
}

// ---------- 时刻：照 `time` crate 的 RFC 3339 ----------

// 四位年-两位月-两位日，任意一个字节作分隔（`time` 只跳过一个字节，多字节的字符跳不过去），
// 两位时:分:秒，可选的 `.` 加至少一位小数，`Z`/`z` 或 `±hh:mm`；后面不能再有东西。
const RFC3339 = /^(\d{4})-(\d{2})-(\d{2})[\x00-\x7f](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(?:([Zz])|([+-])(\d{2}):(\d{2}))$/;

function isLeap(y) {
  return (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
}

function daysIn(y, m) {
  return [31, isLeap(y) ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][m - 1];
}

// 公历日期 ↔ 距 1970-01-01 的天数（Howard Hinnant 的算法，负的年份也对）。
function daysFromCivil(y, m, d) {
  const yy = m <= 2 ? y - 1 : y;
  const era = Math.floor(yy / 400);
  const yoe = yy - era * 400;
  const doy = Math.floor((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5) + d - 1;
  const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
  return era * 146097 + doe - 719468;
}

function civilFromDays(z) {
  const zz = z + 719468;
  const era = Math.floor(zz / 146097);
  const doe = zz - era * 146097;
  const yoe = Math.floor((doe - Math.floor(doe / 1460) + Math.floor(doe / 36524) - Math.floor(doe / 146096)) / 365);
  const doy = doe - (365 * yoe + Math.floor(yoe / 4) - Math.floor(yoe / 100));
  const mp = Math.floor((5 * doy + 2) / 153);
  const d = doy - Math.floor((153 * mp + 2) / 5) + 1;
  const m = mp + (mp < 10 ? 3 : -9);
  return [yoe + era * 400 + (m <= 2 ? 1 : 0), m, d];
}

/** `OffsetDateTime::parse(ts, &Rfc3339)` 的那一刻，按 UTC 的纳秒（BigInt）；它读不懂的回 `null`。 */
export function parseRfc3339(ts) {
  if (typeof ts !== "string") return null;
  const m = RFC3339.exec(ts);
  if (!m) return null;
  const [, Y, Mo, D, h, mi, s, frac, z, sign, oh, om] = m;
  const year = Number(Y);
  const month = Number(Mo);
  const day = Number(D);
  const hour = Number(h);
  const minute = Number(mi);
  let second = Number(s);
  // 小数只取前九位（纳秒），再多的位读得进来、不算数。
  let nano = frac === undefined ? 0 : Number(frac.slice(0, 9).padEnd(9, "0"));
  if (month < 1 || month > 12 || day < 1 || day > daysIn(year, month)) return null;
  let offsetMin = 0;
  if (!z) {
    const oH = Number(oh);
    const oM = Number(om);
    if (oH > 23 || oM > 59) return null;
    offsetMin = (sign === "-" ? -1 : 1) * (oH * 60 + oM);
  }
  // 闰秒：当作前一纳秒，而且换到 UTC 必须正好落在某个月最后一天的 23:59:59。
  const leap = second === 60;
  if (leap) {
    second = 59;
    nano = 999_999_999;
  }
  if (hour > 23 || minute > 59 || second > 59) return null;
  const utc = BigInt(daysFromCivil(year, month, day)) * 86400n + BigInt(hour * 3600 + minute * 60 + second) - BigInt(offsetMin * 60);
  if (leap) {
    const days = utc >= 0n ? utc / 86400n : -((-utc + 86399n) / 86400n);
    const [uy, um, ud] = civilFromDays(Number(days));
    if (uy < -9999 || uy > 9999 || utc - days * 86400n !== 86399n || ud !== daysIn(uy, um)) return null;
  }
  return utc * 1_000_000_000n + BigInt(nano);
}

const SINCE = parseRfc3339(RULES_SINCE);

/** 这条记录是不是照新规矩签的（读不懂的时刻按新规矩算）。 */
export function underRules(ts) {
  const t = parseRfc3339(ts);
  return t === null || t >= SINCE;
}

// ---------- 重放 ----------

function member(r, by, seq, viaRecovery) {
  return {
    id: r.device,
    ed: r.ed,
    x: r.x ? r.x : null,
    name: r.name,
    role: r.role,
    admitted_at: r.ts,
    admitted_by: by,
    admitted_seq: seq,
    via_recovery: viaRecovery,
    revoked_at: null,
    revoked_by: null,
    revoked_seq: null,
    face: null,
  };
}

const bad = (seq, why) => new ChainError(`第 ${seq} 条：${why}`);

/**
 * 从头重放。返回 `{ home_id, founder, len, head, relay, pds, members: Map<id, member>, strict_seen }`（前七样与 Rust `Members`
 * 序列化出来的同名同义；`strict_seen` = 已经见过一条照新规矩签的记录，往下接要用）；
 * 任何一条不成立抛 `ChainError`——宁可没有成员，也不要一个说不清来路的成员。
 */
export function replay(input) {
  if (!input.length) throw new ChainError("链是空的");
  const records = input.map((r, i) => readRecord(r, `第 ${i + 1} 条`));
  const g = records[0];
  if (g.seq !== 1 || g.op !== "genesis") throw bad(g.seq, "第一条必须是出生记录");
  if (g.home_id || g.prev) throw bad(1, "出生记录不能带 home_id / prev");
  if (g.by !== g.device) throw bad(1, "出生记录必须由创始设备自签");
  if (!validId(g.device) || !HEX64.test(g.ed)) throw bad(1, "创始设备的 id 或公钥不合法");
  if (deviceIdOf(g.ed) !== g.device) throw bad(1, "创始设备 id 与公钥对不上");
  if (g.role !== "desk" && g.role !== "phone") throw bad(1, `创始设备的角色不能是 ${g.role}`);
  if (g.x && !HEX64.test(g.x)) throw bad(1, "X25519 公钥不合法");
  if (!verifySig(g, g.ed)) throw bad(1, "签名验不过");
  const head = recordHash(g);
  const chain = {
    home_id: head.slice(0, 32),
    founder: g.device,
    len: 1,
    head,
    relay: null,
    pds: null,
    members: new Map([[g.device, member(g, g.device, 1, false)]]),
    strict_seen: false,
  };
  return fold(chain, records.slice(1));
}

/**
 * 在一条重放好的链后面接几条：重放本来就是一条一条往下折，所以结局与把它们接上之后从头重放一样，只是只验新的这几条。
 * 不改 `chain`，回一条新的；不成立抛 `ChainError`。
 */
export function extend(chain, input) {
  const records = input.map((r, i) => readRecord(r, `第 ${chain.len + i + 1} 条`));
  const copy = { ...chain, members: new Map([...chain.members].map(([id, m]) => [id, { ...m }])) };
  return fold(copy, records);
}

function fold(chain, records) {
  const { members } = chain;
  for (const r of records) {
    if (r.seq !== chain.len + 1) throw bad(r.seq, `序号不连续，期待 ${chain.len + 1}`);
    if (r.home_id !== chain.home_id) throw bad(r.seq, "不是这个家的记录");
    if (r.prev !== chain.head) throw bad(r.seq, "prev 对不上上一条");
    const signer = members.get(r.by);
    if (!signer || signer.revoked_at !== null) throw bad(r.seq, `${r.by} 不是在册成员，不能签`);
    if (!verifySig(r, signer.ed)) throw bad(r.seq, "签名验不过");
    // 见过一条照新规矩签的记录之后，后面的不能再挂着更早的时刻。
    const strict = underRules(r.ts);
    if (strict) chain.strict_seen = true;
    else if (chain.strict_seen) throw bad(r.seq, "时刻早于前面照新规矩签的记录");
    const boot = bootstrappingOf(members);
    const controller = isController(signer.role);
    const recovery = signer.role === "recovery";
    if (r.op === "admit") {
      if (strict && !(controller || recovery || (signer.role === "desk" && boot))) throw bad(r.seq, `${r.by} 的角色签不了接纳`);
      if (!validId(r.device)) throw bad(r.seq, "设备 id 不合法");
      const cur = members.get(r.device);
      if (cur && cur.revoked_at === null) throw bad(r.seq, `${r.device} 已经在册`);
      if (!HEX64.test(r.ed) || deviceIdOf(r.ed) !== r.device) throw bad(r.seq, "设备 id 与公钥对不上");
      // 恢复钥可以带 X25519 公钥（10-31）：读钥包一份给它，它只收包裹、不建链路。
      if (r.x && !HEX64.test(r.x)) throw bad(r.seq, "X25519 公钥不合法");
      members.set(r.device, member(r, r.by, r.seq, recovery));
    } else if (r.op === "revoke") {
      if (strict && !(controller || recovery || r.device === r.by)) throw bad(r.seq, `${r.by} 的角色签不了撤销`);
      const m = members.get(r.device);
      if (!m || m.revoked_at !== null) throw bad(r.seq, `${r.device} 不在册，无从撤销`);
      m.revoked_at = r.ts;
      m.revoked_by = r.by;
      m.revoked_seq = r.seq;
    } else if (r.op === "relay") {
      if (!(controller || (signer.role === "desk" && boot))) throw bad(r.seq, `${r.by} 的角色签不了中继地址`);
      if (!(r.name.startsWith("wss://") || r.name.startsWith("ws://"))) throw bad(r.seq, "中继地址不是 ws(s)://");
      chain.relay = r.name;
    } else if (r.op === "pds") {
      // 住法：PDS 的地址在 name、家的读钥在 x；两样都空是「仅本机」。只有控制端签，最新的一条作数。
      if (!controller) throw bad(r.seq, `${r.by} 的角色签不了住法`);
      if (r.device || r.ed || r.role) throw bad(r.seq, "住法记录只写地址与读钥");
      if (!r.name !== !r.x) throw bad(r.seq, "住法的地址与读钥要么都有、要么都没有");
      if (r.name && !validPdsUrl(r.name)) throw bad(r.seq, "PDS 地址不对（http(s)://，不以 / 结尾，至多 256 个字节）");
      if (r.x && !HEX64.test(r.x)) throw bad(r.seq, "读钥不合法");
      chain.pds = { url: r.name, read_key: r.x, seq: r.seq };
    } else if (r.op === "face") {
      // 当面钥：控制端自己登记一把 Secure Enclave 里的 P-256（SEC1 未压缩，在 x），x 空是收回；最新的一条作数。
      if (!controller) throw bad(r.seq, `${r.by} 的角色签不了当面钥`);
      if (r.device !== r.by) throw bad(r.seq, "当面钥只能由那台控制端自己登记");
      if (r.ed || r.name || r.role) throw bad(r.seq, "当面钥记录只写那把公钥");
      if (r.x && !FACE_KEY.test(r.x)) throw bad(r.seq, "当面钥不是 SEC1 未压缩的 P-256 公钥");
      const m = members.get(r.device);
      if (m) m.face = r.x ? r.x : null;
    } else {
      throw bad(r.seq, `不认识的操作 ${r.op}`);
    }
    chain.head = recordHash(r);
    chain.len = r.seq;
  }
  return chain;
}

function bootstrappingOf(members) {
  for (const m of members.values()) if (isController(m.role)) return false;
  return true;
}

/** 还在引导：链上从没有过控制端（撤销了的也算有过）。 */
export function bootstrapping(chain) {
  return bootstrappingOf(chain.members);
}

/** 此刻在册、未撤销的那一位；没有回 `null`。 */
export function memberOf(chain, id) {
  const m = chain.members.get(id);
  return m && m.revoked_at === null ? m : null;
}
