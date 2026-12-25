#!/usr/bin/env node
// Roviix 的 PDS：管曾经（DESIGN「PDS：只管曾经」）。
//
// 一个永远在线、只见密文的保管处：替不在线的机器、换了的设备留着已经发生的事的副本。它不在任何此刻的路上——
// 卡、答、说一句都不经过它，它停了此刻一样不少——也不读、不算、不搜、不推。daemon 与控制端直接连它（HTTPS，
// 每个请求用设备钥签，auth.mjs），relay 不碰它。它只读成员链、不在链上。
//
// 它守的四条，都不用读内容：
// - 来的是链上哪一台：签名验得过、此刻在册（members.mjs 照 daemon 的规矩重放）；
// - 它的角色动不动得了这一格：每台 daemon（你的电脑、agent 的电脑）只写自己那一片；判断与读钥的包裹只由控制端写，
//   包裹只写给能读全家的、只有那一位读得到；agent 的电脑只读自己那一片、写给它的判断，和它叫得出名字的只写一次的对象
//   （名字只有控制端会告诉它）；
// - 块只写一次（`once`：同一个名字只收同一份字节）；
// - 头只进不退（`latest`：条件写，`prev` 必须是它此刻的版本、`v` 必须更大——同一把钥在两处写，后到的那一个撞上）。
// 就算它不守，控制端与 daemon 读回来也会自己验签、验哈希、比 `v`；守住只是让坏写早一步被拒。
//
// 每个家一份配额，链上的记录也占（撤销除外：撤销永远写得进去）；撤掉的设备留下的那一片，由控制端整片删掉腾地方。
// 谁都能来开家的那一台（官方的 pds.roviix.com）另有三道闸（DESIGN「分发 · 托管与自托管」）：同一个来源一天开几个家、
// 全局至多几个家、盘上至少留多少空——盘快满时只拒会变大的写，读、删、撤销照常，免得一个人把盘灌满、连同一台的中继一起倒。
// 存储今天是本地目录（store.mjs），S3 兼容存储还没有。接口与错码见 README.md。

import { createHash } from "node:crypto";
import { statfsSync } from "node:fs";
import { createServer } from "node:http";
import { pipeline } from "node:stream/promises";
import { pathToFileURL } from "node:url";
import { parseAuthorization, verifyRequest } from "./auth.mjs";
import { parseIssuerPubs, verifyEntitlement } from "./entitlement.mjs";
import { createLedgerV1, routeLedgerV1 } from "./ledger_v1.mjs";
import { ChainError, deviceIdOf, extend, isController, memberOf, parseLog, replay } from "./members.mjs";
import { createProjectsV2, routeV2 } from "./projects_v2.mjs";
import { createStore, encodeObject, isMediaChunkName } from "./store.mjs";


/** 这台 PDS 说的协议版本（请求签法里的 `roviix-pds-v1`），进 /healthz。 */
export const PROTOCOL = 1;

const ID32 = /^[0-9a-f]{32}$/;
// 只有小写：大小写不分的文件系统（macOS 的缺省）上 `now` 与 `NOW` 是同一个文件，却会拿两把锁。
const NAME = /^[a-z0-9_-][a-z0-9._-]{0,127}$/;
const UINT = /^(?:0|[1-9][0-9]{0,15})$/;
const LIST_MAX = 1000;
// 交上来的链要逐条验签（一条半毫秒上下）：开家时一条新链就几条记录，接链一次至多两千条上下。
const CREATE_MAX = 64 * 1024;
const APPEND_MAX = 1024 * 1024;
const ENTITLEMENT_MAX = 4096;
// 满配额紧急安全裕量：即使业务空间 100% 耗尽，仍保证撤销后的 `pds` 换读钥、`face` 更新与在册读权成员包裹覆写（单包裹 <= 4 KiB）永不 507 死锁。
const SECURITY_RESERVE_BYTES = 256 * 1024;
const WRAP_SECURITY_MAX_BYTES = 4096;

// 角色能动哪几格：DESIGN「身份」那张表。不认识的角色（含 11-13 退役的 `memory`）只读得到链与用量。
const fullReader = (role) => isController(role) || role === "desk" || role === "recovery";
const hasSlice = (role) => role === "desk" || role === "agent";

class HttpError extends Error {
  constructor(status, code, extra = {}) {
    super(code);
    this.status = status;
    this.code = code;
    this.extra = extra;
  }
}

const fail = (status, code, extra) => new HttpError(status, code, extra);
const bad = (why) => fail(400, "bad_request", { why });
const sha256 = (b) => createHash("sha256").update(b).digest("hex");

// ---------- 路由：路径与查询都严格，因为它们都在签名里 ----------

const VALUE = {
  uint: (s) => (UINT.test(s) && Number.isSafeInteger(Number(s)) ? Number(s) : undefined),
  pos: (s) => (UINT.test(s) && Number(s) >= 1 && Number.isSafeInteger(Number(s)) ? Number(s) : undefined),
  limit: (s) => (UINT.test(s) && Number(s) >= 1 && Number(s) <= LIST_MAX ? Number(s) : undefined),
  name: (s) => (NAME.test(s) ? s : undefined),
  names: (s) => {
    if (!s) return undefined;
    const parts = s.split(",");
    if (parts.length < 1 || parts.length > 32) return undefined;
    for (const p of parts) if (!NAME.test(p)) return undefined;
    return parts;
  },
  id: (s) => (ID32.test(s) ? s : undefined),
};

/** `spec`：参数名 → `[值的种类, 是否必需]`。不认识的、重复的、读不懂的参数一律 400。 */
function parseQuery(query, spec) {
  const out = {};
  if (query !== "") {
    for (const part of query.split("&")) {
      const eq = part.indexOf("=");
      const k = eq < 0 ? part : part.slice(0, eq);
      if (eq <= 0 || !Object.hasOwn(spec, k)) throw bad(`不认识的查询参数 ${k || part}`);
      if (Object.hasOwn(out, k)) throw bad(`查询参数 ${k} 重复`);
      const v = VALUE[spec[k][0]](part.slice(eq + 1));
      if (v === undefined) throw bad(`查询参数 ${k} 的值不合法`);
      out[k] = v;
    }
  }
  for (const [k, [, required]] of Object.entries(spec)) if (required && !Object.hasOwn(out, k)) throw bad(`缺查询参数 ${k}`);
  return out;
}

/** 按方法挑一个操作：`table` 是方法 → `[操作名, 查询参数表]`。 */
function pick(method, table, query, base) {
  if (!Object.hasOwn(table, method)) throw fail(405, "bad_request", { why: `这里不收 ${method}` });
  const [op, spec] = table[method];
  return { ...base, op, ...parseQuery(query, spec) };
}

const LIST = { after: ["name", false], limit: ["limit", false] };
const VERSIONED = { v: ["pos", true], prev: ["uint", true] };

export function route(method, url) {
  if (typeof url !== "string" || url[0] !== "/") throw bad("请求行不是一个路径");
  const qi = url.indexOf("?");
  const segs = (qi < 0 ? url : url.slice(0, qi)).split("/").slice(1);
  const query = qi < 0 ? "" : url.slice(qi + 1);
  if (segs.length === 1 && segs[0] === "healthz") return pick(method, { GET: ["healthz", {}] }, query, {});
  // 空电脑只凭恢复码找回家：恢复钥签这一问，回它在册的那个家。
  if (segs.length === 2 && segs[0] === "recovery") {
    if (!ID32.test(segs[1])) throw bad("设备 id 不是 32 位小写十六进制");
    return pick(method, { GET: ["recovery.find", {}] }, query, { device: segs[1] });
  }
  if (segs[0] === "v2" && segs[1] === "projects") {
    return routeV2(method, url, fail, bad);
  }
  if (segs[0] === "v2" && segs[1] === "homes" && segs[3] === "ledger") {
    return routeLedgerV1(method, url, fail, bad);
  }
  if (segs[0] !== "homes" || segs.length < 3) throw fail(404, "not_found");
  const home = segs[1];
  if (!ID32.test(home)) throw bad("家的 id 不是 32 位小写十六进制");
  const device = (s) => {
    if (!ID32.test(s)) throw bad("设备 id 不是 32 位小写十六进制");
    return s;
  };
  const name = (s) => {
    if (!NAME.test(s)) throw bad("对象名不合法（小写字母、数字、._-，不以 . 开头，至多 128 个）");
    return s;
  };
  const [a, b, c, d, ...more] = segs.slice(2);
  if (more.length) throw fail(404, "not_found");
  let r;
  if (a === "chain" && b === undefined) {
    r = pick(method, { GET: ["chain.get", { after: ["uint", false] }], PUT: ["chain.create", {}], POST: ["chain.append", { len: ["uint", true] }] }, query, { home });
  } else if (a === "usage" && b === undefined) {
    r = pick(method, { GET: ["usage", {}] }, query, { home });
  } else if (a === "entitlement" && b === undefined) {
    r = pick(method, { GET: ["entitlement.get", {}], PUT: ["entitlement.put", {}] }, query, { home });
  } else if (a === "slices" && b !== undefined && c === undefined) {
    r = pick(method, { DELETE: ["slice.purge", {}] }, query, { home, device: device(b) });
  } else if (a === "slices" && b !== undefined && c === "once-batch" && d === undefined) {
    r = pick(method, { GET: ["once.batch", { names: ["names", true] }] }, query, { home, device: device(b) });
  } else if (a === "slices" && b !== undefined && c === "gc-retain" && d === undefined) {
    r = pick(method, { POST: ["once.gc_retain", {}] }, query, { home, device: device(b) });
  } else if (a === "slices" && b !== undefined && (c === "once" || c === "latest")) {
    const base = { home, device: device(b), space: c };
    if (d === undefined) r = pick(method, { GET: ["list", LIST] }, query, base);
    else if (c === "once") r = pick(method, { GET: ["once.get", {}], PUT: ["once.put", {}], DELETE: ["once.delete", {}] }, query, { ...base, name: name(d) });
    else r = pick(method, { GET: ["latest.get", {}], PUT: ["latest.put", VERSIONED], DELETE: ["latest.delete", {}] }, query, { ...base, name: name(d) });
  } else if (a === "judgments" && c === undefined) {
    const base = { home, space: "judgments" };
    if (b === undefined) r = pick(method, { GET: ["list", LIST] }, query, base);
    else r = pick(method, { GET: ["judgment.get", {}], PUT: ["judgment.put", { to: ["id", false] }] }, query, { ...base, name: name(b) });
  } else if (a === "wraps" && b !== undefined && c === undefined) {
    r = pick(method, { GET: ["wrap.get", {}], PUT: ["wrap.put", VERSIONED] }, query, { home, device: device(b) });
  } else {
    throw fail(404, "not_found");
  }
  if (r.v !== undefined && r.v <= r.prev) throw bad("v 必须大于 prev");
  return r;
}

// ---------- 读正文、回话 ----------

function readBody(req, max) {
  const declared = req.headers["content-length"];
  if (declared !== undefined && Number(declared) > max) return Promise.reject(fail(413, "too_big", { max }));
  // 等家读出来的那一会儿连接可能已经断了：那时 close 早就过去，下面的监听永远等不到它
  if (req.destroyed) return Promise.reject(bad("正文没收完连接就断了"));
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    const onData = (chunk) => {
      size += chunk.length;
      if (size > max) {
        req.off("data", onData);
        reject(fail(413, "too_big", { max }));
      } else {
        chunks.push(chunk);
      }
    };
    req.on("data", onData);
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
    req.on("close", () => {
      if (!req.complete) reject(bad("正文没收完连接就断了"));
    });
  });
}

function send(res, status, obj, headers = {}) {
  const body = Buffer.from(JSON.stringify(obj));
  res.writeHead(status, { "content-type": "application/json; charset=utf-8", "content-length": body.length, ...headers });
  res.end(body);
}

/** 成员链落盘的一行：字段照 Rust 的次序（readRecord 读出来就是这个次序）。 */
const chainLine = (r) => `${JSON.stringify(r)}\n`;
const chainText = (records) => records.map(chainLine).join("");

// ---------- PDS ----------

/** 一天：同一个来源开家的计数窗口。 */
const DAY_MS = 24 * 3600_000;

/**
 * 这一个请求算在谁头上。前面有反向代理（Caddy）时 socket 上看到的是代理：只在 `trustProxy` 开着时信 `X-Forwarded-For` 的第一段，
 * 不然谁都能自称任意来源。认不出（本机来的、或有代理却没开 `trustProxy`）就是 `null`：认不出就不按来源限，与中继同一条。
 */
export function clientIp(req, trustProxy) {
  if (trustProxy) {
    const xff = req.headers?.["x-forwarded-for"];
    const first = (Array.isArray(xff) ? xff[0] : xff)?.split(",")[0]?.trim();
    if (first) return first;
  }
  const a = req.socket?.remoteAddress ?? null;
  if (!a || a === "127.0.0.1" || a === "::1" || a === "::ffff:127.0.0.1") return null;
  return a;
}

/**
 * `newHomes`：`open` 谁都能开新家（托管）；`first` 只开第一个，之后不再开（自托管的缺省）；`closed` 一个都不开。
 * `homesPerIpPerDay`、`homesMax`、`minFreeBytes`：上面那三道闸，0 是不设。`freeBytes` 回 `dir` 所在的盘此刻还剩多少（测试换掉它）。
 */
export function createPds({
  dir,
  quotaBytes = 2 * 1024 ** 3,
  mediaQuotaBytes = 8 * 1024 ** 3,
  agentSliceQuotaBytes = Math.min(256 * 1024 ** 2, Math.max(1, Math.floor(quotaBytes / 4))),
  objectMax = 16 * 1024 ** 2,
  newHomes = "first",
  skewMs = 5 * 60_000,
  homesPerIpPerDay = 0,
  homesMax = 0,
  minFreeBytes = 0,
  issuerPubs = "",
  trustProxy = false,
  freeBytes = () => {
    const s = statfsSync(dir);
    return s.bavail * s.bsize;
  },
  now = Date.now,
  log = console,
  physicalGcEnabled = false,
  historyRetentionMs,
  quarantineGraceMs,
  blobBackend,
} = {}) {
  if (!dir) throw new Error("PDS 要一个目录（PDS_DIR）");
  if (!["open", "first", "closed"].includes(newHomes)) throw new Error(`PDS_NEW_HOMES 只能是 open、first 或 closed，不是 ${newHomes}`);
  for (const [k, v] of Object.entries({ quotaBytes, objectMax, skewMs })) {
    if (!Number.isSafeInteger(v) || v <= 0) throw new Error(`${k} 必须是正整数`);
  }
  for (const [k, v] of Object.entries({ mediaQuotaBytes, agentSliceQuotaBytes, homesPerIpPerDay, homesMax, minFreeBytes })) {
    if (!Number.isSafeInteger(v) || v < 0) throw new Error(`${k} 必须是非负整数`);
  }
  const issuers = parseIssuerPubs(issuerPubs);
  const store = createStore(dir);
  /** 家 id → Promise<家 | null>。家 = `{ id, records, chain, chainBytes, usage: { bytes, objects } }`，第一次用到时从盘上读。 */
  const homes = new Map();
  /** 恢复钥的设备 id → 它在册的那个家（空电脑凭恢复码找回家）。第一次有人问时把盘上的家扫一遍，之后开家、接链时补。 */
  let recoveryIndex = null;
  /** 同一个键上的写排成一队：条件（只写一次、版本、配额）与落盘在同一把锁下。 */
  const locks = new Map();
  /** 非 GET 请求用过的签名 → 它过期的时刻：时钟窗口之内同一个签名只算一次。 */
  const seen = new Map();
  let seenSweep = 0;
  /** 来源 → 这一天里它开成的家的时刻。 */
  const opened = new Map();
  /** 盘上有几个家：第一次要用时数一遍，之后开家时加一。 */
  let homeCount = null;

  /** 盘快满了：比 `minFreeBytes` 少。读不出剩多少就当没满（不因为问不到而拒写）。 */
  function diskLow() {
    if (!minFreeBytes) return false;
    let free;
    try {
      free = freeBytes();
    } catch {
      return false;
    }
    return Number.isFinite(free) && free < minFreeBytes;
  }

  function withLock(key, fn) {
    const run = (locks.get(key) ?? Promise.resolve()).then(() => fn());
    const tail = run.catch(() => {});
    locks.set(key, tail);
    void tail.then(() => {
      if (locks.get(key) === tail) locks.delete(key);
    });
    return run;
  }

  async function loadHome(id) {
    const bytes = await store.readChain(id);
    if (!bytes) return null;
    let records;
    let chain;
    try {
      records = parseLog(bytes.toString("utf8"));
      chain = replay(records);
    } catch (e) {
      // 落盘前验过的链现在读不过：盘坏了或规矩变了，都不是请求的错
      throw new Error(`家 ${id.slice(0, 8)} 盘上的链读不过：${e.message}`);
    }
    if (chain.home_id !== id) throw new Error(`家 ${id.slice(0, 8)} 盘上的链是另一个家的`);
    let entitlement = null;
    if (issuers.size > 0) {
      const entRaw = await store.readEntitlement(id);
      if (entRaw) {
        try {
          const checked = verifyEntitlement(JSON.parse(entRaw.toString("utf8")), issuers);
          if (checked.value && checked.value.home === id) entitlement = checked.value;
        } catch {
          entitlement = null;
        }
      }
    }
    const usage = await store.scan(id);
    const lu = ledgerV1.getHomeUsage(id);
    usage.bytes += lu.bytes;
    usage.objects += lu.objects;
    return { id, records, chain, chainBytes: bytes.length, usage, entitlement };
  }

  function getHome(id) {
    let p = homes.get(id);
    if (!p) {
      p = loadHome(id);
      homes.set(id, p);
      // 没有这个家、读不出来：不留着——不然谁都能拿随便的 id 把这张表撑大
      const forget = () => {
        if (homes.get(id) === p) homes.delete(id);
      };
      p.then((h) => h || forget(), forget);
    }
    return p;
  }

  function consume(auth) {
    const at = now();
    if (++seenSweep % 1000 === 0) for (const [k, exp] of seen) if (exp < at) seen.delete(k);
    if (seen.has(auth.sig)) throw fail(401, "replay");
    seen.set(auth.sig, auth.t + skewMs);
  }

  /** 解析这个家此刻生效的配额：持未过期有效票据时走票据配额，否则回退服务器基础配额。 */
  function effectiveQuotaOf(home) {
    const ent = home.entitlement;
    if (ent && issuers.has(ent.kid) && now() < ent.exp) {
      return { quota: ent.quota, mediaQuota: ent.media_quota, plan: ent.plan, planExp: ent.exp };
    }
    return { quota: quotaBytes, mediaQuota: mediaQuotaBytes, plan: "free", planExp: null };
  }

  /** 占配额。只增不减的那一刻才会被拒；挡住就不写。盘快满时，会变大的写一律不收（读、删、撤销照常）。`sliceOf` 是写进哪台 `slices/<device>`（agent 的电脑有按片上限，写不满整个家）；`isMedia`（`once/c<32hex>` 媒体分片）走独立 `mediaQuotaBytes` 配额池，不挤占核心会话与判断账本；`securityAllowance` 仅用于链上换钥与读钥包裹的满配额紧急保底裕量。 */
  function reserve(home, bytes, objects, sliceOf = null, isMedia = false, securityAllowance = 0) {
    if (bytes > 0 && diskLow()) throw fail(507, "disk_full");
    const eff = effectiveQuotaOf(home);
    if (bytes > 0 && sliceOf && agentSliceQuotaBytes > 0) {
      const m = memberOf(home.chain, sliceOf);
      const cur = home.usage.slices.get(sliceOf) ?? 0;
      if (m && m.role === "agent" && cur + bytes > agentSliceQuotaBytes) {
        throw fail(507, "over_quota", { scope: "slice", device: sliceOf, bytes: cur, quota: agentSliceQuotaBytes });
      }
    }
    if (isMedia) {
      const curMedia = home.usage.mediaBytes ?? 0;
      if (bytes > 0 && eff.mediaQuota > 0 && curMedia + bytes > eff.mediaQuota) {
        throw fail(507, "over_quota", { scope: "media", bytes: curMedia, quota: eff.mediaQuota });
      }
      home.usage.mediaBytes = curMedia + bytes;
    } else {
      if (bytes > 0 && home.usage.bytes + bytes > eff.quota + securityAllowance) {
        throw fail(507, "over_quota", { bytes: home.usage.bytes, quota: eff.quota });
      }
      home.usage.bytes += bytes;
    }
    home.usage.objects += objects;
    if (sliceOf && bytes !== 0) {
      const next = (home.usage.slices.get(sliceOf) ?? 0) + bytes;
      if (next > 0) home.usage.slices.set(sliceOf, next);
      else home.usage.slices.delete(sliceOf);
    }
  }

  function release(home, bytes, objects, sliceOf = null, isMedia = false) {
    if (isMedia) home.usage.mediaBytes = Math.max(0, (home.usage.mediaBytes ?? 0) - bytes);
    else home.usage.bytes -= bytes;
    home.usage.objects -= objects;
    if (sliceOf && bytes !== 0) {
      const next = (home.usage.slices.get(sliceOf) ?? 0) - bytes;
      if (next > 0) home.usage.slices.set(sliceOf, next);
      else home.usage.slices.delete(sliceOf);
    }
  }

  // ---------- 几种格子 ----------

  /** 只写一次：同一个名字只收同一份字节（判断还要同一个收件的 agent）。 */
  async function writeOnce(res, home, file, body, meta, sliceOf = null, isMedia = false) {
    const hash = sha256(body);
    const status = await withLock(file, async () => {
      const cur = await store.stat(file);
      if (cur) {
        if (cur.meta.sha256 === hash && (cur.meta.to ?? null) === (meta.to ?? null)) return 200;
        throw fail(409, "exists");
      }
      const bytes = encodeObject({ size: body.length, sha256: hash, ...meta, t: now() }, body);
      reserve(home, bytes.length, 1, sliceOf, isMedia);
      try {
        await store.put(file, bytes);
      } catch (e) {
        release(home, bytes.length, 1, sliceOf, isMedia);
        throw e;
      }
      return 201;
    });
    send(res, status, { ok: true });
    return status;
  }

  /** 条件写：`prev` 必须是它此刻的版本（没有就是 0），`v` 比 `prev` 大（路由里已验）。 */
  async function writeVersioned(res, home, file, body, { v, prev, by }, sliceOf = null, securityAllowance = 0) {
    await withLock(file, async () => {
      const cur = await store.stat(file);
      const have = cur ? cur.meta.v : 0;
      if (prev !== have) throw fail(409, "stale", { v: have });
      const bytes = encodeObject({ size: body.length, sha256: sha256(body), v, by, t: now() }, body);
      const grow = bytes.length - (cur ? cur.fileSize : 0);
      const born = cur ? 0 : 1;
      reserve(home, grow, born, sliceOf, false, securityAllowance);
      try {
        await store.put(file, bytes);
      } catch (e) {
        release(home, grow, born, sliceOf);
        throw e;
      }
    });
    send(res, 200, { ok: true, v });
  }

  /** 回一个对象的正文。`allow(meta)` 不让读的，与没有一样回 404：读不到的人不该知道它在不在。 */
  async function sendObject(res, file, allow, headers = () => ({})) {
    const obj = await store.open(file);
    if (!obj) throw fail(404, "not_found");
    try {
      if (!allow(obj.meta)) throw fail(404, "not_found");
      res.writeHead(200, { "content-type": "application/octet-stream", "content-length": obj.meta.size, ...headers(obj.meta) });
      if (obj.meta.size === 0) res.end();
      else await pipeline(obj.fh.createReadStream({ start: obj.offset, end: obj.fileSize - 1, autoClose: false }), res);
      return obj.meta.size;
    } finally {
      await obj.fh.close();
    }
  }

  const version = (m) => ({ "x-roviix-v": String(m.v) });

  /** 这一片是不是它的：只有那台 daemon 自己写；控制端只写自己那一片里的 `latest/grants`（家的授权匣）、`latest/retain-chunks`（本端待发与冲突附件保活清单）与 `once/c<32hex>`（离线暂存分片）。 */
  function mustOwn(me, device, space, name) {
    const controllerLatest = isController(me.role) && space === "latest" && (name === "grants" || name === "retain-chunks");
    const controllerChunk = isController(me.role) && space === "once" && isMediaChunkName(name);
    if (me.id !== device || (!hasSlice(me.role) && !controllerLatest && !controllerChunk)) throw fail(403, "forbidden");
  }

  /** 读一片：能读全家的读谁的都行，agent 的电脑只读自己的。 */
  function mayRead(me, device) {
    if (!(fullReader(me.role) || (me.id === device && hasSlice(me.role)))) throw fail(403, "forbidden");
  }

  /**
   * 按名字取别人那一片里只写一次的一个对象：agent 的电脑也行（换个地方接着：你在手机上把一台走之前封的那一份换给它，
   * 手机交来那一份的名字与内容钥）。名字是写它那台的名字钥算的 HMAC，agent 只叫得出控制端告诉它的那一个；列不了、
   * 读不了「此刻」与头，正文另有封印。
   */
  function mayReadOnce(me, device) {
    if (me.role !== "agent") mayRead(me, device);
  }

  /** agent 的电脑只读写给它的判断。 */
  const judgmentReader = (me) => {
    if (fullReader(me.role)) return () => true;
    if (me.role === "agent") return (m) => m.to === me.id;
    throw fail(403, "forbidden");
  };

  const slice = (x) => store.path(x.home.id, "slices", x.r.device, x.r.space, x.r.name);

  const ledgerV1 = createLedgerV1({
    dir,
    objectMax,
    isController,
    memberOf,
    withHomeLock: (homeId, fn) => withLock(`chain:${homeId}`, fn),
    reserve: (home, bytes, objects) => reserve(home, bytes, objects),
    release: (home, bytes, objects) => release(home, bytes, objects),
    fail,
    bad,
    send,
    now,
  });

  const projectsV2 = createProjectsV2({
    dir,
    blobBackend,
    getHome,
    memberOf,
    fullReader,
    isController,
    reserveMedia: (home, bytes) => reserve(home, bytes, 1, null, true),
    releaseMedia: (home, bytes) => release(home, bytes, 1, null, true),
    fail,
    bad,
    send,
    now,
    physicalGcEnabled,
    ...(historyRetentionMs !== undefined && { historyRetentionMs }),
    ...(quarantineGraceMs !== undefined && { quarantineGraceMs }),
  });

  const OPS = {
    "chain.get": ({ res, r, home, me }) => {
      return send(res, 200, { len: home.chain.len, head: home.chain.head, records: home.records.filter((x) => x.seq > (r.after ?? 0)) });
    },

    "chain.append": async ({ res, r, home, me, body }) => {
      const add = parseLog(body.toString("utf8"));
      if (!add.length) throw bad("没有要接的记录");
      await withLock(`chain:${home.id}`, async () => {
        if (home.chain.len !== r.len) throw fail(409, "len_mismatch", { len: home.chain.len, head: home.chain.head });
        // 只验新接的这几条：重放是一条一条往下折，接在重放好的链后面与从头重放一样
        const chain = extend(home.chain, add);
        const records = home.records.concat(add);
        const text = chainText(records);
        const bytes = Buffer.byteLength(text);
        // 链上的记录与对象一样占配额；撤销不挡（它的条数多不过接纳），纯安全轮换批次（revoke / pds / face）享有有界紧急保底裕量，确保满配额丢设备时「撤销 + 换读钥」可原子或分步完成不死锁。
        const revokes = add.filter((x) => x.op === "revoke").reduce((n, x) => n + Buffer.byteLength(chainLine(x)), 0);
        const isSecurityOnlyBatch = add.every((x) => x.op === "revoke" || x.op === "pds" || x.op === "face");
        const grow = bytes - home.chainBytes - revokes;
        reserve(home, grow, 0, null, false, isSecurityOnlyBatch ? SECURITY_RESERVE_BYTES : 0);
        home.usage.bytes += revokes;
        try {
          await store.writeChain(home.id, text);
        } catch (e) {
          release(home, grow + revokes, 0);
          throw e;
        }
        Object.assign(home, { records, chain, chainBytes: bytes });
        indexRecovery(home);
      });
      send(res, 200, { len: home.chain.len, head: home.chain.head });
    },

    usage: ({ res, home }) => {
      const eff = effectiveQuotaOf(home);
      return send(res, 200, {
        bytes: home.usage.bytes,
        media_bytes: home.usage.mediaBytes ?? 0,
        objects: home.usage.objects,
        quota: eff.quota,
        media_quota: eff.mediaQuota,
        plan: eff.plan,
        plan_exp: eff.planExp,
      });
    },

    "entitlement.get": ({ res, home }) => {
      const eff = effectiveQuotaOf(home);
      return send(res, 200, {
        entitlement: home.entitlement ?? null,
        plan: eff.plan,
        plan_exp: eff.planExp,
        quota: eff.quota,
        media_quota: eff.mediaQuota,
      });
    },

    list: async ({ res, r, home, me }) => {
      let dir;
      let keep;
      if (r.space === "judgments") {
        keep = judgmentReader(me);
        dir = store.path(home.id, "judgments");
      } else {
        mayRead(me, r.device);
        dir = store.path(home.id, "slices", r.device, r.space);
      }
      const { items, more } = await store.list(dir, { after: r.after, limit: r.limit ?? LIST_MAX, keep });
      send(res, 200, {
        items: items.map(({ name, meta: m }) => ({ name, size: m.size, t: m.t, ...(m.v !== undefined && { v: m.v }), ...(m.to && { to: m.to }) })),
        more,
      });
    },

    /** 整片删掉一台不在册的设备留下的（它那一片与它的读钥包裹）：只由控制端，只对已经不在册的那一台。 */
    "slice.purge": async ({ res, r, home, me }) => {
      if (!isController(me.role) || memberOf(home.chain, r.device)) throw fail(403, "forbidden");
      const freed = await withLock(`purge:${home.id}:${r.device}`, async () => {
        const a = await store.removeTree(store.path(home.id, "slices", r.device));
        const wrap = store.path(home.id, "wraps", r.device);
        const w = await withLock(wrap, async () => {
          const cur = await store.stat(wrap);
          return cur && (await store.remove(wrap)) ? cur.fileSize : 0;
        });
        const out = { bytes: a.bytes + w, mediaBytes: a.mediaBytes ?? 0, objects: a.objects + (w ? 1 : 0) };
        release(home, out.bytes, out.objects);
        if (out.mediaBytes) release(home, out.mediaBytes, 0, null, true);
        home.usage.slices.delete(r.device);
        return { bytes: out.bytes + out.mediaBytes, objects: out.objects };
      });
      send(res, 200, { ok: true, ...freed });
    },

    "once.put": async (x) => {
      mustOwn(x.me, x.r.device, x.r.space, x.r.name);
      const isMedia = isMediaChunkName(x.r.name);
      const status = await writeOnce(x.res, x.home, slice(x), x.body, { by: x.me.id }, x.r.device, isMedia);
    },

    "once.get": async (x) => {
      mayReadOnce(x.me, x.r.device);
      const bytes = await sendObject(x.res, slice(x), () => true);
    },

    "once.batch": async (x) => {
      mayRead(x.me, x.r.device);
      const items = {};
      const BATCH_BYTES_MAX = 8 * 1024 * 1024;
      let total = 0;
      for (const n of x.r.names) {
        const obj = await store.open(store.path(x.home.id, "slices", x.r.device, "once", n));
        if (!obj) continue;
        try {
          if (total + obj.meta.size > BATCH_BYTES_MAX) break;
          const buf = Buffer.alloc(obj.meta.size);
          if (obj.meta.size > 0) {
            await obj.fh.read(buf, 0, obj.meta.size, obj.offset);
          }
          total += obj.meta.size;
          items[n] = buf.toString("base64");
        } finally {
          await obj.fh.close();
        }
      }
      send(x.res, 200, { items });
    },

    "once.delete": async (x) => {
      mustOwn(x.me, x.r.device, x.r.space, x.r.name);
      const file = slice(x);
      await withLock(file, async () => {
        const cur = await store.stat(file);
        if (!cur || !(await store.remove(file))) throw fail(404, "not_found");
        release(x.home, cur.fileSize, 1, x.r.device, isMediaChunkName(x.r.name));
      });
      send(x.res, 200, { ok: true });
    },

    "once.gc_retain": async (x) => {
      if (x.me.id !== x.r.device || (!hasSlice(x.me.role) && !isController(x.me.role))) {
        throw fail(403, "forbidden");
      }
      let payload;
      try {
        payload = JSON.parse(x.body.toString("utf8") || "{}");
      } catch {
        throw bad("gc-retain 请求正文不是合法 JSON");
      }
      if (!Array.isArray(payload.retain_keys)) throw bad("缺少 retain_keys 数组");
      const retain = new Set();
      for (const k of payload.retain_keys) {
        if (typeof k === "string" && isMediaChunkName(k)) retain.add(k);
      }
      const graceMs =
        typeof payload.grace_ms === "number" && Number.isSafeInteger(payload.grace_ms) && payload.grace_ms >= 0
          ? payload.grace_ms
          : 7 * DAY_MS;
      const cutoff = now() - graceMs;
      const targetDevices = [x.r.device];
      if (payload.include_controllers === true && x.me.role === "desk") {
        // 多台在线/离线 desk 并存且请求方未显式声明已汇总全家的保留集时，严禁单台电脑越界盲删控制端暂存附件。
        let activeDesks = 0;
        for (const m of x.home.chain.members.values()) {
          if (m.revoked_at === null && m.role === "desk") activeDesks += 1;
        }
        if (activeDesks <= 1 || payload.union_all_desks === true) {
          for (const [id, m] of x.home.chain.members) {
            if (m.revoked_at === null && isController(m.role) && !targetDevices.includes(id)) {
              targetDevices.push(id);
            }
          }
        }
      }
      // 合并各目标控制端自己登记的 `latest/retain-chunks` 待发/未完移动附件保活集，防止电脑离线 >7 天醒来误删手机待发附图。
      const skippedDevices = new Set();
      for (const dev of targetDevices) {
        if (dev === x.r.device) continue;
        const pinObj = await store.open(store.path(x.home.id, "slices", dev, "latest", "retain-chunks"));
        if (!pinObj) continue;
        try {
          if (pinObj.meta.size > 0 && pinObj.meta.size <= 512 * 1024) {
            const buf = Buffer.alloc(pinObj.meta.size);
            await pinObj.fh.read(buf, 0, pinObj.meta.size, pinObj.offset);
            const parsed = JSON.parse(buf.toString("utf8"));
            if (Array.isArray(parsed?.keys)) {
              for (const k of parsed.keys) {
                if (typeof k === "string" && isMediaChunkName(k)) retain.add(k);
              }
            } else {
              skippedDevices.add(dev);
            }
          } else if (pinObj.meta.size > 512 * 1024) {
            skippedDevices.add(dev);
          }
        } catch {
          // 解析异常时保守跳过该控制端的跨片清理，绝不盲删。
          skippedDevices.add(dev);
        } finally {
          await pinObj.fh.close();
        }
      }
      let deleted = 0;
      let freedMediaBytes = 0;
      for (const dev of targetDevices) {
        if (skippedDevices.has(dev)) continue;
        const dir = store.path(x.home.id, "slices", dev, "once");
        let after;
        while (true) {
          const { items, more } = await store.list(dir, { after, limit: LIST_MAX, keep: () => true });
          for (const it of items) {
            after = it.name;
            if (!isMediaChunkName(it.name) || retain.has(it.name)) continue;
            if (typeof it.meta?.t === "number" && it.meta.t > cutoff) continue;
            const file = store.path(x.home.id, "slices", dev, "once", it.name);
            await withLock(file, async () => {
              const cur = await store.stat(file);
              if (cur && (typeof cur.meta?.t !== "number" || cur.meta.t <= cutoff) && (await store.remove(file))) {
                release(x.home, cur.fileSize, 1, dev, true);
                deleted += 1;
                freedMediaBytes += cur.fileSize;
              }
            });
          }
          if (!more || !items.length) break;
        }
      }
      send(x.res, 200, { ok: true, deleted, freed_media_bytes: freedMediaBytes });
    },

    "latest.put": async (x) => {
      mustOwn(x.me, x.r.device, x.r.space, x.r.name);
      await writeVersioned(x.res, x.home, slice(x), x.body, { v: x.r.v, prev: x.r.prev, by: x.me.id }, x.r.device);
    },

    "latest.get": async (x) => {
      mayRead(x.me, x.r.device);
      const bytes = await sendObject(x.res, slice(x), () => true, version);
    },

    "latest.delete": async (x) => {
      mustOwn(x.me, x.r.device, x.r.space, x.r.name);
      const file = slice(x);
      await withLock(file, async () => {
        const cur = await store.stat(file);
        if (!cur || !(await store.remove(file))) throw fail(404, "not_found");
        release(x.home, cur.fileSize, 1, x.r.device, false);
      });
      send(x.res, 200, { ok: true });
    },

    "judgment.put": async (x) => {
      if (!isController(x.me.role)) throw fail(403, "forbidden");
      const meta = { by: x.me.id, ...(x.r.to && { to: x.r.to }) };
      const status = await writeOnce(x.res, x.home, store.path(x.home.id, "judgments", x.r.name), x.body, meta);
    },

    "judgment.get": async (x) => {
      const bytes = await sendObject(x.res, store.path(x.home.id, "judgments", x.r.name), judgmentReader(x.me));
    },

    // 读钥的包裹由控制端与恢复钥写（DESIGN「谁写」那张表；恢复钥给经它接进来的那台包一份），
    // 版本一次只进一：谁也没法一步把它推到头、让它再也写不进去。
    "wrap.put": async (x) => {
      const target = memberOf(x.home.chain, x.r.device);
      const writer = isController(x.me.role) || x.me.role === "recovery";
      if (!writer || !target || !fullReader(target.role)) throw fail(403, "forbidden");
      if (x.r.v !== x.r.prev + 1) throw bad("读钥包裹的版本一次只进一（v = prev + 1）");
      const wrapAllowance = x.body.length <= WRAP_SECURITY_MAX_BYTES ? SECURITY_RESERVE_BYTES : 0;
      await writeVersioned(
        x.res,
        x.home,
        store.path(x.home.id, "wraps", x.r.device),
        x.body,
        { v: x.r.v, prev: x.r.prev, by: x.me.id },
        null,
        wrapAllowance,
      );
    },

    "wrap.get": async (x) => {
      if (x.me.id !== x.r.device || !fullReader(x.me.role)) throw fail(403, "forbidden");
      const bytes = await sendObject(x.res, store.path(x.home.id, "wraps", x.r.device), () => true, version);
    },
  };

  /**
   * `PUT /homes/<id>/chain`：拿整条链开一个家。签这个请求的必须是这条链上在册的一台；家的 id 就是链的出生记录，谁也占不了别人的。
   * 先认人再重放：签请求的那一台的公钥就在链上它自己那一条（出生或接纳）里，拿它先验请求的签名，验不过的不值得逐条验一整条链。
   */
  async function createHome(req, res, r, auth) {
    if (await getHome(r.home)) throw fail(409, "home_exists");
    if (newHomes === "closed" || (newHomes === "first" && (await store.anyHome()))) throw fail(403, "closed");
    // 三道闸都在验链之前：便宜的先挡，开成了才记进来源的账。
    if (diskLow()) throw fail(507, "disk_full");
    if (homesMax) {
      homeCount ??= (await store.homeIds()).length;
      if (homeCount >= homesMax) throw fail(503, "homes_full");
    }
    const ip = homesPerIpPerDay ? clientIp(req, trustProxy) : null;
    if (ip) {
      const t0 = now();
      const recent = (opened.get(ip) ?? []).filter((t) => t0 - t < DAY_MS);
      if (recent.length) opened.set(ip, recent);
      else opened.delete(ip);
      if (recent.length >= homesPerIpPerDay) throw fail(429, "too_many_homes", { per_day: homesPerIpPerDay });
    }
    const body = await readBody(req, Math.min(objectMax, CREATE_MAX));
    const records = parseLog(body.toString("utf8"));
    const own = records.findLast((x) => x.device === auth.device && (x.op === "genesis" || x.op === "admit"));
    if (!own) throw fail(403, "not_member");
    if (deviceIdOf(own.ed) !== auth.device || !verifyRequest(own.ed, auth, req.method, req.url, body)) throw fail(401, "unauthorized");
    consume(auth);
    const chain = replay(records);
    if (chain.home_id !== r.home) throw bad("路径里的家与链的出生记录对不上");
    if (!memberOf(chain, auth.device)) throw fail(403, "not_member");
    const text = chainText(records);
    const bytes = Buffer.byteLength(text);
    await withLock("create", async () => {
      if (await getHome(r.home)) throw fail(409, "home_exists");
      if (newHomes === "first" && (await store.anyHome())) throw fail(403, "closed");
      // 先把这个家挂上再写盘：写到一半来的请求等的是同一个家，不会从盘上另读出一份
      const home = { id: r.home, records, chain, chainBytes: bytes, usage: { bytes, mediaBytes: 0, objects: 0, slices: new Map() }, entitlement: null };
      const p = store.writeChain(r.home, text).then(() => home);
      homes.set(r.home, p);
      p.catch(() => {
        if (homes.get(r.home) === p) homes.delete(r.home);
      });
      indexRecovery(await p);
    });
    if (homeCount !== null) homeCount += 1;
    if (ip) opened.set(ip, [...(opened.get(ip) ?? []), now()]);
    log.info?.(`[pds] 新家 ${r.home.slice(0, 8)}（链长 ${chain.len}）`);
    send(res, 201, { len: chain.len, head: chain.head });
  }

  /** 这个家里在册的恢复钥记进索引。 */
  function indexRecovery(home) {
    if (!recoveryIndex) return;
    for (const [id, m] of home.chain.members) {
      if (m.role === "recovery" && m.revoked_at === null) recoveryIndex.set(id, home.id);
    }
  }

  async function recoveryHome(device) {
    if (!recoveryIndex) {
      recoveryIndex = new Map();
      for (const id of await store.homeIds()) {
        const h = await getHome(id).catch(() => null);
        if (h) indexRecovery(h);
      }
    }
    return recoveryIndex.get(device) ?? null;
  }

  /**
   * `GET /recovery/<恢复钥的设备 id>`：恢复钥自己签的这一问回它在册的那个家 `{ home }`。别人问、没有这把钥、它被撤了，
   * 一律 404：读不到的人不该知道它在不在。只回家的 id；链、包给它的读钥照常经 `/homes/<家>/…` 拿（恢复钥能读全家）。
   */
  async function findRecovery(req, res, r, auth) {
    if (auth.device !== r.device) throw fail(404, "not_found");
    const id = await recoveryHome(r.device);
    const home = id && (await getHome(id));
    const me = home && memberOf(home.chain, r.device);
    if (!me || me.role !== "recovery") throw fail(404, "not_found");
    if (!verifyRequest(me.ed, auth, req.method, req.url, Buffer.alloc(0))) throw fail(401, "unauthorized");
    send(res, 200, { home: home.id });
  }

  /**
   * `PUT /homes/<id>/entitlement`：写入发行方私钥签名的无状态配额票据（`HomeEntitlement`）。
   * 先验发行方签名再查家在不在，外部无法借此探测 `home_id`；`iat` 单调递增防旧票重放降级。
   */
  async function putEntitlement(req, res, r) {
    const body = await readBody(req, ENTITLEMENT_MAX);
    let raw;
    try {
      raw = JSON.parse(body.toString("utf8"));
    } catch {
      throw bad("配额票据不是合法 JSON");
    }
    const checked = verifyEntitlement(raw, issuers);
    if (checked.error) throw fail(401, "invalid_entitlement", { why: checked.error });
    const ent = checked.value;
    if (ent.home !== r.home) throw bad("路径里的家与票据里的 home 对不上");

    await withLock(`entitlement:${r.home}`, async () => {
      const home = await getHome(r.home);
      if (!home) throw fail(404, "no_home");
      const cur = home.entitlement;
      if (cur) {
        if (ent.iat < cur.iat) throw fail(409, "stale_entitlement", { iat: cur.iat });
        if (ent.iat === cur.iat) {
          if (ent.sig === cur.sig) return;
          throw fail(409, "stale_entitlement", { iat: cur.iat });
        }
      }
      await store.writeEntitlement(home.id, `${JSON.stringify(ent)}\n`);
      home.entitlement = ent;
    });
    log.info?.(`[pds] 配额票据已更新 ${r.home.slice(0, 8)} -> ${ent.plan}（quota=${ent.quota}）`);
    send(res, 200, { ok: true, plan: ent.plan, quota: ent.quota, media_quota: ent.media_quota, exp: ent.exp });
  }

  async function handle(req, res) {
    try {
      const r = route(req.method, req.url);
      if (r.op === "healthz") return send(res, 200, { ok: true, v: PROTOCOL });
      if (r.op === "entitlement.put") return await putEntitlement(req, res, r);
      const auth = parseAuthorization(req.headers.authorization);
      if (!auth) throw fail(401, "unauthorized");
      const t = now();
      if (Math.abs(t - auth.t) > skewMs) throw fail(401, "clock", { now: t });
      if (r.op === "recovery.find") return await findRecovery(req, res, r, auth);
      if (r.op === "chain.create") return await createHome(req, res, r, auth);
      if (r.op.startsWith("v2.")) {
        const ownerHomeId =
          r.op === "v2.keyring.put" && r.prev === 0 ? r.home : projectsV2.getProjectOwnerHomeId(r.projId);
        if (!ownerHomeId) throw fail(404, "not_found");
        const home = await getHome(ownerHomeId);
        if (!home) throw fail(404, "no_home");
        if (!memberOf(home.chain, auth.device)) throw fail(403, "not_member");
        const body = await readBody(req, objectMax);
        const me = memberOf(home.chain, auth.device);
        if (!me) throw fail(403, "not_member");
        if (!verifyRequest(me.ed, auth, req.method, req.url, body)) throw fail(401, "unauthorized");
        if (req.method !== "GET") consume(auth);
        return await projectsV2.handleAuthenticated(r, auth, req, res, body);
      }
      const home = await getHome(r.home);
      if (!home) throw fail(404, "no_home");
      // 说不出一个在册的 id 的请求，不收它的正文
      if (!memberOf(home.chain, auth.device)) throw fail(403, "not_member");
      const body = await readBody(req, r.op === "chain.append" ? Math.min(objectMax, APPEND_MAX) : objectMax);
      // 收正文的这一会儿链可能又长了一截（比如刚撤了它）：按此刻的链再认一次
      const me = memberOf(home.chain, auth.device);
      if (!me) throw fail(403, "not_member");
      if (!verifyRequest(me.ed, auth, req.method, req.url, body)) throw fail(401, "unauthorized");
      if (req.method !== "GET") consume(auth);
      if (r.op.startsWith("ledger.")) {
        return await ledgerV1.handleAuthenticated(r, home, me, res, body);
      }
      await OPS[r.op]({ req, res, r, home, me, body });
    } catch (e) {
      if (res.headersSent) {
        // 正文发到一半：对方断了，或者盘读坏了。都只能断开。
        if (e?.code !== "ERR_STREAM_PREMATURE_CLOSE") log.error?.(`[pds] 回到一半出错：${e?.stack ?? e}`);
        res.destroy();
      } else if (e instanceof HttpError) {
        send(res, e.status, { code: e.code, ...e.extra }, e.status === 413 ? { connection: "close" } : {});
      } else if (e instanceof ChainError) {
        send(res, 422, { code: "bad_chain", why: e.message });
      } else {
        log.error?.(`[pds] ${req.method} ${req.url?.split("?")[0]}：${e?.stack ?? e}`);
        send(res, 500, { code: "internal" });
      }
    }
  }

  return {
    handle,
    projectsV2,
    ledgerV1,
    close: () => {
      projectsV2.close();
      ledgerV1.close();
    },
  };
}

export async function startServer({ port = 8790, host = "127.0.0.1", log = console, ...opts } = {}) {
  const pds = createPds({ log, ...opts });
  const server = createServer((req, res) => void pds.handle(req, res));
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, resolve);
  });
  const addr = server.address();
  log.info?.(`[pds] 监听 http://${host}:${addr.port}（/healthz 可探活），目录 ${opts.dir}`);
  return {
    server,
    port: addr.port,
    projectsV2: pds.projectsV2,
    ledgerV1: pds.ledgerV1,
    close: () =>
      new Promise((resolve) =>
        server.close(() => {
          pds.close();
          resolve();
        }),
      ),
  };
}

function envInt(name, fallback) {
  const v = process.env[name];
  if (v === undefined || v === "") return fallback;
  const n = Number(v);
  if (!Number.isSafeInteger(n) || n <= 0) throw new Error(`${name} 必须是正整数，不是 ${v}`);
  return n;
}

/** 同 `envInt`，但 0 也收（「不设」）。 */
function envCount(name, fallback) {
  const v = process.env[name];
  if (v === undefined || v === "") return fallback;
  const n = Number(v);
  if (!Number.isSafeInteger(n) || n < 0) throw new Error(`${name} 必须是非负整数，不是 ${v}`);
  return n;
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  Promise.resolve()
    .then(() =>
      startServer({
        port: envInt("PORT", 8790),
        host: process.env.HOST || "127.0.0.1",
        dir: process.env.PDS_DIR || "data",
        quotaBytes: envInt("PDS_QUOTA_BYTES", 2 * 1024 ** 3),
        mediaQuotaBytes: envCount("PDS_MEDIA_QUOTA_BYTES", 8 * 1024 ** 3),
        agentSliceQuotaBytes: envCount("PDS_AGENT_SLICE_QUOTA_BYTES", 256 * 1024 ** 2),
        objectMax: envInt("PDS_OBJECT_MAX", 16 * 1024 ** 2),
        newHomes: process.env.PDS_NEW_HOMES || "first",
        skewMs: envInt("PDS_SKEW_MS", 5 * 60_000),
        homesPerIpPerDay: envCount("PDS_HOMES_PER_IP_PER_DAY", 0),
        homesMax: envCount("PDS_HOMES_MAX", 0),
        // 缺省也留 1 GiB：哪一台都不该被写到一个字节不剩。
        minFreeBytes: envCount("PDS_MIN_FREE_BYTES", 1024 ** 3),
        issuerPubs: process.env.PDS_ISSUER_PUB || "",
        trustProxy: process.env.TRUST_PROXY === "1" || process.env.TRUST_PROXY === "true",
      }),
    )
    .then((srv) => {
      for (const sig of ["SIGINT", "SIGTERM"]) process.once(sig, () => void srv.close().then(() => process.exit(0)));
    })
    .catch((e) => {
      console.error(e);
      process.exit(1);
    });
}
