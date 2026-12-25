#!/usr/bin/env node
// Roviix 中继核验设备签名，转发加密信封，按过期时间暂存消息，并按需唤醒手机。
//
// 保管（信箱）是可靠投递唯一的主人：一帧到了中继就替收件人留着，收件人在线就当场送、连上来就把积压的按序送过去，
// 收件人 ack 到哪一条就删到哪一条，到了 `exp`（发件人写在信封上的到期时刻，缺省一刻钟）就丢。`exp: 0` 是临时帧——
// 只在对方在线时送、从不保管。
// 信箱达到上限时，消息可能被丢弃。设备还需自行核对操作结果。
//
// 落盘：推送 token（PUSH_TOKENS_FILE）与信箱（MAILBOX_FILE）各可选地落一个 JSON 文件，不给就只在内存里。
// token 要活过重启：手机被 iOS 挂起后只有推送能叫醒它、它才会重新连上来登记，丢了 token 等于丢了叫醒它的钥匙。
// 信箱要活过重启：不然重启那几秒里替人保管的决定就没了。两个文件都是标脏 + 攒一下异步写，退出前同步写一次。
//
// 谁都能连上来签一对新钥匙冒充一台设备，所以每一层都有封顶（DEFAULT_LIMITS）：每台设备的信箱、全局的收件人数与字节、
// 同一个 IP 的连接数、每条连接的帧速率。超了怎么处理写在各自的注释里，一句话：宁可丢最旧的、拒这一帧，不让内存长。
//
// 版本：`welcome` 带 `v`（这台中继说的协议版本）与 `caps`（它实际开着的能力，/healthz 上也有）。
// `hello` 里的 `v` 可有可无：daemon、App 与 Mac 壳都不带（端到端的版本写在每一帧密文里的 `p`），不带按 0 记、照常握手
// ——版本从来不是拒绝的理由。读不懂的帧一律丢掉、只计数。
//
// 日志里设备 id 一律只留前 8 位：够对上一条连接，仍须限制日志访问。
// 协议见 README.md 与随附的 spec/ 信任层契约。

import { createServer, request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { connect as h2connect } from "node:http2";
import { connect as netConnect, createServer as createNetServer } from "node:net";
import { createHash, createHmac, createPrivateKey, createPublicKey, randomBytes, sign as cryptoSign, verify as edVerify } from "node:crypto";
import { readFileSync, renameSync, writeFileSync } from "node:fs";
import { rename, unlink, writeFile } from "node:fs/promises";
import { WebSocketServer } from "ws";


const PORT = Number(process.env.PORT ?? 8787);
const HOST = process.env.HOST ?? "0.0.0.0";
const DOOR_PORT =
  process.env.DOOR_PORT !== undefined && process.env.DOOR_PORT !== "" ? Number(process.env.DOOR_PORT) : null;
const DOOR_DOMAIN = process.env.DOOR_DOMAIN
  ? process.env.DOOR_DOMAIN.trim().toLowerCase().replace(/^\.+|\.+$/g, "")
  : null;
const TURN_URLS = process.env.TURN_URLS || process.env.TURN_URL || "";
const TURN_SECRET = process.env.TURN_SECRET || "";
const TURN_TTL_SECS = Math.max(300, Math.min(7 * 86_400, Number(process.env.TURN_TTL_SECS || 43_200) || 43_200));
const TURN_TLS_UPSTREAM = process.env.TURN_TLS_UPSTREAM || null;
const TURN_TLS_HOST = process.env.TURN_TLS_HOST
  ? process.env.TURN_TLS_HOST.trim().toLowerCase().replace(/^\.+|\.+$/g, "")
  : null;
const TURN_TLS_PORT =
  process.env.TURN_TLS_PORT !== undefined && process.env.TURN_TLS_PORT !== ""
    ? Number(process.env.TURN_TLS_PORT)
    : 443;

function parseUpstreamEndpoint(raw) {
  if (!raw) return null;
  if (typeof raw === "object" && typeof raw.host === "string" && Number.isInteger(raw.port)) {
    return raw.port > 0 && raw.port <= 65535 ? { host: raw.host, port: raw.port } : null;
  }
  if (typeof raw !== "string") return null;
  const s = raw.trim();
  if (!s) return null;
  if (/^\d+$/.test(s)) {
    const port = Number(s);
    return port > 0 && port <= 65535 ? { host: "127.0.0.1", port } : null;
  }
  if (s.startsWith("[")) {
    const close = s.indexOf("]");
    if (close < 0 || s[close + 1] !== ":") return null;
    const host = s.slice(1, close);
    const port = Number(s.slice(close + 2));
    return host && Number.isInteger(port) && port > 0 && port <= 65535 ? { host, port } : null;
  }
  const idx = s.lastIndexOf(":");
  if (idx <= 0) return null;
  const host = s.slice(0, idx).trim();
  const port = Number(s.slice(idx + 1));
  return host && Number.isInteger(port) && port > 0 && port <= 65535 ? { host, port } : null;
}

function parseTurnUrls(raw) {
  if (Array.isArray(raw)) {
    return raw
      .map((u) => (typeof u === "string" ? u.trim() : ""))
      .filter((u) => /^(turns?|stuns?):/i.test(u));
  }
  if (typeof raw !== "string" || !raw.trim()) return [];
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter((u) => /^(turns?|stuns?):/i.test(u));
}

/**
 * 归一化并补齐防封锁 TURN 传输列表：
 * 1. 裸 `turn:host:port`（未显式指定 `?transport=`）自动展开为 `?transport=udp` 与 `?transport=tcp`；
 * 2. 若配置了 443 TLS 穿透域名（`tlsHost`，如 `turn.<doorDomain>` 或 `TURN_TLS_HOST`）且列表中尚无 `turns:`，
 *    自动追加 `turns:<tlsHost>:<tlsPort>?transport=tcp`，供严格封禁全部 UDP 的企业/校园/酒店网络走 TCP 443 TLS 穿透。
 */
export function expandTurnUrls(raw, { tlsHost = null, tlsPort = 443 } = {}) {
  const base = parseTurnUrls(raw);
  if (!base.length) return [];
  const out = [];
  const pushUnique = (u) => {
    if (u && !out.includes(u)) out.push(u);
  };
  for (const u of base) {
    if (/^turn:/i.test(u) && !u.includes("?")) {
      pushUnique(`${u}?transport=udp`);
      pushUnique(`${u}?transport=tcp`);
    } else {
      pushUnique(u);
    }
  }
  const cleanTlsHost =
    typeof tlsHost === "string" && tlsHost.trim() ? tlsHost.trim().toLowerCase().replace(/^\.+|\.+$/g, "") : null;
  if (cleanTlsHost && !out.some((u) => /^turns:/i.test(u))) {
    const portSuffix = Number.isInteger(tlsPort) && tlsPort > 0 && tlsPort <= 65535 ? `:${tlsPort}` : ":443";
    pushUnique(`turns:${cleanTlsHost}${portSuffix}?transport=tcp`);
  }
  return out;
}

/**
 * 签发限时动态 TURN 临时凭证（兼容 coturn `use-auth-secret` / RFC 5389 REST API）：
 * `username = "<unix_exp>:<device_id[..12]>"`，`credential = base64(HMAC-SHA1(secret, username))`。
 * 不落盘、不含任何用户明文身份，过期自动失效。
 */
export function issueTurnIceServers(
  { urls, secret, ttlSecs = 43_200, tlsHost = null, tlsPort = 443 },
  verifiedDeviceId,
  nowMs = Date.now(),
) {
  const cleanUrls = expandTurnUrls(urls, { tlsHost, tlsPort });
  const cleanSecret = typeof secret === "string" ? secret.trim() : "";
  if (!cleanUrls.length || !cleanSecret || typeof verifiedDeviceId !== "string" || !verifiedDeviceId) {
    return [];
  }
  const safeTtl = Math.max(300, Math.min(7 * 86_400, Math.floor(Number(ttlSecs) || 43_200)));
  const exp = Math.floor(nowMs / 1000) + safeTtl;
  const tag = verifiedDeviceId.slice(0, 12).replace(/[^a-zA-Z0-9_-]/g, "") || "dev";
  const username = `${exp}:${tag}`;
  const credential = createHmac("sha1", cleanSecret).update(username).digest("base64");
  return [{ urls: cleanUrls, username, credential, exp }];
}
const HANDSHAKE_MS = 10_000;
const PUSH_COOLDOWN_MS = 15_000;
/** 一台电脑正替一部手机改着锁屏卡时掉了线，这么久还没回来：那张卡写成「这是 12:34 的样子」（`orphaned`）。 */
const ACTIVITY_ORPHAN_MS = 45_000;
/** 带叫醒提示的帧交给了一条前台连接、这么久没等到收件人 ack：当那条连接是死的，照没人在线推一次。 */
const WAKE_UNACKED_MS = 4_000;
/** 两台电脑抢同一张锁屏卡时，占着它的那台这么久没再改过，就让后来的那台接手。 */
const ACTIVITY_OWNER_TTL_MS = 10 * 60_000;
/** 同一部手机上两次不急的改之间至少隔这么久（daemon 自己也攒着；这里只是底）。 */
const ACTIVITY_MIN_GAP_MS = 1_000;
/** 锁屏上那张卡近这么久里还被电脑改过，才把一张新来的卡改进它（不另起一张）：再久，它多半已经被划掉了。 */
const ACTIVITY_DRIVEN_TTL_MS = 20 * 60_000;
const plainObject = (v) => (v && typeof v === "object" && !Array.isArray(v) ? v : null);
const PUSH_TOKENS_FILE = process.env.PUSH_TOKENS_FILE || null;
const MAILBOX_FILE = process.env.MAILBOX_FILE || null;
/** 这台中继说的协议版本，进 `welcome.v` 与 /healthz。 */
export const PROTOCOL_VERSION = 1;
/** 前面有反向代理时才信 `X-Forwarded-For`：不然谁都能自称任意 IP，按 IP 的连接数上限就是摆设。 */
const TRUST_PROXY = process.env.TRUST_PROXY === "1" || process.env.TRUST_PROXY === "true";
/** 信封上没写 `exp` 时替人保管多久；写了也不超过三天（72 小时）：电脑合盖过周末时，手机签出的已读、裁决与开关照样在中继信箱里等着，醒来即达。 */
const MAILBOX_DEFAULT_TTL_MS = 15 * 60_000;
const MAILBOX_MAX_TTL_MS = 72 * 3600_000;
/**
 * 每一层的封顶。谁都能连上来签一对新钥匙冒充一台设备，所以每一层都得有个头；
 * 想调整就整份传给 `createRelay({ limits })`。
 */
export const DEFAULT_LIMITS = {
  /** 每台设备的信箱：条数与字节，满了丢最旧的。审批帧一两 KB，1 MiB 够装几百条。 */
  mailboxPerDevice: 256,
  mailboxBytesPerDevice: 1 << 20,
  /**
   * 全局：有信箱的收件人数与总字节（生产节点可经 RELAY_MAILBOX_RECIPIENTS / RELAY_MAILBOX_TOTAL_BYTES 调大）。
   * 满了先清过期信箱。若新收件人已登记推送凭证，可腾出一个未登记推送且离线的信箱。
   */
  mailboxRecipients: Number(process.env.RELAY_MAILBOX_RECIPIENTS ?? 1024),
  mailboxTotalBytes: Number(process.env.RELAY_MAILBOX_TOTAL_BYTES ?? (16 << 20)),
  /** 同一个公网 IP 最多同时关联多少个离线信箱收件人（防单机脚本零成本占满全局槽位长达 72 小时）。 */
  mailboxRecipientsPerIp: Number(process.env.RELAY_MAILBOX_PER_IP ?? 32),
  /** 单台设备在 hello.peers 里最多声明多少个配对设备，及全局最多记住多少台过客设备的 peers 关系（防随机密钥刷爆内存与磁盘）。 */
  peersPerDevice: 64,
  knownDevices: Number(process.env.RELAY_KNOWN_DEVICES ?? 16384),
  /** 同一个 IP 的并发连接数。认不出 IP（本机来的、或前面有代理却没开 TRUST_PROXY）就不限——认不出就没法按它限。 */
  connectionsPerIp: 64,
  /**
   * 每条连接的帧速率：一只令牌桶，每分钟补 `framesPerMinute` 个、至多攒 `framesBurst` 个（只给了前一个就照它攒）。
   * 超了丢这一帧、不断连接（断连接会让一个 bug 变成拒绝服务），并回发件人一声 `rate`（一秒至多一声）：它知道丢了才慢得下来。
   * 额度同时覆盖流式消息、确认和控制帧。
   */
  framesPerMinute: 6000,
  framesBurst: 1200,
  /**
   * 一帧最多多少字节（daemon `roviix_relay::FRAME_MAX` 是同一个数）。超了丢这一帧、回发件人一句 `too_big`，不断连接。
   * WebSocket 层另有更高的硬上限。
   */
  frameBytes: 256 * 1024,
  /** 一对（收件人、发件人）至多替它留这么多封可丢的（`pri: 1`，比如一轮收口时的「一眼」）：多了丢那一对里最旧的一封。 */
  lossyPerSender: 32,
  /** 每台设备在密文门（SNI 透传口）上最多同时挂多少条并发 TCP 流；超了直接掐新连进来的 socket。 */
  doorConnsPerDevice: 32,
  /** 一条密文门 TCP 流多久没有字节往来就收掉。 */
  doorIdleMs: 90_000,
  /** 窥探 TLS ClientHello 最多攒多少字节、等多久：过了还没认出 SNI 就直接断开。 */
  doorHelloBytes: 16 * 1024,
  doorHelloMs: 5_000,
  /** 一帧 `door_data` 最多装多少字节密文（base64 后约 64 KB，远低于 `frameBytes`）。 */
  doorChunkBytes: 48 * 1024,
  /** 设备 WebSocket 待发缓冲超过这么多字节时暂停读入站 TCP 流，形成端到端背压。 */
  doorWsHighWater: 2 << 20,
};

/**
 * 信封上两样可选的明文（DESIGN「一帧能不能到」）：
 * - `slot`：同一个（收件人、发件人、slot）的新一封压过信箱里的旧一封（同一条会话的「一眼」只留最新的）。名字由两端用链路钥算，
 *   中继认不出是哪条会话；只认 `[A-Za-z0-9_-]{1,64}`，别的当没写。
 * - `pri`：`0` 临时（不进信箱，同 `exp: 0`）；`1` 可丢——信箱满了先丢它们，等你批的卡与写不被它们挤掉；不写或别的数照旧。
 * 不带这两样的帧照今天的规矩：按到达顺序，满了丢最旧的一封。
 */
const slotOf = (env) => (typeof env?.slot === "string" && /^[A-Za-z0-9_-]{1,64}$/.test(env.slot) ? env.slot : null);
const isLossy = (env) => env?.pri === 1;
/** WebSocket 层的硬顶，只是内存的闸：超了 `ws` 会掐连接，所以它要比 `frameBytes` 大得多，正常的大帧走到应用层再丢。 */
const WS_MAX_PAYLOAD = 1 << 20;
// 推送直连 APNs（普通推送与锁屏卡的 push-to-start）：三个都给了才开；不给就一样都不推，手机只在连着时收得到。
const APNS = process.env.APNS_KEY_FILE
  ? {
      keyFile: process.env.APNS_KEY_FILE,
      keyId: process.env.APNS_KEY_ID,
      teamId: process.env.APNS_TEAM_ID,
      bundleId: process.env.APNS_BUNDLE_ID ?? "ai.roviix.app",
      host: process.env.APNS_HOST ?? "https://api.push.apple.com",
    }
  : null;

function loadFcmConfig() {
  if (process.env.FCM_SERVICE_ACCOUNT_FILE) {
    try {
      const sa = JSON.parse(readFileSync(process.env.FCM_SERVICE_ACCOUNT_FILE, "utf8"));
      if (sa?.project_id && sa?.client_email && sa?.private_key) {
        return {
          projectId: sa.project_id,
          clientEmail: sa.client_email,
          privateKey: sa.private_key,
          tokenUri: sa.token_uri || "https://oauth2.googleapis.com/token",
          host: process.env.FCM_HOST ?? "https://fcm.googleapis.com",
        };
      }
    } catch {
      return null;
    }
  }
  if (process.env.FCM_PROJECT_ID && process.env.FCM_CLIENT_EMAIL && process.env.FCM_PRIVATE_KEY_FILE) {
    return {
      projectId: process.env.FCM_PROJECT_ID,
      clientEmail: process.env.FCM_CLIENT_EMAIL,
      privateKey: readFileSync(process.env.FCM_PRIVATE_KEY_FILE, "utf8"),
      tokenUri: process.env.FCM_TOKEN_URI ?? "https://oauth2.googleapis.com/token",
      host: process.env.FCM_HOST ?? "https://fcm.googleapis.com",
    };
  }
  return null;
}

// Android 零明文推送：支持 FCM HTTP v1 高优 Data Message（仅传原样密文信封与类型码）与免 GMS 的 UnifiedPush 直推。
const FCM = loadFcmConfig();
const ALLOW_UNIFIED_PUSH = process.env.UNIFIED_PUSH !== "0" && process.env.UNIFIED_PUSH !== "false";
const DEVICE_WAKE_URL = process.env.DEVICE_WAKE_URL || null;
const DEVICE_WAKE_SECRET = process.env.DEVICE_WAKE_SECRET || "";
const DEVICE_WAKE_COOLDOWN_MS = 5_000;

/**
 * 离线设备零明文唤醒钩子：仅传递收件设备 ID（`device_id`）与触发原因，绝不携带任何信封密文或元数据。
 * 若配置了共享密钥，按 `roviix-internal-v1:<ts>:<body>` 附带 `x-roviix-internal-ts` 与 `x-roviix-internal-sig`。
 */
export async function wakeDeviceByWebhook({ url, secret = "" }, { deviceId }, now = Date.now()) {
  if (!url || !deviceId) return;
  const body = Buffer.from(JSON.stringify({ device_id: deviceId, reason: "envelope" }), "utf8");
  const headers = {
    "content-type": "application/json",
    "content-length": String(body.length),
  };
  if (secret) {
    const ts = String(now);
    const keyBuf = /^[0-9a-f]{64}$/i.test(secret.trim())
      ? Buffer.from(secret.trim(), "hex")
      : Buffer.from(secret, "utf8");
    const sig = createHmac("sha256", keyBuf).update(`roviix-internal-v1:${ts}:`).update(body).digest("hex");
    headers["x-roviix-internal-ts"] = ts;
    headers["x-roviix-internal-sig"] = sig;
  }
  const u = new URL(url);
  const reqFn = u.protocol === "https:" ? httpsRequest : httpRequest;
  await new Promise((resolve, reject) => {
    const req = reqFn(u, { method: "POST", headers }, (res) => {
      res.resume();
      res.on("end", () => {
        if (res.statusCode && res.statusCode >= 200 && res.statusCode < 300) resolve();
        else reject(new Error(`wake webhook http ${res.statusCode}`));
      });
    });
    req.on("error", reject);
    req.setTimeout(4_000, () => req.destroy(new Error("wake webhook timeout")));
    req.end(body);
  });
}
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

/** device_id = hex(sha256(ed25519_pub))[..32]，与 daemon / 手机一致。 */
export function deviceId(pubRaw) {
  return createHash("sha256").update(pubRaw).digest("hex").slice(0, 32);
}

/**
 * 确定性密文门前缀：`d-` + sha256(`roviix-door-v1:<verified_device_id>:<salt>`)[..24]。
 * 由已通过 Ed25519 握手的设备 id 与本机 `door.json` 的随机盐共同决定：重启不变、不可抢注、换盐即轮换。
 */
export function deriveDoorSlug(verifiedDeviceId, salt) {
  return `d-${createHash("sha256").update(`roviix-door-v1:${verifiedDeviceId}:${salt}`).digest("hex").slice(0, 24)}`;
}

/**
 * 零依赖解析 TLS 1.2 / 1.3 `ClientHello` 的 SNI（RFC 6066 §3）与 ALPN（RFC 7301 §3.1），绝不改动原字节。
 * 支持跨多个 `0x16` TLSPlaintext 记录分片的后量子混合密钥（如 X25519MLKEM768）大握手包。
 *
 * @param {Buffer} buf
 * @param {number} [maxBytes]
 * @returns {{ status: "need_more" } | { status: "invalid" } | { status: "ok", sni: string | null, alpn: string[] }}
 */
export function parseTlsClientHello(buf, maxBytes = 16 * 1024) {
  if (!Buffer.isBuffer(buf) || buf.length === 0) return { status: "need_more" };
  let recOff = 0;
  const frags = [];
  let hsTotal = 0;
  let hsNeeded = null;
  while (hsNeeded === null || hsTotal < hsNeeded) {
    if (buf.length < recOff + 5) return { status: "need_more" };
    if (buf[recOff] !== 0x16 || buf[recOff + 1] !== 0x03 || buf[recOff + 2] > 0x04) {
      return { status: "invalid" };
    }
    const fragLen = buf.readUInt16BE(recOff + 3);
    if (fragLen === 0 || fragLen > 16384 || hsTotal + fragLen > maxBytes + 4) {
      return { status: "invalid" };
    }
    if (buf.length < recOff + 5 + fragLen) {
      return recOff + 5 + fragLen > maxBytes + 32 ? { status: "invalid" } : { status: "need_more" };
    }
    const frag = buf.subarray(recOff + 5, recOff + 5 + fragLen);
    frags.push(frag);
    hsTotal += frag.length;
    recOff += 5 + fragLen;
    if (hsNeeded === null && hsTotal >= 4) {
      const head = frags.length === 1 ? frags[0] : Buffer.concat(frags, hsTotal);
      if (head[0] !== 0x01) return { status: "invalid" };
      const bodyLen = (head[1] << 16) | (head[2] << 8) | head[3];
      if (bodyLen < 38 || bodyLen > maxBytes) return { status: "invalid" };
      hsNeeded = 4 + bodyLen;
    }
  }
  const hs = frags.length === 1 ? frags[0] : Buffer.concat(frags, hsTotal);
  const bodyLen = (hs[1] << 16) | (hs[2] << 8) | hs[3];
  const body = hs.subarray(4, 4 + bodyLen);
  // client_version (2) + random (32)
  let p = 34;
  if (p + 1 > body.length) return { status: "invalid" };
  const sidLen = body[p];
  p += 1 + sidLen;
  if (p + 2 > body.length) return { status: "invalid" };
  const csLen = body.readUInt16BE(p);
  if (csLen === 0 || csLen % 2 !== 0) return { status: "invalid" };
  p += 2 + csLen;
  if (p + 1 > body.length) return { status: "invalid" };
  const compLen = body[p];
  if (compLen === 0) return { status: "invalid" };
  p += 1 + compLen;
  if (p === body.length) return { status: "ok", sni: null, alpn: [] };
  if (p + 2 > body.length) return { status: "invalid" };
  const extTotal = body.readUInt16BE(p);
  p += 2;
  if (p + extTotal > body.length) return { status: "invalid" };
  const extEnd = p + extTotal;
  let sni = null;
  const alpn = [];
  while (p < extEnd) {
    if (p + 4 > extEnd) return { status: "invalid" };
    const extType = body.readUInt16BE(p);
    const extLen = body.readUInt16BE(p + 2);
    p += 4;
    if (p + extLen > extEnd) return { status: "invalid" };
    const ext = body.subarray(p, p + extLen);
    p += extLen;
    if (extType === 0x0000) {
      if (ext.length < 2) return { status: "invalid" };
      const listLen = ext.readUInt16BE(0);
      if (2 + listLen > ext.length) return { status: "invalid" };
      let q = 2;
      while (q < 2 + listLen) {
        if (q + 3 > 2 + listLen) return { status: "invalid" };
        const nameType = ext[q];
        const nameLen = ext.readUInt16BE(q + 1);
        q += 3;
        if (q + nameLen > 2 + listLen) return { status: "invalid" };
        if (nameType === 0x00 && nameLen > 0 && sni === null) {
          const rawName = ext.subarray(q, q + nameLen).toString("ascii").toLowerCase();
          if (/^[a-z0-9.-]+$/.test(rawName) && !rawName.startsWith(".") && !rawName.endsWith(".")) {
            sni = rawName;
          }
        }
        q += nameLen;
      }
    } else if (extType === 0x0010) {
      if (ext.length < 2) return { status: "invalid" };
      const listLen = ext.readUInt16BE(0);
      if (2 + listLen > ext.length) return { status: "invalid" };
      let q = 2;
      while (q < 2 + listLen) {
        const protoLen = ext[q];
        q += 1;
        if (protoLen === 0 || q + protoLen > 2 + listLen) return { status: "invalid" };
        alpn.push(ext.subarray(q, q + protoLen).toString("utf8"));
        q += protoLen;
      }
    }
  }
  return { status: "ok", sni, alpn };
}

export function verifyHello(nonce, pubB64, sigB64, id) {
  let pub, sig;
  try {
    pub = Buffer.from(pubB64, "base64url");
    sig = Buffer.from(sigB64, "base64url");
  } catch {
    return false;
  }
  if (pub.length !== 32 || sig.length !== 64) return false;
  if (deviceId(pub) !== id) return false;
  const key = createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, pub]),
    format: "der",
    type: "spki",
  });
  const msg = Buffer.concat([Buffer.from("roviix-relay-hello-v1"), Buffer.from(nonce)]);
  try {
    return edVerify(null, msg, key, sig);
  } catch {
    return false;
  }
}

const PUSH_TEXT = {
  permission: "有一条待审批",
  idle: "有会话在等你",
  elicitation: "它有个问题要问你",
};

const needsDecision = (kind) => kind === "permission" || kind === "elicitation";
const genericPushBody = (kind) => Object.hasOwn(PUSH_TEXT, kind) ? PUSH_TEXT[kind] : PUSH_TEXT.permission;

function apnsLocalizedAlert({ body, locKey }, defaultKey) {
  const key = locKey || (body ? null : defaultKey);
  return { title: "Roviix", ...(key ? { "loc-key": key } : {}), ...(body ? { body } : {}) };
}

/** 日志里的设备 id 只留前 8 位：够对上一条连接，不够把几处日志拼成一台设备的活动轨迹。 */
const short = (id) => `${String(id).slice(0, 8)}…`;

/**
 * 这条连接算在谁头上。前面有反向代理时（Caddy / Cloudflare）socket 上看到的是代理的地址，
 * 得看 `X-Forwarded-For` 的第一段——但只在 `trustProxy` 打开时看，否则谁都能自称任意 IP。
 * 认不出（没有 req、或看到的是本机地址而又没开 trustProxy）就返回 null：认不出就不按 IP 限，
 * 不能把「一个代理后面的所有设备」当成一个人。
 */
export function clientIp(req, trustProxy) {
  if (!req) return null;
  if (trustProxy) {
    const xff = req.headers?.["x-forwarded-for"];
    const first = (Array.isArray(xff) ? xff[0] : xff)?.split(",")[0]?.trim();
    if (first) return first;
  }
  const addr = req.socket?.remoteAddress ?? null;
  if (!addr) return null;
  if (!trustProxy && (addr === "127.0.0.1" || addr === "::1" || addr === "::ffff:127.0.0.1")) return null;
  return addr;
}

/**
 * 一个「标脏 → 攒一下异步写 → 退出前同步写一次」的落盘器。写盘不该挡住转发：信箱每帧一进一出，
 * 同步写会把每一帧都变成一次磁盘往返。
 *
 * 同一时刻只有一个写在飞；写的过程里又被标脏就在这次写完后再写一遍。先写 `.tmp` 再 rename，
 * 读的人要么看到旧的整份、要么看到新的整份。`gen` 是给 `flushSync` 用的：它抢在一个在飞的异步写之前
 * 落了更新的一份，那个异步写就不许再把旧数据盖回去。
 */
function makeWriter(file, snapshot, onError, delayMs) {
  let dirty = false;
  let writing = false;
  let timer = null;
  let gen = 0;
  let seq = 0;
  const write = async () => {
    if (writing) return;
    writing = true;
    try {
      while (dirty) {
        dirty = false;
        const mine = ++gen;
        const tmp = `${file}.${++seq}.tmp`;
        await writeFile(tmp, JSON.stringify(snapshot()));
        if (mine !== gen) {
          // 这中间 flushSync 落了更新的一份：这份已经过时，扔掉。
          await unlink(tmp).catch(() => {});
          continue;
        }
        await rename(tmp, file);
      }
    } catch (e) {
      onError(e);
    } finally {
      writing = false;
    }
  };
  return {
    mark() {
      dirty = true;
      if (timer) return;
      timer = setTimeout(() => {
        timer = null;
        void write();
      }, delayMs);
      timer.unref?.();
    },
    /** 退出 / 关服务前：同步写一次，最后落地的是这一份。 */
    flushSync() {
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      if (!dirty && !writing) return;
      dirty = false;
      gen++;
      try {
        const tmp = `${file}.${++seq}.tmp`;
        writeFileSync(tmp, JSON.stringify(snapshot()));
        renameSync(tmp, file);
      } catch (e) {
        onError(e);
      }
    },
  };
}

export function createRelay({
  log = console,
  pushLiveActivity = APNS ? (args) => apnsPushToStart(APNS, args) : null,
  pushActivityUpdate = APNS ? (args) => apnsActivityUpdate(APNS, args) : null,
  pushAlert = APNS ? (args) => apnsAlert(APNS, args) : null,
  pushFcm = FCM ? (args) => fcmDataAlert(FCM, args) : null,
  pushFcmActivity = FCM ? (args) => fcmActivityUpdate(FCM, args) : null,
  pushUnified = ALLOW_UNIFIED_PUSH ? (args) => unifiedPushSend(args) : null,
  wakeDevice = DEVICE_WAKE_URL
    ? (args) => wakeDeviceByWebhook({ url: DEVICE_WAKE_URL, secret: DEVICE_WAKE_SECRET }, args)
    : null,
  deviceWakeCooldownMs = DEVICE_WAKE_COOLDOWN_MS,
  pushCooldownMs = PUSH_COOLDOWN_MS,
  activityOrphanMs = ACTIVITY_ORPHAN_MS,
  wakeUnackedMs = WAKE_UNACKED_MS,
  pushTokensFile = PUSH_TOKENS_FILE,
  mailboxFile = MAILBOX_FILE,
  mailboxDefaultTtlMs = MAILBOX_DEFAULT_TTL_MS,
  doorDomain = DOOR_DOMAIN,
  turnUrls = TURN_URLS,
  turnSecret = TURN_SECRET,
  turnTtlSecs = TURN_TTL_SECS,
  turnTlsUpstream = TURN_TLS_UPSTREAM,
  turnTlsHost = TURN_TLS_HOST,
  turnTlsPort = TURN_TLS_PORT,
  limits: limitOverrides = null,
  trustProxy = TRUST_PROXY,
  now = Date.now,
} = {}) {
  const limits = { ...DEFAULT_LIMITS, ...limitOverrides };
  // 只改了每分钟的数、没给能攒多少：照它攒（测试里把它调到个位数时，桶也只有那么深）。
  if (limitOverrides?.framesPerMinute !== undefined && limitOverrides?.framesBurst === undefined) limits.framesBurst = limits.framesPerMinute;
  const normDoorDomain =
    typeof doorDomain === "string" && doorDomain.trim() ? doorDomain.trim().toLowerCase().replace(/^\.+|\.+$/g, "") : null;
  const normTurnUpstream = parseUpstreamEndpoint(turnTlsUpstream);
  const normTurnTlsHost =
    typeof turnTlsHost === "string" && turnTlsHost.trim()
      ? turnTlsHost.trim().toLowerCase().replace(/^\.+|\.+$/g, "")
      : normTurnUpstream && normDoorDomain
        ? `turn.${normDoorDomain}`
        : null;
  const normTurnTlsPort =
    Number.isInteger(turnTlsPort) && turnTlsPort > 0 && turnTlsPort <= 65535 ? turnTlsPort : 443;
  const normTurnUrls = expandTurnUrls(turnUrls, { tlsHost: normTurnTlsHost, tlsPort: normTurnTlsPort });
  const normTurnSecret = typeof turnSecret === "string" ? turnSecret.trim() : "";
  const hasTurn = normTurnUrls.length > 0 && normTurnSecret.length > 0;
  /**
   * `welcome.caps`：这台中继实际开着的能力，对方据它决定要不要自己重发、值不值得先起锁屏卡、能不能绑密文门。
   * `act`：认得 `hint.kind: "activity"`（改、收一张已经在锁屏上的卡，`pushActivity`）——不认得它的中继会把这种提示当成
   * 一条「有一条待审批」推出去，所以 daemon 只在见到这一项时才发。
   * `door`：开了按 SNI 盲转 TLS 密文的入口（`door_bind` / `door_open` / `door_data` / `door_close`）。
   * `turn`：内置签发限时动态 TURN 穿透中转凭证（`welcome.turn` / `turn_refresh`）。
   */
  const caps = [
    "mailbox",
    "slot",
    ...(pushLiveActivity || pushFcm ? ["card"] : []),
    ...(pushActivityUpdate || pushFcmActivity ? ["act"] : []),
    ...(normDoorDomain ? ["door"] : []),
    ...(hasTurn ? ["turn"] : []),
  ];
  /** 各种「没让它进门」的计数，进 /healthz——被打的时候这几个数比日志好使。 */
  const dropped = {
    stranger: 0,
    unseen: 0,
    overflow: 0,
    rate: 0,
    conns: 0,
    unknown: 0,
    too_big: 0,
    door_bad_hello: 0,
    door_unroutable: 0,
    door_busy: 0,
  };
  const bumpDrop = (kind) => {
    dropped[kind]++;
  };
  /** 在线却没 ack、补推了几次（`/healthz`）。 */
  let unackedWakes = 0;
  /**
   * 被打的时候日志本身就是放大器：同一类丢弃十秒最多说一次。key 是固定的那几个类别，不会长。
   * @type {Map<string, number>}
   */
  const lastSaid = new Map();
  const say = (key, msg) => {
    const t = Date.now();
    if (t - (lastSaid.get(key) ?? 0) < 10_000) return;
    lastSaid.set(key, t);
    log.info?.(msg);
  };
  /** @type {Map<string, number>} IP → 它此刻的连接数 */
  const connsPerIp = new Map();
  /** @type {Map<string, number>} 离线设备唤醒冷却戳（有界） */
  const deviceWakeAt = new Map();
  /** @type {Map<string, Set<import('ws').WebSocket>>} 设备 id → 它的连接 */
  const online = new Map();
  /** @type {Map<string, Set<import('ws').WebSocket>>} 设备 id → 想知道它上下线的连接 */
  const watchers = new Map();
  /**
   * 密文门路由表：`doorSlug`（`d-<24hex>`） → `{ id, slug, ws, conns: Map<connId, DoorConn> }`。
   * 中继绝不持有证书私钥，也不拆任何一字节 TLS 载荷，只按首包 `ClientHello` SNI 把原样 TCP 字节复用到该设备自己的连接上。
   * @type {Map<string, {id: string, slug: string, ws: import('ws').WebSocket, conns: Map<string, {socket: import('node:net').Socket, touch: () => void, closeFromDaemon: () => void, destroy: () => void}>}>}
   */
  const doors = new Map();
  let doorSeq = 0;
  let activeTurnTlsConns = 0;
  let totalTurnTlsConns = 0;

  function dropDoorEntry(entry) {
    if (!entry) return;
    for (const c of entry.conns.values()) c.destroy();
    entry.conns.clear();
    if (doors.get(entry.slug) === entry) doors.delete(entry.slug);
  }
  /**
   * apns 是手机直接给的 APNs 设备 token；la 是它的 push-to-start token，在锁屏起卡；lau 是它此刻锁屏上那张卡自己的更新 token
   * （没有卡是 null）：电脑据它改、收那张卡（`pushActivity`）。
   * act 只在内存里：谁（哪台电脑）最后改过那张卡、那一份是什么——两台电脑不互相盖（`pushActivity`），改它的那台掉了线由这里补一声过时（`orphaned`）。
   * @type {Map<string, {apns: string, la: string|null, lau: string|null, lastPush: number, act?: {owner: string, pri: number, at: number, state: object, live: boolean}|null}>}
   */
  const pushTokens = new Map();
  /** 改它的那台掉了线、在等它回来的那几张卡：手机 id → 定时器。 */
  const orphanTimers = new Map();
  /**
   * 信箱：收件人 id → 替它保管的信封（按到达顺序；同一发件人的 seq 因此递增）。每封带 `exp`（毫秒时刻）与字节数。
   * 一帧不论收件人在不在线都先进信箱，收件人 ack 到哪一条删到哪一条——可靠投递只有这一个主人。
   * @type {Map<string, Array<{env: object, exp: number, bytes: number}>>}
   */
  const mailbox = new Map();
  /**
   * 每台设备最近一次 hello 里声明的 peers（它配对过谁）。转发与推送只对「收件人认得的发件人」放行：
   * 中继看不到明文，能替收件人挡住的只有这一层——否则谁拿到你的设备 id 就能让你的锁屏不停弹「有一条待审批」。
   * 唯一的例外是配对信封（带 pk）：那一刻收件人还不认得对方，这正是配对要解决的事，配对码本身会把冒名的挡在门外。
   * @type {Map<string, Set<string>>}
   */
  const lastPeers = new Map();
  /** 设备最近一次握手时的公网 IP（仅用于按 IP 限制离线信箱槽位数，不落盘、不进日志）。 */
  const lastIp = new Map();
  const sanitizePeers = (arr) => {
    if (!Array.isArray(arr)) return [];
    const out = [];
    const seen = new Set();
    for (const p of arr) {
      if (typeof p !== "string" || p.length === 0 || p.length > 128 || seen.has(p)) continue;
      seen.add(p);
      out.push(p);
      if (out.length >= limits.peersPerDevice) break;
    }
    return out;
  };
  const hasActiveMailbox = (devId) => {
    const list = mailbox.get(devId);
    if (!list) return false;
    const before = list.length;
    dropExpired(list);
    if (list.length !== before) persistMailbox();
    if (!list.length) {
      mailbox.delete(devId);
      return false;
    }
    return true;
  };
  const evictStaleKnownDevices = (keepId = null) => {
    if (lastPeers.size <= limits.knownDevices) return false;
    let evicted = false;
    for (const cand of lastPeers.keys()) {
      if (cand === keepId) continue;
      if (pushTokens.has(cand) || online.get(cand)?.size > 0 || hasActiveMailbox(cand)) continue;
      lastPeers.delete(cand);
      lastIp.delete(cand);
      evicted = true;
      if (lastPeers.size <= limits.knownDevices) break;
    }
    return evicted;
  };
  const validFcmToken = (v) =>
    typeof v === "string" && v.length >= 24 && v.length <= 4096 && /^[A-Za-z0-9:._-]+$/.test(v) ? v : null;
  const validUpEndpoint = (v) => {
    if (typeof v !== "string" || v.length < 12 || v.length > 1024) return null;
    try {
      const u = new URL(v);
      if (u.username || u.password) return null;
      if (u.protocol === "https:") return u.toString();
      if (u.protocol === "http:" && (u.hostname === "127.0.0.1" || u.hostname === "localhost")) return u.toString();
      return null;
    } catch {
      return null;
    }
  };
  if (pushTokensFile) {
    try {
      for (const [id, rec] of Object.entries(JSON.parse(readFileSync(pushTokensFile, "utf8")))) {
        // id → {apns?, la?, lau?, fcm?, up?, peers}；11-05 之前的文件里 RN 版只有 Expo 的 `token`，那几条不再载入
        const apns = typeof rec?.apns === "string" ? rec.apns : null;
        const fcm = validFcmToken(rec?.fcm);
        const up = validUpEndpoint(rec?.up);
        if (apns || fcm || up) {
          pushTokens.set(id, {
            apns,
            la: typeof rec?.la === "string" ? rec.la : null,
            lau: typeof rec?.lau === "string" ? rec.lau : null,
            fcm,
            up,
            lastPush: 0,
          });
        }
        if (Array.isArray(rec?.peers)) lastPeers.set(id, new Set(sanitizePeers(rec.peers)));
      }
      log.info?.(`[relay] 载入 ${pushTokens.size} 个推送 token、${lastPeers.size} 份 peers（${pushTokensFile}）`);
    } catch (e) {
      if (e?.code !== "ENOENT") log.warn?.(`[relay] 读不了推送 token 文件：${e?.message ?? e}`);
    }
  }
  const tokensWriter = pushTokensFile
    ? makeWriter(
        pushTokensFile,
        () => {
          const ids = new Set([...pushTokens.keys(), ...lastPeers.keys()]);
          const out = {};
          for (const id of ids) {
            const rec = pushTokens.get(id);
            out[id] = {
              apns: rec?.apns ?? null,
              la: rec?.la ?? null,
              lau: rec?.lau ?? null,
              ...(rec?.fcm ? { fcm: rec.fcm } : {}),
              ...(rec?.up ? { up: rec.up } : {}),
              peers: [...(lastPeers.get(id) ?? [])],
            };
          }
          return out;
        },
        (e) => log.warn?.(`[relay] 写不了推送 token 文件：${e?.message ?? e}`),
        50,
      )
    : null;
  /** token 与 peers 变得不频繁（握手、登记 token 时），攒 50 ms 就够合并掉一次握手里的连续几次。 */
  const persist = () => tokensWriter?.mark();
  // ---------- 信箱 ----------
  /** 信箱此刻一共占多少字节，用来卡全局上限。增删都得过下面几个改动点，别直接动 list。 */
  let mailboxBytes = 0;
  const dropExpired = (list) => {
    const t = now();
    let i = 0;
    while (i < list.length) {
      if (list[i].exp <= t) mailboxBytes -= list.splice(i, 1)[0].bytes;
      else i++;
    }
  };
  if (mailboxFile) {
    try {
      const t = now();
      let n = 0;
      for (const [to, list] of Object.entries(JSON.parse(readFileSync(mailboxFile, "utf8")))) {
        if (!Array.isArray(list)) continue;
        const kept = list
          .filter((e) => e && typeof e.exp === "number" && e.exp > t && e.env && typeof e.env.seq === "number")
          .map((e) => ({ env: e.env, exp: e.exp, bytes: JSON.stringify(e.env).length }));
        if (kept.length) {
          mailbox.set(to, kept);
          n += kept.length;
          for (const e of kept) mailboxBytes += e.bytes;
        }
      }
      log.info?.(`[relay] 载入信箱 ${n} 封（${mailboxFile}）`);
    } catch (e) {
      if (e?.code !== "ENOENT") log.warn?.(`[relay] 读不了信箱文件：${e?.message ?? e}`);
    }
  }
  const mailboxWriter = mailboxFile
    ? makeWriter(
        mailboxFile,
        () => {
          const out = {};
          for (const [to, list] of mailbox) out[to] = list.map(({ env, exp }) => ({ env, exp }));
          return out;
        },
        (e) => log.warn?.(`[relay] 写不了信箱文件：${e?.message ?? e}`),
        200,
      )
    : null;
  /** 信箱变动很频繁（每帧一进一出），攒 200 ms 写一次。 */
  const persistMailbox = () => mailboxWriter?.mark();
  /**
   * 这一帧该替收件人保管到什么时候：`exp` 是发件人写在信封上的到期时刻（unix 秒；审批帧写它的 expires_at），
   * `exp: 0` = 临时帧不保管，缺省 = 一刻钟，上限三天（`MAILBOX_MAX_TTL_MS`）；已经过期的也不保管（在线就送，不在线就丢）。返回 null = 不保管。
   */
  const holdUntil = (m) => {
    const t = now();
    if (m.exp === 0 || m.pri === 0) return null;
    if (typeof m.exp === "number" && Number.isFinite(m.exp) && m.exp > 0) {
      const until = Math.min(Math.floor(m.exp * 1000), t + MAILBOX_MAX_TTL_MS);
      return until > t ? until : null;
    }
    return t + mailboxDefaultTtlMs;
  };
  /**
   * 替收件人收下一封。四道防线，方向都是「不让内存长，也不让单机假密钥把真用户锁死」：
   * 1. 这台设备的信箱满了丢它自己最旧的；
   * 2. 同一个公网 IP 关联的离线信箱收件人数不超过 `mailboxRecipientsPerIp`；
   * 3. 全局收件人数满了先清过期信箱。新收件人已登记推送凭证且腾出一个未登记推送、离线的信箱后能存下新帧，才移除该信箱；
   * 4. 全局字节满了先清一遍过期槽，仍满则拒这一封（不去挤别人的已存帧）。
   * 返回收没收下；没收下的帧照样会当场转发给在线的收件人，只是不替它留着。
   */
  const countIpBoxes = (ip) => {
    let n = 0;
    for (const [ devId, list ] of mailbox) {
      if (list.length > 0 && (lastIp.get(devId) === ip || list.some((e) => e.ip === ip))) n++;
    }
    return n;
  };
  const evictAnonymousBox = (incomingBytes) => {
    for (const [cand, candList] of mailbox) {
      if (pushTokens.has(cand) || online.get(cand)?.size > 0) continue;
      const freed = candList.reduce((sum, e) => sum + e.bytes, 0);
      if (mailboxBytes - freed + incomingBytes > limits.mailboxTotalBytes) continue;
      mailboxBytes -= freed;
      mailbox.delete(cand);
      return true;
    }
    return false;
  };
  const store = (to, env, exp, senderIp = null) => {
    const item = { env, exp, bytes: JSON.stringify(env).length, ...(senderIp !== null ? { ip: senderIp } : {}) };
    let list = mailbox.get(to);
    if (list) {
      dropExpired(list);
      if (!list.length) {
        mailbox.delete(to);
        list = undefined;
      }
    }
    if (!list) {
      if (item.bytes > limits.mailboxBytesPerDevice || item.bytes > limits.mailboxTotalBytes) {
        bumpDrop("overflow");
        return false;
      }
      const checkIp = lastIp.get(to) ?? senderIp;
      if (checkIp !== null && limits.mailboxRecipientsPerIp > 0 && countIpBoxes(checkIp) >= limits.mailboxRecipientsPerIp) {
        sweepMailbox();
        if (countIpBoxes(checkIp) >= limits.mailboxRecipientsPerIp) {
          bumpDrop("overflow");
          say("ip_recipients", `[relay] 同一个来源占用的信箱收件人已满（${limits.mailboxRecipientsPerIp}），不给 ${short(to)} 开新的`);
          return false;
        }
      }
      if (mailbox.size >= limits.mailboxRecipients || mailboxBytes + item.bytes > limits.mailboxTotalBytes) {
        sweepMailbox();
      }
      if (mailbox.size >= limits.mailboxRecipients && !(pushTokens.has(to) && evictAnonymousBox(item.bytes))) {
        bumpDrop("overflow");
        say("recipients", `[relay] 信箱收件人已满（${mailbox.size}），不给 ${short(to)} 开新的`);
        return false;
      }
      list = mailbox.set(to, []).get(to);
    }
    const slot = slotOf(env);
    if (slot) {
      // 同一个发件人、同一个 slot：新的压过旧的。
      for (let i = list.length - 1; i >= 0; i--) {
        if (list[i].env.from === env.from && slotOf(list[i].env) === slot) mailboxBytes -= list.splice(i, 1)[0].bytes;
      }
    }
    list.push(item);
    mailboxBytes += item.bytes;
    if (isLossy(env)) {
      const mine = list.filter((e) => isLossy(e.env) && e.env.from === env.from);
      for (const e of mine.slice(0, Math.max(0, mine.length - limits.lossyPerSender))) {
        list.splice(list.indexOf(e), 1);
        mailboxBytes -= e.bytes;
        bumpDrop("overflow");
      }
    }
    let deviceBytes = 0;
    for (const e of list) deviceBytes += e.bytes;
    while (list.length > limits.mailboxPerDevice || deviceBytes > limits.mailboxBytesPerDevice) {
      // 先丢可丢的（最旧的那一封），一封都没有了才丢最旧的一封。
      const lossyAt = list.findIndex((e) => isLossy(e.env));
      const gone = list.splice(lossyAt >= 0 ? lossyAt : 0, 1)[0];
      deviceBytes -= gone.bytes;
      mailboxBytes -= gone.bytes;
      bumpDrop("overflow");
      say("perdevice", `[relay] ${short(to)} 的信箱满了，丢${lossyAt >= 0 ? "一封可丢的" : "最旧的一封"}`);
    }
    if (mailboxBytes > limits.mailboxTotalBytes) {
      sweepMailbox();
    }
    if (mailboxBytes > limits.mailboxTotalBytes) {
      const i = list.indexOf(item);
      if (i >= 0) {
        list.splice(i, 1);
        mailboxBytes -= item.bytes;
      }
      if (!list.length) mailbox.delete(to);
      bumpDrop("overflow");
      say("total", `[relay] 信箱总字节已满（${mailboxBytes}），拒收给 ${short(to)} 的这一封`);
      return false;
    }
    persistMailbox();
    return true;
  };
  /**
   * 带叫醒提示、当场交给了一条前台连接的帧，等收件人 ack（`收件人\n发件人` → seq → 定时器）。[`wakeUnackedMs`] 之内没等到，
   * 就当那条连接是死的，照「没人在线」推一次。控制端对带提示的帧一定 ack（RoviixKit `Home.acks`）。
   */
  const unwoken = new Map();
  const wakeIfUnacked = (to, from, seq, hint, env) => {
    const key = `${to}\n${from}`;
    const waiting = unwoken.get(key) ?? unwoken.set(key, new Map()).get(key);
    // 同一对之间等着的最多这么几帧：再多的不等（卡不会一口气来几十张；有人灌的话不让定时器跟着长）。
    if (waiting.size >= 32) return;
    const t = setTimeout(() => {
      waiting.delete(seq);
      if (!waiting.size) unwoken.delete(key);
      unackedWakes++;
      say("unacked", `[relay] ${short(to)} 在线却没 ack 带提示的帧，按没人在线推一次`);
      maybePush(to, from, hint, env);
    }, wakeUnackedMs);
    t.unref?.();
    waiting.set(seq, t);
  };
  /** 收件人 ack 了（累积的）：到这个 seq 为止等着的都不必推了。 */
  const woke = (to, from, seq) => {
    const key = `${to}\n${from}`;
    const waiting = unwoken.get(key);
    if (!waiting) return;
    for (const [s, t] of waiting) {
      if (s <= seq) {
        clearTimeout(t);
        waiting.delete(s);
      }
    }
    if (!waiting.size) unwoken.delete(key);
  };
  /** 收件人（重新）连上：把替它保管的都送过去，按到达顺序——留着，等它 ack 了再删。 */
  const flush = (to, ws) => {
    const list = mailbox.get(to);
    if (!list) return;
    dropExpired(list);
    if (!list.length) {
      mailbox.delete(to);
      return;
    }
    for (const { env } of list) send(ws, env);
    log.info?.(`[relay] ${short(to)} 连上，补送 ${list.length} 封`);
  };
  /** 收件人说「来自 from 的、seq 到这里为止的都处理了」：信箱里对应的删掉。ack 是累积的，与两端的链路层一致。 */
  const acked = (to, from, seq) => {
    const list = mailbox.get(to);
    if (!list) return;
    const before = list.length;
    let i = 0;
    while (i < list.length) {
      if (list[i].env.from === from && list[i].env.seq <= seq) mailboxBytes -= list.splice(i, 1)[0].bytes;
      else i++;
    }
    if (!list.length) mailbox.delete(to);
    if (list.length !== before) persistMailbox();
  };
  const sweepMailbox = () => {
    let changed = false;
    for (const [to, list] of mailbox) {
      const before = list.length;
      dropExpired(list);
      if (list.length !== before) changed = true;
      if (!list.length) mailbox.delete(to);
    }
    if (changed) persistMailbox();
  };
  if (evictStaleKnownDevices()) persist();

  /**
   * 收件人跟这个发件人是什么关系——一帧能走多远全看它：
   *
   * - `known`：收件人声明过、或回过话给这个发件人 → 转发 + 替它保管 + 可以叫醒它；
   * - `stranger`：收件人连过中继、但没声明过这个发件人 → 只有配对信封（带 `pk`）能进门，且不保管、不推送；
   * - `unseen`：这个收件人从没连过这台中继 → 无从判断它认不认得谁，**只转发**（它此刻真有连接的话），不保管、不推送。
   *   否则随手编一串设备 id 就能让中继替一个并不存在的收件人一直攒帧。
   *
   * `unseen` 会不会误伤真设备？只在中继重启后、那台设备还没连回来的窗口里，而且只在没配 `PUSH_TOKENS_FILE` 时——
   * peers 与推送 token 同在那一个文件里，配了就一起活过重启，没配就一起丢。也就是说：中继凡是叫得醒的设备，
   * 就一定认得它的 peers，不会出现「因为它没连上所以不推送、因为不推送所以它连不上」那种死结。
   */
  const relation = (to, from) => {
    const peers = lastPeers.get(to);
    if (!peers) return "unseen";
    return peers.has(from) ? "known" : "stranger";
  };
  /**
   * 给谁发过帧，就算认得谁：电脑对一台新手机回 pair_ok 的那一刻，它的 hello 里还没有这台手机
   * （peers 只在握手时声明），不这样记的话手机配对成功后的第一帧就会被当陌生人丢掉。
   * 下次握手会用 hello 里的清单整个替换掉——撤销的设备也就在那时被忘掉。
   */
  const vouch = (from, to) => {
    const peers = lastPeers.get(from);
    if (peers && !peers.has(to) && typeof to === "string" && to.length > 0 && to.length <= 128) {
      if (peers.size >= limits.peersPerDevice) {
        const oldest = peers.values().next().value;
        if (oldest !== undefined) peers.delete(oldest);
      }
      peers.add(to);
      persist();
    }
  };

  const send = (ws, obj) => {
    if (ws.readyState === ws.OPEN) ws.send(JSON.stringify(obj));
  };

  /**
   * 每条连接的帧速率（`DEFAULT_LIMITS.framesPerMinute`）：一只令牌桶，按过去的时间补、至多攒 `framesBurst` 个，一帧取一个；
   * 取不到就丢这一帧。固定窗口的那一版用完一分钟的份之后整段黑掉；桶空了只是慢到补的那个速率。
   */
  const rateOk = (ws) => {
    const t = now();
    const cap = Math.max(1, limits.framesBurst ?? limits.framesPerMinute);
    if (ws.rateAt === undefined) {
      ws.rateAt = t;
      ws.rateTokens = cap;
    }
    ws.rateTokens = Math.min(cap, ws.rateTokens + (Math.max(0, t - ws.rateAt) / 60_000) * limits.framesPerMinute);
    ws.rateAt = t;
    if (ws.rateTokens < 1) return false;
    ws.rateTokens -= 1;
    return true;
  };

  function attach(ws, req) {
    const ip = clientIp(req, trustProxy);
    if (ip !== null) {
      const n = (connsPerIp.get(ip) ?? 0) + 1;
      if (n > limits.connectionsPerIp) {
        bumpDrop("conns");
        say("conns", `[relay] 同一个 IP 的连接数超了（${limits.connectionsPerIp}），拒了一条`);
        send(ws, { t: "error", code: "too_many_connections", message: "同一个来源的连接太多" });
        ws.close(4008, "too many connections");
        return;
      }
      connsPerIp.set(ip, n);
      ws.ip = ip;
    }
    const nonce = randomBytes(16).toString("base64url");
    let id = null;
    ws.isAlive = true;
    ws.on("pong", () => (ws.isAlive = true));
    send(ws, { t: "challenge", nonce });
    const timer = setTimeout(() => {
      if (!id) {
        send(ws, { t: "error", code: "handshake_timeout", message: "10 秒内没收到 hello" });
        ws.close(4001, "handshake timeout");
      }
    }, HANDSHAKE_MS);

    ws.on("message", (raw, isBinary) => {
      if (isBinary) return;
      if (raw.length > limits.frameBytes) {
        bumpDrop("too_big");
        say("too_big", `[relay] ${id ? short(id) : "未握手的连接"} 发了一帧 ${raw.length} 字节，超过 ${limits.frameBytes}，丢`);
        send(ws, { t: "error", code: "too_big", message: `这一帧 ${raw.length} 字节，超过单帧上限 ${limits.frameBytes}，没转发` });
        return;
      }
      let m;
      try {
        m = JSON.parse(raw.toString());
      } catch {
        return;
      }
      if (!m || typeof m.t !== "string") return;
      // 已握手连接回写的 `door_data` / `door_close` 只写向中继自己放进来的那几条 TCP 流（受 `doorConnsPerDevice` 与 TCP 背压约束），
      // 不碰信箱或别的设备；若在传大附件时按帧数丢掉中间一包，会直接打坏 TLS MAC。其余所有帧（含未握手帧）一律过令牌桶。
      const isDoorStreamFrame = id !== null && (m.t === "door_data" || m.t === "door_close");
      if (!isDoorStreamFrame && !rateOk(ws)) {
        bumpDrop("rate");
        say("rate", `[relay] ${id ? short(id) : "未握手的连接"} 每分钟超过 ${limits.framesPerMinute} 帧，丢`);
        // 丢了要说：发的那一头不知道就不会慢下来，也不会重发（一秒至多一声，别让回话本身成了放大器）。
        const t = now();
        if (t - (ws.rateSaid ?? -Infinity) >= 1000) {
          ws.rateSaid = t;
          send(ws, { t: "error", code: "rate", message: `发得太快（每分钟至多 ${limits.framesPerMinute} 帧）：这一帧没转发` });
        }
        return;
      }

      if (!id) {
        if (m.t !== "hello") {
          bumpDrop("unknown");
          return;
        }
        if (!verifyHello(nonce, m.pub, m.sig, m.id)) {
          send(ws, { t: "error", code: "bad_hello", message: "签名或设备 id 不对" });
          ws.close(4003, "bad hello");
          return;
        }
        clearTimeout(timer);
        id = m.id;
        ws.deviceId = id;
        const peers = sanitizePeers(m.peers);
        ws.peers = peers;
        const before = lastPeers.get(id);
        if (before) lastPeers.delete(id);
        lastPeers.set(id, new Set(peers));
        if (ws.ip) lastIp.set(id, ws.ip);
        const evicted = evictStaleKnownDevices(id);
        if (evicted || !before || before.size !== peers.length || peers.some((p) => !before.has(p))) persist();
        const first = !online.has(id) || online.get(id).size === 0;
        (online.get(id) ?? online.set(id, new Set()).get(id)).add(ws);
        for (const p of peers) (watchers.get(p) ?? watchers.set(p, new Set()).get(p)).add(ws);
        // 对方说自己是哪一版；不带 `v` 按 0 记（今天的三端都不带，版本在帧里的 `p`），照常握手——版本从来不是拒绝的理由。
        ws.v = Number.isInteger(m.v) ? m.v : 0;
        if (typeof m.kind === "string" && ["desk", "phone", "mac", "agent"].includes(m.kind)) {
          ws.kind = m.kind;
        }
        const turn = hasTurn
          ? issueTurnIceServers({ urls: normTurnUrls, secret: normTurnSecret, ttlSecs: turnTtlSecs }, id, now())
          : [];
        send(ws, {
          t: "welcome",
          id,
          v: PROTOCOL_VERSION,
          caps,
          online: peers.filter((p) => online.get(p)?.size > 0),
          ...(turn.length > 0 ? { turn } : {}),
        });
        if (first) for (const w of watchers.get(id) ?? []) send(w, { t: "peer", id, online: true });
        log.info?.(`[relay] ${short(id)} 上线（v=${ws.v}，peers=${peers.length}）`);
        // 它不在的时候替它保管的：welcome 之后、任何新帧之前，按到达顺序送过去。
        flush(id, ws);
        return;
      }

      switch (m.t) {
        case "frame": {
          if (typeof m.to !== "string" || typeof m.seq !== "number") return;
          const rel = relation(m.to, id);
          // 陌生发件人只有配对信封（带 pk）能进门，而且永远不推送、不保管。
          if (rel === "stranger" && typeof m.pk !== "string") {
            bumpDrop("stranger");
            say("stranger", `[relay] 丢弃：${short(m.to)} 不认得 ${short(id)}`);
            break;
          }
          if (rel === "unseen") bumpDrop("unseen");
          vouch(id, m.to);
          const env = { ...m, from: id };
          // 认得的发件人的帧先进信箱（临时帧除外），收件人 ack 了才出来——在不在线只决定要不要当场送、要不要叫醒。
          // 陌生人的配对信封与发给「从没连过的收件人」的帧都只转发：不保管、不叫醒。
          const hold = rel === "known" ? holdUntil(m) : null;
          if (hold !== null) store(m.to, env, hold, ws.ip ?? null);
          const targets = online.get(m.to);
          const delivered = targets && targets.size > 0;
          if (delivered) for (const w of targets) send(w, env);
          if (!delivered && hold !== null && wakeDevice) {
            const t = now();
            if (t - (deviceWakeAt.get(m.to) ?? -Infinity) >= deviceWakeCooldownMs) {
              if (deviceWakeAt.size >= limits.mailboxRecipients && !deviceWakeAt.has(m.to)) {
                const oldest = deviceWakeAt.keys().next().value;
                if (oldest !== undefined) deviceWakeAt.delete(oldest);
              }
              deviceWakeAt.set(m.to, t);
              Promise.resolve(wakeDevice({ deviceId: m.to })).catch((e) => {
                log.warn?.(`[relay] 唤醒钩子失败 → ${short(m.to)}：${e?.message ?? e}`);
              });
            }
          }
          // 没人在线、或在线的全在后台（iOS 挂起前 socket 还活着几秒）→ 推送叫醒；推送体不含内容。
          const someoneWatching = delivered && [...targets].some((w) => !w.background);
          if (rel === "known" && m.hint && typeof m.hint.kind === "string") {
            // `activity`：改、收一张已经在锁屏上的卡，不叫人。电脑只在手机把卡交给它改之后才发（手机说了交，就是不再自己改了），
            // 所以不看那部手机的连接在不在前台：它刚被挂起的那一阵连接还「在线」，等心跳认出来的 30–60 秒里卡就是不动的。
            if (m.hint.kind === "activity") pushActivity(m.to, id, m.hint);
            // 别的照旧叫醒一次。
            else if (!someoneWatching) maybePush(m.to, id, m.hint, env);
            // 有一条前台的连接收下了它——连接「看着在线」不等于那一头真的在：手机没来得及说 `bg` 就没了信号、被系统挂起，
            // 这条连接要到下一次心跳（30–60 秒）才被认出是死的，这一阵里来的卡既没推送也没人看见。等它 ack，等不到就照没人在线推。
            else wakeIfUnacked(m.to, id, m.seq, m.hint, env);
          }
          break;
        }
        case "bg":
          ws.background = true;
          ws.seenPhone = true;
          break;
        case "fg":
          ws.background = false;
          ws.seenPhone = true;
          break;
        case "ack": {
          if (typeof m.to !== "string" || typeof m.seq !== "number") return;
          acked(id, m.to, m.seq);
          woke(id, m.to, m.seq);
          for (const w of online.get(m.to) ?? []) send(w, { t: "ack", from: id, seq: m.seq });
          break;
        }
        case "push": {
          ws.seenPhone = true;
          const hex = (v) => (typeof v === "string" && /^[0-9a-fA-F]{32,512}$/.test(v) ? v.toLowerCase() : null);
          // iOS 给 APNs 设备 token（十六进制）与 Live Activity token；Android 给 FCM 注册 token 或免 GMS 的 UnifiedPush 端点。
          const prev = pushTokens.get(id);
          const apns = m.apns === null ? null : (hex(m.apns) ?? (prev?.apns ?? null));
          const fcm = m.fcm === null ? null : (validFcmToken(m.fcm) ?? (prev?.fcm ?? null));
          const up = m.up === null ? null : (validUpEndpoint(m.up) ?? (prev?.up ?? null));
          if (apns || fcm || up) {
            const la = hex(m.la) ?? (prev?.la ?? null);
            const lau = m.lau === null ? null : (hex(m.lau) ?? (prev?.lau ?? null));
            const keepAct = Boolean((lau && lau === prev?.lau) || fcm || up);
            const act = keepAct ? (prev?.act ?? null) : null;
            if (!act) clearOrphan(id);
            pushTokens.set(id, { apns, la, lau, fcm, up, lastPush: prev?.lastPush ?? 0, act });
            if (
              prev?.apns !== apns ||
              prev?.la !== la ||
              prev?.lau !== lau ||
              prev?.fcm !== fcm ||
              prev?.up !== up
            ) {
              persist();
            }
          } else if (prev && (m.apns === null || m.fcm === null || m.up === null)) {
            clearOrphan(id);
            pushTokens.delete(id);
            persist();
          }
          break;
        }
        case "door_bind": {
          if (!normDoorDomain) {
            send(ws, { t: "error", code: "door_disabled", message: "这台中继未开启密文门" });
            break;
          }
          if (typeof m.salt !== "string" || !/^[A-Za-z0-9_-]{8,128}$/.test(m.salt)) {
            send(ws, { t: "error", code: "bad_door_salt", message: "door_bind 的 salt 格式不对" });
            break;
          }
          const slug = deriveDoorSlug(id, m.salt);
          if (ws.doorEntry && ws.doorEntry.slug !== slug) {
            dropDoorEntry(ws.doorEntry);
            ws.doorEntry = null;
          }
          const prev = doors.get(slug);
          if (prev && prev.ws !== ws) {
            dropDoorEntry(prev);
          }
          const entry = prev && prev.ws === ws ? prev : { id, slug, ws, conns: new Map() };
          doors.set(slug, entry);
          ws.doorEntry = entry;
          const host = `${slug}.${normDoorDomain}`;
          send(ws, { t: "door_bound", door: slug, host });
          log.info?.(`[relay] ${short(id)} 绑定密文门 ${slug}`);
          break;
        }
        case "door_data": {
          if (typeof m.conn !== "string" || typeof m.b !== "string") break;
          const conn = ws.doorEntry?.conns.get(m.conn);
          if (!conn) break;
          let chunk;
          try {
            chunk = Buffer.from(m.b, "base64");
          } catch {
            break;
          }
          if (chunk.length === 0) break;
          conn.touch();
          conn.socket.write(chunk);
          break;
        }
        case "door_close": {
          if (typeof m.conn !== "string") break;
          const conn = ws.doorEntry?.conns.get(m.conn);
          conn?.closeFromDaemon();
          break;
        }
        case "turn_refresh": {
          const turn = hasTurn
            ? issueTurnIceServers({ urls: normTurnUrls, secret: normTurnSecret, ttlSecs: turnTtlSecs }, id, now())
            : [];
          send(ws, { t: "turn", turn });
          break;
        }
        default:
          // 读不懂的帧一律丢掉、只计数：这台中继不认识的帧种不该把它搞崩，也不该被回一句错。
          bumpDrop("unknown");
          say("unknown", `[relay] 丢掉读不懂的帧（t=${String(m.t).slice(0, 24)}）`);
          break;
      }
    });

    ws.on("close", () => {
      clearTimeout(timer);
      if (ws.doorEntry) {
        dropDoorEntry(ws.doorEntry);
        ws.doorEntry = null;
      }
      if (ws.ip) {
        const n = (connsPerIp.get(ws.ip) ?? 1) - 1;
        if (n > 0) connsPerIp.set(ws.ip, n);
        else connsPerIp.delete(ws.ip);
      }
      if (!id) return;
      const set = online.get(id);
      set?.delete(ws);
      for (const p of ws.peers ?? []) {
        const wsSet = watchers.get(p);
        if (wsSet) {
          wsSet.delete(ws);
          if (!wsSet.size) watchers.delete(p);
        }
      }
      if (!set || set.size === 0) {
        online.delete(id);
        for (const w of watchers.get(id) ?? []) send(w, { t: "peer", id, online: false });
        log.info?.(`[relay] ${short(id)} 下线`);
        orphaned(id);
        if (evictStaleKnownDevices()) persist();
      }
    });
    ws.on("error", () => {});
  }

  /** 设备支持实时活动时可先启动锁屏卡，再用普通通知提醒用户。 */
  function pruneEmptyTokenRecord(device, rec) {
    if (!rec.apns && !rec.fcm && !rec.up) {
      clearOrphan(device);
      pushTokens.delete(device);
    }
    persist();
  }

  function maybePush(to, from, hint, env) {
    const rec = pushTokens.get(to);
    const hasApns = Boolean(rec?.apns && pushAlert);
    const hasFcm = Boolean(rec?.fcm && pushFcm);
    const hasUp = Boolean(rec?.up && pushUnified);
    if (!hasApns && !hasFcm && !hasUp) return;
    const at = Date.now();
    if (at - rec.lastPush < pushCooldownMs) return;
    rec.lastPush = at;
    const body = genericPushBody(hint.kind);
    const decidable = needsDecision(hint.kind);
    // 叫醒对应哪一条请求：手机点开直达那一条。只是 id，内容还在密文里。
    const requestId = typeof hint.request_id === "string" && hint.request_id.length <= 128 ? hint.request_id : undefined;
    const priority = hint.priority === "high" ? "high" : "normal";
    const act = hint.act && typeof hint.act === "object" ? hint.act : null;
    const state = plainObject(act?.state);

    // Android 通道（FCM Data Message / UnifiedPush 端点）：全程只带类型码与原样密文信封（<=4KB），由手机本地密钥解密升起通知与 Live Capsule。
    if (hasFcm) {
      const fcmTok = rec.fcm;
      log.info?.(`[relay] 推送（FCM）→ ${short(to)}（${hint.kind}）`);
      pushFcm({ to: fcmTok, body, kind: hint.kind, requestId, priority, env, state })
        .then(() => {
          log.info?.(`[relay] FCM 推送已受理 → ${short(to)}`);
        })
        .catch((e) => {
          log.warn?.(`[relay] FCM 推送失败 → ${short(to)}：${e?.message ?? e}`);
          const invalid = /fcm (400|404)\b.*(UNREGISTERED|INVALID_ARGUMENT)/.test(String(e?.message ?? ""));
          if (invalid && rec.fcm === fcmTok) {
            rec.fcm = null;
            pruneEmptyTokenRecord(to, rec);
          }
        });
    }
    if (hasUp) {
      const upUrl = rec.up;
      log.info?.(`[relay] 推送（UnifiedPush）→ ${short(to)}（${hint.kind}）`);
      pushUnified({ to: upUrl, body, kind: hint.kind, requestId, priority, env, state })
        .then(() => {
          log.info?.(`[relay] UnifiedPush 已受理 → ${short(to)}`);
        })
        .catch((e) => {
          log.warn?.(`[relay] UnifiedPush 失败 → ${short(to)}：${e?.message ?? e}`);
          const invalid = /up 4(04|10)\b/.test(String(e?.message ?? ""));
          if (invalid && rec.up === upUrl) {
            rec.up = null;
            pruneEmptyTokenRecord(to, rec);
          }
        });
    }
    if (!hasApns) return;

    // 普通推送带着这一帧的密文（装得下时）——通知扩展拿钥匙串里的钥自己拆开、写真的正文，中继仍只见密文。
    const plain = () => {
      if (!rec.apns) return Promise.resolve();
      log.info?.(`[relay] 推送（APNs）→ ${short(to)}（${hint.kind}）`);
      return pushAlert({ to: rec.apns, body, kind: hint.kind, requestId, priority, env })
        .then(() => {
          log.info?.(`[relay] 推送已受理 → ${short(to)}`);
        })
        .catch((e) => {
          log.warn?.(`[relay] 推送失败 → ${short(to)}：${e?.message ?? e}`);
          // token 过期、被注销：忘掉它，下次连上手机会重新登记。
          const invalid = /apns 4(00|10)/.test(String(e?.message ?? ""));
          if (invalid) {
            rec.apns = null;
            rec.la = null;
            rec.lau = null;
            pruneEmptyTokenRecord(to, rec);
          }
        });
    };
    const driven = rec.lau && rec.act?.live && rec.act.owner === from && now() - rec.act.at < ACTIVITY_DRIVEN_TTL_MS;
    if (hint.prefer === "card" && decidable && driven && state && pushActivityUpdate) {
      plain();
      return;
    }
    if (hint.prefer === "card" && rec.la && pushLiveActivity && decidable) {
      log.info?.(`[relay] 锁屏卡 → ${short(to)}（${hint.kind}）`);
      pushLiveActivity({ to: rec.la, body, kind: hint.kind, requestId, sound: false, env, state })
        .then(() => {
          log.info?.(`[relay] 锁屏卡已受理 → ${short(to)}`);
          return plain();
        })
        .catch((e) => {
          // APNs 当场拒了（token 过期、被注销……）：不等 daemon 二十秒后升级，这一次就只发普通推送；坏掉的 la 忘掉，下次连上手机会重新登记
          log.warn?.(`[relay] 锁屏卡失败 → ${short(to)}：${e?.message ?? e}；改发普通推送`);
          const invalid = /apns 4(00|10)/.test(String(e?.message ?? ""));
          if (invalid) {
            rec.la = null;
            persist();
          }
          return plain();
        });
      return;
    }
    plain();
  }

  // ---------- 改、收一张已经在锁屏上的卡（`hint.kind: "activity"`） ----------

  /** `hint.act.pri`：这一份有多要紧（2 等你拍板 · 1 在跑 · 0 收了口）；两台电脑抢同一张卡时要紧的那一份留着。 */
  const priOf = (act) => (Number.isInteger(act?.pri) && act.pri >= 0 && act.pri <= 9 ? act.pri : 0);

  function canDriveActivity(rec) {
    return Boolean(
      (rec?.lau && pushActivityUpdate) ||
        (rec?.fcm && pushFcmActivity) ||
        (rec?.up && pushUnified),
    );
  }

  function pushActivity(to, from, hint) {
    const rec = pushTokens.get(to);
    const act = hint.act && typeof hint.act === "object" ? hint.act : null;
    const state = plainObject(act?.state);
    if (!canDriveActivity(rec) || !state) return;
    const event = act.event === "end" ? "end" : "update";
    const pri = priOf(act);
    const t = now();
    const cur = rec.act;
    // 两台电脑不互相盖：占着这张卡的那台还在改它、它那一份一样要紧或更要紧，后来的这一下不算。
    if (cur?.live && cur.owner !== from && pri <= cur.pri && t - cur.at < ACTIVITY_OWNER_TTL_MS) return;
    // 不急的改之间留一点空（急的——换了一种、收了口——照发）。
    if (!act.urgent && event === "update" && cur?.owner === from && t - cur.at < ACTIVITY_MIN_GAP_MS) return;
    sendActivity(to, from, rec, { event, state, pri, stale: act.stale, dismiss: act.dismiss, urgent: act.urgent === true });
  }

  function sendActivity(to, from, rec, { event, state, pri, stale, dismiss, urgent }) {
    const token = rec.lau;
    const fcmTok = rec.fcm;
    const upUrl = rec.up;
    clearOrphan(to);
    if (event === "end") {
      // 收了：iOS 那枚单张卡 token 之后改不了任何东西；Android 通道 token 是设备级的，照旧留着接下一张卡。
      rec.act = null;
      if (rec.lau) {
        rec.lau = null;
        persist();
      }
    } else {
      rec.act = { owner: from, pri, at: now(), state, live: true };
    }
    log.info?.(`[relay] 锁屏卡${event === "end" ? "收起" : "更新"} → ${short(to)}`);
    const tasks = [];
    if (token && pushActivityUpdate) {
      tasks.push(
        pushActivityUpdate({ to: token, event, state, stale, dismiss, urgent }).catch((e) => {
          log.warn?.(`[relay] 锁屏卡${event === "end" ? "收起" : "更新"}失败 → ${short(to)}：${e?.message ?? e}`);
          if (/apns 4(00|10)/.test(String(e?.message ?? "")) && rec.lau === token) {
            rec.lau = null;
            rec.act = null;
            persist();
          }
        }),
      );
    }
    if (fcmTok && pushFcmActivity) {
      tasks.push(
        pushFcmActivity({ to: fcmTok, event, state, stale, dismiss, urgent }).catch((e) => {
          log.warn?.(`[relay] FCM 实况卡${event === "end" ? "收起" : "更新"}失败 → ${short(to)}：${e?.message ?? e}`);
          if (/fcm (400|404)\b.*(UNREGISTERED|INVALID_ARGUMENT)/.test(String(e?.message ?? "")) && rec.fcm === fcmTok) {
            rec.fcm = null;
            pruneEmptyTokenRecord(to, rec);
          }
        }),
      );
    }
    if (upUrl && pushUnified) {
      tasks.push(
        pushUnified({ to: upUrl, kind: "activity", event, state, stale, dismiss, priority: urgent ? "high" : "normal" }).catch(
          (e) => {
            log.warn?.(`[relay] UnifiedPush 实况卡${event === "end" ? "收起" : "更新"}失败 → ${short(to)}：${e?.message ?? e}`);
            if (/up 4(04|10)\b/.test(String(e?.message ?? "")) && rec.up === upUrl) {
              rec.up = null;
              pruneEmptyTokenRecord(to, rec);
            }
          },
        ),
      );
    }
    return Promise.all(tasks);
  }

  function clearOrphan(phone) {
    const timer = orphanTimers.get(phone);
    if (!timer) return;
    clearTimeout(timer);
    orphanTimers.delete(phone);
  }

  function orphaned(id) {
    if (!pushActivityUpdate && !pushFcmActivity && !pushUnified) return;
    for (const [phone, rec] of pushTokens) {
      if (!canDriveActivity(rec) || !rec.act?.live || rec.act.owner !== id || rec.act.pri >= 2 || orphanTimers.has(phone)) continue;
      const at = rec.act.at;
      const timer = setTimeout(() => {
        orphanTimers.delete(phone);
        const r = pushTokens.get(phone);
        if (!canDriveActivity(r) || !r.act?.live || r.act.owner !== id || r.act.at !== at) return;
        if ((online.get(id)?.size ?? 0) > 0) return;
        r.act.live = false;
        log.info?.(`[relay] ${short(id)} 掉线没回来：${short(phone)} 锁屏上那张卡写成过时`);
        const frozenState = { ...r.act.state, frozen: true };
        const staleAt = Math.floor(now() / 1000);
        if (r.lau && pushActivityUpdate) {
          pushActivityUpdate({ to: r.lau, event: "update", state: frozenState, stale: staleAt, urgent: false }).catch(
            (e) => log.warn?.(`[relay] 锁屏卡写成过时失败 → ${short(phone)}：${e?.message ?? e}`),
          );
        }
        if (r.fcm && pushFcmActivity) {
          pushFcmActivity({ to: r.fcm, event: "update", state: frozenState, stale: staleAt, urgent: false }).catch(
            (e) => log.warn?.(`[relay] FCM 实况卡写成过时失败 → ${short(phone)}：${e?.message ?? e}`),
          );
        }
        if (r.up && pushUnified) {
          pushUnified({ to: r.up, kind: "activity", event: "update", state: frozenState, stale: staleAt, priority: "normal" }).catch(
            (e) => log.warn?.(`[relay] UnifiedPush 实况卡写成过时失败 → ${short(phone)}：${e?.message ?? e}`),
          );
        }
      }, activityOrphanMs);
      timer.unref?.();
      orphanTimers.set(phone, timer);
    }
  }

  /**
   * 密文门 + TURN-over-TLS 443 共口复用 TCP 入口：
   * 1. 窥探首包 TLS `ClientHello`（不解密、不改任何字节）：
   *    - 若配置了 `turnTlsUpstream` 且 ALPN 含 `stun.turn` / `stun.nat-discovery`（RFC 7443），或 SNI 命中 `turnTlsHost`（如 `turn.<doorDomain>`），
   *      原样把整条 TCP 流直通转发至后端 `coturn` TLS 端口，突破严格封锁全部 UDP 的企业/校园网防火墙；
   *    - 若 SNI 命中 `<doorSlug>.<doorDomain>`，原样把未解密字节复用到对应在线设备的 WebSocket。
   * 2. 未开启入口、非 TLS 握手、SNI 不匹配、设备不在线或并发流触顶时直接销毁 socket，绝不回任何明文 HTTP 或伪造证书。
   * @param {import('node:net').Socket} socket
   */
  function attachDoorSocket(socket) {
    if (!normDoorDomain && !normTurnUpstream) {
      socket.destroy();
      return;
    }
    const ip = clientIp({ socket }, trustProxy);
    if (ip !== null) {
      const n = (connsPerIp.get(ip) ?? 0) + 1;
      if (n > limits.connectionsPerIp) {
        bumpDrop("conns");
        socket.destroy();
        return;
      }
      connsPerIp.set(ip, n);
    }
    let ipReleased = false;
    const releaseIp = () => {
      if (ipReleased || ip === null) return;
      ipReleased = true;
      const n = (connsPerIp.get(ip) ?? 1) - 1;
      if (n > 0) connsPerIp.set(ip, n);
      else connsPerIp.delete(ip);
    };
    socket.setNoDelay(true);
    let helloBuf = Buffer.alloc(0);
    let routed = null;
    let turnUpstreamSock = null;
    let closed = false;
    let idleTimer = null;
    let drainTimer = null;

    let helloTimer = setTimeout(() => {
      helloTimer = null;
      if (!routed && !turnUpstreamSock) {
        bumpDrop("door_bad_hello");
        socket.destroy();
      }
    }, limits.doorHelloMs);
    helloTimer.unref?.();

    const clearTimers = () => {
      if (helloTimer) {
        clearTimeout(helloTimer);
        helloTimer = null;
      }
      if (idleTimer) {
        clearTimeout(idleTimer);
        idleTimer = null;
      }
      if (drainTimer) {
        clearInterval(drainTimer);
        drainTimer = null;
      }
    };

    const touch = () => {
      if (closed) return;
      if (idleTimer) clearTimeout(idleTimer);
      idleTimer = setTimeout(() => {
        idleTimer = null;
        teardown(true);
      }, limits.doorIdleMs);
      idleTimer.unref?.();
    };

    const sendRawChunks = (ws, connId, buf) => {
      const step = Math.max(1024, limits.doorChunkBytes);
      for (let off = 0; off < buf.length; off += step) {
        const piece = buf.subarray(off, Math.min(buf.length, off + step));
        send(ws, { t: "door_data", conn: connId, b: piece.toString("base64") });
      }
      if (!socket.destroyed && ws.bufferedAmount > limits.doorWsHighWater && !drainTimer) {
        socket.pause();
        drainTimer = setInterval(() => {
          if (closed || socket.destroyed || ws.readyState !== ws.OPEN) {
            clearInterval(drainTimer);
            drainTimer = null;
            return;
          }
          if (ws.bufferedAmount <= limits.doorWsHighWater >> 1) {
            clearInterval(drainTimer);
            drainTimer = null;
            socket.resume();
          }
        }, 25);
        drainTimer.unref?.();
      }
    };

    const teardown = (notifyDaemon) => {
      if (closed) return;
      closed = true;
      clearTimers();
      releaseIp();
      if (turnUpstreamSock) {
        const up = turnUpstreamSock;
        turnUpstreamSock = null;
        activeTurnTlsConns = Math.max(0, activeTurnTlsConns - 1);
        if (!up.destroyed) up.destroy();
      }
      if (routed) {
        const { entry, connId } = routed;
        routed = null;
        entry.conns.delete(connId);
        if (notifyDaemon && entry.ws.readyState === entry.ws.OPEN) {
          send(entry.ws, { t: "door_close", conn: connId });
        }
      }
      if (!socket.destroyed) socket.destroy();
    };

    socket.on("data", (chunk) => {
      if (closed) return;
      if (turnUpstreamSock) {
        touch();
        if (!turnUpstreamSock.write(chunk)) {
          socket.pause();
        }
        return;
      }
      if (routed) {
        touch();
        sendRawChunks(routed.entry.ws, routed.connId, chunk);
        return;
      }
      helloBuf = helloBuf.length === 0 ? chunk : Buffer.concat([helloBuf, chunk]);
      if (helloBuf.length > limits.doorHelloBytes + 64) {
        bumpDrop("door_bad_hello");
        teardown(false);
        return;
      }
      const parsed = parseTlsClientHello(helloBuf, limits.doorHelloBytes);
      if (parsed.status === "need_more") return;
      if (parsed.status !== "ok") {
        bumpDrop("door_bad_hello");
        teardown(false);
        return;
      }
      const isTurnAlpn = parsed.alpn.some((p) => p === "stun.turn" || p === "stun.nat-discovery");
      const isTurnSni = Boolean(normTurnTlsHost && parsed.sni === normTurnTlsHost);
      if (normTurnUpstream && (isTurnAlpn || isTurnSni)) {
        if (helloTimer) {
          clearTimeout(helloTimer);
          helloTimer = null;
        }
        const initial = helloBuf;
        helloBuf = Buffer.alloc(0);
        const up = netConnect({ host: normTurnUpstream.host, port: normTurnUpstream.port });
        up.setNoDelay(true);
        turnUpstreamSock = up;
        activeTurnTlsConns++;
        totalTurnTlsConns++;
        touch();
        socket.pause();
        up.once("connect", () => {
          if (closed) return;
          const ok = up.write(initial);
          if (ok && !socket.destroyed) socket.resume();
        });
        up.on("drain", () => {
          if (!closed && !socket.destroyed) socket.resume();
        });
        socket.on("drain", () => {
          if (!closed && !up.destroyed) up.resume();
        });
        up.on("data", (upChunk) => {
          if (closed) return;
          touch();
          if (!socket.write(upChunk)) {
            up.pause();
          }
        });
        up.on("end", () => teardown(false));
        up.on("close", () => teardown(false));
        up.on("error", () => teardown(false));
        return;
      }
      if (!normDoorDomain || !parsed.sni) {
        bumpDrop("door_bad_hello");
        teardown(false);
        return;
      }
      const suffix = `.${normDoorDomain}`;
      if (!parsed.sni.endsWith(suffix)) {
        bumpDrop("door_unroutable");
        teardown(false);
        return;
      }
      const slug = parsed.sni.slice(0, parsed.sni.length - suffix.length);
      if (!slug || slug.includes(".")) {
        bumpDrop("door_unroutable");
        teardown(false);
        return;
      }
      const entry = doors.get(slug);
      if (!entry || entry.ws.readyState !== entry.ws.OPEN) {
        bumpDrop("door_unroutable");
        teardown(false);
        return;
      }
      if (entry.conns.size >= limits.doorConnsPerDevice) {
        bumpDrop("door_busy");
        say("door_busy", `[relay] ${short(entry.id)} 密文门并发流已满（${limits.doorConnsPerDevice}），拒新流`);
        teardown(false);
        return;
      }
      if (helloTimer) {
        clearTimeout(helloTimer);
        helloTimer = null;
      }
      const connId = `c${(++doorSeq).toString(36)}`;
      const handle = {
        socket,
        touch,
        closeFromDaemon: () => {
          if (closed) return;
          closed = true;
          clearTimers();
          releaseIp();
          routed = null;
          entry.conns.delete(connId);
          socket.end();
          const force = setTimeout(() => {
            if (!socket.destroyed) socket.destroy();
          }, 2_000);
          force.unref?.();
        },
        destroy: () => teardown(false),
      };
      entry.conns.set(connId, handle);
      routed = { entry, connId };
      touch();
      send(entry.ws, {
        t: "door_open",
        conn: connId,
        sni: parsed.sni,
        ...(parsed.alpn.length > 0 ? { alpn: parsed.alpn } : {}),
      });
      const initial = helloBuf;
      helloBuf = Buffer.alloc(0);
      sendRawChunks(entry.ws, connId, initial);
    });

    socket.on("end", () => teardown(true));
    socket.on("close", () => teardown(true));
    socket.on("error", () => teardown(true));
  }

  return {
    attach,
    attachDoorSocket,
    sweep: sweepMailbox,
    /** 退出 / 关服务前把两份都同步落一次盘。 */
    flushSync: () => {
      tokensWriter?.flushSync();
      mailboxWriter?.flushSync();
    },
    stats: () => ({
      version: PROTOCOL_VERSION,
      caps,
      // 两个落盘开关：没开的那份重启就没了，值班的人得一眼看见。
      persist: { pushTokens: !!pushTokensFile, mailbox: !!mailboxFile },
      devices: online.size,
      doors: doors.size,
      doorConns: [...doors.values()].reduce((s, d) => s + d.conns.size, 0),
      turnTlsConns: activeTurnTlsConns,
      turnTlsTotal: totalTurnTlsConns,
      pushTokens: pushTokens.size,
      liveActivity: !!pushLiveActivity,
      // 此刻有几张锁屏卡登记了更新 token、其中几张正由一台电脑改着。
      activities: [...pushTokens.values()].filter((r) => r.lau).length,
      activitiesDriven: [...pushTokens.values()].filter((r) => r.lau && r.act?.live).length,
      unackedWakes,
      queued: [...mailbox.values()].reduce((s, l) => s + l.length, 0),
      queuedBytes: mailboxBytes,
      dropped: { ...dropped },
    }),
    _internals: { online, watchers, doors, pushTokens, mailbox, lastPeers, connsPerIp, limits },
  };
}

// ---------- APNs 直连：普通推送（原生手机端）与 Live Activity 的 push-to-start ----------

/** APNs 一条推送的上限是 4KB：留一点余量给 Apple 自己加的东西。 */
export const APNS_MAX = 3900;

/**
 * 原生手机端的普通推送：`mutable-content` 让通知扩展先拿到它。`roviix.env` 是这一帧原样的密文信封（seq · from · to ·
 * nonce · ct），扩展用钥匙串里这台手机的钥拆开、换上真的正文与键——中继看不见内容，Apple 也看不见。整条装不下 4KB 时
 * 不带信封时由系统通过本地化键显示通用提示。要人决定的那两种是 Time Sensitive。
 */
export function apnsAlertPayload({ body, kind, locKey, requestId, env }) {
  const decidable = needsDecision(kind);
  const base = {
    aps: {
      alert: apnsLocalizedAlert({ body, locKey }, decidable ? "ROVIIX_PUSH_CARD" : "ROVIIX_PUSH_NOTICE"),
      sound: "default",
      "mutable-content": 1,
      "thread-id": requestId ? `req-${requestId}` : "roviix",
      "interruption-level": decidable ? "time-sensitive" : "active",
      ...(decidable ? { category: "ROVIIX_CARD" } : {}),
    },
    roviix: { kind, ...(requestId ? { request_id: requestId } : {}) },
  };
  if (env && typeof env.ct === "string" && typeof env.nonce === "string") {
    const sealed = { ...base, roviix: { ...base.roviix, env: { seq: env.seq, from: env.from, to: env.to, nonce: env.nonce, ct: env.ct } } };
    if (Buffer.byteLength(JSON.stringify(sealed)) <= APNS_MAX) return sealed;
  }
  return base;
}

async function apnsAlert(cfg, { to, body, kind, locKey, requestId, priority, env }) {
  // 系统从 App 的资源取字；线上默认提示不传 body，以免覆盖 loc-key。
  const alertBody = !locKey && body === genericPushBody(kind) ? undefined : body;
  const payload = Buffer.from(JSON.stringify(apnsAlertPayload({ body: alertBody, kind, locKey, requestId, env })));
  return apnsSend(cfg, to, payload, {
    "apns-topic": cfg.bundleId,
    "apns-push-type": "alert",
    "apns-priority": priority === "high" ? "10" : "5",
    ...(requestId ? { "apns-collapse-id": requestId } : {}),
  });
}

/** APNs 的两个环境。同一把 `.p8` 两边都认；一枚 token 只属于其中一个。 */
const APNS_PROD = "https://api.push.apple.com";
const APNS_SANDBOX = "https://api.sandbox.push.apple.com";
export const apnsOtherHost = (host) => (host === APNS_PROD ? APNS_SANDBOX : host === APNS_SANDBOX ? APNS_PROD : null);
/** 试出来的：哪一枚 token 归哪个环境（只在内存里；重启后头一推再试一次）。 */
const apnsHostOf = new Map();

/** APNs 返回 BadDeviceToken 时换另一个环境再试一次，成功后记住所用的环境。 */
export async function apnsTry(post, to, defaultHost, known = apnsHostOf) {
  const first = known.get(to) ?? defaultHost;
  try {
    return await post(first);
  } catch (e) {
    const other = apnsOtherHost(first);
    if (!other || !/apns 400\b.*BadDeviceToken/.test(String(e?.message ?? ""))) throw e;
    const out = await post(other);
    if (known.size >= 4096) known.clear();
    known.set(to, other);
    return out;
  }
}

function apnsSend(cfg, to, payload, headers) {
  return apnsTry((host) => apnsPost(host, cfg, to, payload, headers), to, cfg.host);
}

function apnsPost(host, cfg, to, payload, headers) {
  const session = apnsConnection(host);
  return new Promise((resolve, reject) => {
    const req = session.request({
      ":method": "POST",
      ":path": `/3/device/${to}`,
      authorization: `bearer ${apnsJwt(cfg)}`,
      ...headers,
      "content-type": "application/json",
      "content-length": String(payload.length),
    });
    let status = 0;
    let text = "";
    req.setEncoding("utf8");
    req.on("response", (h) => (status = Number(h[":status"])));
    req.on("data", (c) => (text += c));
    req.on("error", reject);
    req.on("end", () => {
      if (status === 200) resolve();
      else reject(new Error(`apns ${status} ${text.trim()}`));
    });
    req.setTimeout(10_000, () => req.close());
    req.end(payload);
  });
}

/** 给 APNs 的 JWT（ES256）。Apple 要求至少每小时换、不多于每 20 分钟一次：这里缓存 50 分钟。 */
const apnsJwtCache = { token: null, at: 0 };
export function apnsJwt({ keyFile, keyId, teamId }, now = Date.now()) {
  if (apnsJwtCache.token && now - apnsJwtCache.at < 50 * 60_000) return apnsJwtCache.token;
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const signing = `${b64({ alg: "ES256", kid: keyId, typ: "JWT" })}.${b64({ iss: teamId, iat: Math.floor(now / 1000) })}`;
  const key = createPrivateKey(readFileSync(keyFile));
  // JOSE 要的是裸 R||S，不是 DER。
  const sig = cryptoSign("sha256", Buffer.from(signing), { key, dsaEncoding: "ieee-p1363" });
  apnsJwtCache.token = `${signing}.${sig.toString("base64url")}`;
  apnsJwtCache.at = now;
  return apnsJwtCache.token;
}

/** 锁屏卡起始推送使用通用提示。密文信封装得下时由设备解开并更新卡片。 */
export function liveActivityStartPayload({ body, kind, locKey, requestId, sound = true, env, state }, now = Date.now()) {
  const generic = {
    count: 1,
    agent: "Roviix",
    project: "",
    kind: kind === "elicitation" ? "question" : "permission",
    cmdProgram: "",
    cmdVerb: body || "",
    cmdMiddle: "",
    cmdTarget: "",
    why: body ? "点开看正文" : "",
    highRisk: false,
    canAllow: false,
    pending: true,
    startedAt: now,
    expiresAt: 0,
    ...(requestId ? { requestId } : {}),
  };
  const payload = (p) => ({
    aps: {
      timestamp: Math.floor(now / 1000),
      event: "start",
      "attributes-type": "LiveActivityAttributes",
      // 点卡片打开的地址：知道是哪条请求就直达它（与 App 自己起的卡一致），否则回首页。
      attributes: { url: requestId ? `roviix://request/${encodeURIComponent(requestId)}` : "roviix://" },
      "content-state": { name: "InboxActivity", props: JSON.stringify(p) },
      alert: {
        ...apnsLocalizedAlert({ body, locKey }, "ROVIIX_LIVE_ACTIVITY"),
        ...(sound ? { sound: "default" } : {}),
      },
    },
  });
  const fits = (p) => Buffer.byteLength(JSON.stringify(p)) <= APNS_MAX;
  const withEnv =
    env && typeof env.ct === "string" && typeof env.nonce === "string"
      ? (p) => ({ ...p, env: { seq: env.seq, from: env.from, to: env.to, nonce: env.nonce, ct: env.ct } })
      : null;
  // 电脑给了封好的卡面（`hint.act.state`：这部手机给它的那把钥封的，widget 自己拆）就用它——这张卡一出来就是真的，不等 App
  // 被拉起来。那一帧的密文（`env`，App 拆开它认下这张卡）装得下也带上；两样合起来过了 4KB 先留卡面：App 起来之后自己从信箱拿那张卡。
  // 卡面自己就装不下，退回通用的那一份。
  const sealed = plainObject(state);
  const candidates = [
    ...(sealed && withEnv ? [withEnv(sealed)] : []),
    ...(sealed ? [sealed] : []),
    ...(withEnv ? [withEnv(generic)] : []),
  ];
  for (const p of candidates) {
    const out = payload(p);
    if (fits(out)) return out;
  }
  return payload(generic);
}

/**
 * 改、收一张已经在锁屏上的卡（`pushActivity`）：`content-state` 与起卡的同一个形状，`props` 是电脑给的那一份卡面的 JSON 字串。
 * `stale`（unix 秒）是这一份到几时算过时，`dismiss` 只对 `end` 有用：收了之后在锁屏上留到几时。
 * 装不下 4KB 就去掉封着的那一截 `z`（widget 照那几样明文的码画通用的样子）；还装不下回 null，不发。
 */
export function liveActivityUpdatePayload({ event, state, stale, dismiss }, now = Date.now()) {
  const payload = (p) => ({
    aps: {
      timestamp: Math.floor(now / 1000),
      event: event === "end" ? "end" : "update",
      "content-state": { name: "InboxActivity", props: JSON.stringify(p) },
      ...(Number.isFinite(stale) && stale > 0 ? { "stale-date": Math.floor(stale) } : {}),
      ...(event === "end" && Number.isFinite(dismiss) && dismiss > 0 ? { "dismissal-date": Math.floor(dismiss) } : {}),
    },
  });
  const fits = (p) => Buffer.byteLength(JSON.stringify(p)) <= APNS_MAX;
  const full = payload(state ?? {});
  if (fits(full)) return full;
  const { z: _z, ...bare } = state ?? {};
  const slim = payload(bare);
  return fits(slim) ? slim : null;
}

/** 每个环境一条 HTTP/2 连接，用到才连。 */
const apnsSessions = new Map();
function apnsConnection(host) {
  const have = apnsSessions.get(host);
  if (have && !have.closed && !have.destroyed) return have;
  const session = h2connect(host);
  session.on("error", () => {});
  session.on("close", () => {
    if (apnsSessions.get(host) === session) apnsSessions.delete(host);
  });
  apnsSessions.set(host, session);
  return session;
}

async function apnsPushToStart(cfg, { to, body, kind, locKey, requestId, sound = true, env, state }) {
  const alertBody = !locKey && body === genericPushBody(kind) ? undefined : body;
  const payload = Buffer.from(JSON.stringify(liveActivityStartPayload({
    body: alertBody, kind, locKey, requestId, sound, env, state,
  })));
  return apnsSend(cfg, to, payload, {
    "apns-topic": `${cfg.bundleId}.push-type.liveactivity`,
    "apns-push-type": "liveactivity",
    "apns-priority": "10",
    "apns-expiration": "0",
  });
}

/**
 * 改、收一张锁屏卡。不急的（在跑的那一步换了）走优先级 5：Apple 不把它算进每小时的额度，手机省电时会攒一攒；
 * 急的（换了一种：来了卡、收了口）走 10。手机一时收不到（进了电梯）时 APNs 替它留着最新的一份：改的留十分钟，收的留一小时。
 */
async function apnsActivityUpdate(cfg, { to, event, state, stale, dismiss, urgent }) {
  const body = liveActivityUpdatePayload({ event, state, stale, dismiss });
  if (!body) throw new Error("锁屏卡的这一份装不下 4KB");
  const keep = event === "end" ? 3600 : 600;
  return apnsSend(cfg, to, Buffer.from(JSON.stringify(body)), {
    "apns-topic": `${cfg.bundleId}.push-type.liveactivity`,
    "apns-push-type": "liveactivity",
    "apns-priority": urgent || event === "end" ? "10" : "5",
    "apns-expiration": String(Math.floor(Date.now() / 1000) + keep),
  });
}

// ---------- Android 零明文推送：FCM HTTP v1 高优 Data Message 与 UnifiedPush 直推 ----------

export function androidSealedPayload({ body, kind, requestId, event, env, state, stale, dismiss }) {
  const base = {
    v: "1",
    kind: String(kind ?? "permission"),
    ...(body ? { body: String(body) } : {}),
    ...(requestId ? { request_id: String(requestId) } : {}),
    ...(event ? { event: String(event) } : {}),
    ...(Number.isFinite(stale) && stale > 0 ? { stale: String(Math.floor(stale)) } : {}),
    ...(Number.isFinite(dismiss) && dismiss > 0 ? { dismiss: String(Math.floor(dismiss)) } : {}),
  };
  const fits = (o) => Buffer.byteLength(JSON.stringify(o)) <= APNS_MAX;
  const sealedEnv =
    env && typeof env.ct === "string" && typeof env.nonce === "string"
      ? JSON.stringify({ seq: env.seq, from: env.from, to: env.to, nonce: env.nonce, ct: env.ct })
      : null;
  const sealedState = state && typeof state === "object" ? JSON.stringify(state) : null;
  if (sealedEnv && sealedState) {
    const both = { ...base, env: sealedEnv, state: sealedState };
    if (fits(both)) return both;
  }
  if (sealedEnv) {
    const withEnv = { ...base, env: sealedEnv };
    if (fits(withEnv)) return withEnv;
  }
  if (sealedState) {
    const withState = { ...base, state: sealedState };
    if (fits(withState)) return withState;
    const { z: _z, ...bare } = state;
    const slim = { ...base, state: JSON.stringify(bare) };
    if (fits(slim)) return slim;
  }
  return base;
}

const fcmAuthCache = { token: null, exp: 0 };

function httpJsonPost(urlStr, headers, bodyBuf, timeoutMs = 10_000) {
  const u = new URL(urlStr);
  const reqFn = u.protocol === "https:" ? httpsRequest : httpRequest;
  return new Promise((resolve, reject) => {
    const req = reqFn(
      u,
      {
        method: "POST",
        headers: {
          ...headers,
          "content-length": String(bodyBuf.length),
        },
      },
      (res) => {
        let text = "";
        res.setEncoding("utf8");
        res.on("data", (c) => (text += c));
        res.on("end", () => resolve({ status: res.statusCode ?? 0, text }));
      },
    );
    req.on("error", reject);
    req.setTimeout(timeoutMs, () => req.destroy(new Error("timeout")));
    req.end(bodyBuf);
  });
}

async function fcmAccessToken(cfg, now = Date.now()) {
  if (fcmAuthCache.token && now < fcmAuthCache.exp - 60_000) return fcmAuthCache.token;
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const iat = Math.floor(now / 1000);
  const assertionHead = b64({ alg: "RS256", typ: "JWT" });
  const assertionClaim = b64({
    iss: cfg.clientEmail,
    scope: "https://www.googleapis.com/auth/firebase.messaging",
    aud: cfg.tokenUri,
    iat,
    exp: iat + 3600,
  });
  const unsigned = `${assertionHead}.${assertionClaim}`;
  const sig = cryptoSign("RSA-SHA256", Buffer.from(unsigned), createPrivateKey(cfg.privateKey));
  const form = Buffer.from(
    `grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=${unsigned}.${sig.toString("base64url")}`,
  );
  const { status, text } = await httpJsonPost(
    cfg.tokenUri,
    { "content-type": "application/x-www-form-urlencoded" },
    form,
  );
  if (status !== 200) throw new Error(`fcm_oauth ${status} ${text.slice(0, 160)}`);
  const parsed = JSON.parse(text);
  fcmAuthCache.token = parsed.access_token;
  fcmAuthCache.exp = now + (Number(parsed.expires_in) || 3600) * 1000;
  return fcmAuthCache.token;
}

async function fcmPost(cfg, message) {
  const bearer = await fcmAccessToken(cfg);
  const endpoint = `${cfg.host.replace(/\/+$/, "")}/v1/projects/${encodeURIComponent(cfg.projectId)}/messages:send`;
  const payload = Buffer.from(JSON.stringify({ message }));
  const { status, text } = await httpJsonPost(
    endpoint,
    { authorization: `Bearer ${bearer}`, "content-type": "application/json" },
    payload,
  );
  if (status >= 200 && status < 300) return;
  throw new Error(`fcm ${status} ${text.trim().slice(0, 240)}`);
}

async function fcmDataAlert(cfg, { to, body, kind, requestId, priority, env, state }) {
  const data = androidSealedPayload({ body, kind, requestId, env, state });
  return fcmPost(cfg, {
    token: to,
    data,
    android: {
      priority: priority === "high" || kind === "permission" || kind === "elicitation" ? "high" : "normal",
      ttl: "900s",
      ...(requestId ? { collapse_key: requestId.slice(0, 64) } : {}),
    },
  });
}

async function fcmActivityUpdate(cfg, { to, event, state, stale, dismiss, urgent }) {
  const data = androidSealedPayload({ kind: "activity", event, state, stale, dismiss });
  return fcmPost(cfg, {
    token: to,
    data,
    android: {
      priority: urgent || event === "end" ? "high" : "normal",
      ttl: event === "end" ? "3600s" : "600s",
      collapse_key: "roviix-live-capsule",
    },
  });
}

async function unifiedPushSend({ to, body, kind, requestId, event, priority, env, state, stale, dismiss }) {
  const data = androidSealedPayload({ body, kind, requestId, event, env, state, stale, dismiss });
  const payload = Buffer.from(JSON.stringify(data));
  const { status, text } = await httpJsonPost(
    to,
    {
      "content-type": "application/json",
      urgency: priority === "high" ? "high" : "normal",
      ttl: event === "end" ? "3600" : "900",
    },
    payload,
  );
  if (status >= 200 && status < 300) return;
  throw new Error(`up ${status} ${text.trim().slice(0, 160)}`);
}

export function startServer({
  port = PORT,
  host = HOST,
  doorPort = DOOR_PORT,
  doorDomain = DOOR_DOMAIN,
  turnUrls = TURN_URLS,
  turnSecret = TURN_SECRET,
  turnTtlSecs = TURN_TTL_SECS,
  turnTlsUpstream = TURN_TLS_UPSTREAM,
  turnTlsHost = TURN_TLS_HOST,
  turnTlsPort = TURN_TLS_PORT,
  log = console,
  pushLiveActivity,
  pushActivityUpdate,
  pushAlert,
  pushFcm,
  pushFcmActivity,
  pushUnified,
  wakeDevice,
  deviceWakeCooldownMs,
  pushCooldownMs,
  activityOrphanMs,
  wakeUnackedMs,
  pushTokensFile,
  mailboxFile,
  mailboxDefaultTtlMs,
  limits,
  trustProxy,
  now,
} = {}) {
  const relay = createRelay({
    log,
    pushLiveActivity,
    pushActivityUpdate,
    pushAlert,
    pushFcm,
    pushFcmActivity,
    pushUnified,
    wakeDevice,
    deviceWakeCooldownMs,
    pushCooldownMs,
    activityOrphanMs,
    wakeUnackedMs,
    pushTokensFile,
    mailboxFile,
    mailboxDefaultTtlMs,
    doorDomain,
    turnUrls,
    turnSecret,
    turnTtlSecs,
    turnTlsUpstream,
    turnTlsHost,
    turnTlsPort,
    limits,
    trustProxy,
    now,
  });
  if (APNS) log.info?.(`[relay] iOS 推送已开（APNs 直连，${APNS.host}，key ${APNS.keyId}）`);
  if (FCM) log.info?.(`[relay] Android FCM 零明文推送已开（project ${FCM.projectId}）`);
  if (!APNS && !FCM) log.info?.("[relay] APNs/FCM 凭证未配（UnifiedPush 直推仍可用）");
  if (!(mailboxFile ?? MAILBOX_FILE)) log.info?.("[relay] 信箱只在内存里（没给 MAILBOX_FILE）：重启会丢掉正替人保管的帧");
  const http = createServer((req, res) => {
    const rawPath = typeof req.url === "string" ? req.url.split("?")[0] : "";
    if (rawPath === "/healthz") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true, ...relay.stats() }));
      return;
    }
    res.writeHead(404);
    res.end();
  });
  const wss = new WebSocketServer({ server: http, maxPayload: WS_MAX_PAYLOAD });
  wss.on("connection", (ws, req) => relay.attach(ws, req));
  const doorSockets = new Set();
  const doorServer =
    doorPort !== null &&
    doorPort !== undefined &&
    Number.isFinite(doorPort) &&
    (doorDomain || parseUpstreamEndpoint(turnTlsUpstream))
      ? createNetServer((sock) => {
          doorSockets.add(sock);
          sock.on("close", () => doorSockets.delete(sock));
          relay.attachDoorSocket(sock);
        })
      : null;
  const heartbeat = setInterval(() => {
    for (const ws of wss.clients) {
      if (ws.isAlive === false) {
        ws.terminate();
        continue;
      }
      ws.isAlive = false;
      ws.ping();
    }
    relay.sweep();
  }, 30_000);
  wss.on("close", () => clearInterval(heartbeat));
  return new Promise((resolve, reject) => {
    http.once("error", reject);
    http.listen(port, host, () => {
      const addr = http.address();
      log.info?.(`[relay] 监听 ws://${host}:${addr.port}（/healthz 可探活）`);
      const finish = (boundDoorPort) =>
        resolve({
          http,
          wss,
          doorServer,
          relay,
          port: addr.port,
          doorPort: boundDoorPort,
          close: () =>
            new Promise((r) => {
              clearInterval(heartbeat);
              relay.flushSync();
              for (const s of doorSockets) s.destroy();
              for (const c of wss.clients) c.terminate();
              const closeHttp = () => wss.close(() => http.close(() => r()));
              if (doorServer) doorServer.close(() => closeHttp());
              else closeHttp();
            }),
        });
      if (!doorServer) {
        finish(null);
        return;
      }
      doorServer.once("error", reject);
      doorServer.listen(doorPort, host, () => {
        const dAddr = doorServer.address();
        log.info?.(`[relay] 密文门监听 tcp://${host}:${dAddr.port}（*.${doorDomain} → 设备本机终结 TLS）`);
        finish(dAddr.port);
      });
    });
  });
}

const isMain = process.argv[1] && import.meta.url === new URL(`file://${process.argv[1]}`).href;
if (isMain) {
  startServer()
    .then((srv) => {
      // 容器停机（docker stop / compose down）走 SIGTERM：攒着没写的那点变动同步落一次盘再走。
      for (const sig of ["SIGINT", "SIGTERM"]) {
        process.once(sig, () => {
          srv.relay.flushSync();
          void srv.close().then(() => process.exit(0));
        });
      }
    })
    .catch((e) => {
      console.error(e);
      process.exit(1);
    });
}
