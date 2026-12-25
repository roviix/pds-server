// 无状态密码学配额票据（HomeEntitlement）：账密物理隔离，PDS 不连任何账号库、不知用户邮箱。
//
// 票据格式（JSON）：
//   { v: 1, home, plan, quota, media_quota, iat, exp, kid, sig }
// 被签原文（UTF-8）：
//   "roviix-entitlement-v1\n" + JSON.stringify({ v: 1, home, plan, quota, media_quota, iat, exp, kid })
//
// 规矩：
// - `kid` = sha256(issuer_ed_pub).hex()[0..16]，支持多把发行公钥平滑轮换；
// - 验签走 `ed25519.mjs` 的 `verifyStrict`（拒小阶点与非规范编码）；
// - `iat` 在同一个家上只进不退（防旧票据重放降级），完全相同的一张幂等放行；
// - 过期（`now >= exp`）后自动回落服务器基础配额，但已存密文的读、删、撤销永不阻断。

import { createHash } from "node:crypto";
import { b64url, isWeakPoint, signingKeys, unb64url, verifyStrict } from "./ed25519.mjs";

export const ENTITLEMENT_VERSION = 1;
export const ENTITLEMENT_DOMAIN = "roviix-entitlement-v1";

const ID32 = /^[0-9a-f]{32}$/;
const KID16 = /^[0-9a-f]{16}$/;
const PLAN_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;
const HEX64 = /^[0-9a-fA-F]{64}$/;
const ALLOWED_KEYS = new Set(["v", "home", "plan", "quota", "media_quota", "iat", "exp", "kid", "sig"]);

export function issuerKid(edPub) {
  const pub = Buffer.from(edPub);
  if (pub.length !== 32) throw new Error("发行公钥必须是 32 字节");
  return createHash("sha256").update(pub).digest("hex").slice(0, 16);
}

/** 解析单个 32 字节公钥（支持 64 位 hex 或严格 base64url）。 */
export function parsePubKey(raw) {
  const s = String(raw ?? "").trim();
  if (!s) return null;
  const buf = HEX64.test(s) ? Buffer.from(s, "hex") : unb64url(s);
  if (!buf || buf.length !== 32 || isWeakPoint(buf)) {
    throw new Error(`不合法的 Ed25519 发行公钥：${s.slice(0, 12)}…`);
  }
  return buf;
}

/** 解析逗号分隔的 `PDS_ISSUER_PUB` → `Map<kid, Buffer(32)>`。 */
export function parseIssuerPubs(spec) {
  const map = new Map();
  if (!spec) return map;
  const items = Array.isArray(spec) ? spec : String(spec).split(",");
  for (const item of items) {
    const pub = item instanceof Uint8Array ? Buffer.from(item) : parsePubKey(item);
    if (!pub) continue;
    if (pub.length !== 32 || isWeakPoint(pub)) throw new Error("发行公钥不合法或是小阶点");
    map.set(issuerKid(pub), pub);
  }
  return map;
}

/** 规范化待签名消息字节（固定字段次序）。 */
export function canonicalEntitlementBytes({ v = ENTITLEMENT_VERSION, home, plan, quota, media_quota, iat, exp, kid }) {
  const payload = { v, home, plan, quota, media_quota, iat, exp, kid };
  return Buffer.from(`${ENTITLEMENT_DOMAIN}\n${JSON.stringify(payload)}`, "utf8");
}

/** 用 32 字节发行方私钥种子签发一张 `HomeEntitlement`。 */
export function signEntitlement(seed, { home, plan = "pro", quota, media_quota, iat = Date.now(), exp }) {
  if (!ID32.test(home)) throw new Error("home 必须是 32 位小写十六进制");
  if (!PLAN_RE.test(plan)) throw new Error("plan 名称不合法");
  for (const [k, n] of Object.entries({ quota, media_quota })) {
    if (!Number.isSafeInteger(n) || n < 0) throw new Error(`${k} 必须是非负整数`);
  }
  for (const [k, n] of Object.entries({ iat, exp })) {
    if (!Number.isSafeInteger(n) || n <= 0) throw new Error(`${k} 必须是正整数毫秒时间戳`);
  }
  if (exp < iat) throw new Error("exp 不能早于 iat");
  const keys = signingKeys(seed);
  const kid = issuerKid(keys.ed);
  const base = { v: ENTITLEMENT_VERSION, home, plan, quota, media_quota, iat, exp, kid };
  const sig = b64url(keys.sign(canonicalEntitlementBytes(base)));
  return { ...base, sig };
}

/**
 * 严格校验并验签一张票据。
 * 成功返回规范化对象；失败返回 `{ error: string }`。
 */
export function verifyEntitlement(obj, issuerMap) {
  if (!issuerMap || issuerMap.size === 0) return { error: "这台 PDS 未启用配额票据验签" };
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return { error: "票据必须是 JSON 对象" };
  for (const k of Object.keys(obj)) {
    if (!ALLOWED_KEYS.has(k)) return { error: `不认识的票据字段 ${k}` };
  }
  const { v, home, plan, quota, media_quota, iat, exp, kid, sig } = obj;
  if (v !== ENTITLEMENT_VERSION) return { error: `不支持的票据版本 ${v}` };
  if (typeof home !== "string" || !ID32.test(home)) return { error: "票据里的 home 不合法" };
  if (typeof plan !== "string" || !PLAN_RE.test(plan)) return { error: "票据里的 plan 不合法" };
  if (!Number.isSafeInteger(quota) || quota < 0) return { error: "票据里的 quota 不合法" };
  if (!Number.isSafeInteger(media_quota) || media_quota < 0) return { error: "票据里的 media_quota 不合法" };
  if (!Number.isSafeInteger(iat) || iat <= 0) return { error: "票据里的 iat 不合法" };
  if (!Number.isSafeInteger(exp) || exp < iat) return { error: "票据里的 exp 不合法" };
  if (typeof kid !== "string" || !KID16.test(kid)) return { error: "票据里的 kid 不合法" };
  const sigBytes = unb64url(sig);
  if (!sigBytes || sigBytes.length !== 64) return { error: "票据签名编码不合法" };

  const pub = issuerMap.get(kid);
  if (!pub) return { error: `未知的发行钥 kid=${kid}` };
  const msg = canonicalEntitlementBytes({ v, home, plan, quota, media_quota, iat, exp, kid });
  if (!verifyStrict(pub, msg, sigBytes)) return { error: "票据签名验不过" };

  return { value: { v: ENTITLEMENT_VERSION, home, plan, quota, media_quota, iat, exp, kid, sig } };
}
