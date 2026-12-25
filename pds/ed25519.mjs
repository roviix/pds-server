// Ed25519 的那几下，与 daemon 的 ed25519-dalek `verify_strict` 同一条规矩。零依赖，只用 node:crypto 与 BigInt。
//
// 为什么不直接用 node:crypto 的 verify：它走 OpenSSL，不拒小阶点——公钥是单位元（`01 00…00`）时，
// R = 单位元、S = 0 这一个签名对任何消息都验得过。daemon 那边 `verify_strict` 拒小阶的公钥与 R，
// 同一条链、同一个请求两边判得不一样，PDS 就会放进一个 daemon 永远不认的「成员」。所以这里先按曲线算一遍阶，再交给 OpenSSL。
//
// base64url 也按 daemon 的解法：不带 `=`、末尾不能有多余的位（`base64` crate 缺省拒它们；Node 的 Buffer 什么都收）。

import { createPrivateKey, createPublicKey, sign as edSign, verify as edVerify } from "node:crypto";

const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const X25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex");

/** 种子（32 字节）→ 一台设备的签名钥：原始公钥、私钥对象、签名函数。与 daemon `SigningKey::from_bytes` 同一把。 */
export function signingKeys(seed) {
  const s = Buffer.from(seed);
  if (s.length !== 32) throw new Error("种子必须是 32 字节");
  const privateKey = createPrivateKey({ key: Buffer.concat([ED25519_PKCS8_PREFIX, s]), format: "der", type: "pkcs8" });
  const ed = createPublicKey(privateKey).export({ format: "der", type: "spki" }).subarray(-32);
  return { ed: Buffer.from(ed), privateKey, sign: (msg) => edSign(null, Buffer.from(msg), privateKey) };
}

/** 种子 → X25519 公钥（只给造向量用；PDS 自己从不协商）。 */
export function x25519Public(seed) {
  const k = createPrivateKey({ key: Buffer.concat([X25519_PKCS8_PREFIX, Buffer.from(seed)]), format: "der", type: "pkcs8" });
  return Buffer.from(createPublicKey(k).export({ format: "der", type: "spki" }).subarray(-32));
}

// ---------- 曲线：只为判小阶 ----------

const P = (1n << 255n) - 19n;
const D = mod(-121665n * inv(121666n));
const SQRT_M1 = pow(2n, (P - 1n) / 4n);

function mod(a) {
  const r = a % P;
  return r < 0n ? r + P : r;
}

function pow(b, e) {
  let r = 1n;
  let x = mod(b);
  let n = e;
  while (n > 0n) {
    if (n & 1n) r = (r * x) % P;
    x = (x * x) % P;
    n >>= 1n;
  }
  return r;
}

function inv(a) {
  return pow(a, P - 2n);
}

/** 32 字节的点编码 → 仿射的 `[x, y]`；不在曲线上回 `null`。与 curve25519-dalek 的 decompress 同一种解法：y 取低 255 位（≥ p 的照样约），x = 0 时的符号位不拒。 */
function decode(bytes) {
  if (bytes.length !== 32) return null;
  const b = Buffer.from(bytes);
  const sign = b[31] >> 7;
  b[31] &= 0x7f;
  const y = mod(BigInt(`0x${Buffer.from(b).reverse().toString("hex")}`));
  const y2 = (y * y) % P;
  const u = mod(y2 - 1n);
  const v = mod(D * y2 + 1n);
  // x = u·v³·(u·v⁷)^((p−5)/8)，再看 v·x² 是 u 还是 −u。
  const v3 = (v * v % P) * v % P;
  const v7 = (v3 * v3 % P) * v % P;
  let x = (u * v3 % P) * pow(u * v7, (P - 5n) / 8n) % P;
  const vx2 = (v * x % P) * x % P;
  if (vx2 === u) {
    // x 就是它
  } else if (vx2 === mod(-u)) {
    x = (x * SQRT_M1) % P;
  } else {
    return null;
  }
  if (Number(x & 1n) !== sign) x = mod(-x);
  return [x, y];
}

/**
 * 射影坐标 `(X : Y : Z)` 下一个点加它自己（a = −1 的 dbl-2008-bbjlp，不做求逆）。
 * 曲线上的点代进去 F、J 都不为零（d 不是平方数），所以小阶点也照样算得对。
 */
function double([X, Y, Z]) {
  const B = (X + Y) * (X + Y) % P;
  const C = X * X % P;
  const Dd = Y * Y % P;
  const E = mod(-C);
  const F = (E + Dd) % P;
  const H = Z * Z % P;
  const J = mod(F - 2n * H);
  return [mod(B - C - Dd) * J % P, F * mod(E - Dd) % P, F * J % P];
}

/** 这个编码是不是一个小阶点（阶是 1、2、4、8）：乘 8（连着加倍三次）落到单位元 `(0 : λ : λ)` 上。解不开的也算不能用（回 `true`）。 */
export function isWeakPoint(bytes) {
  const a = decode(bytes);
  if (!a) return true;
  let p = [a[0], a[1], 1n];
  for (let i = 0; i < 3; i++) p = double(p);
  return p[0] === 0n && p[1] === p[2];
}

/** 验一个签名，照 dalek 的 `verify_strict`：公钥与 R 都不能是小阶点，其余交给 OpenSSL（S 要是规范的、R 按编码比）。 */
export function verifyStrict(edPub, msg, sig) {
  const pub = Buffer.from(edPub);
  const s = Buffer.from(sig);
  if (pub.length !== 32 || s.length !== 64) return false;
  if (isWeakPoint(pub) || isWeakPoint(s.subarray(0, 32))) return false;
  try {
    const key = createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, pub]), format: "der", type: "spki" });
    return edVerify(null, Buffer.from(msg), key, s);
  } catch {
    return false;
  }
}

/** 严格的 base64url：只有 `A–Z a–z 0–9 - _`，不带 `=`，末尾没有多余的位。解不开回 `null`。 */
export function unb64url(s) {
  if (typeof s !== "string" || !/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) return null;
  const b = Buffer.from(s, "base64url");
  return b.toString("base64url") === s ? b : null;
}

export function b64url(bytes) {
  return Buffer.from(bytes).toString("base64url");
}
