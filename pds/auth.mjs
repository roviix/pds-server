// PDS 的请求签法：每个请求用设备钥签一次（DESIGN「PDS：只管曾经」：daemon 与控制端直接连它，每个请求用设备钥签）。
//
//   Authorization: Roviix <设备 id>.<毫秒>.<签名>
//   被签的字节 = "roviix-pds-v1" ‖ lp(方法) ‖ lp(路径与查询，原样) ‖ t(u64 BE) ‖ sha256(正文)
//
// `lp(s)` = 4 字节大端长度 + UTF-8；签名是 URL-safe、不带 `=` 的 base64。路径里有家的 id 与对象名、查询里有条件写的版本，
// 都在签名里；正文空也签它的 sha256——换一个家、方法、对象、版本或正文，这个签名都不算数。
// 签名只证明「链上这一台在这一刻要做这件事」；能不能做，看它的角色（pds.mjs）。
// 将来 daemon 与手机签、PDS 验，三处对着同一组向量：spec/fixtures/pds/requests.json（test/fixtures.test.mjs 造）。

import { createHash } from "node:crypto";
import { b64url, unb64url, verifyStrict } from "./ed25519.mjs";

const TAG = Buffer.from("roviix-pds-v1");
// 设备 id 是 32 个小写十六进制；毫秒是不带前导零的十进制；64 字节的签名是 86 个 base64url 字符。
const HEADER = /^Roviix ([0-9a-f]{32})\.([1-9][0-9]{0,15})\.([A-Za-z0-9_-]{86})$/;

function lp(s) {
  const b = Buffer.from(s, "utf8");
  const len = Buffer.alloc(4);
  len.writeUInt32BE(b.length, 0);
  return Buffer.concat([len, b]);
}

/** 被签的字节。`target` 是请求行里原样的那一串（路径加查询），`t` 是毫秒，`body` 是正文的字节（没有就空）。 */
export function requestMessage(method, target, t, body) {
  const tb = Buffer.alloc(8);
  tb.writeBigUInt64BE(BigInt(t), 0);
  const digest = createHash("sha256")
    .update(body ?? Buffer.alloc(0))
    .digest();
  return Buffer.concat([TAG, lp(method), lp(target), tb, digest]);
}

/** 签一个请求，回 `Authorization` 头的值。`keys` 是 `signingKeys(seed)`。 */
export function authorization(keys, device, method, target, t, body) {
  return `Roviix ${device}.${t}.${b64url(keys.sign(requestMessage(method, target, t, body)))}`;
}

/** 读 `Authorization` 头：`{ device, t, sig }`（`sig` 是那串 base64url，`sigBytes` 是它解开的 64 字节）；读不懂回 `null`。 */
export function parseAuthorization(value) {
  const m = typeof value === "string" ? HEADER.exec(value) : null;
  if (!m) return null;
  const t = Number(m[2]);
  const sigBytes = unb64url(m[3]);
  if (!Number.isSafeInteger(t) || !sigBytes || sigBytes.length !== 64) return null;
  return { device: m[1], t, sig: m[3], sigBytes };
}

/** 这个请求是不是公钥 `edHex` 的那一台签的。 */
export function verifyRequest(edHex, auth, method, target, body) {
  return verifyStrict(Buffer.from(edHex, "hex"), requestMessage(method, target, auth.t, body), auth.sigBytes);
}
