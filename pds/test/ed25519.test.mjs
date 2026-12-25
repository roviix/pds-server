// 验签照 dalek 的 verify_strict：小阶的公钥与 R 不收、S 要规范；base64url 照 `base64` crate 的严格解法。
import { test } from "node:test";
import assert from "node:assert/strict";
import { verify as edVerify, createPublicKey } from "node:crypto";
import { b64url, isWeakPoint, signingKeys, unb64url, verifyStrict } from "../ed25519.mjs";

const hex = (s) => Buffer.from(s, "hex");

// 八个小阶点（阶 1、2、4、8）的规范编码，加上几种不规范的写法（符号位、y ≥ p）
const SMALL_ORDER = [
  "0100000000000000000000000000000000000000000000000000000000000000",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0000000000000000000000000000000000000000000000000000000000000080",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
  "0100000000000000000000000000000000000000000000000000000000000080",
  "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
];

test("种子 [7;32] 与 daemon 的向量是同一把钥", () => {
  assert.equal(signingKeys(Buffer.alloc(32, 7)).ed.toString("hex"), "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c");
});

test("小阶点都认得出来；素数阶与混合阶的点不算", () => {
  for (const h of SMALL_ORDER) assert.equal(isWeakPoint(hex(h)), true, h);
  const k = signingKeys(Buffer.alloc(32, 7));
  assert.equal(isWeakPoint(k.ed), false);
  // 取反 y 并翻符号位 = 加上阶 2 的那个点：混合阶，dalek 的 is_small_order 也不算它小
  const P = (1n << 255n) - 19n;
  const b = Buffer.from(k.ed);
  const sign = b[31] >> 7;
  b[31] &= 0x7f;
  const y = (P - BigInt(`0x${Buffer.from(b).reverse().toString("hex")}`)) % P;
  const mixed = Buffer.from(y.toString(16).padStart(64, "0"), "hex").reverse();
  mixed[31] |= (sign ^ 1) << 7;
  assert.equal(isWeakPoint(mixed), false);
  // 解不开的编码也不能用
  assert.equal(isWeakPoint(hex("02".padEnd(64, "0"))), true);
});

test("单位元的公钥加 R = 单位元、S = 0：OpenSSL 收，verifyStrict 不收", () => {
  const pub = hex(SMALL_ORDER[0]);
  const sig = Buffer.concat([hex(SMALL_ORDER[0]), Buffer.alloc(32)]);
  const key = createPublicKey({ key: Buffer.concat([hex("302a300506032b6570032100"), pub]), format: "der", type: "spki" });
  assert.equal(edVerify(null, Buffer.from("任何消息"), key, sig), true, "这就是要多算一遍阶的原因");
  assert.equal(verifyStrict(pub, Buffer.from("任何消息"), sig), false);
});

test("好的签名验得过；R 是小阶点、S 不规范、长度不对都不过", () => {
  const k = signingKeys(Buffer.alloc(32, 9));
  const msg = Buffer.from("roviix");
  const sig = k.sign(msg);
  assert.equal(verifyStrict(k.ed, msg, sig), true);
  assert.equal(verifyStrict(k.ed, Buffer.from("roviiy"), sig), false);
  const badR = Buffer.from(sig);
  hex(SMALL_ORDER[4]).copy(badR, 0);
  assert.equal(verifyStrict(k.ed, msg, badR), false);
  // S + ℓ：同一个方程，不规范
  const L = (1n << 252n) + 27742317777372353535851937790883648493n;
  const s = BigInt(`0x${Buffer.from(sig.subarray(32)).reverse().toString("hex")}`) + L;
  const malleable = Buffer.concat([sig.subarray(0, 32), Buffer.from(s.toString(16).padStart(64, "0"), "hex").reverse()]);
  assert.equal(verifyStrict(k.ed, msg, malleable), false);
  assert.equal(verifyStrict(k.ed, msg, sig.subarray(0, 63)), false);
  assert.equal(verifyStrict(k.ed.subarray(0, 31), msg, sig), false);
});

test("base64url 照严格的解法：不带 =、没有多余的位、字符表只有 URL 那一套", () => {
  assert.deepEqual(unb64url("AA"), Buffer.from([0]));
  assert.deepEqual(unb64url(""), Buffer.alloc(0));
  for (const bad of ["AB", "A", "AA==", "AA=", "A+", "A/", "A A", "AA\n", null, 7]) assert.equal(unb64url(bad), null, String(bad));
  const bytes = Buffer.from([0xfb, 0xff, 0xfe]);
  assert.equal(b64url(bytes), "-__-");
  assert.deepEqual(unb64url(b64url(bytes)), bytes);
});
