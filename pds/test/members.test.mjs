// 成员链的重放：与 roviix-pds（Rust）、tools/phone-sim/src/protocol/crypto.test.ts 共用同一组常量——改编码三处一起红。
// 规矩的每一条对不对得上 Rust，在 fixtures.test.mjs 里照 spec/fixtures/pds/chains.json 逐条重放；这里只管字节与 JS 自己才会有的读法。
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { ChainError, bootstrapping, memberMessage, memberOf, parseLog, readRecord, recordHash, replay } from "../members.mjs";

// roviix-pds::members::tests::known_vectors_shared_with_phone_and_pds 打出来的常量
const GENESIS = {
  seq: 1,
  op: "genesis",
  home_id: "",
  prev: "",
  device: "fe812c12f3ab4ce6ac5db69ac352f906",
  ed: "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c",
  x: "13be4feaebf204c7fd3358fc9c00721881d174278128227ec674f37f7fe97b6d",
  name: "my mac",
  role: "desk",
  ts: "2026-09-06T12:00:00Z",
  by: "fe812c12f3ab4ce6ac5db69ac352f906",
  sig: "HU9w9ExclGZkCxSvdYerTS1S-STPXRbiJbuHikMxrr8k02S1MIJkFJIfF63mYKmijyBmHZZMSfzC134Y7OyfBg",
};
const GENESIS_HASH = "fb221ce203fb105049e1d04715aa6deba3f4aeebb01a0f0bc6ec8f5a4024a2b3";
const ADMIT = {
  seq: 2,
  op: "admit",
  home_id: GENESIS_HASH.slice(0, 32),
  prev: GENESIS_HASH,
  device: "6a3803d5f059902a1c6dafbc9ba47292",
  ed: "8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394",
  x: "fd".repeat(32),
  name: "iPhone",
  role: "phone",
  ts: "2026-09-06T12:01:00Z",
  by: "fe812c12f3ab4ce6ac5db69ac352f906",
  sig: "F04DB_36GJLyNatanu50Ve1lbBnZ-qBNCaXtIwqL5Q-vGsc3tqonC5xlkIjaEoJBUhZLZM55AOVQ6A_XzDCkCg",
};

test("被签的字节与 Rust 一致", () => {
  const msg = memberMessage(GENESIS);
  assert.equal(msg.subarray(0, 16).toString(), "roviix-member-v1");
  assert.equal(msg.readBigUInt64BE(16), 1n);
  assert.equal(createHash("sha256").update(msg).digest("hex"), "25a43a868263b01d1847c485e01bc46db024a8fd0618f41b7c2fe5f07e6f478f");
  assert.equal(recordHash(GENESIS), GENESIS_HASH);
  assert.equal(recordHash(ADMIT), "79ff80128aabf12d2a2fd09a6732781991ccab98f86e376d5a01b871dbc23bba");
});

test("重放：出生记录 → 接进手机；成员集与角色对", () => {
  const c = replay([GENESIS, ADMIT]);
  assert.equal(c.home_id, GENESIS_HASH.slice(0, 32));
  assert.equal(c.founder, GENESIS.device);
  assert.equal(c.len, 2);
  assert.equal(c.head, recordHash(ADMIT));
  assert.equal(c.relay, null);
  assert.equal(bootstrapping(c), false, "接进过手机就不再引导");
  const phone = memberOf(c, ADMIT.device);
  assert.equal(phone.role, "phone");
  assert.equal(phone.admitted_by, GENESIS.device);
  assert.equal(phone.x, ADMIT.x);
  assert.equal(memberOf(c, "nobody"), null);
  assert.equal(bootstrapping(replay([GENESIS])), true);
  // 文本形式也一样，行尾的 \r 与空行不算数
  const text = [GENESIS, ADMIT].map((r) => JSON.stringify(r)).join("\r\n") + "\n\n";
  assert.equal(replay(parseLog(text)).head, c.head);
});

test("篡改任何一处整条链不成立", () => {
  assert.throws(() => replay([{ ...GENESIS, name: "your mac" }]), /签名验不过/);
  assert.throws(() => replay([GENESIS, { ...ADMIT, prev: "00".repeat(32) }]), /prev/);
  assert.throws(() => replay([GENESIS, { ...ADMIT, seq: 3 }]), /序号/);
  assert.throws(() => replay([GENESIS, { ...ADMIT, by: ADMIT.device }]), /不是在册成员/);
  assert.throws(() => replay([GENESIS, { ...ADMIT, home_id: "other" }]), /不是这个家/);
  assert.throws(() => replay([{ ...GENESIS, by: ADMIT.device }]), /自签/);
  assert.throws(() => replay([]), /空/);
});

test("一条记录照 serde 的类型读：缺了的可选字段是空串，类型不对整条不成立", () => {
  const { ed, x, name, role, ...bare } = GENESIS;
  assert.deepEqual(readRecord(bare), { ...bare, ed: "", x: "", name: "", role: "" });
  // 读出来的字段次序固定（落盘、回给客户端都照 Rust 的次序）
  assert.deepEqual(Object.keys(readRecord({ sig: "", by: "", ts: "", device: "", prev: "", home_id: "", op: "", seq: 0 })), [
    "seq", "op", "home_id", "prev", "device", "ed", "x", "name", "role", "ts", "by", "sig",
  ]);
  for (const bad of [
    { ...GENESIS, seq: "1" },
    { ...GENESIS, seq: 1.5 },
    { ...GENESIS, seq: -1 },
    { ...GENESIS, name: null },
    { ...GENESIS, role: 7 },
    { ...GENESIS, ts: undefined },
    // 落单的代理项：JSON.parse 收，serde 不收
    { ...GENESIS, name: "\ud800" },
  ]) {
    assert.throws(() => replay([bad]), ChainError, JSON.stringify(bad));
  }
  assert.throws(() => parseLog("{\"seq\":1\n"), /第 1 行读不懂/);
  assert.throws(() => parseLog("[]"), /第 1 行读不懂：不是对象/);
});
