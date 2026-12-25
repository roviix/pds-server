// 与 daemon 对着同一组样本（spec/fixtures/pds/）：
// - chains.json 由 Rust 造（`ROVIIX_WRITE_FIXTURES=1 cargo test -p roviix-pds`）：这里逐条重放，成立时的成员集、
//   不成立时的那句话、每个时刻算不算新规矩，都要与 members.rs 一字不差；
// - requests.json 由这里造（`ROVIIX_WRITE_FIXTURES=1 node --test`）：请求签法的钉死向量，将来 daemon 与手机签请求时对着它。
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { ChainError, RULES_SINCE, bootstrapping, extend, parseLog, replay, underRules } from "../members.mjs";
import { authorization, parseAuthorization, requestMessage, verifyRequest } from "../auth.mjs";
import { signingKeys } from "../ed25519.mjs";

const localFixturesDir = new URL("../../spec/fixtures/pds/", import.meta.url);
const monorepoFixturesDir = new URL("../../../spec/fixtures/pds/", import.meta.url);
const dir = existsSync(new URL("chains.json", localFixturesDir)) ? localFixturesDir : monorepoFixturesDir;
const chains = JSON.parse(readFileSync(new URL("chains.json", dir), "utf8"));

// Rust 序列化 `Member` 时不写的那几个 `Option`（`skip_serializing_if = "Option::is_none"`）
const OPTIONAL = ["x", "revoked_at", "revoked_by", "revoked_seq", "face"];

function asRust(chain) {
  const members = {};
  for (const [id, m] of chain.members) {
    const out = { ...m };
    for (const k of OPTIONAL) if (out[k] === null) delete out[k];
    members[id] = out;
  }
  return { home_id: chain.home_id, founder: chain.founder, len: chain.len, head: chain.head, members, relay: chain.relay, pds: chain.pds };
}

test("RULES_SINCE 与 Rust 是同一刻", () => {
  assert.equal(RULES_SINCE, chains.rules_since);
});

test("每个时刻算不算新规矩，与 time crate 的读法一样", () => {
  assert.ok(chains.timestamps.length >= 40);
  for (const { ts, strict } of chains.timestamps) assert.equal(underRules(ts), strict, JSON.stringify(ts));
});

test("每条样本链的重放结局与 members.rs 一字不差", () => {
  assert.ok(chains.chains.length >= 30);
  for (const { name, records, expect } of chains.chains) {
    // 对象与 JSONL 文本两条路读进来都一样
    for (const input of [records, parseLog(records.map((r) => JSON.stringify(r)).join("\n"))]) {
      if (expect.error) {
        assert.throws(() => replay(input), (e) => e instanceof ChainError && e.message === expect.error, name);
        continue;
      }
      const got = replay(input);
      assert.deepEqual(asRust(got), expect.members, name);
      assert.equal(bootstrapping(got), expect.bootstrapping, name);
    }
  }
});

test("接在重放好的一截后面（PDS 接链时这样做）与从头重放是同一个结局，且不改那一截", () => {
  let splits = 0;
  for (const { name, records, expect } of chains.chains) {
    for (let k = 1; k < records.length; k++) {
      let prefix;
      try {
        prefix = replay(records.slice(0, k));
      } catch {
        continue; // 这一截自己就不成立：接不上什么
      }
      const before = JSON.stringify(asRust(prefix));
      if (expect.error) {
        assert.throws(() => extend(prefix, records.slice(k)), (e) => e instanceof ChainError && e.message === expect.error, `${name} @${k}`);
      } else {
        const got = extend(prefix, records.slice(k));
        assert.deepEqual(asRust(got), expect.members, `${name} @${k}`);
        assert.equal(bootstrapping(got), expect.bootstrapping, `${name} @${k}`);
      }
      assert.equal(JSON.stringify(asRust(prefix)), before, `${name} @${k}：extend 改了原来那一截`);
      splits += 1;
    }
  }
  assert.ok(splits > 60, String(splits));
});

// ---------- 请求签法的向量 ----------

const SEED = Buffer.alloc(32, 7); // 与成员链向量同一把钥：设备 fe812c12…
const HOME = "fb221ce203fb105049e1d04715aa6deb"; // 那条向量链的 home_id
const REQUESTS = [
  { method: "GET", target: `/homes/${HOME}/chain?after=0`, t: 1790640000000, body: "" },
  { method: "PUT", target: `/homes/${HOME}/slices/fe812c12f3ab4ce6ac5db69ac352f906/once/b-7Kq_x2`, t: 1790640000001, body: "c2VhbGVk" },
  { method: "PUT", target: `/homes/${HOME}/slices/fe812c12f3ab4ce6ac5db69ac352f906/latest/now?v=1790640000002&prev=0`, t: 1790640000002, body: "eyJ2IjoxfQ" },
  { method: "DELETE", target: `/homes/${HOME}/slices/fe812c12f3ab4ce6ac5db69ac352f906/once/b-7Kq_x2`, t: 1790640000003, body: "" },
];

function vectors() {
  const keys = signingKeys(SEED);
  const device = createHash("sha256").update(keys.ed).digest("hex").slice(0, 32);
  return {
    tag: "roviix-pds-v1",
    seed: SEED.toString("hex"),
    device,
    ed: keys.ed.toString("hex"),
    requests: REQUESTS.map((r) => {
      const body = Buffer.from(r.body, "base64url");
      return {
        method: r.method,
        target: r.target,
        t: r.t,
        body_b64: r.body,
        message_hex: requestMessage(r.method, r.target, r.t, body).toString("hex"),
        authorization: authorization(keys, device, r.method, r.target, r.t, body),
      };
    }),
  };
}

test("请求签法的钉死向量（spec/fixtures/pds/requests.json）", () => {
  const path = new URL("requests.json", dir);
  const want = vectors();
  if (process.env.ROVIIX_WRITE_FIXTURES) writeFileSync(path, `${JSON.stringify(want, null, 2)}\n`);
  const onDisk = JSON.parse(readFileSync(path, "utf8"));
  assert.deepEqual(onDisk, want, "requests.json 与这里此刻的签法不一样：ROVIIX_WRITE_FIXTURES=1 node --test 重写，再看 diff");
  assert.equal(want.device, "fe812c12f3ab4ce6ac5db69ac352f906");
  for (const r of onDisk.requests) {
    const body = Buffer.from(r.body_b64, "base64url");
    const auth = parseAuthorization(r.authorization);
    assert.equal(auth.device, onDisk.device);
    assert.equal(auth.t, r.t);
    assert.ok(verifyRequest(onDisk.ed, auth, r.method, r.target, body));
    // 换方法、换一个字节的路径、换正文、换时刻：都不算数
    assert.ok(!verifyRequest(onDisk.ed, auth, r.method === "GET" ? "PUT" : "GET", r.target, body));
    assert.ok(!verifyRequest(onDisk.ed, auth, r.method, `${r.target}&`, body));
    assert.ok(!verifyRequest(onDisk.ed, auth, r.method, r.target, Buffer.concat([body, Buffer.from([0])])));
    assert.ok(!verifyRequest(onDisk.ed, { ...auth, t: auth.t + 1 }, r.method, r.target, body));
  }
});

test("Authorization 头读不懂的一律不认", () => {
  const good = vectors().requests[0].authorization;
  assert.ok(parseAuthorization(good));
  const [scheme, rest] = good.split(" ");
  const [dev, t, sig] = rest.split(".");
  for (const bad of [
    undefined,
    "",
    `roviix ${rest}`,
    `Bearer ${rest}`,
    `${scheme}  ${rest}`,
    `${scheme} ${dev.toUpperCase()}.${t}.${sig}`,
    `${scheme} ${dev}.0${t}.${sig}`,
    `${scheme} ${dev}.${t}.${sig}=`,
    `${scheme} ${dev}.${t}.${sig.slice(0, -1)}B`, // 末尾多出不为零的位
    `${scheme} ${dev}.99999999999999999.${sig}`,
    `${scheme} ${dev}.9999999999999999.${sig}`, // 超过 2^53

    `${scheme} ${dev}.${t}`,
    `${good} `,
  ]) {
    assert.equal(parseAuthorization(bad), null, String(bad));
  }
});
