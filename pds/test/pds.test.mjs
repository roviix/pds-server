// PDS 服务端：按设备签名认人、角色动得了哪一格、只写一次、条件写、判断的收件人、读钥包裹、配额、撤销、重启之后。
// 每个用例起一个真的 HTTP 服务（127.0.0.1、随机端口、临时目录），请求用 node:http 原样发——路径与查询都在签名里，不能让客户端改写它。
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { request } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { authorization } from "../auth.mjs";
import { b64url, signingKeys } from "../ed25519.mjs";
import { deviceIdOf, memberMessage, recordHash } from "../members.mjs";
import { startServer } from "../pds.mjs";
import { encodeObject } from "../store.mjs";

/** 一个对象文件多大（配额按它算）。 */
const encodeLen = (meta) => encodeObject(meta, Buffer.alloc(0)).length;

const AFTER = "2026-09-30T08:00:00Z";
const clock = { t: Date.parse("2026-09-30T09:00:00Z") };
const quiet = { info() {}, error() {} };

function device(seed, role) {
  const keys = signingKeys(Buffer.alloc(32, seed));
  const ed = keys.ed.toString("hex");
  return { keys, ed, id: deviceIdOf(ed), x: Buffer.alloc(32, seed ^ 0xff).toString("hex"), role };
}

const desk = device(0x21, "desk");
const phone = device(0x22, "phone");
const mac = device(0x23, "mac");
const agent = device(0x24, "agent");
const agent2 = device(0x25, "agent");
const recovery = device(0x26, "recovery");
const toaster = device(0x27, "toaster");
const stranger = device(0x28, "phone");
const memory = device(0x29, "memory");

function sign(r, by) {
  r.sig = b64url(by.keys.sign(memberMessage(r)));
  return r;
}

/** 一条在内存里的链：出生、接纳、撤销都当场签好。 */
class Chain {
  constructor(founder) {
    const g = sign({ seq: 1, op: "genesis", home_id: "", prev: "", device: founder.id, ed: founder.ed, x: founder.x, name: "创始", role: founder.role, ts: AFTER, by: founder.id, sig: "" }, founder);
    this.records = [g];
    this.head = recordHash(g);
    this.home = this.head.slice(0, 32);
  }
  get len() {
    return this.records.length;
  }
  next(fields, by) {
    const r = sign({ seq: this.len + 1, home_id: this.home, prev: this.head, ed: "", x: "", name: "", role: "", ts: AFTER, by: by.id, sig: "", ...fields }, by);
    this.records.push(r);
    this.head = recordHash(r);
    return r;
  }
  admit(by, who) {
    return this.next({ op: "admit", device: who.id, ed: who.ed, x: who.role === "recovery" ? "" : who.x, name: who.role, role: who.role }, by);
  }
  revoke(by, who) {
    return this.next({ op: "revoke", device: who.id }, by);
  }
  jsonl(from = 0) {
    return this.records
      .slice(from)
      .map((r) => `${JSON.stringify(r)}\n`)
      .join("");
  }
}

/** 你的电脑出生、它接进手机（引导），手机再接进 Mac、两台 agent 的电脑、恢复钥、一台不认识角色的设备。 */
function family() {
  const c = new Chain(desk);
  c.admit(desk, phone);
  c.admit(phone, mac);
  c.admit(phone, agent);
  c.admit(phone, agent2);
  c.admit(phone, recovery);
  c.admit(phone, toaster);
  return c;
}

let tick = 0;
/** 发一个请求。`as` 签它（缺省每次换一个毫秒，签名就不重复）；`auth` 直接给头。 */
function call(port, method, target, { as, body, t, auth, headers = {} } = {}) {
  const buf = body === undefined ? Buffer.alloc(0) : Buffer.from(body);
  const h = { ...headers };
  if (as) h.authorization = authorization(as.keys, as.id, method, target, t ?? clock.t + (tick++ % 1000), buf);
  if (auth !== undefined) h.authorization = auth;
  if (buf.length) h["content-length"] = buf.length;
  return new Promise((resolve, reject) => {
    const req = request({ host: "127.0.0.1", port, method, path: target, headers: h }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        const raw = Buffer.concat(chunks);
        let json;
        try {
          json = JSON.parse(raw.toString("utf8"));
        } catch {
          json = undefined;
        }
        resolve({ status: res.statusCode, headers: res.headers, raw, json });
      });
    });
    req.on("error", reject);
    req.end(buf);
  });
}

/** 起一台 PDS（临时目录），跑完关掉、删目录。`dir` 给了就用它（重启的用例）。 */
async function withPds(opts, fn) {
  const dir = opts.dir ?? mkdtempSync(join(tmpdir(), "roviix-pds-"));
  const srv = await startServer({ port: 0, host: "127.0.0.1", log: quiet, now: () => clock.t, ...opts, dir });
  const api = (method, target, o) => call(srv.port, method, target, o);
  try {
    return await fn(api, { dir, port: srv.port });
  } finally {
    await srv.close();
    if (!opts.dir) rmSync(dir, { recursive: true, force: true });
  }
}

/** 起一个家：你的电脑把整条链交上去。 */
async function open(api, c = family()) {
  const r = await api("PUT", `/homes/${c.home}/chain`, { as: desk, body: c.jsonl() });
  assert.equal(r.status, 201, JSON.stringify(r.json));
  return c;
}

const slice = (c, d, kind, name = "") => `/homes/${c.home}/slices/${d.id}/${kind}${name && `/${name}`}`;

test("healthz 不要签名", async () => {
  await withPds({}, async (api) => {
    const r = await api("GET", "/healthz");
    assert.equal(r.status, 200);
    assert.deepEqual(r.json, { ok: true, v: 1 });
  });
});

test("开一个家：链上在册的一台交整条链；家的 id 就是出生记录，占不了别人的", async () => {
  await withPds({}, async (api) => {
    const c = family();
    // 不在这条链上的设备开不了
    let r = await api("PUT", `/homes/${c.home}/chain`, { as: stranger, body: c.jsonl() });
    assert.equal(r.status, 403);
    assert.equal(r.json.code, "not_member");
    // 路径里的家与出生记录对不上
    const other = new Chain(stranger);
    r = await api("PUT", `/homes/${other.home}/chain`, { as: desk, body: c.jsonl() });
    assert.equal(r.status, 400);
    // 链不成立：原话带回来
    const broken = c.jsonl().replace('"name":"mac"', '"name":"evil"');
    r = await api("PUT", `/homes/${c.home}/chain`, { as: desk, body: broken });
    assert.equal(r.status, 422);
    assert.equal(r.json.code, "bad_chain");
    assert.match(r.json.why, /第 3 条：签名验不过/);
    // 签名对不上正文
    r = await api("PUT", `/homes/${c.home}/chain`, { auth: authorization(desk.keys, desk.id, "PUT", `/homes/${c.home}/chain`, clock.t, Buffer.from("x")), body: c.jsonl() });
    assert.equal(r.status, 401);
    // 成了；链上最后那一台（不认识的角色）也能开，但这里由你的电脑开
    r = await api("PUT", `/homes/${c.home}/chain`, { as: desk, body: c.jsonl() });
    assert.equal(r.status, 201);
    assert.deepEqual(r.json, { len: c.len, head: c.head });
    r = await api("PUT", `/homes/${c.home}/chain`, { as: phone, body: c.jsonl() });
    assert.equal(r.status, 409);
    assert.equal(r.json.code, "home_exists");
    // 缺省只开第一个家（自托管）：别人拿自己的链来开，不收
    const theirs = new Chain(stranger);
    r = await api("PUT", `/homes/${theirs.home}/chain`, { as: stranger, body: theirs.jsonl() });
    assert.equal(r.status, 403);
    assert.equal(r.json.code, "closed");
  });
  // 先认人再重放：签名不对的，链再长、再坏都不往下验
  await withPds({}, async (api) => {
    const c = family();
    const broken = c.jsonl().replace('"name":"mac"', '"name":"evil"');
    const junk = authorization(stranger.keys, desk.id, "PUT", `/homes/${c.home}/chain`, clock.t, Buffer.from(broken));
    const r = await api("PUT", `/homes/${c.home}/chain`, { auth: junk, body: broken });
    assert.equal(r.status, 401);
    assert.equal(r.json.code, "unauthorized");
  });
  await withPds({ newHomes: "open" }, async (api) => {
    await open(api);
    const theirs = new Chain(stranger);
    assert.equal((await api("PUT", `/homes/${theirs.home}/chain`, { as: stranger, body: theirs.jsonl() })).status, 201);
  });
  await withPds({ newHomes: "closed" }, async (api) => {
    const c = family();
    const r = await api("PUT", `/homes/${c.home}/chain`, { as: desk, body: c.jsonl() });
    assert.equal(r.status, 403);
    assert.equal(r.json.code, "closed");
  });
});

test("认人：没签、签错、时钟差太多、不在册、同一个签名第二次，都不收", async () => {
  await withPds({}, async (api) => {
    const c = await open(api);
    const chain = `/homes/${c.home}/chain`;
    assert.equal((await api("GET", chain)).json.code, "unauthorized");
    // 头的形状不对
    assert.equal((await api("GET", chain, { auth: `Roviix ${desk.id}.1.x` })).status, 401);
    // 冒名：说是你的电脑，签的是别人
    let r = await api("GET", chain, { auth: authorization(stranger.keys, desk.id, "GET", chain, clock.t) });
    assert.equal(r.status, 401);
    assert.equal(r.json.code, "unauthorized");
    // 签的是另一个路径
    r = await api("GET", chain, { auth: authorization(desk.keys, desk.id, "GET", `${chain}?after=0`, clock.t) });
    assert.equal(r.status, 401);
    // 时钟：差五分钟以上
    r = await api("GET", chain, { as: desk, t: clock.t - 5 * 60_000 - 1 });
    assert.equal(r.status, 401);
    assert.equal(r.json.code, "clock");
    assert.equal(r.json.now, clock.t);
    assert.equal((await api("GET", chain, { as: desk, t: clock.t + 5 * 60_000 })).status, 200);
    // 不在册
    r = await api("GET", chain, { as: stranger });
    assert.equal(r.status, 403);
    assert.equal(r.json.code, "not_member");
    // 没有这个家
    r = await api("GET", `/homes/${"0".repeat(32)}/chain`, { as: desk });
    assert.equal(r.status, 404);
    assert.equal(r.json.code, "no_home");
    // 读可以重发；写的签名只算一次
    const auth = authorization(desk.keys, desk.id, "GET", chain, clock.t);
    assert.equal((await api("GET", chain, { auth })).status, 200);
    assert.equal((await api("GET", chain, { auth })).status, 200);
    const put = slice(c, desk, "once", "b1");
    const w = authorization(desk.keys, desk.id, "PUT", put, clock.t, Buffer.from("ct"));
    assert.equal((await api("PUT", put, { auth: w, body: "ct" })).status, 201);
    r = await api("PUT", put, { auth: w, body: "ct" });
    assert.equal(r.status, 401);
    assert.equal(r.json.code, "replay");
  });
});

test("链：接在链尾要说出此刻的长度，不成立的整批不收，谁在册都读得到", async () => {
  await withPds({}, async (api) => {
    const c = await open(api, (() => {
      const c = new Chain(desk);
      c.admit(desk, phone);
      return c;
    })());
    const chain = `/homes/${c.home}/chain`;
    c.admit(phone, mac);
    c.admit(phone, agent);
    // 长度对不上
    let r = await api("POST", `${chain}?len=1`, { as: phone, body: c.jsonl(2) });
    assert.equal(r.status, 409);
    assert.deepEqual(r.json, { code: "len_mismatch", len: 2, head: recordHash(c.records[1]) });
    r = await api("POST", `${chain}?len=2`, { as: phone, body: c.jsonl(2) });
    assert.equal(r.status, 200);
    assert.deepEqual(r.json, { len: 4, head: c.head });
    // 引导过了你的电脑签不了接纳：整批不收，原话带回来
    const bad = new Chain(desk);
    bad.records = c.records.slice();
    bad.head = c.head;
    bad.admit(desk, agent2);
    r = await api("POST", `${chain}?len=4`, { as: desk, body: bad.jsonl(4) });
    assert.equal(r.status, 422);
    assert.match(r.json.why, /第 5 条：.*的角色签不了接纳/);
    // 空的一批
    assert.equal((await api("POST", `${chain}?len=4`, { as: phone })).status, 400);
    // 读：agent 的电脑也读得到链；after 之后的几条
    r = await api("GET", `${chain}?after=2`, { as: agent });
    assert.equal(r.status, 200);
    assert.equal(r.json.len, 4);
    assert.equal(r.json.head, c.head);
    assert.deepEqual(r.json.records, c.records.slice(2));
    // 落盘的就是交上来的那几条（字段次序照 Rust）
    r = await api("GET", chain, { as: desk });
    assert.deepEqual(r.json.records, c.records);
    assert.deepEqual(Object.keys(r.json.records[0]), ["seq", "op", "home_id", "prev", "device", "ed", "x", "name", "role", "ts", "by", "sig"]);
  });
});

test("一片一个写手：只有那台 daemon 写自己那一片，同一个名字只收同一份字节", async () => {
  await withPds({}, async (api) => {
    const c = await open(api);
    const b1 = slice(c, desk, "once", "b1");
    let r = await api("PUT", b1, { as: desk, body: "sealed-1" });
    assert.equal(r.status, 201);
    r = await api("PUT", b1, { as: desk, body: "sealed-1" });
    assert.equal(r.status, 200, "同一份字节重传：写一次就够");
    r = await api("PUT", b1, { as: desk, body: "sealed-2" });
    assert.equal(r.status, 409);
    assert.equal(r.json.code, "exists");
    // 别人往这一片写：agent 的电脑、手机都不行；手机自己也没有一片
    assert.equal((await api("PUT", slice(c, desk, "once", "b2"), { as: agent, body: "x" })).status, 403);
    assert.equal((await api("PUT", slice(c, desk, "once", "b2"), { as: phone, body: "x" })).status, 403);
    assert.equal((await api("PUT", slice(c, phone, "once", "b2"), { as: phone, body: "x" })).status, 403);
    assert.equal((await api("PUT", slice(c, recovery, "once", "b2"), { as: recovery, body: "x" })).status, 403);
    // agent 的电脑写自己的一片
    assert.equal((await api("PUT", slice(c, agent, "once", "a1"), { as: agent, body: "agent-ct" })).status, 201);
    // 读：能读全家的读谁的都行；agent 的电脑只读自己的
    for (const who of [desk, phone, mac, recovery]) {
      r = await api("GET", b1, { as: who });
      assert.equal(r.status, 200, who.role);
      assert.equal(r.raw.toString(), "sealed-1");
      assert.equal(r.headers["content-type"], "application/octet-stream");
    }
    assert.equal((await api("GET", b1, { as: toaster })).status, 403);
    // agent 的电脑：别人那一片里只写一次的对象，叫得出名字的才取得到（换个地方接着：手机交给它那一份的名字与内容钥）；
    // 列不了、读不了「此刻」、批量也不行
    r = await api("GET", b1, { as: agent });
    assert.equal(r.status, 200);
    assert.equal(r.raw.toString(), "sealed-1");
    assert.equal((await api("GET", slice(c, desk, "once", "nope"), { as: agent })).status, 404);
    assert.equal((await api("GET", `/homes/${c.home}/slices/${desk.id}/once`, { as: agent })).status, 403);
    assert.equal((await api("PUT", `${slice(c, desk, "latest", "now")}?v=1&prev=0`, { as: desk, body: "now-ct" })).status, 200);
    assert.equal((await api("GET", slice(c, desk, "latest", "now"), { as: agent })).status, 403);
    assert.equal((await api("GET", `/homes/${c.home}/slices/${desk.id}/once-batch?names=b1`, { as: agent })).status, 403);
    assert.equal((await api("GET", slice(c, agent, "once", "a1"), { as: agent })).raw.toString(), "agent-ct");
    assert.equal((await api("GET", slice(c, agent, "once", "a1"), { as: agent2 })).status, 200);
    assert.equal((await api("GET", slice(c, agent, "once", "a1"), { as: desk })).raw.toString(), "agent-ct");
    // 删：只有写它的那台；删了再写同一个名字可以
    assert.equal((await api("DELETE", b1, { as: phone })).status, 403);
    assert.equal((await api("DELETE", b1, { as: desk })).status, 200);
    assert.equal((await api("GET", b1, { as: desk })).json.code, "not_found");
    assert.equal((await api("DELETE", b1, { as: desk })).status, 404);
    assert.equal((await api("PUT", b1, { as: desk, body: "sealed-1" })).status, 201);
    // 空的对象也是一个对象
    assert.equal((await api("PUT", slice(c, desk, "once", "empty"), { as: desk })).status, 201);
    r = await api("GET", slice(c, desk, "once", "empty"), { as: phone });
    assert.equal(r.status, 200);
    assert.equal(r.raw.length, 0);
    // once-batch 一次读取多块：存在的返回 base64，不存在的跳过，非控制端/非本机拒绝
    assert.equal((await api("PUT", slice(c, desk, "once", "b2"), { as: desk, body: "sealed-2" })).status, 201);
    const batchUrl = `/homes/${c.home}/slices/${desk.id}/once-batch?names=b1,missing,b2,empty`;
    r = await api("GET", batchUrl, { as: phone });
    assert.equal(r.status, 200);
    assert.deepEqual(r.json.items, {
      b1: Buffer.from("sealed-1").toString("base64"),
      b2: Buffer.from("sealed-2").toString("base64"),
      empty: "",
    });
    assert.equal((await api("GET", batchUrl, { as: agent })).status, 403);
  });
});

test("退役的 memory 角色：旧链照收，但不再读全家、不再写片、不再包读钥", async () => {
  await withPds({}, async (api) => {
    const c = await open(api);
    c.admit(phone, memory);
    let r = await api("POST", `/homes/${c.home}/chain?len=${c.len - 1}`, { as: phone, body: c.jsonl(c.len - 1) });
    assert.equal(r.status, 200, JSON.stringify(r.json));
    assert.equal((await api("PUT", slice(c, desk, "once", "b1"), { as: desk, body: "block" })).status, 201);
    assert.equal((await api("GET", slice(c, desk, "once", "b1"), { as: memory })).status, 403);
    assert.equal((await api("PUT", slice(c, memory, "once", "f1"), { as: memory, body: "file" })).status, 403);
    assert.equal((await api("PUT", `${slice(c, memory, "latest", "memory")}?v=1&prev=0`, { as: memory, body: "manifest" })).status, 403);
    assert.equal((await api("PUT", `/homes/${c.home}/wraps/${memory.id}?v=1&prev=0`, { as: phone, body: "wrap" })).status, 403);
    assert.equal((await api("GET", `/homes/${c.home}/usage`, { as: memory })).status, 200, "链与用量照读");
  });
});

test("家的授权匣（latest/grants）：控制端与 daemon 各写自己那一份，能读全家的读得到，agent 读不到别人的", async () => {
  await withPds({}, async (api) => {
    const c = await open(api);
    assert.equal((await api("PUT", `${slice(c, phone, "latest", "grants")}?v=1&prev=0`, { as: phone, body: "phone-grants" })).status, 200);
    assert.equal((await api("PUT", `${slice(c, phone, "latest", "now")}?v=1&prev=0`, { as: phone, body: "nope" })).status, 403, "控制端只写得进 grants");
    assert.equal((await api("PUT", `${slice(c, desk, "latest", "grants")}?v=1&prev=0`, { as: phone, body: "nope" })).status, 403, "不代别人写");
    assert.equal((await api("PUT", `${slice(c, agent, "latest", "grants")}?v=1&prev=0`, { as: agent, body: "box-grants" })).status, 200);
    assert.equal((await api("GET", slice(c, phone, "latest", "grants"), { as: desk })).raw.toString(), "phone-grants");
    assert.equal((await api("GET", slice(c, agent, "latest", "grants"), { as: phone })).raw.toString(), "box-grants");
    assert.equal((await api("GET", slice(c, phone, "latest", "grants"), { as: agent })).status, 403, "agent 读不到控制端的授权匣");
    assert.equal((await api("GET", slice(c, desk, "latest", "grants"), { as: agent })).status, 403, "agent 读不到你的电脑的授权匣");
  });
});

test("头只进不退：prev 必须是它此刻的版本、v 必须更大；同一把钥在两处写，后到的撞上", async () => {
  await withPds({}, async (api) => {
    const c = await open(api);
    const head = (q) => `${slice(c, desk, "latest", "head-s1")}?${q}`;
    let r = await api("PUT", head("v=10&prev=0"), { as: desk, body: "h10" });
    assert.equal(r.status, 200);
    assert.deepEqual(r.json, { ok: true, v: 10 });
    r = await api("GET", slice(c, desk, "latest", "head-s1"), { as: phone });
    assert.equal(r.raw.toString(), "h10");
    assert.equal(r.headers["x-roviix-v"], "10");
    // 还当它没有
    r = await api("PUT", head("v=11&prev=0"), { as: desk, body: "h11" });
    assert.equal(r.status, 409);
    assert.deepEqual(r.json, { code: "stale", v: 10 });
    // 往回写
    assert.equal((await api("PUT", head("v=10&prev=10"), { as: desk, body: "h10" })).status, 400);
    assert.equal((await api("PUT", head("v=9&prev=10"), { as: desk, body: "h9" })).status, 400);
    assert.equal((await api("PUT", head("v=12&prev=10"), { as: desk, body: "h12" })).status, 200);
    // 两个一样的 daemon（克隆的虚拟机）同时从 12 往上写：只有一个写得进去
    const writes = await Promise.all([13, 14, 15, 16, 17].map((v, i) => api("PUT", head(`v=${v}&prev=12`), { as: desk, body: `h${v}`, t: clock.t + 2000 + i })));
    assert.equal(writes.filter((w) => w.status === 200).length, 1);
    assert.equal(writes.filter((w) => w.status === 409).length, 4);
    const won = writes.find((w) => w.status === 200).json.v;
    for (const w of writes.filter((x) => x.status === 409)) assert.equal(w.json.v, won);
    r = await api("GET", slice(c, desk, "latest", "head-s1"), { as: desk });
    assert.equal(r.raw.toString(), `h${won}`);
    // 缺参数、参数不合法
    assert.equal((await api("PUT", slice(c, desk, "latest", "head-s1"), { as: desk, body: "x" })).status, 400);
    assert.equal((await api("PUT", head(`v=0${won + 1}&prev=${won}`), { as: desk, body: "x" })).status, 400);
    assert.equal((await api("PUT", head(`v=${won + 1}&prev=${won}&prev=${won}`), { as: desk, body: "x" })).status, 400);
    // 别人的一片、agent 读别人的一片
    assert.equal((await api("PUT", `${slice(c, desk, "latest", "now")}?v=1&prev=0`, { as: agent, body: "x" })).status, 403);
    assert.equal((await api("GET", slice(c, desk, "latest", "head-s1"), { as: agent })).status, 403);
  });
});

test("列一片：按名字排、分页；latest 带版本", async () => {
  await withPds({}, async (api) => {
    const c = await open(api);
    for (const n of ["c", "a", "b"]) assert.equal((await api("PUT", slice(c, desk, "once", n), { as: desk, body: n.repeat(3) })).status, 201);
    await api("PUT", `${slice(c, desk, "latest", "now")}?v=5&prev=0`, { as: desk, body: "snap" });
    let r = await api("GET", `${slice(c, desk, "once")}?limit=2`, { as: phone });
    assert.equal(r.status, 200);
    assert.deepEqual(r.json.items.map((i) => i.name), ["a", "b"]);
    assert.equal(r.json.more, true);
    assert.deepEqual(r.json.items[0], { name: "a", size: 3, t: clock.t });
    r = await api("GET", `${slice(c, desk, "once")}?after=b`, { as: phone });
    assert.deepEqual(r.json.items.map((i) => i.name), ["c"]);
    assert.equal(r.json.more, false);
    r = await api("GET", slice(c, desk, "latest"), { as: mac });
    assert.deepEqual(r.json, { items: [{ name: "now", size: 4, t: clock.t, v: 5 }], more: false });
    // 还没有东西的一片
    r = await api("GET", slice(c, agent, "once"), { as: agent });
    assert.deepEqual(r.json, { items: [], more: false });
    assert.equal((await api("GET", slice(c, desk, "once"), { as: agent })).status, 403);
    assert.equal((await api("GET", `${slice(c, desk, "once")}?limit=1001`, { as: desk })).status, 400);
    assert.equal((await api("GET", `${slice(c, desk, "once")}?limit=0`, { as: desk })).status, 400);
  });
});

test("判断：只由控制端写；agent 的电脑只读写给它的", async () => {
  await withPds({}, async (api) => {
    const c = await open(api);
    const j = (n, q = "") => `/homes/${c.home}/judgments/${n}${q}`;
    assert.equal((await api("PUT", j("j1", `?to=${agent.id}`), { as: phone, body: "for-agent" })).status, 201);
    assert.equal((await api("PUT", j("j2"), { as: mac, body: "for-desks" })).status, 201);
    // 你的电脑、agent 的电脑、恢复钥都签不了判断
    for (const who of [desk, agent, recovery, toaster]) assert.equal((await api("PUT", j("j3"), { as: who, body: "x" })).status, 403, who.role);
    // 同一份判断由另一台控制端再交一次：一样就收，收件人不一样就不收
    assert.equal((await api("PUT", j("j1", `?to=${agent.id}`), { as: mac, body: "for-agent" })).status, 200);
    assert.equal((await api("PUT", j("j1", `?to=${agent2.id}`), { as: phone, body: "for-agent" })).status, 409);
    assert.equal((await api("PUT", j("j1"), { as: phone, body: "for-agent" })).status, 409);
    // 读：不是写给它的，与没有一样是 404——读不到的不该知道它在不在
    assert.equal((await api("GET", j("j1"), { as: agent })).raw.toString(), "for-agent");
    assert.equal((await api("GET", j("j2"), { as: agent })).status, 404);
    assert.equal((await api("GET", j("j1"), { as: agent2 })).status, 404);
    assert.equal((await api("GET", j("nope"), { as: agent2 })).status, 404);
    assert.equal((await api("GET", j("j2"), { as: desk })).raw.toString(), "for-desks");
    assert.equal((await api("GET", j("j1"), { as: toaster })).status, 403);
    let r = await api("GET", `/homes/${c.home}/judgments`, { as: agent });
    assert.deepEqual(r.json.items.map((i) => i.name), ["j1"]);
    assert.equal(r.json.items[0].to, agent.id);
    r = await api("GET", `/homes/${c.home}/judgments`, { as: agent2 });
    assert.deepEqual(r.json.items, []);
    r = await api("GET", `/homes/${c.home}/judgments`, { as: desk });
    assert.deepEqual(r.json.items.map((i) => i.name), ["j1", "j2"]);
    assert.equal((await api("GET", `/homes/${c.home}/judgments`, { as: toaster })).status, 403);
    assert.equal((await api("PUT", j("j4", "?to=nope"), { as: phone, body: "x" })).status, 400);
  });
});

test("读钥包裹：只由控制端写、只写给能读全家的、只有那一位读得到；版本一次只进一", async () => {
  await withPds({}, async (api) => {
    const c = await open(api);
    const w = (d, q = "") => `/homes/${c.home}/wraps/${d.id}${q}`;
    assert.equal((await api("PUT", w(mac, "?v=1&prev=0"), { as: phone, body: "wrap-mac-1" })).status, 200);
    let r = await api("GET", w(mac), { as: mac });
    assert.equal(r.raw.toString(), "wrap-mac-1");
    assert.equal(r.headers["x-roviix-v"], "1");
    // 别人读不到别人的包裹
    for (const who of [phone, desk, recovery, agent]) assert.equal((await api("GET", w(mac), { as: who })).status, 403, who.role);
    // 控制端包给每一位能读全家的：另一台控制端、你的电脑、恢复钥
    assert.equal((await api("PUT", w(phone, "?v=1&prev=0"), { as: mac, body: "wrap-phone" })).status, 200);
    assert.equal((await api("PUT", w(desk, "?v=1&prev=0"), { as: phone, body: "wrap-desk" })).status, 200);
    assert.equal((await api("PUT", w(recovery, "?v=1&prev=0"), { as: phone, body: "wrap-recovery" })).status, 200);
    assert.equal((await api("GET", w(desk), { as: desk })).raw.toString(), "wrap-desk");
    // 你的电脑、agent 的电脑写不了包裹（你的电脑上的 agent 碰得到它的钥）
    for (const who of [desk, agent, toaster]) assert.equal((await api("PUT", w(phone, "?v=2&prev=1"), { as: who, body: "junk" })).status, 403, who.role);
    // 恢复钥写得了（给经它接进来的那台包一份）：同样一次只进一
    assert.equal((await api("PUT", w(phone, "?v=2&prev=1"), { as: recovery, body: "wrap-phone-2" })).status, 200);
    assert.equal((await api("GET", w(phone), { as: phone })).raw.toString(), "wrap-phone-2");
    // 包给 agent 的电脑、不认识的角色、不在册的：不行
    assert.equal((await api("PUT", w(agent, "?v=1&prev=0"), { as: phone, body: "x" })).status, 403);
    assert.equal((await api("PUT", w(toaster, "?v=1&prev=0"), { as: phone, body: "x" })).status, 403);
    assert.equal((await api("PUT", w(stranger, "?v=1&prev=0"), { as: phone, body: "x" })).status, 403);
    // agent 的电脑读不到任何包裹，连写着它名字的那一格也不行
    assert.equal((await api("GET", w(agent), { as: agent })).status, 403);
    // 换代：条件写，一次只进一——谁也没法一步把版本推到头、让它再也写不进去
    assert.deepEqual((await api("PUT", w(mac, "?v=1&prev=0"), { as: phone, body: "wrap-mac-2" })).json, { code: "stale", v: 1 });
    assert.equal((await api("PUT", w(mac, "?v=9007199254740991&prev=1"), { as: phone, body: "x" })).status, 400);
    assert.equal((await api("PUT", w(mac, "?v=3&prev=1"), { as: phone, body: "x" })).status, 400);
    assert.equal((await api("PUT", w(mac, "?v=2&prev=1"), { as: phone, body: "wrap-mac-2" })).status, 200);
    assert.equal((await api("GET", w(mac), { as: mac })).raw.toString(), "wrap-mac-2");
  });
});

test("空电脑凭恢复码找回家：恢复钥自己签的那一问回它的家；别人问、签错、撤了，都是没有", async () => {
  const dir = mkdtempSync(join(tmpdir(), "roviix-pds-"));
  try {
    let c;
    await withPds({ dir }, async (api) => {
      c = await open(api);
      const r = await api("GET", `/recovery/${recovery.id}`, { as: recovery });
      assert.equal(r.status, 200, JSON.stringify(r.json));
      assert.deepEqual(r.json, { home: c.home });
      // 别人替它问、没签、问一把不在册的钥：一律 404，读不到的人不该知道它在不在
      assert.equal((await api("GET", `/recovery/${recovery.id}`, { as: phone })).status, 404);
      assert.equal((await api("GET", `/recovery/${phone.id}`, { as: phone })).status, 404, "不是恢复钥");
      assert.equal((await api("GET", `/recovery/${stranger.id}`, { as: stranger })).status, 404);
      assert.equal((await api("GET", `/recovery/${recovery.id}`)).status, 401);
      // 恢复钥能读整条链（接回这台要它）
      assert.equal((await api("GET", `/homes/${c.home}/chain`, { as: recovery })).json.len, c.len);
    });
    // 重启之后照样找得到（索引从盘上的家重建）；撤掉之后就没有了
    await withPds({ dir }, async (api) => {
      assert.deepEqual((await api("GET", `/recovery/${recovery.id}`, { as: recovery })).json, { home: c.home });
      const before = c.len;
      c.revoke(phone, recovery);
      assert.equal((await api("POST", `/homes/${c.home}/chain?len=${before}`, { as: phone, body: c.jsonl(before) })).status, 200);
      assert.equal((await api("GET", `/recovery/${recovery.id}`, { as: recovery })).status, 404);
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("撤销当场生效：链上一条撤销，那台的请求就不再算数", async () => {
  await withPds({}, async (api) => {
    const c = await open(api);
    assert.equal((await api("PUT", slice(c, agent, "once", "a1"), { as: agent, body: "x" })).status, 201);
    c.revoke(phone, agent);
    assert.equal((await api("POST", `/homes/${c.home}/chain?len=${c.len - 1}`, { as: phone, body: c.jsonl(c.len - 1) })).status, 200);
    const r = await api("GET", `/homes/${c.home}/chain`, { as: agent });
    assert.equal(r.status, 403);
    assert.equal(r.json.code, "not_member");
    assert.equal((await api("PUT", slice(c, agent, "once", "a2"), { as: agent, body: "x" })).status, 403);
    // 它那一片留着，只读
    assert.equal((await api("GET", slice(c, agent, "once", "a1"), { as: phone })).raw.toString(), "x");
  });
});

test("配额：满了就拒，删了、覆盖成小的就腾出来；链不受它挡", async () => {
  const c = family();
  const quota = Buffer.byteLength(c.jsonl()) + 1000;
  await withPds({ quotaBytes: quota }, async (api) => {
    await open(api, c);
    // 一个对象占「元数据一行（一百五十字节上下）+ 正文」
    const big = "x".repeat(400);
    assert.equal((await api("PUT", slice(c, desk, "once", "b1"), { as: desk, body: big })).status, 201);
    let r = await api("PUT", slice(c, desk, "once", "b2"), { as: desk, body: big });
    assert.equal(r.status, 507);
    assert.equal(r.json.code, "over_quota");
    assert.equal(r.json.quota, quota);
    r = await api("GET", `/homes/${c.home}/usage`, { as: agent });
    assert.equal(r.json.objects, 1);
    assert.equal(r.json.quota, quota);
    assert.ok(r.json.bytes > quota - 600 && r.json.bytes < quota - 400, String(r.json.bytes));
    // 删掉一块就腾出来
    assert.equal((await api("DELETE", slice(c, desk, "once", "b1"), { as: desk })).status, 200);
    assert.equal((await api("PUT", slice(c, desk, "once", "b2"), { as: desk, body: big })).status, 201);
    // 覆盖：长大要占，变小就腾
    const now = (q) => `${slice(c, desk, "latest", "now")}?${q}`;
    assert.equal((await api("PUT", now("v=1&prev=0"), { as: desk, body: "y".repeat(50) })).status, 200);
    assert.equal((await api("PUT", now("v=2&prev=1"), { as: desk, body: "y".repeat(400) })).status, 507);
    assert.equal((await api("PUT", now("v=2&prev=1"), { as: desk, body: "y" })).status, 200);
    assert.equal((await api("GET", `/homes/${c.home}/usage`, { as: desk })).json.objects, 2);
    // 链上的记录也占：满了接不进新的接纳
    const more = new Chain(desk);
    more.records = c.records.slice();
    more.head = c.head;
    more.admit(phone, stranger);
    r = await api("POST", `/homes/${c.home}/chain?len=${c.len}`, { as: phone, body: more.jsonl(c.len) });
    assert.equal(r.status, 507);
    // 撤销不挡：把用量推过了配额也照写
    c.revoke(phone, toaster);
    c.revoke(phone, agent2);
    assert.equal((await api("POST", `/homes/${c.home}/chain?len=${c.len - 2}`, { as: phone, body: c.jsonl(c.len - 2) })).status, 200);
    r = await api("GET", `/homes/${c.home}/usage`, { as: desk });
    assert.ok(r.json.bytes > quota, String(r.json.bytes));
    assert.equal((await api("PUT", slice(c, desk, "once", "b3"), { as: desk, body: "z" })).status, 507);
  });
});

test("按片配额：agent 的电脑有自己的片上限，写满了挡不着你的电脑与另一台 agent，删掉就腾出来", async () => {
  const c = family();
  await withPds({ quotaBytes: 20_000, agentSliceQuotaBytes: 700 }, async (api) => {
    await open(api, c);
    const big = "a".repeat(380);
    assert.equal((await api("PUT", slice(c, agent, "once", "a1"), { as: agent, body: big })).status, 201);
    const r = await api("PUT", slice(c, agent, "once", "a2"), { as: agent, body: big });
    assert.equal(r.status, 507);
    assert.equal(r.json.code, "over_quota");
    assert.equal(r.json.scope, "slice");
    assert.equal(r.json.device, agent.id);
    // 你的电脑与另一台 agent 的电脑照常写
    assert.equal((await api("PUT", slice(c, desk, "once", "d1"), { as: desk, body: "d".repeat(2000) })).status, 201);
    assert.equal((await api("PUT", slice(c, agent2, "once", "b1"), { as: agent2, body: big })).status, 201);
    // 删掉自己那一块，就又能写了
    assert.equal((await api("DELETE", slice(c, agent, "once", "a1"), { as: agent })).status, 200);
    assert.equal((await api("PUT", slice(c, agent, "once", "a2"), { as: agent, body: big })).status, 201);
  });
});

test("配额在并发下也不超：同时来的写，占得下几个就只收几个", async () => {
  const c = family();
  // 每个对象 1 字节正文 + 一行元数据；配额给到正好放得下三个
  const one = encodeLen({ size: 1, sha256: "0".repeat(64), by: desk.id, t: clock.t }) + 1;
  await withPds({ quotaBytes: Buffer.byteLength(c.jsonl()) + 3 * one }, async (api) => {
    await open(api, c);
    const got = await Promise.all(["a", "b", "c", "d", "e", "f"].map((n) => api("PUT", slice(c, desk, "once", n), { as: desk, body: "x" })));
    assert.equal(got.filter((g) => g.status === 201).length, 3);
    assert.equal(got.filter((g) => g.status === 507).length, 3);
    assert.equal((await api("GET", `/homes/${c.home}/usage`, { as: desk })).json.objects, 3);
  });
});

test("同一个名字同时写：只有一份进得去，同一份字节的其余几次算写过了", async () => {
  await withPds({}, async (api) => {
    const c = await open(api);
    let got = await Promise.all([1, 2, 3, 4].map((i) => api("PUT", slice(c, desk, "once", "race"), { as: desk, body: `bytes-${i}` })));
    assert.equal(got.filter((g) => g.status === 201).length, 1);
    assert.equal(got.filter((g) => g.status === 409).length, 3);
    got = await Promise.all([1, 2, 3, 4].map(() => api("PUT", slice(c, desk, "once", "same"), { as: desk, body: "same" })));
    assert.deepEqual(got.map((g) => g.status).sort(), [200, 200, 200, 201]);
  });
});

test("撤掉的设备留下的：它那一片与包裹只读，控制端能整片删掉腾地方", async () => {
  await withPds({}, async (api) => {
    const c = await open(api);
    assert.equal((await api("PUT", slice(c, agent, "once", "a1"), { as: agent, body: "x".repeat(100) })).status, 201);
    assert.equal((await api("PUT", `${slice(c, agent, "latest", "now")}?v=3&prev=0`, { as: agent, body: "y" })).status, 200);
    assert.equal((await api("PUT", `/homes/${c.home}/wraps/${mac.id}?v=1&prev=0`, { as: phone, body: "wrap" })).status, 200);
    const before = (await api("GET", `/homes/${c.home}/usage`, { as: desk })).json;
    // 还在册的删不了；不是控制端删不了
    assert.equal((await api("DELETE", `/homes/${c.home}/slices/${agent.id}`, { as: phone })).status, 403);
    c.revoke(phone, agent);
    c.revoke(phone, mac);
    assert.equal((await api("POST", `/homes/${c.home}/chain?len=${c.len - 2}`, { as: phone, body: c.jsonl(c.len - 2) })).status, 200);
    const afterRevoke = (await api("GET", `/homes/${c.home}/usage`, { as: desk })).json;
    assert.equal((await api("DELETE", `/homes/${c.home}/slices/${agent.id}`, { as: desk })).status, 403);
    // 撤掉之后还在、还读得到
    assert.equal((await api("GET", slice(c, agent, "once", "a1"), { as: phone })).status, 200);
    let r = await api("DELETE", `/homes/${c.home}/slices/${agent.id}`, { as: phone });
    assert.equal(r.status, 200);
    assert.equal(r.json.objects, 2);
    assert.equal((await api("GET", slice(c, agent, "once", "a1"), { as: phone })).status, 404);
    assert.deepEqual((await api("GET", slice(c, agent, "once"), { as: phone })).json.items, []);
    r = await api("DELETE", `/homes/${c.home}/slices/${mac.id}`, { as: phone });
    assert.deepEqual([r.status, r.json.objects], [200, 1], "撤掉的 Mac 的包裹也一起删");
    const after = (await api("GET", `/homes/${c.home}/usage`, { as: desk })).json;
    assert.equal(after.objects, before.objects - 3);
    assert.ok(after.bytes < afterRevoke.bytes);
    // 再删一次：什么都没有了
    r = await api("DELETE", `/homes/${c.home}/slices/${agent.id}`, { as: phone });
    assert.deepEqual([r.json.bytes, r.json.objects], [0, 0]);
  });
});

test("路径与查询：读不懂的一律不收（它们都在签名里）", async () => {
  // 正文上限同样挡着链（一条记录五百字节上下），这里给到够交这条链
  await withPds({ objectMax: 8192 }, async (api) => {
    const c = await open(api);
    const expect = async (method, target, status) => {
      const r = await api(method, target, { as: desk, body: method === "PUT" ? "x" : undefined });
      assert.equal(r.status, status, `${method} ${target} → ${JSON.stringify(r.json)}`);
    };
    await expect("GET", "/nope", 404);
    await expect("GET", `/homes/${c.home.toUpperCase()}/chain`, 400);
    await expect("GET", `/homes/${c.home}`, 404);
    await expect("GET", `/homes/${c.home}/`, 404);
    await expect("GET", `/homes/${c.home}/chain/`, 404);
    await expect("DELETE", `/homes/${c.home}/chain`, 405);
    await expect("PUT", `/homes/${c.home}/usage`, 405);
    await expect("PUT", slice(c, desk, "once", ".hidden"), 400);
    await expect("PUT", slice(c, desk, "once", "%2e%2e"), 400);
    await expect("PUT", slice(c, desk, "once", "a:b"), 400);
    await expect("PUT", slice(c, desk, "once", "x".repeat(129)), 400);
    await expect("PUT", `${slice(c, desk, "once", "a")}/b`, 404);
    await expect("PUT", `${slice(c, desk, "once", "a")}?v=1`, 400);
    await expect("GET", `/homes/${c.home}/slices/${desk.id.toUpperCase()}/once`, 400);
    await expect("GET", `/homes/${c.home}/slices/${desk.id}/blocks`, 404);
    await expect("GET", `/homes/${c.home}/chain?after=-1`, 400);
    await expect("GET", `/homes/${c.home}/chain?after`, 400);
    await expect("GET", `/homes/${c.home}/chain?after=1&`, 400);
    await expect("GET", `/homes/${c.home}/chain?__proto__=1`, 400);
    await expect("GET", `/homes/${c.home}/chain?constructor=1`, 400);
    await expect("GET", "/healthz?x=1", 400);
    // 名字只有小写：大小写不分的文件系统上 `b1` 与 `B1` 是同一个文件
    await expect("PUT", slice(c, desk, "once", "B1"), 400);
    await expect("PUT", slice(c, desk, "once", "a-z_0.9"), 201);
    // 正文太大：先看 content-length
    const r = await api("PUT", slice(c, desk, "once", "big"), { as: desk, body: "x".repeat(8193) });
    assert.equal(r.status, 413);
    assert.equal(r.json.code, "too_big");
    assert.equal((await api("PUT", slice(c, desk, "once", "fits"), { as: desk, body: "x".repeat(8192) })).status, 201);
  });
});

/** 只送头与（可选的）第一段正文，不收尾，等 PDS 先回——正文太大时它不等收完就拒。 */
function partial(port, method, target, headers, first) {
  return new Promise((resolve, reject) => {
    const req = request({ host: "127.0.0.1", port, method, path: target, headers }, (r) => {
      const chunks = [];
      r.on("data", (x) => chunks.push(x));
      r.on("end", () => {
        resolve({ status: r.statusCode, connection: r.headers.connection, json: JSON.parse(Buffer.concat(chunks)) });
        req.destroy();
      });
    });
    req.on("error", reject);
    if (first) req.write(first);
    else req.flushHeaders();
  });
}

test("正文太大：说了 content-length 的当场拒；分块送来的收到超出那一刻就拒；都断开", async () => {
  await withPds({ objectMax: 8192 }, async (api, { port }) => {
    const c = await open(api);
    const target = slice(c, desk, "once", "big");
    const body = Buffer.alloc(8193, 0x61);
    const auth = (b) => authorization(desk.keys, desk.id, "PUT", target, clock.t + b.length, b);
    // 分块送（没有 content-length）
    let r = await partial(port, "PUT", target, { authorization: auth(body) }, body);
    assert.equal(r.status, 413);
    assert.equal(r.json.code, "too_big");
    assert.equal(r.connection, "close");
    // 头里说了太大：一个字节都不收
    r = await partial(port, "PUT", target, { authorization: auth(Buffer.alloc(1)), "content-length": String(1024 * 1024) });
    assert.equal(r.status, 413);
    assert.equal(r.json.max, 8192);
    assert.equal((await api("GET", target, { as: desk })).status, 404);
  });
  // 开家的链至多 64 KiB：一条新链就几条记录，整条却要逐条验签
  await withPds({}, async (api, { port }) => {
    const c = family();
    const target = `/homes/${c.home}/chain`;
    const r = await partial(port, "PUT", target, { authorization: authorization(desk.keys, desk.id, "PUT", target, clock.t), "content-length": String(64 * 1024 + 1) });
    assert.equal(r.status, 413);
    assert.equal(r.json.max, 64 * 1024);
  });
});

test("不认识的角色：进得了家，只读得到链与用量", async () => {
  await withPds({}, async (api) => {
    const c = await open(api);
    assert.equal((await api("GET", `/homes/${c.home}/chain`, { as: toaster })).status, 200);
    assert.equal((await api("GET", `/homes/${c.home}/usage`, { as: toaster })).status, 200);
    assert.equal((await api("GET", slice(c, desk, "once"), { as: toaster })).status, 403);
    assert.equal((await api("PUT", slice(c, toaster, "once", "t"), { as: toaster, body: "x" })).status, 403);
    assert.equal((await api("GET", `/homes/${c.home}/wraps/${toaster.id}`, { as: toaster })).status, 403);
  });
});

test("重启之后：链、对象、版本与用量都还在；上一个进程留下的临时文件清掉", async () => {
  const dir = mkdtempSync(join(tmpdir(), "roviix-pds-"));
  try {
    const c = family();
    let usage;
    await withPds({ dir }, async (api) => {
      await open(api, c);
      await api("PUT", slice(c, desk, "once", "b1"), { as: desk, body: "sealed" });
      await api("PUT", `${slice(c, desk, "latest", "now")}?v=7&prev=0`, { as: desk, body: "snap" });
      await api("PUT", `/homes/${c.home}/judgments/j1`, { as: phone, body: "judged" });
      usage = (await api("GET", `/homes/${c.home}/usage`, { as: desk })).json;
    });
    // 崩在写到一半的样子
    const onceDir = join(dir, "homes", c.home, "slices", desk.id, "once");
    writeFileSync(join(onceDir, ".tmp-1-deadbeef"), "half");
    await withPds({ dir }, async (api) => {
      let r = await api("GET", `/homes/${c.home}/chain`, { as: phone });
      assert.equal(r.json.len, c.len);
      assert.equal(r.json.head, c.head);
      assert.equal((await api("GET", slice(c, desk, "once", "b1"), { as: phone })).raw.toString(), "sealed");
      r = await api("GET", slice(c, desk, "latest", "now"), { as: phone });
      assert.equal(r.headers["x-roviix-v"], "7");
      assert.equal((await api("PUT", `${slice(c, desk, "latest", "now")}?v=8&prev=0`, { as: desk, body: "x" })).json.v, 7);
      assert.deepEqual((await api("GET", `/homes/${c.home}/usage`, { as: desk })).json, usage);
      assert.deepEqual(readdirSync(onceDir), ["b1"]);
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

/** 另起一个家：换一台创始的电脑，家的 id 就不一样。 */
function founded(seed, headers = {}) {
  const founder = device(seed, "desk");
  const c = new Chain(founder);
  return (api) => api("PUT", `/homes/${c.home}/chain`, { as: founder, body: c.jsonl(), headers });
}

test("开家按来源限：同一个来源一天至多几个，只信前面那台代理报的来源；认不出来源就不按它限", async () => {
  const day = 24 * 3600_000;
  const t0 = clock.t;
  try {
    await withPds({ newHomes: "open", homesPerIpPerDay: 1, trustProxy: true }, async (api) => {
      assert.equal((await founded(0x41, { "x-forwarded-for": "203.0.113.7" })(api)).status, 201);
      const again = await founded(0x42, { "x-forwarded-for": "203.0.113.7, 10.0.0.1" })(api);
      assert.equal(again.status, 429);
      assert.equal(again.json.code, "too_many_homes");
      assert.equal((await founded(0x43, { "x-forwarded-for": "198.51.100.9" })(api)).status, 201);
      clock.t = t0 + day + 1;
      assert.equal((await founded(0x44, { "x-forwarded-for": "203.0.113.7" })(api)).status, 201, "过了一天又能开");
    });
    clock.t = t0;
    // 没开 trustProxy：X-Forwarded-For 不算数；本机来的认不出来源，不按它限。
    await withPds({ newHomes: "open", homesPerIpPerDay: 1 }, async (api) => {
      assert.equal((await founded(0x45, { "x-forwarded-for": "203.0.113.7" })(api)).status, 201);
      assert.equal((await founded(0x46, { "x-forwarded-for": "203.0.113.7" })(api)).status, 201);
    });
  } finally {
    clock.t = t0;
  }
});

test("全局至多几个家：到顶就不再开，已有的照常", async () => {
  await withPds({ newHomes: "open", homesMax: 1 }, async (api) => {
    const c = await open(api);
    const full = await founded(0x47)(api);
    assert.equal(full.status, 503);
    assert.equal(full.json.code, "homes_full");
    assert.equal((await api("GET", `/homes/${c.home}/usage`, { as: desk })).status, 200);
  });
});

test("盘快满了：会变大的写一律不收，读与撤销照常", async () => {
  let free = 10 * 1024 ** 3;
  await withPds({ newHomes: "open", minFreeBytes: 1024 ** 3, freeBytes: () => free }, async (api) => {
    const c = await open(api);
    assert.equal((await api("PUT", `/homes/${c.home}/slices/${desk.id}/once/a`, { as: desk, body: "x" })).status, 201);
    free = 64 * 1024 ** 2;
    const w = await api("PUT", `/homes/${c.home}/slices/${desk.id}/once/b`, { as: desk, body: "y" });
    assert.equal(w.status, 507);
    assert.equal(w.json.code, "disk_full");
    const h = await founded(0x48)(api);
    assert.equal(h.status, 507);
    assert.equal(h.json.code, "disk_full");
    const len = c.len;
    c.revoke(phone, agent2);
    const rv = await api("POST", `/homes/${c.home}/chain?len=${len}`, { as: phone, body: c.jsonl(len) });
    assert.equal(rv.status, 200, JSON.stringify(rv.json));
    assert.equal((await api("GET", `/homes/${c.home}/slices/${desk.id}/once/a`, { as: desk })).status, 200);
    free = Number.NaN;
    assert.equal((await api("PUT", `/homes/${c.home}/slices/${desk.id}/once/c`, { as: desk, body: "z" })).status, 201, "问不出还剩多少就不拒");
  });
});

test("媒体分片配额：once/c<32hex> 走独立 mediaQuotaBytes，写满了挡不着核心账本与会话块", async () => {
  await withPds({ quotaBytes: 64 * 1024, mediaQuotaBytes: 600 }, async (api) => {
    const c = await open(api);
    const c1 = "c" + "0123456789abcdef".repeat(2);
    const c2 = "c" + "fedcba9876543210".repeat(2);
    const b1 = "b" + "0123456789abcdef".repeat(2);
    assert.equal((await api("PUT", `/homes/${c.home}/slices/${desk.id}/once/${c1}`, { as: desk, body: "m".repeat(320) })).status, 201);
    const full = await api("PUT", `/homes/${c.home}/slices/${desk.id}/once/${c2}`, { as: desk, body: "m".repeat(320) });
    assert.equal(full.status, 507);
    assert.equal(full.json.code, "over_quota");
    assert.equal(full.json.scope, "media");
    // 媒体分片配额满时，核心会话块与判断照写不误
    assert.equal((await api("PUT", `/homes/${c.home}/slices/${desk.id}/once/${b1}`, { as: desk, body: "core-block" })).status, 201);
    const u = await api("GET", `/homes/${c.home}/usage`, { as: desk });
    assert.equal(u.status, 200);
    assert.ok(u.json.media_bytes > 320);
    assert.equal(u.json.media_quota, 600);
  });
});

test("V2.3 项目树与离线暂存闭环：控制端允许写 once/c<32hex>、latest.delete 释放移除项目 ptree、gc-retain 回收孤儿分片", async () => {
  const t0 = clock.t;
  try {
    await withPds({ quotaBytes: 64 * 1024, mediaQuotaBytes: 64 * 1024 }, async (api) => {
      const c = await open(api);
      const cKeep = "c" + "1111222233334444".repeat(2);
      const cOrphanDesk = "c" + "aaaabbbbccccdddd".repeat(2);
      const cStagedPhone = "c" + "9999888877776666".repeat(2);
      const cFreshPhone = "c" + "5555444433332222".repeat(2);

      // 1. 手机/Mac 控制端可向自身 slice 写入 once/c<32hex> 暂存分片（非 c* 块仍拒绝，写他人 slice 仍拒绝）
      assert.equal((await api("PUT", slice(c, phone, "once", cStagedPhone), { as: phone, body: "phone-staged-chunk" })).status, 201);
      assert.equal((await api("PUT", slice(c, desk, "once", cStagedPhone), { as: phone, body: "wrong-slice" })).status, 403);
      assert.equal((await api("GET", slice(c, phone, "once", cStagedPhone), { as: desk })).raw.toString(), "phone-staged-chunk");

      // 2. 电脑写入 ptree 与分片，移除项目时 DELETE latest/ptree-* 释放字节与对象数
      const ptreeName = "ptree-0123456789abcdef0123456789abcdef";
      assert.equal((await api("PUT", `${slice(c, desk, "latest", ptreeName)}?v=1&prev=0`, { as: desk, body: "encrypted-ptree" })).status, 200);
      const beforeDel = (await api("GET", `/homes/${c.home}/usage`, { as: desk })).json;
      assert.equal((await api("DELETE", slice(c, desk, "latest", ptreeName), { as: phone })).status, 403);
      assert.equal((await api("DELETE", slice(c, desk, "latest", ptreeName), { as: desk })).status, 200);
      assert.equal((await api("GET", slice(c, desk, "latest", ptreeName), { as: phone })).status, 404);
      const afterDel = (await api("GET", `/homes/${c.home}/usage`, { as: desk })).json;
      assert.equal(afterDel.objects, beforeDel.objects - 1);
      assert.ok(afterDel.bytes < beforeDel.bytes);

      // 3. gc-retain：保留 retain_keys 与宽限期内的新分片，一次性清理电脑与控制端已过 7 天宽限期的孤儿分片并退还 media_bytes
      assert.equal((await api("PUT", slice(c, desk, "once", cKeep), { as: desk, body: "keep-bytes" })).status, 201);
      assert.equal((await api("PUT", slice(c, desk, "once", cOrphanDesk), { as: desk, body: "orphan-desk-bytes" })).status, 201);

      clock.t = t0 + 8 * 24 * 3600_000;
      assert.equal((await api("PUT", slice(c, phone, "once", cFreshPhone), { as: phone, body: "fresh-phone-bytes" })).status, 201);

      const gc = await api("POST", `/homes/${c.home}/slices/${desk.id}/gc-retain`, {
        as: desk,
        body: JSON.stringify({
          retain_keys: [cKeep],
          grace_ms: 7 * 24 * 3600_000,
          include_controllers: true,
        }),
      });
      assert.equal(gc.status, 200);
      assert.equal(gc.json.deleted, 2);
      assert.ok(gc.json.freed_media_bytes > 0);
      assert.equal((await api("GET", slice(c, desk, "once", cKeep), { as: phone })).status, 200);
      assert.equal((await api("GET", slice(c, phone, "once", cFreshPhone), { as: desk })).status, 200);
      assert.equal((await api("GET", slice(c, desk, "once", cOrphanDesk), { as: phone })).status, 404);
      assert.equal((await api("GET", slice(c, phone, "once", cStagedPhone), { as: desk })).status, 404);
    });
  } finally {
    clock.t = t0;
  }
});

test("满配额紧急撤销换钥不死锁：业务配额耗尽时仍可原子或分步完成 revoke + pds 换读钥与 wraps 包裹分发，companion 外设禁止收读钥包裹", async () => {
  const desk2 = device(0x2a, "desk");
  const watchCompanion = device(0x2b, "companion");
  const c = new Chain(desk);
  c.admit(desk, phone);
  c.admit(phone, mac);
  c.admit(phone, desk2);
  c.admit(phone, watchCompanion);
  c.next({ op: "pds", device: "", name: "https://pds.roviix.test", x: "11".repeat(32) }, phone);

  const quota = Buffer.byteLength(c.jsonl()) + 700;
  await withPds({ quotaBytes: quota }, async (api) => {
    await open(api, c);
    // 把业务配额彻底填满，确认普通写入与新接纳均回 507 over_quota
    assert.equal((await api("PUT", slice(c, desk, "once", "fill1"), { as: desk, body: "x".repeat(480) })).status, 201);
    assert.equal((await api("PUT", slice(c, desk, "once", "fill2"), { as: desk, body: "x".repeat(200) })).status, 507);

    // companion 受限外设（手表）即使在配额未死锁时也严禁接收家庭读钥包裹或读取他人分片
    assert.equal(
      (await api("PUT", `/homes/${c.home}/wraps/${watchCompanion.id}?v=1&prev=0`, { as: phone, body: "wrap" })).status,
      403,
    );
    assert.equal((await api("GET", slice(c, desk, "once", "fill1"), { as: watchCompanion })).status, 403);

    // 场景 A：将撤销丢失电脑 desk2 与更换家庭读钥 pds 合并单次原子提交，满配额下必须 200 成功（不再整批 507 拒绝导致撤销失效）
    const prevLen = c.len;
    c.revoke(phone, desk2);
    c.next({ op: "pds", device: "", name: "https://pds.roviix.test", x: "22".repeat(32) }, phone);
    const atomicRes = await api("POST", `/homes/${c.home}/chain?len=${prevLen}`, {
      as: phone,
      body: c.jsonl(prevLen),
    });
    assert.equal(atomicRes.status, 200);

    // 紧接着向仍在册的 phone / mac / desk 分发新读钥包裹，满配额下同样依靠有界安全裕量 200 成功
    for (const member of [phone, mac, desk]) {
      const wRes = await api("PUT", `/homes/${c.home}/wraps/${member.id}?v=1&prev=0`, {
        as: phone,
        body: "wrapped-home-read-key-epoch-2",
      });
      assert.equal(wRes.status, 200);
    }

    // 另一台控制端 mac 接续覆写更新读钥包裹（v=2&prev=1）同样成功，而普通业务写入继续受 507 配额约束
    assert.equal(
      (await api("PUT", `/homes/${c.home}/wraps/${desk.id}?v=2&prev=1`, { as: mac, body: "wrapped-home-read-key-v2" })).status,
      200,
    );
    assert.equal((await api("PUT", slice(c, desk, "once", "still-over"), { as: desk, body: "y".repeat(64) })).status, 507);
  });
});

test("联合附件保活保护：控制端 retain-chunks 锁定的长离线待发附图与多电脑拓扑下均不被单台电脑盲删", async () => {
  const t0 = clock.t;
  const desk2 = device(0x2c, "desk");
  try {
    await withPds({ quotaBytes: 64 * 1024, mediaQuotaBytes: 64 * 1024 }, async (api) => {
      const c = new Chain(desk);
      c.admit(desk, phone);
      await open(api, c);

      const cPinnedOutbox = "c" + "aaaa111122223333".repeat(2);
      const cUnpinnedOld = "c" + "bbbb444455556666".repeat(2);
      assert.equal((await api("PUT", slice(c, phone, "once", cPinnedOutbox), { as: phone, body: "outbox-photo" })).status, 201);
      assert.equal((await api("PUT", slice(c, phone, "once", cUnpinnedOld), { as: phone, body: "orphan-photo" })).status, 201);

      // 手机将尚未发出的待发附图写入自身 latest/retain-chunks
      assert.equal(
        (
          await api("PUT", `${slice(c, phone, "latest", "retain-chunks")}?v=1&prev=0`, {
            as: phone,
            body: JSON.stringify({ keys: [cPinnedOutbox] }),
          })
        ).status,
        200,
      );

      // 电脑离线 15 天后醒来执行 gc-retain：已被手机 retain-chunks 锁定的待发附图 100% 存活，孤儿分片正常清理
      clock.t = t0 + 15 * 24 * 3600_000;
      const gc1 = await api("POST", `/homes/${c.home}/slices/${desk.id}/gc-retain`, {
        as: desk,
        body: JSON.stringify({ retain_keys: [], grace_ms: 7 * 24 * 3600_000, include_controllers: true }),
      });
      assert.equal(gc1.status, 200);
      assert.equal(gc1.json.deleted, 1);
      assert.equal((await api("GET", slice(c, phone, "once", cPinnedOutbox), { as: phone })).status, 200);
      assert.equal((await api("GET", slice(c, phone, "once", cUnpinnedOld), { as: phone })).status, 404);

      // 再加入第二台电脑 desk2（可能离线中）：单台 desk 未汇总全家的情况下不得单方面清理手机暂存区
      const cForDesk2 = "c" + "cccc777788889999".repeat(2);
      assert.equal((await api("PUT", slice(c, phone, "once", cForDesk2), { as: phone, body: "for-offline-desk2" })).status, 201);
      const prevLen = c.len;
      c.admit(phone, desk2);
      assert.equal((await api("POST", `/homes/${c.home}/chain?len=${prevLen}`, { as: phone, body: c.jsonl(prevLen) })).status, 200);

      clock.t = t0 + 30 * 24 * 3600_000;
      const gcMulti = await api("POST", `/homes/${c.home}/slices/${desk.id}/gc-retain`, {
        as: desk,
        body: JSON.stringify({ retain_keys: [], grace_ms: 7 * 24 * 3600_000, include_controllers: true }),
      });
      assert.equal(gcMulti.status, 200);
      assert.equal((await api("GET", slice(c, phone, "once", cForDesk2), { as: phone })).status, 200);
    });
  } finally {
    clock.t = t0;
  }
});
