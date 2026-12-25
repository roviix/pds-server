// PDS 的盘：一个目录，一个进程。
//
//   <dir>/homes/<home_id>/chain.jsonl                       成员链（明文、带签名；一行一条，照 Rust 的字段次序）
//   <dir>/homes/<home_id>/slices/<device>/once/<name>        那台 daemon 只写一次的对象（块、图、封好的段）
//   <dir>/homes/<home_id>/slices/<device>/latest/<name>      那台 daemon 条件写的对象（头、「此刻」、还在长的段）
//   <dir>/homes/<home_id>/judgments/<name>                   控制端签的判断
//   <dir>/homes/<home_id>/wraps/<device>                     给那一台的读钥包裹
//
// 每个对象一个文件：第一行是元数据（JSON），之后是正文的原样字节（密文，这里不看）。
// 写一律「临时文件 → fsync → rename」：读到的不是旧的一份就是新的一份，没有半份；崩在半路留下的 `.tmp-*`，下次打开这个家时清掉。
// 这一层只管字节，不认人、不判条件——只写一次、版本只进不退、配额都在 pds.mjs 里、在同一把锁下判。换 S3 兼容存储换的就是这一层（今天没有）。

import { randomBytes } from "node:crypto";
import { mkdir, open, readdir, rename, rm, stat, unlink } from "node:fs/promises";
import { dirname, join } from "node:path";

const META_MAX = 4096;

/** 对象文件的字节：元数据一行 + 正文。文件多大（配额按它算）就是它的长度。 */
export function encodeObject(meta, body) {
  return Buffer.concat([Buffer.from(`${JSON.stringify(meta)}\n`), body]);
}

export function createStore(root) {
  const homesDir = join(root, "homes");

  /** 一个家里的一个路径；各段由调用的一方先验过（id 是十六进制、名字不以 `.` 开头、没有 `/`）。 */
  const path = (home, ...parts) => join(homesDir, home, ...parts);

  async function writeAtomic(file, bytes) {
    const dir = dirname(file);
    await mkdir(dir, { recursive: true });
    const tmp = join(dir, `.tmp-${process.pid}-${randomBytes(6).toString("hex")}`);
    const fh = await open(tmp, "wx");
    try {
      await fh.writeFile(bytes);
      await fh.sync();
    } catch (e) {
      await fh.close().catch(() => {});
      await unlink(tmp).catch(() => {});
      throw e;
    }
    await fh.close();
    try {
      await rename(tmp, file);
    } catch (e) {
      await unlink(tmp).catch(() => {});
      throw e;
    }
    // 让 rename 本身也落盘；有的文件系统不给目录 fsync，那就算了。rename 之后对象已经在了，这里的错一概不往外报。
    const d = await open(dir, "r").catch(() => null);
    if (d) {
      await d.sync().catch(() => {});
      await d.close().catch(() => {});
    }
  }

  async function readWhole(file) {
    try {
      const fh = await open(file, "r");
      try {
        return await fh.readFile();
      } finally {
        await fh.close();
      }
    } catch (e) {
      if (e.code === "ENOENT") return null;
      throw e;
    }
  }

  /** 读元数据那一行。`{ meta, offset, fileSize }`；没有这个对象回 `null`。 */
  async function readHead(fh) {
    const { size: fileSize } = await fh.stat();
    const buf = Buffer.alloc(Math.min(META_MAX, fileSize));
    const { bytesRead } = await fh.read(buf, 0, buf.length, 0);
    const nl = buf.subarray(0, bytesRead).indexOf(0x0a);
    if (nl < 0) throw new Error("对象文件的元数据读不懂");
    const meta = JSON.parse(buf.subarray(0, nl).toString("utf8"));
    if (fileSize !== nl + 1 + meta.size) throw new Error("对象文件的长度与元数据对不上");
    return { meta, offset: nl + 1, fileSize };
  }

  /** 只看元数据。`{ meta, offset, fileSize }` 或 `null`。 */
  async function statObject(file) {
    let fh;
    try {
      fh = await open(file, "r");
    } catch (e) {
      if (e.code === "ENOENT") return null;
      throw e;
    }
    try {
      return await readHead(fh);
    } finally {
      await fh.close();
    }
  }

  return {
    path,

    readChain: (home) => readWhole(path(home, "chain.jsonl")),
    writeChain: (home, text) => writeAtomic(path(home, "chain.jsonl"), Buffer.from(text)),
    readEntitlement: (home) => readWhole(path(home, "entitlement.json")),
    writeEntitlement: (home, text) => writeAtomic(path(home, "entitlement.json"), Buffer.from(text)),

    stat: statObject,

    /** 打开来读：`{ meta, offset, fileSize, fh }`，读完由调用的一方关 `fh`；没有回 `null`。之后被覆盖、被删，这个 `fh` 读到的仍是打开时那一份。 */
    async open(file) {
      let fh;
      try {
        fh = await open(file, "r");
      } catch (e) {
        if (e.code === "ENOENT") return null;
        throw e;
      }
      try {
        return { ...(await readHead(fh)), fh };
      } catch (e) {
        await fh.close();
        throw e;
      }
    },

    put: (file, bytes) => writeAtomic(file, bytes),

    /** 删掉；删掉了回 `true`，本来就没有回 `false`。 */
    async remove(file) {
      try {
        await unlink(file);
        return true;
      } catch (e) {
        if (e.code === "ENOENT") return false;
        throw e;
      }
    },

    /**
     * 按名字排着列一个目录：名字大于 `after` 的，至多 `limit` 个过了 `keep(meta)` 的。
     * `more` = 列到的最后一个之后还有没看过的名字（不保证其中有过得了 `keep` 的）。
     */
    async list(dir, { after = "", limit, keep = () => true }) {
      let names;
      try {
        names = (await readdir(dir)).filter((n) => !n.startsWith(".")).sort();
      } catch (e) {
        if (e.code === "ENOENT") return { items: [], more: false };
        throw e;
      }
      const items = [];
      let i = after ? names.findIndex((n) => n > after) : 0;
      if (i < 0) i = names.length;
      for (; i < names.length && items.length < limit; i++) {
        // 列的这一会儿被删了的跳过（statObject 回 null）；别的错照报
        const head = await statObject(join(dir, names[i]));
        if (head && keep(head.meta)) items.push({ name: names[i], meta: head.meta });
      }
      return { items, more: i < names.length };
    },

    /** 盘上每个开过的家（有链的家目录）的 id。 */
    async homeIds() {
      let names;
      try {
        names = await readdir(homesDir);
      } catch (e) {
        if (e.code === "ENOENT") return [];
        throw e;
      }
      const out = [];
      for (const n of names) {
        if (!/^[0-9a-f]{32}$/.test(n)) continue;
        try {
          await stat(join(homesDir, n, "chain.jsonl"));
          out.push(n);
        } catch (e) {
          if (e.code !== "ENOENT") throw e;
        }
      }
      return out;
    },

    /** 这个目录里是不是已经开过家了（有一个带链的家目录）。 */
    async anyHome() {
      let names;
      try {
        names = await readdir(homesDir);
      } catch (e) {
        if (e.code === "ENOENT") return false;
        throw e;
      }
      for (const n of names) {
        if (!/^[0-9a-f]{32}$/.test(n)) continue;
        try {
          await stat(join(homesDir, n, "chain.jsonl"));
          return true;
        } catch (e) {
          if (e.code !== "ENOENT") throw e;
        }
      }
      return false;
    },

    /** 整个删掉一个目录，回它占过的 `{ bytes, objects }`。 */
    async removeTree(dir) {
      const used = await usage(dir, false);
      await rm(dir, { recursive: true, force: true });
      return used;
    },

    /** 一个家占了多少：`{ bytes, objects, slices: Map<device, bytes> }`（按文件的大小，含元数据那一行与链）。顺手清掉上一个进程留下的临时文件。 */
    scan: (home) => usage(path(home), true),
  };
}

const MEDIA_CHUNK_RE = /^c[0-9a-f]{32}$/;

export function isMediaChunkName(name) {
  return MEDIA_CHUNK_RE.test(name);
}

/** 一个目录下的文件加起来多大、有几个对象（家根下的 `chain.jsonl` 只算字节）、媒体分片（`once/c<32hex>`）单算 `mediaBytes`、每台 `slices/<device>` 占了多少；`sweep` 时删掉 `.tmp-*`。 */
async function usage(root, sweep) {
  let bytes = 0;
  let mediaBytes = 0;
  let objects = 0;
  const slices = new Map();
  const walk = async (dir, depth, sliceDev, spaceName) => {
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch (e) {
      if (e.code === "ENOENT") return;
      throw e;
    }
    for (const e of entries) {
      const p = join(dir, e.name);
      if (e.name.startsWith(".tmp-")) {
        if (sweep) await unlink(p).catch(() => {});
      } else if (e.isDirectory()) {
        if (depth < 4) {
          const nextDev = depth === 0 && e.name === "slices" ? "" : depth === 1 && sliceDev === "" ? e.name : sliceDev;
          const nextSpace = depth === 2 && sliceDev ? e.name : spaceName;
          await walk(p, depth + 1, nextDev, nextSpace);
        }
      } else if (e.isFile()) {
        if (depth === 0 && e.name === "entitlement.json") continue;
        const sz = (await stat(p)).size;
        const isMedia = spaceName === "once" && isMediaChunkName(e.name);
        if (isMedia) mediaBytes += sz;
        else bytes += sz;
        if (sliceDev) slices.set(sliceDev, (slices.get(sliceDev) ?? 0) + sz);
        if (!(depth === 0 && e.name === "chain.jsonl")) objects += 1;
      }
    }
  };
  await walk(root, 0, null, null);
  return { bytes, mediaBytes, objects, slices };
}
