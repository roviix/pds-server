# Roviix 信任层加密与密文存储协议（公开契约）

[English](README.md) · 简体中文

下文说明离开个人设备经过中继（`relay`）与个人数据服务（`pds`）时的**外层加密信封、设备签名、成员链校验与密文分块格式**。
服务端不持有任何设备私钥、家庭读钥或项目密钥，仅按本契约验证签名与路由元数据，原样转发或存储密文。

---

## 1. 设备身份与密钥派生

- **设备密钥对**：每台设备独立持有 `Ed25519`（身份与写签名）与 `X25519`（密钥协商）。
- **设备标识**：`device_id = hex(sha256(ed25519_pub))[..32]`（16 字节，32 位小写十六进制）；给人核对的短指纹为前 16 位每 4 位空格分组。
- **配对钥**（仅用于首次配对握手单帧）：
  `HKDF-SHA256(ikm = X25519(我, 你), salt = "roviix-pair-v1" ‖ code, info = "pair")`，配对码 `code` 离线扫码交换，不发往中继。
- **端到端会话钥**：
  `HKDF-SHA256(ikm = X25519(我, 你), salt = "roviix-session-v1" ‖ min(id_a, id_b) ‖ "|" ‖ max(id_a, id_b), info = "session")`。
- **帧密封（AEAD）**：
  `XChaCha20-Poly1305`，随机 24 字节 `nonce`，关联认证数据 `AAD = u64_be(seq) ‖ lp(from) ‖ lp(to)`（其中 `lp(x)` 为 4 字节大端字节长度前缀 + UTF-8 字节）。中继篡改 `seq`、`from` 或 `to` 均会导致接收端认证失败拒收。
- **写操作与控制签名**：
  控制端发出的每一条写指令额外携带 `Ed25519` 签名：
  `sig = Ed25519("roviix-write-v1" ‖ lp(home_id) ‖ lp(to) ‖ lp(verb) ‖ lp(write_id) ‖ sha256(body_utf8))`，目标设备对照成员链公钥独立验签。

中继信封的二进制字段使用无填充的 Base64url。样例中用于逐字节核对的值也会使用十六进制。样例密钥已经公开，切勿用于真实数据。见 [`fixtures/vectors.json`](fixtures/vectors.json)。

---

## 2. 中继（`relay`）外层 WebSocket 信封协议（`v = 1`）

中继连接使用 JSON 文本帧，顶层字段 `t` 区分帧种：

| 方向 | 帧结构 | 校验与行为 |
|---|---|---|
| 中继 → 设备 | `{"t":"challenge","nonce":"<b64url>"}` | 建连首帧下发 16 字节随机挑战 |
| 设备 → 中继 | `{"t":"hello","id":"<32hex>","pub":"<b64url>","sig":"<b64url>","peers":["<32hex>",...],"v":1}` | `sig = Ed25519("roviix-relay-hello-v1" ‖ UTF8(nonce))`，签入挑战帧里的 Base64url 文本本身。`id == device_id(pub)`，无需预注册账号表 |
| 中继 → 设备 | `{"t":"welcome","id":"<32hex>","v":1,"caps":["mailbox","slot",...],"online":[...]}` | 返回该中继支持的能力集与当前在线的已声明配对设备 |
| 双向 | `{"t":"frame","to":"<32hex>","seq":1,"nonce":"<b64url>","ct":"<b64url>","exp":1700000900,"slot":"...","pri":1,"hint":{...},"pk":"..."}` | 中继补齐 `"from":"<发件设备id>"` 原样转发；`exp: 0`（或 `pri: 0`）仅在线转发不暂存，持久帧在已认得设备间按 `exp`（最长 72 小时）暂存信箱直至 `ack` |
| 双向 | `{"t":"ack","to":"<32hex>","seq":1}` | 累积确认；中继删除信箱中来自 `to` 且 `<= seq` 的已暂存密文帧，并向在线的 `to` 转发 `{"t":"ack","from":"<id>","seq":1}` |
| 设备 → 中继 | `{"t":"push","apns":"...","la":"...","lau":"...","fcm":"...","up":"..."}` | 登记移动设备推送令牌 |
| 设备 ↔ 中继 | `door_bind` / `door_bound` / `door_open` / `door_data` / `door_close` | 可选 TLS 转发：中继仅解析 TLS `ClientHello` 的 SNI（`d-<24hex>.<domain>`）原样透传加密 TCP 字节流，TLS 在用户设备端终结 |

---

## 3. PDS 请求签名、成员链与密文存储契约

- **HTTP 请求签名**：
  `Authorization: Roviix <device_id>.<unix_ms>.<sig_b64url>`
  签名原文：`"roviix-pds-v1" ‖ lp(HTTP_METHOD) ‖ lp(PATH_AND_RAW_QUERY) ‖ u64_be(unix_ms) ‖ sha256(body_bytes)`（向量见 [`fixtures/pds/requests.json`](fixtures/pds/requests.json)）。
- **签名成员链（信任根）**：
  追加式 `Ed25519` 签名记录链，规定设备准入（`admit`）、撤销（`revoke`）、恢复（`recover`）与读钥轮换（`pds`），跨实现一致性样本见 [`fixtures/pds/chains.json`](fixtures/pds/chains.json)。
- **分片与密文对象封装**：
  对象命名与 `XChaCha20-Poly1305` 封装向量见 [`fixtures/pds/seal.json`](fixtures/pds/seal.json)。
- **FS v2.2 项目与收件箱加密分块协议**：见 [`fs_v2/PROTOCOL.md`](fs_v2/PROTOCOL.md) 与 [`fixtures/fs_v2/vectors.json`](fixtures/fs_v2/vectors.json)。
- **个人加密账本 v1 同步存储契约**：见 [`ledger/README.md`](ledger/README.md)、[`ledger/ledger.schema.json`](ledger/ledger.schema.json) 与 [`fixtures/ledger/v1.json`](fixtures/ledger/v1.json)。

许可：`Apache-2.0`。
