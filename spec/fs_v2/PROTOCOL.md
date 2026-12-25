# Encrypted project objects v2.2

[Frame and key derivation example](../fixtures/fs_v2/vectors.json)

A project uses signed PDS requests under `/v2/projects/{project_id}`. Project and storage IDs are 16 bytes each. Object IDs are 32 bytes. IDs in URLs are lowercase hex. The server handles storage allocation, byte ranges, integrity checks and versioned references. Devices encrypt the data and verify decrypted objects.

| Byte range | Field |
| --- | --- |
| 0–3 | ASCII `RVX2` |
| 4–7 | Version 1, object kind, codec and flags (one byte each) |
| 8–11 | Key epoch, starting at 1 |
| 12–15 | Original length, up to 4 MiB |
| 16–19 | Ciphertext length, excluding the tag |
| 20–43 | Random 24-byte nonce |
| 44 onwards | Ciphertext followed by a 16-byte authentication tag |

Lengths and epoch are big-endian u32 values. Total frame size is 60 bytes plus the ciphertext length. XChaCha20-Poly1305 authenticates the associated data `"roviix/fs2/frame/v1" || header[0:20] || project_id || object_id`. The two IDs are raw bytes. A pack (`RVXP`) groups frames from the same project and epoch.

## 项目密文分块

设备使用签名请求上传和读取项目对象。服务端管理存储位置、读取范围、完整性检查和版本。上表列出单个密文帧的字节位置。长度和密钥代次均为四字节大端无符号整数。单帧长度等于密文长度加 60 字节。同一项目、同一密钥代次的帧可以合并存放在一个 `RVXP` 包中。设备负责加密数据，读取后解密并核对内容。
