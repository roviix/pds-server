# Encrypted ledger v1

[JSON Schema](ledger.schema.json) · [Test vectors](../fixtures/ledger/v1.json)

The PDS checks signatures and versions without interpreting the encrypted payload. Requests use the signed PDS target under `/v2/homes/{home_id}/ledger`. A receipt confirms a stored record. It does not report execution or delivery to another device.

| Method | Purpose |
| --- | --- |
| `GET /capabilities` | Read limits for this server. |
| `POST /ops`, `POST /ops:batch` | Append signed records. Check the accepted prefix on a batch conflict. |
| `GET /receipts/{op_id}` | Check a previous submission before retrying it. |
| `GET /changes`, `GET /streams` | Page through receipts or stream heads. |
| `GET /streams/{stream_id}/ops`, `POST /streams:batch-read` | Read records from one or more streams. |
| `PUT /streams/{stream_id}/checkpoints/{seq}`, `GET /streams/{stream_id}/checkpoints/latest` | Store or fetch a signed checkpoint. |

Each submission identifies its author, operation, stream, membership version and read key version. The `base` version must match the current stream head. Optional `guards` carry required versions of other streams. An identical retry returns the original receipt. Reusing the same ID with different signed bytes is a conflict.

The `sealed` field is unpadded base64url. The decoded frame contains `RVXL`, a version byte (1), a codec byte (0 for raw or 2 for raw Deflate), the original length (u32 big-endian), an ephemeral public key (32 bytes), a nonce (24 bytes), ciphertext and an authentication tag (16 bytes). The server checks the outer envelope. Devices decrypt and validate the payload.

## 加密记录同步

服务端校验设备签名、成员资格、版本和密文外层格式。上表列出提交、查询回执、分页读取和保存检查点的接口。提交时，`base` 要与当前流的最新版本一致，`guards` 可以指定其他流必须满足的版本条件。重发完全相同的提交会返回原回执。同一个编号对应的签名内容发生变化时，服务端会报告冲突。

回执只表示记录已保存。正文由设备解密，是否已投递或执行需要另行确认。
