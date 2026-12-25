# Roviix 中继

[English](README.md) · 简体中文 · [同时运行两个服务](../README.zh-CN.md)

中继通过 WebSocket 转发设备间的加密消息，暂存符合条件的消息，直到收件设备确认或消息过期。它也可以唤醒手机，不提供对话归档。

## 本机试运行

在本目录使用 Node.js 22。单独启动中继时默认监听所有网卡，本机测试请明确指定 `HOST`。

```sh
npm ci
npm test
HOST=127.0.0.1 PORT=8787 npm start
```

在另一个终端运行 `curl -fsS http://127.0.0.1:8787/healthz`。返回值包括已启用的功能、持久化设置、队列大小和丢弃计数。如果不希望公开这些运行数据，请限制对该路径的访问。

## 远程访问

中继自身使用明文 WebSocket。使用[默认 Compose 配置](../compose.yaml)时，可以在同一台主机上用 Caddy 为两个服务提供 TLS。将域名解析到这台主机，并替换下面的示例域名。

```caddyfile
relay.example.com {
    reverse_proxy 127.0.0.1:8787
}

pds.example.com {
    reverse_proxy 127.0.0.1:8790
}
```

请在受限网络内完成 PDS 的[首次登记](../pds/README.zh-CN.md#首次登记设备)。只有可信代理负责设置 `X-Forwarded-For` 且外部无法直接访问后端时，才使用 Compose 里的 `TRUST_PROXY=1`。没有可信代理时请关闭该选项。代理的访问日志需要单独配置。

## 投递与上限

设备在 `hello` 中声明已配对的设备。发出消息时，中继也会将收件人加入发件人的已知设备。普通消息要求收件人认识发件人。陌生设备的配对信封可以在线转发，不暂存、不推送。

- `exp` 是以秒计的 Unix 过期时间。省略时暂存 15 分钟，最长 72 小时。`exp: 0` 或 `pri: 0` 表示仅在线转发。
- 收件人确认某个序号后，中继会清除同一发件人截至该序号的消息。收发双方与 `slot` 相同的新消息替换旧消息。空间紧张时优先丢弃 `pri: 1` 的消息。
- 消息可能延迟、重复或丢失。中继收到确认不代表指令已经执行。

| 项目 | 默认值 |
| --- | --- |
| 每台设备的信箱 | 256 封或 1 MiB |
| 同一 IP 的信箱收件人数 | 32（`RELAY_MAILBOX_PER_IP`） |
| 全部信箱收件人数 | 1024（`RELAY_MAILBOX_RECIPIENTS`） |
| 全部信箱容量 | 16 MiB（`RELAY_MAILBOX_TOTAL_BYTES`） |
| 每台设备的已知联系人 | 64 |
| 开始清理闲置设备的数量 | 16384（`RELAY_KNOWN_DEVICES`） |
| 同一 IP 并发连接数 | 64 |
| 每条连接的速率 | 每分钟 6000 帧，允许突发 1200 帧 |
| 单帧大小 | 256 KiB，WebSocket 硬上限为 1 MiB |

在线、登记了推送或仍有有效信箱的设备会保留，总数可能超过清理阈值。为给已登记推送的设备腾出空间，中继可能移除没有登记推送的离线信箱。请关注内存和丢弃计数。

## 数据与持久化

中继可见设备标识、设备间的连接关系、IP 地址、消息大小、时间、序号、过期时间和提醒类型。解密正文的密钥由设备保管。

[Compose](../compose.yaml) 使用 `PUSH_TOKENS_FILE` 保存推送凭证和设备关系，使用 `MAILBOX_FILE` 保存暂存的密文信封。请限制数据卷和备份的访问权限。不配置相应路径时，重启会丢失对应状态。

## 手机通知

- iOS 推送与锁屏实时活动需要对应应用授权的 APNs 凭证。仅为自己管理的应用配置 `APNS_BUNDLE_ID`、`APNS_TEAM_ID`、`APNS_KEY_ID` 和 `APNS_KEY_FILE`。官方应用的凭证不随仓库提供。
- Android 可以用对应 Firebase 项目的 `FCM_SERVICE_ACCOUNT_FILE` 或已登记的 UnifiedPush 地址。设置 `UNIFIED_PUSH=0` 可关闭 UnifiedPush。
- 密钥文件请放在构建目录之外，以只读方式挂载。推送服务商可见投递信息。装不下密文时，手机可能只收到通用提示。

在线收发和离线补投不依赖推送。实现见 [relay.mjs](relay.mjs)。
