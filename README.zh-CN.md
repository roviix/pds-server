# Roviix 中继与个人数据服务

[English](README.md) · 简体中文

在自己的服务器上转发设备间的加密消息，保存加密记录，方便离线的设备稍后同步。两个服务可以分别部署。

| 服务 | 用途 | 运营者能看到的信息 |
| --- | --- | --- |
| [中继](relay/README.zh-CN.md) | 通过 WebSocket 转发消息，符合条件的消息最多暂存 72 小时，也可以唤醒手机。 | IP 地址、设备标识、设备间的连接关系、时间、包大小、提醒类型和已登记的推送令牌。 |
| [个人数据服务（PDS）](pds/README.zh-CN.md) | 保存加密记录、文件分块和加密后的密钥，核验设备签名、成员资格和版本。 | 成员与角色、公钥、对象标识、版本、请求时间和大小。 |

设备在发送前加密对话、审批和文件正文。服务运营者仍能观察上表中的信息，也可能中断投递。可查看[协议说明与测试样例](https://github.com/roviix/pds-server/tree/main/spec)核对。这个仓库只包含两个服务端及相关规范，客户端、设备端程序和官方运维系统不在其中。

## 在本机试运行

安装 Docker 和 Compose 后，在终端中运行以下命令。

```sh
git clone https://github.com/roviix/pds-server.git
cd pds-server
docker compose up -d --build
docker compose ps
curl -fsS http://127.0.0.1:8787/healthz
curl -fsS http://127.0.0.1:8790/healthz
```

等两个服务都显示 `healthy`，再确认两次请求都返回含有 `"ok":true` 的 JSON。运行 `docker compose down` 可以停止服务并保留两个数据卷。

## 连接设备前

- [Compose 配置](compose.yaml)只将端口发布到本机回环地址。远程访问请使用支持 TLS 的反向代理，允许 WebSocket 升级，并原样保留 PDS 请求的路径和查询字符串。
- **首次设置时限制访问。** 使用空数据卷时，PDS 默认接受第一个通过校验的设备组。请在受限网络内完成登记，再开放远程访问。备份数据卷，另行妥善保管恢复码。
- 启动服务不会更改现有设备设置。电脑后台可通过 `roviix daemon --relay wss://relay.example.com` 指定中继。目前 Mac 和 iPhone 设置页还不能输入自建中继或同步服务地址。切换中继不会迁移已有记录。
- 仓库不包含官方应用的推送凭证。需要后台提醒时，请先了解[手机通知](relay/README.zh-CN.md#手机通知)的配置要求。

## 测试与反馈

在仓库根目录使用 Node.js 22.x（22.13 或更新版本）运行测试。

```sh
(cd relay && npm ci && npm test)
(cd pds && npm test)
```

安全问题请按[安全报告说明](SECURITY.md)私下反馈。连接器与示例见 [Roviix 社区](https://github.com/roviix/community)。

## 许可

服务端代码采用 [AGPL-3.0-only](LICENSE)。公开仓库 `spec/` 下的协议文档与测试样例采用 [Apache-2.0](https://github.com/roviix/pds-server/blob/main/spec/LICENSE)。
