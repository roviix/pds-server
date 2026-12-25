# Roviix 个人数据服务

[English](README.md) · 简体中文 · [同时运行两个服务](../README.zh-CN.md)

设备通过 HTTP 或 HTTPS 直接连到 PDS。服务端核验签名和成员资格，保存密文并记录版本。写入成功只表示服务端已保存数据。是否已读或执行，需要接收设备确认。

## 本机试运行

使用 Node.js 22.x 中的 22.13 或更新版本。服务端使用内置 SQLite，无需安装 npm 依赖。

```sh
npm test
PDS_DIR="$(mktemp -d)" HOST=127.0.0.1 PORT=8790 npm start
```

在另一个终端运行 `curl -fsS http://127.0.0.1:8790/healthz`。正式使用时请改用持久目录。[Compose 配置](../compose.yaml)把独立数据卷挂载到 `/data`。

## 首次登记设备

默认配置 `PDS_NEW_HOMES=first` 在空目录中接受第一个通过校验的设备组。请先限制访问，等自己的设备登记完再对外提供服务。`closed` 禁止新增设备组，需要接收更多设备组时才使用 `open`。已登记的设备仍须签名。

远程访问请使用[支持 TLS 的反向代理](../relay/README.zh-CN.md#远程访问)，保留原始路径和查询字符串，并保持系统时钟同步。设备签名覆盖请求方法、路径和查询、时间戳和正文摘要。

| 配置项 | 默认值 | 用途 |
| --- | --- | --- |
| `PDS_QUOTA_BYTES` | 2 GiB | 每组基础配额 |
| `PDS_MEDIA_QUOTA_BYTES` | 8 GiB | 每组媒体配额 |
| `PDS_OBJECT_MAX` | 16 MiB | 单个对象的大小上限 |
| `PDS_MIN_FREE_BYTES` | 1 GiB | 保留的磁盘空间 |

自建无需订阅官方服务。备份前先停止写入，保护好整个数据目录，包括 SQLite 文件。恢复码请单独保管。

## 代码索引

- [HTTP 接口与权限](pds.mjs)、[请求签名](auth.mjs)、[成员变更](members.mjs)
- [签名校验](ed25519.mjs)、[可选配额凭证](entitlement.mjs)
- [存储](store.mjs)、[项目文件](projects_v2.mjs)、[加密记录](ledger_v1.mjs)
