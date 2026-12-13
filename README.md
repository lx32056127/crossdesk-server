# CrossDesk Server

为 [CrossDesk](https://github.com/lx32056127/crossdesk) 提供设备注册、在线状态、远程会话信令与临时 TURN 凭据，内置 Web 管理后台。信令使用 WSS，设备资料、在线状态与活动会话使用 SQLite 持久化。

[English](README_EN.md) · [下载发布配置](https://github.com/lx32056127/crossdesk-server/releases) · [客户端](https://github.com/lx32056127/crossdesk) · [Web 客户端](https://github.com/kunkundi/crossdesk-web-client)

[![Build](https://github.com/lx32056127/crossdesk-server/actions/workflows/build.yml/badge.svg)](https://github.com/lx32056127/crossdesk-server/actions/workflows/build.yml)
[![Release](https://img.shields.io/github/v/release/lx32056127/crossdesk-server)](https://github.com/lx32056127/crossdesk-server/releases)
[![License: LGPL v3](https://img.shields.io/badge/license-LGPL--3.0-blue)](LICENSE)

[部署服务](#运行服务) · [连接客户端](#clients) · [管理后台](#admin) · [状态接口](#stats) · [维护与排查](#operations) · [源码构建](#build)

## 组件与能力

| 组件 | 职责 |
| --- | --- |
| CrossDesk Server | WSS 信令、设备身份与密码验证、在线状态、会话协调、临时 TURN 凭据 |
| Coturn | 在客户端无法直连时中继媒体与数据；由独立容器运行 |
| SQLite | 保存设备记录、在线状态及活动会话信息 |
| Web 管理后台 | 在线与日活指标、客户端与会话管理，设备数据查询 / 导出 / 清理 |

客户端优先尝试 P2P 直连，必要时通过 TURN 中继。当前 [Compose](compose.yaml) 和 [CI](.github/workflows/build.yml) 面向 **Linux amd64**；发布镜像以 Ubuntu 22.04 为运行环境。

<a id="运行服务"></a>

## 快速部署

在本分支的仓库根目录，用 Xmake 和 C++17 编译器编译 Linux x64 服务端。部署需要 Docker Engine 和 Compose，容器使用主机网络。

```sh
xmake f -m release -y
xmake build crossdesk_server
install -Dm755 build/linux/x86_64/release/crossdesk_server dist/crossdesk_server
cp .env.example .env
openssl rand -hex 32
openssl rand -hex 32
```

在 `.env` 填入公网地址 `EXTERNAL_IP` 和 Coturn 可绑定的本机地址 `INTERNAL_IP`。按域名连接时，将自己的域名解析到公网 IP，并填写 `CROSSDESK_SERVER_DNS`。将生成的两段不同密钥分别填入 `COTURN_AUTH_SECRET` 和 `COTURN_STATELESS_NONCE_SECRET`，设置 `ADMIN_USERNAME` 和 `ADMIN_PASSWORD` 以启用邀请注册。

按配置同时放通防火墙与云安全组：

| 默认端口 | 协议 | 服务 |
| --- | --- | --- |
| `29099` | TCP | WSS 信令、HTTPS 状态接口及后台 |
| `23478` | TCP / UDP | STUN / TURN |
| `50000`–`60000` | UDP | TURN 中继 |

在配置目录执行：

```sh
sudo docker compose config -q
sudo docker compose build crossdesk-server
sudo docker compose pull coturn
sudo docker compose up -d --no-build
sudo docker compose ps
```

首次启动生成证书与数据库，随后按下文完成**证书信任与客户端配置**。Compose 健康检查仅检查证书文件，仍需验证 HTTPS 与真实远控连接。Compose 默认端口为 `29099`，独立二进制默认端口为 `29099`。

[完整部署指南](docs/DEPLOYMENT.md) · [自定义 ICE / TURN 节点](docs/DEPLOYMENT.md#ice)

<a id="clients"></a>
<a id="证书与客户端连接"></a>

## 证书与客户端

自动生成的证书包含 `EXTERNAL_IP` 和 `CROSSDESK_SERVER_DNS`。将本次部署的 `${CROSSDESK_DATA_DIR}/certs/api.crossdesk.cn_root.crt` 导入各客户端信任库；使用域名时需提供匹配的证书链和私钥。修改 `.env` 的 IP 不会重新生成已有证书。

桌面端打开 **设置 → 常规 → 自建服务配置**，填写主机和信令端口，确认返回后勾选启用并**保存**；两端必须使用同一服务器，TURN 地址由服务端下发。Web 的 WSS 地址与浏览器证书信任见 [Web 部署指南](https://github.com/kunkundi/crossdesk-web-client/blob/HEAD/docs/DEPLOYMENT.md#configuration)。

[证书文件、各系统信任命令与客户端配置](docs/DEPLOYMENT.md#clients)

<a id="admin"></a>

## 后台管理

在 `.env` 中**同时设置** `ADMIN_USERNAME` 和 `ADMIN_PASSWORD`，执行 `sudo docker compose up -d --no-build` 重新创建容器，然后打开 `https://你的服务器:29099/admin`。

进入管理后台的**邀请码管理**（`/admin/invites`），可查看有效码的剩余名额、到期时间或撤销邀请码。填写可注册的账号数量并生成邀请码，默认 1 个名额，有效期 24 小时。每成功注册一个新账号消耗一个名额；已有账号登录和绑定其他设备不占用名额。在客户端的账号窗口注册后，其他设备登录同一账号即可绑定。从设备列表选择目标可以免输访问密码。被控端启用 2FA 后，会在本机验证动态码或检查限时授权。解绑会断开该设备的活动会话。通过服务端发起连接的设备必须登录账号。连接其他设备时，被控端可以在未登录账号的情况下接收连接，主控端需输入被控端已启用的固定密码或随机密码。桌面被控端在「设置 → 访问安全」管理密码，旧版被控端升级后生效。只有已获准会话的参与连接可以领取或续签 TURN 凭据，长期密钥保存在服务端。

| 页面 | 用途 |
| --- | --- |
| 运行概览 | 电脑 / 移动端 / Web 在线数、控制端日活、活动会话、筛选与断开会话 |
| 数据管理 | 精确查询设备、导出 JSON 摘要、复核管理员密码后清理数据 |
| 关于 | 服务端版本、许可证和项目链接 |

统计口径、恢复逻辑、登录限制和数据操作范围见 [后台管理指南](docs/ADMIN.md)。断开远控会话不会让设备本身离线。

<a id="stats"></a>

## 检查服务状态

替换示例 IP，并使用本次部署的根证书；自定义数据目录时同步调整路径：

```sh
curl --fail --cacert /var/lib/crossdesk/certs/api.crossdesk.cn_root.crt \
  https://203.0.113.10:29099/stats
```

`/stats` 与 `/api/stats` 无需管理登录，提供汇总数据，不返回设备明细；[字段说明](docs/DEPLOYMENT.md#stats)。还需实际连接客户端，验证媒体与中继链路。

<a id="operations"></a>

## 日常维护

- 持久化数据与日志目录，默认 `/var/lib/crossdesk` 和 `/var/log/crossdesk`。应用日志写入文件，Compose 容器日志已关闭。
- 升级前备份 `.env`、`compose.yaml`、证书与数据库。密码验证成功后会升级旧摘要，旧服务端无法验证升级后的记录，回滚需使用升级前备份。
- 按部署规模核对留存与容量。默认日志保留 185 天、未绑定账号的离线设备 180 天后清理、信令连接上限 8,192；这些是配置默认值，不是吞吐保证。

[日志与升级](docs/OPERATIONS.md) · [认证、恢复、容量、留存与备份](docs/OPERATIONS.md#operations)

<a id="build"></a>

## 从源码构建

使用 Git、C++17 编译器与 Xmake；发布基线为 Ubuntu 22.04、amd64。[构建指南](docs/DEPLOYMENT.md#build) 包含依赖安装、现有回归测试及镜像打包步骤；Dockerfile 用于打包已编译的二进制。

## 反馈与许可

[提交问题](https://github.com/lx32056127/crossdesk-server/issues)时请附上服务端 tag、两端客户端版本、部署方式及脱敏日志。CrossDesk Server 使用 [LGPL-3.0](LICENSE) 许可。
