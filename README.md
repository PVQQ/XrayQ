# XrayQ

[节点手册](https://pvqq.github.io/XrayQ/) · [安装脚本](https://github.com/PVQQ/XrayQ-scripts) · [版本下载](https://github.com/PVQQ/XrayQ/releases/latest) · [全新安装](#全新安装) · [迁移](#从-xrayr-迁移) · [构建与发布](#构建与发布)

XrayQ 是基于 [XrayR](https://github.com/XrayR-project/XrayR) 的 Xboard 节点后端。每台 VPS 直接向面板取配置和用户列表，回传流量和在线 IP。只用 Xboard 的「节点管理」就能部署，无需绑定「服务器管理」或安装 Xboard-Node。

| [节点手册](https://pvqq.github.io/XrayQ/) | [配置生成器](https://pvqq.github.io/XrayQ/generator.html) |
| --- | --- |
| [![节点手册首页，左侧是章节目录，右侧是安装和迁移入口](docs/images/guide.png)](https://pvqq.github.io/XrayQ/) | [![配置生成器，填写面板地址、节点 ID 和端口](docs/images/generator.png)](https://pvqq.github.io/XrayQ/generator.html) |

## 全新安装

要沿用 XrayR 配置，请直接看[从 XrayR 迁移](#从-xrayr-迁移)。先做全新安装会占用导入所需的目录。

在使用 systemd 的 Linux 服务器上运行。支持 x86_64、ARM64 和 s390x。

```bash
curl -fsSL --proto "=https" --proto-redir "=https" https://raw.githubusercontent.com/PVQQ/XrayQ-scripts/main/install.sh -o install.sh && sudo bash install.sh
```

脚本下载最新正式版，校验 SHA-256 后安装并设置开机自启。首次启动前，编辑 `/etc/XrayQ/config.yml`，按[配置模板](release/config/config.yml.example)填写 `Nodes` 中的 `ApiHost`（面板 HTTPS 根地址）、`ApiKey`（服务器通信密钥）、`NodeID` 和 `NodeType`。协议可选 `Vless`、`Vmess`、`Trojan` 或 `Shadowsocks`。

```bash
sudo xrayq check && sudo xrayq start
sudo xrayq status
```

用测试账号连上节点，打开网页，等一个上报周期后在面板核对流量和在线 IP。`check` 只读本地配置、引用的文件和证书，无法验证令牌、面板下发的参数或端口占用。

[连接 Xboard](docs/README.md#面板连接) · [Docker Compose](docs/README.md#容器部署) · [配置参数](docs/fields.tsv)

## 为什么从 XrayR 分出来维护

同一个 REALITY 节点，有人的 Shadowrocket 还在用 Safari 16 指纹，有人已经换成了 Safari 26。升级服务器时，我们希望两种客户端都能用原订阅连上，用户不用重新导入节点。

XrayQ 保留了 XrayR 的配置结构。我们单独维护这条分支，主要是为了跟进 Xboard 的接口变化，持续测试 **VLESS + REALITY + Vision** 在新旧客户端上的兼容性，也让节点在面板短暂断联时能继续工作。

### 和原先的 XrayR 部署有什么不同

从 XrayR 迁过来，最大的变化是可以直接用 Xboard V2 管理节点。换程序和换接口可以分两步做。

| 场景 | XrayQ 的处理方式 |
| --- | --- |
| 接入面板 | 新装默认走 Xboard V2。导入旧配置时保留原来的接口和节点编号。 |
| 客户端升级 | 同一 REALITY 入口可接受 X25519 和 X25519MLKEM768。我们用 [Shadowrocket 真机](integrations/xboard/vision/README.md)核对了订阅指纹和实际握手。 |
| 面板暂时连不上 | 符合条件的 Vision 节点可用[上次同步的用户列表](docs/vision-offline.md)继续接入，最长 12 小时。[未报流量](docs/traffic-journal.md)保存在本机，恢复后补报。 |
| VPS 有多个出口 IP | [按时间轮换源地址](docs/source-pool.md)可按间隔，也可按当地时间，自动适配夏令时。只影响新连接。正在下载的文件仍走原来的 IP。 |

## 从 XrayR 迁移

一条命令完成迁移。下面假设旧配置在 `/etc/XrayR/`，旧服务叫 `XrayR.service`。

```bash
curl -fsSL --proto "=https" --proto-redir "=https" https://raw.githubusercontent.com/PVQQ/XrayQ-scripts/main/install.sh -o install.sh && sudo bash install.sh --import-config /etc/XrayR
```

脚本把旧配置复制到 `/etc/XrayQ/`，调整路径，写入 XrayQ 新增的设定并检查。检查通过后停止 XrayR、启动 XrayQ，等所有节点就绪，再交换两者的开机自启，注释 root crontab 里提到 XrayR 的行。现有连接会断开一次。任何一步失败都会恢复 XrayR。它不改动 `PanelType`、`NodeID` 和旧目录。

迁移时会让你选择域名嗅探方式，直接回车保持节点原来的效果。只想先导入看看，把 `--import-config` 换成 `--import-only`，之后运行 `sudo xrayq migrate` 切换。完成后用客户端和面板核对流量。

**切到 V2 前，逐个核对协议和端口。** V1 的 `NewV2board` 和 `V2board` 会把节点类型一起发给面板。改成 `PanelType: Xboard` 后，V2 用服务器通信密钥和节点编号查找节点。旧面板里两个协议可能共用一个编号，照搬后可能拿到另一条节点的配置。

证书、本地 REALITY 设置的注意事项和回退命令见配套仓库 `XrayQ-scripts` 的 README · [另开端口测试](integrations/xboard/README.md)

## 更新 XrayQ

先备份程序和配置。运行下面的命令下载最新正式版并校验安装包。正在运行的节点会重启，已有连接会断开。脚本保留现有配置。

```bash
sudo xrayq update
sudo xrayq version
```

使用证书固定的节点请留意 [GO-2026-6651](https://pkg.go.dev/vuln/GO-2026-6651)。XrayQ 拒绝非空的 `pinnedPeerCertSha256`，包括自定义 JSON 和 XHTTP 的 `extra`。依赖该字段的节点请使用已修复的内核，保留证书校验。

## 节点默认设置

- **[REALITY 回落限速](docs/README.md#证书和回落)** 只影响未通过认证的回落连接。全新安装和从 XrayR 导入时，缺少限速的节点每条回落连接上传、下载各限 100 Kbps。导入时保留已有设置。手写配置省略此项或填 `0` 均不限速。
- **离线授权**适用于 Linux 上的 Xboard V2 Vision 节点，从最后一次成功同步开始计时，最长 12 小时。失联期间节点收不到新的封禁和额度变化。设置 `XRAYQ_OFFLINE_TTL=0` 可关闭。
- **流量持久化**在 Linux 上为启用流量上报的 Xboard V2 节点保存待报流量，把已发出但没收到确认的批次再发一次。若面板已入账而回包丢失，可能重复扣量。`XRAYQ_TRAFFIC_MODE=manual` 改为人工核对，`off` 关闭持久化。

root 服务默认将状态写入 `/var/lib/xrayq/`。容器请挂载持久卷，升级前确认服务账号能写入。

## 定时更新 GeoIP 和 GeoSite

用安装脚本部署 Linux 主服务后，systemd 默认每周日 09:55 UTC（北京时间 17:55）检查 [MetaCubeX](https://github.com/MetaCubeX/meta-rules-dat/releases/latest) 的规则库。可以省略整个 [`GeoUpdate`](release/config/config.yml.example) 段。从 XrayR 迁移时，切换成功后自动设置更新计划。

在 `/etc/XrayQ/config.yml` 顶层修改 `GeoUpdate`，保存后定时器自动同步。用 `sudo xrayq geo_schedule status` 查看下次执行时间。省略 `TimeZone` 使用 UTC，纽约时间填 `America/New_York`，北京时间填 `Asia/Shanghai`。

要长期关闭自动更新，把已有的 `Enabled` 改成 `false`。没有这一段时添加下面两行。升级会保留这个选择，重新开启时改回 `true`。

```yaml
GeoUpdate:
  Enabled: false
```

`sudo xrayq update_geo` 立即检查更新。新库通过校验后，新连接按新规则分流，已建立的连接保留原出口。失败时保留原规则，不会自动重启服务。用 `sudo xrayq update_geo rollback` 恢复上一对文件。迁移后记得查旧的 crontab，禁用 XrayR 自启仍挡不住定时任务执行 `XrayR restart`。

## 改配置和排错

用安装脚本部署后，运行 `sudo xrayq` 打开管理菜单。

<img src="docs/images/menu.png" width="420" alt="XrayQ 管理菜单，包含安装、更新、启停、日志、规则库和版本通道等选项">

| 要做的事 | 从哪里查 |
| --- | --- |
| 修改运行中的节点 | [主配置](release/config/config.yml.example)保存后会自动检查。只改 `GeoUpdate` 字段时保留现有连接。其他改动通过检查后会重建节点，现有连接会断开。检查失败时继续用原配置。启动失败会尝试用内存中的旧配置和 JSON 重建节点。证书、令牌文件、规则库和面板仍需可用。回退不会修改磁盘，重启前请修好配置。 |
| 只改了 JSON 或令牌文件 | 运行 `sudo xrayq check && sudo xrayq restart`。单独替换这些文件不会触发重载。 |
| 查看日志或证书有效期 | `sudo xrayq log` 跟踪服务日志。`sudo xrayq check certs --within 336h` 提前 14 天检查[文件证书](docs/README.md#证书和回落)。 |
| 调整 REALITY 或 XHTTP | [协议和传输](docs/README.md#协议和分流) · [客户端指纹](integrations/xboard/vision/README.md) · [可选订阅插件](integrations/xboard/README.md) |
| 按域名或 IP 分流 | [嗅探](docs/README.md#协议和分流) · [路由顺序](release/config/route.json) · [出口地址](docs/source-pool.md) · [规则库更新与回退](#定时更新-geoip-和-geosite) |

## 域名嗅探

未配置 Sniffing 时，默认识别 HTTP、TLS 和 QUIC，只用识别到的域名选路，保留原始目的地址。已有 Sniffing 段沿用原设置，DisableSniffing 为 true 时仍关闭。要切换已有节点，在 ControllerConfig 下设置以下三项，或在新版 `xrayq fill_config` 中选择仅路由模式。配置重载会断开现有连接。

```yaml
Sniffing:
  DestOverride: [http, tls, quic]
  RouteOnly: true
  MetadataOnly: false
```

## 构建与发布

在 Linux 上安装 Go、gzip、jq、sha256sum 和 zip。Go 和 Xray-core 的版本见 [go.mod](go.mod)。

```bash
go test -trimpath -run '^TestXboard' ./...
GOARCH=amd64 bash release/package.sh
GOARCH=arm64 bash release/package.sh
```

ZIP 和容器镜像用 [geodata.sh](release/geodata.sh) 解压仓库中的 [MetaCubeX 规则快照](https://github.com/MetaCubeX/meta-rules-dat)并校验 SHA-256。快照摘要见 [SHA256SUMS](release/geodata/SHA256SUMS)。手工构建可运行 `sh release/geodata.sh /path/to/empty-directory`。更新快照时用 `gzip -n -9` 压缩两个文件，同时更新来源提交号和原文件摘要。

发布新版本前修改 `cmd/version.go`。在 GitHub Actions 的 **Build and Release** 中选择 `main` 并勾选 `publish`，或推送 `vX.Y.Z` 标签。普通提交只构建，发布前工作流会校验所有 ZIP。**Publish Docker image** 负责发布 当前仓库对应的 GHCR 镜像。

## 来源与许可

本项目沿用 [Mozilla Public License 2.0](LICENSE)。感谢 XrayR-project、wyx2685、cmz0228 和 [Xray-core](https://github.com/XTLS/Xray-core) 的贡献者。
