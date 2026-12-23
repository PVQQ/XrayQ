# XrayQ 节点手册

在线阅读：<https://pvqq.github.io/XrayQ/>

`main` 上的手册、配置模板或订阅插件有改动时，GitHub Actions 会自动检查并发布。首次使用要先打开仓库的 Settings → Pages，在 Source 里选 GitHub Actions。Fork 不会自动发布。

## 在本机阅读

在仓库根目录用 Python 3.9 或更新版本运行下面的命令。需要 PyYAML 6.0.3。生成的手册可以直接打开，不需要启动服务。

```bash
python3 -B docs/build.py public
python3 -B docs/check_site.py public
```

打开 `public/index.html` 查看目录。`public/pilot.html` 介绍独立测试服务，`public/generator.html` 可以生成测试配置。`public/RealityPilot.zip` 是可选订阅插件，校验值保存在同名的 `.sha256` 文件里。

本地生成的手册默认使用项目的公开下载地址。GitHub Pages 工作流从 `GITHUB_REPOSITORY_OWNER` 取得当前仓库的所有者，在生成手册时填好下载链接和安装命令。两个仓库应使用同一个所有者，分别命名为 `XrayQ` 和 `XrayQ-scripts`。

## 手动安装

在 XrayQ 的 Releases 页面选择与 CPU 架构相符的 ZIP 和对应的 `.sha256`。在同一目录校验并解压。下面以 Linux x86_64 为例。

```bash
sha256sum -c XrayQ-linux-64.zip.sha256 &&
unzip XrayQ-linux-64.zip -d node
```

编辑 `node/config.yml`，将配置中指向 `/etc/XrayQ/` 的文件路径改为解压目录中的实际绝对路径。进入 `node`，运行 `./xrayq check -c config.yml` 检查配置，确认无误后运行 `./xrayq -c config.yml`。手动解压不会安装 systemd 服务和管理命令。需要开机自启时请使用[安装脚本](../README.md#全新安装)。

## 面板连接

在[配置模板](../release/config/config.yml.example)中填写面板地址、通信密钥、节点编号和节点类型。先在面板核对节点协议和服务端口，再启动服务。`public/panel.html` 说明了接口选择与常见错误。

## 容器部署

使用配套仓库 XrayQ-scripts 的 `docker-compose.yml`。默认使用 `ghcr.io/pvqq/xrayq:latest`，可在同目录的 `.env` 里通过 `XRAYQ_IMAGE` 指定镜像。生产环境可用镜像摘要固定版本。保留配置目录和状态卷。详见 `public/start.html`。

## 证书和回落

普通 TLS 的证书路径和获取方式在 `CertConfig` 中设置。REALITY 的目标地址、SNI 和回落限速见 `public/tls.html`。使用面板下发的 REALITY 设置时，先核对节点协议，再检查本机是否覆盖了面板配置。

## 协议和分流

`public/protocol.html` 介绍传输方式。`public/sniff.html` 说明如何获取目标域名。路由按[规则文件](../release/config/route.json)从上到下匹配，出站配置可参考[多地址轮换示例](source-pool.md)。

## 更新 Protobuf 定义

修改 `app/mydispatcher/config.proto` 后，在仓库根目录用已安装的 `protoc` 和本项目锁定的 Go 插件重新生成描述符。以下命令将生成器留在临时目录，测试会核对描述符与实际包路径。

```bash
tools=$(mktemp -d)
go build -mod=readonly -o "$tools/protoc-gen-go" google.golang.org/protobuf/cmd/protoc-gen-go &&
protoc -I. --plugin=protoc-gen-go="$tools/protoc-gen-go" --go_out=. --go_opt=paths=source_relative app/mydispatcher/config.proto &&
go test -mod=readonly ./app/mydispatcher
```
