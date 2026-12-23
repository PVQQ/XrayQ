# 单父节点、多 SNI 实验

仅用于测试分支。核心沿用 go.mod 中的 Xray-core 26.3.27。

Xboard 父节点用 VLESS REALITY、TCP Vision 或 XHTTP，端口 443，单一 SNI 为 api.push.apple.com，目标为 api.push.apple.com:443，xver 为 0。XrayQ 只填写父节点 ID。将以下字段放到该节点已有的 ControllerConfig 下。

```yaml
RequireREALITY: true
DisableLocalREALITYConfig: true
AdditionalRealityTargets:
  - ServerName: www.royalcaribbean.com
    Dest: www.royalcaribbean.com:443
  - ServerName: www.paypal.com
    Dest: www.paypal.com:443
  - ServerName: gw.api.princess.com
    Dest: gw.api.princess.com:443
```

复制出的订阅条目只修改显示名和客户端 SNI。保持地址、端口、公钥、short ID、用户 UUID、传输参数、倍率和可用用户组一致。XHTTP Host 与路径也要保持一致。确认订阅导出后没有被面板覆盖。子节点不连接后端，无法独立授权、限速或统计。拥有父节点权限的用户可以手动切换到任一已配置 SNI。

删除额外列表并重启即可恢复原行为。启用时，内核向本机回环端口发起目标连接，转发器读取 ClientHello 后按静态表转发原始字节。未知或缺失 SNI 关闭连接。每个父节点含主域名最多 32 项，最多同时处理 512 条目标连接，读取 ClientHello 和拨号各限 8 秒，回落连接最长 5 分钟。目标连接上限不等于代理用户上限。只填受信任目标，不要指回本机入口。第三方站点的可达性、证书与 TLS 策略会变化。

## 本地复现

在仓库根目录运行。Linux 压测使用 /proc 读取服务端峰值 RSS。所有负载只在回环地址运行。

```sh
d=$(mktemp -d)
export XRAYQ_BIN="$d/xrayq" XRAY_BIN="$d/xray"
go build -o "$XRAYQ_BIN" .
go build -o "$XRAY_BIN" github.com/xtls/xray-core/main
go test -v -count=1 -run '^Test(MultiTarget|RealitySamePort)$' ./release/perf
XRAYQ_REQUESTS=600 go test -v -count=1 -run '^TestMultiTarget$' ./release/perf
```

XRAYQ_SINGLE=1 切到单域名基线，XRAYQ_FP 指定客户端指纹。负载模式使用四个客户端、12 并发，每请求上传和下载各 64 KiB。普通模式另测撤权后的新连接。TestLiveFallback 需显式设置 XRAYQ_LIVE_TLS=1，仅检查外部 TLS 握手及证书，核心也会发起目标预连接。测试面板与入口使用本地临时端口。
