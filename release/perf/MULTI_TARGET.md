# Multi-SNI 预发布通道

基于 XrayQ 1.1.0 和 Xray-core 26.3.27。此版本验证了 VLESS + TCP Vision + REALITY。

只在 config.yml 配置 Xboard 父节点。示例父节点 113 使用 api.push.apple.com，目标 api.push.apple.com:443，xver 为 0。将下列内容保存到同目录的 multi-sni.yml。

```yaml
113:
  - www.royalcaribbean.com
  - www.paypal.com
  - gw.api.princess.com
```

每个额外域名回落到自身 443 端口。只填信任的外部目标，不要指回本机入口。额外域名忽略大小写去重，不要重复面板域名。每个父节点最多 31 个额外域名。跨面板 ID 冲突会拒绝加载。使用面板密钥，不能同时配置本地 REALITY 覆盖或同节点的 AdditionalRealityTargets。早期测试版请先移除 config.yml 里的额外列表。

配置文件可省略。未列出的节点沿用原行为。保存时会触发配置重载，可能断开连接。建议先用临时文件编辑再原子替换。运行 xrayq check 并查看日志。离线检查不连接面板，最终的 REALITY 参数以启动时面板返回为准。

子节点仅用于订阅展示，保持地址、端口、公钥、short ID、UUID、传输、倍率和用户组一致。父节点用户可使用任一已配置域名，不能按子节点独立授权或计费。切回 main 后保留该文件，额外域名停止服务。请同步调整对外订阅。

未匹配 SNI 会关闭连接。每父节点最多 512 条同时进行的目标连接，读取 ClientHello 和拨号各限 8 秒，回落连接最长 5 分钟。第三方站点的可用性和证书可能变化。

## 复测

Linux 下指定 XRAYQ_BIN 和 XRAY_BIN 的绝对路径，运行
`go test -count=1 -run '^TestMultiTarget$/^tcp$' ./release/perf`。
回环测试使用四个独立的临时端口和内嵌目标。设置 XRAYQ_REQUESTS=4800 执行 12 并发、双向各 64 KiB 的本地测试。
TestLiveFallback 需要显式设置 XRAYQ_LIVE_TLS=1，使用独立配置文件验证四个目标的 TLS 证书。
