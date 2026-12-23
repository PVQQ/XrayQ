# 按时间轮换出口 IP

轮换只影响新连接。假设 10:30 切换出口，10:29 开始的下载会继续使用原来的源 IP。10:31 打开网页时，如果浏览器复用了旧连接，网站仍可能看到旧 IP。

`sendThroughPool` 默认关闭。先在独立节点验证，再用于现有出口。

## 每 30 分钟轮换一次 IPv6

运行 `ip -6 addr show scope global`，从网卡上选出可用的地址。下例是 `custom_outbound.json` 数组中的一个对象。用自己的 IPv6 地址替换示例地址，再替换同名出口，保留数组中的其他项。路由可以继续引用 `IPv6v4_out`。

```json
{
  "tag": "IPv6v4_out",
  "protocol": "freedom",
  "sendThroughPool": {
    "ipv6": ["2001:db8::10", "2001:db8::11", "2001:db8::12"],
    "intervalMinutes": 30
  },
  "settings": {
    "finalRules": [{"action": "block", "ip": ["geoip:private"]}]
  },
  "streamSettings": {
    "sockopt": {"domainStrategy": "UseIPv6v4"}
  }
}
```

- 按 Unix 时间划分时段。上例在 UTC 整点和半点切换，三个地址每 90 分钟循环一次。重启后按当前时段选址，可能从列表中间开始。
- 需要轮换 IPv4 时，在同一对象里加 `"ipv4": ["192.0.2.10", "192.0.2.11"]`，换成自己的地址。两个列表分别循环。只填一个地址就固定使用它。
- 只填 `ipv6` 时，IPv4 目标仍用原有选址方式。要让特定域名优先解析 IPv6，记得在 `route.json` 的兜底规则前把它交给 `IPv6v4_out`。客户端已经给出 IPv4 地址时，轮换不会把它变成 IPv6。
- `sendThroughPool` 和 `settings` 同级。每个字段只写一次，不用的字段直接省略，不能写 `null`。`intervalMinutes` 取 1 到 2147483647 之间的整数。
- 同一个出站只能用 `sendThrough` 或 `sendThroughPool` 其中一个。地址要逐个列出。只支持标签唯一、没有前置代理的 freedom 出站。

## 网卡只有私网 IPv4，云平台分配了两个公网 IP

在云主机上运行 `ip -4 addr show scope global`。如果网卡有两个私网 IPv4，云平台将它们分别映射到两个公网 IPv4，地址池应填**网卡上的两个私网地址**。先用自己控制的 HTTPS 回显地址核对映射。将下面的地址和域名换成实际值。

```bash
curl -4 --noproxy '*' --interface 10.0.0.10 https://echo.example.com/ip
curl -4 --noproxy '*' --interface 10.0.0.11 https://echo.example.com/ip
```

如果两次返回相同的公网地址，先检查云平台的出站 NAT 映射。确认两个公网出口不同后，可在 IPv4 直连出站中试用以下地址池。

```json
{
  "ipv4": ["10.0.0.10", "10.0.0.11"],
  "intervalMinutes": 30
}
```

把上面的对象作为 `sendThroughPool` 的值，放在实际使用的 IPv4 直连出口中。两次 curl 只验证了云主机的映射。要验证节点轮换，还得让客户端通过节点，在轮换前后各建一条 HTTPS 连接。

## 每天固定时刻轮换

回到前面的 IPv6 出口，只替换 `sendThroughPool` 的内容，去掉 `intervalMinutes`。

```json
{
  "ipv6": ["2001:db8::10", "2001:db8::11", "2001:db8::12"],
  "dailyAt": ["08:00", "16:00", "23:30"],
  "timeZone": "America/New_York"
}
```

每天按时间顺序前进一位，跨午夜继续用上一时段的地址。时间用 24 小时制。不解析 cron 表达式。

时区有两种写法，只能选一种。都省略时按 UTC 计算。

- `timeZone` 填 IANA 时区名，例如 `America/New_York` 或 `Asia/Shanghai`，区分大小写，要用带斜杠的名字或 `UTC`。自动适配夏令时，全年都按当地时间切换。
- `utcOffset` 填固定时差，例如 `"-05:00"`。它不跟随夏令时，当地进入夏令时后，切换时间会晚一小时。

调钟那天每个时刻仍只切换一次。被跳过的时刻在调钟瞬间切换，重复的时刻只算第一遍，不会换回上一个地址。如果同时跳过了几个时刻，会合并成一次切换，中间的地址不会用到。

已经在用 `utcOffset` 的配置可以不改。要改用 `timeZone`，先升级，再删掉 `utcOffset`。

## 验证与回退

1. 备份出站文件。停用原来会改写配置或重启服务的定时任务，避免两个方案同时运行。
2. 执行 `sudo xrayq check --sources`。`scheduled` 是按时间表选中的地址，`first local` 是从这一项起网卡上能找到的第一个地址，`next` 表示下一项和轮换时间。看到 `missing` 先核对网卡。它只读配置和本机网卡，无法确认公网连通性或 NAT 后的地址。
3. 只改了出口 JSON 时，执行 `sudo xrayq check && sudo xrayq restart`。此后按时间表自动轮换，不再重启服务或改写文件。
4. 用 IPv6 目标验证 IPv6 地址池，用 IPv4 目标验证 IPv4 地址池。在轮换前后各建一条连接，对比目标看到的源 IP。保留一条长连接，确认它仍能传输。新建 UDP 套接字也会选地址，已有套接字保持原绑定。
5. 系统报告源地址不可用时，程序按顺序尝试同一列表里的其他地址。整组都无法绑定时，这次拨号返回错误。目标超时不触发源地址轮换。

如需回退，恢复备份并预检，再在维护窗口重启。确认运行正常后，按需恢复原定时任务。
