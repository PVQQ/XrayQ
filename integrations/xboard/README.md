# 用 RealityPilot 给指定账号添加测试节点

在仓库根目录运行 `python3 docs/build.py public`，再打开 `public/pilot.html` 查看安装与撤回步骤。插件和校验文件位于同目录的 `RealityPilot.zip` 和 `RealityPilot.zip.sha256`。详见[节点手册](../../docs/README.md)。

只升级后端、沿用原订阅时，无需安装插件。要让指定账号在 Shadowrocket 里预览新节点，或把新节点追加到订阅末尾，可以用 RealityPilot。

插件通过 Xboard 的 `client.subscribe.servers` 钩子处理订阅，不访问外部服务，不创建用户，也不修改已有节点。它只处理面板已授权的 VLESS + REALITY 节点。

## 准备测试账号

先确认旧节点没有使用 `xrayq-pilot` 标签。插件启用后，所有带这个标签的节点都会从普通订阅中过滤掉。给新节点分配独立的测试权限组，在测试面板启用插件，先用普通账号刷新订阅，核对原有条目。

| 设置 | 内容 |
| --- | --- |
| `node_ids` | 填写带 `xrayq-pilot` 标签的新节点 ID，多个编号用英文逗号分隔。 |
| `preview_user_ids` | 允许预览的用户 UID。复制测试账号的订阅链接，保留凭据并设置 `flag=shadowrocket&xr_trial=1`，只返回测试节点。 |
| `append_user_ids` | 只有这些 UID 的 Shadowrocket 订阅会在末尾追加测试条目。使用筛选条件时不追加。 |
| `fingerprint` | 只改新条目，默认 `chrome`。可指定 `chrome`、`firefox`、`safari`、`ios`、`edge`。`auto` 省略 `fp`。`panel` 跟随面板，关闭 uTLS 时省略 `fp`，选 Random 时由 Xboard 抽取具体指纹，刷新订阅时可能变化。 |

在 `panel` 模式下，试点节点缺少整段 `utls` 时省略 `fp`。如果 `enabled` 为 `true` 且没有 `fingerprint` 字段，则沿用 Xboard 的默认值 `chrome`。显式填入空字符串、`null` 或不支持的指纹时，只跳过该试点节点。所有试点节点都无效时，预览返回 422，普通订阅保留原内容。

## 验证和撤回

插件支持 TCP、XHTTP 和可选的客户端加密参数。客户端可能忽略部分字段。按[真机测试步骤](vision/README.md)核对导入、握手和传输，刷新订阅后再检查面板上报。同一账号下的设备共用名单。

隐藏订阅条目不能阻止已导入的设备连接。标签失效或插件卸载后，Xboard 原生订阅也可能直接返回节点。请保留独立测试权限组。撤回时先清空预览和追加名单，隐藏新节点并撤销访问权限，再停用插件和测试服务。

## 维护和测试

测试基于 [cedar2025/Xboard d826a3b](https://github.com/cedar2025/Xboard/tree/d826a3b32f73bde24acce2a3ab033c6538ce121d)。将该版本的 Xboard 源码放到 `upstream`，在 XrayQ 仓库根目录运行测试。测试使用其真实控制器、钩子和 Shadowrocket 模板，框架与数据库使用内存样例。升级 Xboard 或同时启用其他订阅插件时需在测试面板复查。

```sh
php -d error_reporting=8191 integrations/xboard/test.php upstream
python3 -m pip install PyYAML==6.0.3
python3 -B docs/build.py public
node docs/test.js public
python3 -B docs/check_site.py public
```

安装包仅含 `RealityPilot/` 下的三个运行文件。`test.php` 不部署到 Xboard。
