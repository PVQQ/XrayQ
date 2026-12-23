# XrayQ

[中文](README.md) · [English](README-en.md) · [فارسی](README_Fa.md) · [Tiếng Việt](README-vi.md)

A Xray backend framework that can easily support many panels.

A back -end framework based on XRAY supports V2ay, Trojan, Shadowsocks protocols, which are easy to expand and support multi -panel docker.


If you like this project, you can click STAR+WATCH in the upper right corner to continue to pay attention to the progress of this project.

## Guide for use

Tutorial：[Detailed tutorial](docs/README.md)


## Disclaimer

This project is just my personal learning and development and maintenance. I do not guarantee any availability and is not responsible for any consequences caused by the use of this software.

## Features

* Permanent open source and free.
* Support V2Ray, Trojan, Shadowsocks multiple protocols.
* Support new features such as Vless and XTLS.
* Support single instance docking multi -panel and multi -node, no need to start repeatedly.
* Support restriction online IP
* Support node port level and user level speed limit.
* The configuration is simple and clear.
* Modify the automatic restart instance.
* Easy to compile and upgrade, you can quickly update the core version and support the new features of XRAY-CORE.

## Function

| Function        | v2ray | trojan | shadowsocks |
|-----------|-------|--------|-------------|
| Get node information    | √     | √      | √           |
| Get user information    | √     | √      | √           |
| User traffic statistics    | √     | √      | √           |
| Server information report   | √     | √      | √           |
| Automatically apply for a TLS certificate | √     | √      | √           |
| Automatic renewal TLS certificate | √     | √      | √           |
| Number of online people    | √     | √      | √           |
| Online user restrictions    | √     | √      | √           |
| Audit rules      | √     | √      | √           |
| Node port speed limit    | √     | √      | √           |
| According to user speed limit    | √     | √      | √           |
| Custom DNS    | √     | √      | √           |

## Support for panels

| Panel                                                     | v2ray | trojan | shadowsocks             |
|--------------------------------------------------------|-------|--------|-------------------------|
| sspanel-uim                                            | √     | √      | √ (Single-ended multi-user and V2Ray-Plugin) |
| v2board                                                | √     | √      | √                       |
| [PMPanel](https://github.com/ByteInternetHK/PMPanel)   | √     | √      | √                       |
| [ProxyPanel](https://github.com/ProxyPanel/ProxyPanel) | √     | √      | √                       |
| [WHMCS (V2RaySocks)](https://v2raysocks.doxtex.com/)   | √     | √      | √                       |
| [BunPanel](https://github.com/pennyMorant/bunpanel-release)   | √     | √      | √                       |

## Software Installation

### Install from a trusted public release

```
curl -fsSL --proto "=https" --proto-redir "=https" https://raw.githubusercontent.com/PVQQ/XrayQ-scripts/main/install.sh -o install.sh && sudo bash install.sh
```


### Manual installation

[Manual installation tutorial](docs/README.md#手动安装)

## Configuration file and detailed use tutorial

[Detailed tutorial](docs/README.md)

## Thanks

* [Project X](https://github.com/XTLS/)
* [V2Fly](https://github.com/v2fly)
* [VNet-V2ray](https://github.com/ProxyPanel/VNet-V2ray)
* [Air-Universe](https://github.com/crossfw/Air-Universe)

## Licence

[Mozilla Public License Version 2.0](LICENSE)
