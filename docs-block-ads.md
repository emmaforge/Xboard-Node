# 去广告开关 (v1.0.5)

一键开启/关闭广告拦截，按实例控制，双内核都生效。面板不用改，
开关存在节点本地配置里（`kernel.block_ads`），面板下发不会覆盖。

## 用法

交互菜单：第 **16** 项「去广告开关」，会先列出各实例当前是开是关，
选实例、确认后切换，服务自动重启，立即生效。

命令行：

```sh
xbnode block-ads              # 列出各实例的开关状态
xbnode block-ads on           # 单实例：开启
xbnode block-ads off          # 单实例：关闭
xbnode block-ads <实例ID> on  # 指定实例：开启
xbnode block-ads <实例ID> off # 指定实例：关闭
```

## 双内核怎么实现

- **xray**：原生支持 `geosite:category-ads-all`。开关一开，在路由里
  私网拦截规则后面加一条「广告域名 → block」。数据文件用现成的
  `geosite.dat`（Loyalsoldier），开关打开时自动下载。
- **sing-box**：1.12 起删了 geosite 数据库，`geosite:` 字段写进去会
  直接杀死节点（2026-11-27 事故）。所以走新格式 rule-set：下载
  `geosite-category-ads-all.srs`（SagerNet 官方 rule-set 分支），在
  `route` 里声明一个本地 rule-set，规则按名字引用它。

## 安全铁律（2026-11-27 事故的教训）

规则**只有在数据文件真实存在时**才写进配置。下载失败（比如 GitHub
被墙的机器）只记一条警告，节点照常跑，只是不拦广告，绝不能再因为
一个拦截功能把节点搞挂。

另外两个坑是测试抓出来的：

- `rule_set` 必须放在 `route` 下面，顶层会被 sing-box 的 option 解析
  器拒绝（`unknown field "rule_set"`），开关开了也起不来。
- xray 解析配置时就会打开 `geosite.dat` 找这个分类，文件必须在
  `XRAY_LOCATION_ASSET` 指向的目录里——生产上由 `ensureGeoData` 设置。

## 数据文件与离线机器

| 内核 | 文件 | 来源 | 位置（默认） |
| --- | --- | --- | --- |
| sing-box | `geosite-category-ads-all.srs` | SagerNet/sing-geosite 的 rule-set 分支 | `<config_dir>/geosite-category-ads-all.srs` |
| xray | `geosite.dat` | Loyalsoldier/v2ray-rules-dat | `<config_dir>/geosite.dat` |

`<config_dir>` 默认是 `/etc/xboard-node`，多实例是
`/etc/xboard-node/node-<id>`。在线机器开机时自动下载；离线机器
（比如 c-455sa0w3）需要手动把对应文件传到这个目录，再开开关。

## 当前范围

只拦广告（`category-ads-all`，含 doubleclick 等广告域名）。跟踪器、
BT/PT 以后再加。拦截清单由上游分类维护，xbnode 只引用，不自带
域名列表。
