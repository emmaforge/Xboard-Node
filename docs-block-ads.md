# 去广告开关 (v1.0.5+)

一键开启/关闭广告拦截，按实例控制，双内核都生效。面板不用改，
开关存在节点本地配置里（`kernel.block_ads`），面板下发不会覆盖。
## 用法

交互菜单：第 **16** 项「去广告开关」，会先列出各实例当前是开是关，
选实例、确认后切换，服务自动重启，立即生效。菜单底部还会像
「是否开机自启」那样显示各实例的去广告状态（单实例一行，多实例
每行带实例 ID）。

命令行：

```sh
xbnode block-ads              # 列出各实例的开关状态
xbnode block-ads on           # 单实例：开启
xbnode block-ads off          # 单实例：关闭
xbnode block-ads <实例ID> on  # 指定实例：开启
xbnode block-ads <实例ID> off # 指定实例：关闭
```

## 每周自动更新 (v1.0.6)

广告规则数据每周自动更新一次：后台每小时检查一次，已开启去广告
的实例里数据文件超过 7 天就重新下载（sing-box 三个文件各算各
的，哪个过期更哪个）；内容真的变了才重启内核让新规则生效，上游
没变就不动，节点不中断。三个文件来自两个上游，一个更新失败不影
响另外两个，已有变化的照样触发重启。内核每次启动时也会顺带
刷新过期的文件；下载失败只记警告，旧文件继续用，节点绝不因此挂掉。

手动强制更新（不用等每周）：

```sh
xbnode update-ads             # 全部已开启去广告的实例
xbnode update-ads <实例ID>    # 只更新指定实例
```

交互菜单：第 **17** 项「更新广告规则」。

注意：自动更新只保证拿到上游最新版。裸域名 tanx.com、alimama.com
在 SagerNet 和两个社区名单里都没有（只有它们的子域名和 CDN
域名在名单里），pangle.cn 只有 SagerNet 那份里有——这就是三份
名单要叠加用的原因。真实广告请求走子域名，裸域名本身打得开
不等于广告没拦住。

## 双内核怎么实现

- **xray**：原生支持 `geosite:category-ads-all`。开关一开，在路由里
  私网拦截规则后面加一条「广告域名 → block」。数据文件用现成的
  `geosite.dat`（Loyalsoldier），开关打开时自动下载，里面是 20 万
  条全量分类，xray 这边不用动。
- **sing-box**：1.12 起删了 geosite 数据库，`geosite:` 字段写进去会
  直接杀死节点（2026-11-27 事故）。所以走新格式 rule-set，在
  `route` 里声明本地 rule-set，规则按名字引用它。**v1.0.7 起三个
  名单叠加着用**，缺哪个文件就跳过哪个，剩下的继续拦：
  - SagerNet 官方 `geosite-category-ads-all.srs`（909 条）：唯一带
    pangle.cn 的，不可替代；
  - HaGeZi `hagezi-normal.srs`（约 18 万条）：国外广告最全；
  - AdRules `chn-adrules.srs`（约 21 万条）：国内广告最全。
  后两个是 razaxq/dns-blocklists-sing-box 每天自动更新的转制
  `.srs`，固定地址，节点每周自动更新直接去下载，不用自己编译
  托管。实测（2026-11-27，用节点同款内核代码验过）：三个文件
  都能正常读、正常匹配；但裸域名 tanx.com、alimama.com、
  pangle.cn 在后两个里没有，只有子域名（cdn.tanx.com、
  atanx.alicdn.com、cb.alimama.cn）在名单里——真实广告走的就
  是子域名，直接在浏览器打开裸域名测会高估漏拦。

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
| sing-box | `hagezi-normal.srs` | razaxq/dns-blocklists-sing-box 的 rule-set 分支 | `<config_dir>/hagezi-normal.srs` |
| sing-box | `chn-adrules.srs` | razaxq/dns-blocklists-sing-box 的 rule-set 分支 | `<config_dir>/chn-adrules.srs` |
| xray | `geosite.dat` | Loyalsoldier/v2ray-rules-dat | `<config_dir>/geosite.dat` |

`<config_dir>` 默认是 `/etc/xboard-node`，多实例是
`/etc/xboard-node/node-<id>`。在线机器开机时自动下载；离线机器
（比如 c-455sa0w3）需要手动把对应文件传到这个目录，再开开关。

## 当前范围

只拦广告（`category-ads-all`，含 doubleclick 等广告域名）。跟踪器、
BT/PT 以后再加。拦截清单由上游分类维护，xbnode 只引用，不自带
域名列表。

其他六条路由禁止规则（BT 协议、PT Tracker、SMTP、杀毒软件更新、
竞品 VPN、滥用域名）见 [docs-block-rules.md](docs-block-rules.md)。
