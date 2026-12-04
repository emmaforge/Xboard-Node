# 路由禁止规则 (v1.0.8)

六条按实例控制的路由禁止规则，复刻 V2bX 的同名规则集：BT 协议、
PT Tracker、SMTP 25 端口、杀毒软件更新、竞品 VPN、滥用域名。
与去广告开关（v1.0.5，见 [docs-block-ads.md](docs-block-ads.md)）
一样，开关存在节点本地配置里（`kernel.block_*`），面板下发不会
覆盖；双内核都生效，切换后重启服务立即生效。

## 用法

交互菜单：第 **18** 项「路由禁止规则」，先选实例，再进子菜单按
编号逐条开关（0 返回主菜单）。去广告开关仍在第 **16** 项，不动。

命令行（规则名：`ads`、`bt-proto`、`pt-tracker`、`smtp`、
`antivirus`、`competitor`、`abuse`）：

```sh
xbnode block-rules                          # 列出各实例全部七条规则的开关状态
xbnode block-rules bt-proto on              # 单实例：拦截 BT 协议
xbnode block-rules bt-proto off             # 单实例：放行 BT 协议
xbnode block-rules <实例ID> smtp on         # 指定实例：拦截 25 端口出站
xbnode block-rules <实例ID> abuse off       # 指定实例：放行滥用域名
```

开关存在各实例的 kernel 配置里：

```yaml
kernel:
  block_bt_proto: true
  block_pt_tracker: true
  block_smtp: true
  block_antivirus: true
  block_competitor: true
  block_abuse: true
```

菜单底部像「去广告」那行一样显示六条规则各自的开关状态（单实例
每条规则一行，多实例每行带实例 ID）。

## 六条规则

### BT 协议（`bt-proto` / `block_bt_proto`）

拦截 BitTorrent 协议流量：别人拿你的节点下 BT、做种，一律拦掉。
这是六条里唯一一条**按协议特征**拦的，不是按域名拦的。

- **嗅探说明**：要认出 BT 协议，入站必须开嗅探（sniffing）。嗅探
  只在这一条开关打开时才开，开关一关嗅探就关——不开 BT 拦截的
  实例完全不受影响，不会多做任何流量识别。
- **sing-box**：入站开嗅探，匹配到 BT 协议的连接走 block。
- **xray**：入站开嗅探，协议匹配 `bittorrent` 的走 block。

### PT Tracker（`pt-tracker` / `block_pt_tracker`）

拦截 PT 站、公开 Tracker、IPFS 相关域名：别人拿你的节点刷 PT、
连 Tracker，都拦掉。拦的是域名，不是协议本身。

- **sing-box**：三个本地 `.srs` rule-set 叠加（见下表），哪个文件
  在就用哪个。
- **xray**：原生 `geosite:` 分类 `category-public-tracker`、
  `category-pt`、`category-ipfs`，走现成的 `geosite.dat`。

### SMTP（`smtp` / `block_smtp`）

拦截 25 端口出站（TCP/UDP）：节点不能被拿去发邮件、发垃圾邮件。
不拦 465/587 这些提交端口，正常发信客户端不受影响。

- **sing-box / xray**：都是一条端口规则，不需要任何数据文件。

### 杀毒软件更新（`antivirus` / `block_antivirus`）

拦截杀毒软件更新域名：节点用户更新杀毒软件会走节点流量还占带宽，
这条直接拦掉，让更新走用户自己的直连。

- **sing-box**：本地 `.srs` rule-set（见下表）。
- **xray**：原生 `geosite:category-antivirus`，走现成的 `geosite.dat`。

### 竞品 VPN（`competitor` / `block_competitor`）

拦截其他 VPN / 代理服务域名：别人拿你的节点再套一层别人的 VPN，
这条拦掉。

- **sing-box**：本地 `.srs` rule-set（见下表）。
- **xray**：原生 `geosite:category-vpnservices`，走现成的 `geosite.dat`。

### 滥用域名（`abuse` / `block_abuse`）

拦截迅雷（xunlei.com）、三番（sandai.net）及 V2bX 的滥用正则
（盗版/边缘域名）：这些是最常被拿来滥用节点带宽的下载类域名。

- **sing-box / xray**：内置域名 + 正则，不需要任何数据文件。

## 双内核怎么实现

域名类规则（PT Tracker、杀毒软件更新、竞品 VPN）与去广告同款
做法：sing-box 走本地 `.srs` rule-set，xray 走原生 `geosite.dat`
分类。端口规则（SMTP）与内置域名规则（滥用）两个内核都直接写
路由，不依赖数据文件。协议规则（BT）两个内核都靠入站嗅探识别。

## 数据文件与每周自动更新

需要数据文件的三条规则（PT Tracker、杀毒软件更新、竞品 VPN）
与去广告共用同一套每周自动更新：后台每小时检查一次，已开启
对应规则的实例里数据文件超过 7 天就重新下载；内容真的变了才
重启内核让新规则生效，上游没变就不动，节点不中断。下载失败只
记警告，旧文件继续用。

不需要数据文件、也就不参与自动更新的三条规则：SMTP（端口规则）、
滥用（内置域名 + 正则）、BT 协议（嗅探识别）——它们的开关状态
不会触发任何下载或重启。

| 规则 | 内核 | 文件 | 来源 | 位置（默认） |
| --- | --- | --- | --- | --- |
| PT Tracker | sing-box | `geosite-category-public-tracker.srs` | SagerNet/sing-geosite 的 rule-set 分支 | `<config_dir>/geosite-category-public-tracker.srs` |
| PT Tracker | sing-box | `geosite-category-pt.srs` | SagerNet/sing-geosite 的 rule-set 分支 | `<config_dir>/geosite-category-pt.srs` |
| PT Tracker | sing-box | `geosite-category-ipfs.srs` | SagerNet/sing-geosite 的 rule-set 分支 | `<config_dir>/geosite-category-ipfs.srs` |
| 杀毒软件更新 | sing-box | `geosite-category-antivirus.srs` | SagerNet/sing-geosite 的 rule-set 分支 | `<config_dir>/geosite-category-antivirus.srs` |
| 竞品 VPN | sing-box | `geosite-category-vpnservices.srs` | SagerNet/sing-geosite 的 rule-set 分支 | `<config_dir>/geosite-category-vpnservices.srs` |
| PT Tracker / 杀毒软件更新 / 竞品 VPN | xray | `geosite.dat` | Loyalsoldier/v2ray-rules-dat | `<config_dir>/geosite.dat` |

`<config_dir>` 默认是 `/etc/xboard-node`，多实例是
`/etc/xboard-node/node-<id>`。在线机器开机时自动下载；离线机器
需要手动把对应文件传到这个目录，再开开关。

## 安全铁律（与去广告相同）

规则**只有在数据文件真实存在时**才写进配置。下载失败（比如 GitHub
被墙的机器）只记一条警告，节点照常跑，只是不拦对应流量，绝不能
再因为一个拦截功能把节点搞挂。`rule_set` 必须放在 `route` 下面，
顶层会被 sing-box 的 option 解析器拒绝。
