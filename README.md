# EdgeForge

iOS App「EdgeForge」+ CF 多地区优选 + DMIT / RackNerd 机房测速 + 中转 / 自建反代。
站点：https://edge.weibreeze.com （顶部三入口：App 下载 / CF 优选 / 机房测速
DMIT + RackNerd，中转部署为独立区；日间 / 夜间 / 跟随系统三模式）。
填参数复制命令，本地电脑或自己服务器上运行。

## 一、iOS App（EdgeForge）

原生 iOS App，主屏幕显示名就是「EdgeForge」，当前版本 0.1.4，最低 iOS 26，
源码在 `ios/`。把测速和部署都搬进手机，不用再开电脑 / a-Shell：

- **CF 多地区优选**：填隧道域名一键测（逻辑与参数同 `cf-best.py` 手机版，
  trace 样本加大、落点命中更稳），结果按地区分组、一行一个 IP:端口，
  点行复制，报告自动存历史可分享。
- **机房测速 DMIT + RackNerd 双分组**（可折叠展开）：DMIT 东京 TYO Pro /
  香港 HKG Pro / 洛杉矶 LAX Pro 为 CN2 GIA 优化口径、LAX EB 为联通
  AS9929 + 移动 CMIN2（电信跨网）；RackNerd 洛杉矶 DC-03（主推）/ DC-02、
  圣何塞、西雅图四机房普通 BGP、非大陆优化，含下载测速。iOS 没有 ping，
  App 内用 TCP 连接测时近似（界面与报告都注明，不是 ping 延迟 / 丢包）；
  LAX EB 在 App 里 TCP 测不通时会标注可能只回 ping、测不通不等于机房不通。
  脚本版则是 ping 优先、ping 无结果才降级 TCP。
- **中转 / 自建反代一键部署**：填入口机 SSH（密码或私钥，凭据只存手机
  Keychain），App 内直接部署、查看状态、卸载；也可以只复制命令自己跑。
- **三模式外观**：日间 / 夜间 / 跟随系统，与站点一致。

测速前同样要关代理 / VPN。下载：[EdgeForge v0.1.4 Release](https://github.com/XWF8188/EdgeForge/releases/tag/edgeforge-v0.1.4)
（未签名 IPA，需自行签名安装）；
构建走 GitHub Actions 手动触发（workflow_dispatch），不在 push 时自动构建。

## 二、CF 多地区优选

扫 Cloudflare 官方 IP 段，按地区（日本 / 韩国 / 香港 / 台湾 / 新加坡 / 荷兰 / 德国 / 美国）
分组测延迟和下载速度，一行一个 IP:端口、按延迟排名。六个 HTTPS 端口
（443 / 2053 / 2083 / 2087 / 2096 / 8443）默认全测。

用法：节点地址换成优选 IP、端口换成测出的端口，SNI / Host 保持隧道域名。

注意：优选 IP 必须是 CF 官方 IP，DMIT / RackNerd 的 IP 不能当优选 IP。
测速脚本 `cf-best.py` 当前版本 0.1.4（`--version` 查看，报告头也带版本号）。

手机也能测：生成器有网页一键（近似、分不了地区）和 a-Shell mini 脚本版（完整）。

## 三、机房测速（DMIT + RackNerd）

想买哪家先测哪组，脚本 ping 优先、ping 无结果才降级 TCP 连接测时：

- **DMIT**（`cf-best.py --dmit`）：东京 TYO Pro（回程 CN2 GIA 优化）、
  香港 HKG Pro（电信 CN2 GIA / 联通优化 / 移动 CMI）、洛杉矶 LAX Pro
  （三网回程强制 CN2 GIA）、洛杉矶 LAX EB（联通 AS9929 + 移动 CMIN2，
  电信跨网），来源 lg.dmit.sh、核实日期 2026-12-24。LAX EB 若降级 TCP
  仍测不通，报告会标注该目标可能不支持 TCP 探测（如只回 ping），
  测不通不等于机房不通。
- **RackNerd**（`cf-best.py --racknerd`）：洛杉矶 DC-03（主推）/ DC-02、
  圣何塞、西雅图四机房的延迟、丢包与下载速度。普通 BGP、非大陆优化，
  延迟 160–190ms 量级仅参考；测的是各机房 Looking Glass 服务器，
  近似机房网络，不是 VPS 实例。洛杉矶 DC-02 官方 Looking Glass 页核实日
  http/https 均空回复、下载测速可能失败，测不通不代表机房不好。

## 四、中转 / 自建反代

任意 VPS 都能当入口机，两种模式可共存：

- **中转**：入口机 → 现有节点，TCP / UDP / 双开。
- **自建反代**：入口机 → Cloudflare（目标填优选 IP）→ 隧道。

支持 Debian / Ubuntu / Alpine、amd64 / arm64。`edgeIP-forge` 查看部署，
`edgeIP-forge uninstall` 卸载（只删本项目）。NAT 机监听端口用商家映射端口。

## 快速开始

关代理，本地电脑运行（默认全地区、六端口、电信，只填域名）：

```sh
curl -fsSL https://edge.weibreeze.com/cf-best.py -o cf-best.py && python3 cf-best.py --domain 'tunnel.example.com'
```

Windows 用 PowerShell（不要用 cmd）：

```powershell
curl.exe -fsSL https://edge.weibreeze.com/cf-best.py -o cf-best.py; py cf-best.py --domain 'tunnel.example.com'
```

没装 Python 先到 python.org 装，勾上 Add python.exe to PATH。
不是电信加 `--isp 联通`（或移动 / 其它）；只测 443 加 `--ports 443`。
测机房把 `--domain ...` 换成 `--dmit` 或 `--racknerd`。
下载失败换生成器页面的备选命令重试。
报告存到当前目录自动创建的 `cf-best-reports/` 文件夹。

中转 / 反代在入口机上跑（或用生成器生成的命令）：

```sh
EF_MODE=reverse EF_LISTEN=443 EF_TARGET=104.16.0.1 EF_TARGET_PORT=443 sh relay.sh
EF_MODE=relay EF_LISTEN=20000 EF_TARGET=203.0.113.10 EF_TARGET_PORT=443 EF_PROTOCOL=both sh relay.sh
```

`EF_LISTEN` 监听端口，`EF_TARGET` / `EF_TARGET_PORT` 目标地址和端口，
`EF_PROTOCOL` 中转用 tcp / udp / both。防火墙放行监听端口。
可选 `EF_LISTEN_ADDR` 监听地址，默认 `0.0.0.0`（仅 IPv4）；填 `[::]` 尝试
双栈，未经真机验证，App 表单不提供此项、仅命令可用。relay.sh 0.2.0 起：
realm v2.6.2 双架构 sha256 校验、参数白名单、下载超时、启动验监听、
失败自动回滚；服务仍以 root 运行、无沙箱。目标填域名由 realm 内置解析器
解析并缓存，IP 变化按缓存 TTL 跟随（间隔未真机验证），要确定性填 IP。

详细步骤见 [docs/tutorial.md](docs/tutorial.md)。

## 下载镜像

主地址 https://edge.weibreeze.com/cf-best.py（relay.sh 同理），备选：

- https://cdn.jsdelivr.net/gh/XWF8188/EdgeForge@main/scripts/cf-best.py
- https://raw.githubusercontent.com/XWF8188/EdgeForge/main/scripts/cf-best.py
- https://cdn.statically.io/gh/XWF8188/EdgeForge/main/scripts/cf-best.py

## 说明

- 关代理、晚高峰测最准；换网络要重测。
- 某地区无落点属正常。
- 优选 IP 会失效，变卡就重测。
