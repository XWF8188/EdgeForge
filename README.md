# EdgeForge

iOS App「EdgeForge」+ CF 多地区优选 + 五家机房测速 + 中转 / 自建反代。
站点：https://edge.weibreeze.com （顶部三入口：App 下载 / CF 优选 / 机房测速
五家机房测速，中转部署为独立区；日间 / 夜间 / 跟随系统三模式）。
填参数复制命令，本地电脑或自己服务器上运行。

## 一、iOS App（EdgeForge）

原生 iOS App，主屏幕显示名就是「EdgeForge」，当前版本 0.1.11，最低 iOS 26，
源码在 `ios/`。把测速和部署都搬进手机，不用再开电脑 / a-Shell：

- **CF 多地区优选**：填隧道域名一键测（逻辑与参数同 `cf-best.py` 手机版，
  trace 样本加大、落点命中更稳），端口与十二地区胶囊多选网格、结果按地区折叠组查看
  （有落点默认展开、无落点默认折叠），一行一个 IP:端口，点行复制，
  报告自动存历史可分享。可选 IPv6 优选开关（默认关、记住选择）：
  在 IPv4 之外加扫 CF 官方 IPv6 段，端口与 IPv4 同套
  （443 / 2053 / 2083 / 2087 / 2096 / 8443 中所选），抽样封顶、总耗时更长；
  IPv6 落点同样由运营商路由决定、不承诺地区命中，结果写 [地址]:端口，
  需节点 / 客户端支持 IPv6。
- **机房测速五分组**（可折叠展开）：DMIT（CN2 GIA 优化口径，LAX EB 为
  联通 AS9929 + 移动 CMIN2）、RackNerd / Vultr / Hetzner（普通 BGP、
  非大陆优化，含官方下载测速）、BandwagonHost（无公开 Looking
  Glass，测试 IP 第三方目录记载、线路非官方承诺，只测延迟）。iOS 没有
  ping，App 内用 TCP 连接测时近似（界面与报告都注明，不是 ping）；
  脚本版 ping 优先、ping 无结果才降级 TCP。
- **中转 / 自建反代一键部署**：填入口机 SSH（密码或私钥，凭据只存手机
  Keychain），App 内直接部署、查看状态、卸载；也可以只复制命令自己跑。
- **服务器连通性检测**：保存服务器后自动检测，也可手动刷新；
  是保存/刷新时的一次检测，不是实时监控、不会后台持续监测。
- **服务器基本状态**：查看系统发行版 / 内核 / 架构 / 主机名 / 运行时间与 CPU / 内存 / 硬盘基本状态。
- **部署终端风界面**：部署过程以终端风格界面呈现输出。
- **设置页**：外观（常展）/ 备份与恢复（折叠）/ 清理缓存（折叠，
  显示大小、二次确认，不含历史日志/服务器配置/SSH 凭据）/ 历史日志
  （折叠，内含优选 IP / 机房测速 / 中转部署三类，各类可折叠），
  展开状态记住。
- **安全操作二次确认**：部署、卸载、删除服务器、忘记指纹、首次信任指纹等先弹确认框（部署 / 卸载确认框写清服务器、监听端口与目标），确认才执行。
- **部署成功输出客户端地址（检测到的地址，请核对）**：按入口机 SSH 地址拼 IP:监听端口一键复制，NAT/映射端口/IPv6 可能不同需核对，SNI 不变提示。
- **备份与恢复**：服务器列表 + 设置 + SSH 密码/私钥 + host key 指纹，口令加密备份（PBKDF2 60 万次 + AES-GCM），恢复输口令、覆盖前二次确认，明文不导出。
- v0.1.11：安全与假成功修复批——relay.sh 0.3.2 固定 tag + sha256 校验（不匹配不运行）、启动精确验监听/卸载复查/三代逐代列、安装事务暂存后提交与统一回滚复验、双模式二进制隔离；App SSH 指纹期望值绑定（无静默 TOFU）、备份恢复快照回滚逐项核对、输出有界与远端超时、PBKDF2 后台；生成器非法端口/域名不生成、Windows 下载条件链 + 版本核对，cf-best 参数/域名校验；尚未真机验证。
- v0.1.10：历史日志页改名设置（底部标签设置、齿轮图标），顺序外观（常展）/备份与恢复（折叠）/清理缓存（折叠，显示大小、二次确认，不含历史日志/服务器配置/SSH 凭据）/历史日志（折叠，内含三类）；尚未真机验证。
- v0.1.9：relay.sh 补齐上一代命名兼容（旧路径/命令/服务卸载一并清理）、机房胶囊标题与运营商标签同字体大小颜色、BandwagonHost 去中文名；尚未真机验证。
- v0.1.8：部署/查看状态/卸载成功才生成历史日志（不成功不生成、终端实时显示保留）、版本号移历史页最底部置中、机房测速胶囊标题加粗、五家展开描述精简；尚未真机验证。
- v0.1.7 修复日志选择性复制（历史日志/终端/服务器信息长按选段复制，
  改只读可选文本视图；尚未真机验证）。上述 v0.1.6 新功能（机房三组、
  客户端地址、备份恢复、复制校验弹窗、端口清空）与 v0.1.5 功能、
  relay 沙箱均尚未真机验证。
- **三模式外观**：日间 / 夜间 / 跟随系统，与站点一致。

测速前同样要关代理 / VPN。下载：[EdgeForge v0.1.11 Release](https://github.com/XWF8188/EdgeForge/releases/tag/v0.1.11)
（未签名 IPA，需自行签名安装）。

## 二、CF 多地区优选

扫 Cloudflare 官方 IP 段，按十二地区（日本 / 韩国 / 香港 / 台湾 / 新加坡 /
荷兰 / 德国 / 英国 / 法国 / 美国 / 加拿大 / 澳大利亚，默认全开）
分组测延迟和下载速度，一行一个 IP:端口、按延迟排名。六个 HTTPS 端口
（443 / 2053 / 2083 / 2087 / 2096 / 8443）默认全测。
脚本加 `--ipv6`（默认关，站点生成器有同名开关）时在 IPv4 之外加扫官方
IPv6 段，端口与 IPv4 同套六个，抽样封顶、总耗时更长；IPv6 落点同样由
运营商路由决定、不承诺地区命中，结果写 [地址]:端口，需节点 / 客户端
支持 IPv6。尚未真机验证。

用法：节点地址换成优选 IP、端口换成测出的端口，SNI / Host 保持隧道域名。
IPv6 行是 [地址]:端口，地址填方括号内、端口填方括号后。

注意：优选 IP 必须是 CF 官方 IP，机房测速的 IP 不能当优选 IP。
测速脚本 `cf-best.py` 当前版本 0.1.11（`--version` 查看，报告头也带版本号）。

手机也能测：生成器有网页一键（近似、分不了地区）和 a-Shell mini 脚本版（完整）。

## 三、机房测速（五家）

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
- **BandwagonHost**（`cf-best.py --bandwagon`）：洛杉矶 DC6/DC9、
  大阪 SoftBank、香港 HK8。无公开 Looking Glass（官方 LG 在 KiwiVM
  登录后），测试 IP 为第三方目录一致记载、无官方归属依据，结果是该第三方 IP 的延迟、不代表官方机房延迟、线路口径非官方承诺，
  核实日期 2026-12-29；无公开下载测速文件，只测延迟。
- **Vultr**（`cf-best.py --vultr`）：东京、新加坡、洛杉矶、法兰克福，
  官方 Looking Glass 测试 IP + 100MB 下载文件，核实日期 2026-12-29。
  普通 BGP、非大陆优化。
- **Hetzner**（`cf-best.py --hetzner`）：FSN1、NBG1、HEL1、新加坡，
  官方测速主机 + 100MB.bin，核实日期 2026-12-29。普通 BGP、非大陆优化。

## 四、中转 / 自建反代

任意 VPS 都能当入口机，两种模式可共存：

- **中转**：入口机 → 现有节点，TCP / UDP / 双开。
- **自建反代**：入口机 → Cloudflare（目标填优选 IP）→ 隧道。

支持 Debian / Ubuntu / Alpine、amd64 / arm64。`edgeforge` 查看部署，
`edgeforge uninstall` 卸载（只删本项目）。NAT 机监听端口用商家映射端口。

## 快速开始

关代理，本地电脑运行（默认全地区、六端口、电信，只填域名）：

```sh
if curl -fsSL https://edge.weibreeze.com/cf-best.py -o cf-best.py && python3 cf-best.py --version | grep -qx 'EdgeForge cf-best 0.1.11'; then python3 cf-best.py --domain 'tunnel.example.com'; else echo '下载或版本核对失败，未运行（期望 EdgeForge cf-best 0.1.11）。换下方备选命令重试。' >&2; fi
```

Windows 用 PowerShell（不要用 cmd）：

```powershell
curl.exe -fsSL https://edge.weibreeze.com/cf-best.py -o cf-best.py; if ($LASTEXITCODE -ne 0) { Write-Host '下载失败，未运行（避免误跑本地旧版 cf-best.py）。换下方备选命令重试。' } else { $v = py cf-best.py --version; if ($v -ne 'EdgeForge cf-best 0.1.11') { Write-Host "版本核对失败：下载到的是 $v，期望 EdgeForge cf-best 0.1.11，未运行。换下方备选命令重试。" } else { py cf-best.py --domain 'tunnel.example.com' } }
```

没装 Python 先到 python.org 装，勾上 Add python.exe to PATH。
不是电信加 `--isp 联通`（或移动）；只测 443 加 `--ports 443`。
测机房把 `--domain ...` 换成 `--dmit` / `--racknerd` / `--bandwagon` / `--vultr` / `--hetzner`。
下载失败换生成器页面的备选命令重试。
报告存到当前目录自动创建的 `cf-best-reports/` 文件夹。

中转 / 反代在入口机上以 root 跑（或用生成器/App 生成的命令）：下载固定 tag（v0.1.11）版 relay.sh 并验 sha256，校验通过才运行，不匹配或无 sha256 工具不运行（主地址 https://edge.weibreeze.com/relay.sh 可替换 URL，哈希不变）：

```sh
# 反代示例
t=$(mktemp); if curl -fsSL https://cdn.jsdelivr.net/gh/XWF8188/EdgeForge@v0.1.11/scripts/relay.sh -o "$t"; then a=$(sha256sum "$t" 2>/dev/null | awk '{print $1}'); [ -n "$a" ] || a=$(shasum -a 256 "$t" 2>/dev/null | awk '{print $1}'); [ -n "$a" ] || a=$(openssl dgst -sha256 "$t" 2>/dev/null | awk '{print $NF}'); if [ "$a" = '0d64c15bb87479fde8c3e7e093f5071c821e43560223300dd4aa258641132f2b' ]; then echo 'sha256 校验通过，开始运行 relay.sh。'; env EF_MODE=reverse EF_LISTEN=443 EF_TARGET=104.16.0.1 EF_TARGET_PORT=443 sh "$t"; r=$?; else echo "错误：relay.sh sha256 校验失败或无校验工具，未运行（期望 0d64c15bb87479fde8c3e7e093f5071c821e43560223300dd4aa258641132f2b，实际 $a）。换备选地址重试。" >&2; r=1; fi; else echo '错误：relay.sh 下载失败，未运行。换备选地址重试。' >&2; r=1; fi; rm -f "$t"; (exit $r)
# 中转示例
t=$(mktemp); if curl -fsSL https://cdn.jsdelivr.net/gh/XWF8188/EdgeForge@v0.1.11/scripts/relay.sh -o "$t"; then a=$(sha256sum "$t" 2>/dev/null | awk '{print $1}'); [ -n "$a" ] || a=$(shasum -a 256 "$t" 2>/dev/null | awk '{print $1}'); [ -n "$a" ] || a=$(openssl dgst -sha256 "$t" 2>/dev/null | awk '{print $NF}'); if [ "$a" = '0d64c15bb87479fde8c3e7e093f5071c821e43560223300dd4aa258641132f2b' ]; then echo 'sha256 校验通过，开始运行 relay.sh。'; env EF_MODE=relay EF_LISTEN=20000 EF_TARGET=203.0.113.10 EF_TARGET_PORT=443 EF_PROTOCOL=both sh "$t"; r=$?; else echo "错误：relay.sh sha256 校验失败或无校验工具，未运行（期望 0d64c15bb87479fde8c3e7e093f5071c821e43560223300dd4aa258641132f2b，实际 $a）。换备选地址重试。" >&2; r=1; fi; else echo '错误：relay.sh 下载失败，未运行。换备选地址重试。' >&2; r=1; fi; rm -f "$t"; (exit $r)
```

`EF_LISTEN` 监听端口，`EF_TARGET` / `EF_TARGET_PORT` 目标地址和端口，
`EF_PROTOCOL` 中转用 tcp / udp / both。防火墙放行监听端口。
可选 `EF_LISTEN_ADDR` 监听地址，默认 `0.0.0.0`（仅 IPv4）；填 `[::]` 尝试
双栈，未经真机验证，App 表单不提供此项、仅命令可用。relay.sh 0.2.0 起：
realm v2.6.2 双架构 sha256 校验、参数白名单、下载超时、启动验监听、
失败自动回滚。relay.sh 0.3.2：部署/卸载命令下载固定 tag 版并验 sha256（不匹配不运行）、启动精确验监听（协议/地址/端口/进程，验不了报未验证并回滚）、卸载复查进程/端口/启用链接、三代状态逐代列、安装事务暂存后提交与统一回滚复验、双模式二进制隔离；尚未真机验证。relay.sh 0.3.0 起服务沙箱：systemd 用 DynamicUser 低权用户 + ambient capability 绑低端口（如 443）+ ProtectSystem=strict 等；OpenRC 尝试 setcap 后以 nobody 运行，setcap 不可用时明示降级 root、无沙箱（不假装已沙箱）。沙箱尚未真机验证。目标填域名由 realm 内置解析器
解析并缓存，IP 变化按缓存 TTL 跟随（间隔未真机验证），要确定性填 IP。

详细步骤见 [docs/tutorial.md](docs/tutorial.md)；中转/反代详细教程见 [docs/relay-tutorial.md](docs/relay-tutorial.md)。

## 下载镜像

主地址 https://edge.weibreeze.com/cf-best.py 与 https://edge.weibreeze.com/relay.sh，备选：

- https://cdn.jsdelivr.net/gh/XWF8188/EdgeForge@main/scripts/cf-best.py
- https://raw.githubusercontent.com/XWF8188/EdgeForge/main/scripts/cf-best.py
- https://cdn.statically.io/gh/XWF8188/EdgeForge/main/scripts/cf-best.py

relay.sh 备选镜像钉固定 tag v0.1.11（不跟 main 浮动），
下载后须验 sha256 `0d64c15bb87479fde8c3e7e093f5071c821e43560223300dd4aa258641132f2b`，匹配才运行：

- https://cdn.jsdelivr.net/gh/XWF8188/EdgeForge@v0.1.11/scripts/relay.sh
- https://raw.githubusercontent.com/XWF8188/EdgeForge/v0.1.11/scripts/relay.sh
- https://cdn.statically.io/gh/XWF8188/EdgeForge/v0.1.11/scripts/relay.sh

## 说明

- 关代理、晚高峰测最准；换网络要重测。
- 某地区无落点属正常。
- 优选 IP 会失效，变卡就重测。
