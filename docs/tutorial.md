# EdgeForge 教程

站点 https://edge.weibreeze.com 顶部三入口：App 下载 / CF 优选 /
机房测速（五家），中转部署为独立区；右上角可切
日间 / 夜间 / 跟随系统三模式。

## 一、iOS App「EdgeForge」

原生 iOS App，主屏幕显示名就是「EdgeForge」，当前版本 0.1.11，
最低 iOS 26。CF 多地区优选（trace 样本加大，可选 IPv6 优选开关默认关：
加扫官方 IPv6 段、端口与 IPv4 同套，结果写 [地址]:端口，需节点 / 客户端
支持 IPv6）、机房测速
五家机房测速五分组、中转 / 自建反代 SSH 一键部署都在 App 内，
外观同样是日间 / 夜间 / 跟随系统三模式。v0.1.11：安全与假成功修复批——relay.sh 0.3.2 固定 tag + sha256 校验（不匹配不运行）、启动精确验监听/卸载复查/三代逐代列、安装事务暂存后提交与统一回滚复验、双模式二进制隔离；App SSH 指纹期望值绑定（无静默 TOFU）、备份恢复快照回滚逐项核对、输出有界与远端超时、PBKDF2 后台；生成器非法端口/域名不生成、Windows 下载条件链 + 版本核对，cf-best 参数/域名校验；尚未真机验证。v0.1.10：历史日志页改名设置（底部标签设置、齿轮图标），顺序外观（常展）/备份与恢复（折叠）/清理缓存（折叠，显示大小、二次确认，不含历史日志/服务器配置/SSH 凭据）/历史日志（折叠，内含三类）；尚未真机验证。v0.1.9：relay.sh 补齐上一代命名兼容（旧路径/命令/服务卸载一并清理）、机房胶囊标题与运营商标签同字体大小颜色、BandwagonHost 去中文名；尚未真机验证。v0.1.8：部署/查看状态/卸载成功才生成历史日志（不成功不生成、终端实时显示保留）、版本号移历史页最底部置中、机房测速胶囊标题加粗、五家展开描述精简；尚未真机验证。v0.1.7 修复日志选择性复制（历史日志/终端/服务器信息长按选段复制，尚未真机验证）；v0.1.6 新增：BandwagonHost/Vultr/Hetzner 机房三组、部署成功输出客户端地址、加密备份与恢复、复制校验弹窗、端口清空；v0.1.5 新增：服务器连通性
检测（保存服务器后自动检测、可手动刷新，不是实时监控、不会后台持续
监测）、系统发行版 / 内核 / 架构 / 主机名 / 运行时间与 CPU / 内存 / 硬盘基本状态、部署终端风界面；安全操作均二次确认：部署、卸载、删除服务器、忘记指纹、首次信任指纹等先弹确认框（部署 / 卸载确认框写清服务器、监听端口与目标），确认才执行。
上述新功能与 relay 沙箱均尚未真机验证。
下载：[EdgeForge v0.1.11 Release](https://github.com/XWF8188/EdgeForge/releases/tag/v0.1.11)
（未签名 IPA，需自行签名安装）。

App 内测速用 TCP 连接测时近似、不是 ping（iOS 没有 ping）；
脚本版则是 ping 优先、ping 无结果才降级 TCP。DMIT 的 LAX EB
在 App 里 TCP 测不通时会标注可能只回 ping、测不通不等于机房不通。
测速前同样要关代理 / VPN。

## 二、CF 多地区优选

1. 关掉 Surge 等代理。
2. 本地电脑运行（默认十二地区全开：日本 / 韩国 / 香港 / 台湾 / 新加坡 /
   荷兰 / 德国 / 英国 / 法国 / 美国 / 加拿大 / 澳大利亚；六端口、电信，
   只填域名；只看部分地区加 `--regions jp,hk` 这类参数）：

   Mac / Linux：

   ```sh
   if curl -fsSL https://edge.weibreeze.com/cf-best.py -o cf-best.py && python3 cf-best.py --version | grep -qx 'EdgeForge cf-best 0.1.11'; then python3 cf-best.py --domain 'tunnel.example.com'; else echo '下载或版本核对失败，未运行（期望 EdgeForge cf-best 0.1.11）。换下方备选命令重试。' >&2; fi
   ```

   Windows PowerShell（不要用 cmd）：

   ```powershell
   curl.exe -fsSL https://edge.weibreeze.com/cf-best.py -o cf-best.py; if ($LASTEXITCODE -ne 0) { Write-Host '下载失败，未运行（避免误跑本地旧版 cf-best.py）。换下方备选命令重试。' } else { $v = py cf-best.py --version; if ($v -ne 'EdgeForge cf-best 0.1.11') { Write-Host "版本核对失败：下载到的是 $v，期望 EdgeForge cf-best 0.1.11，未运行。换下方备选命令重试。" } else { py cf-best.py --domain 'tunnel.example.com' } }
   ```

   没装 Python 先到 python.org 装，勾上 Add python.exe to PATH。
   不是电信加 `--isp 联通`（或移动）；只测 443 加 `--ports 443`。
   想连 IPv6 一起测加 `--ipv6`（默认关，生成器有同名开关）：加扫 CF
   官方 IPv6 段，端口与 IPv4 同套（443 / 2053 / 2083 / 2087 / 2096 /
   8443），抽样封顶、总耗时更长；IPv6 落点同样由运营商路由决定、
   不承诺地区命中，结果写 [地址]:端口，需节点 / 客户端支持 IPv6。
   尚未真机验证。
   下载失败换生成器页面的备选命令重试。
   报告存到当前目录自动创建的 `cf-best-reports/` 文件夹。
3. 挑延迟低的 IP:端口：节点地址填 IP、端口填冒号后的，分开填；
   IPv6 行是 [地址]:端口，地址填方括号内、端口填方括号后。
   SNI / Host 保持隧道域名。原节点行留着备用。
4. 晚高峰（20–23 点）复测，以晚高峰结果为准。变卡就重测换 IP。

注意：优选 IP 必须是 CF 官方 IP，机房测速的 IP 不能当优选 IP。
某地区无落点属正常。电信 / 联通 / 移动分开测、分开用。

下载镜像（主地址不通时换）：

- https://edge.weibreeze.com/cf-best.py
- https://cdn.jsdelivr.net/gh/XWF8188/EdgeForge@main/scripts/cf-best.py
- https://raw.githubusercontent.com/XWF8188/EdgeForge/main/scripts/cf-best.py
- https://cdn.statically.io/gh/XWF8188/EdgeForge/main/scripts/cf-best.py

### 手机测速

**网页一键（近似）**：关代理，打开生成器点开始测速。分不了地区，
要准结果用脚本版。

**a-Shell mini 脚本版（完整）**：

1. 装 a-Shell mini，关掉代理。
2. 在生成器填隧道域名，复制两行命令，整段粘贴运行，不要拼成一行。
   下载失败换页面备选命令重试。
3. 报告在 Documents 的 `cf-best-reports/` 文件夹。挑 IP 方法同上第 3 步。

插电、连 WiFi、晚高峰测更准。也可以直接用上面的 iOS App「EdgeForge」。

## 三、机房测速（五家）

想买哪家先测哪组。生成器机房测速区有五家分组命令，
或本地跑脚本（当前版本 0.1.11）：`cf-best.py --dmit` / `--racknerd` / `--bandwagon` / `--vultr` / `--hetzner`，不是电信加 `--isp 联通`（或移动）。
脚本 ping 优先、ping 无结果才降级 TCP 连接测时；晚高峰再测一轮，
以晚高峰结果为准。电信 / 联通 / 移动分开测、分开看。

### DMIT（CN2 GIA 优化，EB 除外）

来源 lg.dmit.sh，核实日期 2026-12-24：

| 机房 | 测试 IP | 线路说明 |
| --- | --- | --- |
| 东京 TYO Pro | 191.222.210.210 | 回程 CN2 GIA 优化 |
| 香港 HKG Pro | 191.222.216.216 | 电信 CN2 GIA / 联通优化 / 移动 CMI |
| 洛杉矶 LAX Pro | 179.255.100.100 | 三网回程强制 CN2 GIA |
| 洛杉矶 LAX EB | 154.17.229.24 | 联通 AS9929 + 移动 CMIN2（电信跨网） |

LAX EB 若 ping 无结果、降级 TCP 仍测不通，报告会标注该目标可能
不支持 TCP 探测（如只回 ping），测不通不等于机房不通。

### RackNerd（普通 BGP）

四机房均为普通 BGP、非大陆优化，延迟 160–190ms 量级仅参考，下单预期
就按普通 BGP 放。测的是各机房 Looking Glass 服务器，近似机房网络，不是 VPS
实例，实际实例表现可能不同（核实日期 2026-12-29，官方 Looking Glass）。

| 机房 | Looking Glass | 说明 |
| --- | --- | --- |
| 洛杉矶 DC-03（主推） | lg-lax03.racknerd.com | 普通 BGP，非大陆优化 |
| 洛杉矶 DC-02 | lg-lax02.racknerd.com | 普通 BGP，非大陆优化；官方页核实日 http/https 均空回复，IP 为第三方一致记载且 443/80 实测 open，下载测速可能失败 |
| 圣何塞 | lg-sj.racknerd.com | 普通 BGP，非大陆优化 |
| 西雅图 | lg-sea.racknerd.com | 普通 BGP，非大陆优化 |

测四机房延迟、丢包与下载速度（下载为各机房 10MB.test 用 Range
只下约 2MB，失败显示 -）。中转机选最低配够用。


### BandwagonHost（第三方测试 IP，只测延迟）

无公开 Looking Glass（官方 LG 在 KiwiVM 登录后），测试 IP 为第三方目录一致记载、无官方归属依据，结果不代表官方机房延迟、
线路口径非官方承诺，核实日期 2026-12-29；无公开下载
测速文件。洛杉矶 DC6 162.244.241.102、DC9 65.49.131.102、
大阪 SoftBank 178.157.60.1、香港 HK8 93.179.125.1。

### Vultr（普通 BGP）

官方 Looking Glass，核实日期 2026-12-29：东京 108.61.201.151、
新加坡 45.32.100.168、洛杉矶 108.61.219.200、法兰克福
108.61.210.117，含 100MB 下载测速。普通 BGP、非大陆优化。

### Hetzner（普通 BGP）

官方测速主机，核实日期 2026-12-29：FSN1 78.46.170.2、
NBG1 78.47.119.196、HEL1 95.217.255.81、新加坡 5.223.7.195，
含 100MB.bin 下载测速。普通 BGP、非大陆优化。

中转/反代详细教程见 [relay-tutorial.md](relay-tutorial.md)。

## 四、中转 / 自建反代

任意 VPS 都能当入口机。中转转给现有节点，反代转给 Cloudflare。

参数：`EF_MODE` 模式（relay / reverse）；`EF_LISTEN` 监听端口
（NAT 机填映射端口）；`EF_TARGET` / `EF_TARGET_PORT` 目标地址和端口；
`EF_PROTOCOL` 中转用 tcp / udp / both（拿不准填 both）。

1. 用生成器填参数，复制命令本地运行，按提示输 SSH 密码。
   或 SSH 登录入口机（root）手动跑：下载固定 tag（v0.1.11）版
   relay.sh 并验 sha256，校验通过才运行，不匹配或无 sha256 工具不运行
   （主地址 https://edge.weibreeze.com/relay.sh 可替换 URL，哈希不变）：

   ```sh
   # 反代示例
   t=$(mktemp); if curl -fsSL https://cdn.jsdelivr.net/gh/XWF8188/EdgeForge@v0.1.11/scripts/relay.sh -o "$t"; then a=$(sha256sum "$t" 2>/dev/null | awk '{print $1}'); [ -n "$a" ] || a=$(shasum -a 256 "$t" 2>/dev/null | awk '{print $1}'); [ -n "$a" ] || a=$(openssl dgst -sha256 "$t" 2>/dev/null | awk '{print $NF}'); if [ "$a" = '0d64c15bb87479fde8c3e7e093f5071c821e43560223300dd4aa258641132f2b' ]; then echo 'sha256 校验通过，开始运行 relay.sh。'; env EF_MODE=reverse EF_LISTEN=443 EF_TARGET=104.16.0.1 EF_TARGET_PORT=443 sh "$t"; r=$?; else echo "错误：relay.sh sha256 校验失败或无校验工具，未运行（期望 0d64c15bb87479fde8c3e7e093f5071c821e43560223300dd4aa258641132f2b，实际 $a）。换备选地址重试。" >&2; r=1; fi; else echo '错误：relay.sh 下载失败，未运行。换备选地址重试。' >&2; r=1; fi; rm -f "$t"; (exit $r)
   # 中转示例
   t=$(mktemp); if curl -fsSL https://cdn.jsdelivr.net/gh/XWF8188/EdgeForge@v0.1.11/scripts/relay.sh -o "$t"; then a=$(sha256sum "$t" 2>/dev/null | awk '{print $1}'); [ -n "$a" ] || a=$(shasum -a 256 "$t" 2>/dev/null | awk '{print $1}'); [ -n "$a" ] || a=$(openssl dgst -sha256 "$t" 2>/dev/null | awk '{print $NF}'); if [ "$a" = '0d64c15bb87479fde8c3e7e093f5071c821e43560223300dd4aa258641132f2b' ]; then echo 'sha256 校验通过，开始运行 relay.sh。'; env EF_MODE=relay EF_LISTEN=20000 EF_TARGET=203.0.113.10 EF_TARGET_PORT=443 EF_PROTOCOL=both sh "$t"; r=$?; else echo "错误：relay.sh sha256 校验失败或无校验工具，未运行（期望 0d64c15bb87479fde8c3e7e093f5071c821e43560223300dd4aa258641132f2b，实际 $a）。换备选地址重试。" >&2; r=1; fi; else echo '错误：relay.sh 下载失败，未运行。换备选地址重试。' >&2; r=1; fi; rm -f "$t"; (exit $r)
   ```

2. 防火墙放行监听端口（both 时 TCP + UDP）。
3. Surge 节点只改地址（入口机 IP）和端口（监听端口），其余不变；
   反代模式 SNI / Host 保持隧道域名。

查看部署：入口机运行 `edgeforge`。换目标或端口
改参数重跑安装即可。relay.sh 0.3.2：固定 tag + sha256 校验、启动精确验监听、卸载复查、三代逐代列、安装事务暂存后提交与统一回滚复验、双模式二进制隔离；尚未真机验证。relay.sh 0.3.0 起服务沙箱：systemd 用 DynamicUser
低权用户 + ambient capability 绑低端口（如 443）+ ProtectSystem=strict
等；OpenRC 尝试 setcap 后以 nobody 运行，setcap 不可用时明示降级
root、无沙箱。沙箱尚未真机验证；`edgeforge` 查看信息里会显示
实际运行身份。

卸载：

```sh
edgeforge uninstall
```

只删本项目的服务和文件。

## 五、常见问题

- **某地区无落点**：正常，换时间或换网络再测，或选次优地区。
- **LAX EB 测不通**：先看探测方式。脚本 ping 优先，ping 通就是通；
  只有降级 TCP 还测不通时才可能是该目标只回 ping，不等于机房不通。
  App 里是 TCP 测时，EB 测不通同理先别下结论。
- **结果和实际不一致**：确认关了代理，以晚高峰为准，靠前的几个轮流试。
- **装好了连不上**：查防火墙放行、监听端口映射、`edgeforge` 服务状态、
  Surge 地址端口和 SNI 有没有改错。
