#!/bin/sh
# EdgeForge / relay.sh
#
# 在任何 Debian / Ubuntu / Alpine VPS 或 NAT 小鸡（amd64 / arm64）上用 realm
# 做端口转发，两种模式可同时存在、互不覆盖：
#   relay   中转：本机监听端口 -> 现有节点服务器（TCP / UDP / 双开）
#   reverse 反代：本机监听端口（默认 443）-> Cloudflare 边缘 IP:443，
#           手机连你的入口机，流量再进 Cloudflare 隧道到落地 VPS。
#           和网上公开反代 IP 效果相同，区别是机器是自己的。
#
# 参数全部经环境变量传入（见 usage）。需要 root。
# NAT 小鸡注意：监听端口必须用商家映射给你的端口，443 多半用不了。
#
# realm 来源：GitHub 官方仓库 zhboner/realm 的 release 资产，默认固定 v2.6.2，
# 双架构 sha256 写死校验（2026-12-29 实际下载官方资产计算，TOFU）。
# REALM_VERSION=latest 改走最新版，无法固定校验和，脚本会明示风险警告。
# 服务沙箱（relay 0.3.0 起，未真机验证）：systemd 用 DynamicUser 动态低权
# 用户 + AmbientCapabilities=CAP_NET_BIND_SERVICE 绑低端口（如 443），
# ProtectSystem=strict 等收紧文件系统；OpenRC 尝试 setcap 给 realm 二进制
# cap_net_bind_service 并以 nobody 运行，setcap 不可用/失败时明示降级为
# root 运行（无沙箱），不假装已沙箱。安装脚本本身仍需 root。
# 监听验证精确到协议×地址×端口×本服务进程（ss/netstat/procfs），
# 验不了报未验证并回滚；卸载复查文件/启用链接/服务状态/进程/
# 原监听端口，残留或无法验证不报成功；查看状态三代逐代列、
# 配置与服务状态同源。
# 安装事务（relay 0.3.2 起，未真机验证）：先下载/校验/解压并把
# 二进制、配置、服务文件、短码全部暂存好，才进入提交阶段停旧
# 服务换文件；提交任一步失败走统一回滚（恢复备份文件/启用状态、
# 重启旧服务并复验监听），回滚结果如实报告，验不了不报已恢复。
# 二进制按模式隔离：relay 用 edgeforge-relay、reverse 用
# edgeforge-reverse，更新一模式不换另一模式的二进制/能力位；
# 旧版双模式共用 edgeforge-relay 时，更新 relay 前先把 reverse
# 迁到自己的副本（不重启 reverse），迁移失败回滚一并恢复。

set -eu

EF_VERSION=0.3.2
ACTION=${ACTION:-install}
# 新参数 EF_* 优先，旧参数名兼容
EF_MODE=${EF_MODE:-relay}
EF_LISTEN=${EF_LISTEN:-${LISTEN_PORT:-}}
EF_TARGET=${EF_TARGET:-${TARGET_HOST:-}}
EF_TARGET_PORT=${EF_TARGET_PORT:-${TARGET_PORT:-}}
EF_PROTOCOL=${EF_PROTOCOL:-${MODE:-both}}
EF_LISTEN_ADDR=${EF_LISTEN_ADDR:-0.0.0.0}
REALM_VERSION=${REALM_VERSION:-v2.6.2}

BIN=/usr/local/bin/edgeforge-relay
# 双模式二进制隔离：relay 与 reverse 各一份，互不覆盖、
# file capability 互不影响（旧版共用 BIN，见安装迁移逻辑）
BIN_RELAY=/usr/local/bin/edgeforge-relay
BIN_REVERSE=/usr/local/bin/edgeforge-reverse
SHORTCODE=/usr/local/bin/edgeforge
CONF_DIR=/etc/edgeforge
# 旧版路径：edgeIP-forge 一代与更早的 edge-forge 一代，查看/卸载时
# 一并检测，任一代装的都能卸干净（兼容保留，勿删）
LEGACY_BIN=/usr/local/bin/edgeIP-forge-relay
LEGACY_SHORTCODE=/usr/local/bin/edgeIP-forge
LEGACY_CONF_DIR=/etc/edgeIP-forge
OLD_BIN=/usr/local/bin/edge-forge-relay
OLD_SHORTCODE=/usr/local/bin/edge-forge
OLD_CONF_DIR=/etc/edge-forge

usage() {
    cat <<EOF
EdgeForge relay $EF_VERSION
用法（参数经环境变量传入，需要 root）：

  安装 / 更新中转（转发到现有节点）：
    EF_MODE=relay EF_LISTEN=20000 EF_TARGET=203.0.113.10 EF_TARGET_PORT=443 \
      EF_PROTOCOL=both sh relay.sh

  安装 / 更新自建 CF 反代（转发到 Cloudflare 边缘）：
    EF_MODE=reverse EF_LISTEN=443 EF_TARGET=104.16.0.1 EF_TARGET_PORT=443 \
      sh relay.sh

  查看部署信息：  ACTION=info sh relay.sh   （或直接运行 edgeforge）
  卸载全部：      ACTION=uninstall sh relay.sh   （或 edgeforge uninstall）

参数说明：
  ACTION         install（默认）/ uninstall / info / version
  EF_MODE        relay（中转，默认）/ reverse（CF 反代）
  EF_LISTEN      本机监听端口，1-65535，安装必填；反代默认建议 443，
                 NAT 小鸡必须填商家映射端口
  EF_TARGET      目标地址：中转填现有节点 IP/域名；
                 反代填模块一测出的 CF 优选 IP（或域名）
  EF_TARGET_PORT 目标端口：中转填节点端口；反代默认 443
  EF_PROTOCOL    tcp / udp / both，默认 both；反代固定 tcp
  EF_LISTEN_ADDR 监听地址，默认 0.0.0.0（仅 IPv4）；填 [::] 尝试双栈
                 （未经真机验证，NAT/防火墙需另行放行 IPv6）
  REALM_VERSION  realm 版本 tag，默认 v2.6.2（sha256 校验）；
                 填 latest 用最新版（无校验和，有供应链风险）
  目标填域名时由 realm 内置解析器解析并缓存，IP 变化按缓存 TTL 跟随，
  具体间隔未经真机验证；要确定性请填 IP。
  旧参数名 LISTEN_PORT / TARGET_HOST / TARGET_PORT / MODE 仍兼容。
  服务运行身份：systemd 为 DynamicUser 低权沙箱（ambient capability 绑
  低端口）；OpenRC 为 nobody + setcap，setcap 不可用时降级 root 并警告。
  沙箱尚未真机验证。
EOF
}

die() { echo "错误：$*" >&2; exit 1; }

require_root() {
    [ "$(id -u)" = "0" ] || die "需要 root 权限运行，请用 root 登录或加 sudo。"
}

valid_port() {
    case $1 in ''|*[!0-9]*) return 1 ;; esac
    [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

# 白名单：IP / 域名 / 方括号 IPv6，其余一律拒绝（防注入 conf_env/TOML）
valid_target() {
    case $1 in
        \[*\])
            inner=${1#\[}; inner=${inner%\]}
            case $inner in ''|*[!0-9A-Fa-f:.]*) return 1 ;; esac
            case $inner in *:*) return 0 ;; *) return 1 ;; esac
            ;;
        ''|-*|.*|*..*|*[!A-Za-z0-9._:-]*) return 1 ;;
        *) return 0 ;;
    esac
}

valid_listen_addr() {
    case $1 in
        0.0.0.0|'[::]') return 0 ;;
        \[*\]) valid_target "$1" ;;
        *[!0-9.]*) return 1 ;;
        *) return 0 ;;
    esac
}

valid_realm_version() {
    case $1 in
        latest) return 0 ;;
        v[0-9]*.[0-9]*.[0-9]*)
            rest=${1#v}
            case $rest in *[!0-9.]*) return 1 ;; esac
            return 0 ;;
        *) return 1 ;;
    esac
}

# 读 conf_env 只用 sed 解析，绝不 source（防注入执行）
env_get() { sed -n "s/^$2=//p" "$1" 2>/dev/null | head -n 1; }

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 "$1" | awk '{print $NF}'
    else
        echo ""
    fi
}

detect_init() {
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        echo systemd
    elif command -v rc-service >/dev/null 2>&1 && command -v rc-update >/dev/null 2>&1; then
        echo openrc
    elif command -v systemctl >/dev/null 2>&1; then
        echo systemd
    else
        die "无法判断 init 系统（既没有 systemd 也没有 OpenRC），本脚本只支持 Debian/Ubuntu/Alpine。"
    fi
}

# 按模式设置路径变量：svc_name conf_toml conf_env unit_file init_file log_file
# 以及两代旧版对应的 legacy_*（edgeIP-forge）与 old_*（edge-forge）
set_paths() {
    svc_name="edgeforge-$1"
    if [ "$1" = "reverse" ]; then
        bin_mode=$BIN_REVERSE; bin_comm=edgeforge-rever
    else
        bin_mode=$BIN_RELAY; bin_comm=edgeforge-relay
    fi
    conf_toml="$CONF_DIR/$1.toml"
    conf_env="$CONF_DIR/$1.env"
    unit_file="/etc/systemd/system/$svc_name.service"
    init_file="/etc/init.d/$svc_name"
    log_file="/var/log/$svc_name.log"
    legacy_svc_name="edgeIP-forge-$1"
    legacy_conf_toml="$LEGACY_CONF_DIR/$1.toml"
    legacy_conf_env="$LEGACY_CONF_DIR/$1.env"
    legacy_unit_file="/etc/systemd/system/$legacy_svc_name.service"
    legacy_init_file="/etc/init.d/$legacy_svc_name"
    old_svc_name="edge-forge-$1"
    old_conf_toml="$OLD_CONF_DIR/$1.toml"
    old_conf_env="$OLD_CONF_DIR/$1.env"
    old_unit_file="/etc/systemd/system/$old_svc_name.service"
    old_init_file="/etc/init.d/$old_svc_name"
}

status_of_svc() {  # $1=服务名 $2=unit 文件 $3=init 文件；无服务文件返回 1
    if [ -f "$2" ] && command -v systemctl >/dev/null 2>&1; then
        systemctl is-active "$1" 2>/dev/null || echo "未运行（systemd）"
    elif [ -f "$3" ] && command -v rc-service >/dev/null 2>&1; then
        if rc-service "$1" status >/dev/null 2>&1; then
            echo "运行中（OpenRC）"
        else
            echo "未运行（OpenRC）"
        fi
    else
        return 1
    fi
}


# ---- 监听/卸载精确核对（主脚本与短码命令同源复制，改一处须同步另一处）----
# ss -lntup 输出解析（stdin）：$1协议 $2地址(*=任意) $3端口
# $4期望pid(可空) $5期望进程名(可空)。
# 返回 0=协议+地址+端口+进程精确命中；1=无此监听（或归属他人）；
# 2=有监听但进程信息缺失、无法确认归属（不许报验证通过）。
ss_listen_matches() {
    awk -v proto="$1" -v addr="$2" -v port="$3" -v wantpid="$4" -v wantname="$5" '
        $1 != proto { next }
        proto == "tcp" && $2 != "LISTEN" { next }
        {
            local = $5
            n = split(local, parts, ":")
            if (parts[n] != port) next
            laddr = substr(local, 1, length(local) - length(parts[n]) - 1)
            a = addr; gsub(/\[/, "", a); gsub(/\]/, "", a); a = tolower(a)
            l = laddr; gsub(/\[/, "", l); gsub(/\]/, "", l); l = tolower(l)
            if (a != "*") {
                if (l == "*") l = (a ~ /:/ ? "::" : "0.0.0.0")
                if (l != a) next
            }
            seen = 1
            proc = ""
            for (i = 7; i <= NF; i++) proc = proc " " $i
            if (wantpid == "" && wantname == "") { found = 1; next }
            if (proc == "" || proc == " ") { unknown = 1; next }
            if (wantpid != "" && proc ~ ("pid=" wantpid "[,)]")) found = 1
            else if (wantpid == "" && wantname != "" \
                     && index(proc, "\"" wantname "\"")) found = 1
        }
        END { if (found) exit 0; if (seen && unknown) exit 2; exit 1 }
    '
}

# netstat -lntup 输出解析（stdin），参数与返回码同 ss_listen_matches。
# busybox netstat 可能不带 pid/进程名列，此时返回 2（无法确认归属）。
netstat_listen_matches() {
    awk -v proto="$1" -v addr="$2" -v port="$3" -v wantpid="$4" -v wantname="$5" '
        {
            p = $1; sub(/6$/, "", p)
            if (p != proto) next
            local = $4
            n = split(local, parts, ":")
            if (parts[n] != port) next
            if (proto == "tcp") {
                state = ""
                for (i = 5; i <= NF; i++) if ($i == "LISTEN") state = "LISTEN"
                if (state != "LISTEN") next
            }
            laddr = substr(local, 1, length(local) - length(parts[n]) - 1)
            a = addr; gsub(/\[/, "", a); gsub(/\]/, "", a); a = tolower(a)
            l = laddr; gsub(/\[/, "", l); gsub(/\]/, "", l); l = tolower(l)
            if (a != "*") {
                if (l == "*") l = (a ~ /:/ ? "::" : "0.0.0.0")
                if (l != a) next
            }
            seen = 1
            proc = ""
            for (i = 5; i <= NF; i++) if ($i ~ /^[0-9]+\//) proc = $i
            if (wantpid == "" && wantname == "") { found = 1; next }
            if (proc == "") { unknown = 1; next }
            split(proc, pp, "/")
            if (wantpid != "" && pp[1] == wantpid) found = 1
            else if (wantpid == "" && wantname != "" && pp[2] == wantname) found = 1
        }
        END { if (found) exit 0; if (seen && unknown) exit 2; exit 1 }
    '
}

# 无 ss/netstat 时的 procfs 精确核对：/proc/net/{tcp,tcp6,udp,udp6}
# 查协议+地址+端口的 socket inode，再核对该 inode 属于期望 pid 的 fd。
# 参数与返回码同上；具体 IPv6 地址 hex 展开比对不可靠，返回 2 不假装精确。
proc_listen_matches() {
    _plm_proto=$1; _plm_port=$3; _plm_pid=$4
    [ -n "$_plm_pid" ] && [ -d "/proc/$_plm_pid/fd" ] || return 2
    [ -r /proc/net/tcp ] || [ -r /proc/net/udp ] || return 2
    _plm_hexport=$(printf '%04X' "$_plm_port" 2>/dev/null) || return 2
    case $2 in
        '*') _plm_want='*' ;;
        0.0.0.0) _plm_want=00000000 ;;
        '[::]') _plm_want=00000000000000000000000000000000 ;;
        *.*.*.*)
            _plm_oldifs=$IFS; IFS=.
            # shellcheck disable=SC2086
            set -- $2
            IFS=$_plm_oldifs
            _plm_want=$(printf '%02X%02X%02X%02X' "$4" "$3" "$2" "$1" 2>/dev/null) || return 2
            ;;
        *) _plm_want='?' ;;
    esac
    _plm_inodes=""; _plm_any=""
    for _plm_f in "/proc/net/$_plm_proto" "/proc/net/${_plm_proto}6"; do
        [ -r "$_plm_f" ] || continue
        _plm_rows=$(awk -v hp="$_plm_hexport" -v proto="$_plm_proto" '
            NR > 1 {
                split($2, a, ":")
                if (a[2] != hp) next
                if (proto == "tcp" && $4 != "0A") next
                print a[1], $10
            }' "$_plm_f")
        [ -n "$_plm_rows" ] || continue
        _plm_oldifs=$IFS; IFS='
'
        for _plm_row in $_plm_rows; do
            _plm_hexaddr=${_plm_row%% *}; _plm_inode=${_plm_row##* }
            _plm_any="$_plm_any $_plm_inode"
            if [ "$_plm_want" = '*' ] || [ "$_plm_hexaddr" = "$_plm_want" ]; then
                _plm_inodes="$_plm_inodes $_plm_inode"
            fi
        done
        IFS=$_plm_oldifs
    done
    [ -n "$_plm_any" ] || return 1
    if [ "$_plm_want" = '?' ]; then
        _plm_inodes=$_plm_any
        for _plm_inode in $_plm_inodes; do
            for _plm_fd in "/proc/$_plm_pid/fd/"*; do
                _plm_link=$(readlink "$_plm_fd" 2>/dev/null || echo "")
                [ "$_plm_link" = "socket:[$_plm_inode]" ] && return 2
            done
        done
        return 1
    fi
    [ -n "$_plm_inodes" ] || return 1
    for _plm_inode in $_plm_inodes; do
        for _plm_fd in "/proc/$_plm_pid/fd/"*; do
            _plm_link=$(readlink "$_plm_fd" 2>/dev/null || echo "")
            [ "$_plm_link" = "socket:[$_plm_inode]" ] && return 0
        done
    done
    return 1
}

# 卸载前收集三代两模式的原监听端口（删配置后就查不到了）。
collect_listen_ports() {
    for _clp_env in "$CONF_DIR/relay.env" "$CONF_DIR/reverse.env" \
        "$LEGACY_CONF_DIR/relay.env" "$LEGACY_CONF_DIR/reverse.env" \
        "$OLD_CONF_DIR/relay.env" "$OLD_CONF_DIR/reverse.env"; do
        [ -f "$_clp_env" ] || continue
        _clp_port=$(env_get "$_clp_env" EF_LISTEN)
        case $_clp_port in ''|*[!0-9]*) continue ;; esac
        echo "$_clp_port"
    done | sort -un
}

# 卸载后复查：$1=卸载前收集的原监听端口（空格分隔，可空）。
# 查文件残留、systemd wants 启用链接与 is-enabled/is-active、
# OpenRC runlevel 链接与 rc-update、进程、原监听端口归属。
# 残留/无法验证逐项打到 stdout 并返回 1；全部确认干净才返回 0，
# 调用方据此决定是否报成功（验不了不许报成功）。
verify_uninstalled() {
    _vu_problems=""
    for _vu_f in "$CONF_DIR" "$LEGACY_CONF_DIR" "$OLD_CONF_DIR" \
        "$BIN" "$BIN_REVERSE" "$SHORTCODE" "$LEGACY_BIN" "$LEGACY_SHORTCODE" \
        "$OLD_BIN" "$OLD_SHORTCODE"; do
        if [ -e "$_vu_f" ] || [ -L "$_vu_f" ]; then
            _vu_problems="$_vu_problems
  残留文件：$_vu_f"
        fi
    done
    for _vu_svc in edgeforge-relay edgeforge-reverse \
        edgeIP-forge-relay edgeIP-forge-reverse \
        edge-forge-relay edge-forge-reverse; do
        for _vu_f in "/etc/systemd/system/$_vu_svc.service" \
            "/etc/systemd/system/multi-user.target.wants/$_vu_svc.service" \
            "/etc/init.d/$_vu_svc" "/etc/logrotate.d/$_vu_svc" \
            "/var/log/$_vu_svc.log" "/run/$_vu_svc.pid"; do
            if [ -e "$_vu_f" ] || [ -L "$_vu_f" ]; then
                _vu_problems="$_vu_problems
  残留文件/启用链接：$_vu_f"
            fi
        done
        for _vu_link in /etc/runlevels/*/$_vu_svc; do
            if [ -e "$_vu_link" ] || [ -L "$_vu_link" ]; then
                _vu_problems="$_vu_problems
  OpenRC 启用链接残留：$_vu_link"
            fi
        done
        if command -v systemctl >/dev/null 2>&1; then
            _vu_enabled=$(systemctl is-enabled "$_vu_svc" 2>/dev/null || echo "")
            case $_vu_enabled in
                enabled|enabled-runtime|linked|linked-runtime|static|alias|indirect)
                    _vu_problems="$_vu_problems
  服务仍启用：$_vu_svc（systemctl is-enabled=$_vu_enabled）" ;;
            esac
            _vu_active=$(systemctl is-active "$_vu_svc" 2>/dev/null || echo "")
            if [ "$_vu_active" = "active" ]; then
                _vu_problems="$_vu_problems
  服务仍在运行：$_vu_svc（systemctl is-active=active）"
            fi
        fi
        if command -v rc-update >/dev/null 2>&1; then
            if rc-update show 2>/dev/null \
                | grep -q "^[[:space:]]*$_vu_svc[[:space:]]"; then
                _vu_problems="$_vu_problems
  服务仍启用：$_vu_svc（rc-update show 仍有记录）"
            fi
        fi
    done
    if command -v pgrep >/dev/null 2>&1; then
        _vu_pids=$(pgrep -f '/usr/local/bin/(edgeforge-relay|edgeforge-reverse|edgeIP-forge-relay|edge-forge-relay)([[:space:]]|$)' 2>/dev/null || echo "")
        if [ -n "$_vu_pids" ]; then
            _vu_problems="$_vu_problems
  进程仍在运行：pid $(echo "$_vu_pids" | tr '\n' ' ')"
        fi
    elif command -v ps >/dev/null 2>&1; then
        if ps aux 2>/dev/null \
            | grep -E '/usr/local/bin/(edgeforge-relay|edgeforge-reverse|edgeIP-forge-relay|edge-forge-relay)' \
            | grep -v grep >/dev/null 2>&1; then
            _vu_problems="$_vu_problems
  进程仍在运行（ps 查到本项目 relay 进程）"
        fi
    else
        _vu_problems="$_vu_problems
  无法验证进程：系统无 pgrep/ps"
    fi
    for _vu_port in $1; do
        _vu_listening=0; _vu_ours=0; _vu_unknown=0; _vu_checked=0
        if command -v ss >/dev/null 2>&1; then
            _vu_out=$(ss -lntup 2>/dev/null || echo "")
            if [ -n "$_vu_out" ]; then
                _vu_checked=1
                for _vu_proto in tcp udp; do
                    if printf '%s\n' "$_vu_out" | ss_listen_matches \
                        "$_vu_proto" '*' "$_vu_port" '' ''; then
                        _vu_listening=1
                    fi
                    # comm 截断 15 字符：旧代进程名在 ss 里是截断形态
                    for _vu_name in edgeforge-relay edgeforge-rever edgeIP-forge-re edge-forge-rela; do
                        _vu_rc=0
                        printf '%s\n' "$_vu_out" | ss_listen_matches \
                            "$_vu_proto" '*' "$_vu_port" '' "$_vu_name" \
                            || _vu_rc=$?
                        [ $_vu_rc -eq 0 ] && _vu_ours=1
                        [ $_vu_rc -eq 2 ] && _vu_unknown=1
                    done
                done
            fi
        fi
        if [ $_vu_checked -eq 0 ] && command -v netstat >/dev/null 2>&1; then
            _vu_out=$(netstat -lntup 2>/dev/null || echo "")
            if [ -n "$_vu_out" ]; then
                _vu_checked=1
                for _vu_proto in tcp udp; do
                    if printf '%s\n' "$_vu_out" | netstat_listen_matches \
                        "$_vu_proto" '*' "$_vu_port" '' ''; then
                        _vu_listening=1
                    fi
                    for _vu_name in edgeforge-relay edgeforge-rever edgeIP-forge-re edge-forge-rela; do
                        _vu_rc=0
                        printf '%s\n' "$_vu_out" | netstat_listen_matches \
                            "$_vu_proto" '*' "$_vu_port" '' "$_vu_name" \
                            || _vu_rc=$?
                        [ $_vu_rc -eq 0 ] && _vu_ours=1
                        [ $_vu_rc -eq 2 ] && _vu_unknown=1
                    done
                done
            fi
        fi
        if [ $_vu_checked -eq 0 ]; then
            if [ -r /proc/net/tcp ] || [ -r /proc/net/udp ]; then
                _vu_hexport=$(printf '%04X' "$_vu_port" 2>/dev/null || echo "")
                for _vu_f in /proc/net/tcp /proc/net/tcp6 \
                    /proc/net/udp /proc/net/udp6; do
                    [ -r "$_vu_f" ] || continue
                    if awk -v hp="$_vu_hexport" -v f="$_vu_f" '
                        NR > 1 {
                            split($2, a, ":")
                            if (a[2] != hp) next
                            if (f ~ /tcp/ && $4 != "0A") next
                            found = 1
                        }
                        END { exit(found ? 0 : 1) }' "$_vu_f"; then
                        _vu_listening=1; _vu_unknown=1
                    fi
                done
            else
                _vu_problems="$_vu_problems
  无法验证原监听端口 $_vu_port：无 ss/netstat 且 /proc/net 不可读"
                continue
            fi
        fi
        if [ $_vu_ours -eq 1 ]; then
            _vu_problems="$_vu_problems
  原监听端口 $_vu_port 仍由本项目进程监听"
        elif [ $_vu_listening -eq 1 ] && [ $_vu_unknown -eq 1 ]; then
            _vu_problems="$_vu_problems
  原监听端口 $_vu_port 仍在监听且进程归属无法确认（未验证）"
        elif [ $_vu_listening -eq 1 ]; then
            echo "注意：原监听端口 $_vu_port 现由其它进程监听（非本项目），未动它。" >&2
        fi
    done
    if [ -n "$_vu_problems" ]; then
        printf '%s\n' "$_vu_problems"
        return 1
    fi
    return 0
}

# 单代际状态：配置与服务状态同源（同一代的 conf_env 与服务文件），
# 不拿一代的配置配另一代的服务状态。无配置也无服务文件返回 1。
show_one_gen() {  # $1=模式 $2=代际标签 $3=配置目录 $4=服务名
    _sog_env="$3/$1.env"; _sog_toml="$3/$1.toml"
    _sog_unit="/etc/systemd/system/$4.service"; _sog_init="/etc/init.d/$4"
    if [ ! -f "$_sog_env" ] && [ ! -f "$_sog_unit" ] && [ ! -f "$_sog_init" ]; then
        return 1
    fi
    echo "  [$2] $4"
    if [ -f "$_sog_env" ]; then
        _sog_addr=$(env_get "$_sog_env" EF_LISTEN_ADDR)
        [ -n "$_sog_addr" ] || _sog_addr="未记录（旧版默认 0.0.0.0）"
        echo "    监听端口：$(env_get "$_sog_env" EF_LISTEN)（地址 $_sog_addr）"
        echo "    转发目标：$(env_get "$_sog_env" EF_TARGET):$(env_get "$_sog_env" EF_TARGET_PORT)"
        echo "    转发协议：$(env_get "$_sog_env" EF_PROTOCOL)"
        _sog_sandbox=$(env_get "$_sog_env" EF_SANDBOX)
        case $_sog_sandbox in
            systemd-dynamic) echo "    运行身份：systemd DynamicUser 低权沙箱" ;;
            openrc-nobody)   echo "    运行身份：OpenRC nobody + setcap 低权" ;;
            openrc-root)     echo "    运行身份：OpenRC root（setcap 不可用已降级，无沙箱）" ;;
            *)               echo "    运行身份：未记录（旧版安装，沙箱状态未知）" ;;
        esac
        echo "    配置文件：$_sog_toml"
        case $2 in
            *现行*) if [ "$1" = "reverse" ]; then _sog_bin=$BIN_REVERSE;
                    else _sog_bin=$BIN_RELAY; fi ;;
            *edgeIP*) _sog_bin=$LEGACY_BIN ;;
            *) _sog_bin=$OLD_BIN ;;
        esac
        echo "    二进制：$_sog_bin（双模式各一份，互不覆盖）"
    else
        echo "    配置：缺失（$_sog_env 不存在，参数未知）"
    fi
    _sog_status=$(status_of_svc "$4" "$_sog_unit" "$_sog_init" \
        || echo "未安装（无服务文件）")
    echo "    服务状态：$_sog_status"
    return 0
}

# 逐代列：三代任一装过都单独列出，不合并、不互相遮挡。
show_one() {  # $1=模式名 $2=标题
    echo "$2："
    _so_found=0
    show_one_gen "$1" "edgeforge 现行" "$CONF_DIR" "edgeforge-$1" && _so_found=1
    show_one_gen "$1" "edgeIP-forge 旧版" "$LEGACY_CONF_DIR" "edgeIP-forge-$1" && _so_found=1
    show_one_gen "$1" "edge-forge 旧版" "$OLD_CONF_DIR" "edge-forge-$1" && _so_found=1
    [ $_so_found -eq 1 ] || echo "  未安装（三代均无配置/服务）"
}

do_info() {
    echo "EdgeForge 部署信息（relay $EF_VERSION）"
    show_one relay "中转（relay）"
    show_one reverse "自建 CF 反代（reverse）"
    echo "  卸载命令：edgeforge uninstall（删全部本项目文件/服务）"
}

remove_one_service() {  # $1=服务名 $2=unit 文件 $3=init 文件
    if [ -f "$2" ]; then
        command -v systemctl >/dev/null 2>&1 && \
            systemctl disable --now "$1" >/dev/null 2>&1 || true
        rm -f "$2"
        command -v systemctl >/dev/null 2>&1 && \
            systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    if [ -f "$3" ]; then
        command -v rc-service >/dev/null 2>&1 && \
            rc-service "$1" stop >/dev/null 2>&1 || true
        command -v rc-update >/dev/null 2>&1 && \
            rc-update del "$1" default >/dev/null 2>&1 || true
        rm -f "$3"
    fi
}

remove_service() {  # $1=模式名（三代服务都清）
    set_paths "$1"
    remove_one_service "$svc_name" "$unit_file" "$init_file"
    remove_one_service "$legacy_svc_name" "$legacy_unit_file" "$legacy_init_file"
    remove_one_service "$old_svc_name" "$old_unit_file" "$old_init_file"
}

safe_rm_dir() {  # 配置目录若是软链只删链接本身，绝不跟随删目标
    if [ -L "$1" ]; then rm -f "$1"; else rm -rf "$1"; fi
}

do_uninstall() {
    require_root
    # 先收集原监听端口，删配置后复查端口是否还被本项目进程占着
    uninstall_ports=$(collect_listen_ports | tr '\n' ' ')
    remove_service relay
    remove_service reverse
    safe_rm_dir "$CONF_DIR"; safe_rm_dir "$LEGACY_CONF_DIR"; safe_rm_dir "$OLD_CONF_DIR"
    rm -f /etc/logrotate.d/edgeforge-relay /etc/logrotate.d/edgeforge-reverse \
        /etc/logrotate.d/edgeIP-forge-relay /etc/logrotate.d/edgeIP-forge-reverse \
        /etc/logrotate.d/edge-forge-relay /etc/logrotate.d/edge-forge-reverse \
        /var/log/edgeforge-relay.log /var/log/edgeforge-reverse.log \
        /var/log/edgeIP-forge-relay.log /var/log/edgeIP-forge-reverse.log \
        /var/log/edge-forge-relay.log /var/log/edge-forge-reverse.log
    rm -f "$BIN" "$BIN_REVERSE" "$SHORTCODE" "$LEGACY_BIN" "$LEGACY_SHORTCODE" \
        "$OLD_BIN" "$OLD_SHORTCODE"
    # 删除后逐项复查（文件/启用链接/服务状态/进程/原监听端口），
    # 残留或无法验证即报错退出，绝不静默报成功
    if ! uninstall_problems=$(verify_uninstalled "$uninstall_ports"); then
        die "卸载未确认干净，不报成功：$uninstall_problems
（请手动检查权限/进程后重试卸载）"
    fi
    echo "已卸载 EdgeForge 全部部署（三代服务/配置目录/二进制/短码/logrotate/日志已删除，并复查文件、启用链接、服务状态、进程与原监听端口均已确认干净，其它文件未动）。"
}

# 短码命令自包含：info 显示两种部署，uninstall 删全部。
# 写到指定路径（安装事务先暂存、提交时才换入正式路径）。
write_shortcode_to() {
    cat > "$1" <<'SHORTCODE_EOF'
#!/bin/sh
# EdgeForge 短码命令
#   edgeforge            查看中转 / 反代部署信息
#   edgeforge uninstall  卸载全部（只删本项目文件/服务）
set -eu
EF_VERSION=0.3.2
BIN=/usr/local/bin/edgeforge-relay
# 双模式二进制隔离：relay 与 reverse 各一份，互不覆盖、
# file capability 互不影响（旧版共用 BIN，见安装迁移逻辑）
BIN_RELAY=/usr/local/bin/edgeforge-relay
BIN_REVERSE=/usr/local/bin/edgeforge-reverse
SHORTCODE=/usr/local/bin/edgeforge
CONF_DIR=/etc/edgeforge
# 旧版路径：edgeIP-forge 一代与更早的 edge-forge 一代，查看/卸载一并检测
LEGACY_BIN=/usr/local/bin/edgeIP-forge-relay
LEGACY_SHORTCODE=/usr/local/bin/edgeIP-forge
LEGACY_CONF_DIR=/etc/edgeIP-forge
OLD_BIN=/usr/local/bin/edge-forge-relay
OLD_SHORTCODE=/usr/local/bin/edge-forge
OLD_CONF_DIR=/etc/edge-forge

env_get() { sed -n "s/^$2=//p" "$1" 2>/dev/null | head -n 1; }
status_of_svc() {
    if [ -f "/etc/systemd/system/$1.service" ] && command -v systemctl >/dev/null 2>&1; then
        systemctl is-active "$1" 2>/dev/null || echo "未运行（systemd）"
    elif [ -f "/etc/init.d/$1" ] && command -v rc-service >/dev/null 2>&1; then
        if rc-service "$1" status >/dev/null 2>&1; then echo "运行中（OpenRC）";
        else echo "未运行（OpenRC）"; fi
    else
        return 1
    fi
}

# ---- 监听/卸载精确核对（主脚本与短码命令同源复制，改一处须同步另一处）----
# ss -lntup 输出解析（stdin）：$1协议 $2地址(*=任意) $3端口
# $4期望pid(可空) $5期望进程名(可空)。
# 返回 0=协议+地址+端口+进程精确命中；1=无此监听（或归属他人）；
# 2=有监听但进程信息缺失、无法确认归属（不许报验证通过）。
ss_listen_matches() {
    awk -v proto="$1" -v addr="$2" -v port="$3" -v wantpid="$4" -v wantname="$5" '
        $1 != proto { next }
        proto == "tcp" && $2 != "LISTEN" { next }
        {
            local = $5
            n = split(local, parts, ":")
            if (parts[n] != port) next
            laddr = substr(local, 1, length(local) - length(parts[n]) - 1)
            a = addr; gsub(/\[/, "", a); gsub(/\]/, "", a); a = tolower(a)
            l = laddr; gsub(/\[/, "", l); gsub(/\]/, "", l); l = tolower(l)
            if (a != "*") {
                if (l == "*") l = (a ~ /:/ ? "::" : "0.0.0.0")
                if (l != a) next
            }
            seen = 1
            proc = ""
            for (i = 7; i <= NF; i++) proc = proc " " $i
            if (wantpid == "" && wantname == "") { found = 1; next }
            if (proc == "" || proc == " ") { unknown = 1; next }
            if (wantpid != "" && proc ~ ("pid=" wantpid "[,)]")) found = 1
            else if (wantpid == "" && wantname != "" \
                     && index(proc, "\"" wantname "\"")) found = 1
        }
        END { if (found) exit 0; if (seen && unknown) exit 2; exit 1 }
    '
}

# netstat -lntup 输出解析（stdin），参数与返回码同 ss_listen_matches。
# busybox netstat 可能不带 pid/进程名列，此时返回 2（无法确认归属）。
netstat_listen_matches() {
    awk -v proto="$1" -v addr="$2" -v port="$3" -v wantpid="$4" -v wantname="$5" '
        {
            p = $1; sub(/6$/, "", p)
            if (p != proto) next
            local = $4
            n = split(local, parts, ":")
            if (parts[n] != port) next
            if (proto == "tcp") {
                state = ""
                for (i = 5; i <= NF; i++) if ($i == "LISTEN") state = "LISTEN"
                if (state != "LISTEN") next
            }
            laddr = substr(local, 1, length(local) - length(parts[n]) - 1)
            a = addr; gsub(/\[/, "", a); gsub(/\]/, "", a); a = tolower(a)
            l = laddr; gsub(/\[/, "", l); gsub(/\]/, "", l); l = tolower(l)
            if (a != "*") {
                if (l == "*") l = (a ~ /:/ ? "::" : "0.0.0.0")
                if (l != a) next
            }
            seen = 1
            proc = ""
            for (i = 5; i <= NF; i++) if ($i ~ /^[0-9]+\//) proc = $i
            if (wantpid == "" && wantname == "") { found = 1; next }
            if (proc == "") { unknown = 1; next }
            split(proc, pp, "/")
            if (wantpid != "" && pp[1] == wantpid) found = 1
            else if (wantpid == "" && wantname != "" && pp[2] == wantname) found = 1
        }
        END { if (found) exit 0; if (seen && unknown) exit 2; exit 1 }
    '
}

# 无 ss/netstat 时的 procfs 精确核对：/proc/net/{tcp,tcp6,udp,udp6}
# 查协议+地址+端口的 socket inode，再核对该 inode 属于期望 pid 的 fd。
# 参数与返回码同上；具体 IPv6 地址 hex 展开比对不可靠，返回 2 不假装精确。
proc_listen_matches() {
    _plm_proto=$1; _plm_port=$3; _plm_pid=$4
    [ -n "$_plm_pid" ] && [ -d "/proc/$_plm_pid/fd" ] || return 2
    [ -r /proc/net/tcp ] || [ -r /proc/net/udp ] || return 2
    _plm_hexport=$(printf '%04X' "$_plm_port" 2>/dev/null) || return 2
    case $2 in
        '*') _plm_want='*' ;;
        0.0.0.0) _plm_want=00000000 ;;
        '[::]') _plm_want=00000000000000000000000000000000 ;;
        *.*.*.*)
            _plm_oldifs=$IFS; IFS=.
            # shellcheck disable=SC2086
            set -- $2
            IFS=$_plm_oldifs
            _plm_want=$(printf '%02X%02X%02X%02X' "$4" "$3" "$2" "$1" 2>/dev/null) || return 2
            ;;
        *) _plm_want='?' ;;
    esac
    _plm_inodes=""; _plm_any=""
    for _plm_f in "/proc/net/$_plm_proto" "/proc/net/${_plm_proto}6"; do
        [ -r "$_plm_f" ] || continue
        _plm_rows=$(awk -v hp="$_plm_hexport" -v proto="$_plm_proto" '
            NR > 1 {
                split($2, a, ":")
                if (a[2] != hp) next
                if (proto == "tcp" && $4 != "0A") next
                print a[1], $10
            }' "$_plm_f")
        [ -n "$_plm_rows" ] || continue
        _plm_oldifs=$IFS; IFS='
'
        for _plm_row in $_plm_rows; do
            _plm_hexaddr=${_plm_row%% *}; _plm_inode=${_plm_row##* }
            _plm_any="$_plm_any $_plm_inode"
            if [ "$_plm_want" = '*' ] || [ "$_plm_hexaddr" = "$_plm_want" ]; then
                _plm_inodes="$_plm_inodes $_plm_inode"
            fi
        done
        IFS=$_plm_oldifs
    done
    [ -n "$_plm_any" ] || return 1
    if [ "$_plm_want" = '?' ]; then
        _plm_inodes=$_plm_any
        for _plm_inode in $_plm_inodes; do
            for _plm_fd in "/proc/$_plm_pid/fd/"*; do
                _plm_link=$(readlink "$_plm_fd" 2>/dev/null || echo "")
                [ "$_plm_link" = "socket:[$_plm_inode]" ] && return 2
            done
        done
        return 1
    fi
    [ -n "$_plm_inodes" ] || return 1
    for _plm_inode in $_plm_inodes; do
        for _plm_fd in "/proc/$_plm_pid/fd/"*; do
            _plm_link=$(readlink "$_plm_fd" 2>/dev/null || echo "")
            [ "$_plm_link" = "socket:[$_plm_inode]" ] && return 0
        done
    done
    return 1
}

# 卸载前收集三代两模式的原监听端口（删配置后就查不到了）。
collect_listen_ports() {
    for _clp_env in "$CONF_DIR/relay.env" "$CONF_DIR/reverse.env" \
        "$LEGACY_CONF_DIR/relay.env" "$LEGACY_CONF_DIR/reverse.env" \
        "$OLD_CONF_DIR/relay.env" "$OLD_CONF_DIR/reverse.env"; do
        [ -f "$_clp_env" ] || continue
        _clp_port=$(env_get "$_clp_env" EF_LISTEN)
        case $_clp_port in ''|*[!0-9]*) continue ;; esac
        echo "$_clp_port"
    done | sort -un
}

# 卸载后复查：$1=卸载前收集的原监听端口（空格分隔，可空）。
# 查文件残留、systemd wants 启用链接与 is-enabled/is-active、
# OpenRC runlevel 链接与 rc-update、进程、原监听端口归属。
# 残留/无法验证逐项打到 stdout 并返回 1；全部确认干净才返回 0，
# 调用方据此决定是否报成功（验不了不许报成功）。
verify_uninstalled() {
    _vu_problems=""
    for _vu_f in "$CONF_DIR" "$LEGACY_CONF_DIR" "$OLD_CONF_DIR" \
        "$BIN" "$BIN_REVERSE" "$SHORTCODE" "$LEGACY_BIN" "$LEGACY_SHORTCODE" \
        "$OLD_BIN" "$OLD_SHORTCODE"; do
        if [ -e "$_vu_f" ] || [ -L "$_vu_f" ]; then
            _vu_problems="$_vu_problems
  残留文件：$_vu_f"
        fi
    done
    for _vu_svc in edgeforge-relay edgeforge-reverse \
        edgeIP-forge-relay edgeIP-forge-reverse \
        edge-forge-relay edge-forge-reverse; do
        for _vu_f in "/etc/systemd/system/$_vu_svc.service" \
            "/etc/systemd/system/multi-user.target.wants/$_vu_svc.service" \
            "/etc/init.d/$_vu_svc" "/etc/logrotate.d/$_vu_svc" \
            "/var/log/$_vu_svc.log" "/run/$_vu_svc.pid"; do
            if [ -e "$_vu_f" ] || [ -L "$_vu_f" ]; then
                _vu_problems="$_vu_problems
  残留文件/启用链接：$_vu_f"
            fi
        done
        for _vu_link in /etc/runlevels/*/$_vu_svc; do
            if [ -e "$_vu_link" ] || [ -L "$_vu_link" ]; then
                _vu_problems="$_vu_problems
  OpenRC 启用链接残留：$_vu_link"
            fi
        done
        if command -v systemctl >/dev/null 2>&1; then
            _vu_enabled=$(systemctl is-enabled "$_vu_svc" 2>/dev/null || echo "")
            case $_vu_enabled in
                enabled|enabled-runtime|linked|linked-runtime|static|alias|indirect)
                    _vu_problems="$_vu_problems
  服务仍启用：$_vu_svc（systemctl is-enabled=$_vu_enabled）" ;;
            esac
            _vu_active=$(systemctl is-active "$_vu_svc" 2>/dev/null || echo "")
            if [ "$_vu_active" = "active" ]; then
                _vu_problems="$_vu_problems
  服务仍在运行：$_vu_svc（systemctl is-active=active）"
            fi
        fi
        if command -v rc-update >/dev/null 2>&1; then
            if rc-update show 2>/dev/null \
                | grep -q "^[[:space:]]*$_vu_svc[[:space:]]"; then
                _vu_problems="$_vu_problems
  服务仍启用：$_vu_svc（rc-update show 仍有记录）"
            fi
        fi
    done
    if command -v pgrep >/dev/null 2>&1; then
        _vu_pids=$(pgrep -f '/usr/local/bin/(edgeforge-relay|edgeforge-reverse|edgeIP-forge-relay|edge-forge-relay)([[:space:]]|$)' 2>/dev/null || echo "")
        if [ -n "$_vu_pids" ]; then
            _vu_problems="$_vu_problems
  进程仍在运行：pid $(echo "$_vu_pids" | tr '\n' ' ')"
        fi
    elif command -v ps >/dev/null 2>&1; then
        if ps aux 2>/dev/null \
            | grep -E '/usr/local/bin/(edgeforge-relay|edgeforge-reverse|edgeIP-forge-relay|edge-forge-relay)' \
            | grep -v grep >/dev/null 2>&1; then
            _vu_problems="$_vu_problems
  进程仍在运行（ps 查到本项目 relay 进程）"
        fi
    else
        _vu_problems="$_vu_problems
  无法验证进程：系统无 pgrep/ps"
    fi
    for _vu_port in $1; do
        _vu_listening=0; _vu_ours=0; _vu_unknown=0; _vu_checked=0
        if command -v ss >/dev/null 2>&1; then
            _vu_out=$(ss -lntup 2>/dev/null || echo "")
            if [ -n "$_vu_out" ]; then
                _vu_checked=1
                for _vu_proto in tcp udp; do
                    if printf '%s\n' "$_vu_out" | ss_listen_matches \
                        "$_vu_proto" '*' "$_vu_port" '' ''; then
                        _vu_listening=1
                    fi
                    # comm 截断 15 字符：旧代进程名在 ss 里是截断形态
                    for _vu_name in edgeforge-relay edgeforge-rever edgeIP-forge-re edge-forge-rela; do
                        _vu_rc=0
                        printf '%s\n' "$_vu_out" | ss_listen_matches \
                            "$_vu_proto" '*' "$_vu_port" '' "$_vu_name" \
                            || _vu_rc=$?
                        [ $_vu_rc -eq 0 ] && _vu_ours=1
                        [ $_vu_rc -eq 2 ] && _vu_unknown=1
                    done
                done
            fi
        fi
        if [ $_vu_checked -eq 0 ] && command -v netstat >/dev/null 2>&1; then
            _vu_out=$(netstat -lntup 2>/dev/null || echo "")
            if [ -n "$_vu_out" ]; then
                _vu_checked=1
                for _vu_proto in tcp udp; do
                    if printf '%s\n' "$_vu_out" | netstat_listen_matches \
                        "$_vu_proto" '*' "$_vu_port" '' ''; then
                        _vu_listening=1
                    fi
                    for _vu_name in edgeforge-relay edgeforge-rever edgeIP-forge-re edge-forge-rela; do
                        _vu_rc=0
                        printf '%s\n' "$_vu_out" | netstat_listen_matches \
                            "$_vu_proto" '*' "$_vu_port" '' "$_vu_name" \
                            || _vu_rc=$?
                        [ $_vu_rc -eq 0 ] && _vu_ours=1
                        [ $_vu_rc -eq 2 ] && _vu_unknown=1
                    done
                done
            fi
        fi
        if [ $_vu_checked -eq 0 ]; then
            if [ -r /proc/net/tcp ] || [ -r /proc/net/udp ]; then
                _vu_hexport=$(printf '%04X' "$_vu_port" 2>/dev/null || echo "")
                for _vu_f in /proc/net/tcp /proc/net/tcp6 \
                    /proc/net/udp /proc/net/udp6; do
                    [ -r "$_vu_f" ] || continue
                    if awk -v hp="$_vu_hexport" -v f="$_vu_f" '
                        NR > 1 {
                            split($2, a, ":")
                            if (a[2] != hp) next
                            if (f ~ /tcp/ && $4 != "0A") next
                            found = 1
                        }
                        END { exit(found ? 0 : 1) }' "$_vu_f"; then
                        _vu_listening=1; _vu_unknown=1
                    fi
                done
            else
                _vu_problems="$_vu_problems
  无法验证原监听端口 $_vu_port：无 ss/netstat 且 /proc/net 不可读"
                continue
            fi
        fi
        if [ $_vu_ours -eq 1 ]; then
            _vu_problems="$_vu_problems
  原监听端口 $_vu_port 仍由本项目进程监听"
        elif [ $_vu_listening -eq 1 ] && [ $_vu_unknown -eq 1 ]; then
            _vu_problems="$_vu_problems
  原监听端口 $_vu_port 仍在监听且进程归属无法确认（未验证）"
        elif [ $_vu_listening -eq 1 ]; then
            echo "注意：原监听端口 $_vu_port 现由其它进程监听（非本项目），未动它。" >&2
        fi
    done
    if [ -n "$_vu_problems" ]; then
        printf '%s\n' "$_vu_problems"
        return 1
    fi
    return 0
}

# 单代际状态：配置与服务状态同源（同一代的 conf_env 与服务文件），
# 不拿一代的配置配另一代的服务状态。无配置也无服务文件返回 1。
show_one_gen() {  # $1=模式 $2=代际标签 $3=配置目录 $4=服务名
    _sog_env="$3/$1.env"; _sog_toml="$3/$1.toml"
    _sog_unit="/etc/systemd/system/$4.service"; _sog_init="/etc/init.d/$4"
    if [ ! -f "$_sog_env" ] && [ ! -f "$_sog_unit" ] && [ ! -f "$_sog_init" ]; then
        return 1
    fi
    echo "  [$2] $4"
    if [ -f "$_sog_env" ]; then
        _sog_addr=$(env_get "$_sog_env" EF_LISTEN_ADDR)
        [ -n "$_sog_addr" ] || _sog_addr="未记录（旧版默认 0.0.0.0）"
        echo "    监听端口：$(env_get "$_sog_env" EF_LISTEN)（地址 $_sog_addr）"
        echo "    转发目标：$(env_get "$_sog_env" EF_TARGET):$(env_get "$_sog_env" EF_TARGET_PORT)"
        echo "    转发协议：$(env_get "$_sog_env" EF_PROTOCOL)"
        _sog_sandbox=$(env_get "$_sog_env" EF_SANDBOX)
        case $_sog_sandbox in
            systemd-dynamic) echo "    运行身份：systemd DynamicUser 低权沙箱" ;;
            openrc-nobody)   echo "    运行身份：OpenRC nobody + setcap 低权" ;;
            openrc-root)     echo "    运行身份：OpenRC root（setcap 不可用已降级，无沙箱）" ;;
            *)               echo "    运行身份：未记录（旧版安装，沙箱状态未知）" ;;
        esac
        echo "    配置文件：$_sog_toml"
        case $2 in
            *现行*) if [ "$1" = "reverse" ]; then _sog_bin=$BIN_REVERSE;
                    else _sog_bin=$BIN_RELAY; fi ;;
            *edgeIP*) _sog_bin=$LEGACY_BIN ;;
            *) _sog_bin=$OLD_BIN ;;
        esac
        echo "    二进制：$_sog_bin（双模式各一份，互不覆盖）"
    else
        echo "    配置：缺失（$_sog_env 不存在，参数未知）"
    fi
    _sog_status=$(status_of_svc "$4" "$_sog_unit" "$_sog_init" \
        || echo "未安装（无服务文件）")
    echo "    服务状态：$_sog_status"
    return 0
}

# 逐代列：三代任一装过都单独列出，不合并、不互相遮挡。
show_one() {  # $1=模式名 $2=标题
    echo "$2："
    _so_found=0
    show_one_gen "$1" "edgeforge 现行" "$CONF_DIR" "edgeforge-$1" && _so_found=1
    show_one_gen "$1" "edgeIP-forge 旧版" "$LEGACY_CONF_DIR" "edgeIP-forge-$1" && _so_found=1
    show_one_gen "$1" "edge-forge 旧版" "$OLD_CONF_DIR" "edge-forge-$1" && _so_found=1
    [ $_so_found -eq 1 ] || echo "  未安装（三代均无配置/服务）"
}

remove_one_service() {
    if [ -f "/etc/systemd/system/$1.service" ]; then
        command -v systemctl >/dev/null 2>&1 && \
            systemctl disable --now "$1" >/dev/null 2>&1 || true
        rm -f "/etc/systemd/system/$1.service"
        command -v systemctl >/dev/null 2>&1 && \
            systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    if [ -f "/etc/init.d/$1" ]; then
        command -v rc-service >/dev/null 2>&1 && \
            rc-service "$1" stop >/dev/null 2>&1 || true
        command -v rc-update >/dev/null 2>&1 && \
            rc-update del "$1" default >/dev/null 2>&1 || true
        rm -f "/etc/init.d/$1"
    fi
}
remove_service() {
    remove_one_service "edgeforge-$1"
    remove_one_service "edgeIP-forge-$1"
    remove_one_service "edge-forge-$1"
}

case ${1:-info} in
    info)
        echo "EdgeForge 部署信息（relay $EF_VERSION）"
        show_one relay "中转（relay）"
        show_one reverse "自建 CF 反代（reverse）"
        echo "  卸载命令：edgeforge uninstall（删全部本项目文件/服务）"
        ;;
    version|--version)
        echo "EdgeForge relay $EF_VERSION"
        ;;
    uninstall)
        [ "$(id -u)" = "0" ] || { echo "错误：卸载需要 root 权限。" >&2; exit 1; }
        uninstall_ports=$(collect_listen_ports | tr '\n' ' ')
        remove_service relay
        remove_service reverse
        for d in "$CONF_DIR" "$LEGACY_CONF_DIR" "$OLD_CONF_DIR"; do
            if [ -L "$d" ]; then rm -f "$d"; else rm -rf "$d"; fi
        done
        rm -f /etc/logrotate.d/edgeforge-relay /etc/logrotate.d/edgeforge-reverse \
            /etc/logrotate.d/edgeIP-forge-relay /etc/logrotate.d/edgeIP-forge-reverse \
            /etc/logrotate.d/edge-forge-relay /etc/logrotate.d/edge-forge-reverse \
            /var/log/edgeforge-relay.log /var/log/edgeforge-reverse.log \
            /var/log/edgeIP-forge-relay.log /var/log/edgeIP-forge-reverse.log \
            /var/log/edge-forge-relay.log /var/log/edge-forge-reverse.log
        # 短码自删放在复查前：运行中的 sh 已打开本文件 inode，
        # unlink 不影响继续读取；复查含短码本身，删不掉不报成功
        rm -f "$BIN" "$BIN_REVERSE" "$SHORTCODE" "$LEGACY_BIN" "$LEGACY_SHORTCODE" \
            "$OLD_BIN" "$OLD_SHORTCODE"
        if ! uninstall_problems=$(verify_uninstalled "$uninstall_ports"); then
            echo "错误：卸载未确认干净，不报成功：$uninstall_problems" >&2
            echo "（请手动检查权限/进程后重试卸载）" >&2
            exit 1
        fi
        echo "已卸载 EdgeForge 全部部署（三代服务/配置目录/二进制/短码/logrotate/日志已删除，并复查文件、启用链接、服务状态、进程与原监听端口均已确认干净，其它文件未动）。"
        ;;
    *)
        echo "用法：edgeforge（查看信息） / edgeforge uninstall（卸载全部） / edgeforge version" >&2
        exit 1
        ;;
esac
SHORTCODE_EOF
    chmod 0755 "$1"
}

# 本模式服务的 pid（systemd MainPID / OpenRC pidfile）；拿不到输出空，
# 监听核对退化为按进程名核对，仍不许只看端口。$1=服务名
service_pid_for() {
    _sp_pid=""
    if [ "$init_system" = "systemd" ]; then
        _sp_pid=$(systemctl show -p MainPID --value "$1" 2>/dev/null || echo "")
        case $_sp_pid in
            ''|*[!0-9]*|0)
                _sp_pid=$(systemctl show -p MainPID "$1" 2>/dev/null \
                    | sed -n 's/^MainPID=//p') ;;
        esac
    else
        _sp_pid=$(cat "/run/$1.pid" 2>/dev/null || echo "")
    fi
    case $_sp_pid in ''|*[!0-9]*|0) echo ""; return 0 ;; esac
    [ -d "/proc/$_sp_pid" ] || { echo ""; return 0; }
    echo "$_sp_pid"
}

# 监听精确核对一次：$1=服务 pid（可空）$2=监听地址 $3=端口
# $4=期望协议（空格分隔 tcp/udp）$5=期望进程名（comm 截断形态）。
# 协议×地址×端口×进程逐项命中才算通过。
# 返回 0=精确验证通过；1=未监听/协议地址进程不匹配；
# 2=工具/权限/格式原因无法验证（调用方不许报成功）。
verify_listen_once() {
    _vlo_unverifiable=0
    if command -v ss >/dev/null 2>&1; then
        _vlo_out=$(ss -lntup 2>/dev/null || echo "")
        if [ -n "$_vlo_out" ]; then
            for _vlo_p in $4; do
                _vlo_rc=0
                printf '%s\n' "$_vlo_out" | ss_listen_matches \
                    "$_vlo_p" "$2" "$3" "$1" "$5" || _vlo_rc=$?
                case $_vlo_rc in
                    0) ;;
                    2) _vlo_unverifiable=1 ;;
                    *) return 1 ;;
                esac
            done
            [ $_vlo_unverifiable -eq 1 ] && return 2
            return 0
        fi
    fi
    if command -v netstat >/dev/null 2>&1; then
        _vlo_out=$(netstat -lntup 2>/dev/null || echo "")
        if [ -n "$_vlo_out" ]; then
            for _vlo_p in $4; do
                _vlo_rc=0
                printf '%s\n' "$_vlo_out" | netstat_listen_matches \
                    "$_vlo_p" "$2" "$3" "$1" "$5" || _vlo_rc=$?
                case $_vlo_rc in
                    0) ;;
                    2) _vlo_unverifiable=1 ;;
                    *) return 1 ;;
                esac
            done
            [ $_vlo_unverifiable -eq 1 ] && return 2
            return 0
        fi
    fi
    for _vlo_p in $4; do
        _vlo_rc=0
        proc_listen_matches "$_vlo_p" "$2" "$3" "$1" || _vlo_rc=$?
        case $_vlo_rc in
            0) ;;
            2) _vlo_unverifiable=1 ;;
            *) return 1 ;;
        esac
    done
    [ $_vlo_unverifiable -eq 1 ] && return 2
    return 0
}

# ---- 安装事务：备份清单 / 统一回滚 / 回滚复验 ----
# 提交前把将被改动/删除的每个文件记入清单（file/link/none），
# 任一步失败按清单逐项恢复，再重启旧服务并复验监听；
# 回滚结果逐项如实报告，恢复或复验不干净时保留备份目录
# 供手动恢复，绝不报「已回滚」了事。

# 服务状态快照：$1=服务名 $2=unit 文件 $3=init 文件。
# 输出 "active|inactive|unknown enabled|disabled|unknown"。
svc_state() {
    _ss_active=unknown; _ss_enabled=unknown
    if [ "$init_system" = "systemd" ] && command -v systemctl >/dev/null 2>&1; then
        if systemctl is-active "$1" >/dev/null 2>&1; then
            _ss_active=active
        elif [ -f "$2" ]; then
            _ss_active=inactive
        fi
        case $(systemctl is-enabled "$1" 2>/dev/null || echo "") in
            enabled|enabled-runtime) _ss_enabled=enabled ;;
            disabled|masked) _ss_enabled=disabled ;;
        esac
    elif [ "$init_system" = "openrc" ]; then
        if command -v rc-service >/dev/null 2>&1 \
            && rc-service "$1" status >/dev/null 2>&1; then
            _ss_active=active
        elif [ -f "$3" ]; then
            _ss_active=inactive
        fi
        if command -v rc-update >/dev/null 2>&1; then
            if rc-update show 2>/dev/null \
                | grep -q "^[[:space:]]*$1[[:space:]]"; then
                _ss_enabled=enabled
            elif [ -f "$3" ]; then
                _ss_enabled=disabled
            fi
        fi
    fi
    echo "$_ss_active $_ss_enabled"
}

svc_is_active() {  # $1=服务名
    if [ "$init_system" = "systemd" ]; then
        systemctl is-active "$1" >/dev/null 2>&1
    else
        rc-service "$1" status >/dev/null 2>&1
    fi
}

# 停服务并取消启用（文件不动，删除由调用方按清单口径做）。
svc_stop_disable() {  # $1=服务名
    if [ "$init_system" = "systemd" ]; then
        systemctl disable --now "$1" >/dev/null 2>&1 \
            || systemctl stop "$1" >/dev/null 2>&1 || true
    else
        rc-service "$1" stop >/dev/null 2>&1 || true
        rc-update del "$1" default >/dev/null 2>&1 || true
    fi
}

svc_enable() {  # $1=服务名；失败返回非 0
    if [ "$init_system" = "systemd" ]; then
        systemctl enable "$1" >/dev/null 2>&1
    else
        rc-update add "$1" default >/dev/null 2>&1
    fi
}

svc_restart() {  # $1=服务名；失败返回非 0
    if [ "$init_system" = "systemd" ]; then
        systemctl restart "$1" >/dev/null 2>&1
    else
        rc-service "$1" restart >/dev/null 2>&1
    fi
}

# 按 conf_env 记录的参数复验某服务监听：$1=服务名 $2=conf_env
# $3=期望进程名。重试 5 次等服务起来。
# 返回 0=active 且监听精确验证通过；1=未运行/不匹配；
# 2=在运行但监听无法精确验证。
verify_service_listen() {
    _vsl_addr=$(env_get "$2" EF_LISTEN_ADDR)
    [ -n "$_vsl_addr" ] || _vsl_addr=0.0.0.0
    _vsl_port=$(env_get "$2" EF_LISTEN)
    case $_vsl_port in ''|*[!0-9]*) return 2 ;; esac
    case $(env_get "$2" EF_PROTOCOL) in
        tcp) _vsl_protos=tcp ;;
        udp) _vsl_protos=udp ;;
        *) _vsl_protos="tcp udp" ;;
    esac
    _vsl_unverifiable=0; _vsl_tries=0
    while [ $_vsl_tries -lt 5 ]; do
        _vsl_tries=$((_vsl_tries+1))
        if svc_is_active "$1"; then
            _vsl_rc=0
            verify_listen_once "$(service_pid_for "$1")" \
                "$_vsl_addr" "$_vsl_port" "$_vsl_protos" "$3" || _vsl_rc=$?
            case $_vsl_rc in
                0) return 0 ;;
                2) _vsl_unverifiable=1 ;;
                *) _vsl_unverifiable=0 ;;
            esac
        fi
        sleep 1
    done
    if svc_is_active "$1" && [ $_vsl_unverifiable -eq 1 ]; then
        return 2
    fi
    return 1
}

# 备份一个将被改动/删除的路径：$1=清单标签 $2=路径。
# file 存副本、link 存目标、none 记原本不存在（回滚时删除）。
backup_record() {
    if [ -L "$2" ]; then
        readlink "$2" > "$backup_dir/$1.link" \
            || die "备份失败（读软链 $2），未改动任何现有服务，已中止。"
        echo "$1|$2|link" >> "$backup_dir/manifest"
    elif [ -f "$2" ]; then
        cp -p "$2" "$backup_dir/$1" \
            || die "备份失败（复制 $2），未改动任何现有服务，已中止。"
        echo "$1|$2|file" >> "$backup_dir/manifest"
    elif [ -e "$2" ]; then
        die "路径 $2 不是普通文件/软链，拒绝在其上做事务安装，未改动现有服务。"
    else
        echo "$1|$2|none" >> "$backup_dir/manifest"
    fi
}

# 按清单恢复全部文件；问题逐项追加到 rollback_problems。
restore_manifest() {
    while IFS='|' read -r _rm_tag _rm_path _rm_kind; do
        case $_rm_kind in
            file)
                _rm_dir=$(dirname "$_rm_path")
                mkdir -p "$_rm_dir" 2>/dev/null || true
                # 经临时名 mv 覆盖：运行中的二进制直接 cp 会 ETXTBSY
                if cp -p "$backup_dir/$_rm_tag" "$_rm_path.rollback.$$" 2>/dev/null \
                    && mv "$_rm_path.rollback.$$" "$_rm_path" 2>/dev/null; then
                    :
                else
                    rm -f "$_rm_path.rollback.$$"
                    rollback_problems="$rollback_problems
  未恢复文件：$_rm_path"
                fi
                ;;
            link)
                _rm_target=$(cat "$backup_dir/$_rm_tag.link" 2>/dev/null || echo "")
                rm -f "$_rm_path"
                if [ -z "$_rm_target" ] \
                    || ! ln -s "$_rm_target" "$_rm_path" 2>/dev/null; then
                    rollback_problems="$rollback_problems
  未恢复软链：$_rm_path"
                fi
                ;;
            none)
                rm -f "$_rm_path" 2>/dev/null || true
                if [ -e "$_rm_path" ] || [ -L "$_rm_path" ]; then
                    rollback_problems="$rollback_problems
  未删除本次新写文件：$_rm_path"
                fi
                ;;
        esac
    done < "$backup_dir/manifest"
}

# 统一回滚：停新服务 → 按清单恢复文件 → 恢复启用状态 →
# 重启旧服务（原本在运行的）→ 复验监听/未运行状态 →
# 逐项如实报告。返回 0=完全恢复且复验通过；
# 1=有未恢复/未验证项（备份目录保留供手动恢复）。
# 依赖全局：backup_dir、init_system、EF_MODE、set_paths 的
# 本模式变量、old_* 状态变量（do_install 提交前记录）。
rollback_install() {
    [ "${rolling_back:-0}" = "1" ] && return 1
    rolling_back=1
    rollback_problems=""
    echo "开始回滚：停新服务、恢复备份文件、重启旧服务并复验…" >&2
    svc_stop_disable "$svc_name"
    restore_manifest
    if [ "$init_system" = "systemd" ]; then
        systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    # file capability 不随 cp 备份/恢复，按恢复后 conf_env 的
    # 沙箱口径给本模式二进制补/清 cap（另一模式二进制未动）。
    if [ -f "$bin_mode" ] && command -v setcap >/dev/null 2>&1; then
        if [ "$init_system" != "systemd" ] \
            && [ "$(env_get "$conf_env" EF_SANDBOX)" = "openrc-nobody" ]; then
            setcap 'cap_net_bind_service=+ep' "$bin_mode" >/dev/null 2>&1 \
                || rollback_problems="$rollback_problems
  回滚后 setcap 失败：$bin_mode（旧 nobody 服务可能绑不了低端口）"
        else
            setcap -r "$bin_mode" >/dev/null 2>&1 || true
        fi
    fi
    # 决定重启谁：现行旧服务优先；只有旧代服务时重启旧代。
    # 两者原本都在（异常共存）时只重启现行，旧代文件已恢复
    # 但不重启，避免抢同一监听端口，如实说明。
    _rb_svc=""; _rb_env=""; _rb_comm=""; _rb_active=""; _rb_enabled=""
    if [ "${had_current_service:-0}" = "1" ]; then
        _rb_svc=$svc_name; _rb_env=$conf_env; _rb_comm=$bin_comm
        _rb_active=$current_was_active; _rb_enabled=$current_was_enabled
        if [ "${had_legacy_service:-0}" = "1" ] \
            || [ "${had_old_service:-0}" = "1" ]; then
            echo "注意：旧代服务文件已恢复但未重启（与现行服务同端口，避免冲突）；需要时手动启动旧代服务。" >&2
        fi
    elif [ "${had_legacy_service:-0}" = "1" ]; then
        _rb_svc=$legacy_svc_name; _rb_env="$LEGACY_CONF_DIR/$EF_MODE.env"
        _rb_comm=edgeIP-forge-re
        _rb_active=$legacy_was_active; _rb_enabled=$legacy_was_enabled
    elif [ "${had_old_service:-0}" = "1" ]; then
        _rb_svc=$old_svc_name; _rb_env="$OLD_CONF_DIR/$EF_MODE.env"
        _rb_comm=edge-forge-rela
        _rb_active=$old_was_active; _rb_enabled=$old_was_enabled
    fi
    if [ -n "$_rb_svc" ]; then
        if [ "$_rb_enabled" = "enabled" ]; then
            svc_enable "$_rb_svc" \
                || rollback_problems="$rollback_problems
  旧服务 $_rb_svc 重新启用失败"
        elif [ "$_rb_enabled" = "unknown" ]; then
            rollback_problems="$rollback_problems
  旧服务 $_rb_svc 安装前启用状态未知，回滚已取消启用，未确认恢复原样"
        fi
        if [ "$_rb_active" = "active" ]; then
            if svc_restart "$_rb_svc"; then
                _rb_rc=0
                verify_service_listen "$_rb_svc" "$_rb_env" "$_rb_comm" \
                    || _rb_rc=$?
                case $_rb_rc in
                    0) echo "回滚复验通过：旧服务 $_rb_svc 已恢复运行，监听协议/地址/端口/进程精确核对一致。" >&2 ;;
                    2) rollback_problems="$rollback_problems
  旧服务 $_rb_svc 已重启但监听无法精确验证（缺 ss/netstat 进程信息且 procfs 核对不了），未确认恢复" ;;
                    *) rollback_problems="$rollback_problems
  旧服务 $_rb_svc 重启后监听复验不通过（未按原参数监听或进程不匹配）" ;;
                esac
            else
                rollback_problems="$rollback_problems
  旧服务 $_rb_svc 重启失败"
            fi
        elif [ "$_rb_active" = "inactive" ]; then
            if svc_is_active "$_rb_svc"; then
                rollback_problems="$rollback_problems
  旧服务 $_rb_svc 原本未运行，回滚后却在运行，状态未恢复原样"
            else
                echo "回滚复验通过：旧服务 $_rb_svc 文件已恢复且保持未运行（与安装前一致）。" >&2
            fi
        else
            rollback_problems="$rollback_problems
  旧服务 $_rb_svc 安装前状态未知，无法复验是否恢复原样"
        fi
    else
        # 原本无任何同模式服务：确认新服务已停、监听已释放
        if svc_is_active "$svc_name"; then
            rollback_problems="$rollback_problems
  本次新服务 $svc_name 未能停掉"
        else
            echo "回滚复验通过：原本无同模式服务，本次新服务已停、文件已按清单清理。" >&2
        fi
    fi
    rolling_back=0
    if [ -n "$rollback_problems" ]; then
        echo "回滚未完全成功，不报已恢复。未恢复/未验证项：$rollback_problems" >&2
        echo "备份保留在 $backup_dir（manifest 为清单），可手动恢复后删除该目录。" >&2
        return 1
    fi
    rm -rf "$backup_dir"
    echo "回滚完成：已恢复到安装前状态并复验通过。" >&2
    return 0
}

# 提交阶段任一步失败：统一回滚后以失败退出，报告含回滚实情。
fail_commit() {
    echo "错误：$1" >&2
    if rollback_install; then
        die "安装失败，已回滚到安装前状态并复验通过（见上）。未报成功。"
    else
        die "安装失败，且回滚未完全成功（见上逐项说明与备份路径）。未报成功，请手动处理。"
    fi
}

# ---- 安装事务结束 ----

do_install() {
    require_root
    case $EF_MODE in
        relay|reverse) ;;
        *) die "EF_MODE 不合法：$EF_MODE（只能是 relay / reverse）" ;;
    esac
    if [ "$EF_MODE" = "reverse" ]; then
        EF_LISTEN=${EF_LISTEN:-443}
        EF_TARGET_PORT=${EF_TARGET_PORT:-443}
        EF_PROTOCOL=tcp
    fi
    if [ -z "$EF_LISTEN" ] || [ -z "$EF_TARGET" ] || [ -z "$EF_TARGET_PORT" ]; then
        echo "错误：安装需要 EF_LISTEN、EF_TARGET、EF_TARGET_PORT 三个参数。" >&2
        usage >&2
        exit 1
    fi
    valid_port "$EF_LISTEN" || die "EF_LISTEN 不合法：$EF_LISTEN（应为 1-65535 的数字）"
    valid_port "$EF_TARGET_PORT" || die "EF_TARGET_PORT 不合法：$EF_TARGET_PORT（应为 1-65535 的数字）"
    valid_target "$EF_TARGET" \
        || die "EF_TARGET 不合法：$EF_TARGET（只填 IP、域名或 [IPv6]，不要带协议、路径或空格）"
    valid_listen_addr "$EF_LISTEN_ADDR" \
        || die "EF_LISTEN_ADDR 不合法：$EF_LISTEN_ADDR（填 0.0.0.0、[::] 或本机 IP）"
    valid_realm_version "$REALM_VERSION" \
        || die "REALM_VERSION 不合法：$REALM_VERSION（只能是 latest 或 vX.Y.Z）"
    case $EF_PROTOCOL in
        tcp)  no_tcp=false; use_udp=false ;;
        udp)  no_tcp=true;  use_udp=true ;;
        both) no_tcp=false; use_udp=true ;;
        *) die "EF_PROTOCOL 不合法：$EF_PROTOCOL（只能是 tcp / udp / both）" ;;
    esac
    # 与另一模式监听端口冲突时提前报错，避免装完起不来（新旧目录都看）
    other=relay; [ "$EF_MODE" = "relay" ] && other=reverse
    for other_env in "$CONF_DIR/$other.env" "$LEGACY_CONF_DIR/$other.env" "$OLD_CONF_DIR/$other.env"; do
        if [ -f "$other_env" ]; then
            other_listen=$(sed -n 's/^EF_LISTEN=//p' "$other_env" | head -n 1)
            if [ "$other_listen" = "$EF_LISTEN" ]; then
                die "监听端口 $EF_LISTEN 已被 $other 模式占用，换一个端口。"
            fi
        fi
    done
    set_paths "$EF_MODE"
    init_system=$(detect_init)
    # 配置目录是软链时拒绝事务安装（备份/恢复/删除都可能跟随
    # 软链动到目录外文件）；先处理软链再装。
    if [ -L "$CONF_DIR" ]; then
        die "$CONF_DIR 是软链，拒绝在其上安装（防跟随软链改动目录外文件）。请先移除软链再重试，未改动现有服务。"
    fi

    # 安装锁：防两个模式/两次安装并发改同一批文件。锁目录含
    # pid，进程已死视为残留锁自动接管，活着则报错退出。
    lock_dir=/run/edgeforge-install.lock.d
    if [ ! -d /run ] || [ ! -w /run ]; then
        lock_dir=/tmp/edgeforge-install.lock.d
    fi
    if ! mkdir "$lock_dir" 2>/dev/null; then
        lock_pid=$(cat "$lock_dir/pid" 2>/dev/null || echo "")
        case $lock_pid in
            ''|*[!0-9]*) lock_pid="" ;;
        esac
        if [ -n "$lock_pid" ] && kill -0 "$lock_pid" 2>/dev/null; then
            die "已有另一个 EdgeForge 安装正在运行（pid $lock_pid），等它结束再重试。未改动现有服务。"
        fi
        rm -rf "$lock_dir"
        mkdir "$lock_dir" 2>/dev/null \
            || die "无法取得安装锁 $lock_dir，未改动现有服务。"
    fi
    echo $$ > "$lock_dir/pid"
    tmpdir=""; staged_bin=""; backup_dir=""
    commit_started=0; rolling_back=0
    # 退出清理：临时目录/暂存二进制/锁。提交中被信号打断时
    # 先统一回滚再退出，不留半提交状态。
    cleanup_install() {
        [ -n "$tmpdir" ] && rm -rf "$tmpdir"
        [ -n "$staged_bin" ] && rm -f "$staged_bin"
        # 未进提交阶段就失败：备份目录只是清单副本，清理不留残留；
        # 已进提交阶段则由 rollback_install 决定删/留（失败保留）
        if [ -n "$backup_dir" ] && [ "$commit_started" = "0" ]; then
            rm -rf "$backup_dir"
        fi
        rm -rf "$lock_dir"
    }
    on_signal() {
        trap - EXIT INT TERM
        echo "错误：安装被信号打断（$1）。" >&2
        if [ "$rolling_back" = "1" ]; then
            echo "回滚途中被打断，备份保留在 $backup_dir，请手动恢复。" >&2
        elif [ "$commit_started" = "1" ]; then
            rollback_install || true
        else
            echo "尚未进入提交阶段，现有服务未改动。" >&2
        fi
        cleanup_install
        exit 130
    }
    trap cleanup_install EXIT
    trap 'on_signal INT' INT
    trap 'on_signal TERM' TERM

    # 无关进程占用期望协议的监听端口直接报错，绝不静默停杀。
    # 只查本模式要用的协议（tcp 装机不被 UDP 占用误拦，反之亦然）；
    # 本项目同模式服务（三代任一）占用属更新/迁移，放行；
    # 进程信息缺失无法确认时放行到装后精确核对把关。
    # 无 ss/netstat 时此处跳过，装后监听精确核对仍会把关。
    # 本检查只读，旧服务此时仍在运行、未被停。
    occ_protos=""
    [ "$no_tcp" = false ] && occ_protos="$occ_protos tcp"
    [ "$use_udp" = true ] && occ_protos="$occ_protos udp"
    occ_out=""; occ_matcher=""
    if command -v ss >/dev/null 2>&1; then
        occ_out=$(ss -lntup 2>/dev/null || echo ""); occ_matcher=ss_listen_matches
    elif command -v netstat >/dev/null 2>&1; then
        occ_out=$(netstat -lntup 2>/dev/null || echo ""); occ_matcher=netstat_listen_matches
    fi
    if [ -n "$occ_out" ]; then
        for occ_proto in $occ_protos; do
            if printf '%s\n' "$occ_out" | $occ_matcher \
                "$occ_proto" '*' "$EF_LISTEN" '' ''; then
                occ_ours=0; occ_unknown=0
                for occ_name in edgeforge-relay edgeforge-rever \
                    edgeIP-forge-re edge-forge-rela; do
                    occ_rc=0
                    printf '%s\n' "$occ_out" | $occ_matcher \
                        "$occ_proto" '*' "$EF_LISTEN" '' "$occ_name" \
                        || occ_rc=$?
                    [ $occ_rc -eq 0 ] && occ_ours=1
                    [ $occ_rc -eq 2 ] && occ_unknown=1
                done
                if [ $occ_ours -eq 0 ] && [ $occ_unknown -eq 0 ]; then
                    die "监听端口 $EF_LISTEN（$occ_proto）已被其它进程占用，请先释放该端口再安装。未改动现有服务。"
                fi
            fi
        done
    fi

    remote_host=$EF_TARGET
    case $EF_TARGET in
        \[*\]) : ;;
        *:* ) remote_host="[$EF_TARGET]" ;;
    esac

    arch=$(uname -m)
    case $arch in
        x86_64|amd64)   asset=realm-x86_64-unknown-linux-musl.tar.gz ;;
        aarch64|arm64)  asset=realm-aarch64-unknown-linux-musl.tar.gz ;;
        *) die "不支持的架构：$arch（只支持 amd64 / arm64）" ;;
    esac
    if [ "$REALM_VERSION" = "latest" ]; then
        url="https://github.com/zhboner/realm/releases/latest/download/$asset"
    else
        url="https://github.com/zhboner/realm/releases/download/$REALM_VERSION/$asset"
    fi

    # ===== 暂存阶段：下载/校验/解压/生成全部文件，旧服务不动 =====
    tmpdir=$(mktemp -d) || die "无法创建临时目录，未改动现有服务。"
    stage_dir="$tmpdir/stage"; mkdir -p "$stage_dir"
    echo "正在下载 realm（$REALM_VERSION，$asset）…（旧服务保持运行，暂存完成才切换）"
    if command -v curl >/dev/null 2>&1; then
        curl -fL --connect-timeout 15 --max-time 180 --retry 2 --retry-delay 3 -o "$tmpdir/$asset" "$url" \
            || die "下载失败：$url（检查网络，或换 REALM_VERSION=latest 再试）。旧服务未改动。"
    elif command -v wget >/dev/null 2>&1; then
        wget --timeout=30 --tries=2 -O "$tmpdir/$asset" "$url" \
            || die "下载失败：$url（检查网络，或换 REALM_VERSION=latest 再试）。旧服务未改动。"
    else
        die "找不到 curl 或 wget，请先安装其一（Debian/Ubuntu: apt install curl；Alpine: apk add curl）。旧服务未改动。"
    fi
    [ -s "$tmpdir/$asset" ] || die "下载到的文件为空：$url。旧服务未改动。"
    # 校验和：v2.6.2 双架构写死（2026-12-29 下载官方资产计算，TOFU）
    expected_sha=""
    if [ "$REALM_VERSION" = "v2.6.2" ]; then
        case $asset in
            realm-x86_64-*)  expected_sha=bfbeb9fdc46ef66803963d5b22538fe64664517fb57a81a46deaafb66f6bca6c ;;
            realm-aarch64-*) expected_sha=318e1cddfd4b7e32f7abd7649ac80f45b7522e5fad2e8443c030f6ad52ce7519 ;;
        esac
    fi
    if [ -n "$expected_sha" ]; then
        actual_sha=$(sha256_of "$tmpdir/$asset")
        [ -n "$actual_sha" ] || die "找不到 sha256 工具（sha256sum/shasum/openssl），无法校验，拒绝安装。旧服务未改动。"
        [ "$actual_sha" = "$expected_sha" ] \
            || die "realm 校验和不匹配（期望 $expected_sha，实际 $actual_sha），文件可能被掉包，拒绝安装。旧服务未改动。"
        echo "校验和通过（sha256）。"
    else
        echo "警告：REALM_VERSION=$REALM_VERSION 无固定校验和，未做完整性校验，有供应链风险。" >&2
    fi
    command -v tar >/dev/null 2>&1 || die "找不到 tar，请先安装 tar。旧服务未改动。"
    # 解压前清单校验：拒绝绝对路径与 ../ 条目，只取 realm 本体
    tar_list=$(tar -tzf "$tmpdir/$asset") || die "压缩包清单读取失败：$asset。旧服务未改动。"
    realm_member=""
    old_ifs=$IFS; IFS='
'
    for entry in $tar_list; do
        case $entry in
            /*|../*|*/../*|*/..) IFS=$old_ifs; die "压缩包含危险路径条目：$entry，拒绝解压。旧服务未改动。" ;;
            realm|./realm) realm_member=$entry ;;
        esac
    done
    IFS=$old_ifs
    [ -n "$realm_member" ] || die "压缩包里没找到 realm 二进制。旧服务未改动。"
    tar -xzf "$tmpdir/$asset" -C "$tmpdir" "$realm_member" \
        || die "解压失败：$asset（文件可能损坏或不是预期的压缩包）。旧服务未改动。"
    realm_bin=$tmpdir/realm
    [ -s "$realm_bin" ] \
        || die "压缩包里没找到 realm 二进制，或文件为空。旧服务未改动。"
    chmod 0755 "$realm_bin"
    [ -x "$realm_bin" ] || die "realm 二进制不可执行。旧服务未改动。"

    # 暂存二进制放目标同目录（同文件系统，提交时 mv 原子换入；
    # file capability 在暂存文件上先设好，mv 保留 xattr）。
    staged_bin="$bin_mode.new.$$"
    cp "$realm_bin" "$staged_bin" \
        || die "暂存二进制失败（$staged_bin 不可写），旧服务未改动。"
    chmod 0755 "$staged_bin"

    # 沙箱判定（暂存阶段完成，判定结果写进暂存 conf_env）：
    # systemd 固定 DynamicUser；OpenRC 尝试 setcap + nobody
    # （边界：BIN 所在文件系统 nosuid 或进程带 no_new_privs 时
    # file cap 不生效，届时监听验证失败走回滚，不假装沙箱），
    # 不可用/失败明示降级 root（无沙箱），绝不假装已沙箱。
    # 注意文件 capability 与 systemd ambient capability 互斥
    # （带 file cap 的二进制 exec 时 ambient 集被清、
    # NoNewPrivileges 下 file cap 又不生效），故 systemd 路径
    # 清掉暂存二进制上的 file cap；双模式二进制隔离后，
    # 本模式的 cap 操作不再影响另一模式。
    openrc_user=""
    if [ "$init_system" = "systemd" ]; then
        sandbox_mode=systemd-dynamic
        if command -v setcap >/dev/null 2>&1; then
            setcap -r "$staged_bin" >/dev/null 2>&1 || true
        fi
    elif command -v setcap >/dev/null 2>&1 && id nobody >/dev/null 2>&1 \
        && setcap 'cap_net_bind_service=+ep' "$staged_bin" 2>/dev/null \
        && { ! command -v getcap >/dev/null 2>&1 \
             || getcap "$staged_bin" 2>/dev/null | grep -q cap_net_bind_service; } \
        && touch "$log_file" 2>/dev/null \
        && chown nobody "$log_file" 2>/dev/null; then
        sandbox_mode=openrc-nobody
        openrc_user=nobody
        chmod 0640 "$log_file" 2>/dev/null || true
    else
        sandbox_mode=openrc-root
        echo "警告：OpenRC 下 setcap 不可用或失败（缺 libcap 工具、文件系统不支持" >&2
        echo "      file capability，或无 nobody 用户/日志不可写），服务降级为" >&2
        echo "      root 运行、无沙箱。装 libcap 后重跑安装可启用 nobody 低权。" >&2
        if command -v setcap >/dev/null 2>&1; then
            setcap -r "$staged_bin" >/dev/null 2>&1 || true
        fi
    fi

    # 暂存配置/服务文件/短码（内容指向提交后的正式路径）
    cat > "$stage_dir/conf.toml" <<EOF
# EdgeForge $EF_MODE 配置（由 relay.sh 生成，勿手改；改参数请重跑安装）
[log]
level = "warn"

[network]
no_tcp = $no_tcp
use_udp = $use_udp

[[endpoints]]
listen = "$EF_LISTEN_ADDR:$EF_LISTEN"
remote = "$remote_host:$EF_TARGET_PORT"
EOF
    chmod 0644 "$stage_dir/conf.toml"
    cat > "$stage_dir/conf.env" <<EOF
EF_MODE=$EF_MODE
EF_LISTEN=$EF_LISTEN
EF_TARGET=$EF_TARGET
EF_TARGET_PORT=$EF_TARGET_PORT
EF_PROTOCOL=$EF_PROTOCOL
EF_LISTEN_ADDR=$EF_LISTEN_ADDR
EF_SANDBOX=$sandbox_mode
EOF
    chmod 0644 "$stage_dir/conf.env"
    if [ "$init_system" = "systemd" ]; then
        cat > "$stage_dir/service" <<EOF
[Unit]
Description=EdgeForge $EF_MODE (realm)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$bin_mode -c $conf_toml
Restart=on-failure
RestartSec=5s
LimitNOFILE=1048576
# 沙箱：动态低权用户运行；低端口（如 443）靠 ambient capability 绑定，
# 不需要 root。配置 $conf_toml 为 0644，动态用户可读；日志走 journal。
# realm 不写状态文件，故不设 StateDirectory；ProtectSystem=strict 下
# 全文件系统只读（/dev、/proc、/sys 等 API 目录除外）。
# 不加 PrivateUsers：用户命名空间里的 capability 对宿主网络命名空间
# 不生效，会绑不了低端口。不加 SystemCallFilter：未真机验证前不冒
# 误杀 realm 系统调用的风险。
DynamicUser=yes
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectHostname=yes
ProtectClock=yes
ProtectProc=invisible
RemoveIPC=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
UMask=0077

[Install]
WantedBy=multi-user.target
EOF
        chmod 0644 "$stage_dir/service"
    else
        cat > "$stage_dir/service" <<EOF
#!/sbin/openrc-run
# EdgeForge $EF_MODE (realm)
name="$svc_name"
description="EdgeForge $EF_MODE (realm)"
command="$bin_mode"
command_args="-c $conf_toml"
command_background="yes"
# 沙箱：openrc_user=nobody 时以 nobody 低权运行，低端口靠本模式
# 二进制上的 file capability（cap_net_bind_service，暂存时
# setcap 写入）绑定；为空表示 setcap 不可用已降级 root
# （无沙箱，安装时已警告）。双模式二进制隔离，cap 互不影响。
command_user="$openrc_user"
pidfile="/run/$svc_name.pid"
output_log="$log_file"
error_log="$log_file"

depend() {
    need net
    after firewall
}
EOF
        chmod 0755 "$stage_dir/service"
    fi
    write_shortcode_to "$stage_dir/shortcode" \
        || die "暂存短码命令失败，旧服务未改动。"

    # 另一模式隔离准备：旧版双模式共用 $BIN_RELAY。更新 relay
    # 且 reverse 服务仍指向共用二进制时，提交时先把 reverse
    # 迁到自己的 $BIN_REVERSE 副本并改其服务文件指向（不重启
    # reverse，运行中进程不受影响，下次重启走自己的副本）；
    # reverse 服务文件与副本都进备份清单，回滚一并恢复。
    other_svc="edgeforge-$other"
    other_unit="/etc/systemd/system/$other_svc.service"
    other_init="/etc/init.d/$other_svc"
    other_env="$CONF_DIR/$other.env"
    migrate_other=0
    if [ "$EF_MODE" = "relay" ]; then
        for other_file in "$other_unit" "$other_init"; do
            if [ -f "$other_file" ] \
                && grep -q "$BIN_RELAY" "$other_file" 2>/dev/null; then
                migrate_other=1
            fi
        done
    fi
    # 另一模式安装前状态（提交后隔离复查：原本在运行的，
    # 提交后必须仍在运行；迁移动过的还要复验其监听）
    other_state=$(svc_state "$other_svc" "$other_unit" "$other_init")
    other_was_active=${other_state%% *}

    # 本模式三代服务安装前状态（回滚恢复/复验口径）
    had_current_service=0
    [ -f "$unit_file" ] || [ -f "$init_file" ] && had_current_service=1
    had_legacy_service=0
    [ -f "$legacy_unit_file" ] || [ -f "$legacy_init_file" ] && had_legacy_service=1
    had_old_service=0
    [ -f "$old_unit_file" ] || [ -f "$old_init_file" ] && had_old_service=1
    current_state=$(svc_state "$svc_name" "$unit_file" "$init_file")
    current_was_active=${current_state%% *}
    current_was_enabled=${current_state##* }
    legacy_state=$(svc_state "$legacy_svc_name" "$legacy_unit_file" "$legacy_init_file")
    legacy_was_active=${legacy_state%% *}
    legacy_was_enabled=${legacy_state##* }
    old_state=$(svc_state "$old_svc_name" "$old_unit_file" "$old_init_file")
    old_was_active=${old_state%% *}
    old_was_enabled=${old_state##* }
    if [ $had_legacy_service -eq 1 ]; then
        echo "检测到 edgeIP-forge 一代 $EF_MODE 服务，提交时将停掉并迁移为现行 edgeforge 服务（暂存已完成才停）。"
    fi
    if [ $had_old_service -eq 1 ]; then
        echo "检测到 edge-forge 一代 $EF_MODE 服务，提交时将停掉并迁移为现行 edgeforge 服务（暂存已完成才停）。"
    fi

    # ===== 提交阶段：备份清单 → 换文件 → 启用/重启 → 复验 =====
    # 任一步失败 fail_commit 统一回滚并复验，报告回滚实情。
    mkdir -p "$CONF_DIR" || die "无法创建 $CONF_DIR，旧服务未改动。"
    backup_dir="$CONF_DIR/.backup-$EF_MODE"
    rm -rf "$backup_dir"; mkdir -p "$backup_dir" \
        || die "无法创建备份目录 $backup_dir，旧服务未改动。"
    : > "$backup_dir/manifest"
    backup_record bin-mode "$bin_mode"
    backup_record conf-toml "$conf_toml"
    backup_record conf-env "$conf_env"
    backup_record unit "$unit_file"
    backup_record init "$init_file"
    backup_record shortcode "$SHORTCODE"
    backup_record legacy-unit "$legacy_unit_file"
    backup_record legacy-init "$legacy_init_file"
    backup_record legacy-toml "$LEGACY_CONF_DIR/$EF_MODE.toml"
    backup_record legacy-env "$LEGACY_CONF_DIR/$EF_MODE.env"
    backup_record old-unit "$old_unit_file"
    backup_record old-init "$old_init_file"
    backup_record old-toml "$OLD_CONF_DIR/$EF_MODE.toml"
    backup_record old-env "$OLD_CONF_DIR/$EF_MODE.env"
    backup_record logrotate "/etc/logrotate.d/$svc_name"
    if [ "$EF_MODE" = "relay" ]; then
        # 迁移可能改 reverse 服务文件并新建其二进制副本
        backup_record other-unit "$other_unit"
        backup_record other-init "$other_init"
        backup_record other-bin "$BIN_REVERSE"
    else
        # reverse 提交后可能清理无人引用的共用旧二进制
        backup_record shared-bin "$BIN_RELAY"
    fi
    echo "暂存完成，开始提交（停旧服务、换文件、重启并复验）…"
    commit_started=1

    # 另一模式迁移（先于覆盖共用二进制）：副本 + 改指向，
    # 不重启另一模式；其 file capability 按其沙箱口径补/清。
    if [ $migrate_other -eq 1 ]; then
        [ -f "$BIN_RELAY" ] \
            || fail_commit "reverse 服务指向共用二进制 $BIN_RELAY 但该文件不存在，无法迁移隔离。"
        cp -p "$BIN_RELAY" "$BIN_REVERSE.migrate.$$" \
            || fail_commit "迁移 reverse 二进制副本失败。"
        chmod 0755 "$BIN_REVERSE.migrate.$$"
        mv "$BIN_REVERSE.migrate.$$" "$BIN_REVERSE" \
            || fail_commit "迁移 reverse 二进制副本失败。"
        if command -v setcap >/dev/null 2>&1; then
            if [ "$init_system" != "systemd" ] \
                && [ "$(env_get "$other_env" EF_SANDBOX)" = "openrc-nobody" ]; then
                setcap 'cap_net_bind_service=+ep' "$BIN_REVERSE" 2>/dev/null \
                    || fail_commit "迁移后给 reverse 二进制 setcap 失败。"
            else
                setcap -r "$BIN_REVERSE" >/dev/null 2>&1 || true
            fi
        fi
        for other_file in "$other_unit" "$other_init"; do
            if [ -f "$other_file" ] && grep -q "$BIN_RELAY" "$other_file"; then
                sed "s|$BIN_RELAY|$BIN_REVERSE|g" "$other_file" \
                    > "$other_file.migrate.$$" \
                    || fail_commit "改写 reverse 服务文件指向失败：$other_file"
                case $other_file in
                    */init.d/*) chmod 0755 "$other_file.migrate.$$" ;;
                    *) chmod 0644 "$other_file.migrate.$$" ;;
                esac
                mv "$other_file.migrate.$$" "$other_file" \
                    || fail_commit "改写 reverse 服务文件指向失败：$other_file"
            fi
        done
        if [ "$init_system" = "systemd" ]; then
            systemctl daemon-reload >/dev/null 2>&1 \
                || fail_commit "迁移 reverse 后 systemctl daemon-reload 失败。"
        fi
        echo "已把 reverse 迁到独立二进制 $BIN_REVERSE（未重启 reverse，运行中进程不受影响）。"
    fi

    # 停并删除同模式旧代服务（文件已进备份清单，回滚可恢复）
    remove_one_service "$legacy_svc_name" "$legacy_unit_file" "$legacy_init_file"
    rm -f "$LEGACY_CONF_DIR/$EF_MODE.toml" "$LEGACY_CONF_DIR/$EF_MODE.env"
    remove_one_service "$old_svc_name" "$old_unit_file" "$old_init_file"
    rm -f "$OLD_CONF_DIR/$EF_MODE.toml" "$OLD_CONF_DIR/$EF_MODE.env"

    # 换入暂存文件（mv 原子换二进制，运行中旧进程不受影响，
    # 重启后才走新二进制/新配置）
    mv "$staged_bin" "$bin_mode" \
        || fail_commit "换入新二进制 $bin_mode 失败。"
    staged_bin=""
    cp "$stage_dir/conf.toml" "$conf_toml" \
        || fail_commit "写入配置 $conf_toml 失败。"
    chmod 0644 "$conf_toml"
    cp "$stage_dir/conf.env" "$conf_env" \
        || fail_commit "写入配置 $conf_env 失败。"
    chmod 0644 "$conf_env"
    if [ "$init_system" = "systemd" ]; then
        cp "$stage_dir/service" "$unit_file" \
            || fail_commit "写入服务文件 $unit_file 失败。"
        chmod 0644 "$unit_file"
        rm -f "$init_file"
        systemctl daemon-reload >/dev/null 2>&1 \
            || fail_commit "systemctl daemon-reload 失败。"
        svc_enable "$svc_name" \
            || fail_commit "启用服务 $svc_name 失败。"
        svc_restart "$svc_name" \
            || fail_commit "服务 $svc_name 启动失败，请看日志：journalctl -u $svc_name -n 50"
    else
        cp "$stage_dir/service" "$init_file" \
            || fail_commit "写入服务文件 $init_file 失败。"
        chmod 0755 "$init_file"
        rm -f "$unit_file"
        svc_enable "$svc_name" \
            || fail_commit "启用服务 $svc_name 失败（rc-update add）。"
        svc_restart "$svc_name" \
            || fail_commit "服务 $svc_name 启动失败，请看日志：$log_file"
    fi
    cp "$stage_dir/shortcode" "$SHORTCODE" \
        || fail_commit "写入短码命令 $SHORTCODE 失败。"
    chmod 0755 "$SHORTCODE"

    # 验监听：服务 active 且协议×地址×端口×本服务进程精确
    # 命中才算验证通过；验不了报未验证并回滚，绝不只看端口。
    verify_rc=0
    verify_service_listen "$svc_name" "$conf_env" "$bin_comm" || verify_rc=$?
    if [ $verify_rc -ne 0 ]; then
        if [ "$init_system" = "systemd" ]; then
            echo "日志：journalctl -u $svc_name -n 50" >&2
        else
            echo "日志：$log_file" >&2
        fi
        if [ $verify_rc -eq 2 ]; then
            fail_commit "监听未验证：无法精确核对协议/地址/进程（缺 ss/netstat 进程信息且 procfs 核对不了），不报成功。装 iproute2（ss）后重试。"
        else
            fail_commit "服务未按期望协议/地址在端口 $EF_LISTEN 监听（或监听进程不是本服务）。"
        fi
    fi

    # 隔离复查：另一模式原本在运行的，提交后必须仍在运行；
    # 迁移动过其二进制/服务文件的，还要复验其监听。
    if [ "$other_was_active" = "active" ]; then
        if ! svc_is_active "$other_svc"; then
            fail_commit "另一模式 $other 服务原本在运行，提交后却已停止（隔离被破坏）。"
        fi
        if [ $migrate_other -eq 1 ]; then
            other_rc=0
            verify_service_listen "$other_svc" "$other_env" edgeforge-rever \
                || other_rc=$?
            # 迁移未重启 reverse，运行中进程 comm 仍是旧共用
            # 二进制名；按新名验不过时按旧名再验，任一精确
            # 命中算通过，都不命中才算隔离复验失败。
            if [ $other_rc -ne 0 ]; then
                other_rc=0
                verify_service_listen "$other_svc" "$other_env" edgeforge-relay \
                    || other_rc=$?
            fi
            [ $other_rc -eq 0 ] \
                || fail_commit "迁移后 reverse 服务监听复验不通过（rc=$other_rc），隔离未确认。"
            echo "隔离复验通过：reverse 仍在运行且监听精确核对一致（未重启）。"
        else
            echo "隔离复查通过：另一模式 $other 服务仍在运行，未被本次安装影响。"
        fi
    fi

    # 提交成功收尾：删旧代短码、清理无人引用的共用旧二进制、
    # 写 logrotate、删备份。收尾失败只警告不回滚已验证的安装，
    # 但如实说明残留。
    rm -f "$LEGACY_SHORTCODE" "$OLD_SHORTCODE"
    if [ "$EF_MODE" = "reverse" ] && [ -f "$BIN_RELAY" ] \
        && [ ! -f "/etc/systemd/system/edgeforge-relay.service" ] \
        && [ ! -f "/etc/init.d/edgeforge-relay" ]; then
        if rm -f "$BIN_RELAY"; then
            echo "已清理旧版共用二进制 $BIN_RELAY（relay 模式未安装、无服务引用；reverse 已用独立二进制 $BIN_REVERSE）。"
        else
            echo "警告：旧版共用二进制 $BIN_RELAY 清理失败，残留文件不影响 reverse，可手动删除。" >&2
        fi
    fi
    if [ "$init_system" != "systemd" ] && [ -d /etc/logrotate.d ]; then
        cat > "/etc/logrotate.d/$svc_name" <<EOF || echo "警告：logrotate 配置写入失败，日志轮转未生效（服务本身已验证运行）。" >&2
$log_file {
    weekly
    rotate 4
    size 5M
    missingok
    notifempty
    copytruncate
}
EOF
    fi
    rm -rf "$backup_dir"
    commit_started=0
    trap - EXIT INT TERM
    cleanup_install

    echo ""
    if [ "$EF_MODE" = "reverse" ]; then
        echo "安装成功：EdgeForge 自建 CF 反代已启动，监听已精确验证（协议/地址/端口/进程，relay $EF_VERSION）"
        echo "  入口地址：本机公网 IP:$EF_LISTEN（监听端口 $EF_LISTEN，TCP）"
        echo "  目标 Cloudflare：$EF_TARGET:$EF_TARGET_PORT"
        echo "  查看信息：edgeforge"
        echo "  卸载命令：edgeforge uninstall"
        echo ""
        echo "Surge 节点行改法（隧道节点 XHTTP / WS）："
        echo "  地址换成这台入口机的公网 IP，端口换成 $EF_LISTEN，"
        echo "  SNI / Host 保持你的隧道域名不变，其余参数全部不变。"
        echo "  链路：手机 -> 本机入口 -> Cloudflare -> 隧道 -> 落地 VPS。"
    else
        echo "安装成功：EdgeForge 中转已启动，监听已精确验证（协议/地址/端口/进程，relay $EF_VERSION）"
        echo "  入口地址：本机公网 IP:$EF_LISTEN（监听端口 $EF_LISTEN，模式：$EF_PROTOCOL）"
        echo "  转发目标：$EF_TARGET:$EF_TARGET_PORT"
        echo "  查看信息：edgeforge"
        echo "  卸载命令：edgeforge uninstall"
        echo ""
        echo "Surge 使用提示："
        echo "  把现有节点的服务器地址改成这台入口机的 IP、端口改成 $EF_LISTEN，"
        echo "  其余参数全部不变，节点就会经这台机器转发。"
        echo "  UDP 类节点（如 Hysteria2 / TUIC / MASQUE）要求 EF_PROTOCOL 含 udp（udp 或 both），"
        echo "  当前为 $EF_PROTOCOL。"
    fi
    case $sandbox_mode in
        systemd-dynamic) echo "  运行身份：systemd DynamicUser 低权沙箱（沙箱未真机验证）。" ;;
        openrc-nobody)   echo "  运行身份：OpenRC nobody 低权 + setcap 绑低端口（未真机验证）。" ;;
        openrc-root)     echo "  运行身份：OpenRC root（setcap 不可用已降级，无沙箱，见上警告）。" ;;
    esac
    echo "  二进制：$bin_mode（双模式各一份，更新本模式不影响另一模式）。"
    echo "  NAT 小鸡提醒：监听端口必须用商家映射给你的端口，"
    echo "  并确认商家面板 / 系统防火墙已放行 $EF_LISTEN（both 时 TCP 和 UDP 都要放行）。"
}

case $ACTION in
    install)   do_install ;;
    uninstall) do_uninstall ;;
    info)      do_info ;;
    version)   echo "EdgeForge relay $EF_VERSION" ;;
    *)
        echo "错误：ACTION 不合法：$ACTION（只能是 install / uninstall / info / version）" >&2
        usage >&2
        exit 1
        ;;
esac
