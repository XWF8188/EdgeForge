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

set -eu

EF_VERSION=0.3.1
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

service_status() {  # $1=模式名（新服务优先，没有再看旧版服务）
    set_paths "$1"
    status_of_svc "$svc_name" "$unit_file" "$init_file" \
        || status_of_svc "$legacy_svc_name" "$legacy_unit_file" "$legacy_init_file" \
        || status_of_svc "$old_svc_name" "$old_unit_file" "$old_init_file" \
        || echo "未安装"
}

show_one() {  # $1=模式名 $2=标题
    set_paths "$1"
    if [ ! -f "$conf_env" ] && [ -f "$legacy_conf_env" ]; then
        # edgeIP-forge 一代安装：读其目录配置
        conf_env=$legacy_conf_env
        conf_toml=$legacy_conf_toml
    fi
    if [ ! -f "$conf_env" ] && [ -f "$old_conf_env" ]; then
        # edge-forge 一代安装：读其目录配置
        conf_env=$old_conf_env
        conf_toml=$old_conf_toml
    fi
    if [ ! -f "$conf_env" ]; then
        echo "$2：未安装"
        return 0
    fi
    echo "$2："
    case $conf_env in
        "$LEGACY_CONF_DIR"/*) echo "  安装代际：edgeIP-forge 一代（旧版）" ;;
        "$OLD_CONF_DIR"/*)    echo "  安装代际：edge-forge 一代（旧版）" ;;
        *)                    echo "  安装代际：edgeforge（现行）" ;;
    esac
    echo "  监听端口：$(env_get "$conf_env" EF_LISTEN)"
    echo "  转发目标：$(env_get "$conf_env" EF_TARGET):$(env_get "$conf_env" EF_TARGET_PORT)"
    echo "  转发协议：$(env_get "$conf_env" EF_PROTOCOL)"
    echo "  服务状态：$(service_status "$1")"
    sandbox=$(env_get "$conf_env" EF_SANDBOX)
    case $sandbox in
        systemd-dynamic) echo "  运行身份：systemd DynamicUser 低权沙箱" ;;
        openrc-nobody)   echo "  运行身份：OpenRC nobody + setcap 低权" ;;
        openrc-root)     echo "  运行身份：OpenRC root（setcap 不可用已降级，无沙箱）" ;;
        *)               echo "  运行身份：未记录（旧版安装，沙箱状态未知）" ;;
    esac
    echo "  配置文件：$conf_toml"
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
    remove_service relay
    remove_service reverse
    safe_rm_dir "$CONF_DIR"; safe_rm_dir "$LEGACY_CONF_DIR"; safe_rm_dir "$OLD_CONF_DIR"
    rm -f /etc/logrotate.d/edgeforge-relay /etc/logrotate.d/edgeforge-reverse \
        /etc/logrotate.d/edgeIP-forge-relay /etc/logrotate.d/edgeIP-forge-reverse \
        /etc/logrotate.d/edge-forge-relay /etc/logrotate.d/edge-forge-reverse \
        /var/log/edgeforge-relay.log /var/log/edgeforge-reverse.log \
        /var/log/edgeIP-forge-relay.log /var/log/edgeIP-forge-reverse.log \
        /var/log/edge-forge-relay.log /var/log/edge-forge-reverse.log
    rm -f "$BIN" "$SHORTCODE" "$LEGACY_BIN" "$LEGACY_SHORTCODE" \
        "$OLD_BIN" "$OLD_SHORTCODE"
    # 删除后逐项复查，残留即报错退出，绝不静默报成功
    residual=""
    for f in "$CONF_DIR" "$LEGACY_CONF_DIR" "$OLD_CONF_DIR" "$BIN" "$SHORTCODE" \
        "$LEGACY_BIN" "$LEGACY_SHORTCODE" "$OLD_BIN" "$OLD_SHORTCODE" \
        /etc/systemd/system/edgeforge-relay.service /etc/systemd/system/edgeforge-reverse.service \
        /etc/systemd/system/edgeIP-forge-relay.service /etc/systemd/system/edgeIP-forge-reverse.service \
        /etc/systemd/system/edge-forge-relay.service /etc/systemd/system/edge-forge-reverse.service \
        /etc/init.d/edgeforge-relay /etc/init.d/edgeforge-reverse \
        /etc/init.d/edgeIP-forge-relay /etc/init.d/edgeIP-forge-reverse \
        /etc/init.d/edge-forge-relay /etc/init.d/edge-forge-reverse; do
        [ -e "$f" ] || [ -L "$f" ] && residual="$residual $f"
    done
    [ -z "$residual" ] || die "卸载未删干净，残留：$residual（请手动检查权限后重试）"
    echo "已卸载 EdgeForge 全部部署（三代服务/配置目录/二进制/短码/logrotate/日志已删除并复查无残留，其它文件未动）。"
}

# 短码命令自包含：info 显示两种部署，uninstall 删全部
write_shortcode() {
    cat > "$SHORTCODE" <<'SHORTCODE_EOF'
#!/bin/sh
# EdgeForge 短码命令
#   edgeforge            查看中转 / 反代部署信息
#   edgeforge uninstall  卸载全部（只删本项目文件/服务）
set -eu
EF_VERSION=0.3.1
BIN=/usr/local/bin/edgeforge-relay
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
status_of() {
    status_of_svc "edgeforge-$1" \
        || status_of_svc "edgeIP-forge-$1" \
        || status_of_svc "edge-forge-$1" \
        || echo "未安装"
}
show_one() {
    env_file="$CONF_DIR/$1.env"
    conf_dir=$CONF_DIR
    if [ ! -f "$env_file" ] && [ -f "$LEGACY_CONF_DIR/$1.env" ]; then
        env_file="$LEGACY_CONF_DIR/$1.env"
        conf_dir=$LEGACY_CONF_DIR
    fi
    if [ ! -f "$env_file" ] && [ -f "$OLD_CONF_DIR/$1.env" ]; then
        env_file="$OLD_CONF_DIR/$1.env"
        conf_dir=$OLD_CONF_DIR
    fi
    if [ ! -f "$env_file" ]; then echo "$2：未安装"; return 0; fi
    echo "$2："
    case $conf_dir in
        "$LEGACY_CONF_DIR") echo "  安装代际：edgeIP-forge 一代（旧版）" ;;
        "$OLD_CONF_DIR")    echo "  安装代际：edge-forge 一代（旧版）" ;;
        *)                  echo "  安装代际：edgeforge（现行）" ;;
    esac
    echo "  监听端口：$(env_get "$env_file" EF_LISTEN)"
    echo "  转发目标：$(env_get "$env_file" EF_TARGET):$(env_get "$env_file" EF_TARGET_PORT)"
    echo "  转发协议：$(env_get "$env_file" EF_PROTOCOL)"
    echo "  服务状态：$(status_of "$1")"
    sandbox=$(env_get "$env_file" EF_SANDBOX)
    case $sandbox in
        systemd-dynamic) echo "  运行身份：systemd DynamicUser 低权沙箱" ;;
        openrc-nobody)   echo "  运行身份：OpenRC nobody + setcap 低权" ;;
        openrc-root)     echo "  运行身份：OpenRC root（setcap 不可用已降级，无沙箱）" ;;
        *)               echo "  运行身份：未记录（旧版安装，沙箱状态未知）" ;;
    esac
    echo "  配置文件：$conf_dir/$1.toml"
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
        rm -f "$BIN" "$LEGACY_BIN" "$LEGACY_SHORTCODE" "$OLD_BIN" "$OLD_SHORTCODE"
        residual=""
        for f in "$CONF_DIR" "$LEGACY_CONF_DIR" "$OLD_CONF_DIR" "$BIN" \
            "$LEGACY_BIN" "$LEGACY_SHORTCODE" "$OLD_BIN" "$OLD_SHORTCODE" \
            /etc/systemd/system/edgeforge-relay.service /etc/systemd/system/edgeforge-reverse.service \
            /etc/systemd/system/edgeIP-forge-relay.service /etc/systemd/system/edgeIP-forge-reverse.service \
            /etc/systemd/system/edge-forge-relay.service /etc/systemd/system/edge-forge-reverse.service \
            /etc/init.d/edgeforge-relay /etc/init.d/edgeforge-reverse \
            /etc/init.d/edgeIP-forge-relay /etc/init.d/edgeIP-forge-reverse \
            /etc/init.d/edge-forge-relay /etc/init.d/edge-forge-reverse; do
            if [ -e "$f" ] || [ -L "$f" ]; then residual="$residual $f"; fi
        done
        if [ -n "$residual" ]; then
            echo "错误：卸载未删干净，残留：$residual（请手动检查权限后重试）" >&2; exit 1
        fi
        echo "已卸载 EdgeForge 全部部署（三代服务/配置目录/二进制/短码/logrotate/日志已删除并复查无残留，其它文件未动）。"
        exec rm -f "$SHORTCODE"
        ;;
    *)
        echo "用法：edgeforge（查看信息） / edgeforge uninstall（卸载全部） / edgeforge version" >&2
        exit 1
        ;;
esac
SHORTCODE_EOF
    chmod 0755 "$SHORTCODE"
}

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
    # 两代旧版同模式服务先停掉删掉，避免新旧抢同一监听端口（明示，不静默）
    set_paths "$EF_MODE"
    if [ -f "$legacy_unit_file" ] || [ -f "$legacy_init_file" ]; then
        echo "检测到 edgeIP-forge 一代 $EF_MODE 服务，将停掉并迁移为现行 edgeforge 服务。"
    fi
    if [ -f "$old_unit_file" ] || [ -f "$old_init_file" ]; then
        echo "检测到 edge-forge 一代 $EF_MODE 服务，将停掉并迁移为现行 edgeforge 服务。"
    fi
    remove_one_service "$legacy_svc_name" "$legacy_unit_file" "$legacy_init_file"
    rm -f "$LEGACY_CONF_DIR/$EF_MODE.toml" "$LEGACY_CONF_DIR/$EF_MODE.env"
    remove_one_service "$old_svc_name" "$old_unit_file" "$old_init_file"
    rm -f "$OLD_CONF_DIR/$EF_MODE.toml" "$OLD_CONF_DIR/$EF_MODE.env"
    # 无关进程占用监听端口（TCP/UDP 都查）直接报错，绝不静默停杀
    if command -v ss >/dev/null 2>&1; then
        if ss -lntu 2>/dev/null | grep -q ":$EF_LISTEN[[:space:]]"; then
            # 本项目现行同模式服务占用属更新重装，放行（稍后重启服务）
            if [ ! -f "$unit_file" ] && [ ! -f "$init_file" ]; then
                die "监听端口 $EF_LISTEN 已被其它进程占用，请先释放该端口再安装。"
            fi
        fi
    elif command -v netstat >/dev/null 2>&1; then
        if netstat -lntu 2>/dev/null | grep -q ":$EF_LISTEN[[:space:]]"; then
            if [ ! -f "$unit_file" ] && [ ! -f "$init_file" ]; then
                die "监听端口 $EF_LISTEN 已被其它进程占用，请先释放该端口再安装。"
            fi
        fi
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
    init_system=$(detect_init)

    tmpdir=$(mktemp -d)
    # shellcheck disable=SC2064
    trap "rm -rf '$tmpdir'" EXIT INT TERM
    echo "正在下载 realm（$REALM_VERSION，$asset）..."
    if command -v curl >/dev/null 2>&1; then
        curl -fL --connect-timeout 15 --max-time 180 --retry 2 --retry-delay 3 -o "$tmpdir/$asset" "$url" \
            || die "下载失败：$url（检查网络，或换 REALM_VERSION=latest 再试）"
    elif command -v wget >/dev/null 2>&1; then
        wget --timeout=30 --tries=2 -O "$tmpdir/$asset" "$url" \
            || die "下载失败：$url（检查网络，或换 REALM_VERSION=latest 再试）"
    else
        die "找不到 curl 或 wget，请先安装其一（Debian/Ubuntu: apt install curl；Alpine: apk add curl）。"
    fi
    [ -s "$tmpdir/$asset" ] || die "下载到的文件为空：$url"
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
        [ -n "$actual_sha" ] || die "找不到 sha256 工具（sha256sum/shasum/openssl），无法校验，拒绝安装。"
        [ "$actual_sha" = "$expected_sha" ] \
            || die "realm 校验和不匹配（期望 $expected_sha，实际 $actual_sha），文件可能被掉包，拒绝安装。"
        echo "校验和通过（sha256）。"
    else
        echo "警告：REALM_VERSION=$REALM_VERSION 无固定校验和，未做完整性校验，有供应链风险。" >&2
    fi
    command -v tar >/dev/null 2>&1 || die "找不到 tar，请先安装 tar。"
    # 解压前清单校验：拒绝绝对路径与 ../ 条目，只取 realm 本体
    tar_list=$(tar -tzf "$tmpdir/$asset") || die "压缩包清单读取失败：$asset"
    realm_member=""
    old_ifs=$IFS; IFS='
'
    for entry in $tar_list; do
        case $entry in
            /*|../*|*/../*|*/..) IFS=$old_ifs; die "压缩包含危险路径条目：$entry，拒绝解压。" ;;
            realm|./realm) realm_member=$entry ;;
        esac
    done
    IFS=$old_ifs
    [ -n "$realm_member" ] || die "压缩包里没找到 realm 二进制。"
    tar -xzf "$tmpdir/$asset" -C "$tmpdir" "$realm_member" \
        || die "解压失败：$asset（文件可能损坏或不是预期的压缩包）"
    realm_bin=$tmpdir/realm
    [ -n "$realm_bin" ] && [ -s "$realm_bin" ] \
        || die "压缩包里没找到 realm 二进制，或文件为空。"
    chmod 0755 "$realm_bin"
    [ -x "$realm_bin" ] || die "realm 二进制不可执行。"

    set_paths "$EF_MODE"
    mkdir -p "$CONF_DIR"
    # 失败回滚备份：旧 BIN/conf/unit 先存好，验证失败自动恢复
    backup_dir="$CONF_DIR/.backup-$EF_MODE"
    rm -rf "$backup_dir"; mkdir -p "$backup_dir"
    had_old=0
    for f in "$BIN" "$conf_toml" "$conf_env" "$unit_file" "$init_file"; do
        if [ -f "$f" ]; then cp -p "$f" "$backup_dir/" && had_old=1; fi
    done
    cat > "$conf_toml" <<EOF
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
    chmod 0644 "$conf_toml"

    cp "$realm_bin" "$BIN.tmp"
    chmod 0755 "$BIN.tmp"
    mv "$BIN.tmp" "$BIN"

    # 沙箱判定：systemd 固定 DynamicUser；OpenRC 尝试 setcap + nobody
    # （边界：BIN 所在文件系统 nosuid 或进程带 no_new_privs 时 file cap
    # 不生效，届时监听验证失败走回滚，不会假装沙箱成功），
    # 不可用/失败明示降级 root（无沙箱），绝不假装已沙箱。
    # 注意文件 capability 与 systemd ambient capability 互斥（带 file cap 的
    # 二进制 exec 时 ambient 集被清、NoNewPrivileges 下 file cap 又不生效），
    # 故 systemd 路径先清掉 BIN 上可能残留的 file cap（旧 OpenRC 装过时）。
    openrc_user=""
    if [ "$init_system" = "systemd" ]; then
        sandbox_mode=systemd-dynamic
        if command -v setcap >/dev/null 2>&1; then
            setcap -r "$BIN" >/dev/null 2>&1 || true
        fi
    elif command -v setcap >/dev/null 2>&1 && id nobody >/dev/null 2>&1 \
        && setcap 'cap_net_bind_service=+ep' "$BIN" 2>/dev/null \
        && { ! command -v getcap >/dev/null 2>&1 \
             || getcap "$BIN" 2>/dev/null | grep -q cap_net_bind_service; } \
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
            setcap -r "$BIN" >/dev/null 2>&1 || true
        fi
    fi
    cat > "$conf_env" <<EOF
EF_MODE=$EF_MODE
EF_LISTEN=$EF_LISTEN
EF_TARGET=$EF_TARGET
EF_TARGET_PORT=$EF_TARGET_PORT
EF_PROTOCOL=$EF_PROTOCOL
EF_LISTEN_ADDR=$EF_LISTEN_ADDR
EF_SANDBOX=$sandbox_mode
EOF
    chmod 0644 "$conf_env"

    if [ "$init_system" = "systemd" ]; then
        cat > "$unit_file" <<EOF
[Unit]
Description=EdgeForge $EF_MODE (realm)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$BIN -c $conf_toml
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
        systemctl daemon-reload
        systemctl enable "$svc_name" >/dev/null
        systemctl restart "$svc_name" \
            || die "服务启动失败，请看日志：journalctl -u $svc_name -n 50"
    else
        cat > "$init_file" <<EOF
#!/sbin/openrc-run
# EdgeForge $EF_MODE (realm)
name="$svc_name"
description="EdgeForge $EF_MODE (realm)"
command="$BIN"
command_args="-c $conf_toml"
command_background="yes"
# 沙箱：openrc_user=nobody 时以 nobody 低权运行，低端口靠 BIN 上的
# file capability（cap_net_bind_service，安装时 setcap 写入）绑定；
# 为空表示 setcap 不可用已降级 root（无沙箱，安装时已警告）。
command_user="$openrc_user"
pidfile="/run/$svc_name.pid"
output_log="$log_file"
error_log="$log_file"

depend() {
    need net
    after firewall
}
EOF
        chmod 0755 "$init_file"
        rc-update add "$svc_name" default >/dev/null
        rc-service "$svc_name" restart \
            || die "服务启动失败，请看日志：$log_file"
    fi

    # 验监听：服务 active 且端口真在监听，失败回滚旧版
    verify_ok=0
    tries=0
    while [ $tries -lt 5 ]; do
        tries=$((tries+1))
        if [ "$init_system" = "systemd" ]; then
            systemctl is-active "$svc_name" >/dev/null 2>&1 || { sleep 1; continue; }
        else
            rc-service "$svc_name" status >/dev/null 2>&1 || { sleep 1; continue; }
        fi
        if command -v ss >/dev/null 2>&1; then
            if ss -lntu 2>/dev/null | grep -q ":$EF_LISTEN[[:space:]]"; then verify_ok=1; break; fi
        elif command -v netstat >/dev/null 2>&1; then
            if netstat -lntu 2>/dev/null | grep -q ":$EF_LISTEN[[:space:]]"; then verify_ok=1; break; fi
        else
            echo "警告：无 ss/netstat，无法验证监听端口，仅确认服务 active。" >&2
            verify_ok=1; break
        fi
        sleep 1
    done
    if [ $verify_ok -ne 1 ]; then
        echo "错误：服务未在端口 $EF_LISTEN 监听，尝试回滚。" >&2
        if [ "$init_system" = "systemd" ]; then
            echo "日志：journalctl -u $svc_name -n 50" >&2
        else
            echo "日志：$log_file" >&2
        fi
        if [ $had_old -eq 1 ]; then
            for f in "$BIN" "$conf_toml" "$conf_env" "$unit_file" "$init_file"; do
                base=$(basename "$f")
                if [ -f "$backup_dir/$base" ]; then
                    cp -p "$backup_dir/$base" "$f"
                else
                    # 旧装没有此文件（如旧版无 unit/init 之一）：删掉本次
                    # 新写的，避免新沙箱 unit 配旧配置残留
                    rm -f "$f"
                fi
            done
            # file capability 不随 cp -p 备份/恢复：OpenRC 回滚后给恢复的
            # BIN 补回 cap，否则旧 nobody 服务绑不了低端口。systemd 路径
            # 反之清 cap，避免 file cap 清掉 ambient 集（见安装处注释）。
            if [ "$init_system" = "systemd" ]; then
                if command -v setcap >/dev/null 2>&1 && [ -f "$BIN" ]; then
                    setcap -r "$BIN" >/dev/null 2>&1 || true
                fi
            elif command -v setcap >/dev/null 2>&1 && [ -f "$BIN" ]; then
                setcap 'cap_net_bind_service=+ep' "$BIN" >/dev/null 2>&1 || true
            fi
            if [ "$init_system" = "systemd" ]; then
                systemctl daemon-reload >/dev/null 2>&1 || true
                systemctl restart "$svc_name" >/dev/null 2>&1 || true
            else
                rc-service "$svc_name" restart >/dev/null 2>&1 || true
            fi
            echo "已回滚到旧版配置并重启。" >&2
        else
            remove_one_service "$svc_name" "$unit_file" "$init_file"
            echo "无旧版可回滚，已停掉失败的服务。" >&2
        fi
        die "安装未通过监听验证，已处理回滚，请看上面日志指引排查。"
    fi
    rm -rf "$backup_dir"
    # OpenRC 日志轮转（logrotate 存在时生效，Alpine 需 apk add logrotate）
    if [ "$init_system" != "systemd" ] && [ -d /etc/logrotate.d ]; then
        cat > "/etc/logrotate.d/$svc_name" <<EOF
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

    write_shortcode
    rm -f "$LEGACY_SHORTCODE" "$OLD_SHORTCODE"
    trap - EXIT INT TERM
    rm -rf "$tmpdir"

    echo ""
    if [ "$EF_MODE" = "reverse" ]; then
        echo "安装成功：EdgeForge 自建 CF 反代已启动（relay $EF_VERSION）"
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
        echo "安装成功：EdgeForge 中转已启动（relay $EF_VERSION）"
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
