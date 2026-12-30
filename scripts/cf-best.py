#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
cf-best.py — EdgeForge 测速脚本（Python 3 标准库，Windows/macOS/Linux 通用）

六个模式：
  1) CF 多地区优选（默认）：扫 Cloudflare 官方 IPv4 段，按实际落点机房（colo）
     分组排名（日本首选，另有韩国/香港/台湾/新加坡/荷兰/德国/英国/法国/美国/加拿大/澳大利亚，共十二地区），输出优选 IP 名单报告。
     原理：优选 IP 必须是 CF 官方 IP；节点地址填 IP，SNI/Host 填你的隧道域名。
     加 --ipv6（默认关）时在 IPv4 之外加扫官方 IPv6 段（抽样封顶，耗时更长），
     端口与 IPv4 同一套 CF HTTPS 端口；IPv6 结果写 [地址]:端口，
     需节点/客户端支持 IPv6，落点同样由运营商路由决定、不承诺地区命中。
  2) DMIT 机房测速（--dmit，想买 DMIT 时选机房/线路用）：测东京 TYO Pro、
     香港 HKG Pro、洛杉矶 LAX Pro / LAX EB 四目标的延迟与丢包。Pro 为
     CN2 GIA 优化线路（各目标口径见报告线路说明），EB 为联通 AS9929 +
     移动 CMIN2（电信跨网）。ping 优先、ping 无结果才降级 TCP 连接测时。
  3) RackNerd 机房测速（--racknerd，想买 RackNerd 时选机房用）：测洛杉矶
     DC-03（主推）/ 洛杉矶 DC-02 / 圣何塞 / 西雅图四机房 Looking Glass 服务器的
     延迟、丢包与下载速度，帮选机房。普通 BGP、非大陆优化，延迟 160-190ms
     量级仅参考；测的是 Looking Glass 服务器，近似机房网络，不是 VPS 实例。
  4) BandwagonHost 机房测速（--bandwagon）：无公开 Looking Glass
     （官方 LG 在 KiwiVM 登录后），测试 IP 为第三方目录一致记载、线路口径
     非官方承诺；无公开下载测速文件，只测延迟。
  5) Vultr 机房测速（--vultr）：官方 Looking Glass 测试 IP + 100MB 下载
     文件，普通 BGP、非大陆优化。
  6) Hetzner 机房测速（--hetzner）：官方测速主机 + 100MB.bin 下载文件，
     普通 BGP、非大陆优化。

提醒：测速时关掉代理/VPN（否则测的是代理线路）；晚高峰（20:30-23:00）测最准；
电信、联通要分开测两份名单。优选 IP 会随 CF 路由变化失效，建议定期重测。

手机上跑（iPhone 的 a-Shell mini 等终端 App）加 --phone：自动降低并发与抽样量、
减小下载测速体积，防发热和被运营商限速，报告输出也更紧凑。

端口：CF 的 HTTPS 端口有 443/2053/2083/2087/2096/8443 六个，不同端口在运营商处
封锁/限速程度可能不同。默认六个端口全测（电脑版抽样 600×6=3600 个组合，
手机 --phone 自动下调抽样防发热）；只想测部分端口用 --ports 逗号分隔选，
如 --ports 443 只测 443。每个 IP×端口组合分别测，报告排名带 IP:端口。
默认地区十二个全开、每地区保留 3 个 IP、运营商标签默认电信，
所以最短命令只需 --domain（手机版再加 --phone）。

版本：--version 查看（EdgeForge cf-best x.y.z），报告头也带版本号，
方便确认下载到的是不是最新版（下载失败误跑旧版时先查这个）。

报告默认存到当前目录下自动创建的 cf-best-reports/ 文件夹；
用 --output 指定路径时按指定路径存，父目录不存在会自动创建。

"""

import argparse
import concurrent.futures
import datetime
import ipaddress
import os
import platform
import random
import re
import socket
import ssl
import subprocess
import sys
import time
import urllib.request

__version__ = "0.1.11"

# ---------------------------------------------------------------------------
# 基础数据
# ---------------------------------------------------------------------------

# Cloudflare 官方 IPv4 段（内置兜底；启动时尝试从官网更新）
BUILTIN_CF_RANGES = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
]
CF_RANGES_URL = "https://www.cloudflare.com/ips-v4"

# Cloudflare 官方 IPv6 段（内置兜底；--ipv6 时尝试从官网 ips-v6 更新。
# 下表 2026-12-29 实抓官网核对，共 7 段。）
BUILTIN_CF_RANGES_V6 = [
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32",
    "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29",
    "2c0f:f248::/32",
]
CF_RANGES_V6_URL = "https://www.cloudflare.com/ips-v6"

# IPv6 加扫封顶：抽样 IP 数不超过 IPv4 抽样的一半、且绝对上限 300，
# trace 候选不超过 trace 上限的 1/3，避免总耗时翻倍失控。
IPV6_SAMPLE_CAP = 300


def ipv6_sample_total(sample):
    """--ipv6 时 IPv6 段抽样 IP 总数（封顶口径，见 IPV6_SAMPLE_CAP）。"""
    return min(IPV6_SAMPLE_CAP, max(1, (int(sample) + 1) // 2))


def ipv6_trace_limit(trace_limit):
    """--ipv6 时 IPv6 组合 trace 候选上限（trace 上限的 1/3，向上取整）。"""
    return max(1, (int(trace_limit) + 2) // 3)


def is_ipv6(ip):
    return ":" in str(ip)

# 地区定义：顺序即报告顺序，日本置顶。colo 为 CF 机房代码。
REGIONS = [
    ("jp", "日本", ["NRT", "KIX"]),
    ("kr", "韩国", ["ICN"]),
    ("hk", "香港", ["HKG"]),
    ("tw", "台湾", ["TPE"]),
    ("sg", "新加坡", ["SIN"]),
    ("nl", "荷兰", ["AMS"]),
    ("de", "德国", ["FRA"]),
    ("gb", "英国", ["LHR", "MAN", "EDI"]),
    ("fr", "法国", ["CDG", "MRS", "LYS", "BOD"]),
    ("us", "美国", ["LAX", "SJC", "SEA", "ORD", "DFW", "IAD", "ATL", "MIA",
                     "EWR", "SFO", "PDX", "PHX", "DEN", "IAH", "BOS", "CLT"]),
    ("ca", "加拿大", ["YYZ", "YVR", "YUL", "YYC",
                       "YWG", "YHZ", "YXE", "YOW"]),
    ("au", "澳大利亚", ["SYD", "MEL", "BNE", "PER", "ADL", "CBR", "HBA"]),
]
REGION_BY_COLO = {colo: key for key, _name, colos in REGIONS for colo in colos}
REGION_NAME = {key: name for key, name, _c in REGIONS}
REGION_NAME["other"] = "其它"

# 运营商标签归一化（只写进报告，方便区分是哪条线路测的）。
ISP_ALIASES = {
    "telecom": "电信", "china telecom": "电信", "电信": "电信",
    "unicom": "联通", "china unicom": "联通", "联通": "联通",
    "mobile": "移动", "china mobile": "移动", "移动": "移动",
}


# 参数边界（防误填把抽样/并发/下载量放大到卡死或刷爆流量）
PARAM_LIMITS = {
    "keep": (1, 50, "每地区保留行数"),
    "sample": (10, 5000, "抽样 IP 总数"),
    "trace_limit": (1, 2000, "查落点候选数"),
    "workers": (1, 256, "并发数"),
    "speed_bytes": (100_000, 50_000_000, "每 IP 下载测速字节数"),
    "ping_count": (1, 50, "ping 包数"),
}


def validate_domain(value):
    """校验隧道域名并归一为小写 ASCII（IDNA）形式。

    只接受 FQDN：至少两段、每段 1-63 字符字母数字连字符、
    不以连字符开头/结尾、总长 <=253、末段不全数字；
    拒绝 IP 字面量、协议/端口/路径、下划线与空白（域名会
    进 SNI 与 Host 头，未校验等于请求头注入面）。非法抛
    ValueError 并说明原因。"""
    text = str(value or "").strip()
    if not text:
        raise ValueError("域名不能为空")
    if len(text) > 253:
        raise ValueError("域名过长（超过 253 字符）")
    if any(c.isspace() for c in text) or any(
            c in text for c in "/\\:@?#[]_!$'\"<>|"):
        raise ValueError(
            "域名 %r 不合法：只填隧道域名本身，如 tunnel.example.com，"
            "不要带协议、端口、路径或空格" % text)
    if text.endswith("."):
        text = text[:-1]
    try:
        ipaddress.ip_address(text)
        raise ValueError(
            "域名 %r 是 IP 地址：--domain 要填隧道域名（SNI/Host），"
            "不是 IP" % text)
    except ValueError as e:
        if "是 IP 地址" in str(e):
            raise
    try:
        ascii_domain = text.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        raise ValueError("域名 %r 不合法（IDNA 编码失败）" % text)
    labels = ascii_domain.split(".")
    if len(labels) < 2:
        raise ValueError(
            "域名 %r 不合法：要填完整域名，如 tunnel.example.com" % text)
    for label in labels:
        if not 1 <= len(label) <= 63:
            raise ValueError("域名 %r 不合法：每段须 1-63 字符" % text)
        if label.startswith("-") or label.endswith("-"):
            raise ValueError(
                "域名 %r 不合法：每段不能以连字符开头/结尾" % text)
        if not re.fullmatch(r"[a-z0-9-]+", label):
            raise ValueError(
                "域名 %r 不合法：只允许字母、数字、连字符与点" % text)
    if labels[-1].isdigit():
        raise ValueError("域名 %r 不合法：顶级域不能全是数字" % text)
    return ascii_domain


def validate_int_range(name, value):
    """数值参数范围校验，越界抛 ValueError（parse_args 转 p.error）。"""
    low, high, label = PARAM_LIMITS[name]
    if not isinstance(value, int) or isinstance(value, bool) \
            or not low <= value <= high:
        raise ValueError(
            "%s 须为 %d-%d 的整数，当前 %r" % (label, low, high, value))
    return value


def normalize_isp(value):
    """运营商标签归一化；只认电信/联通/移动，未知标签报错。"""
    text = str(value or "").strip()
    label = ISP_ALIASES.get(text.lower(), ISP_ALIASES.get(text))
    if label is None:
        raise ValueError(
            "未知运营商标签 %s，可选 电信 / 联通 / 移动"
            "（telecom / unicom / mobile）" % (text or "(空)"))
    return label

# DMIT 四目标（来源：DMIT 官方 Looking Glass lg.dmit.sh，核实日期 2026-12-24。
# Pro 三目标为 CN2 GIA 优化口径，各目标细节见 note；LAX EB 不是 CN2，
# 是联通 AS9929 + 移动 CMIN2，电信跨网。ping 优先、TCP 降级；
# EB 若降级 TCP 仍测不通，报告单独标注可能只回 ping、不等于机房不通。）
# 每项：(label, ip, note)
DMIT_TARGETS = [
    ("东京 TYO Pro", "191.222.210.210", "回程 CN2 GIA 优化"),
    ("香港 HKG Pro", "191.222.216.216",
     "电信 CN2 GIA / 联通优化 / 移动 CMI"),
    ("洛杉矶 LAX Pro", "179.255.100.100", "三网回程强制 CN2 GIA"),
    ("洛杉矶 LAX EB", "154.17.229.24",
     "联通 AS9929 + 移动 CMIN2（电信跨网）"),
]
DMIT_EB_TCP_NOTE = ("该目标可能不支持 TCP 探测（如只回 ping），"
                    "测不通不等于机房不通")

# RackNerd 四机房 Looking Glass（来源：RackNerd 官方 Looking Glass，
# 核实日期 2026-12-29；洛杉矶 DC-03 为主推、置顶。普通 BGP、非大陆优化，
# 延迟 160-190ms 量级仅参考；测的是 Looking Glass 服务器，近似机房网络，
# 不是 VPS 实例，实际实例表现可能不同。下载测速文件为各机房
# https://<lgHost>/test_files/10MB.test，脚本用 Range 只下约 2MB。
# 洛杉矶 DC-02 例外如实注明：官方 Looking Glass 页核实日 http/https 均空回复，
# 下表 IP 为第三方一致记载且 443/80 实测 open，下载测速可能失败（显示 -），
# 测不通不代表机房不好，可去 RackNerd 官方 Looking Glass 查最新。）
# 每项：(label, ip, lgHost, note)
RACKNERD_TARGETS = [
    ("洛杉矶 DC-03（主推）", "107.174.51.158", "lg-lax03.racknerd.com",
     "普通 BGP，非大陆优化"),
    ("洛杉矶 DC-02", "204.13.154.3", "lg-lax02.racknerd.com",
     "普通 BGP，非大陆优化；官方 Looking Glass 页核实日 http/https 均空回复，"
     "IP 为第三方一致记载且 443/80 实测 open，下载测速可能失败"),
    ("圣何塞", "192.210.207.88", "lg-sj.racknerd.com",
     "普通 BGP，非大陆优化"),
    ("西雅图", "192.3.253.2", "lg-sea.racknerd.com",
     "普通 BGP，非大陆优化"),
]

# BandwagonHost（无公开 Looking Glass，官方 LG 在 KiwiVM 登录后；
# 下表测试 IP 为第三方目录一致记载、无官方归属依据，结果不代表官方
# 机房延迟，核实日期 2026-12-29，线路口径为
# 目录记载、非官方承诺；无公开下载测速文件，只测延迟。）
# 每项：(label, ip, note)
BANDWAGON_TARGETS = [
    ("洛杉矶 DC6", "162.244.241.102", "目录记载 CN2 GIA-E 线路（非官方承诺）"),
    ("洛杉矶 DC9", "65.49.131.102", "目录记载 CN2 GIA + CMIN2（非官方承诺）"),
    ("大阪 SoftBank", "178.157.60.1", "目录记载日本软银直连（非官方承诺）"),
    ("香港 HK8", "93.179.125.1", "目录记载三网 CN2 GIA 回程（非官方承诺）"),
]

# Vultr 官方 Looking Glass（*-ping.vultr.com）公开测试 IP 与 100MB 下载
# 文件（vultr.com.100MB.bin），核实日期 2026-12-29。普通 BGP、非大陆优化。
# 每项：(label, ip, download_url, note)
VULTR_TARGETS = [
    ("东京", "108.61.201.151",
     "https://hnd-jp-ping.vultr.com/vultr.com.100MB.bin", "普通 BGP，非大陆优化"),
    ("新加坡", "45.32.100.168",
     "https://sgp-ping.vultr.com/vultr.com.100MB.bin", "普通 BGP，非大陆优化"),
    ("洛杉矶", "108.61.219.200",
     "https://lax-ca-us-ping.vultr.com/vultr.com.100MB.bin", "普通 BGP，非大陆优化"),
    ("法兰克福", "108.61.210.117",
     "https://fra-de-ping.vultr.com/vultr.com.100MB.bin", "普通 BGP，非大陆优化"),
]

# Hetzner 官方测速主机（*-speed.hetzner.com）与 100MB.bin 下载文件，
# 核实日期 2026-12-29（官方文档 + DNS + Range 实测）。普通 BGP、非大陆优化。
HETZNER_TARGETS = [
    ("法尔肯施泰因 FSN1", "78.46.170.2",
     "https://fsn1-speed.hetzner.com/100MB.bin", "普通 BGP，非大陆优化"),
    ("纽伦堡 NBG1", "78.47.119.196",
     "https://nbg1-speed.hetzner.com/100MB.bin", "普通 BGP，非大陆优化"),
    ("赫尔辛基 HEL1", "95.217.255.81",
     "https://hel1-speed.hetzner.com/100MB.bin", "普通 BGP，非大陆优化"),
    ("新加坡 SIN", "5.223.7.195",
     "https://sin-speed.hetzner.com/100MB.bin", "普通 BGP，非大陆优化"),
]

# Cloudflare 支持的 HTTPS 端口（官方公布的六个）。同一 IP 不同端口在运营商处
# 封锁/限速可能不同，所以值得逐个测；节点行端口填测出的那个，SNI 不变。
CF_HTTPS_PORTS = [443, 2053, 2083, 2087, 2096, 8443]

TRACE_FALLBACK_HOST = "www.cloudflare.com"   # 域名 trace 全失败时的降级探测域名


def trace_fallback_note(domain):
    """隧道域名 trace 无结果时的说明。Tunnel 主机名的 /cdn-cgi/trace 本就可能
    不通（请求经隧道进源站），不等于域名填错，降级探测落点是正常路径。"""
    return ("隧道域名 %s 的 /cdn-cgi/trace 未返回落点：CF Tunnel 主机名的该路径"
            "本就可能不通（请求经隧道到源站），不等于域名填错。已降级用 %s "
            "探测落点，这是正常路径；只要节点本身用该域名能连通，名单可正常使用。"
            "若节点本身也连不上，再检查域名拼写、DNS 橙云与隧道绑定。"
            % (domain, TRACE_FALLBACK_HOST))
SPEED_HOST = "speed.cloudflare.com"          # CF 官方测速端点域名


def colo_region(colo):
    """机房代码 -> 地区 key，未知归 other。"""
    return REGION_BY_COLO.get((colo or "").strip().upper(), "other")


def parse_ports(value):
    """解析 --ports：逗号分隔端口，或 all = 六个全测。返回按官方顺序去重的
    端口列表；空/非法/非 CF 端口抛 ValueError。接受字符串或可迭代对象。"""
    if value is None:
        return list(CF_HTTPS_PORTS)
    if isinstance(value, str):
        text = value.strip().lower()
        if text == "all":
            return list(CF_HTTPS_PORTS)
        parts = [x.strip() for x in text.split(",") if x.strip()]
    else:
        parts = [str(x).strip() for x in value if str(x).strip()]
    if not parts:
        raise ValueError("端口不能为空，可选 %s 或 all"
                         % ",".join(str(x) for x in CF_HTTPS_PORTS))
    ports = []
    for part in parts:
        if part.lower() == "all":
            return list(CF_HTTPS_PORTS)
        try:
            port = int(part)
        except ValueError:
            raise ValueError("非法端口 %r，可选 %s 或 all"
                             % (part, ",".join(str(x) for x in CF_HTTPS_PORTS)))
        if port not in CF_HTTPS_PORTS:
            raise ValueError("端口 %d 不是 CF 的 HTTPS 端口，可选 %s 或 all"
                             % (port, ",".join(str(x) for x in CF_HTTPS_PORTS)))
        if port not in ports:
            ports.append(port)
    return [p for p in CF_HTTPS_PORTS if p in ports]


def expand_combos(ips, ports):
    """IP 列表 × 端口列表 -> [(ip, port), ...] 组合列表。"""
    return [(ip, port) for ip in ips for port in ports]


# ---------------------------------------------------------------------------
# CF 优选：抽样 / 延迟 / trace / 测速
# ---------------------------------------------------------------------------

def fetch_cf_ranges(timeout=5, version=4):
    """尝试从 CF 官网更新 IP 段，失败用内置列表。返回 (ranges, 来源说明)。
    version=6 时拉 ips-v6；任一行非法或地址族不对整表作废走兜底。"""
    if version == 6:
        url, builtin, min_count = CF_RANGES_V6_URL, BUILTIN_CF_RANGES_V6, 3
    else:
        url, builtin, min_count = CF_RANGES_URL, BUILTIN_CF_RANGES, 5
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "cf-best/%s" % __version__})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(65_536 + 1)  # 有界读，超限整表作废
        if len(raw) > 65_536:
            raise ValueError("官网 IP 段列表过大")
        text = raw.decode("utf-8", "replace")
        ranges = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            net = ipaddress.ip_network(line)  # 校验，非法行直接抛错走兜底
            if net.version != version:
                raise ValueError("地址族不符：%s" % line)
            # 段宽与公网校验：防被污染的列表把抽样扩到全网/
            # 内网（CF 官方段 v4 前缀 12-22、v6 前缀 29-32）
            low, high = (8, 24) if version == 4 else (24, 48)
            if not low <= net.prefixlen <= high or not net.is_global:
                raise ValueError("IP 段不合理：%s" % line)
            ranges.append(line)
        if min_count <= len(ranges) <= 64:
            return ranges, "官网实时更新"
    except Exception:
        pass
    return list(builtin), "内置列表（官网更新失败）"


def sample_ips(ranges, total, rng):
    """每段均匀抽样（保证各段都有覆盖），总量约 total，去重。"""
    nets = [ipaddress.ip_network(r) for r in ranges]
    per = max(1, total // len(nets))
    ips = []
    seen = set()
    for net in nets:
        size = net.num_addresses
        want = min(per, size)
        picked = 0
        guard = 0
        while picked < want and guard < want * 20:
            guard += 1
            offset = rng.randrange(size)
            ip = str(net.network_address + offset)
            if ip in seen:
                continue
            seen.add(ip)
            ips.append(ip)
            picked += 1
    rng.shuffle(ips)
    return ips


def tcp_latency(ip, port=443, timeout=2.0):
    """TCP 连接耗时 ms，失败返回 None。"""
    start = time.perf_counter()
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return (time.perf_counter() - start) * 1000.0
    except OSError:
        return None


def https_get_via_ip(ip, host, path, timeout=6.0, max_bytes=65536, port=443):
    """直连 IP 发 HTTPS 请求：SNI/Host 用 host。返回 (status, body_bytes)。"""
    ctx = ssl.create_default_context()
    raw = socket.create_connection((ip, port), timeout=timeout)
    try:
        with ctx.wrap_socket(raw, server_hostname=host) as tls:
            req = ("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: cf-best/%s\r\n"
                   "Accept: */*\r\nConnection: close\r\n\r\n"
                   % (path, host, __version__))
            tls.sendall(req.encode("ascii"))
            chunks = []
            got = 0
            while got < max_bytes:
                data = tls.recv(16384)
                if not data:
                    break
                chunks.append(data)
                got += len(data)
            raw_resp = b"".join(chunks)
    finally:
        try:
            raw.close()
        except OSError:
            pass
    head, _, body = raw_resp.partition(b"\r\n\r\n")
    m = re.search(rb"HTTP/\d\.\d (\d{3})", head)
    status = int(m.group(1)) if m else 0
    # 粗处理 chunked：trace 响应小且通常带 Content-Length，这里只做尽力剥离
    if b"transfer-encoding: chunked" in head.lower():
        body = _dechunk(body)
    return status, body


def _dechunk(body):
    out = []
    while body:
        line, _, rest = body.partition(b"\r\n")
        try:
            size = int(line.strip() or b"0", 16)
        except ValueError:
            break
        if size == 0:
            break
        out.append(rest[:size])
        body = rest[size + 2:]
    return b"".join(out)


def trace_colo(ip, host, timeout=6.0, port=443):
    """GET /cdn-cgi/trace 解析 colo，失败返回 None。"""
    try:
        status, body = https_get_via_ip(ip, host, "/cdn-cgi/trace",
                                        timeout=timeout, port=port)
    except (OSError, ssl.SSLError):
        return None
    if status != 200:
        return None
    m = re.search(rb"(?m)^colo=([A-Z]{3})\s*$", body)
    return m.group(1).decode("ascii") if m else None


def download_speed(ip, nbytes=5_000_000, timeout=10.0, port=443):
    """经 CF 测速端点下载测速，返回 Mbps，失败返回 None。"""
    ctx = ssl.create_default_context()
    start = time.perf_counter()
    got = 0
    try:
        raw = socket.create_connection((ip, port), timeout=timeout)
        with ctx.wrap_socket(raw, server_hostname=SPEED_HOST) as tls:
            tls.settimeout(timeout)
            req = ("GET /__down?bytes=%d HTTP/1.1\r\nHost: %s\r\n"
                   "User-Agent: cf-best/%s\r\nConnection: close\r\n\r\n"
                   % (nbytes, SPEED_HOST, __version__))
            tls.sendall(req.encode("ascii"))
            header_done = False
            buf = b""
            while time.perf_counter() - start < timeout:
                data = tls.recv(65536)
                if not data:
                    break
                if not header_done:
                    buf += data
                    idx = buf.find(b"\r\n\r\n")
                    if idx < 0:
                        if len(buf) > 65_536:
                            return None  # 响应头异常过大，放弃
                        continue
                    if not re.search(rb"HTTP/\d\.\d 200", buf[:idx]):
                        return None
                    header_done = True
                    got += len(buf) - (idx + 4)
                else:
                    got += len(data)
                if got >= nbytes:
                    break
    except (OSError, ssl.SSLError):
        return None
    elapsed = time.perf_counter() - start
    if got < 100_000 or elapsed <= 0:
        return None
    return got * 8 / elapsed / 1_000_000.0


def run_cf_scan(args):
    rng = random.Random(args.seed)
    ports = parse_ports(getattr(args, "ports", [443]))
    ipv6 = bool(getattr(args, "ipv6", False))
    ranges, src = fetch_cf_ranges()
    print("CF IPv4 段：%d 段（%s）" % (len(ranges), src))
    ips = sample_ips(ranges, args.sample, rng)
    ips_v6 = []
    if ipv6:
        ranges_v6, src_v6 = fetch_cf_ranges(version=6)
        print("CF IPv6 段：%d 段（%s）" % (len(ranges_v6), src_v6))
        ips_v6 = sample_ips(ranges_v6, ipv6_sample_total(args.sample), rng)
    combos = expand_combos(ips + ips_v6, ports)
    print("抽样 %d 个 IPv4%s × %d 个端口（%s，IPv6 同套端口）= %d 个组合，"
          "并发测 TCP 延迟…"
          % (len(ips),
             (" + %d 个 IPv6" % len(ips_v6)) if ipv6 else "",
             len(ports), ",".join(str(x) for x in ports), len(combos)))
    notes = []
    if ipv6:
        notes.append("已开启 IPv6 优选（--ipv6）：在 IPv4 之外加扫 CF 官方 "
                     "IPv6 段，端口与 IPv4 同套（443/2053/2083/2087/2096/8443"
                     " 中所选），抽样与 trace 候选均封顶、总耗时比只测 IPv4 更长；"
                     "IPv6 落点同样由运营商路由决定，不承诺地区命中；"
                     "IPv6 结果写 [地址]:端口，需节点/客户端支持 IPv6 才能用。")
    if getattr(args, "sample_adjusted_from", None):
        notes.append("手机模式选了 %d 个端口，抽样已自动从约 %d 个 IP 下调到约 %d 个"
                     "（组合总数不变，防发热）；要测更多 IP 可显式加 --sample。"
                     % (len(ports), args.sample_adjusted_from, args.sample))

    lat = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        for combo, ms in zip(combos,
                             pool.map(lambda c: tcp_latency(c[0], c[1]), combos)):
            if ms is not None:
                lat[combo] = ms
    print("延迟初筛通过 %d/%d" % (len(lat), len(combos)))
    if not lat:
        print("全部连接失败：请确认已关代理、网络能直连外网的 %s 端口。"
              % "/".join(str(x) for x in ports))
        return [], notes + ["延迟初筛全部失败，未能测速。"]
    if ipv6:
        v6_passed = sum(1 for ip, _p in lat if is_ipv6(ip))
        v4_passed = len(lat) - v6_passed
        if v6_passed == 0:
            notes.append("IPv6 组合延迟初筛全部失败（当前网络可能无 IPv6 出口），"
                         "本次结果仅 IPv4。")
        elif v4_passed == 0:
            notes.append("IPv4 组合延迟初筛全部失败，本次结果仅 IPv6。")

    # 取延迟最低的一批组合做 trace 查落点；开 IPv6 时两族分别取额，
    # 保证 IPv6 候选不被 IPv4 低延迟组合挤掉（IPv6 额封顶 1/3）。
    if ipv6:
        v4_lat = {c: ms for c, ms in lat.items() if not is_ipv6(c[0])}
        v6_lat = {c: ms for c, ms in lat.items() if is_ipv6(c[0])}
        candidates = (sorted(v4_lat, key=v4_lat.get)[:args.trace_limit]
                      + sorted(v6_lat, key=v6_lat.get)
                      [:ipv6_trace_limit(args.trace_limit)])
    else:
        candidates = sorted(lat, key=lat.get)[:args.trace_limit]
    print("对延迟最低的 %d 个组合查落点机房（SNI/Host=%s）…"
          % (len(candidates), args.domain))
    colo_map = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(40, args.workers)) as pool:
        for combo, colo in zip(candidates,
                               pool.map(lambda c: trace_colo(c[0], args.domain,
                                                             port=c[1]),
                                        candidates)):
            if colo:
                colo_map[combo] = colo

    if not colo_map:
        # Tunnel 主机名的 trace 本就可能不通，降级用 CF 官网域名探测落点（正常路径）
        print("隧道域名 %s 的 trace 未返回落点（Tunnel 主机名常见，不等于填错），"
              "降级用 %s 探测落点。" % (args.domain, TRACE_FALLBACK_HOST))
        notes.append(trace_fallback_note(args.domain))
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(40, args.workers)) as pool:
            for combo, colo in zip(candidates,
                                   pool.map(lambda c: trace_colo(
                                       c[0], TRACE_FALLBACK_HOST, port=c[1]),
                                       candidates)):
                if colo:
                    colo_map[combo] = colo
    print("落点确认 %d/%d" % (len(colo_map), len(candidates)))
    if not colo_map:
        notes.append("落点探测全部失败，无法按地区分组。")
        return [], notes

    results = [{"ip": ip, "port": port, "colo": colo,
                "latency_ms": lat[(ip, port)], "speed_mbps": None}
               for (ip, port), colo in colo_map.items()]

    if not args.no_speed:
        speed_targets = select_speed_targets(results, args.regions, args.keep)
        print("对 %d 个候选组合做下载测速（每组合约 %.0f MB）…"
              % (len(speed_targets), args.speed_bytes / 1e6))
        speed_workers = 4 if getattr(args, "phone", False) else 8
        with concurrent.futures.ThreadPoolExecutor(max_workers=speed_workers) as pool:
            speeds = pool.map(
                lambda r: download_speed(r["ip"], args.speed_bytes,
                                         port=r.get("port", 443)),
                speed_targets)
            for row, mbps in zip(speed_targets, speeds):
                row["speed_mbps"] = mbps
        ok = sum(1 for r in speed_targets if r["speed_mbps"])
        print("测速成功 %d/%d" % (ok, len(speed_targets)))
        if ok == 0:
            notes.append("下载测速全部失败，排名仅按延迟。")
    else:
        notes.append("已跳过下载测速（--no-speed），排名仅按延迟。")

    return results, notes


def _pick_lowest_latency(rows, limit):
    """按延迟挑测速候选：取延迟最低的 limit 个 IP×端口组合，
    同一 IP 的不同端口各算一个（与报告一行一个 IP:端口一致，
    保证榜上每行都有下载测速值）。"""
    return sorted(rows, key=lambda x: x["latency_ms"])[:limit]


def select_speed_targets(results, regions, keep):
    """下载测速候选：勾选地区（及「其它」）每区 keep*2 个组合（延迟最低）；
    勾选地区有无落点的，再补全场 keep*2 个作备选，避免测速 0 个。"""
    wanted = set(regions)
    by_region = {}
    for r in results:
        by_region.setdefault(colo_region(r["colo"]), []).append(r)
    targets = []
    seen = set()
    for key, rows in by_region.items():
        if key in wanted or key == "other":
            for r in _pick_lowest_latency(rows, keep * 2):
                combo = (r["ip"], r.get("port", 443))
                if combo not in seen:
                    seen.add(combo)
                    targets.append(r)
    if any(not by_region.get(k) for k in wanted):
        for r in _pick_lowest_latency(results, keep * 2):
            combo = (r["ip"], r.get("port", 443))
            if combo not in seen:
                seen.add(combo)
                targets.append(r)
    return targets


def landing_distribution(results):
    """落点分布：[(地区key, 总数, [(colo, 计数), ...]), ...]，按地区顺序、
    其它最后，只列有落点的地区。没勾选的地区也如实显示。
    按 IP×端口组合计数：同一 IP 测了两个端口算两个组合。"""
    counts = {}
    for r in results:
        region = colo_region(r["colo"])
        counts.setdefault(region, {})
        colo = (r["colo"] or "").strip().upper()
        counts[region][colo] = counts[region].get(colo, 0) + 1
    dist = []
    for key in [k for k, _n, _c in REGIONS] + ["other"]:
        if key in counts:
            colos = sorted(counts[key].items(), key=lambda kv: (-kv[1], kv[0]))
            dist.append((key, sum(counts[key].values()), colos))
    return dist


def sort_key(row):
    """按延迟 ms 从低到高排名；延迟相同再比下载速度，高者靠前
    （无测速数据按 0 处理）。主榜、备选、其它落点共用这一把尺，
    延迟数字从上到下单调递增，不会忽高忽低。"""
    return (row["latency_ms"], -(row.get("speed_mbps") or 0))


def rank_rows(rows, keep=None):
    """按延迟从低到高排名（延迟相同比下载速度）；一行一个 IP:端口，
    同一 IP 的不同端口各占一行。keep 指保留行数。"""
    ranked = sorted(rows, key=sort_key)
    return ranked if keep is None else ranked[:keep]


def fallback_rows(results, keep):
    """备选：实际落点里延迟最低的 keep 行（一行一个 IP:端口）。"""
    return rank_rows(results, keep)


def row_addr(row):
    """排名行地址：IPv4 写 IP:端口，IPv6 写 [地址]:端口（旧数据无 port
    时按 443）。方括号是 IPv6 带端口的标准写法，复制时整行复制。"""
    if is_ipv6(row["ip"]):
        return "[%s]:%d" % (row["ip"], row.get("port", 443))
    return "%s:%d" % (row["ip"], row.get("port", 443))


def build_report(results, regions, keep, isp, domain, notes=None, now=None,
                 compact=False, ports=None, ipv6=False):
    """纯函数：由测速结果生成 Markdown 报告（日本置顶，无落点如实写）。
    compact=True（--phone）时省掉说明段，只留排名和一句用法，手机上好翻看。"""
    now = now or datetime.datetime.now()
    notes = notes or []
    by_region = {}
    for r in results:
        by_region.setdefault(colo_region(r["colo"]), []).append(r)
    for rows in by_region.values():
        rows.sort(key=sort_key)

    out = []
    out.append("# Cloudflare 优选 IP 报告")
    out.append("")
    out.append("- 脚本版本：EdgeForge cf-best %s" % __version__)
    out.append("- 时间：%s" % now.strftime("%Y-%m-%d %H:%M:%S"))
    out.append("- 运营商标签：%s" % isp)
    out.append("- 隧道域名：%s" % domain)
    if ipv6:
        out.append("- 地址族：IPv4 + IPv6（--ipv6 加扫官方 IPv6 段，端口与 "
                   "IPv4 同套 CF HTTPS 端口；IPv6 行写 [地址]:端口，"
                   "需节点/客户端支持 IPv6）")
    if ports:
        out.append("- 测速端口：%s（一行一个 IP:端口%s、同一 IP 不同端口各占一行，落点分布按组合计数；"
                   "节点行端口填测出的那个，SNI 不变）"
                   % (",".join(str(x) for x in ports),
                      "，IPv6 行写 [地址]:端口" if ipv6 else ""))
    out.append("- 排名：按延迟 ms 从低到高，延迟相同下载速度高者靠前。")
    if not compact:
        out.append("- 说明：节点地址填优选 IP，SNI/Host 填隧道域名；"
                   "优选 IP 会失效，建议定期重测。")
    for n in notes:
        out.append("- 注意：%s" % n)
    out.append("")

    dist = landing_distribution(results)
    if dist:
        out.append("## 落点分布（确认落点 %d 个组合）" % len(results))
        out.append("")
        if compact:
            out.append("；".join(
                "%s %d（%s）" % (REGION_NAME[k], total,
                                  "、".join("%s %d" % c for c in colos))
                for k, total, colos in dist))
        else:
            out.append("| 地区 | 个数 | 机房 |")
            out.append("|---|---|---|")
            for k, total, colos in dist:
                out.append("| %s | %d | %s |"
                           % (REGION_NAME[k], total,
                              "、".join("%s %d" % c for c in colos)))
        out.append("")

    ordered = [k for k, _n, _c in REGIONS if k in regions]
    for key in ordered:
        rows = by_region.get(key, [])
        out.append("## %s" % REGION_NAME[key])
        out.append("")
        if not rows:
            out.append("无落点：本次抽样没有 IP 落到%s（任播落点由运营商路由决定，"
                       "可加大 --sample 重测，或换时段再测）。" % REGION_NAME[key])
            out.append("")
            continue
        out.append("| 排名 | IP:端口 | 机房 | 延迟 ms | 下载 Mbps |")
        out.append("|---|---|---|---|---|")
        for i, r in enumerate(rank_rows(rows, keep), 1):
            speed = "%.1f" % r["speed_mbps"] if r.get("speed_mbps") else "-"
            out.append("| %d | %s | %s | %.0f | %s |"
                       % (i, row_addr(r), r["colo"], r["latency_ms"], speed))
        out.append("")

    missing = [k for k in ordered if not by_region.get(k)]
    if missing and results:
        out.append("## 备选（%s无落点时先用这些）"
                   % "、".join(REGION_NAME[k] for k in missing))
        out.append("")
        out.append("实际落点里延迟最低的几行（按延迟从低到高排名，"
                   "一行一个 IP:端口），标注了实际地区，节点行换地址方法相同：")
        out.append("")
        out.append("| IP:端口 | 机房 | 实际地区 | 延迟 ms | 下载 Mbps |")
        out.append("|---|---|---|---|---|")
        for r in fallback_rows(results, keep):
            speed = "%.1f" % r["speed_mbps"] if r.get("speed_mbps") else "-"
            out.append("| %s | %s | %s | %.0f | %s |"
                       % (row_addr(r), r["colo"],
                          REGION_NAME[colo_region(r["colo"])],
                          r["latency_ms"], speed))
        out.append("")

    other = by_region.get("other", [])
    if other:
        out.append("## 其它落点（如实列出）")
        out.append("")
        out.append("| IP:端口 | 机房 | 延迟 ms | 下载 Mbps |")
        out.append("|---|---|---|---|")
        for r in rank_rows(other, keep):
            speed = "%.1f" % r["speed_mbps"] if r.get("speed_mbps") else "-"
            out.append("| %s | %s | %.0f | %s |"
                       % (row_addr(r), r["colo"], r["latency_ms"], speed))
        out.append("")

    if compact:
        out.append("用法：节点行地址填优选 IP、端口填上表测出的端口（冒号后），"
                   "SNI/Host 保持 %s。%s"
                   % (domain,
                      "IPv6 行是 [地址]:端口，地址填方括号内、端口填方括号后，"
                      "且节点/客户端须支持 IPv6。" if ipv6 else ""))
        out.append("")
        return "\n".join(out)
    out.append("## 怎么用这份名单")
    out.append("")
    out.append("把现有节点行的服务器地址换成上表的优选 IP、端口换成测出的端口"
               "（上表冒号前是 IP、冒号后是端口，分开填），其余原样不动；"
               "SNI / Host 保持隧道域名 %s。" % domain)
    out.append("")
    out.append("- 改前地址：%s" % domain)
    out.append("- 改后地址：<优选 IP>（从上表挑，冒号前）")
    out.append("- 改后端口：<测出的端口>（上表冒号后，如 8443；测的 443 就填 443）")
    out.append("- SNI / Host：改前改后都是 %s" % domain)
    if ipv6:
        out.append("- IPv6 行写 [地址]:端口：地址填方括号内的 IPv6、端口填方括号后"
                   "的数字；节点/客户端不支持 IPv6 时改用 IPv4 行。")
    out.append("")
    return "\n".join(out)


# ---------------------------------------------------------------------------
# 机房测速（DMIT / RackNerd 共用 ping 优先、TCP 降级探测）
# ---------------------------------------------------------------------------

def parse_ping_output(text):
    """解析 ping 输出，返回 (平均延迟ms或None, 丢包%或None)。兼容中英文。"""
    loss = None
    m = re.search(r"(\d+(?:\.\d+)?)%\s*(?:packet\s*)?loss", text)
    if not m:
        m = re.search(r"丢失\s*=\s*\d+\s*\((\d+)%", text)
    if m:
        loss = float(m.group(1))
    avg = None
    m = re.search(r"(?:rtt|round-trip)[^=]*=\s*[\d.]+/([\d.]+)/", text)
    if not m:
        m = re.search(r"Average\s*=\s*(\d+)ms", text)
    if not m:
        m = re.search(r"平均\s*=\s*(\d+)ms", text)
    if m:
        avg = float(m.group(1))
    return avg, loss


def ping_host(ip, count=10):
    """ICMP ping，返回 (avg_ms, loss_pct)，失败返回 (None, None)。"""
    system = platform.system()
    if system == "Windows":
        cmd = ["ping", "-n", str(count), "-w", "2000", ip]
    elif system == "Darwin":
        cmd = ["ping", "-c", str(count), "-i", "0.2", "-W", "2000", ip]
    else:
        cmd = ["ping", "-c", str(count), "-i", "0.2", "-W", "2", ip]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=count * 2 + 15)
    except (OSError, subprocess.TimeoutExpired):
        return None, None
    return parse_ping_output(proc.stdout + proc.stderr)


def tcp_probe(ip, tries=5):
    """ping 不可用时降级：TCP 连接测时（443/80 哪个通算哪个）。"""
    times = []
    for _ in range(tries):
        ms = tcp_latency(ip, 443, timeout=2.0)
        if ms is None:
            ms = tcp_latency(ip, 80, timeout=2.0)
        if ms is not None:
            times.append(ms)
    if not times:
        return None, 100.0
    return sum(times) / len(times), (tries - len(times)) * 100.0 / tries


def racknerd_download_speed(lg_host, nbytes=2_000_000, timeout=15.0):
    """从机房 Looking Glass 的 10MB.test 用 Range 只下约 nbytes 算 Mbps。

    失败（超时、HTTP 错误、数据太少等）返回 None，报告里显示 -。
    服务器若忽略 Range 返回整个文件，也只读到 nbytes 就停，不下满 10MB。
    计时含建连与首字节，属近似值，只作机房间横向参考。
    """
    url = "https://%s/test_files/10MB.test" % lg_host
    req = urllib.request.Request(url, headers={
        "User-Agent": "cf-best/%s" % __version__,
        "Range": "bytes=0-%d" % (nbytes - 1),
    })
    start = time.perf_counter()
    got = 0
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if getattr(resp, "status", 200) not in (200, 206):
                return None
            while got < nbytes:
                if time.perf_counter() - start > timeout:
                    break
                chunk = resp.read(min(65536, nbytes - got))
                if not chunk:
                    break
                got += len(chunk)
    except Exception:
        return None
    elapsed = time.perf_counter() - start
    if got < 100_000 or elapsed <= 0:
        return None
    return got * 8 / elapsed / 1_000_000.0


def build_racknerd_report(rows, isp, now=None):
    """纯函数：由 RackNerd 四机房测速结果生成 Markdown 报告。

    rows 每项含 label/ip/lg_host/note/avg/loss/method/speed_mbps，
    avg 或 speed_mbps 为 None 时如实写测不通 / -，不编造数字。
    """
    now = now or datetime.datetime.now()
    ok = [r for r in rows if r.get("avg") is not None]
    ok.sort(key=lambda r: (r.get("loss") or 0, r["avg"]))
    out = ["# RackNerd 机房测速报告", "",
           "- 脚本版本：EdgeForge cf-best %s" % __version__,
           "- 时间：%s" % now.strftime("%Y-%m-%d %H:%M:%S"),
           "- 运营商标签：%s" % isp,
           "- 测试对象：RackNerd 四机房 Looking Glass 服务器"
           "（官方 Looking Glass，核实日期 2026-12-29；洛杉矶 DC-03 主推置顶）",
           "- 说明：普通 BGP、非大陆优化，延迟 160-190ms 量级仅参考；"
           "测的是 Looking Glass 服务器，近似机房网络，不是 VPS 实例，"
           "实际实例表现可能不同。下载测速为各机房 10MB.test 用 Range 只下约 2MB，"
           "失败显示 -。", "",
           "| 机房 | 测试 IP | Looking Glass | 平均延迟 ms | 丢包 % | 下载 Mbps | 线路说明 |",
           "|---|---|---|---|---|---|---|"]
    for r in rows:
        avg = "%.0f" % r["avg"] if r.get("avg") is not None else "测不通"
        loss = "%.0f" % r["loss"] if r.get("loss") is not None else "-"
        speed = ("%.1f" % r["speed_mbps"]
                 if r.get("speed_mbps") else "-")
        out.append("| %s | %s | %s | %s | %s | %s | %s |"
                   % (r["label"], r["ip"], r["lg_host"], avg, loss, speed,
                      r["note"]))
    out.append("")
    if ok:
        best = ok[0]
        best_speed = ("%.1f Mbps" % best["speed_mbps"]
                      if best.get("speed_mbps") else "-（下载测速失败）")
        out.append("建议：本次 %s 下 %s 表现最好（平均 %.0f ms、丢包 %s%%、"
                   "下载 %s）。普通 BGP、非大陆优化，延迟 160-190ms 量级仅参考，"
                   "买机前建议晚高峰再测一轮确认；测的是 Looking Glass 服务器"
                   "近似机房网络，不是 VPS 实例。"
                   % (isp, best["label"], best["avg"],
                      ("%.0f" % best["loss"])
                      if best.get("loss") is not None else "?",
                      best_speed))
    else:
        out.append("全部测不通：请确认已关代理；Looking Glass 地址可能已变更，"
                   "可去 RackNerd 官方 Looking Glass 查最新测试地址。")
    out.append("")
    return "\n".join(out)


def run_racknerd(args):
    now = datetime.datetime.now()
    print("RackNerd 机房测速（四机房 Looking Glass 服务器，"
          "核实日期 2026-12-29；洛杉矶 DC-03 主推置顶）")
    print("提醒：关代理、晚高峰测最准；电信/联通分开测。普通 BGP、非大陆优化，"
          "延迟 160-190ms 量级仅参考；测的是 Looking Glass 服务器近似机房网络，"
          "不是 VPS 实例。")
    rows = []
    for label, ip, lg_host, note in RACKNERD_TARGETS:
        print("测 %s %s（%s）…" % (label, ip, lg_host))
        avg, loss = ping_host(ip, args.ping_count)
        method = "ping"
        if avg is None:
            avg, loss = tcp_probe(ip)
            method = "TCP 连接（ping 无结果降级）"
        if avg is not None:
            print("  平均 %.0f ms，丢包 %s%%（%s）"
                  % (avg, ("%.0f" % loss) if loss is not None else "?", method))
        else:
            print("  测不通（%s）" % method)
        speed = racknerd_download_speed(lg_host)
        print("  下载 %s（10MB.test Range 约 2MB）"
              % (("%.1f Mbps" % speed) if speed else "-（下载测速失败）"))
        rows.append({"label": label, "ip": ip, "lg_host": lg_host,
                     "note": note, "avg": avg, "loss": loss,
                     "method": method, "speed_mbps": speed})
    return build_racknerd_report(rows, args.isp, now=now)

def provider_download_speed(url, nbytes=2_000_000, timeout=15.0):
    """从官方测速文件用 Range 只下约 nbytes 算 Mbps，失败返回 None。"""
    req = urllib.request.Request(url, headers={
        "User-Agent": "cf-best/%s" % __version__,
        "Range": "bytes=0-%d" % (nbytes - 1),
    })
    start = time.perf_counter()
    got = 0
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if getattr(resp, "status", 200) not in (200, 206):
                return None
            while got < nbytes:
                if time.perf_counter() - start > timeout:
                    break
                chunk = resp.read(min(65536, nbytes - got))
                if not chunk:
                    break
                got += len(chunk)
    except Exception:
        return None
    elapsed = time.perf_counter() - start
    if got < 100_000 or elapsed <= 0:
        return None
    return got * 8 / elapsed / 1_000_000.0


def build_provider_report(provider, rows, isp, source_note, line_note,
                          has_download, now=None):
    """纯函数：通用机房测速报告（BandwagonHost/Vultr/Hetzner）。"""
    now = now or datetime.datetime.now()
    ok = [r for r in rows if r.get("avg") is not None]
    ok.sort(key=lambda r: (r.get("loss") or 0, r["avg"]))
    out = ["# %s 机房测速报告" % provider, "",
           "- 脚本版本：EdgeForge cf-best %s" % __version__,
           "- 时间：%s" % now.strftime("%Y-%m-%d %H:%M:%S"),
           "- 运营商标签：%s" % isp,
           "- 测试 IP 来源：%s" % source_note,
           "- 说明：%s%s" % (line_note,
                              "下载为官方测速文件用 Range 只下约 2MB，失败显示 -。"
                              if has_download else "无公开下载测速文件，只测延迟。"),
           ""]
    if has_download:
        out.append("| 机房 | 测试 IP | 平均延迟 ms | 丢包 % | 下载 Mbps | 线路说明 |")
        out.append("|---|---|---|---|---|---|")
    else:
        out.append("| 机房 | 测试 IP | 平均延迟 ms | 丢包 % | 线路说明 |")
        out.append("|---|---|---|---|---|")
    for r in rows:
        avg = "%.0f" % r["avg"] if r.get("avg") is not None else "测不通"
        loss = "%.0f" % r["loss"] if r.get("loss") is not None else "-"
        if has_download:
            speed = ("%.1f" % r["speed_mbps"] if r.get("speed_mbps") else "-")
            out.append("| %s | %s | %s | %s | %s | %s |"
                       % (r["label"], r["ip"], avg, loss, speed, r["note"]))
        else:
            out.append("| %s | %s | %s | %s | %s |"
                       % (r["label"], r["ip"], avg, loss, r["note"]))
    out.append("")
    if ok:
        best = ok[0]
        out.append("建议：本次 %s 下 %s 表现最好（平均 %.0f ms、丢包 %s%%）。"
                   "买机前建议晚高峰再测一轮确认。"
                   % (isp, best["label"], best["avg"],
                      ("%.0f" % best["loss"])
                      if best.get("loss") is not None else "?"))
    else:
        out.append("全部测不通：请确认已关代理；测试 IP 可能已变更，"
                   "测不通不等于机房不通（目标可能只回 ping）。")
    out.append("")
    return "\n".join(out)


def run_provider(args, provider, targets, source_note, line_note):
    """通用机房测速：targets 每项 (label, ip, download_url或None, note)
    或 (label, ip, note)（无下载）。ping 优先、TCP 降级。"""
    now = datetime.datetime.now()
    has_download = any(len(t) == 4 and t[2] for t in targets)
    print("%s 机房测速（%s）" % (provider, source_note))
    print("提醒：关代理、晚高峰测最准；电信/联通/移动分开测。%s" % line_note)
    rows = []
    for target in targets:
        if len(target) == 4:
            label, ip, download_url, note = target
        else:
            label, ip, note = target
            download_url = None
        print("测 %s %s（%s）…" % (label, ip, note))
        avg, loss = ping_host(ip, args.ping_count)
        method = "ping"
        if avg is None:
            avg, loss = tcp_probe(ip)
            method = "TCP 连接（ping 无结果降级）"
        if avg is not None:
            print("  平均 %.0f ms，丢包 %s%%（%s）"
                  % (avg, ("%.0f" % loss) if loss is not None else "?", method))
        else:
            print("  测不通（%s）" % method)
        speed = None
        if download_url:
            speed = provider_download_speed(download_url)
            print("  下载 %s（官方测速文件 Range 约 2MB）"
                  % (("%.1f Mbps" % speed) if speed else "-（下载测速失败）"))
        rows.append({"label": label, "ip": ip, "note": note, "avg": avg,
                     "loss": loss, "method": method, "speed_mbps": speed})
    return build_provider_report(provider, rows, args.isp, source_note,
                                 line_note, has_download, now=now)



def build_dmit_report(rows, isp, now=None):
    """纯函数：由 DMIT 四目标测速结果生成 Markdown 报告。

    rows 每项含 label/ip/note/avg/loss/method，avg 为 None 时如实写测不通。
    LAX EB 只有在降级 TCP 探测且测不通时才加 DMIT_EB_TCP_NOTE 标注；
    ping 测通、或 TCP 降级测通时都不加（标注只解释 TCP 测不通这一种情况）。
    """
    now = now or datetime.datetime.now()
    ok = [r for r in rows if r.get("avg") is not None]
    ok.sort(key=lambda r: (r.get("loss") or 0, r["avg"]))
    out = ["# DMIT 机房测速报告", "",
           "- 脚本版本：EdgeForge cf-best %s" % __version__,
           "- 时间：%s" % now.strftime("%Y-%m-%d %H:%M:%S"),
           "- 运营商标签：%s" % isp,
           "- 测试对象：DMIT 四目标（来源 lg.dmit.sh，核实日期 2026-12-24）",
           "- 说明：Pro 为 CN2 GIA 优化线路（各目标口径见线路说明），"
           "LAX EB 为联通 AS9929 + 移动 CMIN2（电信跨网）；"
           "ping 优先，ping 无结果时降级 TCP 连接测时（探测方式列注明）。", "",
           "| 机房 | 测试 IP | 平均延迟 ms | 丢包 % | 探测方式 | 线路说明 |",
           "|---|---|---|---|---|---|"]
    for r in rows:
        avg = "%.0f" % r["avg"] if r.get("avg") is not None else "测不通"
        loss = "%.0f" % r["loss"] if r.get("loss") is not None else "-"
        out.append("| %s | %s | %s | %s | %s | %s |"
                   % (r["label"], r["ip"], avg, loss, r["method"], r["note"]))
    out.append("")
    for r in rows:
        if ("LAX EB" in r["label"] and r.get("avg") is None
                and str(r.get("method", "")).startswith("TCP")):
            out.append("注意：%s 本次 ping 无结果、降级 TCP 也测不通：%s。"
                       % (r["label"], DMIT_EB_TCP_NOTE))
            out.append("")
    if ok:
        best = ok[0]
        out.append("建议：本次 %s 下 %s 表现最好（平均 %.0f ms、丢包 %s%%，"
                   "线路说明：%s）。买机前建议晚高峰再测一轮确认，"
                   "电信/联通/移动分开测、分开看。"
                   % (isp, best["label"], best["avg"],
                      ("%.0f" % best["loss"])
                      if best.get("loss") is not None else "?",
                      best["note"]))
    else:
        out.append("全部测不通：请确认已关代理；测试地址可能已变更，"
                   "可去 DMIT 官方 Looking Glass（lg.dmit.sh）查最新测试地址。")
    out.append("")
    return "\n".join(out)


def run_dmit(args):
    now = datetime.datetime.now()
    print("DMIT 机房测速（四目标，来源 lg.dmit.sh，核实日期 2026-12-24）")
    print("提醒：关代理、晚高峰测最准；电信/联通/移动分开测。"
          "Pro 为 CN2 GIA 优化线路，LAX EB 为联通 AS9929 + 移动 CMIN2"
          "（电信跨网）；ping 优先，ping 无结果才降级 TCP 连接测时。")
    rows = []
    for label, ip, note in DMIT_TARGETS:
        print("测 %s %s（%s）…" % (label, ip, note))
        avg, loss = ping_host(ip, args.ping_count)
        method = "ping"
        if avg is None:
            avg, loss = tcp_probe(ip)
            method = "TCP 连接（ping 无结果降级）"
        if avg is not None:
            print("  平均 %.0f ms，丢包 %s%%（%s）"
                  % (avg, ("%.0f" % loss) if loss is not None else "?", method))
        else:
            print("  测不通（%s）" % method)
            if "LAX EB" in label and method.startswith("TCP"):
                print("  注意：%s。" % DMIT_EB_TCP_NOTE)
        rows.append({"label": label, "ip": ip, "note": note,
                     "avg": avg, "loss": loss, "method": method})
    return build_dmit_report(rows, args.isp, now=now)


# ---------------------------------------------------------------------------
# 主入口
# ---------------------------------------------------------------------------

# 默认值：电脑版 / 手机版（--phone）。用户显式传的参数永远优先。
DEFAULTS = {"sample": 600, "trace_limit": 120, "workers": 100,
            "speed_bytes": 5_000_000, "ping_count": 10}
PHONE_DEFAULTS = {"sample": 240, "trace_limit": 60, "workers": 24,
                  "speed_bytes": 2_000_000, "ping_count": 6}

# 默认报告目录：当前目录下的 cf-best-reports/，不存在时自动创建，
# 历次 .md 报告集中放这里，不散落在运行目录里。
REPORT_DIR = "cf-best-reports"


def default_report_path(now=None):
    """默认报告路径：cf-best-reports/cf-best-report-<时间>.md。"""
    now = now or datetime.datetime.now()
    return "%s/cf-best-report-%s.md" % (
        REPORT_DIR, now.strftime("%Y%m%d-%H%M%S"))


def prepare_output_path(output="", now=None):
    """定报告路径并建好父目录，返回路径。

    未指定 --output 时用默认路径（cf-best-reports/ 下）；
    指定了就尊重用户路径。父目录不存在则创建（含多级）。
    """
    out_path = output or default_report_path(now)
    parent = os.path.dirname(out_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    return out_path


def parse_args(argv=None):
    """解析参数并填默认值（--phone 时用手机版默认值）。可被单元测试直接调用。"""
    p = argparse.ArgumentParser(
        description="EdgeForge 测速：CF 多地区优选 IP / DMIT / RackNerd / BandwagonHost / Vultr / Hetzner 机房测速。"
                    "测速前请关掉代理，晚高峰测最准。")
    p.add_argument("--version", action="version",
                   version="EdgeForge cf-best %s" % __version__,
                   help="显示脚本版本")
    p.add_argument("--domain", default="", help="隧道域名（CF 优选模式必填），如 tunnel.example.com")
    p.add_argument("--isp", default="telecom",
                   help="运营商标签：电信 / 联通 / 移动（默认电信，只写进报告）")
    p.add_argument("--regions", default="jp,kr,hk,tw,sg,nl,de,gb,fr,us,ca,au",
                   help="要看的地区，逗号分隔：jp,kr,hk,tw,sg,nl,de,gb,fr,us,ca,au（默认十二地区全开，日本置顶）")
    p.add_argument("--keep", type=int, default=3, help="每地区保留行数，一行一个 IP:端口（默认 3）")
    p.add_argument("--ports", default="all",
                   help="要测的 CF HTTPS 端口，逗号分隔：443,2053,2083,2087,2096,8443"
                        "（默认六个全测；只测 443 写 --ports 443，耗时约 1/6）")
    p.add_argument("--sample", type=int, default=None,
                   help="抽样 IP 总数（默认约 600，--phone 时 240）")
    p.add_argument("--trace-limit", type=int, default=None,
                   help="查落点的候选数，取延迟最低的这些（默认 120，--phone 时 60）")
    p.add_argument("--workers", type=int, default=None,
                   help="并发数（默认 100，--phone 时 24，防发热限速）")
    p.add_argument("--ipv6", action="store_true",
                   help="加扫 Cloudflare 官方 IPv6 段（默认关；端口与 IPv4 同套 "
                        "443/2053/2083/2087/2096/8443，抽样封顶、耗时更长；"
                        "结果写 [地址]:端口，需节点/客户端支持 IPv6）")
    p.add_argument("--no-speed", action="store_true", help="跳过下载测速，只按延迟排名")
    p.add_argument("--speed-bytes", type=int, default=None,
                   help="每 IP 下载测速字节数（默认 5MB，--phone 时 2MB，省流量）")
    p.add_argument("--racknerd", action="store_true",
                   help="RackNerd 机房测速模式（洛杉矶 DC-03 主推 / DC-02、"
                        "圣何塞、西雅图四机房，普通 BGP、非大陆优化）")
    p.add_argument("--dmit", action="store_true", dest="dmit",
                   help="DMIT 机房测速模式（东京 TYO Pro / 香港 HKG Pro / "
                        "洛杉矶 LAX Pro 为 CN2 GIA 优化，洛杉矶 LAX EB 为"
                        "联通 AS9929 + 移动 CMIN2；ping 优先、TCP 降级）")
    p.add_argument("--bandwagon", action="store_true",
                   help="BandwagonHost 机房测速（无公开 Looking Glass，"
                        "测试 IP 第三方目录记载，只测延迟）")
    p.add_argument("--vultr", action="store_true",
                   help="Vultr 机房测速（东京/新加坡/洛杉矶/法兰克福，"
                        "官方 Looking Glass，普通 BGP、非大陆优化）")
    p.add_argument("--hetzner", action="store_true",
                   help="Hetzner 机房测速（FSN1/NBG1/HEL1/新加坡，"
                        "官方测速主机，普通 BGP、非大陆优化）")
    p.add_argument("--ping-count", type=int, default=None,
                   help="机房测速模式 ping 包数（默认 10，--phone 时 6）")
    p.add_argument("--phone", action="store_true",
                   help="手机模式（a-Shell mini 等终端 App）：降低并发与抽样量、"
                        "减小测速体积，防发热和被运营商限速，报告更紧凑")
    p.add_argument("--seed", type=int, default=None, help="随机种子（复现抽样用，一般不用填）")
    p.add_argument("--output", default="",
                   help="报告文件路径（默认存到当前目录 cf-best-reports/ 文件夹，"
                        "不存在自动创建；指定路径的父目录不存在也会自动创建）")
    args = p.parse_args(argv)

    try:
        args.ports = parse_ports(args.ports)
    except ValueError as e:
        p.error(str(e))

    sample_explicit = args.sample is not None
    defaults = PHONE_DEFAULTS if args.phone else DEFAULTS
    for key, value in defaults.items():
        if getattr(args, key) is None:
            setattr(args, key, value)

    # 手机模式多端口：总探测量 = IP 数×端口数，未显式给 --sample 时自动
    # 下调抽样保持组合总数不变，防发热；报告里会注明（sample_adjusted_from）。
    args.sample_adjusted_from = None
    if args.phone and len(args.ports) > 1 and not sample_explicit:
        args.sample_adjusted_from = args.sample
        args.sample = max(40, -(-args.sample // len(args.ports)))

    datacenter_modes = [args.dmit, args.racknerd, args.bandwagon,
                        args.vultr, args.hetzner]
    if sum(1 for m in datacenter_modes if m) > 1:
        p.error("机房测速模式不能同时使用，请分开测")
    if args.ipv6 and any(datacenter_modes):
        p.error("--ipv6 只用于 CF 优选模式，机房测速不加这个参数")
    try:
        args.isp = normalize_isp(args.isp)
    except ValueError as e:
        p.error(str(e))
    # 域名校验：给了就必须合法（CF 模式必填在 main 判空）；
    # 归一为小写 ASCII 后 SNI/Host/报告同一口径。
    if args.domain:
        try:
            args.domain = validate_domain(args.domain)
        except ValueError as e:
            p.error(str(e))
    # 数值参数范围（默认值填完、手机抽样下调后再统一校验）
    for name in PARAM_LIMITS:
        try:
            validate_int_range(name, getattr(args, name))
        except ValueError as e:
            p.error(str(e))
    if args.seed is not None and not 0 <= args.seed <= 2_147_483_647:
        p.error("随机种子须为 0-2147483647 的整数")
    if len(args.output) > 4096 or "\x00" in args.output:
        p.error("报告路径不合法（过长或含空字符）")
    regions = []
    for r in args.regions.split(","):
        r = r.strip().lower()
        if r and r not in regions:
            regions.append(r)
    args.regions = regions
    if not args.regions:
        p.error("地区不能为空，可选 jp,kr,hk,tw,sg,nl,de,gb,fr,us,ca,au")
    unknown = [r for r in args.regions if r not in REGION_NAME]
    if unknown:
        p.error("未知地区 %s，可选 jp,kr,hk,tw,sg,nl,de,gb,fr,us,ca,au" % ",".join(unknown))
    return args


def main(argv=None):
    args = parse_args(argv)

    if any(os.environ.get(k) for k in ("https_proxy", "HTTPS_PROXY",
                                       "http_proxy", "HTTP_PROXY", "all_proxy")):
        print("提醒：检测到代理环境变量，测速前请关掉代理/VPN，"
              "否则测的是代理线路、结果不准。")

    if args.phone:
        print("手机模式：并发 %d、抽样约 %d 个 IP × %d 个端口，已降速防发热；"
              "请关掉 Surge 等代理再测。"
              % (args.workers, args.sample, len(args.ports)))

    now = datetime.datetime.now()
    if args.dmit:
        report = run_dmit(args)
    elif args.racknerd:
        report = run_racknerd(args)
    elif args.bandwagon:
        report = run_provider(
            args, "BandwagonHost", BANDWAGON_TARGETS,
            "BandwagonHost 无公开 Looking Glass（官方 LG 在 KiwiVM 登录后），"
            "测试 IP 为第三方目录一致记载、无官方归属依据，结果是该第三方 IP 的延迟、不代表官方机房延迟，核实日期 2026-12-29",
            "线路口径为第三方目录记载、非官方承诺。")
    elif args.vultr:
        report = run_provider(
            args, "Vultr", VULTR_TARGETS,
            "Vultr 官方 Looking Glass 公开信息，IP 为官方 LG 主机名（*-ping.vultr.com）DNS 解析结果，核实日期 2026-12-29",
            "普通 BGP、非大陆优化；测的是 Looking Glass 服务器，"
            "近似机房网络，不是 VPS 实例。")
    elif args.hetzner:
        report = run_provider(
            args, "Hetzner", HETZNER_TARGETS,
            "Hetzner 官方测速主机公开信息，IP 为官方测速主机名（*-speed.hetzner.com）DNS 解析结果，核实日期 2026-12-29",
            "普通 BGP、非大陆优化；测的是测速服务器，"
            "近似机房网络，不是 VPS 实例。")
    else:
        if not args.domain:
            print("错误：CF 优选模式需要 --domain 隧道域名"
                  "（或加 --dmit/--racknerd/--bandwagon/--vultr/--hetzner 测机房）",
                  file=sys.stderr)
            return 2
        results, notes = run_cf_scan(args)
        now = datetime.datetime.now()
        report = build_report(results, args.regions, args.keep, args.isp,
                              args.domain, notes, now=now,
                              compact=args.phone, ports=args.ports,
                              ipv6=args.ipv6)

    print()
    print(report)
    try:
        out_path = prepare_output_path(args.output, now=now)
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(report)
        print("报告已存：%s" % out_path)
    except OSError as e:
        print("报告存文件失败：%s" % e, file=sys.stderr)
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
