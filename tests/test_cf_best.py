#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""cf-best.py 离线单元测试（假数据，不联网）。运行：python3 -m unittest discover tests -v"""
import os
import random
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import importlib.util
spec = importlib.util.spec_from_file_location(
    "cf_best", os.path.join(os.path.dirname(__file__), "..", "scripts", "cf-best.py"))
cf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cf)


class TestColoRegion(unittest.TestCase):
    def test_known(self):
        self.assertEqual(cf.colo_region("NRT"), "jp")
        self.assertEqual(cf.colo_region("kix"), "jp")
        self.assertEqual(cf.colo_region("ICN"), "kr")
        self.assertEqual(cf.colo_region("HKG"), "hk")
        self.assertEqual(cf.colo_region("TPE"), "tw")
        self.assertEqual(cf.colo_region("SIN"), "sg")
        self.assertEqual(cf.colo_region("AMS"), "nl")
        self.assertEqual(cf.colo_region("FRA"), "de")
        self.assertEqual(cf.colo_region("LAX"), "us")
        # 新增四地区（十二地区）
        self.assertEqual(cf.colo_region("LHR"), "gb")
        self.assertEqual(cf.colo_region("MAN"), "gb")
        self.assertEqual(cf.colo_region("CDG"), "fr")
        self.assertEqual(cf.colo_region("MRS"), "fr")
        self.assertEqual(cf.colo_region("YYZ"), "ca")
        self.assertEqual(cf.colo_region("YVR"), "ca")
        self.assertEqual(cf.colo_region("SYD"), "au")
        self.assertEqual(cf.colo_region("MEL"), "au")
        self.assertEqual(len(cf.REGIONS), 12)

    def test_unknown(self):
        self.assertEqual(cf.colo_region("BKK"), "other")
        self.assertEqual(cf.colo_region(""), "other")
        self.assertEqual(cf.colo_region(None), "other")


class TestSample(unittest.TestCase):
    def test_sample_count_and_unique(self):
        ips = cf.sample_ips(cf.BUILTIN_CF_RANGES, 600, random.Random(42))
        self.assertEqual(len(ips), len(set(ips)))
        self.assertGreaterEqual(len(ips), 590)


class TestReport(unittest.TestCase):
    def fake(self):
        return [
            {"ip": "104.16.1.1", "colo": "NRT", "latency_ms": 80, "speed_mbps": 50},
            {"ip": "104.16.1.2", "colo": "KIX", "latency_ms": 60, "speed_mbps": 90},
            {"ip": "104.16.1.3", "colo": "ICN", "latency_ms": 70, "speed_mbps": None},
            {"ip": "104.16.1.4", "colo": "BKK", "latency_ms": 90, "speed_mbps": 30},
            {"ip": "104.16.1.5", "colo": "SIN", "latency_ms": 85, "speed_mbps": 40},
            {"ip": "104.16.1.6", "colo": "TPE", "latency_ms": 55, "speed_mbps": 60},
        ]

    def test_japan_first_and_no_landing(self):
        md = cf.build_report(self.fake(),
                             ["jp", "kr", "hk", "tw", "sg", "nl", "de", "us"],
                             3, "电信", "tunnel.example.com")
        self.assertLess(md.index("## 日本"), md.index("## 韩国"))
        self.assertLess(md.index("## 香港"), md.index("## 台湾"))
        self.assertLess(md.index("## 台湾"), md.index("## 新加坡"))
        self.assertLess(md.index("## 新加坡"), md.index("## 荷兰"))
        self.assertIn("无落点", md)               # 香港/荷兰/德国/美国无数据
        self.assertIn("其它落点", md)             # BKK 如实列出
        self.assertIn("BKK", md)
        # 日本内按延迟从低到高：KIX 60ms 排在 NRT 80ms 前
        self.assertLess(md.index("104.16.1.2"), md.index("104.16.1.1"))
        self.assertIn("排名：按延迟 ms 从低到高", md)

    def test_manual_replace_instructions(self):
        md = cf.build_report(self.fake(), ["jp"], 3, "联通", "t.example.com")
        self.assertIn("怎么用这份名单", md)
        self.assertIn("改前地址：t.example.com", md)
        self.assertIn("改后地址：<优选 IP>", md)
        self.assertIn("SNI / Host：改前改后都是 t.example.com", md)

class TestDistributionAndFallback(unittest.TestCase):
    def fake(self):
        # 模拟 Wen 实测形态：只勾台湾、实际落点在日本/香港/其它
        return [
            {"ip": "104.16.2.1", "colo": "NRT", "latency_ms": 70, "speed_mbps": 80},
            {"ip": "104.16.2.2", "colo": "NRT", "latency_ms": 75, "speed_mbps": None},
            {"ip": "104.16.2.3", "colo": "KIX", "latency_ms": 65, "speed_mbps": 60},
            {"ip": "104.16.2.4", "colo": "HKG", "latency_ms": 45, "speed_mbps": 100},
            {"ip": "104.16.2.5", "colo": "BKK", "latency_ms": 90, "speed_mbps": None},
        ]

    def test_distribution_counts_unselected_regions(self):
        dist = cf.landing_distribution(self.fake())
        self.assertEqual([(k, n) for k, n, _c in dist],
                         [("jp", 3), ("hk", 1), ("other", 1)])
        self.assertEqual(dist[0][2], [("NRT", 2), ("KIX", 1)])
        md = cf.build_report(self.fake(), ["tw"], 3, "电信", "et.example.io")
        self.assertIn("落点分布（确认落点 5 个组合）", md)
        self.assertIn("| 日本 | 3 | NRT 2、KIX 1 |", md)
        self.assertIn("| 香港 | 1 | HKG 1 |", md)
        self.assertIn("| 其它 | 1 | BKK 1 |", md)

    def test_fallback_when_selected_region_empty(self):
        md = cf.build_report(self.fake(), ["tw"], 3, "电信", "et.example.io")
        self.assertIn("无落点", md)
        self.assertIn("备选（台湾无落点时先用这些）", md)
        # 备选按延迟从低到高：HKG 45ms 在 KIX 65ms 前，且标注实际地区
        self.assertLess(md.index("104.16.2.4"), md.index("104.16.2.3"))
        self.assertIn("| 104.16.2.4:443 | HKG | 香港 | 45 | 100.0 |", md)
        # keep=3 只给 3 个备选，延迟最高的 BKK 不进备选表
        fallback_section = md.split("备选（")[1].split("##")[0]
        self.assertNotIn("104.16.2.5", fallback_section)

    def test_no_fallback_when_all_selected_have_landing(self):
        md = cf.build_report(self.fake(), ["jp", "hk"], 3, "电信", "et.example.io")
        self.assertNotIn("备选（", md)

    def test_speed_targets_include_fallback(self):
        targets = cf.select_speed_targets(self.fake(), ["tw"], 3)
        ips = [r["ip"] for r in targets]
        self.assertTrue(ips)  # 不再是 0 个候选
        self.assertIn("104.16.2.4", ips)  # 全场延迟最低进测速
        self.assertEqual(len(ips), len(set(ips)))  # 去重

    def test_trace_fallback_note_wording(self):
        note = cf.trace_fallback_note("et.example.io")
        self.assertIn("不等于域名填错", note)
        self.assertIn("节点本身用该域名能连通，名单可正常使用", note)
        self.assertNotIn("未接入 Cloudflare", note)
        self.assertNotIn("隧道域名填错", note)


class TestPingParse(unittest.TestCase):
    def test_linux(self):
        avg, loss = cf.parse_ping_output(
            "10 packets transmitted, 10 received, 0% packet loss, time 1805ms\n"
            "rtt min/avg/max/mdev = 50.1/55.5/60.2/3.1 ms")
        self.assertEqual(avg, 55.5)
        self.assertEqual(loss, 0.0)

    def test_windows_en(self):
        avg, loss = cf.parse_ping_output(
            "Packets: Sent = 10, Received = 9, Lost = 1 (10% loss),\n"
            "Minimum = 50ms, Maximum = 70ms, Average = 58ms")
        self.assertEqual(avg, 58.0)
        self.assertEqual(loss, 10.0)

    def test_windows_zh(self):
        avg, loss = cf.parse_ping_output(
            "数据包: 已发送 = 10，已接收 = 10，丢失 = 0 (0% 丢失)，\n"
            "最短 = 50ms，最长 = 70ms，平均 = 58ms")
        self.assertEqual(avg, 58.0)
        self.assertEqual(loss, 0.0)


class TestPhoneMode(unittest.TestCase):
    def test_desktop_defaults(self):
        a = cf.parse_args(["--domain", "t.example.com"])
        self.assertFalse(a.phone)
        self.assertEqual((a.sample, a.trace_limit, a.workers,
                          a.speed_bytes, a.ping_count),
                         (600, 120, 100, 5_000_000, 10))

    def test_phone_defaults_lower(self):
        # 手机基础默认值抽样 240；默认六端口全测时再自动下调到 40 防发热
        a = cf.parse_args(["--domain", "t.example.com", "--phone",
                           "--ports", "443"])
        self.assertTrue(a.phone)
        self.assertEqual((a.sample, a.trace_limit, a.workers,
                          a.speed_bytes, a.ping_count),
                         (240, 60, 24, 2_000_000, 6))
        a = cf.parse_args(["--domain", "t.example.com", "--phone"])
        self.assertEqual(a.sample, 40)
        for key in cf.PHONE_DEFAULTS:
            self.assertLess(cf.PHONE_DEFAULTS[key], cf.DEFAULTS[key])

    def test_explicit_value_wins_over_phone(self):
        a = cf.parse_args(["--domain", "t.example.com", "--phone",
                           "--sample", "500", "--workers", "50"])
        self.assertEqual(a.sample, 500)
        self.assertEqual(a.workers, 50)
        self.assertEqual(a.trace_limit, 60)  # 未显式传的仍用手机默认值

    def test_compact_report(self):
        rows = [{"ip": "104.16.1.1", "colo": "NRT",
                 "latency_ms": 80, "speed_mbps": 50}]
        full = cf.build_report(rows, ["jp"], 3, "电信", "t.example.com")
        compact = cf.build_report(rows, ["jp"], 3, "电信", "t.example.com",
                                  compact=True)
        self.assertIn("104.16.1.1", compact)
        self.assertIn("SNI/Host 保持 t.example.com", compact)
        self.assertIn("104.16.1.1:443", compact)
        self.assertNotIn("怎么用这份名单", compact)
        self.assertLess(len(compact), len(full))


class TestPorts(unittest.TestCase):
    def test_parse_default_and_all(self):
        self.assertEqual(cf.parse_ports("443"), [443])
        self.assertEqual(cf.parse_ports(None), cf.CF_HTTPS_PORTS)
        self.assertEqual(cf.parse_ports("all"), cf.CF_HTTPS_PORTS)
        self.assertEqual(cf.CF_HTTPS_PORTS,
                         [443, 2053, 2083, 2087, 2096, 8443])

    def test_parse_custom_dedupe_canonical_order(self):
        self.assertEqual(cf.parse_ports("8443,443,8443"), [443, 8443])
        self.assertEqual(cf.parse_ports(" 2096 , 2053 "), [2053, 2096])
        self.assertEqual(cf.parse_ports([8443, "443"]), [443, 8443])

    def test_parse_invalid(self):
        for bad in ["", "80", "443,9999", "abc", "443,,x"]:
            with self.assertRaises(ValueError):
                cf.parse_ports(bad)
        with self.assertRaises(SystemExit):
            cf.parse_args(["--domain", "t.example.com", "--ports", "80"])

    def test_expand_combos(self):
        self.assertEqual(
            cf.expand_combos(["1.1.1.1", "2.2.2.2"], [443, 8443]),
            [("1.1.1.1", 443), ("1.1.1.1", 8443),
             ("2.2.2.2", 443), ("2.2.2.2", 8443)])

    def test_args_defaults_short_command(self):
        # 最短命令只填 --domain：电信 / 十二地区全开 / keep 3 / 六端口全测
        a = cf.parse_args(["--domain", "t.example.com"])
        self.assertEqual(a.isp, "电信")
        self.assertEqual(a.regions, ["jp", "kr", "hk", "tw", "sg", "nl", "de", "gb", "fr", "us", "ca", "au"])
        self.assertEqual(a.keep, 3)
        self.assertEqual(a.ports, cf.CF_HTTPS_PORTS)
        self.assertEqual(a.sample, 600)
        # 显式传参覆盖默认值
        a = cf.parse_args(["--domain", "t.example.com", "--isp", "unicom",
                           "--regions", "jp,hk", "--keep", "5", "--ports", "443"])
        self.assertEqual(a.isp, "联通")
        self.assertEqual(a.regions, ["jp", "hk"])
        self.assertEqual(a.keep, 5)
        self.assertEqual(a.ports, [443])

    def test_args_isp_other_rejected(self):
        # 运营商标签只有电信/联通/移动，「其它/other」明确报错不回退
        for bad in ("other", "其它", "其他", "广电"):
            with self.assertRaises(SystemExit):
                cf.parse_args(["--domain", "t.example.com", "--isp", bad])
        self.assertEqual(cf.normalize_isp("mobile"), "移动")
        with self.assertRaises(ValueError):
            cf.normalize_isp("other")

    def test_args_ports(self):
        a = cf.parse_args(["--domain", "t.example.com", "--ports", "443"])
        self.assertEqual(a.ports, [443])
        a = cf.parse_args(["--domain", "t.example.com", "--ports", "all"])
        self.assertEqual(a.ports, cf.CF_HTTPS_PORTS)
        self.assertEqual(a.sample, 600)  # 电脑版不下调抽样

    def test_phone_multi_port_lowers_sample(self):
        a = cf.parse_args(["--domain", "t.example.com", "--phone",
                           "--ports", "all"])
        self.assertEqual(a.sample, 40)  # 240/6，组合总数不变
        self.assertEqual(a.sample_adjusted_from, 240)
        a = cf.parse_args(["--domain", "t.example.com", "--phone",
                           "--ports", "443,8443"])
        self.assertEqual(a.sample, 120)
        # 显式 --sample 优先，不下调
        a = cf.parse_args(["--domain", "t.example.com", "--phone",
                           "--ports", "all", "--sample", "300"])
        self.assertEqual(a.sample, 300)
        self.assertIsNone(a.sample_adjusted_from)
        # 手机只测 443 不下调
        a = cf.parse_args(["--domain", "t.example.com", "--phone",
                           "--ports", "443"])
        self.assertEqual(a.sample, 240)
        self.assertIsNone(a.sample_adjusted_from)
        # 手机默认六端口全测：自动下调抽样防发热
        a = cf.parse_args(["--domain", "t.example.com", "--phone"])
        self.assertEqual(a.ports, cf.CF_HTTPS_PORTS)
        self.assertEqual(a.sample, 40)
        self.assertEqual(a.sample_adjusted_from, 240)

    def test_report_ranking_with_ports(self):
        rows = [
            {"ip": "104.16.3.1", "port": 443, "colo": "NRT",
             "latency_ms": 80, "speed_mbps": 50},
            {"ip": "104.16.3.1", "port": 8443, "colo": "NRT",
             "latency_ms": 70, "speed_mbps": 90},
            {"ip": "104.16.3.2", "port": 2053, "colo": "HKG",
             "latency_ms": 45, "speed_mbps": 100},
        ]
        md = cf.build_report(rows, ["jp", "tw"], 3, "电信", "t.example.com",
                             ports=[443, 2053, 8443])
        self.assertIn("测速端口：443,2053,8443", md)
        self.assertIn("| IP:端口 |", md)
        # 一行一个 IP:端口：同 IP 两端口各占一行，延迟低的 8443 在前，无备注列
        self.assertIn("104.16.3.1:8443", md)
        self.assertIn("104.16.3.1:443", md)
        self.assertLess(md.index("104.16.3.1:8443"), md.index("104.16.3.1:443"))
        self.assertNotIn("备注", md)
        self.assertNotIn("同 IP 其它端口", md)
        # 落点分布按组合计数：日本 2 个组合
        self.assertIn("落点分布（确认落点 3 个组合）", md)
        self.assertIn("| 日本 | 2 | NRT 2 |", md)
        # 备选带端口与实际地区
        self.assertIn("| 104.16.3.2:2053 | HKG | 香港 | 45 | 100.0 |", md)
        self.assertIn("改后端口：<测出的端口>", md)

    def test_speed_targets_dedupe_by_combo(self):
        rows = [
            {"ip": "104.16.4.1", "port": 443, "colo": "NRT",
             "latency_ms": 80, "speed_mbps": None},
            {"ip": "104.16.4.1", "port": 8443, "colo": "NRT",
             "latency_ms": 70, "speed_mbps": None},
        ]
        targets = cf.select_speed_targets(rows, ["jp"], 3)
        self.assertEqual(len(targets), 2)  # 同 IP 不同端口不去重


class TestRankRows(unittest.TestCase):
    def wen_japan(self):
        # Wen 实测形态：日本同一 IP 六个端口 + 另一个日本 IP + 新加坡
        rows = [
            {"ip": "172.64.53.190", "port": 2053, "colo": "NRT",
             "latency_ms": 55, "speed_mbps": 47.9},
            {"ip": "172.64.53.190", "port": 2083, "colo": "NRT",
             "latency_ms": 77, "speed_mbps": 46.2},
            {"ip": "172.64.53.190", "port": 8443, "colo": "NRT",
             "latency_ms": 42, "speed_mbps": 27.6},
            {"ip": "172.64.53.190", "port": 2096, "colo": "NRT",
             "latency_ms": 42, "speed_mbps": 27.0},
            {"ip": "172.64.53.190", "port": 2087, "colo": "NRT",
             "latency_ms": 78, "speed_mbps": 23.3},
            {"ip": "172.64.53.190", "port": 443, "colo": "NRT",
             "latency_ms": 45, "speed_mbps": 10.3},
            {"ip": "104.16.9.9", "port": 443, "colo": "NRT",
             "latency_ms": 60, "speed_mbps": 30.0},
            {"ip": "162.159.17.0", "port": 8443, "colo": "SIN",
             "latency_ms": 72, "speed_mbps": 27.8},
        ]
        return rows

    def test_region_ranking_one_row_per_combo(self):
        md = cf.build_report(self.wen_japan(), ["jp"], 5, "电信",
                             "et.example.io", ports=[443, 2053, 2083, 2087, 2096, 8443])
        jp = md.split("## 日本")[1].split("##")[0]
        # keep=5 指保留行数：一行一个 IP:端口，同 IP 不同端口各占一行
        # 延迟序：8443(42) 2096(42,速度略低) 443(45) 2053(55) 104.16.9.9(60)
        self.assertEqual(jp.count("172.64.53.190"), 4)
        order = ["172.64.53.190:8443", "172.64.53.190:2096",
                 "172.64.53.190:443", "172.64.53.190:2053", "104.16.9.9:443"]
        self.assertEqual([jp.index(x) for x in order],
                         sorted(jp.index(x) for x in order))
        self.assertNotIn("备注", jp)
        self.assertNotIn("同 IP 其它端口", jp)

    def test_rank_rows_latency_then_speed(self):
        rows = [
            {"ip": "1.1.1.1", "port": 443, "colo": "NRT",
             "latency_ms": 40, "speed_mbps": None},
            {"ip": "1.1.1.1", "port": 8443, "colo": "NRT",
             "latency_ms": 90, "speed_mbps": 20},
            {"ip": "1.1.1.1", "port": 2053, "colo": "NRT",
             "latency_ms": 50, "speed_mbps": 20},
            {"ip": "2.2.2.2", "port": 443, "colo": "NRT",
             "latency_ms": 50, "speed_mbps": 80},
        ]
        ranked = cf.rank_rows(rows)
        # 延迟低者前（无测速的 40ms 也排第一）；延迟相同速度高者前
        self.assertEqual([(r["ip"], r["port"]) for r in ranked],
                         [("1.1.1.1", 443), ("2.2.2.2", 443),
                          ("1.1.1.1", 2053), ("1.1.1.1", 8443)])
        self.assertEqual(len(cf.rank_rows(rows, keep=2)), 2)  # keep 指行数

    def test_fallback_one_row_per_combo(self):
        md = cf.build_report(self.wen_japan(), ["tw"], 3, "电信",
                             "et.example.io")
        fb = md.split("备选（")[1].split("##")[0]
        # keep=3 指 3 行：全场延迟最低三行是同 IP 的 8443/2096/443
        self.assertEqual(fb.count("172.64.53.190"), 3)
        order = ["172.64.53.190:8443", "172.64.53.190:2096",
                 "172.64.53.190:443"]
        self.assertEqual([fb.index(x) for x in order],
                         sorted(fb.index(x) for x in order))
        self.assertNotIn("备注", fb)
        self.assertNotIn("同 IP 其它端口", fb)

    def test_speed_targets_lowest_latency_combos(self):
        rows = [{"ip": "172.64.53.190", "port": p, "colo": "NRT",
                 "latency_ms": 40 + i, "speed_mbps": None}
                for i, p in enumerate([443, 2053, 2083, 2087, 2096, 8443])]
        rows += [{"ip": "104.16.9.%d" % i, "port": 443, "colo": "NRT",
                  "latency_ms": 60 + i, "speed_mbps": None}
                 for i in range(6)]
        targets = cf.select_speed_targets(rows, ["jp"], 3)
        ips = [r["ip"] for r in targets]
        # 候选名额 keep*2=6，按延迟取组合：同 IP 六端口延迟最低，全进候选
        self.assertEqual(len(ips), 6)
        self.assertEqual(ips.count("172.64.53.190"), 6)


class TestRackNerd(unittest.TestCase):
    def test_targets_four_datacenters_dc03_first(self):
        self.assertEqual(
            [(label, ip, host) for label, ip, host, _note
             in cf.RACKNERD_TARGETS],
            [("洛杉矶 DC-03（主推）", "107.174.51.158",
              "lg-lax03.racknerd.com"),
             ("洛杉矶 DC-02", "204.13.154.3", "lg-lax02.racknerd.com"),
             ("圣何塞", "192.210.207.88", "lg-sj.racknerd.com"),
             ("西雅图", "192.3.253.2", "lg-sea.racknerd.com")])
        for _label, _ip, _host, note in cf.RACKNERD_TARGETS:
            self.assertIn("普通 BGP", note)
            self.assertIn("非大陆优化", note)
        # DC-02 官方页空回复的如实注明不能丢
        self.assertIn("空回复", cf.RACKNERD_TARGETS[1][3])
        self.assertIn("443/80 实测 open", cf.RACKNERD_TARGETS[1][3])

    def fake_rows(self):
        return [
            {"label": label, "ip": ip, "lg_host": host, "note": note,
             "avg": avg, "loss": loss, "method": "ping",
             "speed_mbps": speed}
            for (label, ip, host, note), avg, loss, speed in zip(
                cf.RACKNERD_TARGETS,
                [170, None, 180, 190], [0, None, 0, 10],
                [88.8, None, 66.6, None])]

    def test_report_wording_and_failures_shown_as_dash(self):
        md = cf.build_racknerd_report(self.fake_rows(), "电信")
        self.assertIn("# RackNerd 机房测速报告", md)
        self.assertIn("普通 BGP、非大陆优化", md)
        self.assertIn("160-190ms", md)
        self.assertIn("近似机房网络，不是 VPS 实例", md)
        self.assertIn("洛杉矶 DC-03（主推）", md)
        self.assertIn("lg-lax03.racknerd.com", md)
        self.assertIn("88.8", md)
        # DC-02 测不通 + 下载失败如实显示，不编造数字
        dc02 = [ln for ln in md.splitlines() if "DC-02" in ln][0]
        self.assertIn("测不通", dc02)
        self.assertIn("| - |", dc02)
        self.assertIn("表现最好", md)
        self.assertNotIn("CN2", md)  # CN2 只许出现在 DMIT 语境

    def test_report_all_unreachable(self):
        rows = self.fake_rows()
        for r in rows:
            r["avg"] = None
            r["loss"] = None
            r["speed_mbps"] = None
        md = cf.build_racknerd_report(rows, "联通")
        self.assertIn("全部测不通", md)
        self.assertNotIn("表现最好", md)

    def test_racknerd_and_dmit_flags_are_independent(self):
        # 双测速并存：--dmit 是真 DMIT，不再是 --racknerd 的别名
        a = cf.parse_args(["--racknerd"])
        self.assertTrue(a.racknerd)
        self.assertFalse(a.dmit)
        a = cf.parse_args(["--dmit"])
        self.assertTrue(a.dmit)
        self.assertFalse(a.racknerd)
        a = cf.parse_args(["--domain", "t.example.com"])
        self.assertFalse(a.racknerd)
        self.assertFalse(a.dmit)
        # 两个机房模式不能同时跑，分开测
        with self.assertRaises(SystemExit):
            cf.parse_args(["--dmit", "--racknerd"])

    def test_download_speed_range_and_failure(self):
        import unittest.mock as mock
        seen = {}

        class FakeResp:
            status = 206

            def __init__(self):
                self.left = 2_000_000

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def read(self, n):
                take = min(n, self.left)
                self.left -= take
                return b"x" * take

        def fake_urlopen(req, timeout=None):
            seen["url"] = req.full_url
            seen["range"] = req.get_header("Range")
            return FakeResp()

        with mock.patch.object(cf.urllib.request, "urlopen", fake_urlopen):
            mbps = cf.racknerd_download_speed("lg-lax03.racknerd.com")
        self.assertEqual(
            seen["url"],
            "https://lg-lax03.racknerd.com/test_files/10MB.test")
        self.assertEqual(seen["range"], "bytes=0-1999999")
        self.assertIsNotNone(mbps)
        self.assertGreater(mbps, 0)
        # 失败返回 None（报告显示 -），不抛错
        with mock.patch.object(cf.urllib.request, "urlopen",
                               side_effect=OSError("boom")):
            self.assertIsNone(
                cf.racknerd_download_speed("lg-lax02.racknerd.com"))


class TestDMIT(unittest.TestCase):
    def test_targets_four_with_line_notes(self):
        self.assertEqual(
            cf.DMIT_TARGETS,
            [("东京 TYO Pro", "191.222.210.210", "回程 CN2 GIA 优化"),
             ("香港 HKG Pro", "191.222.216.216",
              "电信 CN2 GIA / 联通优化 / 移动 CMI"),
             ("洛杉矶 LAX Pro", "179.255.100.100", "三网回程强制 CN2 GIA"),
             ("洛杉矶 LAX EB", "154.17.229.24",
              "联通 AS9929 + 移动 CMIN2（电信跨网）")])
        # EB 不是 CN2，口径不能混
        self.assertNotIn("CN2", cf.DMIT_TARGETS[3][2])

    def fake_rows(self, eb_avg=180, eb_loss=0, eb_method="ping"):
        return [
            {"label": label, "ip": ip, "note": note,
             "avg": avg, "loss": loss, "method": method}
            for (label, ip, note), avg, loss, method in zip(
                cf.DMIT_TARGETS,
                [52, 63, 150, eb_avg], [0, 0, 0, eb_loss],
                ["ping", "ping", "ping", eb_method])]

    def test_report_wording(self):
        md = cf.build_dmit_report(self.fake_rows(), "电信")
        self.assertIn("# DMIT 机房测速报告", md)
        self.assertIn("EdgeForge cf-best %s" % cf.__version__, md)
        self.assertIn("lg.dmit.sh", md)
        self.assertIn("2026-12-24", md)
        self.assertIn("回程 CN2 GIA 优化", md)
        self.assertIn("电信 CN2 GIA / 联通优化 / 移动 CMI", md)
        self.assertIn("三网回程强制 CN2 GIA", md)
        self.assertIn("联通 AS9929 + 移动 CMIN2（电信跨网）", md)
        self.assertIn("ping 优先", md)
        self.assertIn("表现最好", md)
        self.assertIn("东京 TYO Pro", md)

    def test_eb_tcp_note_only_when_tcp_fallback_fails(self):
        note = "该目标可能不支持 TCP 探测（如只回 ping），测不通不等于机房不通"
        self.assertEqual(cf.DMIT_EB_TCP_NOTE, note)
        # ping 测通：不标注
        md = cf.build_dmit_report(self.fake_rows(), "电信")
        self.assertNotIn(note, md)
        # TCP 降级测通：不标注
        md = cf.build_dmit_report(
            self.fake_rows(eb_method="TCP 连接（ping 无结果降级）"), "电信")
        self.assertNotIn(note, md)
        # TCP 降级测不通：标注，且 EB 行如实写测不通
        md = cf.build_dmit_report(
            self.fake_rows(eb_avg=None, eb_loss=100,
                           eb_method="TCP 连接（ping 无结果降级）"), "电信")
        self.assertIn(note, md)
        eb = [ln for ln in md.splitlines() if ln.startswith("|") and "LAX EB" in ln][0]
        self.assertIn("测不通", eb)
        # 非 TCP 方式测不通（纯函数防御）：不标注
        md = cf.build_dmit_report(
            self.fake_rows(eb_avg=None, eb_loss=None, eb_method="ping"),
            "电信")
        self.assertNotIn(note, md)

    def test_report_all_unreachable(self):
        rows = self.fake_rows(eb_avg=None, eb_loss=100,
                              eb_method="TCP 连接（ping 无结果降级）")
        for r in rows:
            r["avg"] = None
            r["loss"] = 100
            r["method"] = "TCP 连接（ping 无结果降级）"
        md = cf.build_dmit_report(rows, "联通")
        self.assertIn("全部测不通", md)
        self.assertNotIn("表现最好", md)

    def test_run_dmit_ping_first_tcp_fallback(self):
        import contextlib
        import io
        import unittest.mock as mock
        args = cf.parse_args(["--dmit", "--isp", "telecom"])
        # ping 有结果时不走 TCP
        with mock.patch.object(cf, "ping_host", return_value=(50.0, 0.0)), \
                mock.patch.object(cf, "tcp_probe") as tcp, \
                contextlib.redirect_stdout(io.StringIO()):
            md = cf.run_dmit(args)
        tcp.assert_not_called()
        self.assertIn("| ping |", md)
        # ping 无结果时降级 TCP；EB TCP 也失败时报告带标注
        def fake_tcp(ip):
            return (None, 100.0) if ip == "154.17.229.24" else (160.0, 0.0)
        with mock.patch.object(cf, "ping_host", return_value=(None, None)), \
                mock.patch.object(cf, "tcp_probe", side_effect=fake_tcp), \
                contextlib.redirect_stdout(io.StringIO()):
            md = cf.run_dmit(args)
        self.assertIn("TCP 连接（ping 无结果降级）", md)
        self.assertIn(cf.DMIT_EB_TCP_NOTE, md)


class TestVersion(unittest.TestCase):
    def test_version_is_0_1_2(self):
        self.assertEqual(cf.__version__, "0.1.11")

    def test_version_flag(self):
        import contextlib
        import io
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            with self.assertRaises(SystemExit) as cm:
                cf.parse_args(["--version"])
        self.assertEqual(cm.exception.code, 0)
        self.assertEqual(out.getvalue().strip(),
                         "EdgeForge cf-best %s" % cf.__version__)

    def test_report_header_has_version(self):
        rows = [{"ip": "104.16.5.1", "port": 443, "colo": "NRT",
                 "latency_ms": 80, "speed_mbps": 50}]
        md = cf.build_report(rows, ["jp"], 3, "电信", "t.example.com",
                             ports=[443])
        self.assertIn("- 脚本版本：EdgeForge cf-best %s" % cf.__version__, md)


class TestReportOutputPath(unittest.TestCase):
    """报告默认存 cf-best-reports/（自动创建）；--output 尊重用户路径。"""

    def test_default_path_in_reports_dir(self):
        import datetime
        now = datetime.datetime(2026, 12, 24, 15, 5, 23)
        self.assertEqual(
            cf.default_report_path(now),
            "cf-best-reports/cf-best-report-20261224-150523.md")

    def test_prepare_creates_default_dir(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            old = os.getcwd()
            os.chdir(td)
            try:
                path = cf.prepare_output_path()
                self.assertTrue(path.startswith("cf-best-reports/"))
                self.assertTrue(os.path.isdir("cf-best-reports"))
                # 再跑一次目录已存在不报错
                self.assertTrue(
                    cf.prepare_output_path().startswith("cf-best-reports/"))
            finally:
                os.chdir(old)

    def test_explicit_output_respected_and_parent_created(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            target = os.path.join(td, "my", "nested", "report.md")
            self.assertEqual(cf.prepare_output_path(target), target)
            self.assertTrue(os.path.isdir(os.path.dirname(target)))
            # 显式指定当前目录文件名时不建 cf-best-reports
            old = os.getcwd()
            os.chdir(td)
            try:
                self.assertEqual(cf.prepare_output_path("here.md"), "here.md")
                self.assertFalse(os.path.exists("cf-best-reports"))
            finally:
                os.chdir(old)


class TestIPv6(unittest.TestCase):
    """--ipv6 默认关；开时加扫官方 IPv6 段，抽样/trace 封顶，
    结果 [地址]:端口，端口与 IPv4 同套。"""

    def test_args_default_off_and_flag(self):
        a = cf.parse_args(["--domain", "t.example.com"])
        self.assertFalse(a.ipv6)
        a = cf.parse_args(["--domain", "t.example.com", "--ipv6"])
        self.assertTrue(a.ipv6)
        self.assertEqual(a.ports, cf.CF_HTTPS_PORTS)  # 同套六端口
        # 机房测速模式不接受 --ipv6，不静默忽略
        for mode in ("--dmit", "--racknerd"):
            with self.assertRaises(SystemExit):
                cf.parse_args([mode, "--ipv6"])

    def test_builtin_ranges_v6_valid(self):
        import ipaddress
        self.assertEqual(len(cf.BUILTIN_CF_RANGES_V6), 7)
        for text in cf.BUILTIN_CF_RANGES_V6:
            self.assertEqual(ipaddress.ip_network(text).version, 6, text)
        self.assertEqual(cf.CF_RANGES_V6_URL,
                         "https://www.cloudflare.com/ips-v6")

    def test_sample_caps(self):
        # 抽样封顶：IPv4 抽样一半、绝对上限 300
        self.assertEqual(cf.ipv6_sample_total(600), 300)
        self.assertEqual(cf.ipv6_sample_total(240), 120)
        self.assertEqual(cf.ipv6_sample_total(40), 20)   # 手机六端口下调后
        self.assertEqual(cf.ipv6_sample_total(10000), 300)
        # trace 封顶：上限 1/3
        self.assertEqual(cf.ipv6_trace_limit(120), 40)
        self.assertEqual(cf.ipv6_trace_limit(60), 20)

    def test_sample_ips_v6_in_ranges_and_unique(self):
        import ipaddress
        ips = cf.sample_ips(cf.BUILTIN_CF_RANGES_V6,
                            cf.ipv6_sample_total(600), random.Random(7))
        self.assertEqual(len(ips), len(set(ips)))
        self.assertGreaterEqual(len(ips), 290)
        nets = [ipaddress.ip_network(r) for r in cf.BUILTIN_CF_RANGES_V6]
        for ip in ips:
            addr = ipaddress.ip_address(ip)
            self.assertEqual(addr.version, 6, ip)
            self.assertTrue(any(addr in net for net in nets), ip)

    def test_row_addr_brackets_ipv6(self):
        self.assertEqual(
            cf.row_addr({"ip": "2606:4700::6810:1", "port": 8443}),
            "[2606:4700::6810:1]:8443")
        self.assertEqual(
            cf.row_addr({"ip": "104.16.1.2", "port": 8443}),
            "104.16.1.2:8443")
        self.assertTrue(cf.is_ipv6("2606:4700::1"))
        self.assertFalse(cf.is_ipv6("104.16.1.2"))

    def test_report_ipv6_mixed_grouping(self):
        rows = [
            {"ip": "104.16.1.2", "port": 443, "colo": "NRT",
             "latency_ms": 50, "speed_mbps": 80},
            {"ip": "2606:4700::6810:1", "port": 8443, "colo": "NRT",
             "latency_ms": 42, "speed_mbps": 90},
            {"ip": "2405:b500::1", "port": 443, "colo": "HKG",
             "latency_ms": 60, "speed_mbps": None},
        ]
        md = cf.build_report(rows, ["jp", "hk"], 3, "电信",
                             "tunnel.example.com", ports=[443, 8443],
                             ipv6=True)
        self.assertIn("地址族：IPv4 + IPv6", md)
        self.assertIn("同套 CF HTTPS 端口", md)
        # 同地区混合排名：IPv6 行方括号格式且按延迟排第一
        self.assertIn("| 1 | [2606:4700::6810:1]:8443 | NRT | 42 | 90.0 |", md)
        self.assertIn("| 2 | 104.16.1.2:443 | NRT | 50 | 80.0 |", md)
        self.assertIn("[2405:b500::1]:443", md)
        self.assertIn("需节点/客户端支持 IPv6", md)
        # 关时报告不带 IPv6 口径，与旧行为一致
        md_off = cf.build_report(rows[:1], ["jp"], 3, "电信",
                                 "tunnel.example.com", ports=[443])
        self.assertNotIn("IPv6", md_off)


class TestProviderDatacenters(unittest.TestCase):
    """v0.1.6 三组：BandwagonHost / Vultr / Hetzner。"""

    def test_targets(self):
        self.assertEqual(len(cf.BANDWAGON_TARGETS), 4)
        self.assertEqual(cf.BANDWAGON_TARGETS[0][1], "162.244.241.102")
        self.assertEqual(len(cf.VULTR_TARGETS), 4)
        self.assertTrue(all(t[2].endswith("vultr.com.100MB.bin")
                            for t in cf.VULTR_TARGETS))
        self.assertEqual(len(cf.HETZNER_TARGETS), 4)
        self.assertTrue(all(t[2].endswith("/100MB.bin")
                            for t in cf.HETZNER_TARGETS))
        for targets in (cf.VULTR_TARGETS, cf.HETZNER_TARGETS):
            for t in targets:
                self.assertIn("普通 BGP", t[3])
                self.assertNotIn("CN2", t[3])

    def test_provider_report_no_download(self):
        rows = [{"label": "洛杉矶 DC6", "ip": "162.244.241.102",
                 "note": "目录记载", "avg": 150, "loss": 0,
                 "method": "ping", "speed_mbps": None}]
        md = cf.build_provider_report(
            "BandwagonHost", rows, "电信", "第三方目录记载",
            "非官方承诺。", False)
        self.assertIn("BandwagonHost 机房测速报告", md)
        self.assertIn("无公开下载测速文件", md)
        self.assertNotIn("下载 Mbps", md)

    def test_provider_report_with_download(self):
        rows = [{"label": "东京", "ip": "108.61.201.151",
                 "note": "普通 BGP，非大陆优化", "avg": 60, "loss": 0,
                 "method": "ping", "speed_mbps": 50.0}]
        md = cf.build_provider_report(
            "Vultr", rows, "联通", "官方 Looking Glass",
            "普通 BGP、非大陆优化。", True)
        self.assertIn("下载 Mbps", md)
        self.assertIn("50.0", md)

    def test_modes_mutually_exclusive(self):
        with self.assertRaises(SystemExit):
            cf.parse_args(["--vultr", "--hetzner"])
        args = cf.parse_args(["--bandwagon"])
        self.assertTrue(args.bandwagon)


class TestDocsCopiesInSync(unittest.TestCase):
    """docs/ 是 Pages 站点根，edge.weibreeze.com/cf-best.py 与 /relay.sh
    直接供 docs/ 下副本原文；副本必须与 scripts/ 原件逐字节一致，防漂移。"""

    def test_copies_match_scripts(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        for name in ("cf-best.py", "relay.sh"):
            with open(os.path.join(root, "scripts", name), "rb") as f:
                original = f.read()
            with open(os.path.join(root, "docs", name), "rb") as f:
                copy = f.read()
            self.assertEqual(copy, original,
                             "docs/%s 与 scripts/%s 不一致，改脚本后记得同步副本"
                             % (name, name))


if __name__ == "__main__":
    unittest.main()


class TestRelayLegacyCompat(unittest.TestCase):
    """relay.sh 须兼容三代命名：edgeforge（现行）、edgeIP-forge（上一代）、
    edge-forge（更早），任一代装的查看/卸载都不能漏。"""

    def test_three_generations_covered(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        with open(os.path.join(root, "scripts", "relay.sh"),
                  encoding="utf-8") as f:
            relay = f.read()
        for token in (
                "/usr/local/bin/edgeforge-relay", "/etc/edgeforge",
                "/usr/local/bin/edgeIP-forge-relay",
                "/usr/local/bin/edgeIP-forge", "/etc/edgeIP-forge",
                'legacy_svc_name="edgeIP-forge-$1"',
                "/etc/logrotate.d/edgeIP-forge-relay",
                "/etc/logrotate.d/edgeIP-forge-reverse",
                "/usr/local/bin/edge-forge-relay", "/etc/edge-forge",
                'old_svc_name="edge-forge-$1"'):
            self.assertIn(token, relay)
        # 主脚本与短码命令两处卸载都要清上一代
        self.assertGreaterEqual(relay.count("LEGACY_CONF_DIR"), 8)
