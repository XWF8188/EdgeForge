# -*- coding: utf-8 -*-
"""v0.1.11 安全批 + 假成功批的静态/生成器测试。

覆盖：relay.sh 固定 tag + sha256 机制三处一致（App RelayCommand /
docs/index.html / scripts/relay.sh 实际哈希）、生成器非法端口不生成、
Windows 下载条件链 + 版本核对、relay.sh 精确监听验证与卸载复查、
三代状态逐代列、主脚本与短码核对逻辑同源。
改 relay.sh 后哈希不一致时本测试会失败，提醒重算并同步三处。
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as f:
        return f.read()


class TestRelayPinning(unittest.TestCase):
    def test_hash_consistent_across_surfaces(self):
        with open(os.path.join(ROOT, "scripts", "relay.sh"), "rb") as f:
            actual = hashlib.sha256(f.read()).hexdigest()
        swift = read("ios", "EdgeForge", "Core", "RelayCommand.swift")
        index = read("docs", "index.html")
        swift_hash = re.search(r'scriptSHA256 =\s*\n?\s*"([0-9a-f]{64})"',
                               swift).group(1)
        index_hash = re.search(r'CF_SH_SHA256 =\s*\n?\s*"([0-9a-f]{64})"',
                               index).group(1)
        self.assertEqual(swift_hash, actual,
                         "RelayCommand.scriptSHA256 与 relay.sh 不一致，"
                         "改 relay.sh 后须重算哈希")
        self.assertEqual(index_hash, actual,
                         "index.html CF_SH_SHA256 与 relay.sh 不一致，"
                         "改 relay.sh 后须重算哈希")

    def test_pinned_ref_consistent_and_no_main(self):
        swift = read("ios", "EdgeForge", "Core", "RelayCommand.swift")
        index = read("docs", "index.html")
        swift_ref = re.search(r'scriptPinnedRef = "([^"]+)"', swift).group(1)
        index_ref = re.search(r'CF_SH_PINNED_REF = "([^"]+)"', index).group(1)
        self.assertEqual(swift_ref, index_ref)
        self.assertNotEqual(swift_ref, "main")
        for surface in (swift, index):
            self.assertNotIn("EdgeForge@main/scripts/relay.sh", surface)
            self.assertNotIn("EdgeForge/main/scripts/relay.sh", surface)
        # 部署/卸载命令都带哈希校验骨架
        self.assertIn("校验和不匹配", swift)
        self.assertIn("sha256 校验失败", index)


class TestRelayScriptVerification(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.relay = read("scripts", "relay.sh")

    def test_precise_listen_verification(self):
        for token in ("ss_listen_matches", "netstat_listen_matches",
                      "proc_listen_matches", "verify_listen_once",
                      "监听未验证", "监听已精确验证"):
            self.assertIn(token, self.relay)
        # 旧假成功路径必须消失：无工具时仅确认 active 就报成功
        self.assertNotIn("仅确认服务 active", self.relay)
        self.assertNotIn('grep -q ":$EF_LISTEN', self.relay)

    def test_uninstall_verification(self):
        for token in ("verify_uninstalled", "collect_listen_ports",
                      "multi-user.target.wants", "/etc/runlevels/",
                      "is-enabled", "rc-update show", "pgrep -f",
                      "卸载未确认干净，不报成功"):
            self.assertIn(token, self.relay)
        # 主脚本与短码两处卸载都走复查
        self.assertGreaterEqual(
            self.relay.count('verify_uninstalled "$uninstall_ports"'), 2)

    def test_per_generation_status(self):
        for token in ("show_one_gen", "逐代列", "三代均无配置/服务",
                      "edgeforge 现行", "edgeIP-forge 旧版",
                      "edge-forge 旧版"):
            self.assertIn(token, self.relay)
        # 主脚本与短码各一份逐代列逻辑
        self.assertGreaterEqual(self.relay.count("show_one_gen() {"), 2)

    def test_common_block_same_source(self):
        """主脚本与短码的核对函数块须逐字一致（同源复制防漂移）。"""
        blocks = re.findall(
            r"# ---- 监听/卸载精确核对.*?^}\n(?=\n# 单代际状态)",
            self.relay, flags=re.S | re.M)
        self.assertEqual(len(blocks), 2)
        self.assertEqual(blocks[0], blocks[1])


@unittest.skipUnless(shutil.which("node"), "需要 node 抽取生成器逻辑")
class TestGenerator(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        index = read("docs", "index.html")
        match = re.search(
            r"generator-logic-start.*?=== \*/(.*?)/\* === generator-logic-end",
            index, flags=re.S)
        assert match, "找不到 generator-logic 区块"
        cls.gen_js = os.path.join(ROOT, "tests", "_gen_extract_tmp.js")
        with open(cls.gen_js, "w", encoding="utf-8") as f:
            f.write(match.group(1))

    @classmethod
    def tearDownClass(cls):
        if os.path.exists(cls.gen_js):
            os.remove(cls.gen_js)

    def run_gen(self, expr):
        script = "const g=require(%s); console.log(JSON.stringify(%s));" % (
            json.dumps(os.path.abspath(self.gen_js)), expr)
        out = subprocess.run(["node", "-e", script], capture_output=True,
                             text=True, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        return json.loads(out.stdout)

    def test_invalid_ports_generate_nothing(self):
        base = ("{kind:'relay',ip:'1.2.3.4',sshPort:'22',"
                "listenPort:'8443',targetHost:'5.6.7.8',targetPort:'443'}")
        for bad in ("sshPort:'0'", "sshPort:'abc'", "sshPort:''",
                    "listenPort:'65536'", "listenPort:'-1'",
                    "listenPort:'80.5'", "targetPort:'99999'",
                    "targetPort:''"):
            key, value = bad.split(":", 1)
            expr = ("g.buildRelayCommand(Object.assign(%s,{%s:%s}))"
                    % (base, key, value))
            self.assertEqual(self.run_gen(expr), "", bad)
            err = self.run_gen(
                "g.relayPortError(Object.assign(%s,{%s:%s}),true)"
                % (base, key, value))
            self.assertIn("未生成命令", err, bad)
        self.assertEqual(
            self.run_gen("g.buildRelayUninstallCommand("
                         "{ip:'1.2.3.4',sshPort:'70000'})"), "")

    def test_windows_download_conditional_and_version_check(self):
        cmd = self.run_gen(
            "g.buildCfCommand({domain:'t.example.com',platform:'windows'})")
        self.assertIn("$LASTEXITCODE", cmd)
        self.assertIn("--version", cmd)
        self.assertIn("版本核对失败", cmd)
        # 下载与运行之间不许裸分号直连（下载失败仍跑旧脚本）
        self.assertNotIn("-o cf-best.py; py cf-best.py --domain", cmd)
        unix = self.run_gen("g.buildCfCommand({domain:'t.example.com'})")
        self.assertIn("grep -qx 'EdgeForge cf-best ", unix)
        self.assertIn("下载或版本核对失败，未运行", unix)

    def test_relay_remote_hash_gate_and_pin(self):
        cmd = self.run_gen(
            "g.buildRelayCommand({kind:'relay',ip:'1.2.3.4',sshPort:'22',"
            "listenPort:'8443',targetHost:'5.6.7.8',targetPort:'443',"
            "mirror:'raw'})")
        self.assertIn("sha256", cmd)
        self.assertIn(self.run_gen("g.SH_SHA256"), cmd)
        self.assertIn(self.run_gen("g.SH_PINNED_REF"), cmd)
        self.assertNotIn("/main/scripts/relay.sh", cmd)

    def test_expected_py_version_matches_script(self):
        cf_best = read("scripts", "cf-best.py")
        version = re.search(r'__version__ = "([^"]+)"', cf_best).group(1)
        self.assertEqual(self.run_gen("g.PY_EXPECTED_VERSION"), version)


class TestSSHExpectedHostKey(unittest.TestCase):
    def test_no_silent_tofu(self):
        ssh = read("ios", "EdgeForge", "Services", "SSHService.swift")
        self.assertNotIn("deploymentTOFU", ssh)
        self.assertNotIn("TOFUHostKeyDelegate", ssh)
        self.assertIn("expectedHostKey: String,", ssh)
        self.assertIn("case requireStored", ssh)
        relay_view = read("ios", "EdgeForge", "Views", "RelayView.swift")
        self.assertIn("expectedHostKey: pending.publicKey", relay_view)
        self.assertIn("expectedHostKey: stored", relay_view)


class TestBackupRestoreVerification(unittest.TestCase):
    def test_snapshot_rollback_verify(self):
        backup = read("ios", "EdgeForge", "Services", "BackupService.swift")
        for token in ("Snapshot", "rollback(", "RestoreReport",
                      "restoreFailed", "persistedServers",
                      "parseHostKeyAddress", "canonicalSettingString"):
            self.assertIn(token, backup)
        view = read("ios", "EdgeForge", "Views", "BackupView.swift")
        self.assertIn("try BackupService.apply", view)
        self.assertIn("逐项核对通过", view)


if __name__ == "__main__":
    unittest.main()
