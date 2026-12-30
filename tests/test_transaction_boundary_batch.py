# -*- coding: utf-8 -*-
"""v0.1.11 事务批 + 边界流畅批测试。

事务：relay 下载校验暂存后才停旧服务、统一回滚复验报实情、
BIN 双模式隔离。边界：SSH 输出有界/远端超时、备份 IPv6
结构化键+校验上限、cf-best 参数域名校验、View body 读
Keychain 缓存布尔、PBKDF2 后台、CI 最小权限超时全量测试、
build number 递增机制。
含 shell 函数级功能测试（抽取事务函数 + stub systemctl/ss
跑回滚场景），不只查字符串。
"""
import contextlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as f:
        return f.read()


def load_cf_best():
    spec = importlib.util.spec_from_file_location(
        "cf_best", os.path.join(ROOT, "scripts", "cf-best.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestRelayTransactionStatic(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.relay = read("scripts", "relay.sh")

    def test_stage_before_stop_old_service(self):
        relay = self.relay
        download = relay.index("正在下载 realm")
        checksum = relay.index("校验和通过（sha256）")
        staged = relay.index("暂存完成，开始提交")
        commit = relay.index("commit_started=1")
        remove_legacy = relay.index(
            'remove_one_service "$legacy_svc_name"', commit)
        restart = relay.index('svc_restart "$svc_name"', commit)
        # 下载/校验/暂存全部在提交点之前，停旧服务在提交点之后
        self.assertLess(download, staged)
        self.assertLess(checksum, staged)
        self.assertLess(staged, commit)
        self.assertLess(commit, remove_legacy)
        self.assertLess(commit, restart)
        # 暂存失败文案明示旧服务未改动
        self.assertGreaterEqual(relay.count("旧服务未改动"), 8)

    def test_unified_rollback_with_reverify(self):
        relay = self.relay
        for token in ("backup_record", "restore_manifest",
                      "rollback_install", "fail_commit",
                      "回滚复验通过", "回滚未完全成功，不报已恢复",
                      "备份保留在", "verify_service_listen",
                      "edgeforge-install.lock.d"):
            self.assertIn(token, relay)
        # 提交各步失败都走 fail_commit，不再裸 die 跳过回滚
        self.assertGreaterEqual(relay.count("fail_commit \""), 12)
        self.assertNotIn('die "服务启动失败', relay)
        # 信号打断提交也回滚
        self.assertIn("on_signal", relay)

    def test_bin_dual_mode_isolation(self):
        relay = self.relay
        self.assertIn("BIN_REVERSE=/usr/local/bin/edgeforge-reverse",
                      relay)
        self.assertIn("bin_mode=$BIN_REVERSE", relay)
        self.assertIn("migrate_other", relay)
        self.assertIn("未重启 reverse", relay)
        self.assertIn("隔离复查通过", relay)
        self.assertIn("隔离复验通过", relay)
        # 服务文件指向本模式二进制，不再共用 $BIN
        self.assertIn("ExecStart=$bin_mode -c $conf_toml", relay)
        self.assertIn('command="$bin_mode"', relay)
        self.assertNotIn("ExecStart=$BIN -c", relay)
        # 卸载清单含 reverse 二进制（主脚本+短码两处）
        self.assertGreaterEqual(relay.count('"$BIN_REVERSE"'), 4)


@unittest.skipUnless(shutil.which("sh"), "需要 sh 跑事务函数")
class TestRelayRollbackFunctional(unittest.TestCase):
    """抽取事务函数真跑回滚：stub systemctl/ss/sleep。"""

    def run_scenario(self, ss_output, had_current=1):
        relay = read("scripts", "relay.sh")
        common = re.findall(
            r"# ---- 监听/卸载精确核对.*?^}\n(?=\n# 单代际状态)",
            relay, flags=re.S | re.M)[0]
        start = relay.index("# 本模式服务的 pid")
        end = relay.index("# ---- 安装事务结束 ----")
        helpers = relay[start:end]
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        script = os.path.join(tmp, "harness.sh")
        with open(script, "w", encoding="utf-8") as f:
            f.write(f"""#!/bin/sh
set -u
EF_VERSION=test
BIN={tmp}/edgeforge-relay
BIN_RELAY={tmp}/edgeforge-relay
BIN_REVERSE={tmp}/edgeforge-reverse
SHORTCODE={tmp}/edgeforge
CONF_DIR={tmp}/etc-edgeforge
LEGACY_BIN={tmp}/legacy-relay
LEGACY_SHORTCODE={tmp}/legacy
LEGACY_CONF_DIR={tmp}/etc-legacy
OLD_BIN={tmp}/old-relay
OLD_SHORTCODE={tmp}/old
OLD_CONF_DIR={tmp}/etc-old
die() {{ echo "错误：$*" >&2; exit 1; }}
env_get() {{ sed -n "s/^$2=//p" "$1" 2>/dev/null | head -n 1; }}
{common}
{helpers}
# ---- stub ----
sleep() {{ :; }}
systemctl() {{
    case $1 in
        is-active) [ -f "{tmp}/active" ] ;;
        is-enabled) echo enabled ;;
        show) echo 0 ;;
        restart|start) : > "{tmp}/active" ;;
        stop|disable) rm -f "{tmp}/active" ;;
        enable|daemon-reload) : ;;
        *) : ;;
    esac
}}
ss() {{ printf '%s\\n' '{ss_output}'; }}
# ---- 场景布置：旧 conf/env 在备份里，现行文件是新版 ----
init_system=systemd
EF_MODE=relay
svc_name=edgeforge-relay
bin_mode=$BIN_RELAY; bin_comm=edgeforge-relay
conf_toml=$CONF_DIR/relay.toml; conf_env=$CONF_DIR/relay.env
unit_file={tmp}/edgeforge-relay.service; init_file={tmp}/init-relay
legacy_svc_name=edgeIP-forge-relay; old_svc_name=edge-forge-relay
backup_dir=$CONF_DIR/.backup-relay
mkdir -p "$CONF_DIR" "$backup_dir"
: > "$backup_dir/manifest"
printf 'old-toml\\n' > "$conf_toml"
printf 'EF_LISTEN=20000\\nEF_PROTOCOL=tcp\\nEF_LISTEN_ADDR=0.0.0.0\\nEF_SANDBOX=systemd-dynamic\\n' > "$conf_env"
printf 'old-unit\\n' > "$unit_file"
printf 'old-bin\\n' > "$bin_mode"; chmod 755 "$bin_mode"
backup_record conf-toml "$conf_toml"
backup_record conf-env "$conf_env"
backup_record unit "$unit_file"
backup_record bin-mode "$bin_mode"
backup_record shortcode "$SHORTCODE"
# 提交写坏：新文件覆盖
printf 'new-toml\\n' > "$conf_toml"
printf 'new-bin\\n' > "$bin_mode"
printf 'new-shortcode\\n' > "$SHORTCODE"
had_current_service={had_current}
had_legacy_service=0; had_old_service=0
current_was_active=active; current_was_enabled=enabled
legacy_was_active=inactive; legacy_was_enabled=disabled
old_was_active=inactive; old_was_enabled=disabled
rolling_back=0
if rollback_install; then echo ROLLBACK_RC=0; else echo ROLLBACK_RC=1; fi
echo "toml=$(cat "$conf_toml")"
echo "bin=$(cat "$bin_mode")"
[ -e "$SHORTCODE" ] && echo shortcode=present || echo shortcode=absent
[ -d "$backup_dir" ] && echo backup=kept || echo backup=removed
""")
        out = subprocess.run(["sh", script], capture_output=True,
                             text=True, timeout=60)
        return out

    def test_rollback_restores_and_reverifies(self):
        ss_line = ('tcp LISTEN 0 4096 0.0.0.0:20000 0.0.0.0:* '
                   'users:(("edgeforge-relay",pid=4242,fd=3))')
        out = self.run_scenario(ss_line)
        self.assertIn("ROLLBACK_RC=0", out.stdout, out.stderr)
        self.assertIn("toml=old-toml", out.stdout)
        self.assertIn("bin=old-bin", out.stdout)
        self.assertIn("shortcode=absent", out.stdout)
        self.assertIn("backup=removed", out.stdout)
        self.assertIn("回滚复验通过", out.stderr)

    def test_rollback_unverifiable_not_reported_restored(self):
        # 监听在但无进程信息：无法精确验证，不报已恢复、保留备份
        ss_line = "tcp LISTEN 0 4096 0.0.0.0:20000 0.0.0.0:*"
        out = self.run_scenario(ss_line)
        self.assertIn("ROLLBACK_RC=1", out.stdout, out.stderr)
        self.assertIn("backup=kept", out.stdout)
        self.assertIn("回滚未完全成功，不报已恢复", out.stderr)
        self.assertIn("未确认恢复", out.stderr)
        # 文件本身仍已恢复
        self.assertIn("toml=old-toml", out.stdout)

    def test_rollback_listen_mismatch_fails(self):
        ss_line = ('tcp LISTEN 0 4096 0.0.0.0:20000 0.0.0.0:* '
                   'users:(("other-proc",pid=999,fd=3))')
        out = self.run_scenario(ss_line)
        self.assertIn("ROLLBACK_RC=1", out.stdout, out.stderr)
        self.assertIn("监听复验不通过", out.stderr)


class TestCfBestValidation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cf = load_cf_best()

    def test_validate_domain(self):
        cf = self.cf
        self.assertEqual(cf.validate_domain("Tunnel.Example.COM."),
                         "tunnel.example.com")
        self.assertEqual(cf.validate_domain("a-b.example.co.uk"),
                         "a-b.example.co.uk")
        for bad in ("", "example", "1.2.3.4", "https://x.example.com",
                    "x.example.com:443", "x.example.com/path",
                    "x_y.example.com", "-x.example.com",
                    "x-.example.com", "x..example.com",
                    "x.example.123", "x example.com",
                    "x.example.com\r\nHost: evil", "a" * 64 + ".example.com"):
            with self.assertRaises(ValueError, msg=bad):
                cf.validate_domain(bad)

    def test_param_ranges(self):
        cf = self.cf
        args = cf.parse_args(["--domain", "tunnel.example.com"])
        self.assertEqual(args.domain, "tunnel.example.com")
        for argv in (["--keep", "0"], ["--keep", "999"],
                     ["--sample", "1"], ["--sample", "99999"],
                     ["--trace-limit", "0"], ["--workers", "0"],
                     ["--workers", "9999"], ["--speed-bytes", "10"],
                     ["--speed-bytes", "999999999"],
                     ["--ping-count", "0"], ["--seed", "-1"],
                     ["--regions", ""], ["--regions", "xx"],
                     ["--domain", "bad_domain"]):
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit, msg=str(argv)):
                    cf.parse_args(argv)
        # 地区去重
        args = cf.parse_args(["--domain", "t.example.com",
                              "--regions", "jp,jp,us"])
        self.assertEqual(args.regions, ["jp", "us"])


class TestSwiftBoundaryStatic(unittest.TestCase):
    def test_ssh_bounded_and_remote_timeout(self):
        ssh = read("ios", "EdgeForge", "Services", "SSHService.swift")
        for token in ("BoundedOutputFilter", "remoteTimeoutCommand",
                      "setsid", "commandTimeoutSeconds",
                      "connectWithDeadline", "DeadlineFlag",
                      "远端超时", "exit 124"):
            self.assertIn(token, ssh)
        terminal = read("ios", "EdgeForge", "Core", "TerminalText.swift")
        self.assertIn("struct BoundedOutputFilter", terminal)
        self.assertIn("maxTotalCharacters", terminal)
        self.assertIn("lineTruncationMarker", terminal)

    def test_backup_structured_key_limits_background(self):
        backup = read("ios", "EdgeForge", "Services", "BackupService.swift")
        for token in ("structuredKey", "normalizedHostKeys",
                      "parseHostKeyKey", "enum Limits",
                      "encryptAsync", "decryptAsync",
                      "Task.detached", "maxFileBytes",
                      "invalidatePresenceCache"):
            self.assertIn(token, backup)
        view = read("ios", "EdgeForge", "Views", "BackupView.swift")
        self.assertIn("decryptAsync", view)
        self.assertIn("encryptAsync", view)
        self.assertNotIn("try BackupService.decrypt(", view)
        self.assertNotIn("try BackupService.encrypt(", view)

    def test_view_body_keychain_cached_bool(self):
        views_dir = os.path.join(ROOT, "ios", "EdgeForge", "Views")
        for name in os.listdir(views_dir):
            if name.endswith(".swift"):
                text = read("ios", "EdgeForge", "Views", name)
                self.assertNotIn("KeychainStore.password(", text, name)
                self.assertNotIn("KeychainStore.privateKey(", text, name)
        server_views = read("ios", "EdgeForge", "Views",
                            "ServerViews.swift")
        self.assertIn("KeychainStore.presence(for:", server_views)
        self.assertIn("@State private var presence", server_views)
        keychain = read("ios", "EdgeForge", "Services",
                        "KeychainStore.swift")
        self.assertIn("struct CredentialPresence", keychain)
        self.assertIn("presenceCache", keychain)


class TestCI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ci = read(".github", "workflows", "build-ipa.yml")

    def test_minimal_permissions_and_no_cancel(self):
        self.assertIn("permissions:\n  contents: read", self.ci)
        self.assertNotIn("contents: write", self.ci)
        self.assertIn("cancel-in-progress: false", self.ci)
        self.assertIn("workflow_dispatch", self.ci)

    def test_full_script_tests_before_build(self):
        self.assertIn("script-tests:", self.ci)
        self.assertIn("needs: script-tests", self.ci)
        self.assertIn("python3 -m unittest discover -s tests", self.ci)
        self.assertIn("check-inline-js.py", self.ci)
        self.assertIn("sh -n scripts/relay.sh", self.ci)
        self.assertIn("cmp scripts/relay.sh docs/relay.sh", self.ci)
        self.assertIn("cmp scripts/cf-best.py docs/cf-best.py", self.ci)

    def test_timeouts_and_build_number(self):
        # 每个 job/step 都有超时（job 2 + step 若干）
        self.assertGreaterEqual(self.ci.count("timeout-minutes:"), 12)
        self.assertIn("GITHUB_RUN_NUMBER * 10 + GITHUB_RUN_ATTEMPT",
                      self.ci)
        self.assertIn('CURRENT_PROJECT_VERSION="$BUILD_NUMBER"',
                      self.ci)
        self.assertIn("CFBundleVersion", self.ci)
        self.assertIn("版本号不一致", self.ci)
        # macOS arm64 口径不变
        self.assertIn("runs-on: macos-15", self.ci)
        self.assertNotIn("macos-15-intel", self.ci)


@unittest.skipUnless(shutil.which("node"), "需要 node 测生成器域名校验")
class TestGeneratorDomain(unittest.TestCase):
    def test_invalid_domain_generates_nothing(self):
        index = read("docs", "index.html")
        match = re.search(
            r"generator-logic-start.*?=== \*/(.*?)/\* === generator-logic-end",
            index, flags=re.S)
        gen_js = os.path.join(ROOT, "tests", "_gen_extract_tmp.js")
        with open(gen_js, "w", encoding="utf-8") as f:
            f.write(match.group(1))
        self.addCleanup(
            lambda: os.path.exists(gen_js) and os.remove(gen_js))

        def run_gen(expr):
            script = ("const g=require(%s); console.log(JSON.stringify(%s));"
                      % (json.dumps(os.path.abspath(gen_js)), expr))
            out = subprocess.run(["node", "-e", script],
                                 capture_output=True, text=True,
                                 timeout=30)
            self.assertEqual(out.returncode, 0, out.stderr)
            return json.loads(out.stdout)

        for bad in ("https://x.example.com", "1.2.3.4",
                    "x_y.example.com", "example", "x.example.com:443"):
            self.assertEqual(
                run_gen("g.buildCfCommand({domain:%s})" % json.dumps(bad)),
                "", bad)
            self.assertIn("未生成命令",
                          run_gen("g.domainError(%s)" % json.dumps(bad)))
        self.assertEqual(run_gen("g.normalizeDomain('Tunnel.Example.COM.')"),
                         "tunnel.example.com")
        self.assertNotEqual(
            run_gen("g.buildCfCommand({domain:'tunnel.example.com'})"), "")


if __name__ == "__main__":
    unittest.main()
