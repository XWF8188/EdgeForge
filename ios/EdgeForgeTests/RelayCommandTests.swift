import XCTest
@testable import EdgeForge

/// 中转命令构造与注入校验：口径对照 scripts/relay.sh 的 EF_* 约束。
final class RelayCommandTests: XCTestCase {

    private func config(mode: RelayCommand.Mode = .relay,
                        listen: String = "20000",
                        target: String = "203.0.113.10",
                        targetPort: String = "443",
                        proto: RelayCommand.RelayProtocol = .both)
        -> RelayCommand.Config {
        RelayCommand.Config(mode: mode, listenPort: listen, target: target,
                            targetPort: targetPort, relayProtocol: proto)
    }

    // MARK: - 校验

    func testValidConfig() {
        XCTAssertTrue(RelayCommand.validate(config()).isEmpty)
        XCTAssertTrue(RelayCommand.validate(
            config(mode: .reverse, listen: "443", target: "104.16.0.1")).isEmpty)
        XCTAssertTrue(RelayCommand.validate(
            config(target: "node.example.com")).isEmpty)
        XCTAssertTrue(RelayCommand.validate(
            config(target: "[2001:db8::1]")).isEmpty)
    }

    func testInvalidPorts() {
        XCTAssertFalse(RelayCommand.validate(config(listen: "")).isEmpty)
        XCTAssertFalse(RelayCommand.validate(config(listen: "0")).isEmpty)
        XCTAssertFalse(RelayCommand.validate(config(listen: "65536")).isEmpty)
        XCTAssertFalse(RelayCommand.validate(config(listen: "abc")).isEmpty)
        XCTAssertFalse(RelayCommand.validate(config(listen: "80;reboot")).isEmpty)
        XCTAssertFalse(RelayCommand.validate(config(targetPort: "-1")).isEmpty)
    }

    func testInvalidTargets() {
        // 注入与误填形态一律拒绝（relay.sh 同口径，白名单更严）
        for target in ["", "a b", "https://1.2.3.4", "1.2.3.4/path",
                       "1.2.3.4;reboot", "$(reboot)", "`reboot`", "a'b",
                       "a\"b", "a&b", "a|b", ".example.com", "-bad.com"] {
            XCTAssertFalse(RelayCommand.validate(config(target: target)).isEmpty,
                           "应拒绝: \(target)")
        }
    }

    // MARK: - 命令构造

    func testInstallCommandRelay() {
        let command = RelayCommand.installCommand(config())
        XCTAssertTrue(command.contains("EF_MODE='relay'"))
        XCTAssertTrue(command.contains("EF_LISTEN='20000'"))
        XCTAssertTrue(command.contains("EF_TARGET='203.0.113.10'"))
        XCTAssertTrue(command.contains("EF_TARGET_PORT='443'"))
        XCTAssertTrue(command.contains("EF_PROTOCOL='both'"))
        for url in RelayCommand.scriptURLs {
            XCTAssertTrue(command.contains("'\(url)'"), url)
        }
        XCTAssertTrue(command.contains("sh \"$tmp\""))
    }

    func testInstallCommandReverseForcesTCP() {
        let command = RelayCommand.installCommand(
            config(mode: .reverse, listen: "443", target: "104.16.0.1", proto: .udp))
        XCTAssertTrue(command.contains("EF_MODE='reverse'"))
        // 反代固定 tcp，即使用户选了 udp（relay.sh 强制）
        XCTAssertTrue(command.contains("EF_PROTOCOL='tcp'"))
    }

    func testShellQuotingEscapesSingleQuote() {
        XCTAssertEqual(RelayCommand.shellQuoted("a'b"), "'a'\\''b'")
        XCTAssertEqual(RelayCommand.shellQuoted("plain"), "'plain'")
        XCTAssertEqual(RelayCommand.shellQuoted(""), "''")
        XCTAssertEqual(
            RelayCommand.shellQuoted("x'; rm -rf /; echo '"),
            "'x'\\''; rm -rf /; echo '\\'''"
        )
    }

    func testStatusAndUninstallCommands() {
        // 状态三代短码逐个检测，不假报未部署
        XCTAssertTrue(RelayCommand.statusCommand.contains("command -v edgeforge"))
        XCTAssertTrue(RelayCommand.statusCommand.contains("command -v edgeIP-forge"))
        XCTAssertTrue(RelayCommand.statusCommand.contains("command -v edge-forge"))
        // 卸载走固定版 relay.sh + sha256 校验，不走旧短码逻辑
        XCTAssertTrue(RelayCommand.uninstallCommand.contains("ACTION='uninstall'"))
        XCTAssertTrue(RelayCommand.uninstallCommand
            .contains(RelayCommand.scriptSHA256))
        XCTAssertFalse(RelayCommand.uninstallCommand
            .contains("edgeforge uninstall"))
    }

    func testScriptPinnedAndHashVerified() {
        // 镜像钉 tag，不跟 main 浮动
        for url in RelayCommand.scriptURLs.dropFirst() {
            XCTAssertTrue(url.contains(RelayCommand.scriptPinnedRef), url)
            XCTAssertFalse(url.contains("@main"), url)
            XCTAssertFalse(url.contains("/main/"), url)
        }
        // sha256 常量形态：64 位小写 hex
        XCTAssertEqual(RelayCommand.scriptSHA256.count, 64)
        XCTAssertTrue(RelayCommand.scriptSHA256.allSatisfy {
            $0.isNumber || ("a"..."f").contains($0)
        })
        // 部署命令下载后先验哈希、匹配才运行，不匹配换地址
        let command = RelayCommand.installCommand(config())
        XCTAssertTrue(command.contains("expected='\(RelayCommand.scriptSHA256)'"))
        XCTAssertTrue(command.contains("sha256sum"))
        XCTAssertTrue(command.contains("校验和不匹配"))
        XCTAssertTrue(command.contains("拒绝运行未校验脚本"))
    }

    // MARK: - 服务器校验

    func testServerValidation() {
        var server = ServerProfile(host: "1.2.3.4", port: 22, username: "root")
        XCTAssertNil(server.validationError)
        server.host = ""
        XCTAssertNotNil(server.validationError)
        server.host = "a b"
        XCTAssertNotNil(server.validationError)
        server.host = "1.2.3.4"
        server.port = 0
        XCTAssertNotNil(server.validationError)
        server.port = 22
        server.username = " "
        XCTAssertNotNil(server.validationError)
    }

    func testHostKeyFingerprint() {
        // base64("abc") = YWJj，SHA256 指纹去掉末尾 =
        let fingerprint = HostKeyStore.fingerprint(
            ofOpenSSHPublicKey: "ssh-ed25519 YWJj comment")
        XCTAssertTrue(fingerprint.hasPrefix("SHA256:"))
        XCTAssertFalse(fingerprint.hasSuffix("="))
    }
}
