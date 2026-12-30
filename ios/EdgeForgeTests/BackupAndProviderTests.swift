import XCTest
@testable import EdgeForge

/// v0.1.6 纯逻辑单测：机房三组数据/报告、加密备份往返与错口令。
final class BackupAndProviderTests: XCTestCase {

    func testProviderTargets() {
        XCTAssertEqual(CFScanData.bandwagonTargets.count, 4)
        XCTAssertTrue(CFScanData.bandwagonTargets.allSatisfy {
            $0.downloadURL == nil
        })
        XCTAssertEqual(CFScanData.vultrTargets.count, 4)
        XCTAssertTrue(CFScanData.vultrTargets.allSatisfy {
            $0.downloadURLString?.hasSuffix("vultr.com.100MB.bin") == true
                && $0.note.contains("普通 BGP")
                && !$0.note.contains("CN2")
        })
        XCTAssertEqual(CFScanData.hetznerTargets.count, 4)
        XCTAssertTrue(CFScanData.hetznerTargets.allSatisfy {
            $0.downloadURLString?.hasSuffix("/100MB.bin") == true
                && $0.note.contains("普通 BGP")
        })
    }

    func testProviderReport() {
        let target = CFScanData.vultrTargets[0]
        let report = CFScanData.buildProviderReport(
            provider: "Vultr",
            results: [CFScanData.ProviderResult(
                target: target, avgMs: 60, failurePercent: 0,
                downloadMbps: 50)],
            isp: "电信", sourceNote: "官方 Looking Glass",
            lineNote: "普通 BGP 线路，非大陆优化。",
            hasDownload: true, now: Date())
        XCTAssertTrue(report.contains("Vultr 机房测速报告"))
        XCTAssertTrue(report.contains("下载 Mbps"))
        XCTAssertTrue(report.contains("0.1.11"))
    }

    func testHostKeyAddressParsingAndSettingNormalization() {
        // IPv6 host 含冒号：以最后一个冒号分端口
        let parsed = BackupService.parseHostKeyAddress("2001:db8::1:2222")
        XCTAssertEqual(parsed?.host, "2001:db8::1")
        XCTAssertEqual(parsed?.port, 2222)
        XCTAssertEqual(
            BackupService.parseHostKeyAddress("example.com:22")?.port, 22)
        XCTAssertNil(BackupService.parseHostKeyAddress("example.com"))
        XCTAssertNil(BackupService.parseHostKeyAddress("example.com:0"))
        XCTAssertNil(BackupService.parseHostKeyAddress("example.com:65536"))
        XCTAssertNil(BackupService.parseHostKeyAddress(":22"))
        // 布尔设置旧备份 "1"/"0" 归一，字符串键不动
        XCTAssertEqual(BackupService.normalizedSettingValue(
            key: "scan.ipv6", value: "1"), "true")
        XCTAssertEqual(BackupService.normalizedSettingValue(
            key: "scan.ipv6", value: "0"), "false")
        XCTAssertEqual(BackupService.normalizedSettingValue(
            key: "scan.isp", value: "1"), "1")
        // 布尔 NSNumber 规范字符串不是 "1"
        XCTAssertEqual(BackupService.canonicalSettingString(
            NSNumber(value: true)), "true")
        XCTAssertEqual(BackupService.canonicalSettingString(
            NSNumber(value: false)), "false")
    }

    func testBackupRoundTripAndWrongPassphrase() throws {
        var server = ServerProfile()
        server.name = "测试机"
        server.host = "203.0.113.10"
        let payload = BackupService.Payload(
            appVersion: "0.1.6", exportedAt: "2026-12-29T00:00:00Z",
            servers: [server],
            credentials: [server.id.uuidString: .init(
                password: "secret-password", privateKey: nil,
                passphrase: nil)],
            settings: ["scan.isp": "联通"], hostKeys: [:])
        let data = try BackupService.encrypt(payload: payload,
                                             passphrase: "correct horse")
        // 明文不出现在备份文件里
        XCTAssertNil(String(data: data, encoding: .utf8)?
            .range(of: "secret-password"))
        let restored = try BackupService.decrypt(
            data: data, passphrase: "correct horse")
        XCTAssertEqual(restored.servers.first?.host, "203.0.113.10")
        XCTAssertEqual(
            restored.credentials[server.id.uuidString]?.password,
            "secret-password")
        XCTAssertThrowsError(try BackupService.decrypt(
            data: data, passphrase: "wrong")) { error in
            XCTAssertEqual(error as? BackupService.BackupError,
                           .wrongPassphrase)
        }
        XCTAssertThrowsError(try BackupService.decrypt(
            data: Data("{}".utf8), passphrase: "x")) { error in
            XCTAssertEqual(error as? BackupService.BackupError,
                           .notBackupFile)
        }
        // 文件头参数进 AAD：改 iterations 必须认证失败（口令错误类）
        var tampered = try JSONSerialization.jsonObject(
            with: data) as! [String: Any]
        XCTAssertEqual(tampered["iterations"] as? Int, 600_000)
        XCTAssertGreaterThanOrEqual(
            Data(base64Encoded: tampered["salt"] as! String)!.count, 16)
        tampered["iterations"] = 600_001
        let tamperedData = try JSONSerialization.data(
            withJSONObject: tampered)
        XCTAssertThrowsError(try BackupService.decrypt(
            data: tamperedData, passphrase: "correct horse")) { error in
            XCTAssertEqual(error as? BackupService.BackupError,
                           .wrongPassphrase)
        }
        // 结构损坏与口令错误分开报
        tampered["iterations"] = 600_000
        tampered["salt"] = "!!!not-base64!!!"
        let corruptData = try JSONSerialization.data(
            withJSONObject: tampered)
        XCTAssertThrowsError(try BackupService.decrypt(
            data: corruptData, passphrase: "correct horse")) { error in
            XCTAssertEqual(error as? BackupService.BackupError,
                           .corruptFile)
        }
        // 恶意参数上下限：超大 iterations/盐直接报损坏，不跑 KDF
        tampered["salt"] = Data(count: 256).base64EncodedString()
        tampered["iterations"] = 600_000
        let bigSaltData = try JSONSerialization.data(
            withJSONObject: tampered)
        XCTAssertThrowsError(try BackupService.decrypt(
            data: bigSaltData, passphrase: "correct horse")) { error in
            XCTAssertEqual(error as? BackupService.BackupError,
                           .corruptFile)
        }
        tampered["iterations"] = 99_000_000
        let bigIterData = try JSONSerialization.data(
            withJSONObject: tampered)
        XCTAssertThrowsError(try BackupService.decrypt(
            data: bigIterData, passphrase: "correct horse")) { error in
            XCTAssertEqual(error as? BackupService.BackupError,
                           .corruptFile)
        }
        // 坏 payload 恢复前校验拦下
        var badServer = ServerProfile()
        badServer.host = ""
        let badPayload = BackupService.Payload(
            appVersion: "0.1.6", exportedAt: "2026-12-29T00:00:00Z",
            servers: [badServer], credentials: [:], settings: [:],
            hostKeys: [:])
        XCTAssertThrowsError(try BackupService.validate(
            payload: badPayload)) { error in
            XCTAssertEqual(error as? BackupService.BackupError,
                           .invalidPayload)
        }
    }

    // MARK: - 结构化 host key 键 / 校验上限（v0.1.11 边界批）

    func testBackupHostKeyStructuredAndLegacyKeys() throws {
        var server = ServerProfile()
        server.host = "2001:db8::1"
        server.port = 2222
        let structured = HostKeyStore.structuredKey(
            host: server.host, port: server.port)
        // 结构化键与旧 "host:port" 键都可校验、归一同键
        for key in [structured, "2001:db8::1:2222"] {
            let payload = BackupService.Payload(
                appVersion: "0.1.11", exportedAt: "2026-12-30T00:00:00Z",
                servers: [server], credentials: [:], settings: [:],
                hostKeys: [key: "ssh-ed25519 AAAA"])
            XCTAssertNoThrow(try BackupService.validate(payload: payload))
            XCTAssertEqual(
                BackupService.normalizedHostKeys(payload.hostKeys),
                [structured: "ssh-ed25519 AAAA"])
        }
        // 结构化与旧键同地址重复出现 = 非法，不静默取一
        let duplicate = BackupService.Payload(
            appVersion: "0.1.11", exportedAt: "2026-12-30T00:00:00Z",
            servers: [server], credentials: [:], settings: [:],
            hostKeys: [structured: "ssh-ed25519 AAAA",
                       "2001:db8::1:2222": "ssh-ed25519 BBBB"])
        XCTAssertThrowsError(try BackupService.validate(
            payload: duplicate))
    }

    func testBackupValidateLimits() {
        var server = ServerProfile()
        server.host = "203.0.113.10"
        func payload(credentials: [String: BackupService.Credential] = [:],
                     settings: [String: String] = [:],
                     hostKeys: [String: String] = [:],
                     servers: [ServerProfile]? = nil)
            -> BackupService.Payload {
            BackupService.Payload(
                appVersion: "0.1.11", exportedAt: "2026-12-30T00:00:00Z",
                servers: servers ?? [server], credentials: credentials,
                settings: settings, hostKeys: hostKeys)
        }
        // 超长私钥/密码/设置值/host key 公钥一律拦
        XCTAssertThrowsError(try BackupService.validate(payload: payload(
            credentials: [server.id.uuidString: .init(
                password: nil,
                privateKey: String(repeating: "k", count: 65_537),
                passphrase: nil)])))
        XCTAssertThrowsError(try BackupService.validate(payload: payload(
            credentials: [server.id.uuidString: .init(
                password: String(repeating: "p", count: 4_097),
                privateKey: nil, passphrase: nil)])))
        XCTAssertThrowsError(try BackupService.validate(payload: payload(
            settings: ["scan.domain": String(repeating: "d", count: 4_097)])))
        XCTAssertThrowsError(try BackupService.validate(payload: payload(
            hostKeys: [HostKeyStore.structuredKey(
                host: server.host, port: server.port):
                String(repeating: "A", count: 8_193)])))
        // 服务器数量上限
        let many = (0...500).map { index -> ServerProfile in
            var item = ServerProfile()
            item.host = "203.0.113.\(index % 250 + 1)"
            return item
        }
        XCTAssertThrowsError(try BackupService.validate(
            payload: payload(servers: many)))
        // host 非法字符/超长用户名走同一校验口径
        var badHost = ServerProfile()
        badHost.host = "example.com/path"
        XCTAssertNotNil(badHost.validationError)
        var longUser = ServerProfile()
        longUser.host = "example.com"
        longUser.username = String(repeating: "u", count: 65)
        XCTAssertNotNil(longUser.validationError)
    }

    func testBackupAsyncRoundTrip() async throws {
        var server = ServerProfile()
        server.host = "203.0.113.20"
        let payload = BackupService.Payload(
            appVersion: "0.1.11", exportedAt: "2026-12-30T00:00:00Z",
            servers: [server], credentials: [:], settings: [:],
            hostKeys: [:])
        let data = try await BackupService.encryptAsync(
            payload: payload, passphrase: "async-pass")
        let restored = try await BackupService.decryptAsync(
            data: data, passphrase: "async-pass")
        XCTAssertEqual(restored.servers.first?.host, "203.0.113.20")
        // 超大文件先于解码拦截
        let oversized = Data(count: BackupService.Limits.maxFileBytes + 1)
        XCTAssertThrowsError(try BackupService.decrypt(
            data: oversized, passphrase: "x")) { error in
            XCTAssertEqual(error as? BackupService.BackupError,
                           .corruptFile)
        }
    }
}
