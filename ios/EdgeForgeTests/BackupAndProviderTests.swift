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
        XCTAssertTrue(report.contains("0.1.10"))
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
}
