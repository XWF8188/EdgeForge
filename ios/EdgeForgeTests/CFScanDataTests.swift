import XCTest
@testable import EdgeForge

/// 纯逻辑单测：口径对照 scripts/cf-best.py 与 tests/test_cf_best.py。
final class CFScanDataTests: XCTestCase {

    // MARK: - colo → 地区

    func testColoRegion() {
        XCTAssertEqual(CFScanData.regionKey(forColo: "NRT"), "jp")
        XCTAssertEqual(CFScanData.regionKey(forColo: "kix"), "jp")
        XCTAssertEqual(CFScanData.regionKey(forColo: "ICN"), "kr")
        XCTAssertEqual(CFScanData.regionKey(forColo: "HKG"), "hk")
        XCTAssertEqual(CFScanData.regionKey(forColo: "TPE"), "tw")
        XCTAssertEqual(CFScanData.regionKey(forColo: "SIN"), "sg")
        XCTAssertEqual(CFScanData.regionKey(forColo: "AMS"), "nl")
        XCTAssertEqual(CFScanData.regionKey(forColo: "FRA"), "de")
        XCTAssertEqual(CFScanData.regionKey(forColo: "LAX"), "us")
        XCTAssertEqual(CFScanData.regionKey(forColo: "BKK"), "other")
        XCTAssertEqual(CFScanData.regionKey(forColo: ""), "other")
    }

    // MARK: - 端口

    func testNormalizePorts() {
        XCTAssertEqual(CFScanData.normalizePorts([8443, 443, 443]), [443, 8443])
        XCTAssertEqual(CFScanData.normalizePorts([80, 22]), [])
        XCTAssertEqual(CFScanData.normalizePorts(CFScanData.httpsPorts), CFScanData.httpsPorts)
    }

    // MARK: - IP 段解析

    func testParseRange() {
        let range = CFScanData.parseRange("104.16.0.0/13")
        XCTAssertEqual(range?.network, CFScanData.parseIPv4("104.16.0.0"))
        XCTAssertEqual(range?.count, 524288)
        XCTAssertEqual(CFScanData.parseRange("1.2.3.4/32")?.count, 1)
        XCTAssertNil(CFScanData.parseRange("104.16.0.1/13"))   // 主机位非零
        XCTAssertNil(CFScanData.parseRange("999.1.1.0/24"))
        XCTAssertNil(CFScanData.parseRange("104.16.0.0/33"))
        XCTAssertNil(CFScanData.parseRange("not-a-range"))
        XCTAssertNil(CFScanData.parseRange("104.16.0.0"))
    }

    func testParseRangesText() {
        let good = CFScanData.builtinRanges.joined(separator: "\n") + "\n"
        XCTAssertEqual(CFScanData.parseRangesText(good)?.count, CFScanData.builtinRanges.count)
        // 任一行非法整表作废
        XCTAssertNil(CFScanData.parseRangesText(good + "bogus\n"))
        // 段数不足 5 作废
        XCTAssertNil(CFScanData.parseRangesText("104.16.0.0/13\n172.64.0.0/13\n"))
    }

    func testSampleIPs() {
        // 确定性随机源：每段从偏移 0 开始递增
        var counter: UInt32 = 0
        let ips = CFScanData.sampleIPs(ranges: CFScanData.builtinRanges, total: 240) { bound in
            defer { counter += 1 }
            return counter % bound
        }
        // 每段 240/15=16 个，共 240 个且去重
        XCTAssertEqual(ips.count, 240)
        XCTAssertEqual(Set(ips).count, ips.count)
        for ip in ips {
            XCTAssertNotNil(CFScanData.parseIPv4(ip), ip)
        }
    }

    func testSampleIPsSmallRange() {
        let ips = CFScanData.sampleIPs(ranges: ["192.0.2.0/30"], total: 100) { _ in 0 }
        // 段内只有 4 个地址且随机源恒为 0，去重后只剩 1 个，不死循环
        XCTAssertEqual(ips, ["192.0.2.0"])
    }

    // MARK: - 排名

    private func row(_ ip: String, _ port: Int = 443, colo: String = "NRT",
                     latency: Double, speed: Double? = nil) -> CFScanData.ResultRow {
        CFScanData.ResultRow(ip: ip, port: port, colo: colo,
                         latencyMs: latency, speedMbps: speed)
    }

    func testRankedByLatencyThenSpeed() {
        let rows = [
            row("1.1.1.1", latency: 50, speed: 10),
            row("1.1.1.2", latency: 30, speed: 5),
            row("1.1.1.3", latency: 50, speed: 20),
            row("1.1.1.4", latency: 50),
        ]
        XCTAssertEqual(CFScanData.ranked(rows).map(\.ip),
                       ["1.1.1.2", "1.1.1.3", "1.1.1.1", "1.1.1.4"])
        XCTAssertEqual(CFScanData.ranked(rows, keep: 2).map(\.ip),
                       ["1.1.1.2", "1.1.1.3"])
    }

    func testSelectSpeedTargets() {
        var rows: [CFScanData.ResultRow] = []
        for index in 0..<10 {
            rows.append(row("1.1.1.\(index)", latency: Double(10 + index)))
        }
        rows.append(row("2.2.2.2", colo: "BKK", latency: 5))  // 其它落点也测
        let targets = CFScanData.selectSpeedTargets(results: rows,
                                                regionKeys: ["jp", "kr"], keep: 3)
        // jp 区 keep*2=6 + other 1 + kr 无落点补全场 6（去重后不新增 jp 已选）
        XCTAssertEqual(targets.filter { $0.regionKey == "jp" }.count, 6)
        XCTAssertTrue(targets.contains { $0.ip == "2.2.2.2" })
        XCTAssertEqual(Set(targets.map(\.id)).count, targets.count)
    }

    func testLandingDistribution() {
        let rows = [
            row("1.1.1.1", colo: "NRT", latency: 10),
            row("1.1.1.1", 8443, colo: "NRT", latency: 12),
            row("1.1.1.2", colo: "KIX", latency: 11),
            row("2.2.2.2", colo: "BKK", latency: 9),
        ]
        let distribution = CFScanData.landingDistribution(results: rows)
        XCTAssertEqual(distribution.map(\.key), ["jp", "other"])
        XCTAssertEqual(distribution[0].total, 3)
        XCTAssertEqual(distribution[0].colos.first?.colo, "NRT")
        XCTAssertEqual(distribution[0].colos.first?.count, 2)
    }

    // MARK: - 报告

    func testBuildReport() {
        let rows = [
            row("104.16.1.2", 8443, colo: "NRT", latency: 42, speed: 88.5),
            row("104.16.1.3", colo: "NRT", latency: 55),
            row("172.64.1.2", colo: "BKK", latency: 30, speed: 10),
        ]
        let report = CFScanData.buildReport(
            results: rows, regionKeys: ["jp", "kr"], keep: 3, isp: "电信",
            domain: "tunnel.example.com", notes: ["测试注意"],
            ports: [443, 8443],
            now: Date(timeIntervalSince1970: 0))
        XCTAssertTrue(report.contains("# Cloudflare 优选 IP 报告"))
        XCTAssertTrue(report.contains("隧道域名：tunnel.example.com"))
        XCTAssertTrue(report.contains("| 1 | 104.16.1.2:8443 | NRT | 42 | 88.5 |"))
        XCTAssertTrue(report.contains("## 韩国"))
        XCTAssertTrue(report.contains("无落点"))
        XCTAssertTrue(report.contains("## 备选"))
        XCTAssertTrue(report.contains("## 其它落点"))
        XCTAssertTrue(report.contains("注意：测试注意"))
        XCTAssertTrue(report.contains("SNI/Host 保持 tunnel.example.com"))
    }

    func testBuildDmitReport() {
        let results = [
            CFScanData.DmitResult(target: CFScanData.dmitTargets[0],
                              avgMs: 38, failurePercent: 0),
            CFScanData.DmitResult(target: CFScanData.dmitTargets[1],
                              avgMs: nil, failurePercent: 100),
        ]
        let report = CFScanData.buildDmitReport(results: results, isp: "电信",
                                            now: Date(timeIntervalSince1970: 0))
        XCTAssertTrue(report.contains("TCP 连接测时近似"))
        XCTAssertTrue(report.contains("非 ping"))
        XCTAssertTrue(report.contains("东京 TYO Pro"))
        XCTAssertTrue(report.contains("测不通"))
        XCTAssertTrue(report.contains("建议：本次 电信 下 东京 TYO Pro 表现最好"))
    }

    // MARK: - trace 解析

    func testParseColo() {
        let body = Data("fl=1\nh=tunnel.example.com\ncolo=NRT\nloc=JP\n".utf8)
        XCTAssertEqual(ProbeService.parseColo(fromTraceBody: body), "NRT")
        XCTAssertNil(ProbeService.parseColo(fromTraceBody: Data("colo=\n".utf8)))
        XCTAssertNil(ProbeService.parseColo(fromTraceBody: Data("no colo here".utf8)))
    }
}
