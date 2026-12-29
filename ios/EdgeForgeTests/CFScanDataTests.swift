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

    // MARK: - RackNerd

    func testRackNerdTargets() {
        let targets = CFScanData.rackNerdTargets
        XCTAssertEqual(targets.count, 4)
        // 洛杉矶 DC-03 置顶主推
        XCTAssertEqual(targets[0].label, "洛杉矶 DC-03（主推）")
        XCTAssertEqual(targets[0].ip, "107.174.51.158")
        XCTAssertEqual(targets[0].lgHost, "lg-lax03.racknerd.com")
        XCTAssertEqual(targets[0].downloadURL?.absoluteString,
                       "https://lg-lax03.racknerd.com/test_files/10MB.test")
        XCTAssertEqual(targets.map(\.ip),
                       ["107.174.51.158", "204.13.154.3",
                        "192.210.207.88", "192.3.253.2"])
        XCTAssertEqual(targets.map(\.lgHost),
                       ["lg-lax03.racknerd.com", "lg-lax02.racknerd.com",
                        "lg-sj.racknerd.com", "lg-sea.racknerd.com"])
        // 线路口径统一：普通 BGP、非大陆优化
        for target in targets {
            XCTAssertTrue(target.note.contains("普通 BGP 线路"), target.label)
            XCTAssertTrue(target.note.contains("非大陆优化"), target.label)
            XCTAssertEqual(target.downloadURL?.absoluteString,
                           "https://\(target.lgHost)/test_files/10MB.test")
        }
        // DC-02 如实注明 LG 页核实日不可达、下载可能失败
        XCTAssertTrue(targets[1].note.contains("LG 页核实日不可达"))
        XCTAssertTrue(targets[1].note.contains("下载可能失败"))
    }

    func testBuildRackNerdReport() {
        let results = [
            CFScanData.RackNerdResult(target: CFScanData.rackNerdTargets[0],
                                      avgMs: 175, failurePercent: 0,
                                      downloadMbps: 42.5),
            CFScanData.RackNerdResult(target: CFScanData.rackNerdTargets[1],
                                      avgMs: nil, failurePercent: 100,
                                      downloadMbps: nil),
        ]
        let report = CFScanData.buildRackNerdReport(
            results: results, isp: "电信",
            now: Date(timeIntervalSince1970: 0))
        XCTAssertTrue(report.contains("# RackNerd 机房测速报告"))
        XCTAssertTrue(report.contains("官方 Looking Glass"))
        XCTAssertTrue(report.contains("核实日期 2026-12-29"))
        XCTAssertTrue(report.contains("洛杉矶 DC-02 的 LG 页"))
        XCTAssertTrue(report.contains("核实日不可达"))
        XCTAssertTrue(report.contains("TCP 连接测时近似"))
        XCTAssertTrue(report.contains("非 ping"))
        XCTAssertTrue(report.contains("测的是 Looking Glass 服务器"))
        XCTAssertTrue(report.contains("不是 VPS 实例"))
        XCTAssertTrue(report.contains("普通 BGP 线路，非大陆优化"))
        XCTAssertTrue(report.contains("| 下载 Mbps |"))
        XCTAssertTrue(report.contains("洛杉矶 DC-03（主推）"))
        XCTAssertTrue(report.contains("42.5"))
        XCTAssertTrue(report.contains("测不通"))
        XCTAssertTrue(report.contains("| - |"))
        XCTAssertTrue(report.contains("建议：本次 电信 下 洛杉矶 DC-03（主推） 表现最好"))
        XCTAssertTrue(report.contains("160-190ms"))
        XCTAssertTrue(report.contains("晚高峰"))
    }

    func testBuildRackNerdReportAllFailed() {
        let results = CFScanData.rackNerdTargets.map {
            CFScanData.RackNerdResult(target: $0, avgMs: nil,
                                      failurePercent: 100,
                                      downloadMbps: nil)
        }
        let report = CFScanData.buildRackNerdReport(
            results: results, isp: "电信",
            now: Date(timeIntervalSince1970: 0))
        XCTAssertTrue(report.contains("全部测不通"))
        XCTAssertTrue(report.contains("各机房 Looking Glass 页"))
        XCTAssertTrue(report.contains("lg-lax03.racknerd.com"))
        XCTAssertTrue(report.contains("lg-sea.racknerd.com"))
    }

    // MARK: - trace 分层抽样

    func testStratifiedTraceCandidatesLayerQuotas() {
        // 300 个候选延迟 1...300，limit=120：三层各 100，配额 60/40/20
        let candidates = (1...300).map { (key: "k\($0)", latencyMs: Double($0)) }
        let selected = CFScanData.stratifiedTraceCandidates(
            candidates: candidates, limit: 120)
        XCTAssertEqual(selected.count, 120)
        XCTAssertEqual(Set(selected).count, 120)
        let latencyOf = Dictionary(uniqueKeysWithValues:
            candidates.map { ($0.key, $0.latencyMs) })
        let latencies = selected.compactMap { latencyOf[$0] }
        XCTAssertEqual(latencies.filter { $0 <= 100 }.count, 60)
        XCTAssertEqual(latencies.filter { $0 > 100 && $0 <= 200 }.count, 40)
        XCTAssertEqual(latencies.filter { $0 > 200 }.count, 20)
        // 输出按延迟升序，且包含高延迟层样本（不是只取最低 120）
        XCTAssertEqual(latencies, latencies.sorted())
        XCTAssertTrue(latencies.contains { $0 > 200 })
    }

    func testStratifiedTraceCandidatesAllWhenFew() {
        // 候选不足 limit 时全取（按延迟升序）
        let candidates = [(key: "c", latencyMs: 30.0),
                          (key: "a", latencyMs: 10.0),
                          (key: "b", latencyMs: 20.0)]
        XCTAssertEqual(CFScanData.stratifiedTraceCandidates(
            candidates: candidates, limit: 120), ["a", "b", "c"])
        XCTAssertEqual(CFScanData.stratifiedTraceCandidates(
            candidates: candidates, limit: 3), ["a", "b", "c"])
        XCTAssertEqual(CFScanData.stratifiedTraceCandidates(
            candidates: [], limit: 120), [])
        XCTAssertEqual(CFScanData.stratifiedTraceCandidates(
            candidates: candidates, limit: 0), [])
    }

    func testStratifiedTraceCandidatesDeterministicAndShortfall() {
        // 确定性：输入顺序打乱结果不变；延迟相同按 key 排序
        let candidates = (1...300).map { (key: "k\($0)", latencyMs: Double($0)) }
        let forward = CFScanData.stratifiedTraceCandidates(
            candidates: candidates, limit: 120)
        let reversed = CFScanData.stratifiedTraceCandidates(
            candidates: Array(candidates.reversed()), limit: 120)
        XCTAssertEqual(forward, reversed)

        // 候选略多于 limit 时低层不足配额，缺口补齐后总数仍为 limit
        let few = (1...130).map { (key: "k\($0)", latencyMs: Double($0)) }
        let selected = CFScanData.stratifiedTraceCandidates(
            candidates: few, limit: 120)
        XCTAssertEqual(selected.count, 120)
        XCTAssertEqual(Set(selected).count, 120)
    }

    // MARK: - DMIT

    func testDmitTargets() {
        let targets = CFScanData.dmitTargets
        XCTAssertEqual(targets.count, 4)
        XCTAssertEqual(targets.map(\.label),
                       ["东京 TYO Pro", "香港 HKG Pro",
                        "洛杉矶 LAX Pro", "洛杉矶 LAX EB"])
        XCTAssertEqual(targets.map(\.ip),
                       ["191.222.210.210", "191.222.216.216",
                        "179.255.100.100", "154.17.229.24"])
        XCTAssertEqual(targets[0].note, "回程 CN2 GIA 优化")
        XCTAssertEqual(targets[1].note, "电信 CN2 GIA / 联通优化 / 移动 CMI")
        XCTAssertEqual(targets[2].note, "三网回程强制 CN2 GIA")
        XCTAssertEqual(targets[3].note, "联通 AS9929 + 移动 CMIN2（电信跨网）")
        // 端口链 443→80→22（EB 真机 443/80 不通后扩 22）
        XCTAssertEqual(CFScanData.dmitProbePorts, [443, 80, 22])
    }

    func testBuildDmitReport() {
        let results = [
            CFScanData.DmitResult(target: CFScanData.dmitTargets[0],
                                  avgMs: 52, failurePercent: 0),
            // LAX EB 测不通：报告须带「不等于机房不通」标注
            CFScanData.DmitResult(target: CFScanData.dmitTargets[3],
                                  avgMs: nil, failurePercent: 100),
        ]
        let report = CFScanData.buildDmitReport(
            results: results, isp: "电信",
            now: Date(timeIntervalSince1970: 0))
        XCTAssertTrue(report.contains("# DMIT 机房测速报告"))
        XCTAssertTrue(report.contains("lg.dmit.sh"))
        XCTAssertTrue(report.contains("核实日期 2026-12-24"))
        XCTAssertTrue(report.contains("TCP 连接测时近似"))
        XCTAssertTrue(report.contains("非 ping"))
        XCTAssertTrue(report.contains("端口链 443→80→22"))
        XCTAssertTrue(report.contains("22 是常见开放端口"))
        XCTAssertTrue(report.contains("只测延迟"))
        XCTAssertFalse(report.contains("下载 Mbps"))
        XCTAssertTrue(report.contains("东京 TYO Pro"))
        XCTAssertTrue(report.contains("回程 CN2 GIA 优化"))
        XCTAssertTrue(report.contains("测不通"))
        XCTAssertTrue(report.contains(CFScanData.dmitUnreachableNote))
        XCTAssertTrue(report.contains("不等于机房不通"))
        XCTAssertTrue(report.contains("建议：本次 电信 下 东京 TYO Pro 表现最好"))
        XCTAssertTrue(report.contains("晚高峰"))
    }

    func testBuildDmitReportAllFailed() {
        let results = CFScanData.dmitTargets.map {
            CFScanData.DmitResult(target: $0, avgMs: nil,
                                  failurePercent: 100)
        }
        let report = CFScanData.buildDmitReport(
            results: results, isp: "电信",
            now: Date(timeIntervalSince1970: 0))
        XCTAssertTrue(report.contains("全部测不通"))
        XCTAssertTrue(report.contains("lg.dmit.sh 查最新测试地址"))
        XCTAssertTrue(report.contains(CFScanData.dmitUnreachableNote))
    }

    // MARK: - trace 解析

    func testParseColo() {
        let body = Data("fl=1\nh=tunnel.example.com\ncolo=NRT\nloc=JP\n".utf8)
        XCTAssertEqual(ProbeService.parseColo(fromTraceBody: body), "NRT")
        XCTAssertNil(ProbeService.parseColo(fromTraceBody: Data("colo=\n".utf8)))
        XCTAssertNil(ProbeService.parseColo(fromTraceBody: Data("no colo here".utf8)))
    }
}
