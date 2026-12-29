import Foundation

/// CF 优选的纯逻辑：数据表、IP 段解析/抽样、colo→地区、排名、报告生成。
/// 全部移植自 scripts/cf-best.py（权威逻辑），口径保持一致；
/// 本文件不做任何网络 IO，可直接单测。
enum CFScanData {
    static let version = "0.1.1"

    /// Cloudflare 官方 IPv4 段（内置兜底；启动时尝试从官网更新，照抄脚本）
    static let builtinRanges = [
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
        "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
        "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
        "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    ]
    static let rangesURL = "https://www.cloudflare.com/ips-v4"

    /// 地区定义：顺序即报告顺序，日本置顶。colo 为 CF 机房代码（照抄脚本）。
    struct Region: Identifiable, Equatable {
        let key: String
        let name: String
        let colos: [String]
        var id: String { key }
    }

    static let regions: [Region] = [
        Region(key: "jp", name: "日本", colos: ["NRT", "KIX"]),
        Region(key: "kr", name: "韩国", colos: ["ICN"]),
        Region(key: "hk", name: "香港", colos: ["HKG"]),
        Region(key: "tw", name: "台湾", colos: ["TPE"]),
        Region(key: "sg", name: "新加坡", colos: ["SIN"]),
        Region(key: "nl", name: "荷兰", colos: ["AMS"]),
        Region(key: "de", name: "德国", colos: ["FRA"]),
        Region(key: "us", name: "美国", colos: ["LAX", "SJC", "SEA", "ORD", "DFW",
                                              "IAD", "ATL", "MIA", "EWR", "SFO",
                                              "PDX", "PHX", "DEN", "IAH", "BOS", "CLT"]),
    ]

    static let otherRegionName = "其它"

    static func regionName(forKey key: String) -> String {
        regions.first { $0.key == key }?.name ?? otherRegionName
    }

    /// 机房代码 -> 地区 key，未知归 other（脚本 colo_region）。
    static func regionKey(forColo colo: String) -> String {
        let normalized = colo.trimmingCharacters(in: .whitespaces).uppercased()
        for region in regions where region.colos.contains(normalized) {
            return region.key
        }
        return "other"
    }

    /// Cloudflare 支持的 HTTPS 端口（官方公布的六个，照抄脚本）。
    static let httpsPorts = [443, 2053, 2083, 2087, 2096, 8443]

    /// 解析端口选择：只保留 CF 官方端口、去重、按官方顺序（脚本 parse_ports 的列表版）。
    static func normalizePorts(_ selected: [Int]) -> [Int] {
        httpsPorts.filter { selected.contains($0) }
    }

    static let traceFallbackHost = "www.cloudflare.com"
    static let speedHost = "speed.cloudflare.com"

    /// 隧道域名 trace 全失败时的说明（照抄脚本 trace_fallback_note）。
    static func traceFallbackNote(domain: String) -> String {
        "隧道域名 \(domain) 的 /cdn-cgi/trace 未返回落点：CF Tunnel 主机名的该路径"
            + "本就可能不通（请求经隧道到源站），不等于域名填错。已降级用 \(traceFallbackHost) "
            + "探测落点，这是正常路径；只要节点本身用该域名能连通，名单可正常使用。"
            + "若节点本身也连不上，再检查域名拼写、DNS 橙云与隧道绑定。"
    }

    // MARK: - IP 段解析与抽样

    /// 一段 IPv4 CIDR：网络地址（UInt32）+ 地址总数。
    struct IPv4Range: Equatable {
        let network: UInt32
        let count: UInt32
    }

    /// 解析 "a.b.c.d/n"，非法返回 nil。主机位会被掩掉（与 ipaddress.ip_network
    /// 的 strict=False 行为不同：脚本用默认 strict，主机位非零会抛错走兜底；
    /// 这里同样拒绝主机位非零，保持口径一致）。
    static func parseRange(_ text: String) -> IPv4Range? {
        let parts = text.trimmingCharacters(in: .whitespaces).split(separator: "/")
        guard parts.count == 2, let prefix = Int(parts[1]), (0...32).contains(prefix),
              let address = parseIPv4(String(parts[0])) else {
            return nil
        }
        let mask: UInt32 = prefix == 0 ? 0 : UInt32.max << (32 - prefix)
        guard address & ~mask == 0 else { return nil }
        let count: UInt32 = prefix == 32 ? 1 : UInt32(1) << (32 - prefix)
        return IPv4Range(network: address, count: count)
    }

    static func parseIPv4(_ text: String) -> UInt32? {
        let octets = text.split(separator: ".", omittingEmptySubsequences: false)
        guard octets.count == 4 else { return nil }
        var value: UInt32 = 0
        for octet in octets {
            guard !octet.isEmpty, octet.allSatisfy({ $0.isNumber }),
                  let number = UInt32(octet), number <= 255 else {
                return nil
            }
            value = (value << 8) | number
        }
        return value
    }

    static func ipv4String(_ value: UInt32) -> String {
        "\((value >> 24) & 0xFF).\((value >> 16) & 0xFF).\((value >> 8) & 0xFF).\(value & 0xFF)"
    }

    /// 解析官网 ips-v4 文本：每行一段，任一行非法整表作废（脚本 fetch_cf_ranges
    /// 口径），段数不足 5 也作废。返回 nil 表示用内置兜底。
    static func parseRangesText(_ text: String) -> [String]? {
        var ranges: [String] = []
        for line in text.split(whereSeparator: { $0.isNewline }) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty { continue }
            guard parseRange(trimmed) != nil else { return nil }
            ranges.append(trimmed)
        }
        return ranges.count >= 5 ? ranges : nil
    }

    /// 每段均匀抽样（保证各段都有覆盖），总量约 total，去重（脚本 sample_ips）。
    /// randomBelow 注入便于单测；生产传系统随机。
    static func sampleIPs(ranges: [String], total: Int,
                          randomBelow: (UInt32) -> UInt32) -> [String] {
        let nets = ranges.compactMap(parseRange)
        guard !nets.isEmpty, total > 0 else { return [] }
        let per = max(1, total / nets.count)
        var ips: [String] = []
        var seen = Set<UInt32>()
        for net in nets {
            let want = min(per, Int(net.count))
            var picked = 0
            var guardCount = 0
            while picked < want && guardCount < want * 20 {
                guardCount += 1
                let ip = net.network + randomBelow(net.count)
                if seen.contains(ip) { continue }
                seen.insert(ip)
                ips.append(ipv4String(ip))
                picked += 1
            }
        }
        // 脚本最后 rng.shuffle；这里用同一随机源做 Fisher-Yates
        if ips.count > 1 {
            for index in stride(from: ips.count - 1, through: 1, by: -1) {
                let swapIndex = Int(randomBelow(UInt32(index + 1)))
                ips.swapAt(index, swapIndex)
            }
        }
        return ips
    }

    // MARK: - 结果行与排名

    struct ResultRow: Identifiable, Equatable {
        let ip: String
        let port: Int
        let colo: String
        let latencyMs: Double
        var speedMbps: Double?

        var id: String { "\(ip):\(port)" }
        var address: String { "\(ip):\(port)" }
        var regionKey: String { CFScanData.regionKey(forColo: colo) }
    }

    /// 排名：延迟升序，相同比下载速度高者靠前（脚本 sort_key）。
    static func ranked(_ rows: [ResultRow], keep: Int? = nil) -> [ResultRow] {
        let sorted = rows.sorted { lhs, rhs in
            if lhs.latencyMs != rhs.latencyMs { return lhs.latencyMs < rhs.latencyMs }
            return (lhs.speedMbps ?? 0) > (rhs.speedMbps ?? 0)
        }
        guard let keep else { return sorted }
        return Array(sorted.prefix(max(keep, 0)))
    }

    /// 下载测速候选（脚本 select_speed_targets）：勾选地区（及「其它」）
    /// 每区 keep*2 个延迟最低组合；勾选地区有无落点的，再补全场 keep*2 个。
    static func selectSpeedTargets(results: [ResultRow], regionKeys: [String],
                                   keep: Int) -> [ResultRow] {
        let wanted = Set(regionKeys)
        var byRegion: [String: [ResultRow]] = [:]
        for row in results {
            byRegion[row.regionKey, default: []].append(row)
        }
        var targets: [ResultRow] = []
        var seen = Set<String>()
        for (key, rows) in byRegion where wanted.contains(key) || key == "other" {
            for row in ranked(rows, keep: keep * 2) where !seen.contains(row.id) {
                seen.insert(row.id)
                targets.append(row)
            }
        }
        if wanted.contains(where: { byRegion[$0]?.isEmpty ?? true }) {
            for row in ranked(results, keep: keep * 2) where !seen.contains(row.id) {
                seen.insert(row.id)
                targets.append(row)
            }
        }
        return targets
    }

    /// 落点分布（脚本 landing_distribution）：按地区顺序、其它最后，
    /// 只列有落点的地区，没勾选的也如实显示；按 IP×端口组合计数。
    static func landingDistribution(results: [ResultRow])
        -> [(key: String, total: Int, colos: [(colo: String, count: Int)])] {
        var counts: [String: [String: Int]] = [:]
        for row in results {
            let colo = row.colo.trimmingCharacters(in: .whitespaces).uppercased()
            counts[row.regionKey, default: [:]][colo, default: 0] += 1
        }
        var distribution: [(key: String, total: Int, colos: [(colo: String, count: Int)])] = []
        for key in regions.map(\.key) + ["other"] {
            guard let coloCounts = counts[key] else { continue }
            let colos = coloCounts
                .map { (colo: $0.key, count: $0.value) }
                .sorted { lhs, rhs in
                    lhs.count != rhs.count ? lhs.count > rhs.count : lhs.colo < rhs.colo
                }
            distribution.append((key: key,
                                 total: coloCounts.values.reduce(0, +),
                                 colos: colos))
        }
        return distribution
    }

    // MARK: - 报告（脚本 build_report，compact 手机版口径）

    static func buildReport(results: [ResultRow], regionKeys: [String], keep: Int,
                            isp: String, domain: String, notes: [String],
                            ports: [Int], now: Date) -> String {
        var byRegion: [String: [ResultRow]] = [:]
        for row in results {
            byRegion[row.regionKey, default: []].append(row)
        }
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyy-MM-dd HH:mm:ss"

        var out: [String] = []
        out.append("# Cloudflare 优选 IP 报告")
        out.append("")
        out.append("- 脚本版本：edgeIP-forge cf-best \(version)（iOS App 内置移植）")
        out.append("- 时间：\(formatter.string(from: now))")
        out.append("- 运营商标签：\(isp)")
        out.append("- 隧道域名：\(domain)")
        if !ports.isEmpty {
            out.append("- 测速端口：\(ports.map(String.init).joined(separator: ","))"
                       + "（一行一个 IP:端口、同一 IP 不同端口各占一行，落点分布按组合计数；"
                       + "节点行端口填测出的那个，SNI 不变）")
        }
        out.append("- 排名：按延迟 ms 从低到高，延迟相同下载速度高者靠前。")
        for note in notes {
            out.append("- 注意：\(note)")
        }
        out.append("")

        let distribution = landingDistribution(results: results)
        if !distribution.isEmpty {
            out.append("## 落点分布（确认落点 \(results.count) 个组合）")
            out.append("")
            out.append(distribution.map { entry in
                "\(regionName(forKey: entry.key)) \(entry.total)（"
                    + entry.colos.map { "\($0.colo) \($0.count)" }.joined(separator: "、")
                    + "）"
            }.joined(separator: "；"))
            out.append("")
        }

        let ordered = regions.map(\.key).filter { regionKeys.contains($0) }
        for key in ordered {
            let rows = byRegion[key] ?? []
            out.append("## \(regionName(forKey: key))")
            out.append("")
            if rows.isEmpty {
                out.append("无落点：本次抽样没有 IP 落到\(regionName(forKey: key))"
                           + "（任播落点由运营商路由决定，可换时段再测）。")
                out.append("")
                continue
            }
            out.append("| 排名 | IP:端口 | 机房 | 延迟 ms | 下载 Mbps |")
            out.append("|---|---|---|---|---|")
            for (index, row) in ranked(rows, keep: keep).enumerated() {
                let speed = row.speedMbps.map { String(format: "%.1f", $0) } ?? "-"
                out.append("| \(index + 1) | \(row.address) | \(row.colo) | "
                           + "\(String(format: "%.0f", row.latencyMs)) | \(speed) |")
            }
            out.append("")
        }

        let missing = ordered.filter { byRegion[$0]?.isEmpty ?? true }
        if !missing.isEmpty && !results.isEmpty {
            out.append("## 备选（\(missing.map { regionName(forKey: $0) }.joined(separator: "、"))无落点时先用这些）")
            out.append("")
            out.append("实际落点里延迟最低的几行（按延迟从低到高排名，"
                       + "一行一个 IP:端口），标注了实际地区，节点行换地址方法相同：")
            out.append("")
            out.append("| IP:端口 | 机房 | 实际地区 | 延迟 ms | 下载 Mbps |")
            out.append("|---|---|---|---|---|")
            for row in ranked(results, keep: keep) {
                let speed = row.speedMbps.map { String(format: "%.1f", $0) } ?? "-"
                out.append("| \(row.address) | \(row.colo) | "
                           + "\(regionName(forKey: row.regionKey)) | "
                           + "\(String(format: "%.0f", row.latencyMs)) | \(speed) |")
            }
            out.append("")
        }

        let other = byRegion["other"] ?? []
        if !other.isEmpty {
            out.append("## 其它落点（如实列出）")
            out.append("")
            out.append("| IP:端口 | 机房 | 延迟 ms | 下载 Mbps |")
            out.append("|---|---|---|---|")
            for row in ranked(other, keep: keep) {
                let speed = row.speedMbps.map { String(format: "%.1f", $0) } ?? "-"
                out.append("| \(row.address) | \(row.colo) | "
                           + "\(String(format: "%.0f", row.latencyMs)) | \(speed) |")
            }
            out.append("")
        }

        out.append("用法：节点行地址填优选 IP、端口填上表测出的端口（冒号后），"
                   + "SNI/Host 保持 \(domain)。")
        out.append("")
        return out.joined(separator: "\n")
    }

    // MARK: - RackNerd

    /// RackNerd 四机房测试目标（洛杉矶 DC-03 置顶主推）：IP 与 LG 主机名
    /// 来自官方 Looking Glass 公开信息，核实日期 2026-12-29。例外是
    /// 洛杉矶 DC-02：其 LG 页（lg-lax02.racknerd.com）核实日不可达
    /// （http/https/IP 直连均空回复），IP 204.13.154.3 由第三方一致记载
    /// 且 443/80 端口实测 open，下载测速可能失败，界面与报告如实注明。
    /// 线路口径统一：普通 BGP 线路、非大陆优化。
    struct RackNerdTarget: Identifiable, Equatable, Sendable {
        let label: String
        let ip: String
        let lgHost: String
        let note: String
        var id: String { ip }
        /// 官方 Looking Glass 下载测速文件（10MB，实际只取前 2MB 计时）。
        var downloadURL: URL? {
            URL(string: "https://\(lgHost)/test_files/10MB.test")
        }
    }

    static let rackNerdTargets: [RackNerdTarget] = [
        RackNerdTarget(label: "洛杉矶 DC-03（主推）", ip: "107.174.51.158",
                       lgHost: "lg-lax03.racknerd.com",
                       note: "普通 BGP 线路，非大陆优化"),
        RackNerdTarget(label: "洛杉矶 DC-02", ip: "204.13.154.3",
                       lgHost: "lg-lax02.racknerd.com",
                       note: "普通 BGP 线路，非大陆优化；LG 页核实日不可达，下载可能失败"),
        RackNerdTarget(label: "圣何塞", ip: "192.210.207.88",
                       lgHost: "lg-sj.racknerd.com",
                       note: "普通 BGP 线路，非大陆优化"),
        RackNerdTarget(label: "西雅图", ip: "192.3.253.2",
                       lgHost: "lg-sea.racknerd.com",
                       note: "普通 BGP 线路，非大陆优化"),
    ]

    struct RackNerdResult: Identifiable, Equatable, Sendable {
        let target: RackNerdTarget
        /// TCP 连接平均耗时 ms；nil = 测不通。注意这是 TCP 近似，不是 ping。
        let avgMs: Double?
        /// 失败率 %（TCP 连接失败比例）。
        let failurePercent: Double
        /// Looking Glass 下载测速 Mbps（10MB.test 前 2MB）；nil = 下载失败。
        let downloadMbps: Double?
        var id: String { target.id }
    }

    /// RackNerd 报告：方法注明 TCP 近似、测的是 Looking Glass 服务器
    /// 近似机房网络而非 VPS 实例；建议排序失败率优先、其次延迟。
    static func buildRackNerdReport(results: [RackNerdResult], isp: String,
                                    now: Date) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyy-MM-dd HH:mm:ss"
        var out: [String] = []
        out.append("# RackNerd 机房测速报告")
        out.append("")
        out.append("- 脚本版本：edgeIP-forge cf-best \(version)（iOS App 内置移植）")
        out.append("- 时间：\(formatter.string(from: now))")
        out.append("- 运营商标签：\(isp)")
        out.append("- 测试 IP 来源：RackNerd 官方 Looking Glass 公开信息，"
                   + "核实日期 2026-12-29；例外：洛杉矶 DC-02 的 LG 页"
                   + "（lg-lax02.racknerd.com）核实日不可达，其 IP 由第三方"
                   + "一致记载且 443/80 端口实测 open，下载测速可能失败。")
        out.append("- 方法：TCP 连接测时近似（iOS 无 ICMP ping），非 ping "
                   + "延迟/丢包，失败率指 TCP 连接失败比例；下载为各机房 "
                   + "Looking Glass 的 10MB.test 文件取前 2MB 计时。")
        out.append("- 口径：测的是 Looking Glass 服务器，近似机房网络，"
                   + "不是 VPS 实例的实际延迟/带宽。")
        out.append("- 线路：普通 BGP 线路，非大陆优化。")
        out.append("")
        out.append("| 机房 | 测试 IP | 平均延迟 ms（TCP 近似） | 失败 % | 下载 Mbps | 线路 |")
        out.append("|---|---|---|---|---|---|")
        for result in results {
            let avg = result.avgMs.map { String(format: "%.0f", $0) } ?? "测不通"
            let download = result.downloadMbps.map {
                String(format: "%.1f", $0)
            } ?? "-"
            out.append("| \(result.target.label) | \(result.target.ip) | \(avg) | "
                       + "\(String(format: "%.0f", result.failurePercent)) | "
                       + "\(download) | \(result.target.note) |")
        }
        out.append("")
        let ok = results.filter { $0.avgMs != nil }.sorted { lhs, rhs in
            if lhs.failurePercent != rhs.failurePercent {
                return lhs.failurePercent < rhs.failurePercent
            }
            return (lhs.avgMs ?? 0) < (rhs.avgMs ?? 0)
        }
        if let best = ok.first, let avg = best.avgMs {
            var suggestion = "建议：本次 \(isp) 下 \(best.target.label) 表现最好"
                + "（TCP 近似平均 \(String(format: "%.0f", avg)) ms、"
                + "失败 \(String(format: "%.0f", best.failurePercent))%"
            if let download = best.downloadMbps {
                suggestion += "、下载 \(String(format: "%.1f", download)) Mbps"
            }
            suggestion += "）。RackNerd 为普通 BGP 线路、非大陆优化，"
                + "国内延迟 160-190ms 量级仅供参考（实际随运营商与时段变化）；"
                + "买机前建议晚高峰再测一轮确认。"
            out.append(suggestion)
        } else {
            out.append("全部测不通：请确认已关代理；测试 IP / LG 地址可能已变更，"
                       + "可去各机房 Looking Glass 页（lg-lax03.racknerd.com、"
                       + "lg-lax02.racknerd.com、lg-sj.racknerd.com、"
                       + "lg-sea.racknerd.com）查最新测试地址。")
        }
        out.append("")
        return out.joined(separator: "\n")
    }
}
