import Foundation

/// CF 优选的纯逻辑：数据表、IP 段解析/抽样、colo→地区、排名、报告生成。
/// 全部移植自 scripts/cf-best.py（权威逻辑），口径保持一致；
/// 本文件不做任何网络 IO，可直接单测。
enum CFScanData {
    static let version = "0.1.8"

    /// Cloudflare 官方 IPv4 段（内置兜底；启动时尝试从官网更新，照抄脚本）
    static let builtinRanges = [
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
        "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
        "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
        "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    ]
    static let rangesURL = "https://www.cloudflare.com/ips-v4"

    /// Cloudflare 官方 IPv6 段（内置兜底；开 IPv6 优选时尝试从官网
    /// ips-v6 更新，2026-12-29 实抓官网核对共 7 段，照抄脚本）。
    static let builtinRangesV6 = [
        "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32",
        "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29",
        "2c0f:f248::/32",
    ]
    static let rangesURLV6 = "https://www.cloudflare.com/ips-v6"

    /// IPv6 加扫封顶（脚本同口径）：组合数不超过 IPv4 组合预算的一半
    /// （App 预算 240 → IPv6 ≤120 个组合），trace 候选不超过上限 1/3
    /// （120 → 40），避免总耗时翻倍失控。
    static func ipv6ComboCap(ipv4ComboBudget: Int) -> Int {
        max(1, ipv4ComboBudget / 2)
    }

    static func ipv6TraceLimit(traceLimit: Int) -> Int {
        max(1, (traceLimit + 2) / 3)
    }

    static func isIPv6(_ ip: String) -> Bool { ip.contains(":") }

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
        Region(key: "gb", name: "英国", colos: ["LHR", "MAN", "EDI"]),
        Region(key: "fr", name: "法国", colos: ["CDG", "MRS", "LYS", "BOD"]),
        Region(key: "us", name: "美国", colos: ["LAX", "SJC", "SEA", "ORD", "DFW",
                                              "IAD", "ATL", "MIA", "EWR", "SFO",
                                              "PDX", "PHX", "DEN", "IAH", "BOS", "CLT"]),
        Region(key: "ca", name: "加拿大", colos: ["YYZ", "YVR", "YUL", "YYC",
                                                "YWG", "YHZ", "YXE", "YOW"]),
        Region(key: "au", name: "澳大利亚", colos: ["SYD", "MEL", "BNE", "PER",
                                                  "ADL", "CBR", "HBA"]),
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

    // MARK: - IPv6 段解析与抽样

    /// 一段 IPv6 CIDR：网络地址（高/低 64 位）+ 前缀长度。
    struct IPv6Range: Equatable {
        let networkHi: UInt64
        let networkLo: UInt64
        let prefix: Int
    }

    /// 解析 IPv6 地址文本为（高，低）64 位。支持 :: 压缩与末尾内嵌
    /// IPv4；不支持 zone id（%eth0）。非法返回 nil。
    static func parseIPv6(_ text: String) -> (hi: UInt64, lo: UInt64)? {
        let trimmed = text.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty, !trimmed.contains("%") else { return nil }
        // :: 最多出现一次
        let halves = trimmed.components(separatedBy: "::")
        guard halves.count <= 2 else { return nil }

        func parseGroups(_ part: String) -> [UInt16]? {
            if part.isEmpty { return [] }
            var groups: [UInt16] = []
            let pieces = part.split(separator: ":", omittingEmptySubsequences: false)
            for (index, piece) in pieces.enumerated() {
                if piece.contains(".") {
                    // 内嵌 IPv4 只能在最后，占两组
                    guard index == pieces.count - 1,
                          let v4 = parseIPv4(String(piece)) else { return nil }
                    groups.append(UInt16(v4 >> 16))
                    groups.append(UInt16(v4 & 0xFFFF))
                } else {
                    guard (1...4).contains(piece.count),
                          piece.allSatisfy({ $0.isHexDigit }),
                          let value = UInt16(piece, radix: 16) else { return nil }
                    groups.append(value)
                }
            }
            return groups
        }

        let groups: [UInt16]
        if halves.count == 2 {
            guard let head = parseGroups(halves[0]),
                  let tail = parseGroups(halves[1]),
                  head.count + tail.count < 8 else { return nil }
            groups = head + Array(repeating: 0,
                                  count: 8 - head.count - tail.count) + tail
        } else {
            guard let all = parseGroups(trimmed), all.count == 8 else { return nil }
            groups = all
        }
        var hi: UInt64 = 0
        var lo: UInt64 = 0
        for index in 0..<4 { hi = (hi << 16) | UInt64(groups[index]) }
        for index in 4..<8 { lo = (lo << 16) | UInt64(groups[index]) }
        return (hi, lo)
    }

    /// IPv6 地址规范文本：小写、最长连续零组（≥2 组）压成 ::，
    /// 与 Python ipaddress 的 str() 口径一致（脚本抽样结果同形态）。
    static func ipv6String(hi: UInt64, lo: UInt64) -> String {
        var groups: [UInt16] = []
        for shift in stride(from: 48, through: 0, by: -16) {
            groups.append(UInt16((hi >> UInt64(shift)) & 0xFFFF))
        }
        for shift in stride(from: 48, through: 0, by: -16) {
            groups.append(UInt16((lo >> UInt64(shift)) & 0xFFFF))
        }
        // 找最长零组串（同长取最前）
        var bestStart = -1
        var bestLength = 0
        var index = 0
        while index < 8 {
            if groups[index] == 0 {
                var end = index
                while end < 8 && groups[end] == 0 { end += 1 }
                if end - index > bestLength {
                    bestStart = index
                    bestLength = end - index
                }
                index = end
            } else {
                index += 1
            }
        }
        func hex(_ group: UInt16) -> String { String(group, radix: 16) }
        guard bestLength >= 2 else {
            return groups.map(hex).joined(separator: ":")
        }
        let head = groups[..<bestStart].map(hex).joined(separator: ":")
        let tail = groups[(bestStart + bestLength)...].map(hex)
            .joined(separator: ":")
        return head + "::" + tail
    }

    /// 解析 "addr/n" IPv6 CIDR，主机位非零拒绝（与 IPv4 同口径）。
    static func parseRangeV6(_ text: String) -> IPv6Range? {
        let parts = text.trimmingCharacters(in: .whitespaces).split(separator: "/")
        guard parts.count == 2, let prefix = Int(parts[1]),
              (0...128).contains(prefix),
              let address = parseIPv6(String(parts[0])) else {
            return nil
        }
        let hostMask = hostMaskV6(prefix: prefix)
        guard address.hi & hostMask.hi == 0,
              address.lo & hostMask.lo == 0 else { return nil }
        return IPv6Range(networkHi: address.hi, networkLo: address.lo,
                         prefix: prefix)
    }

    private static func hostMaskV6(prefix: Int) -> (hi: UInt64, lo: UInt64) {
        let hostBits = 128 - prefix
        if hostBits >= 128 { return (UInt64.max, UInt64.max) }
        if hostBits >= 64 {
            return (hostBits == 64 ? 0 : (UInt64(1) << UInt64(hostBits - 64)) - 1,
                    UInt64.max)
        }
        if hostBits == 0 { return (0, 0) }
        return (0, (UInt64(1) << UInt64(hostBits)) - 1)
    }

    /// 解析官网 ips-v6 文本：任一行非法整表作废，段数不足 3 作废
    /// （官网现行 7 段）。返回 nil 表示用内置兜底。
    static func parseRangesTextV6(_ text: String) -> [String]? {
        var ranges: [String] = []
        for line in text.split(whereSeparator: { $0.isNewline }) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty { continue }
            guard parseRangeV6(trimmed) != nil else { return nil }
            ranges.append(trimmed)
        }
        return ranges.count >= 3 ? ranges : nil
    }

    /// IPv6 每段均匀抽样，总量约 total，去重（脚本 sample_ips 同口径）。
    /// randomUInt64 注入便于单测；生产传系统随机。主机位全随机，
    /// 与脚本在段内均匀抽地址一致。
    static func sampleIPsV6(ranges: [String], total: Int,
                            randomUInt64: () -> UInt64) -> [String] {
        let nets = ranges.compactMap(parseRangeV6)
        guard !nets.isEmpty, total > 0 else { return [] }
        let per = max(1, total / nets.count)
        var ips: [String] = []
        var seen = Set<String>()
        for net in nets {
            let mask = hostMaskV6(prefix: net.prefix)
            // 段内地址数小于 per 时以地址数为上限（小段防死循环）
            let hostBits = 128 - net.prefix
            let want = hostBits >= 31 ? per : min(per, 1 << hostBits)
            var picked = 0
            var guardCount = 0
            while picked < want && guardCount < want * 20 {
                guardCount += 1
                let hi = net.networkHi | (randomUInt64() & mask.hi)
                let lo = net.networkLo | (randomUInt64() & mask.lo)
                let ip = ipv6String(hi: hi, lo: lo)
                if seen.contains(ip) { continue }
                seen.insert(ip)
                ips.append(ip)
                picked += 1
            }
        }
        if ips.count > 1 {
            for index in stride(from: ips.count - 1, through: 1, by: -1) {
                let swapIndex = Int(randomUInt64() % UInt64(index + 1))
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

        var isIPv6: Bool { CFScanData.isIPv6(ip) }
        /// 复制/报告用地址：IPv4 写 IP:端口，IPv6 写 [地址]:端口。
        var address: String {
            isIPv6 ? "[\(ip)]:\(port)" : "\(ip):\(port)"
        }
        var id: String { address }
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

    /// trace 候选分层抽样：只取延迟最低的一批时，落点往往全挤在
    /// 同一地区（真机实测多数地区无落点），稀有地区 IP 延迟稍高就被截掉。
    /// 改为按延迟排序后分低/中/高三层（各占候选的三分之一），按约 3:2:1
    /// 取样（limit=120 时即 60/40/20），层内等距抽取铺开延迟范围；
    /// 某层不足配额时，缺口按延迟从低到高从未选中者补齐。
    /// 输入 key 须唯一；输出按延迟升序。纯逻辑、确定性（延迟相同按 key
    /// 排序），可单测。候选数不超过 limit 时全取。
    static func stratifiedTraceCandidates(
        candidates: [(key: String, latencyMs: Double)], limit: Int
    ) -> [String] {
        guard limit > 0, !candidates.isEmpty else { return [] }
        let sorted = candidates.sorted { lhs, rhs in
            if lhs.latencyMs != rhs.latencyMs {
                return lhs.latencyMs < rhs.latencyMs
            }
            return lhs.key < rhs.key
        }
        guard sorted.count > limit else { return sorted.map(\.key) }
        guard limit >= 3 else { return sorted.prefix(limit).map(\.key) }

        // 三层边界与配额：低层 limit/2、中层 limit/3、高层取余数
        // （limit=120 → 60/40/20）。
        let layerBounds = [(0, sorted.count / 3),
                           (sorted.count / 3, sorted.count * 2 / 3),
                           (sorted.count * 2 / 3, sorted.count)]
        let quotas = [limit / 2, limit / 3, limit - limit / 2 - limit / 3]
        var selected = Set<String>()
        for (bounds, quota) in zip(layerBounds, quotas) {
            let layer = Array(sorted[bounds.0..<bounds.1])
            let take = min(quota, layer.count)
            guard take > 0 else { continue }
            // 层内等距抽取：下标 floor(i * 层大小 / take)，铺开整层。
            for index in 0..<take {
                selected.insert(layer[index * layer.count / take].key)
            }
        }
        // 某层不足配额留下的缺口：按延迟从低到高补未选中者。
        if selected.count < limit {
            for candidate in sorted where selected.count < limit {
                selected.insert(candidate.key)
            }
        }
        return sorted.filter { selected.contains($0.key) }.map(\.key)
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
                            ports: [Int], now: Date,
                            ipv6Enabled: Bool = false) -> String {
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
        out.append("- 脚本版本：EdgeForge cf-best \(version)（iOS App 内置移植）")
        out.append("- 时间：\(formatter.string(from: now))")
        out.append("- 运营商标签：\(isp)")
        out.append("- 隧道域名：\(domain)")
        if ipv6Enabled {
            out.append("- 地址族：IPv4 + IPv6（加扫官方 IPv6 段，端口与 IPv4 "
                       + "同套 CF HTTPS 端口；IPv6 行写 [地址]:端口，"
                       + "需节点/客户端支持 IPv6）")
        }
        if !ports.isEmpty {
            out.append("- 测速端口：\(ports.map(String.init).joined(separator: ","))"
                       + "（一行一个 IP:端口"
                       + (ipv6Enabled ? "，IPv6 行写 [地址]:端口" : "")
                       + "、同一 IP 不同端口各占一行，落点分布按组合计数；"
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
                   + "SNI/Host 保持 \(domain)。"
                   + (ipv6Enabled
                      ? "IPv6 行是 [地址]:端口，地址填方括号内、端口填方括号后，"
                        + "且节点/客户端须支持 IPv6。"
                      : ""))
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
        out.append("- 脚本版本：EdgeForge cf-best \(version)（iOS App 内置移植）")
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

    // MARK: - DMIT

    /// DMIT 官方公开测试 IP（来源 lg.dmit.sh，核实日期 2026-12-24，
    /// 测试 IP 可能随商家调整变化）。只测 TCP 延迟：DMIT 未提供
    /// 下载测速文件，不编造下载数据。
    struct DmitTarget: Identifiable, Equatable, Sendable {
        let label: String
        let ip: String
        let note: String
        var id: String { ip }
    }

    static let dmitTargets: [DmitTarget] = [
        DmitTarget(label: "东京 TYO Pro", ip: "191.222.210.210",
                   note: "回程 CN2 GIA 优化"),
        DmitTarget(label: "香港 HKG Pro", ip: "191.222.216.216",
                   note: "电信 CN2 GIA / 联通优化 / 移动 CMI"),
        DmitTarget(label: "洛杉矶 LAX Pro", ip: "179.255.100.100",
                   note: "三网回程强制 CN2 GIA"),
        DmitTarget(label: "洛杉矶 LAX EB", ip: "154.17.229.24",
                   note: "联通 AS9929 + 移动 CMIN2（电信跨网）"),
    ]

    /// DMIT 探测端口链：443 不通试 80、再不通试 22。22 是常见开放
    /// 端口（SSH），探测只做 TCP 连接测时、连上即断开，不登录。
    /// 背景：真机实测 LAX EB 的 443/80 均测不通（IP 为官方现行），
    /// 故扩到 22 再试；仍不通按 dmitUnreachableNote 如实标注。
    static let dmitProbePorts = [443, 80, 22]

    /// DMIT 目标测不通时的标注（界面与报告共用）：TCP 测不通不等于
    /// 机房不通，目标可能只回 ping、不接受 TCP 连接。
    static let dmitUnreachableNote =
        "测不通：该目标可能不支持 TCP 探测（如只回 ping），不等于机房不通"

    struct DmitResult: Identifiable, Equatable, Sendable {
        let target: DmitTarget
        /// TCP 连接平均耗时 ms；nil = 测不通。注意这是 TCP 近似，不是 ping。
        let avgMs: Double?
        /// 失败率 %（TCP 连接失败比例）。
        let failurePercent: Double
        var id: String { target.id }
    }

    /// DMIT 报告：方法注明 TCP 近似、端口链与提前结束口径；
    /// 有测不通目标时附 dmitUnreachableNote 标注。无下载测速。
    static func buildDmitReport(results: [DmitResult], isp: String,
                                now: Date) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyy-MM-dd HH:mm:ss"
        var out: [String] = []
        out.append("# DMIT 机房测速报告")
        out.append("")
        out.append("- 脚本版本：EdgeForge cf-best \(version)（iOS App 内置移植）")
        out.append("- 时间：\(formatter.string(from: now))")
        out.append("- 运营商标签：\(isp)")
        out.append("- 测试 IP 来源：lg.dmit.sh 公开信息，核实日期 2026-12-24")
        out.append("- 方法：TCP 连接测时近似（iOS 无 ICMP ping），非 ping "
                   + "延迟/丢包，失败率指 TCP 连接失败比例；每目标 6 次，"
                   + "端口链 443→80→22（22 是常见开放端口，仅 TCP 连接"
                   + "测时、不登录）；前 3 轮全端口不通则提前结束、"
                   + "按 100% 失败计。DMIT 未提供下载测速文件，只测延迟。")
        out.append("")
        out.append("| 机房 | 测试 IP | 平均延迟 ms（TCP 近似） | 失败 % | 线路 |")
        out.append("|---|---|---|---|---|")
        for result in results {
            let avg = result.avgMs.map { String(format: "%.0f", $0) } ?? "测不通"
            out.append("| \(result.target.label) | \(result.target.ip) | \(avg) | "
                       + "\(String(format: "%.0f", result.failurePercent)) | "
                       + "\(result.target.note) |")
        }
        out.append("")
        if results.contains(where: { $0.avgMs == nil }) {
            out.append(dmitUnreachableNote + "。")
            out.append("")
        }
        let ok = results.filter { $0.avgMs != nil }.sorted { lhs, rhs in
            if lhs.failurePercent != rhs.failurePercent {
                return lhs.failurePercent < rhs.failurePercent
            }
            return (lhs.avgMs ?? 0) < (rhs.avgMs ?? 0)
        }
        if let best = ok.first, let avg = best.avgMs {
            out.append("建议：本次 \(isp) 下 \(best.target.label) 表现最好"
                       + "（TCP 近似平均 \(String(format: "%.0f", avg)) ms、"
                       + "失败 \(String(format: "%.0f", best.failurePercent))%）。"
                       + "买机前建议晚高峰再测一轮确认；电信+联通双线优先 Pro 系列"
                       + "（回程 CN2 GIA），EB 对联通友好但电信跨网，T1 无回国优化。")
        } else {
            out.append("全部测不通：请确认已关代理；测试 IP 可能已变更，"
                       + "可去 lg.dmit.sh 查最新测试地址。")
        }
        out.append("")
        return out.joined(separator: "\n")
    }

    // MARK: - BandwagonHost / Vultr / Hetzner（v0.1.6 新增三组）

    /// 通用机房目标：downloadURLString 为 nil 表示该家无公开下载
    /// 测速文件、只测 TCP 延迟，不编造下载数据。
    struct ProviderTarget: Identifiable, Equatable, Sendable {
        let label: String
        let ip: String
        let note: String
        let downloadURLString: String?
        var id: String { ip }
        var downloadURL: URL? {
            downloadURLString.flatMap { URL(string: $0) }
        }
    }

    struct ProviderResult: Identifiable, Equatable, Sendable {
        let target: ProviderTarget
        let avgMs: Double?
        let failurePercent: Double
        let downloadMbps: Double?
        var id: String { target.id }
    }

    /// BandwagonHost（搬瓦工）无公开 Looking Glass（官方 LG 在
    /// KiwiVM 登录后），下表测试 IP 为第三方目录一致记载
    /// （核实日期 2026-12-29），无官方归属依据，结果是该第三方
    /// IP 的 TCP 近似延迟、不代表官方机房延迟；线路口径为目录
    /// 记载、非官方承诺；
    /// 无公开下载测速文件，只测 TCP 延迟（443→80→22）。
    static let bandwagonTargets: [ProviderTarget] = [
        ProviderTarget(label: "洛杉矶 DC6", ip: "162.244.241.102",
                       note: "目录记载 CN2 GIA-E 线路（非官方承诺）",
                       downloadURLString: nil),
        ProviderTarget(label: "洛杉矶 DC9", ip: "65.49.131.102",
                       note: "目录记载 CN2 GIA + CMIN2（非官方承诺）",
                       downloadURLString: nil),
        ProviderTarget(label: "大阪 SoftBank", ip: "178.157.60.1",
                       note: "目录记载日本软银直连（非官方承诺）",
                       downloadURLString: nil),
        ProviderTarget(label: "香港 HK8", ip: "93.179.125.1",
                       note: "目录记载三网 CN2 GIA 回程（非官方承诺）",
                       downloadURLString: nil),
    ]

    /// Vultr 官方 Looking Glass（*-ping.vultr.com）公开测试 IP 与
    /// 100MB 下载文件，核实日期 2026-12-29（官网 LG 页 + DNS）。
    /// 普通 BGP 线路、非大陆优化。
    static let vultrTargets: [ProviderTarget] = [
        ProviderTarget(label: "东京", ip: "108.61.201.151",
                       note: "普通 BGP 线路，非大陆优化",
                       downloadURLString: "https://hnd-jp-ping.vultr.com/vultr.com.100MB.bin"),
        ProviderTarget(label: "新加坡", ip: "45.32.100.168",
                       note: "普通 BGP 线路，非大陆优化",
                       downloadURLString: "https://sgp-ping.vultr.com/vultr.com.100MB.bin"),
        ProviderTarget(label: "洛杉矶", ip: "108.61.219.200",
                       note: "普通 BGP 线路，非大陆优化",
                       downloadURLString: "https://lax-ca-us-ping.vultr.com/vultr.com.100MB.bin"),
        ProviderTarget(label: "法兰克福", ip: "108.61.210.117",
                       note: "普通 BGP 线路，非大陆优化",
                       downloadURLString: "https://fra-de-ping.vultr.com/vultr.com.100MB.bin"),
    ]

    /// Hetzner 官方测速主机（*-speed.hetzner.com）与 100MB.bin
    /// 下载文件，核实日期 2026-12-29（官方文档 + DNS + Range
    /// 实测 206）。普通 BGP 线路、非大陆优化。
    static let hetznerTargets: [ProviderTarget] = [
        ProviderTarget(label: "法尔肯施泰因 FSN1", ip: "78.46.170.2",
                       note: "普通 BGP 线路，非大陆优化",
                       downloadURLString: "https://fsn1-speed.hetzner.com/100MB.bin"),
        ProviderTarget(label: "纽伦堡 NBG1", ip: "78.47.119.196",
                       note: "普通 BGP 线路，非大陆优化",
                       downloadURLString: "https://nbg1-speed.hetzner.com/100MB.bin"),
        ProviderTarget(label: "赫尔辛基 HEL1", ip: "95.217.255.81",
                       note: "普通 BGP 线路，非大陆优化",
                       downloadURLString: "https://hel1-speed.hetzner.com/100MB.bin"),
        ProviderTarget(label: "新加坡 SIN", ip: "5.223.7.195",
                       note: "普通 BGP 线路，非大陆优化",
                       downloadURLString: "https://sin-speed.hetzner.com/100MB.bin"),
    ]

    /// 通用机房报告（BandwagonHost/Vultr/Hetzner 共用）。
    static func buildProviderReport(provider: String,
                                    results: [ProviderResult],
                                    isp: String, sourceNote: String,
                                    lineNote: String,
                                    hasDownload: Bool,
                                    now: Date) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyy-MM-dd HH:mm:ss"
        var out: [String] = []
        out.append("# \(provider) 机房测速报告")
        out.append("")
        out.append("- 脚本版本：EdgeForge cf-best \(version)（iOS App 内置移植）")
        out.append("- 时间：\(formatter.string(from: now))")
        out.append("- 运营商标签：\(isp)")
        out.append("- 测试 IP 来源：\(sourceNote)")
        out.append("- 方法：TCP 连接测时近似（iOS 无 ICMP ping），非 ping "
                   + "延迟/丢包，失败率指 TCP 连接失败比例；每目标 6 次。"
                   + (hasDownload
                      ? "下载为官方测速文件取前 2MB 计时（超时 15 秒）。"
                      : "该家无公开下载测速文件，只测延迟。"))
        out.append("- 线路：\(lineNote)")
        out.append("")
        out.append(hasDownload
            ? "| 机房 | 测试 IP | 平均延迟 ms（TCP 近似） | 失败 % | 下载 Mbps | 线路 |"
            : "| 机房 | 测试 IP | 平均延迟 ms（TCP 近似） | 失败 % | 线路 |")
        out.append(hasDownload ? "|---|---|---|---|---|---|"
                               : "|---|---|---|---|---|")
        for result in results {
            let avg = result.avgMs.map { String(format: "%.0f", $0) }
                ?? "测不通"
            if hasDownload {
                let download = result.downloadMbps.map {
                    String(format: "%.1f", $0)
                } ?? "-"
                out.append("| \(result.target.label) | \(result.target.ip) | "
                           + "\(avg) | "
                           + "\(String(format: "%.0f", result.failurePercent)) | "
                           + "\(download) | \(result.target.note) |")
            } else {
                out.append("| \(result.target.label) | \(result.target.ip) | "
                           + "\(avg) | "
                           + "\(String(format: "%.0f", result.failurePercent)) | "
                           + "\(result.target.note) |")
            }
        }
        out.append("")
        let ok = results.filter { $0.avgMs != nil }.sorted { lhs, rhs in
            if lhs.failurePercent != rhs.failurePercent {
                return lhs.failurePercent < rhs.failurePercent
            }
            return (lhs.avgMs ?? 0) < (rhs.avgMs ?? 0)
        }
        if let best = ok.first, let avg = best.avgMs {
            out.append("建议：本次 \(isp) 下 \(best.target.label) 表现最好"
                       + "（TCP 近似平均 \(String(format: "%.0f", avg)) ms、"
                       + "失败 \(String(format: "%.0f", best.failurePercent))%）。"
                       + "买机前建议晚高峰再测一轮确认。")
        } else {
            out.append("全部测不通：请确认已关代理；测试 IP 可能已变更，"
                       + "测不通不等于机房不通（目标可能只回 ping）。")
        }
        out.append("")
        return out.joined(separator: "\n")
    }
}
