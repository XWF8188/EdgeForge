import Foundation

/// CF 优选扫描引擎：移植 cf-best.py run_cf_scan 的流程与手机版参数
/// （抽样约 240 个组合、trace 分层抽样上限 120、并发 24、测速每组合 2MB、
/// 测速并发 4）。开 IPv6 优选（默认关）时加扫官方 IPv6 段：组合封顶
/// IPv4 预算一半（≤120）、trace 候选封顶上限 1/3（≤40），端口与 IPv4
/// 同套六个 CF HTTPS 端口，总耗时不翻倍。trace 上限 60→120 且改分层取样：只测延迟最低
/// 的一批落点全挤同一地区，稀有地区命中率低；分层后 trace 阶段连接数
/// 约翻倍，但每连接只是一次轻量 HTTPS GET、并发不变（24）、可随时取消，
/// 时长/耗电增量主要在这一阶段，换覆盖率。
/// 全部在后台任务跑，只把阶段/计数/结果回主线程；可取消。
@MainActor
final class ScanEngine: ObservableObject {
    struct Config {
        var domain: String
        var isp: String
        var ports: [Int]
        var regionKeys: [String]
        var keep: Int
        var speedTestEnabled: Bool
        var ipv6Enabled: Bool = false
    }

    @Published private(set) var isRunning = false
    @Published private(set) var phaseText = ""
    @Published private(set) var progressDone = 0
    @Published private(set) var progressTotal = 0
    @Published private(set) var results: [CFScanData.ResultRow] = []
    @Published private(set) var notes: [String] = []
    @Published private(set) var report = ""
    @Published private(set) var errorMessage: String?
    @Published private(set) var finishedConfig: Config?

    private var task: Task<Void, Never>?

    // 手机版默认参数（脚本 PHONE_DEFAULTS）
    private static let sampleTotal = 240
    private static let traceLimit = 120
    private static let workers = 24
    private static let speedBytes = 2_000_000
    private static let speedWorkers = 4

    func start(config: Config) {
        guard !isRunning else { return }
        isRunning = true
        results = []
        notes = []
        report = ""
        errorMessage = nil
        finishedConfig = nil
        progressDone = 0
        progressTotal = 0
        phaseText = "准备中…"
        task = Task { [weak self] in
            await self?.run(config: config)
        }
    }

    func cancel() {
        task?.cancel()
    }

    private func run(config: Config) async {
        defer {
            isRunning = false
            task = nil
        }
        var collectedNotes: [String] = []

        // 1) IP 段：官网更新，失败用内置兜底（脚本 fetch_cf_ranges）；
        // 开 IPv6 时 IPv6 段并行更新
        phaseText = "更新 Cloudflare IP 段…"
        async let rangesTask = Self.fetchRanges()
        let rangesV6: [String]
        let rangeSourceV6: String
        if config.ipv6Enabled {
            (rangesV6, rangeSourceV6) = await Self.fetchRangesV6()
        } else {
            rangesV6 = CFScanData.builtinRangesV6
            rangeSourceV6 = "未开启"
        }
        let (ranges, rangeSource) = await rangesTask
        if Task.isCancelled { phaseText = "已取消"; return }

        // 手机版多端口抽样下调（脚本 parse_args 口径）：组合总数约 240 不变，防发热
        var sample = Self.sampleTotal
        if config.ports.count > 1 {
            let adjusted = max(40, (Self.sampleTotal + config.ports.count - 1) / config.ports.count)
            collectedNotes.append("手机模式选了 \(config.ports.count) 个端口，抽样已自动从约 "
                                  + "\(Self.sampleTotal) 个 IP 下调到约 \(adjusted) 个"
                                  + "（组合总数不变，防发热）。")
            sample = adjusted
        }
        let ips = CFScanData.sampleIPs(ranges: ranges, total: sample) { bound in
            UInt32.random(in: 0..<bound)
        }
        // IPv6 加扫封顶：组合数 ≤ IPv4 预算一半（120），按端口数折 IP 数
        var ipsV6: [String] = []
        if config.ipv6Enabled {
            let comboCap = CFScanData.ipv6ComboCap(ipv4ComboBudget: Self.sampleTotal)
            let ipTotal = max(1, (comboCap + config.ports.count - 1)
                              / config.ports.count)
            ipsV6 = CFScanData.sampleIPsV6(ranges: rangesV6, total: ipTotal) {
                UInt64.random(in: UInt64.min...UInt64.max)
            }
            collectedNotes.append("已开启 IPv6 优选：在 IPv4 之外加扫 CF 官方 "
                                  + "IPv6 段，端口与 IPv4 同套（443/2053/2083/"
                                  + "2087/2096/8443 中所选），抽样与 trace 候选"
                                  + "均封顶、总耗时比只测 IPv4 更长；IPv6 落点"
                                  + "同样由运营商路由决定，不承诺地区命中；"
                                  + "IPv6 结果写 [地址]:端口，需节点/客户端"
                                  + "支持 IPv6 才能用。")
        }
        let combos: [(ip: String, port: Int)] = (ips + ipsV6).flatMap { ip in
            config.ports.map { (ip: ip, port: $0) }
        }
        phaseText = "IPv4 段 \(ranges.count) 段（\(rangeSource)）"
            + (config.ipv6Enabled
               ? "、IPv6 段 \(rangesV6.count) 段（\(rangeSourceV6)）" : "")
            + "，抽样 \(ips.count) 个 IPv4"
            + (config.ipv6Enabled ? " + \(ipsV6.count) 个 IPv6" : "")
            + " × \(config.ports.count) 个端口 = \(combos.count) 个组合，测 TCP 延迟…"
        progressDone = 0
        progressTotal = combos.count

        // 2) 并发 TCP 延迟
        let latencies = await Self.parallelMap(combos, workers: Self.workers) { combo in
            await ProbeService.tcpLatency(ip: combo.ip, port: combo.port)
        } onProgress: { [weak self] done in
            Task { @MainActor in self?.progressDone = done }
        }
        if Task.isCancelled { phaseText = "已取消"; return }
        var latencyByCombo: [String: Double] = [:]
        var comboByKey: [String: (ip: String, port: Int)] = [:]
        for (combo, latency) in zip(combos, latencies) {
            if let latency {
                let key = Self.comboKey(ip: combo.ip, port: combo.port)
                latencyByCombo[key] = latency
                comboByKey[key] = combo
            }
        }
        guard !latencyByCombo.isEmpty else {
            collectedNotes.append("延迟初筛全部失败，未能测速。")
            notes = collectedNotes
            errorMessage = "全部连接失败：请确认已关代理、网络能直连外网的 "
                + config.ports.map(String.init).joined(separator: "/") + " 端口。"
            phaseText = "测速失败"
            return
        }
        if config.ipv6Enabled {
            let v6Passed = latencyByCombo.keys.filter {
                comboByKey[$0].map { CFScanData.isIPv6($0.ip) } ?? false
            }.count
            if v6Passed == 0 {
                collectedNotes.append("IPv6 组合延迟初筛全部失败"
                                      + "（当前网络可能无 IPv6 出口），"
                                      + "本次结果仅 IPv4。")
            } else if v6Passed == latencyByCombo.count {
                collectedNotes.append("IPv4 组合延迟初筛全部失败，"
                                      + "本次结果仅 IPv6。")
            }
        }

        // 3) 分层抽样一批查落点 colo（低/中/高延迟层约 3:2:1，
        // 避免全是同一落点、提高稀有地区命中率）；开 IPv6 时两族
        // 分别分层取额（IPv6 ≤40），保证 IPv6 候选不被挤掉
        let v4Candidates = latencyByCombo.filter {
            !(comboByKey[$0.key].map { CFScanData.isIPv6($0.ip) } ?? false)
        }
        let v6Candidates = latencyByCombo.filter {
            comboByKey[$0.key].map { CFScanData.isIPv6($0.ip) } ?? false
        }
        var candidateKeys = CFScanData.stratifiedTraceCandidates(
            candidates: v4Candidates.map { (key: $0.key, latencyMs: $0.value) },
            limit: Self.traceLimit)
        if config.ipv6Enabled {
            candidateKeys += CFScanData.stratifiedTraceCandidates(
                candidates: v6Candidates.map {
                    (key: $0.key, latencyMs: $0.value)
                },
                limit: CFScanData.ipv6TraceLimit(traceLimit: Self.traceLimit))
        }
        let candidates: [(ip: String, port: Int, latency: Double)] =
            candidateKeys.compactMap { key in
                guard let combo = comboByKey[key] else { return nil }
                return (ip: combo.ip, port: combo.port,
                        latency: latencyByCombo[key] ?? 0)
            }
        phaseText = "延迟初筛通过 \(latencyByCombo.count)/\(combos.count)，"
            + "分层抽样 \(candidates.count) 个组合查落点机房"
            + "（低/中/高延迟层约 3:2:1，避免全是同一落点；"
            + "SNI/Host=\(config.domain)）…"
        progressDone = 0
        progressTotal = candidates.count

        var coloByCombo = await Self.traceAll(candidates: candidates, host: config.domain,
                                              workers: Self.workers) { [weak self] done in
            Task { @MainActor in self?.progressDone = done }
        }
        if Task.isCancelled { phaseText = "已取消"; return }

        if coloByCombo.isEmpty {
            // Tunnel 主机名 trace 可能不通，降级 CF 官网域名（脚本正常路径）
            collectedNotes.append(CFScanData.traceFallbackNote(domain: config.domain))
            phaseText = "隧道域名 trace 无落点，降级用 \(CFScanData.traceFallbackHost) 探测…"
            progressDone = 0
            coloByCombo = await Self.traceAll(candidates: candidates,
                                              host: CFScanData.traceFallbackHost,
                                              workers: Self.workers) { [weak self] done in
                Task { @MainActor in self?.progressDone = done }
            }
            if Task.isCancelled { phaseText = "已取消"; return }
        }
        guard !coloByCombo.isEmpty else {
            collectedNotes.append("落点探测全部失败，无法按地区分组。")
            notes = collectedNotes
            errorMessage = "落点探测全部失败：请确认已关代理、域名填写正确后重试。"
            phaseText = "测速失败"
            return
        }

        var rows: [CFScanData.ResultRow] = candidates.compactMap { candidate in
            guard let colo = coloByCombo[Self.comboKey(ip: candidate.ip, port: candidate.port)] else {
                return nil
            }
            return CFScanData.ResultRow(ip: candidate.ip, port: candidate.port, colo: colo,
                                    latencyMs: candidate.latency, speedMbps: nil)
        }

        // 4) 下载测速（每地区 keep*2 个候选，脚本 select_speed_targets）
        if config.speedTestEnabled {
            let targets = CFScanData.selectSpeedTargets(results: rows,
                                                    regionKeys: config.regionKeys,
                                                    keep: config.keep)
            phaseText = "落点确认 \(rows.count)/\(candidates.count)，"
                + "对 \(targets.count) 个候选做下载测速（每组合约 2 MB）…"
            progressDone = 0
            progressTotal = targets.count
            let speeds = await Self.parallelMap(targets, workers: Self.speedWorkers) { row in
                await ProbeService.downloadSpeedMbps(ip: row.ip, port: row.port,
                                                     bytes: Self.speedBytes)
            } onProgress: { [weak self] done in
                Task { @MainActor in self?.progressDone = done }
            }
            if Task.isCancelled { phaseText = "已取消"; return }
            var speedByCombo: [String: Double] = [:]
            for (row, speed) in zip(targets, speeds) {
                if let speed { speedByCombo[row.id] = speed }
            }
            for index in rows.indices {
                if let speed = speedByCombo[rows[index].id] {
                    rows[index].speedMbps = speed
                }
            }
            if speedByCombo.isEmpty {
                collectedNotes.append("下载测速全部失败，排名仅按延迟。")
            }
        } else {
            collectedNotes.append("已跳过下载测速，排名仅按延迟。")
        }

        results = rows
        notes = collectedNotes
        finishedConfig = config
        report = CFScanData.buildReport(results: rows, regionKeys: config.regionKeys,
                                    keep: config.keep, isp: config.isp,
                                    domain: config.domain, notes: collectedNotes,
                                    ports: config.ports, now: Date(),
                                    ipv6Enabled: config.ipv6Enabled)
        phaseText = "完成：确认落点 \(rows.count) 个组合"
        progressDone = progressTotal
    }

    // MARK: - 内部

    /// 组合唯一键：与结果行 address 同格式（IPv6 方括号），
    /// 避免 IPv6 地址里的冒号让键解析歧义。
    static func comboKey(ip: String, port: Int) -> String {
        CFScanData.isIPv6(ip) ? "[\(ip)]:\(port)" : "\(ip):\(port)"
    }

    private static func fetchRanges() async -> (ranges: [String], source: String) {
        await fetchRanges(url: CFScanData.rangesURL,
                          builtin: CFScanData.builtinRanges,
                          parse: CFScanData.parseRangesText)
    }

    private static func fetchRangesV6() async -> (ranges: [String], source: String) {
        await fetchRanges(url: CFScanData.rangesURLV6,
                          builtin: CFScanData.builtinRangesV6,
                          parse: CFScanData.parseRangesTextV6)
    }

    private static func fetchRanges(
        url urlText: String, builtin: [String],
        parse: (String) -> [String]?
    ) async -> (ranges: [String], source: String) {
        guard let url = URL(string: urlText) else {
            return (builtin, "内置列表")
        }
        var request = URLRequest(url: url, timeoutInterval: 5)
        request.setValue("cf-best/\(CFScanData.version)", forHTTPHeaderField: "User-Agent")
        if let (data, _) = try? await URLSession.shared.data(for: request),
           let text = String(data: data, encoding: .utf8),
           let ranges = parse(text) {
            return (ranges, "官网实时更新")
        }
        return (builtin, "内置列表（官网更新失败）")
    }

    private static func traceAll(
        candidates: [(ip: String, port: Int, latency: Double)],
        host: String, workers: Int,
        onProgress: @escaping @Sendable (Int) -> Void
    ) async -> [String: String] {
        let colos = await parallelMap(candidates, workers: workers) { candidate in
            await ProbeService.traceColo(ip: candidate.ip, host: host, port: candidate.port)
        } onProgress: { onProgress($0) }
        var map: [String: String] = [:]
        for (candidate, colo) in zip(candidates, colos) {
            if let colo {
                map[comboKey(ip: candidate.ip, port: candidate.port)] = colo
            }
        }
        return map
    }

    /// 限并发 map：最多 workers 个同时跑，结果顺序与输入一致；
    /// 取消后不再派新活，已在跑的等其超时收尾。
    static func parallelMap<Input: Sendable, Output: Sendable>(
        _ inputs: [Input], workers: Int,
        work: @escaping @Sendable (Input) async -> Output,
        onProgress: @escaping @Sendable (Int) -> Void
    ) async -> [Output?] {
        guard !inputs.isEmpty else { return [] }
        var outputs: [Output?] = Array(repeating: nil, count: inputs.count)
        var nextIndex = 0
        var doneCount = 0
        await withTaskGroup(of: (Int, Output).self) { group in
            func enqueueNext() {
                guard nextIndex < inputs.count, !Task.isCancelled else { return }
                let index = nextIndex
                nextIndex += 1
                let input = inputs[index]
                group.addTask {
                    (index, await work(input))
                }
            }
            for _ in 0..<min(workers, inputs.count) {
                enqueueNext()
            }
            while let (index, output) = await group.next() {
                outputs[index] = output
                doneCount += 1
                onProgress(doneCount)
                enqueueNext()
            }
        }
        return outputs
    }
}
