import SwiftUI
import UIKit

/// 机房测速：DMIT / RackNerd / BandwagonHost / Vultr / Hetzner
/// 五个可折叠分组，各自独立开始/取消/
/// 结果/报告/存历史，运营商标签共用。默认两组都展开（只有两组、
/// 每组内容约一屏，默认折叠反而多一次点击且容易误以为功能没了；
/// 只关心一家时点胶囊分组头折叠另一组，展开状态持久化）。
/// iOS 无 ICMP ping，两组都用 TCP 连接测时近似，界面明说口径；
/// DMIT 只测延迟（无下载文件），RackNerd 另测 LG 下载。

// MARK: - 共用 TCP 探测

private enum DatacenterProbe {
    /// TCP 测时：每轮按端口链依次试，任一端口连通即记该轮延迟；
    /// 上轮连通的端口下轮优先（少等已知不通端口的超时），优先端口
    /// 不通仍继续试链上其余端口，口径与逐轮全链一致。
    /// earlyExitAfterFailedRounds 非 nil 时：尚无任一成功且已满该轮数
    /// 全端口不通则提前结束，剩余轮次按失败计（失败率 100%），避免
    /// 目标静默丢包时每轮等满整条端口链的超时（DMIT 三端口 × 2s）。
    static func tcpProbe(
        ip: String, ports: [Int], tries: Int,
        earlyExitAfterFailedRounds: Int? = nil
    ) async -> (avgMs: Double?, failurePercent: Double) {
        var times: [Double] = []
        var chain = ports
        for round in 0..<tries {
            if Task.isCancelled { break }
            var latency: Double?
            for port in chain {
                latency = await ProbeService.tcpLatency(ip: ip, port: port)
                if let latency {
                    chain = [port] + ports.filter { $0 != port }
                    break
                }
                if Task.isCancelled { break }
            }
            if let latency {
                times.append(latency)
            } else if times.isEmpty,
                      let earlyExit = earlyExitAfterFailedRounds,
                      round + 1 >= earlyExit {
                break
            }
        }
        let average: Double? = times.isEmpty
            ? nil : times.reduce(0, +) / Double(times.count)
        let failure = Double(tries - times.count) * 100.0 / Double(tries)
        return (average, failure)
    }
}

// MARK: - DMIT 引擎（只测 TCP 延迟）

@MainActor
final class DmitEngine: ObservableObject {
    @Published private(set) var isRunning = false
    @Published private(set) var results: [CFScanData.DmitResult] = []
    @Published private(set) var report = ""
    @Published private(set) var currentLabel = ""

    private var task: Task<Void, Never>?

    func start(isp: String) {
        guard !isRunning else { return }
        isRunning = true
        results = []
        report = ""
        task = Task { [weak self] in
            await self?.run(isp: isp)
        }
    }

    func cancel() {
        task?.cancel()
    }

    private func run(isp: String) async {
        defer {
            isRunning = false
            currentLabel = ""
            task = nil
        }
        var collected: [CFScanData.DmitResult] = []
        for target in CFScanData.dmitTargets {
            if Task.isCancelled { return }
            currentLabel = "测 \(target.label) \(target.ip)"
                + "（TCP 6 次，端口 443→80→22）…"
            // 端口链 443→80→22（22 常见开放端口，仅连接测时）；
            // 前 3 轮全不通提前结束按 100% 失败计，免得静默丢包
            // 的目标（如真机实测 443/80 不通的 LAX EB）等满超时。
            let probe = await DatacenterProbe.tcpProbe(
                ip: target.ip, ports: CFScanData.dmitProbePorts, tries: 6,
                earlyExitAfterFailedRounds: 3)
            if Task.isCancelled { return }
            collected.append(CFScanData.DmitResult(
                target: target, avgMs: probe.avgMs,
                failurePercent: probe.failurePercent))
            results = collected
        }
        report = CFScanData.buildDmitReport(results: collected, isp: isp,
                                            now: Date())
    }
}

// MARK: - RackNerd 引擎（TCP 延迟 + LG 下载）

@MainActor
final class RackNerdEngine: ObservableObject {
    @Published private(set) var isRunning = false
    @Published private(set) var results: [CFScanData.RackNerdResult] = []
    @Published private(set) var report = ""
    @Published private(set) var currentLabel = ""

    private var task: Task<Void, Never>?

    func start(isp: String) {
        guard !isRunning else { return }
        isRunning = true
        results = []
        report = ""
        task = Task { [weak self] in
            await self?.run(isp: isp)
        }
    }

    func cancel() {
        task?.cancel()
    }

    private func run(isp: String) async {
        defer {
            isRunning = false
            currentLabel = ""
            task = nil
        }
        var collected: [CFScanData.RackNerdResult] = []
        for target in CFScanData.rackNerdTargets {
            if Task.isCancelled { return }
            currentLabel = "测 \(target.label) \(target.ip)（TCP 6 次 + 下载 2MB）…"
            let result = await Self.probe(target: target, tries: 6)
            if Task.isCancelled { return }
            collected.append(result)
            results = collected
        }
        report = CFScanData.buildRackNerdReport(results: collected, isp: isp,
                                                now: Date())
    }

    /// 单机房探测：先 TCP 测时（端口链 443→80，口径不变），再下载测速。
    /// nonisolated：下载逐字节计数不能占主线程，免得界面卡顿耗电。
    nonisolated private static func probe(
        target: CFScanData.RackNerdTarget, tries: Int
    ) async -> CFScanData.RackNerdResult {
        let probe = await DatacenterProbe.tcpProbe(
            ip: target.ip, ports: [443, 80], tries: tries)
        let download: Double? = Task.isCancelled
            ? nil : await downloadMbps(target: target)
        return CFScanData.RackNerdResult(target: target, avgMs: probe.avgMs,
                                         failurePercent: probe.failurePercent,
                                         downloadMbps: download)
    }

    /// 下载测速：URLSession bytes 流式下载 LG 的 10MB.test，Range 头
    /// 只取前 2MB（bytes=0-2097151），计时含连接+TLS，超时 15s，
    /// 返回 Mbps；失败/取消返回 nil。服务器忽略 Range 回 200 时
    /// 也只计前 2MB 就停。超时等中断时已收到 ≥100KB 按已收字节
    /// 结算（与 ProbeService 下载测速口径一致），不足算失败。
    nonisolated private static func downloadMbps(
        target: CFScanData.RackNerdTarget
    ) async -> Double? {
        guard let url = target.downloadURL else { return nil }
        let byteLimit = 2 * 1024 * 1024
        var request = URLRequest(url: url, timeoutInterval: 15)
        request.cachePolicy = .reloadIgnoringLocalCacheData
        request.setValue("bytes=0-\(byteLimit - 1)",
                         forHTTPHeaderField: "Range")
        request.setValue("EdgeForge/\(AppConfig.version)",
                         forHTTPHeaderField: "User-Agent")
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 15
        configuration.timeoutIntervalForResource = 15
        configuration.waitsForConnectivity = false
        let session = URLSession(configuration: configuration)
        defer { session.invalidateAndCancel() }

        let start = DispatchTime.now()
        var received = 0
        do {
            let (bytes, response) = try await session.bytes(for: request)
            guard let http = response as? HTTPURLResponse,
                  http.statusCode == 200 || http.statusCode == 206 else {
                return nil
            }
            for try await _ in bytes {
                received += 1
                if received >= byteLimit { break }
                if received % 65_536 == 0 && Task.isCancelled {
                    return nil
                }
            }
        } catch {
            if Task.isCancelled
                || (error as? URLError)?.code == .cancelled {
                return nil
            }
            guard received >= 100_000 else { return nil }
        }
        let elapsed = Double(DispatchTime.now().uptimeNanoseconds
                             - start.uptimeNanoseconds) / 1_000_000_000.0
        guard received >= 100_000, elapsed > 0 else { return nil }
        return Double(received) * 8.0 / elapsed / 1_000_000.0
    }
}


// MARK: - 通用引擎（BandwagonHost / Vultr / Hetzner）

@MainActor
final class ProviderEngine: ObservableObject {
    @Published private(set) var isRunning = false
    @Published private(set) var results: [CFScanData.ProviderResult] = []
    @Published private(set) var report = ""
    @Published private(set) var currentLabel = ""

    private let provider: String
    private let targets: [CFScanData.ProviderTarget]
    private let sourceNote: String
    private let lineNote: String
    private var task: Task<Void, Never>?

    init(provider: String, targets: [CFScanData.ProviderTarget],
         sourceNote: String, lineNote: String) {
        self.provider = provider
        self.targets = targets
        self.sourceNote = sourceNote
        self.lineNote = lineNote
    }

    var hasDownload: Bool { targets.contains { $0.downloadURL != nil } }

    func start(isp: String) {
        guard !isRunning else { return }
        isRunning = true
        results = []
        report = ""
        task = Task { [weak self] in await self?.run(isp: isp) }
    }

    func cancel() { task?.cancel() }

    private func run(isp: String) async {
        defer { isRunning = false; currentLabel = ""; task = nil }
        var collected: [CFScanData.ProviderResult] = []
        for target in targets {
            if Task.isCancelled { return }
            currentLabel = "测 \(target.label) \(target.ip)（TCP 6 次"
                + (target.downloadURL != nil ? " + 下载 2MB）…" : "）…")
            let probe = await DatacenterProbe.tcpProbe(
                ip: target.ip, ports: [443, 80, 22], tries: 6,
                earlyExitAfterFailedRounds: 3)
            if Task.isCancelled { return }
            var download: Double?
            if let url = target.downloadURL {
                download = await Self.downloadMbps(url: url)
            }
            if Task.isCancelled { return }
            collected.append(CFScanData.ProviderResult(
                target: target, avgMs: probe.avgMs,
                failurePercent: probe.failurePercent,
                downloadMbps: download))
            results = collected
        }
        report = CFScanData.buildProviderReport(
            provider: provider, results: collected, isp: isp,
            sourceNote: sourceNote, lineNote: lineNote,
            hasDownload: hasDownload, now: Date())
    }

    /// 下载测速：官方测速文件 Range 取前 2MB，口径同 RackNerd。
    nonisolated private static func downloadMbps(url: URL) async -> Double? {
        let byteLimit = 2 * 1024 * 1024
        var request = URLRequest(url: url, timeoutInterval: 15)
        request.cachePolicy = .reloadIgnoringLocalCacheData
        request.setValue("bytes=0-\(byteLimit - 1)",
                         forHTTPHeaderField: "Range")
        request.setValue("EdgeForge/\(AppConfig.version)",
                         forHTTPHeaderField: "User-Agent")
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 15
        configuration.timeoutIntervalForResource = 15
        configuration.waitsForConnectivity = false
        let session = URLSession(configuration: configuration)
        defer { session.invalidateAndCancel() }
        let start = DispatchTime.now()
        var received = 0
        do {
            let (bytes, response) = try await session.bytes(for: request)
            guard let http = response as? HTTPURLResponse,
                  http.statusCode == 200 || http.statusCode == 206 else {
                return nil
            }
            for try await _ in bytes {
                received += 1
                if received >= byteLimit { break }
                if received % 65_536 == 0 && Task.isCancelled {
                    return nil
                }
            }
        } catch {
            if Task.isCancelled
                || (error as? URLError)?.code == .cancelled {
                return nil
            }
            guard received >= 100_000 else { return nil }
        }
        let elapsed = Double(DispatchTime.now().uptimeNanoseconds
                             - start.uptimeNanoseconds) / 1_000_000_000.0
        guard received >= 100_000, elapsed > 0 else { return nil }
        return Double(received) * 8.0 / elapsed / 1_000_000.0
    }
}

// MARK: - 页面

struct DatacenterView: View {
    @EnvironmentObject private var historyStore: HistoryStore
    @StateObject private var dmitEngine = DmitEngine()
    @StateObject private var rackNerdEngine = RackNerdEngine()
    @StateObject private var bandwagonEngine = ProviderEngine(
        provider: "BandwagonHost", targets: CFScanData.bandwagonTargets,
        sourceNote: "搬瓦工无公开 Looking Glass（官方 LG 在 KiwiVM 登录后），"
            + "测试 IP 为第三方目录一致记载、无官方归属依据，核实日期 "
            + "2026-12-29；结果是该第三方 IP 的 TCP 近似延迟，不代表"
            + "官方机房延迟",
        lineNote: "线路口径为第三方目录记载、非官方承诺；无公开下载测速文件，只测延迟。")
    @StateObject private var vultrEngine = ProviderEngine(
        provider: "Vultr", targets: CFScanData.vultrTargets,
        sourceNote: "Vultr 官方 Looking Glass 公开信息，IP 为官方 LG 主机名（*-ping.vultr.com）DNS 解析结果，核实日期 2026-12-29",
        lineNote: "普通 BGP 线路，非大陆优化。")
    @StateObject private var hetznerEngine = ProviderEngine(
        provider: "Hetzner", targets: CFScanData.hetznerTargets,
        sourceNote: "Hetzner 官方测速主机公开信息，IP 为官方测速主机名（*-speed.hetzner.com）DNS 解析结果，核实日期 2026-12-29",
        lineNote: "普通 BGP 线路，非大陆优化。")
    @AppStorage("scan.isp") private var isp = "电信"
    @AppStorage("datacenter.dmitExpanded") private var dmitExpanded = true
    @AppStorage("datacenter.rackNerdExpanded") private var rackNerdExpanded = true
    @AppStorage("datacenter.bandwagonExpanded") private var bandwagonExpanded = false
    @AppStorage("datacenter.vultrExpanded") private var vultrExpanded = false
    @AppStorage("datacenter.hetznerExpanded") private var hetznerExpanded = false
    @State private var showProxyAlert = false
    @State private var pendingStart: PendingStart?
    @State private var dmitSavedToHistory = false
    @State private var rackNerdSavedToHistory = false
    @State private var bandwagonSavedToHistory = false
    @State private var vultrSavedToHistory = false
    @State private var hetznerSavedToHistory = false

    private enum PendingStart {
        case dmit
        case rackNerd
        case bandwagon
        case vultr
        case hetzner
    }

    private let ispOptions = ["电信", "联通", "移动"]

    /// 并发克制：任一组测速中，其余组开始按钮禁用，五组不并行
    /// 打目标（组内也是逐目标顺序测、下载每目标上限 2MB）。
    private var anyRunning: Bool {
        dmitEngine.isRunning || rackNerdEngine.isRunning
            || bandwagonEngine.isRunning || vultrEngine.isRunning
            || hetznerEngine.isRunning
    }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    Picker("运营商标签", selection: $isp) {
                        ForEach(ispOptions, id: \.self) { Text($0) }
                    }
                    Text("五家各自独立测速、报告与存历史，"
                         + "运营商标签共用；点胶囊分组头可折叠/展开。"
                         + "测速前关代理，晚高峰测最准。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }

                dmitSection
                rackNerdSection
                providerSection(
                    title: "BandwagonHost 搬瓦工",
                    subtitle: "无公开 LG · 第三方测试 IP · 只测 TCP 延迟",
                    note: "搬瓦工无公开 Looking Glass（官方 LG 在 KiwiVM "
                        + "登录后），测试 IP 为第三方目录一致记载、无官方"
                        + "归属依据、线路口径非官方承诺，核实日期 "
                        + "2026-12-29；结果是该第三方 IP 的 TCP 近似延迟，"
                        + "不代表官方机房延迟。无公开下载测速"
                        + "文件，只测 TCP 延迟（443→80→22，每机房 6 次，"
                        + "前 3 轮全不通提前结束）。TCP 近似非 ping，"
                        + "测不通不等于机房不通。",
                    engine: bandwagonEngine, isExpanded: $bandwagonExpanded,
                    savedToHistory: bandwagonSavedToHistory,
                    start: .bandwagon)
                providerSection(
                    title: "Vultr",
                    subtitle: "普通 BGP 线路 · TCP 延迟 + LG 下载",
                    note: "测试 IP 为 Vultr 官方 Looking Glass 主机名"
                        + "（*-ping.vultr.com）DNS 解析结果，100MB 下载"
                        + "文件同源，核实日期 2026-12-29；下载取前 "
                        + "2MB。普通 BGP、非大陆优化。TCP 近似非 ping；"
                        + "测的是 LG 服务器，近似机房网络，不是 VPS 实例。",
                    engine: vultrEngine, isExpanded: $vultrExpanded,
                    savedToHistory: vultrSavedToHistory, start: .vultr)
                providerSection(
                    title: "Hetzner",
                    subtitle: "普通 BGP 线路 · TCP 延迟 + 官方下载",
                    note: "测试 IP 为 Hetzner 官方测速主机名"
                        + "（*-speed.hetzner.com）DNS 解析结果，100MB.bin "
                        + "同源，核实日期 2026-12-29；下载取前 2MB。"
                        + "普通 BGP、非大陆优化。TCP 近似非 ping；"
                        + "测的是测速服务器，近似机房网络，不是 VPS 实例。",
                    engine: hetznerEngine, isExpanded: $hetznerExpanded,
                    savedToHistory: hetznerSavedToHistory, start: .hetzner)
            }
            .navigationTitle("机房测速")
            .onAppear {
                // 旧版存的「其它」已去掉，回退电信，避免 Picker 空选。
                if !ispOptions.contains(isp) { isp = "电信" }
            }
            .alert("检测到系统代理", isPresented: $showProxyAlert) {
                Button("先去关代理", role: .cancel) {}
                Button("仍然开始") {
                    if let pendingStart {
                        start(pendingStart)
                    }
                }
            } message: {
                Text("系统代理开着时测的是代理线路，结果不准。建议关掉代理/VPN 后再测。")
            }
            .onChange(of: dmitEngine.report) { _, newReport in
                guard !newReport.isEmpty, !dmitSavedToHistory else { return }
                if historyStore.save(report: newReport, category: .datacenter,
                                     prefix: "dmit-report") != nil {
                    dmitSavedToHistory = true
                }
            }
            .onChange(of: rackNerdEngine.report) { _, newReport in
                guard !newReport.isEmpty, !rackNerdSavedToHistory else { return }
                if historyStore.save(report: newReport, category: .datacenter,
                                     prefix: "racknerd-report") != nil {
                    rackNerdSavedToHistory = true
                }
            }
            .onChange(of: bandwagonEngine.report) { _, newReport in
                guard !newReport.isEmpty, !bandwagonSavedToHistory else { return }
                if historyStore.save(report: newReport, category: .datacenter,
                                     prefix: "bandwagon-report") != nil {
                    bandwagonSavedToHistory = true
                }
            }
            .onChange(of: vultrEngine.report) { _, newReport in
                guard !newReport.isEmpty, !vultrSavedToHistory else { return }
                if historyStore.save(report: newReport, category: .datacenter,
                                     prefix: "vultr-report") != nil {
                    vultrSavedToHistory = true
                }
            }
            .onChange(of: hetznerEngine.report) { _, newReport in
                guard !newReport.isEmpty, !hetznerSavedToHistory else { return }
                if historyStore.save(report: newReport, category: .datacenter,
                                     prefix: "hetzner-report") != nil {
                    hetznerSavedToHistory = true
                }
            }
        }
    }

    // MARK: DMIT 分组

    @ViewBuilder
    private var dmitSection: some View {
        Section {
            if dmitExpanded {
                if dmitEngine.isRunning {
                    Text(dmitEngine.currentLabel)
                        .font(.footnote)
                    Button("取消", role: .destructive) {
                        dmitEngine.cancel()
                    }
                } else {
                    Button("开始测速") {
                        startTapped(.dmit)
                    }
                    .font(.headline)
                    .disabled(anyRunning)
                }
                Text("DMIT 只测 TCP 延迟（未提供下载测速文件）：iOS 没有 ping，"
                     + "用 TCP 连接测时近似，端口链 443→80→22（22 是常见开放"
                     + "端口，仅连接测时、不登录），每机房 6 次，前 3 轮全端口"
                     + "不通提前结束。延迟和失败率都是近似值，不是 ping 的"
                     + "延迟/丢包；测不通不等于机房不通（目标可能只回 ping）。"
                     + "测试 IP 来源 lg.dmit.sh 官方公开列表，核实日期 "
                     + "2026-12-24；测的是 LG 目标，近似机房网络。")
                    .font(.footnote)
                    .foregroundStyle(.secondary)

                if !dmitEngine.results.isEmpty {
                    Text("结果（TCP 连接近似，非 ping）")
                        .font(.subheadline.weight(.semibold))
                    ForEach(sortedDmitResults) { result in
                        VStack(alignment: .leading, spacing: 2) {
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(result.target.label)
                                    Text("\(result.target.ip) · \(result.target.note)")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                VStack(alignment: .trailing, spacing: 2) {
                                    Text(result.avgMs.map {
                                        "\(String(format: "%.0f", $0)) ms"
                                    } ?? "测不通")
                                        .font(.body.monospaced())
                                    Text("失败 \(String(format: "%.0f", result.failurePercent))%")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            if result.avgMs == nil {
                                Text(CFScanData.dmitUnreachableNote)
                                    .font(.caption)
                                    .foregroundStyle(.orange)
                            }
                        }
                    }
                }

                if !dmitEngine.report.isEmpty {
                    reportRows(report: dmitEngine.report,
                               savedToHistory: dmitSavedToHistory)
                }
            }
        } header: {
            groupHeader(title: "DMIT", subtitle: "回程优化线路 · 只测 TCP 延迟",
                        isExpanded: dmitExpanded) {
                dmitExpanded.toggle()
            }
        }
    }

    // MARK: RackNerd 分组

    @ViewBuilder
    private var rackNerdSection: some View {
        Section {
            if rackNerdExpanded {
                if rackNerdEngine.isRunning {
                    Text(rackNerdEngine.currentLabel)
                        .font(.footnote)
                    Button("取消", role: .destructive) {
                        rackNerdEngine.cancel()
                    }
                } else {
                    Button("开始测速") {
                        startTapped(.rackNerd)
                    }
                    .font(.headline)
                    .disabled(anyRunning)
                }
                Text("iOS 没有 ping，这里用 TCP 连接测时近似（443 不通试 80，"
                     + "每机房 6 次）：延迟和失败率都是近似值，不是 ping 的"
                     + "延迟/丢包。随后从各机房 Looking Glass 下载 10MB.test "
                     + "前 2MB 测下载速度（超时 15 秒）。测的是 Looking Glass "
                     + "服务器，近似机房网络，不是 VPS 实例的实际延迟/带宽。")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                Text("RackNerd 为普通 BGP 线路、非大陆优化，国内延迟 "
                     + "160-190ms 量级仅供参考。测试 IP 为 RackNerd 官方 "
                     + "Looking Glass 主机名（lg-*.racknerd.com）DNS 解析"
                     + "结果，核实日期 2026-12-29；洛杉矶 DC-02 的 LG 页"
                     + "核实日不可达、IP 为第三方一致记载，其结果不代表"
                     + "官方机房延迟，下载可能失败。")
                    .font(.footnote)
                    .foregroundStyle(.secondary)

                if !rackNerdEngine.results.isEmpty {
                    Text("结果（TCP 连接近似，非 ping）")
                        .font(.subheadline.weight(.semibold))
                    ForEach(sortedRackNerdResults) { result in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(result.target.label)
                                Text("\(result.target.ip) · \(result.target.note)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            VStack(alignment: .trailing, spacing: 2) {
                                Text(result.avgMs.map {
                                    "\(String(format: "%.0f", $0)) ms"
                                } ?? "测不通")
                                    .font(.body.monospaced())
                                Text("失败 \(String(format: "%.0f", result.failurePercent))%")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                Text(result.downloadMbps.map {
                                    "下载 \(String(format: "%.1f", $0)) Mbps"
                                } ?? "下载 -")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }

                if !rackNerdEngine.report.isEmpty {
                    reportRows(report: rackNerdEngine.report,
                               savedToHistory: rackNerdSavedToHistory)
                }
            }
        } header: {
            groupHeader(title: "RackNerd",
                        subtitle: "普通 BGP 线路 · TCP 延迟 + LG 下载",
                        isExpanded: rackNerdExpanded) {
                rackNerdExpanded.toggle()
            }
        }
    }


    // MARK: 通用分组（BandwagonHost / Vultr / Hetzner）

    @ViewBuilder
    private func providerSection(title: String, subtitle: String,
                                 note: String, engine: ProviderEngine,
                                 isExpanded: Binding<Bool>,
                                 savedToHistory: Bool,
                                 start pending: PendingStart) -> some View {
        Section {
            if isExpanded.wrappedValue {
                if engine.isRunning {
                    Text(engine.currentLabel).font(.footnote)
                    Button("取消", role: .destructive) { engine.cancel() }
                } else {
                    Button("开始测速") { startTapped(pending) }
                        .font(.headline)
                        .disabled(anyRunning)
                }
                Text(note)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                if !engine.results.isEmpty {
                    Text("结果（TCP 连接近似，非 ping）")
                        .font(.subheadline.weight(.semibold))
                    ForEach(sortedProviderResults(engine.results)) { result in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(result.target.label)
                                Text("\(result.target.ip) · \(result.target.note)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            VStack(alignment: .trailing, spacing: 2) {
                                Text(result.avgMs.map {
                                    "\(String(format: "%.0f", $0)) ms"
                                } ?? "测不通")
                                    .font(.body.monospaced())
                                Text("失败 \(String(format: "%.0f", result.failurePercent))%")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                if engine.hasDownload {
                                    Text(result.downloadMbps.map {
                                        "下载 \(String(format: "%.1f", $0)) Mbps"
                                    } ?? "下载 -")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                        }
                    }
                }
                if !engine.report.isEmpty {
                    reportRows(report: engine.report,
                               savedToHistory: savedToHistory)
                }
            }
        } header: {
            groupHeader(title: title, subtitle: subtitle,
                        isExpanded: isExpanded.wrappedValue) {
                isExpanded.wrappedValue.toggle()
            }
        }
    }

    private func sortedProviderResults(
        _ results: [CFScanData.ProviderResult]
    ) -> [CFScanData.ProviderResult] {
        results.sorted { lhs, rhs in
            switch (lhs.avgMs, rhs.avgMs) {
            case (.some, .none): return true
            case (.none, .some): return false
            default:
                if lhs.failurePercent != rhs.failurePercent {
                    return lhs.failurePercent < rhs.failurePercent
                }
                return (lhs.avgMs ?? 0) < (rhs.avgMs ?? 0)
            }
        }
    }

    // MARK: 共用小件

    /// 胶囊卡片分组头：点击折叠/展开，无动画、轻量。
    private func groupHeader(title: String, subtitle: String,
                             isExpanded: Bool,
                             toggle: @escaping () -> Void) -> some View {
        Button(action: toggle) {
            HStack(spacing: 8) {
                VStack(alignment: .leading, spacing: 1) {
                    Text(title)
                        .font(.headline)
                        .foregroundStyle(.primary)
                    Text(subtitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Image(systemName: isExpanded ? "chevron.up" : "chevron.down")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(.secondary)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 8)
            .frame(maxWidth: .infinity)
            .background(Capsule().fill(Color.secondary.opacity(0.15)))
            .contentShape(Capsule())
        }
        .buttonStyle(.plain)
        .textCase(nil)
    }

    @ViewBuilder
    private func reportRows(report: String, savedToHistory: Bool) -> some View {
        ShareLink(item: report) {
            Label("分享报告", systemImage: "square.and.arrow.up")
        }
        Button {
            UIPasteboard.general.string = report
        } label: {
            Label("复制报告全文", systemImage: "doc.on.doc")
        }
        if savedToHistory {
            Label("已存入历史", systemImage: "checkmark.circle")
                .foregroundStyle(.secondary)
        }
    }

    /// 排序：失败率低优先，其次延迟低；测不通垫底。
    private var sortedDmitResults: [CFScanData.DmitResult] {
        dmitEngine.results.sorted { lhs, rhs in
            switch (lhs.avgMs, rhs.avgMs) {
            case (.some, .none): return true
            case (.none, .some): return false
            default:
                if lhs.failurePercent != rhs.failurePercent {
                    return lhs.failurePercent < rhs.failurePercent
                }
                return (lhs.avgMs ?? 0) < (rhs.avgMs ?? 0)
            }
        }
    }

    private var sortedRackNerdResults: [CFScanData.RackNerdResult] {
        rackNerdEngine.results.sorted { lhs, rhs in
            switch (lhs.avgMs, rhs.avgMs) {
            case (.some, .none): return true
            case (.none, .some): return false
            default:
                if lhs.failurePercent != rhs.failurePercent {
                    return lhs.failurePercent < rhs.failurePercent
                }
                return (lhs.avgMs ?? 0) < (rhs.avgMs ?? 0)
            }
        }
    }

    private func startTapped(_ group: PendingStart) {
        if ProxyCheck.systemProxyEnabled() {
            pendingStart = group
            showProxyAlert = true
        } else {
            start(group)
        }
    }

    private func start(_ group: PendingStart) {
        switch group {
        case .dmit:
            dmitSavedToHistory = false
            dmitEngine.start(isp: isp)
        case .rackNerd:
            rackNerdSavedToHistory = false
            rackNerdEngine.start(isp: isp)
        case .bandwagon:
            bandwagonSavedToHistory = false
            bandwagonEngine.start(isp: isp)
        case .vultr:
            vultrSavedToHistory = false
            vultrEngine.start(isp: isp)
        case .hetzner:
            hetznerSavedToHistory = false
            hetznerEngine.start(isp: isp)
        }
    }
}
