import SwiftUI
import UIKit

/// RackNerd 机房测速：iOS 无 ICMP ping，用 TCP 连接测时近似
/// （443 不通试 80，每机房 6 次），再从各机房 Looking Glass 下载
/// 10MB.test 前 2MB 测下载速度。测的是 Looking Glass 服务器，
/// 近似机房网络，不是 VPS 实例；界面明说口径。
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

    /// 单机房探测：先 TCP 测时（每轮先试 443，不通试 80），再下载测速。
    /// nonisolated：下载逐字节计数不能占主线程，免得界面卡顿耗电。
    nonisolated private static func probe(
        target: CFScanData.RackNerdTarget, tries: Int
    ) async -> CFScanData.RackNerdResult {
        var times: [Double] = []
        for _ in 0..<tries {
            if Task.isCancelled { break }
            var latency = await ProbeService.tcpLatency(ip: target.ip, port: 443)
            if latency == nil {
                latency = await ProbeService.tcpLatency(ip: target.ip, port: 80)
            }
            if let latency {
                times.append(latency)
            }
        }
        let average: Double? = times.isEmpty
            ? nil : times.reduce(0, +) / Double(times.count)
        let failure = Double(tries - times.count) * 100.0 / Double(tries)
        let download: Double? = Task.isCancelled
            ? nil : await downloadMbps(target: target)
        return CFScanData.RackNerdResult(target: target, avgMs: average,
                                         failurePercent: failure,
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

struct RackNerdView: View {
    @EnvironmentObject private var historyStore: HistoryStore
    @StateObject private var engine = RackNerdEngine()
    @AppStorage("scan.isp") private var isp = "电信"
    @State private var showProxyAlert = false
    @State private var savedToHistory = false

    private let ispOptions = ["电信", "联通", "移动", "其它"]

    var body: some View {
        NavigationStack {
            List {
                Section {
                    Picker("运营商标签", selection: $isp) {
                        ForEach(ispOptions, id: \.self) { Text($0) }
                    }
                    if engine.isRunning {
                        Text(engine.currentLabel)
                            .font(.footnote)
                        Button("取消", role: .destructive) {
                            engine.cancel()
                        }
                    } else {
                        Button("开始测速") {
                            if ProxyCheck.systemProxyEnabled() {
                                showProxyAlert = true
                            } else {
                                start()
                            }
                        }
                        .font(.headline)
                    }
                    Text("iOS 没有 ping，这里用 TCP 连接测时近似（443 不通试 80，"
                         + "每机房 6 次）：延迟和失败率都是近似值，不是 ping 的"
                         + "延迟/丢包。随后从各机房 Looking Glass 下载 10MB.test "
                         + "前 2MB 测下载速度（超时 15 秒）。测的是 Looking Glass "
                         + "服务器，近似机房网络，不是 VPS 实例的实际延迟/带宽。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    Text("RackNerd 为普通 BGP 线路、非大陆优化，国内延迟 "
                         + "160-190ms 量级仅供参考。测速前关代理，晚高峰测最准。"
                         + "测试 IP 来源 RackNerd 官方 Looking Glass，核实日期 "
                         + "2026-12-29；洛杉矶 DC-02 的 LG 页核实日不可达，"
                         + "下载可能失败。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }

                if !engine.results.isEmpty {
                    Section("结果（TCP 连接近似，非 ping）") {
                        ForEach(sortedResults) { result in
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
                }

                if !engine.report.isEmpty {
                    Section("报告") {
                        ShareLink(item: engine.report) {
                            Label("分享报告", systemImage: "square.and.arrow.up")
                        }
                        Button {
                            UIPasteboard.general.string = engine.report
                        } label: {
                            Label("复制报告全文", systemImage: "doc.on.doc")
                        }
                        if savedToHistory {
                            Label("已存入历史", systemImage: "checkmark.circle")
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
            .navigationTitle("RackNerd 机房测速")
            .alert("检测到系统代理", isPresented: $showProxyAlert) {
                Button("先去关代理", role: .cancel) {}
                Button("仍然开始") { start() }
            } message: {
                Text("系统代理开着时测的是代理线路，结果不准。建议关掉代理/VPN 后再测。")
            }
            .onChange(of: engine.report) { _, newReport in
                guard !newReport.isEmpty, !savedToHistory else { return }
                if historyStore.save(report: newReport,
                                     prefix: "racknerd-report") != nil {
                    savedToHistory = true
                }
            }
        }
    }

    /// 排序：失败率低优先，其次延迟低；测不通垫底。
    private var sortedResults: [CFScanData.RackNerdResult] {
        engine.results.sorted { lhs, rhs in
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

    private func start() {
        savedToHistory = false
        engine.start(isp: isp)
    }
}
