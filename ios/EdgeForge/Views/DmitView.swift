import SwiftUI
import UIKit

/// DMIT 机房测速：iOS 无 ICMP ping，用 TCP 连接测时近似
/// （443 不通试 80，每目标 6 次，脚本 tcp_probe 口径），界面明说近似。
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
            currentLabel = "测 \(target.label) \(target.ip) …"
            let result = await Self.probe(target: target, tries: 6)
            collected.append(result)
            results = collected
        }
        report = CFScanData.buildDmitReport(results: collected, isp: isp, now: Date())
    }

    /// TCP 探测：每轮先试 443，不通试 80（脚本 tcp_probe）。
    private static func probe(target: CFScanData.DmitTarget, tries: Int) async -> CFScanData.DmitResult {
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
        guard !times.isEmpty else {
            return CFScanData.DmitResult(target: target, avgMs: nil, failurePercent: 100)
        }
        let average = times.reduce(0, +) / Double(times.count)
        let failure = Double(tries - times.count) * 100.0 / Double(tries)
        return CFScanData.DmitResult(target: target, avgMs: average, failurePercent: failure)
    }
}

struct DmitView: View {
    @EnvironmentObject private var historyStore: HistoryStore
    @StateObject private var engine = DmitEngine()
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
                         + "每机房 6 次）：延迟和失败率都是近似值，不是 ping 的延迟/丢包。"
                         + "测速前关代理，晚高峰测最准。测试 IP 来源 lg.dmit.sh，"
                         + "核实日期 2026-12-24，可能随商家调整变化。")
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
            .navigationTitle("DMIT 机房测速")
            .alert("检测到系统代理", isPresented: $showProxyAlert) {
                Button("先去关代理", role: .cancel) {}
                Button("仍然开始") { start() }
            } message: {
                Text("系统代理开着时测的是代理线路，结果不准。建议关掉代理/VPN 后再测。")
            }
            .onChange(of: engine.report) { _, newReport in
                guard !newReport.isEmpty, !savedToHistory else { return }
                if historyStore.save(report: newReport, prefix: "dmit-report") != nil {
                    savedToHistory = true
                }
            }
        }
    }

    /// 排序：失败率低优先，其次延迟低（脚本 run_dmit 排序口径）；测不通垫底。
    private var sortedResults: [CFScanData.DmitResult] {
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
