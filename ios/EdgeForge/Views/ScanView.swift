import SwiftUI
import UIKit

/// CF 多地区优选：填隧道域名一键测，结果按地区分组、一行一个 IP:端口。
struct ScanView: View {
    @EnvironmentObject private var historyStore: HistoryStore
    @StateObject private var engine = ScanEngine()

    @AppStorage("scan.domain") private var domain = ""
    @AppStorage("scan.isp") private var isp = "电信"
    @State private var selectedPorts: Set<Int> = Set(CFScanData.httpsPorts)
    @State private var selectedRegions: Set<String> = Set(CFScanData.regions.map(\.key))
    @State private var keep = 3
    @State private var speedTestEnabled = true

    @State private var showProxyAlert = false
    @State private var validationMessage: String?
    @State private var copiedText: String?
    @State private var savedToHistory = false

    private let ispOptions = ["电信", "联通", "移动", "其它"]

    var body: some View {
        NavigationStack {
            List {
                Section("测速参数") {
                    TextField("隧道域名，如 tunnel.example.com", text: $domain)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    Picker("运营商标签", selection: $isp) {
                        ForEach(ispOptions, id: \.self) { Text($0) }
                    }
                    Stepper("每地区保留 \(keep) 行", value: $keep, in: 1...10)
                    Toggle("下载测速（每组合约 2 MB）", isOn: $speedTestEnabled)
                }

                Section("端口（CF 官方 HTTPS 端口）") {
                    ForEach(CFScanData.httpsPorts, id: \.self) { port in
                        Toggle(String(port), isOn: binding(for: port, in: $selectedPorts))
                    }
                }

                Section("地区") {
                    ForEach(CFScanData.regions) { region in
                        Toggle(region.name, isOn: binding(for: region.key, in: $selectedRegions))
                    }
                }

                Section {
                    if engine.isRunning {
                        VStack(alignment: .leading, spacing: 8) {
                            Text(engine.phaseText)
                                .font(.footnote)
                            if engine.progressTotal > 0 {
                                ProgressView(value: Double(engine.progressDone),
                                             total: Double(engine.progressTotal))
                                Text("\(engine.progressDone) / \(engine.progressTotal)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        Button("取消测速", role: .destructive) {
                            engine.cancel()
                        }
                    } else {
                        Button("开始测速") {
                            startTapped()
                        }
                        .font(.headline)
                    }
                    Text("测速前请关掉代理/VPN，否则测的是代理线路、结果不准；"
                         + "晚高峰测最准，换网络要重测。抽样约 240 个 IP×端口组合"
                         + "（多端口时自动下调 IP 数防发热）；落点探测按延迟分层"
                         + "抽样约 120 个组合（低/中/高延迟层约 3:2:1），比只测"
                         + "最低延迟更容易覆盖稀有地区落点，trace 阶段连接数"
                         + "约翻倍但每连接轻量、可随时取消。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    if let validationMessage {
                        Text(validationMessage)
                            .font(.footnote)
                            .foregroundStyle(.red)
                    }
                    if let errorMessage = engine.errorMessage {
                        Text(errorMessage)
                            .font(.footnote)
                            .foregroundStyle(.red)
                    }
                }

                if !engine.results.isEmpty, let config = engine.finishedConfig {
                    resultSections(config: config)
                }

                if !engine.report.isEmpty {
                    Section("报告") {
                        ShareLink(item: engine.report) {
                            Label("分享报告", systemImage: "square.and.arrow.up")
                        }
                        Button {
                            UIPasteboard.general.string = engine.report
                            copiedText = "报告已复制"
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
            .navigationTitle("CF 多地区优选")
            .alert("检测到系统代理", isPresented: $showProxyAlert) {
                Button("先去关代理", role: .cancel) {}
                Button("仍然开始") { startScan() }
            } message: {
                Text("系统代理开着时测的是代理线路，结果不准。"
                     + "建议关掉代理/VPN 后再测（VPN 隧道不一定能被检测到，没弹此提示不等于没开）。")
            }
            .onChange(of: engine.report) { _, newReport in
                // 报告生成即自动存历史，避免切走丢失
                guard !newReport.isEmpty, !savedToHistory else { return }
                if historyStore.save(report: newReport) != nil {
                    savedToHistory = true
                }
            }
        }
    }

    @ViewBuilder
    private func resultSections(config: ScanEngine.Config) -> some View {
        Section {
            Button {
                let lines = displayedRows(config: config).map(\.address)
                UIPasteboard.general.string = lines.joined(separator: "\n")
                copiedText = "已复制 \(lines.count) 行 IP:端口"
            } label: {
                Label("复制全部结果（每地区前 \(config.keep) 行）",
                      systemImage: "doc.on.doc")
            }
            if let copiedText {
                Text(copiedText)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            ForEach(engine.notes, id: \.self) { note in
                Text(note)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        } header: {
            Text("结果（点行复制 IP:端口）")
        }

        ForEach(CFScanData.regions.filter { config.regionKeys.contains($0.key) }) { region in
            let rows = CFScanData.ranked(engine.results.filter { $0.regionKey == region.key },
                                     keep: config.keep)
            Section(region.name) {
                if rows.isEmpty {
                    Text("无落点：本次抽样没有 IP 落到\(region.name)"
                         + "（任播落点由运营商路由决定，可换时段再测）")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(rows) { row in
                        resultRow(row)
                    }
                }
            }
        }

        let otherRows = CFScanData.ranked(engine.results.filter { $0.regionKey == "other" },
                                      keep: config.keep)
        if !otherRows.isEmpty {
            Section("其它落点") {
                ForEach(otherRows) { row in
                    resultRow(row)
                }
            }
        }
    }

    private func resultRow(_ row: CFScanData.ResultRow) -> some View {
        Button {
            UIPasteboard.general.string = row.address
            copiedText = "已复制 \(row.address)"
        } label: {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(row.address)
                        .font(.body.monospaced())
                        .foregroundStyle(.primary)
                    Text("\(row.colo) · \(CFScanData.regionName(forKey: row.regionKey))")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                VStack(alignment: .trailing, spacing: 2) {
                    Text("\(String(format: "%.0f", row.latencyMs)) ms")
                        .font(.body.monospaced())
                        .foregroundStyle(.primary)
                    Text(row.speedMbps.map { "\(String(format: "%.1f", $0)) Mbps" } ?? "- Mbps")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    private func displayedRows(config: ScanEngine.Config) -> [CFScanData.ResultRow] {
        var rows: [CFScanData.ResultRow] = []
        for region in CFScanData.regions where config.regionKeys.contains(region.key) {
            rows += CFScanData.ranked(engine.results.filter { $0.regionKey == region.key },
                                  keep: config.keep)
        }
        rows += CFScanData.ranked(engine.results.filter { $0.regionKey == "other" },
                              keep: config.keep)
        return rows
    }

    private func binding<T: Hashable>(for value: T, in set: Binding<Set<T>>) -> Binding<Bool> {
        Binding(
            get: { set.wrappedValue.contains(value) },
            set: { isOn in
                if isOn {
                    set.wrappedValue.insert(value)
                } else {
                    set.wrappedValue.remove(value)
                }
            }
        )
    }

    private func startTapped() {
        validationMessage = validateInput()
        guard validationMessage == nil else { return }
        if ProxyCheck.systemProxyEnabled() {
            showProxyAlert = true
        } else {
            startScan()
        }
    }

    private func validateInput() -> String? {
        let trimmed = domain.trimmingCharacters(in: .whitespaces)
        if trimmed.isEmpty {
            return "隧道域名必填，如 tunnel.example.com"
        }
        if trimmed.contains("://") || trimmed.contains("/") || trimmed.contains(":")
            || trimmed.contains(where: { $0.isWhitespace }) {
            return "域名只填主机名，不要带 https://、路径、端口或空格"
        }
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: ".-"))
        if !trimmed.unicodeScalars.allSatisfy({ allowed.contains($0) })
            || !trimmed.contains(".")
            || trimmed.hasPrefix(".") || trimmed.hasPrefix("-")
            || trimmed.hasSuffix(".") || trimmed.hasSuffix("-") {
            return "域名格式不对，应形如 tunnel.example.com"
        }
        if selectedPorts.isEmpty {
            return "至少选一个端口"
        }
        if selectedRegions.isEmpty {
            return "至少选一个地区"
        }
        return nil
    }

    private func startScan() {
        savedToHistory = false
        copiedText = nil
        engine.start(config: ScanEngine.Config(
            domain: domain.trimmingCharacters(in: .whitespaces).lowercased(),
            isp: isp,
            ports: CFScanData.normalizePorts(Array(selectedPorts)),
            regionKeys: CFScanData.regions.map(\.key).filter { selectedRegions.contains($0) },
            keep: keep,
            speedTestEnabled: speedTestEnabled
        ))
    }
}
