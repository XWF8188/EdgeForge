import SwiftUI
import UIKit

/// CF 多地区优选：填隧道域名一键测，结果按地区分组、一行一个 IP:端口。
struct ScanView: View {
    @EnvironmentObject private var historyStore: HistoryStore
    @StateObject private var engine = ScanEngine()

    @AppStorage("scan.domain") private var domain = ""
    @AppStorage("scan.isp") private var isp = "电信"
    @AppStorage("scan.ipv6") private var ipv6Enabled = false
    @State private var selectedPorts: Set<Int> = Set(CFScanData.httpsPorts)
    @State private var selectedRegions: Set<String> = Set(CFScanData.regions.map(\.key))
    @State private var keep = 3
    @State private var speedTestEnabled = true

    @State private var showProxyAlert = false
    @State private var validationMessage: String?
    @State private var copiedText: String?
    @State private var savedToHistory = false
    /// 结果折叠组展开状态覆盖（默认有落点展开、无落点折叠）
    @State private var regionExpandedOverride: [String: Bool] = [:]

    private let ispOptions = ["电信", "联通", "移动"]
    /// 胶囊已选色：与站点/App 图标同橙（#f26d00）
    private static let chipOrange = Color(red: 242 / 255, green: 109 / 255,
                                          blue: 0)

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
                    Toggle("IPv6 优选（默认关）", isOn: $ipv6Enabled)
                    if ipv6Enabled {
                        Text("在 IPv4 之外加扫 CF 官方 IPv6 段，端口与 IPv4 "
                             + "同套（443/2053/2083/2087/2096/8443 中所选）；"
                             + "抽样封顶、总耗时更长。IPv6 落点同样由运营商"
                             + "路由决定，不承诺地区命中；结果写 [地址]:端口，"
                             + "需节点/客户端支持 IPv6。新功能尚未真机验证。")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }

                Section {

                    // 胶囊多选网格：六端口一行排开，不占长列表
                    LazyVGrid(columns: [GridItem(.adaptive(minimum: 64),
                                                 spacing: 8)],
                              spacing: 8) {
                        ForEach(CFScanData.httpsPorts, id: \.self) { port in
                            chip(String(port),
                                 selected: selectedPorts.contains(port)) {
                                toggle(port, in: $selectedPorts)
                            }
                        }
                    }
                    .padding(.vertical, 2)
                } header: {
                    HStack {
                        Text("端口（已选 \(selectedPorts.count)/\(CFScanData.httpsPorts.count)，CF 官方 HTTPS 端口，IPv6 同套）")
                        Spacer()
                        Button(selectedPorts.count == CFScanData.httpsPorts.count
                               ? "清空" : "全选") {
                            selectedPorts =
                                selectedPorts.count == CFScanData.httpsPorts.count
                                ? [] : Set(CFScanData.httpsPorts)
                        }
                        .font(.footnote)
                    }
                }

                Section {
                    // 十二地区胶囊多选网格（约三行），不再逐行长列表下滑
                    LazyVGrid(columns: [GridItem(.adaptive(minimum: 72),
                                                 spacing: 8)],
                              spacing: 8) {
                        ForEach(CFScanData.regions) { region in
                            chip(region.name,
                                 selected: selectedRegions.contains(region.key)) {
                                toggle(region.key, in: $selectedRegions)
                            }
                        }
                    }
                    .padding(.vertical, 2)
                } header: {
                    HStack {
                        Text("地区（已选 \(selectedRegions.count)/\(CFScanData.regions.count)）")
                        Spacer()
                        Button(selectedRegions.count == CFScanData.regions.count
                               ? "清空" : "全选") {
                            selectedRegions =
                                selectedRegions.count == CFScanData.regions.count
                                ? [] : Set(CFScanData.regions.map(\.key))
                        }
                        .font(.footnote)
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
            .onAppear {
                // 旧版存的「其它」已去掉，回退电信，避免 Picker 空选。
                if !ispOptions.contains(isp) { isp = "电信" }
            }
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
                if historyStore.save(report: newReport, category: .cfScan) != nil {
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
                copiedText = "已复制 \(lines.count) 行地址:端口"
                    + (config.ipv6Enabled ? "（IPv6 为 [地址]:端口）" : "")
            } label: {
                Label("复制全部结果（每地区前 \(config.keep) 行"
                  + (config.ipv6Enabled ? "，IPv6 为 [地址]:端口" : "") + "）",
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
            Text("结果（点行复制"
                 + (config.ipv6Enabled ? "地址:端口，IPv6 为 [地址]:端口"
                                       : "IP:端口") + "）")
        }

        // 结果按地区折叠组：有落点地区默认展开、无落点默认折叠，
        // 十二地区一屏扫完标题，点标题展开/收起
        Section {
            ForEach(resultGroups(config: config), id: \.key) { group in
                DisclosureGroup(isExpanded: expandedBinding(for: group)) {
                    if group.rows.isEmpty {
                        Text("无落点：本次抽样没有 IP 落到\(group.name)"
                             + "（任播落点由运营商路由决定，可换时段再测）")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(group.rows) { row in
                            resultRow(row)
                        }
                    }
                } label: {
                    HStack {
                        Text(group.name)
                            .font(.headline)
                        Spacer()
                        Text(group.rows.isEmpty
                             ? "无落点" : "\(group.count) 个组合")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
            }
        } header: {
            Text("按地区查看（点地区展开/折叠）")
        }
    }

    /// 结果折叠组：勾选地区（固定顺序）+ 有落点时的其它落点；
    /// rows 为每地区前 keep 行，count 为落点组合总数。
    private func resultGroups(config: ScanEngine.Config)
        -> [(key: String, name: String, count: Int,
             rows: [CFScanData.ResultRow])] {
        var groups = CFScanData.regions
            .filter { config.regionKeys.contains($0.key) }
            .map { region -> (key: String, name: String, count: Int,
                              rows: [CFScanData.ResultRow]) in
                let all = engine.results.filter { $0.regionKey == region.key }
                return (key: region.key, name: region.name, count: all.count,
                        rows: CFScanData.ranked(all, keep: config.keep))
            }
        let other = engine.results.filter { $0.regionKey == "other" }
        if !other.isEmpty {
            groups.append((key: "other", name: "其它落点",
                           count: other.count,
                           rows: CFScanData.ranked(other, keep: config.keep)))
        }
        return groups
    }

    /// 折叠状态：默认有落点展开、无落点折叠，用户点过后以用户选择为准。
    private func expandedBinding(
        for group: (key: String, name: String, count: Int,
                    rows: [CFScanData.ResultRow])
    ) -> Binding<Bool> {
        Binding(
            get: { regionExpandedOverride[group.key] ?? (group.count > 0) },
            set: { regionExpandedOverride[group.key] = $0 }
        )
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
                    Text("\(row.colo) · \(CFScanData.regionName(forKey: row.regionKey))"
                         + (row.isIPv6 ? " · IPv6" : ""))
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

    /// 胶囊多选按钮：选中实心、未选中描边，点按切换。
    private func chip(_ title: String, selected: Bool,
                      action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.subheadline)
                .lineLimit(1)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 7)
                .background(selected ? Self.chipOrange
                                     : Color.secondary.opacity(0.12),
                            in: Capsule())
                .foregroundStyle(selected ? Color.white : Color.primary)
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    private func toggle<T: Hashable>(_ value: T, in set: Binding<Set<T>>) {
        if set.wrappedValue.contains(value) {
            set.wrappedValue.remove(value)
        } else {
            set.wrappedValue.insert(value)
        }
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
            return "未选端口：请至少选一个端口后再开始扫描（不会用默认端口代替）"
        }
        if selectedRegions.isEmpty {
            return "至少选一个地区"
        }
        return nil
    }

    private func startScan() {
        // 端口清空后不静默用旧值/默认：无端口直接报错不扫。
        guard !selectedPorts.isEmpty else {
            validationMessage = "未选端口：请至少选一个端口后再开始扫描（不会用默认端口代替）"
            return
        }
        savedToHistory = false
        copiedText = nil
        regionExpandedOverride = [:]
        engine.start(config: ScanEngine.Config(
            domain: domain.trimmingCharacters(in: .whitespaces).lowercased(),
            isp: isp,
            ports: CFScanData.normalizePorts(Array(selectedPorts)),
            regionKeys: CFScanData.regions.map(\.key).filter { selectedRegions.contains($0) },
            keep: keep,
            speedTestEnabled: speedTestEnabled,
            ipv6Enabled: ipv6Enabled
        ))
    }
}
