import SwiftUI
import UIKit

/// 历史日志：按三分类分组（优选 IP / 机房测速 / 中转部署），
/// 每类可折叠/展开，默认展开（常开），展开状态 AppStorage
/// 持久化，下次进来保持。顶部放外观设置，版本号在最底部置中
/// （桌面名不带版本号，版本在这里可见）。
/// 删除日志先弹确认框写清文件名，取消不删。
struct HistoryView: View {
    @EnvironmentObject private var historyStore: HistoryStore
    @AppStorage(AppConfig.appearanceStorageKey)
    private var appearanceRaw = AppearanceMode.system.rawValue
    @AppStorage(LogCategory.cfScan.expandedStorageKey)
    private var cfExpanded = true
    @AppStorage(LogCategory.datacenter.expandedStorageKey)
    private var datacenterExpanded = true
    @AppStorage(LogCategory.relay.expandedStorageKey)
    private var relayExpanded = true
    @State private var filePendingDelete: HistoryStore.ReportFile?

    private func expandedBinding(for category: LogCategory) -> Binding<Bool> {
        switch category {
        case .cfScan: return $cfExpanded
        case .datacenter: return $datacenterExpanded
        case .relay: return $relayExpanded
        }
    }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("外观")
                        Picker("外观", selection: $appearanceRaw) {
                            ForEach(AppearanceMode.allCases) { mode in
                                Text(mode.label).tag(mode.rawValue)
                            }
                        }
                        .pickerStyle(.segmented)
                    }
                }
                if historyStore.files.isEmpty {
                    Text("还没有日志。去「CF 优选」或「机房测速」测一次，"
                         + "或在「中转部署」执行一次，日志会自动存到这里。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                BackupSectionView()
                ForEach(LogCategory.allCases, id: \.self) { category in
                    categorySection(category)
                }
                Section {
                    Text("\(AppConfig.displayName) \(AppConfig.version)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .center)
                        .listRowBackground(Color.clear)
                }
            }
            .navigationTitle("历史日志")
            .alert("删除这份日志？", isPresented: Binding(
                get: { filePendingDelete != nil },
                set: { if !$0 { filePendingDelete = nil } }
            )) {
                Button("取消", role: .cancel) { filePendingDelete = nil }
                Button("删除", role: .destructive) {
                    if let file = filePendingDelete {
                        historyStore.delete(file)
                    }
                    filePendingDelete = nil
                }
            } message: {
                if let file = filePendingDelete {
                    Text("将删除「\(file.category.displayName)」类的日志 "
                         + "\(file.name)，此操作不可恢复。取消则不删除。")
                }
            }
            .onAppear { historyStore.reload() }
        }
    }

    @ViewBuilder
    private func categorySection(_ category: LogCategory) -> some View {
        let files = historyStore.files(in: category)
        Section {
            DisclosureGroup(isExpanded: expandedBinding(for: category)) {
                if files.isEmpty {
                    Text("暂无\(category.displayName)日志")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                ForEach(files) { file in
                    NavigationLink {
                        ReportDetailView(file: file)
                    } label: {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(file.name)
                                .font(.body.monospaced())
                            Text(file.modifiedAt.formatted(
                                date: .abbreviated, time: .shortened))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .swipeActions {
                        ShareLink(item: file.url) {
                            Label("分享", systemImage: "square.and.arrow.up")
                        }
                        Button(role: .destructive) {
                            filePendingDelete = file
                        } label: {
                            Label("删除", systemImage: "trash")
                        }
                    }
                }
            } label: {
                HStack {
                    Text(category.displayName)
                        .font(.headline)
                    Spacer()
                    Text("\(files.count) 份")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
    }
}

private struct ReportDetailView: View {
    @EnvironmentObject private var historyStore: HistoryStore
    let file: HistoryStore.ReportFile

    var body: some View {
        // 只读可选文本视图：长按选段复制（v0.1.7，textSelection 真机无效已弃用）。
        SelectableTextView(
            plainText: historyStore.content(of: file),
            font: .monospacedScaled(.footnote),
            textColor: .label,
            isScrollEnabled: true,
            contentInset: UIEdgeInsets(top: 12, left: 16, bottom: 12, right: 16))
        .navigationTitle(file.name)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ShareLink(item: file.url) {
                Image(systemName: "square.and.arrow.up")
            }
        }
    }
}
