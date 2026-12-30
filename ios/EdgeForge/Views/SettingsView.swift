import SwiftUI
import UIKit

/// 设置页（v0.1.10 由历史日志页改名）：顺序固定为
/// 外观（常展）/ 备份与恢复（折叠）/ 清理缓存（折叠）/
/// 历史日志（折叠，内含优选 IP / 机房测速 / 中转部署三类，
/// 各类再可折叠）。各组展开状态 AppStorage 持久化，默认展开。
/// 版本号在最底部置中（桌面名不带版本号，版本在这里可见）。
/// 删除日志、清理缓存先弹确认框写清对象与后果，取消不执行。
struct SettingsView: View {
    @EnvironmentObject private var historyStore: HistoryStore
    @AppStorage(AppConfig.appearanceStorageKey)
    private var appearanceRaw = AppearanceMode.system.rawValue
    @AppStorage(AppConfig.backupExpandedStorageKey)
    private var backupExpanded = true
    @AppStorage(AppConfig.cacheExpandedStorageKey)
    private var cacheExpanded = true
    @AppStorage(AppConfig.historyExpandedStorageKey)
    private var historyExpanded = true
    @AppStorage(LogCategory.cfScan.expandedStorageKey)
    private var cfExpanded = true
    @AppStorage(LogCategory.datacenter.expandedStorageKey)
    private var datacenterExpanded = true
    @AppStorage(LogCategory.relay.expandedStorageKey)
    private var relayExpanded = true
    @State private var filePendingDelete: HistoryStore.ReportFile?
    @State private var cacheBytes: Int64?
    @State private var showClearCacheConfirm = false
    @State private var cacheResultMessage: String?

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
                appearanceSection
                backupSection
                cacheSection
                historySection
                Section {
                    Text("\(AppConfig.displayName) \(AppConfig.version)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .center)
                        .listRowBackground(Color.clear)
                }
            }
            .navigationTitle("设置")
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
            .alert("清理 App 缓存？", isPresented: $showClearCacheConfirm) {
                Button("取消", role: .cancel) {}
                Button("清理", role: .destructive) { clearCache() }
            } message: {
                Text("将清理约 \(cacheSizeText) 的 App 缓存（缓存目录与"
                     + "临时文件与网络缓存）。不删除历史日志、服务器配置、SSH "
                     + "凭据与导出备份临时文件。取消则不清理。")
            }
            .onAppear {
                historyStore.reload()
                refreshCacheSize()
            }
        }
    }

    // MARK: - 外观（常展）

    private var appearanceSection: some View {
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
    }

    // MARK: - 备份与恢复（折叠）

    private var backupSection: some View {
        Section {
            DisclosureGroup(isExpanded: $backupExpanded) {
                BackupSectionView()
            } label: {
                Text("备份与恢复")
                    .font(.headline)
            }
        }
    }

    // MARK: - 清理缓存（折叠）

    private var cacheSizeText: String {
        guard let cacheBytes else { return "计算中…" }
        return CacheService.formatBytes(cacheBytes)
    }

    private var cacheSection: some View {
        Section {
            DisclosureGroup(isExpanded: $cacheExpanded) {
                HStack {
                    Text("缓存大小")
                    Spacer()
                    Text(cacheSizeText)
                        .foregroundStyle(.secondary)
                }
                Button(role: .destructive) {
                    refreshCacheSize()
                    showClearCacheConfirm = true
                } label: {
                    Label("清理缓存", systemImage: "trash")
                }
                .disabled(cacheBytes == 0)
                Text("只清 App 缓存目录、临时文件与网络缓存，不含历史日志、"
                     + "服务器配置、SSH 凭据与导出备份临时文件。")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                if let cacheResultMessage {
                    Text(cacheResultMessage)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            } label: {
                HStack {
                    Text("清理缓存")
                        .font(.headline)
                    Spacer()
                    Text(cacheSizeText)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .onChange(of: cacheExpanded) { _, expanded in
            if expanded { refreshCacheSize() }
        }
    }

    private func refreshCacheSize() {
        Task.detached(priority: .utility) {
            let bytes = CacheService.totalBytes()
            await MainActor.run { cacheBytes = bytes }
        }
    }

    private func clearCache() {
        Task.detached(priority: .utility) {
            let result = CacheService.clear()
            let remaining = CacheService.totalBytes()
            await MainActor.run {
                cacheBytes = remaining
                var message = (result.failedCount > 0
                    ? "清理部分失败，已清理 " : "已清理 ")
                    + CacheService.formatBytes(result.freedBytes) + " 缓存"
                if result.failedCount > 0 {
                    message += "，\(result.failedCount) 项删除失败"
                }
                cacheResultMessage = message + "。"
            }
        }
    }

    // MARK: - 历史日志（折叠，内含三类）

    private var historySection: some View {
        Section {
            DisclosureGroup(isExpanded: $historyExpanded) {
                if historyStore.files.isEmpty {
                    Text("还没有日志。去「CF 优选」或「机房测速」测一次，"
                         + "或在「中转部署」执行一次，日志会自动存到这里。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                ForEach(LogCategory.allCases, id: \.self) { category in
                    categoryGroup(category)
                }
            } label: {
                HStack {
                    Text("历史日志")
                        .font(.headline)
                    Spacer()
                    Text("\(historyStore.files.count) 份")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    @ViewBuilder
    private func categoryGroup(_ category: LogCategory) -> some View {
        let files = historyStore.files(in: category)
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
