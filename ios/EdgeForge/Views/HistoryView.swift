import SwiftUI

/// 历史报告：列表、查看、分享、删除。顶部放外观设置与版本行
/// （桌面名不带版本号，版本在这里可见）。
struct HistoryView: View {
    @EnvironmentObject private var historyStore: HistoryStore
    @AppStorage(AppConfig.appearanceStorageKey)
    private var appearanceRaw = AppearanceMode.system.rawValue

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
                    Text("\(AppConfig.displayName) \(AppConfig.version) · edgeIP-forge iOS App")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                if historyStore.files.isEmpty {
                    Text("还没有报告。去「CF 优选」或「机房测速」测一次，报告会自动存到这里。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                ForEach(historyStore.files) { file in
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
                            historyStore.delete(file)
                        } label: {
                            Label("删除", systemImage: "trash")
                        }
                    }
                }
            }
            .navigationTitle("历史报告")
            .onAppear { historyStore.reload() }
        }
    }
}

private struct ReportDetailView: View {
    @EnvironmentObject private var historyStore: HistoryStore
    let file: HistoryStore.ReportFile

    var body: some View {
        ScrollView {
            Text(historyStore.content(of: file))
                .font(.footnote.monospaced())
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding()
        }
        .navigationTitle(file.name)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ShareLink(item: file.url) {
                Image(systemName: "square.and.arrow.up")
            }
        }
    }
}
