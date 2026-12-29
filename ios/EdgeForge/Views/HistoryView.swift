import SwiftUI

/// 历史报告：列表、查看、分享、删除。
struct HistoryView: View {
    @EnvironmentObject private var historyStore: HistoryStore

    var body: some View {
        NavigationStack {
            List {
                if historyStore.files.isEmpty {
                    Text("还没有报告。去「CF 优选」或「RackNerd」测一次，报告会自动存到这里。")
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
            .safeAreaInset(edge: .bottom) {
                Text("\(AppConfig.displayName) \(AppConfig.version) · edgeIP-forge iOS App")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 6)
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
