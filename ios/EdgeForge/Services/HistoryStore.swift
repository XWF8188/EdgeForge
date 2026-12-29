import Foundation

/// 历史日志：存 App 沙盒 Documents/reports/ 下的 .md 文件，
/// 三分类（优选 IP / 机房测速 / 中转部署，见 LogCategory）。
/// 新记录按类选文件名前缀；旧记录无类型字段，reload 时按
/// 前缀/标题推断归类，不移动、不改名旧文件。
@MainActor
final class HistoryStore: ObservableObject {
    struct ReportFile: Identifiable, Equatable {
        let url: URL
        let modifiedAt: Date
        let category: LogCategory
        var id: String { url.path }
        var name: String { url.lastPathComponent }
    }

    func files(in category: LogCategory) -> [ReportFile] {
        files.filter { $0.category == category }
    }

    @Published private(set) var files: [ReportFile] = []

    private var directory: URL {
        let documents = FileManager.default.urls(for: .documentDirectory,
                                                 in: .userDomainMask)[0]
        return documents.appendingPathComponent("reports", isDirectory: true)
    }

    init() {
        reload()
    }

    func reload() {
        let manager = FileManager.default
        guard let urls = try? manager.contentsOfDirectory(
            at: directory, includingPropertiesForKeys: [.contentModificationDateKey]) else {
            files = []
            return
        }
        files = urls
            .filter { $0.pathExtension == "md" }
            .map { url in
                let date = (try? url.resourceValues(
                    forKeys: [.contentModificationDateKey]).contentModificationDate) ?? .distantPast
                return ReportFile(url: url, modifiedAt: date,
                                  category: Self.category(of: url))
            }
            .sorted { $0.modifiedAt > $1.modifiedAt }
    }

    /// 旧记录归类：先看文件名前缀，认不出才读开头标题推断。
    private static func category(of url: URL) -> LogCategory {
        if let byName = LogCategory.infer(fileName: url.lastPathComponent) {
            return byName
        }
        let head = (try? String(contentsOf: url, encoding: .utf8))
            .map { String($0.prefix(1024)) } ?? ""
        return LogCategory.infer(fileName: url.lastPathComponent, head: head)
    }

    /// 保存一份日志到指定分类，返回文件 URL；失败返回 nil。
    /// prefix 可细分（如机房测速的 dmit-report/racknerd-report），
    /// 缺省用分类默认前缀。
    @discardableResult
    func save(report: String, category: LogCategory,
              prefix: String? = nil, now: Date = Date()) -> URL? {
        let filePrefix = prefix ?? category.defaultFilePrefix
        let manager = FileManager.default
        do {
            try manager.createDirectory(at: directory, withIntermediateDirectories: true)
            let formatter = DateFormatter()
            formatter.locale = Locale(identifier: "en_US_POSIX")
            formatter.dateFormat = "yyyyMMdd-HHmmss"
            var url = directory.appendingPathComponent(
                "\(filePrefix)-\(formatter.string(from: now)).md")
            // 同一秒内保存两份时加后缀，避免覆盖
            var suffix = 2
            while manager.fileExists(atPath: url.path) {
                url = directory.appendingPathComponent(
                    "\(filePrefix)-\(formatter.string(from: now))-\(suffix).md")
                suffix += 1
            }
            try report.write(to: url, atomically: true, encoding: .utf8)
            reload()
            return url
        } catch {
            return nil
        }
    }

    func delete(_ file: ReportFile) {
        try? FileManager.default.removeItem(at: file.url)
        reload()
    }

    func content(of file: ReportFile) -> String {
        (try? String(contentsOf: file.url, encoding: .utf8)) ?? "（读取失败）"
    }
}
