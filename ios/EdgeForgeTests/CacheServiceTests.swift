import XCTest
@testable import EdgeForge

/// 清理缓存：只清给定缓存目录内容，目录外文件（历史/配置）不动；
/// 大小统计与格式化口径。
final class CacheServiceTests: XCTestCase {
    private var root: URL!
    private var cacheDir: URL!
    private var keepDir: URL!

    override func setUpWithError() throws {
        root = FileManager.default.temporaryDirectory
            .appendingPathComponent("cache-test-\(UUID().uuidString)")
        cacheDir = root.appendingPathComponent("caches", isDirectory: true)
        keepDir = root.appendingPathComponent("documents", isDirectory: true)
        try FileManager.default.createDirectory(
            at: cacheDir.appendingPathComponent("sub", isDirectory: true),
            withIntermediateDirectories: true)
        try FileManager.default.createDirectory(
            at: keepDir, withIntermediateDirectories: true)
        try Data(repeating: 1, count: 100).write(
            to: cacheDir.appendingPathComponent("a.bin"))
        try Data(repeating: 2, count: 50).write(
            to: cacheDir.appendingPathComponent("sub/b.bin"))
        try Data(repeating: 3, count: 999).write(
            to: keepDir.appendingPathComponent("report.md"))
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: root)
    }

    func testTotalBytesCountsOnlyCacheDirectory() {
        XCTAssertEqual(CacheService.totalBytes(directories: [cacheDir]), 150)
    }

    func testClearKeepsDirectoryAndOutsideFiles() {
        let result = CacheService.clear(directories: [cacheDir])
        XCTAssertEqual(result.freedBytes, 150)
        XCTAssertEqual(result.failedCount, 0)
        XCTAssertTrue(FileManager.default.fileExists(atPath: cacheDir.path))
        XCTAssertEqual(CacheService.totalBytes(directories: [cacheDir]), 0)
        XCTAssertTrue(FileManager.default.fileExists(
            atPath: keepDir.appendingPathComponent("report.md").path))
    }

    func testClearPreservesBackupTempFile() throws {
        let backup = cacheDir.appendingPathComponent(
            "edgeforge-backup-20261230-101600.json")
        try Data(repeating: 9, count: 77).write(to: backup)
        XCTAssertEqual(CacheService.totalBytes(directories: [cacheDir]), 150)
        let result = CacheService.clear(directories: [cacheDir])
        XCTAssertEqual(result.failedCount, 0)
        XCTAssertTrue(FileManager.default.fileExists(atPath: backup.path))
        XCTAssertEqual(CacheService.totalBytes(directories: [cacheDir]), 0)
    }

    func testFormatBytes() {
        XCTAssertEqual(CacheService.formatBytes(0), "0 B")
        XCTAssertEqual(CacheService.formatBytes(512), "512 B")
        XCTAssertEqual(CacheService.formatBytes(1024), "1.0 KB")
        XCTAssertEqual(CacheService.formatBytes(1536), "1.5 KB")
        XCTAssertEqual(CacheService.formatBytes(1024 * 1024), "1.0 MB")
        XCTAssertEqual(CacheService.formatBytes(1024 * 1024 * 1024), "1.0 GB")
    }

    func testSettingsExpandedKeys() {
        XCTAssertEqual(AppConfig.backupExpandedStorageKey,
                       "settings.expanded.backup")
        XCTAssertEqual(AppConfig.cacheExpandedStorageKey,
                       "settings.expanded.cache")
        XCTAssertEqual(AppConfig.historyExpandedStorageKey,
                       "settings.expanded.history")
    }
}
