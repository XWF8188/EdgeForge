import XCTest
@testable import EdgeForge

/// v0.1.5 纯逻辑单测：服务器状态解析、终端缓冲、日志三分类。
final class ServerStatusTests: XCTestCase {

    // MARK: - 状态解析：Debian 样例

    func testParseDebianSample() {
        let output = """
        cpu1_busy=1000
        cpu1_total=10000
        cpu2_busy=1150
        cpu2_total=11000
        cores=4
        mem_total_kb=8192000
        mem_available_kb=4096000
        disk_total_kb=104857600
        disk_used_kb=52428800
        disk_percent=50
        load1=0.50
        load5=0.40
        load15=0.30
        os_name="Debian GNU/Linux 12 (bookworm)"
        kernel=6.1.0-21-amd64
        arch=x86_64
        hostname=vps-debian
        uptime_seconds=1063800
        """
        let metrics = ServerMetricsParser.parse(output)
        XCTAssertEqual(metrics.osName, "Debian GNU/Linux 12 (bookworm)")
        XCTAssertEqual(metrics.kernelVersion, "6.1.0-21-amd64")
        XCTAssertEqual(metrics.architecture, "x86_64")
        XCTAssertEqual(metrics.hostname, "vps-debian")
        XCTAssertEqual(metrics.uptimeSeconds, 1_063_800)
        XCTAssertEqual(metrics.systemText,
                       "系统 Debian GNU/Linux 12 (bookworm) · 内核 6.1.0-21-amd64 · x86_64")
        XCTAssertEqual(metrics.hostText, "主机 vps-debian · 已运行 12 天 7 小时")
        XCTAssertEqual(metrics.cpuPercent ?? -1, 15, accuracy: 0.001)
        XCTAssertEqual(metrics.cpuCores, 4)
        XCTAssertEqual(metrics.memoryTotalKB, 8_192_000)
        XCTAssertEqual(metrics.memoryUsedKB, 4_096_000)
        XCTAssertEqual(metrics.memoryPercent ?? -1, 50, accuracy: 0.001)
        XCTAssertEqual(metrics.diskPercent ?? -1, 50, accuracy: 0.001)
        XCTAssertEqual(metrics.load1 ?? -1, 0.5, accuracy: 0.001)
        XCTAssertEqual(metrics.cpuText, "CPU 15% · 4 核")
        XCTAssertEqual(metrics.loadText, "负载 0.50 / 0.40 / 0.30")
    }

    // MARK: - 状态解析：BusyBox/Alpine 样例（无 MemAvailable）

    func testParseBusyBoxSample() {
        let output = """
        cpu1_busy=200
        cpu1_total=2000
        cpu2_busy=250
        cpu2_total=2400
        cores=2
        mem_total_kb=1048576
        mem_available_kb=
        disk_total_kb=20971520
        disk_used_kb=18874368
        disk_percent=90
        load1=1.00
        load5=0.80
        load15=0.60
        os_name="Alpine Linux v3.19"
        kernel=6.6.14-0-virt
        arch=aarch64
        hostname=alpine-box
        uptime_seconds=5400
        """
        let metrics = ServerMetricsParser.parse(output)
        XCTAssertEqual(metrics.osName, "Alpine Linux v3.19")
        XCTAssertEqual(metrics.architecture, "aarch64")
        XCTAssertEqual(metrics.systemText,
                       "系统 Alpine Linux v3.19 · 内核 6.6.14-0-virt · aarch64")
        XCTAssertEqual(metrics.hostText, "主机 alpine-box · 已运行 1 小时 30 分")
        XCTAssertEqual(metrics.cpuPercent ?? -1, 12.5, accuracy: 0.001)
        XCTAssertEqual(metrics.cpuCores, 2)
        XCTAssertEqual(metrics.memoryTotalKB, 1_048_576)
        XCTAssertNil(metrics.memoryAvailableKB)
        XCTAssertNil(metrics.memoryUsedKB)
        XCTAssertEqual(metrics.memoryText, "内存 —/1.0 GB")
        XCTAssertEqual(metrics.diskPercent ?? -1, 90, accuracy: 0.001)
    }

    // MARK: - 状态解析：缺项/异常值显示 —，不假装有数

    func testParseMissingAndInvalid() {
        let output = """
        garbage line without equals
        cpu1_busy=100
        cpu1_total=1000
        cpu2_busy=100
        cpu2_total=1000
        cores=abc
        mem_total_kb=-5
        mem_available_kb=999
        disk_total_kb=1000
        disk_used_kb=250
        disk_percent=150
        load1=-1
        load5=nan
        unknown_key=123
        os_name=
        kernel=""
        uptime_seconds=99999999999
        """
        let metrics = ServerMetricsParser.parse(output)
        XCTAssertNil(metrics.cpuPercent)       // total 无增量
        XCTAssertNil(metrics.cpuCores)         // 非数字
        XCTAssertNil(metrics.memoryTotalKB)    // 负数
        XCTAssertNil(metrics.memoryAvailableKB)
        // disk_percent 越界时用 used/total 推算
        XCTAssertEqual(metrics.diskPercent ?? -1, 25, accuracy: 0.001)
        XCTAssertNil(metrics.load1)            // 负数
        XCTAssertNil(metrics.load5)            // nan 非有限
        XCTAssertNil(metrics.load15)           // 缺项
        XCTAssertNil(metrics.osName)           // 空值
        XCTAssertNil(metrics.kernelVersion)    // 只有引号
        XCTAssertNil(metrics.architecture)     // 缺项
        XCTAssertNil(metrics.uptimeSeconds)    // 超 100 年上限
        XCTAssertNil(metrics.systemText)       // 全缺不显示系统行
        XCTAssertNil(metrics.hostText)
        XCTAssertEqual(ServerMetrics.formatUptime(300), "5 分")
        XCTAssertEqual(metrics.cpuText, "CPU — · — 核")
        XCTAssertEqual(ServerMetrics.formatKB(nil), "—")
        XCTAssertEqual(ServerMetrics.formatKB(512), "512 KB")
        XCTAssertEqual(ServerMetrics.formatKB(2048), "2 MB")
    }

    func testMetricsCommandIsReadOnlySh() {
        let command = ServerMetricsParser.command
        XCTAssertTrue(command.contains("/proc/stat"))
        XCTAssertTrue(command.contains("sleep 1"))
        XCTAssertTrue(command.contains("/proc/meminfo"))
        XCTAssertTrue(command.contains("df -P -k /"))
        XCTAssertTrue(command.contains("/proc/loadavg"))
        XCTAssertTrue(command.contains("/etc/os-release"))
        XCTAssertTrue(command.contains("PRETTY_NAME"))
        XCTAssertTrue(command.contains("uname -r"))
        XCTAssertTrue(command.contains("uname -m"))
        XCTAssertTrue(command.contains("/proc/uptime"))
        XCTAssertFalse(command.contains("rm "))
        XCTAssertFalse(command.contains("> /"))
    }

    // MARK: - ANSI 剥离与终端缓冲

    func testStripANSI() {
        XCTAssertEqual(TerminalText.stripANSI("\u{1B}[32mOK\u{1B}[0m"), "OK")
        XCTAssertEqual(TerminalText.stripANSI("\u{1B}[1;31m失败\u{1B}[m"), "失败")
        XCTAssertEqual(
            TerminalText.stripANSI("\u{1B}]8;;https://example.com\u{07}链接\u{1B}]8;;\u{07}"),
            "链接")
        XCTAssertEqual(TerminalText.stripANSI("普通文本\t保留"), "普通文本\t保留")
    }

    func testTerminalBufferStreamingAndCarriageReturn() {
        var buffer = TerminalBuffer()
        buffer.appendOutput("第一行\n第二")
        XCTAssertEqual(buffer.lines.map(\.text), ["第一行"])
        XCTAssertEqual(buffer.partial, "第二")
        buffer.appendOutput("行\n进度 10%\r进度 90%\r\n完成\n")
        XCTAssertEqual(buffer.lines.map(\.text),
                       ["第一行", "第二行", "进度 90%", "完成"])
        XCTAssertEqual(buffer.partial, "")
    }

    func testTerminalBufferCommandEchoAndCap() {
        var buffer = TerminalBuffer()
        buffer.appendCommand("echo hi\necho bye")
        XCTAssertEqual(buffer.lines.map(\.text), ["$ echo hi", "  echo bye"])
        XCTAssertEqual(buffer.lines.first?.kind, .command)
        for index in 0..<600 {
            buffer.appendLine("line \(index)", kind: .output)
        }
        XCTAssertEqual(buffer.lines.count, TerminalBuffer.maxLines)
        XCTAssertEqual(buffer.lines.last?.text, "line 599")
        buffer.appendLine("✓ 完成", kind: .success)
        XCTAssertEqual(buffer.lines.last?.kind, .success)
    }

    // MARK: - 日志三分类归类（旧记录兼容）

    func testLogCategoryInference() {
        XCTAssertEqual(LogCategory.infer(fileName: "cf-best-report-20261229-120000.md"),
                       .cfScan)
        XCTAssertEqual(LogCategory.infer(fileName: "dmit-report-20261229-120000.md"),
                       .datacenter)
        XCTAssertEqual(LogCategory.infer(fileName: "racknerd-report-20261229-120000.md"),
                       .datacenter)
        XCTAssertEqual(LogCategory.infer(fileName: "relay-report-20261229-120000.md"),
                       .relay)
        // 前缀认不出按标题推断
        XCTAssertEqual(LogCategory.infer(fileName: "old.md",
                                         head: "# DMIT 机房测速报告"),
                       .datacenter)
        XCTAssertEqual(LogCategory.infer(fileName: "old.md",
                                         head: "# 中转部署日志"),
                       .relay)
        // 都认不出归优选 IP（旧记录绝大多数是 CF 优选报告）
        XCTAssertEqual(LogCategory.infer(fileName: "old.md", head: "# 报告"),
                       .cfScan)
        XCTAssertEqual(LogCategory.relay.defaultFilePrefix, "relay-report")
        XCTAssertEqual(LogCategory.cfScan.expandedStorageKey,
                       "history.expanded.cfScan")
    }

    // MARK: - 输出有界过滤 / 远端超时包装（v0.1.11 边界批）

    func testBoundedOutputFilterLineAndTotalCaps() {
        var filter = BoundedOutputFilter(
            maxLineCharacters: 16, maxTotalCharacters: 64)
        let longLine = String(repeating: "a", count: 100) + "\n"
        let out = filter.append(longLine)
        XCTAssertTrue(out.contains(BoundedOutputFilter.lineTruncationMarker))
        XCTAssertLessThan(out.count, 64)
        XCTAssertGreaterThan(filter.droppedCharacters, 0)
        // 总量封顶后只标注一次，后续全丢弃
        var total = BoundedOutputFilter(
            maxLineCharacters: 4_096, maxTotalCharacters: 64)
        let first = total.append(String(repeating: "x\n", count: 100))
        XCTAssertTrue(first.contains(
            BoundedOutputFilter.totalTruncationMarker))
        XCTAssertTrue(total.totalTruncated)
        XCTAssertEqual(total.append("more output\n"), "")
        // \r 进度行不累计行长
        var progress = BoundedOutputFilter(
            maxLineCharacters: 16, maxTotalCharacters: 4_096)
        let progressOut = progress.append(
            "progress 10%\rprogress 90%\r\n")
        XCTAssertFalse(progressOut.contains(
            BoundedOutputFilter.lineTruncationMarker))
    }

    func testTerminalBufferSingleLineCap() {
        var buffer = TerminalBuffer()
        buffer.appendOutput(String(repeating: "b", count: 20_000))
        XCTAssertLessThanOrEqual(
            buffer.partial.count,
            TerminalBuffer.maxLineCharacters
                + BoundedOutputFilter.lineTruncationMarker.count)
        XCTAssertTrue(buffer.partial.hasSuffix(
            BoundedOutputFilter.lineTruncationMarker))
    }

    func testRemoteTimeoutCommandWrapper() {
        let wrapped = SSHService.remoteTimeoutCommand(
            command: "echo hi; sleep 5", seconds: 30, shell: "bash",
            timeoutMarker: "EDGEFORGE_TIMEOUT_TEST")
        XCTAssertTrue(wrapped.contains("setsid"))
        XCTAssertTrue(wrapped.contains("kill -TERM -$ef_pid"))
        XCTAssertTrue(wrapped.contains("kill -KILL -$ef_pid"))
        XCTAssertTrue(wrapped.contains("timeout -k 10 30"))
        XCTAssertTrue(wrapped.contains("exit 124"))
        XCTAssertTrue(wrapped.contains("无远端超时兜底"))
        // 秒数钳制
        XCTAssertTrue(SSHService.remoteTimeoutCommand(
            command: "true", seconds: 999_999, shell: "sh",
            timeoutMarker: "M").contains("sleep 3600"))
    }

    func testHostKeyStructuredKeyRoundTrip() {
        // IPv6 host 结构化键无歧义往返
        let key = HostKeyStore.structuredKey(host: "2001:DB8::1",
                                             port: 2222)
        let parsed = HostKeyStore.parseStructuredKey(key)
        XCTAssertEqual(parsed?.host, "2001:db8::1")
        XCTAssertEqual(parsed?.port, 2222)
        // 不同 host+port 不碰撞（旧拼接键会撞的形态）
        XCTAssertNotEqual(
            HostKeyStore.structuredKey(host: "a:b", port: 22),
            HostKeyStore.structuredKey(host: "a", port: 22))
        XCTAssertNil(HostKeyStore.parseStructuredKey("example.com:22"))
        XCTAssertNil(HostKeyStore.parseStructuredKey("v2|3|ab|22"))
        XCTAssertNil(HostKeyStore.parseStructuredKey("v2|11|example.com|0"))
    }
}
