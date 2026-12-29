import Foundation

/// 服务器连通性检测 + 基本状态的纯逻辑层：状态模型、采集命令、
/// key=value 输出解析与文案格式化。不做网络 IO、不含任何凭据，
/// 可直接单测。网络部分在 SSHService（检测 API）与
/// ServerStatusStore（触发/并发/两阶段发布）。

// MARK: - 三层检测结果

enum TCPCheckResult: Equatable {
    case pending
    case reachable(milliseconds: Int)
    case timedOut(String)
    case unreachable(String)
}

enum HandshakeCheckResult: Equatable {
    case pending
    case notAttempted(String)
    case matched(fingerprint: String, milliseconds: Int?)
    /// 首次连接：已拿到指纹但未记录、未发送凭据，等用户确认信任。
    case awaitingConfirmation(fingerprint: String)
    case mismatched(storedFingerprint: String, presentedFingerprint: String)
    case failed(String)
}

enum AuthCheckResult: Equatable {
    case pending
    case notAttempted(String)
    /// kindName 如「密码」「私钥」；只试已配置的优先凭据一次。
    case succeeded(kindName: String)
    case failed(String)
}

enum MetricsCheckResult: Equatable {
    case idle
    case collecting
    case loaded(ServerMetrics)
    case failed(String)
}

/// 一台服务器的检测状态（只存内存，不落盘；不含凭据）。
struct ServerCheckState: Equatable {
    var startedAt: Date?
    var checkedAt: Date?
    var isChecking = false
    var tcp: TCPCheckResult = .pending
    var handshake: HandshakeCheckResult = .pending
    var auth: AuthCheckResult = .pending
    var metrics: MetricsCheckResult = .idle

    var isAwaitingFingerprintConfirmation: Bool {
        if case .awaitingConfirmation = handshake { return true }
        return false
    }
}

// MARK: - 基本状态指标

struct ServerMetrics: Equatable {
    /// 系统信息（口径同 ArgoSSH 服务器状态：发行版/内核/架构/运行时间）
    var osName: String?
    var kernelVersion: String?
    var architecture: String?
    var hostname: String?
    var uptimeSeconds: Int64?
    var cpuPercent: Double?
    var cpuCores: Int?
    var memoryTotalKB: Int64?
    var memoryAvailableKB: Int64?
    var diskTotalKB: Int64?
    var diskUsedKB: Int64?
    var diskPercent: Double?
    var load1: Double?
    var load5: Double?
    var load15: Double?

    var memoryUsedKB: Int64? {
        guard let total = memoryTotalKB, let available = memoryAvailableKB,
              total > 0, available >= 0, available <= total else { return nil }
        return total - available
    }

    var memoryPercent: Double? {
        guard let total = memoryTotalKB, let used = memoryUsedKB, total > 0
        else { return nil }
        return Double(used) / Double(total) * 100
    }

    // 文案：解析不到的项一律显示 —，不假装有数。

    /// 系统行：发行版 · 内核 · 架构，缺项不硬凑；全缺返回 nil 不显示。
    var systemText: String? {
        var parts: [String] = []
        if let osName { parts.append(osName) }
        if let kernelVersion { parts.append("内核 \(kernelVersion)") }
        if let architecture { parts.append(architecture) }
        guard !parts.isEmpty else { return nil }
        return "系统 " + parts.joined(separator: " · ")
    }

    /// 主机行：主机名 · 已运行 X天X小时，缺项不硬凑；全缺返回 nil。
    var hostText: String? {
        var parts: [String] = []
        if let hostname { parts.append("主机 \(hostname)") }
        if let uptimeSeconds {
            parts.append("已运行 \(Self.formatUptime(uptimeSeconds))")
        }
        guard !parts.isEmpty else { return nil }
        return parts.joined(separator: " · ")
    }

    static func formatUptime(_ seconds: Int64) -> String {
        let days = seconds / 86_400
        let hours = (seconds % 86_400) / 3_600
        let minutes = (seconds % 3_600) / 60
        if days > 0 { return "\(days) 天 \(hours) 小时" }
        if hours > 0 { return "\(hours) 小时 \(minutes) 分" }
        return "\(minutes) 分"
    }

    var cpuText: String {
        let percent = cpuPercent.map { "\(Int($0.rounded()))%" } ?? "—"
        let cores = cpuCores.map { "\($0) 核" } ?? "— 核"
        return "CPU \(percent) · \(cores)"
    }

    var memoryText: String {
        "内存 \(Self.formatKB(memoryUsedKB))/\(Self.formatKB(memoryTotalKB))"
            + percentSuffix(memoryPercent)
    }

    var diskText: String {
        "硬盘 \(Self.formatKB(diskUsedKB))/\(Self.formatKB(diskTotalKB))"
            + percentSuffix(diskPercent)
    }

    var loadText: String {
        func value(_ load: Double?) -> String {
            load.map { String(format: "%.2f", $0) } ?? "—"
        }
        return "负载 \(value(load1)) / \(value(load5)) / \(value(load15))"
    }

    private func percentSuffix(_ percent: Double?) -> String {
        percent.map { " · \(Int($0.rounded()))%" } ?? ""
    }

    static func formatKB(_ kb: Int64?) -> String {
        guard let kb, kb >= 0 else { return "—" }
        if kb >= 1_048_576 {
            return String(format: "%.1f GB", Double(kb) / 1_048_576)
        }
        if kb >= 1024 {
            return String(format: "%.0f MB", Double(kb) / 1024)
        }
        return "\(kb) KB"
    }
}

// MARK: - 采集命令与解析

enum ServerMetricsParser {
    /// 一条只读 sh 命令采集全部指标，输出 key=value。
    /// BusyBox/Alpine 兼容：只用 awk/grep/df/sleep/uname 与 /proc、
    /// /etc/os-release，不装任何东西、不写任何文件。系统信息取
    /// os-release 的 PRETTY_NAME（缺则 NAME）、uname 内核/架构/主机名、
    /// /proc/uptime 运行秒数。CPU 用 /proc/stat 首行两次
    /// 采样间隔 1 秒；busy = total - idle - iowait。
    /// awk 数字用 printf %d 输出，避免大计数被 %.6g 写成科学计数法。
    static let command = """
    cpu_stat() { awk '/^cpu / { total=$2+$3+$4+$5+$6+$7+$8+$9; \
    printf "%d %d\\n", total-$5-$6, total; exit }' /proc/stat; }; \
    set -- $(cpu_stat); echo "cpu1_busy=$1"; echo "cpu1_total=$2"; \
    sleep 1; \
    set -- $(cpu_stat); echo "cpu2_busy=$1"; echo "cpu2_total=$2"; \
    cores=$(awk '/^processor/ { n++ } END { print n+0 }' /proc/cpuinfo); \
    if [ -z "$cores" ] || [ "$cores" = "0" ]; then \
    cores=$(nproc 2>/dev/null); fi; echo "cores=$cores"; \
    awk '/^MemTotal:/ { t=$2 } /^MemAvailable:/ { a=$2 } \
    END { print "mem_total_kb=" t; print "mem_available_kb=" a }' /proc/meminfo; \
    df -P -k / | awk 'NR==2 { p=$5; sub(/%/, "", p); \
    print "disk_total_kb=" $2; print "disk_used_kb=" $3; \
    print "disk_percent=" p }'; \
    awk '{ print "load1=" $1; print "load5=" $2; print "load15=" $3 }' \
    /proc/loadavg; \
    os=$(awk '/^PRETTY_NAME=/ { v=$0; sub(/^[^=]*=/, "", v); print v; exit }' \
    /etc/os-release 2>/dev/null); \
    if [ -z "$os" ]; then \
    os=$(awk '/^NAME=/ { v=$0; sub(/^[^=]*=/, "", v); print v; exit }' \
    /etc/os-release 2>/dev/null); fi; echo "os_name=$os"; \
    echo "kernel=$(uname -r 2>/dev/null)"; \
    echo "arch=$(uname -m 2>/dev/null)"; \
    echo "hostname=$(uname -n 2>/dev/null)"; \
    awk '{ print "uptime_seconds=" int($1) }' /proc/uptime
    """

    /// 解析 key=value 输出。缺项/空值/异常值（负数、越界、非数字）
    /// 对应指标为 nil，界面显示 —；未知 key 忽略。
    static func parse(_ output: String) -> ServerMetrics {
        var values: [String: String] = [:]
        for line in output.split(whereSeparator: { $0.isNewline }) {
            let parts = line.split(separator: "=", maxSplits: 1)
            guard parts.count == 2 else { continue }
            let key = parts[0].trimmingCharacters(in: .whitespaces)
            let value = parts[1].trimmingCharacters(in: .whitespaces)
            if !key.isEmpty { values[key] = value }
        }

        func int64(_ key: String) -> Int64? {
            guard let raw = values[key], let value = Int64(raw), value >= 0
            else { return nil }
            return value
        }
        func double(_ key: String) -> Double? {
            guard let raw = values[key], let value = Double(raw),
                  value.isFinite, value >= 0 else { return nil }
            return value
        }

        var metrics = ServerMetrics()

        if let busy1 = int64("cpu1_busy"), let total1 = int64("cpu1_total"),
           let busy2 = int64("cpu2_busy"), let total2 = int64("cpu2_total") {
            let busyDelta = busy2 - busy1
            let totalDelta = total2 - total1
            if totalDelta > 0, busyDelta >= 0, busyDelta <= totalDelta {
                metrics.cpuPercent = Double(busyDelta) / Double(totalDelta) * 100
            }
        }

        if let cores = int64("cores"), cores > 0, cores <= 4096 {
            metrics.cpuCores = Int(cores)
        }

        if let total = int64("mem_total_kb"), total > 0 {
            metrics.memoryTotalKB = total
        }
        if let available = int64("mem_available_kb"),
           let total = metrics.memoryTotalKB, available <= total {
            metrics.memoryAvailableKB = available
        }

        if let total = int64("disk_total_kb"), total > 0 {
            metrics.diskTotalKB = total
        }
        if let used = int64("disk_used_kb"),
           let total = metrics.diskTotalKB, used <= total {
            metrics.diskUsedKB = used
        }
        if let percent = double("disk_percent"), percent <= 100 {
            metrics.diskPercent = percent
        } else if let total = metrics.diskTotalKB,
                  let used = metrics.diskUsedKB, total > 0 {
            metrics.diskPercent = Double(used) / Double(total) * 100
        }

        metrics.load1 = double("load1")
        metrics.load5 = double("load5")
        metrics.load15 = double("load15")

        // 系统信息字符串：去 os-release 的包裹引号，空值/超长/含控制
        // 字符一律丢弃（显示 — 或不显示），不把远端任意文本原样上屏。
        func string(_ key: String) -> String? {
            guard var raw = values[key] else { return nil }
            if raw.count >= 2, raw.hasPrefix("\""), raw.hasSuffix("\"") {
                raw = String(raw.dropFirst().dropLast())
            }
            let cleaned = raw.trimmingCharacters(in: .whitespaces)
            guard !cleaned.isEmpty, cleaned.count <= 128,
                  cleaned.unicodeScalars.allSatisfy({
                      !CharacterSet.controlCharacters.contains($0)
                  }) else { return nil }
            return cleaned
        }
        metrics.osName = string("os_name")
        metrics.kernelVersion = string("kernel")
        metrics.architecture = string("arch")
        metrics.hostname = string("hostname")
        // 运行时间上限按 100 年封顶，异常大值丢弃
        if let uptime = int64("uptime_seconds"), uptime <= 3_153_600_000 {
            metrics.uptimeSeconds = uptime
        }
        return metrics
    }
}
