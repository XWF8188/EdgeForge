import Foundation

/// 中转/自建反代部署命令构造与校验。校验口径照 scripts/relay.sh：
/// EF_MODE 只 relay/reverse、端口 1-65535 纯数字、EF_PROTOCOL 只
/// tcp/udp/both（反代固定 tcp）、EF_TARGET 不带协议/路径/空格/引号等。
/// 所有用户输入先严格校验、再单引号引用，杜绝命令注入。
enum RelayCommand {
    enum Mode: String, CaseIterable, Identifiable {
        case relay
        case reverse
        var id: String { rawValue }
        var displayName: String {
            switch self {
            case .relay: return "中转"
            case .reverse: return "自建反代"
            }
        }
    }

    enum RelayProtocol: String, CaseIterable, Identifiable {
        case tcp
        case udp
        case both
        var id: String { rawValue }
        var displayName: String {
            switch self {
            case .tcp: return "TCP"
            case .udp: return "UDP"
            case .both: return "TCP+UDP"
            }
        }
    }

    struct Config: Equatable {
        var mode: Mode = .relay
        var listenPort: String = ""
        var target: String = ""
        var targetPort: String = "443"
        var relayProtocol: RelayProtocol = .both

        /// 反代固定 tcp（relay.sh 强制），界面与命令都以此为准。
        var effectiveProtocol: RelayProtocol {
            mode == .reverse ? .tcp : relayProtocol
        }
    }

    /// relay.sh 下载地址：主地址 + 备选镜像（照 README 下载镜像一节）。
    static let scriptURLs = [
        "https://edge.weibreeze.com/relay.sh",
        "https://cdn.jsdelivr.net/gh/XWF8188/edgeIP-forge@main/scripts/relay.sh",
        "https://raw.githubusercontent.com/XWF8188/edgeIP-forge/main/scripts/relay.sh",
        "https://cdn.statically.io/gh/XWF8188/edgeIP-forge/main/scripts/relay.sh",
    ]

    // MARK: - 校验

    /// 端口校验：1-65535 纯数字（relay.sh valid_port）。
    static func isValidPort(_ text: String) -> Bool {
        let trimmed = text.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty, trimmed.allSatisfy({ $0.isNumber }),
              let value = Int(trimmed) else {
            return false
        }
        return (1...65535).contains(value)
    }

    /// 目标地址校验：IP 或域名（含 IPv6 的冒号与方括号）。
    /// relay.sh 拒绝空白/引号/斜杠/分号/&/|/$/反引号；这里用白名单更严：
    /// 只允许字母、数字、点、连字符、下划线、冒号、方括号。
    static func isValidTarget(_ text: String) -> Bool {
        let trimmed = text.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty, trimmed.count <= 253 else { return false }
        let allowed = CharacterSet.alphanumerics
            .union(CharacterSet(charactersIn: ".-_:[]"))
        guard trimmed.unicodeScalars.allSatisfy({ allowed.contains($0) }) else {
            return false
        }
        // 不以点/连字符开头结尾，避免明显填错
        if trimmed.hasPrefix(".") || trimmed.hasPrefix("-")
            || trimmed.hasSuffix(".") || trimmed.hasSuffix("-") {
            return false
        }
        return true
    }

    /// 返回中文问题清单；空数组 = 可以部署。
    static func validate(_ config: Config) -> [String] {
        var problems: [String] = []
        if !isValidPort(config.listenPort) {
            problems.append("监听端口须为 1-65535 的数字"
                            + (config.mode == .reverse ? "（反代常用 443，NAT 机填商家映射端口）"
                               : "（NAT 机填商家映射端口）"))
        }
        if !isValidTarget(config.target) {
            problems.append(config.mode == .reverse
                            ? "目标地址填优选测出的 CF 优选 IP（或域名），不要带协议、路径或空格"
                            : "目标地址填现有节点 IP 或域名，不要带协议、路径或空格")
        }
        if !isValidPort(config.targetPort) {
            problems.append("目标端口须为 1-65535 的数字"
                            + (config.mode == .reverse ? "（反代默认 443）" : ""))
        }
        return problems
    }

    // MARK: - 命令构造

    /// shell 单引号转义：值里的单引号换成 '\''，其余在单引号内都是字面量。
    static func shellQuoted(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    /// 一键部署命令：导出 EF_* 后依次试各下载地址，下载成功即运行 relay.sh，
    /// 退出码原样返回。SSH 执行与「只复制命令」共用同一条。
    /// 调用前必须 validate 通过；这里仍对每个值做单引号引用双保险。
    static func installCommand(_ config: Config) -> String {
        let listen = config.listenPort.trimmingCharacters(in: .whitespaces)
        let target = config.target.trimmingCharacters(in: .whitespaces)
        let targetPort = config.targetPort.trimmingCharacters(in: .whitespaces)
        let env = [
            "EF_MODE=\(shellQuoted(config.mode.rawValue))",
            "EF_LISTEN=\(shellQuoted(listen))",
            "EF_TARGET=\(shellQuoted(target))",
            "EF_TARGET_PORT=\(shellQuoted(targetPort))",
            "EF_PROTOCOL=\(shellQuoted(config.effectiveProtocol.rawValue))",
        ].joined(separator: " ")
        let urls = scriptURLs.map(shellQuoted).joined(separator: " ")
        return """
        export \(env); \
        tmp=$(mktemp /tmp/edgeforge-relay.XXXXXX.sh) || exit 1; \
        trap 'rm -f "$tmp"' EXIT; \
        dl() { if command -v curl >/dev/null 2>&1; then \
        curl -fsSL --connect-timeout 10 --max-time 60 "$1" -o "$tmp"; \
        elif command -v wget >/dev/null 2>&1; then \
        wget -q -T 60 -O "$tmp" "$1"; \
        else echo '错误：服务器上没有 curl 也没有 wget，请先安装其一。' >&2; return 127; fi; }; \
        for url in \(urls); do \
        echo "下载 relay.sh：$url"; \
        if dl "$url" && [ -s "$tmp" ]; then sh "$tmp"; exit $?; fi; \
        echo '该地址下载失败，换下一个…'; done; \
        echo '错误：所有下载地址都失败，检查服务器网络后重试。' >&2; exit 1
        """
    }

    /// 查看部署状态（relay.sh 安装后写入的短码命令 edgeIP-forge）。
    static let statusCommand = """
    if command -v edgeIP-forge >/dev/null 2>&1; then edgeIP-forge; \
    else echo '未检测到 edgeIP-forge 命令：这台机器还没部署过中转/反代（或已被卸载）。'; fi
    """

    /// 卸载全部（只删本项目文件/服务，relay.sh 短码 uninstall）。
    static let uninstallCommand = """
    if command -v edgeIP-forge >/dev/null 2>&1; then edgeIP-forge uninstall; \
    else echo '未检测到 edgeIP-forge 命令：没有可卸载的部署。'; fi
    """
}
