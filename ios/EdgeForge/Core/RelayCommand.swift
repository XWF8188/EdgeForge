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

    /// relay.sh 固定版本引用（发布 tag）：镜像一律钉 tag，
    /// 不再跟 main 浮动。主地址 edge.weibreeze.com 由 Pages
    /// 供 docs/relay.sh 原文、内容随仓库浮动，靠下面的
    /// sha256 校验把关：内容与固定哈希不一致绝不运行，
    /// 自动换下一个镜像。tag 发布前镜像地址不可达，属预期，
    /// 发布顺序须先打 tag 再发 App/站点。
    /// 【发布前必做】改过 scripts/relay.sh 后，必须重算
    /// scriptSHA256（sha256sum scripts/relay.sh）并同步
    /// docs/index.html 的 CF_SH_SHA256、确认本 ref 指向
    /// 含该 relay.sh 的 tag/commit；三者不一致时部署命令
    /// 会因校验失败拒绝运行（宁可失败，不跑未校验脚本）。
    static let scriptPinnedRef = "v0.1.11"

    /// 固定 relay.sh 的 sha256（与 docs/relay.sh 副本一致）。
    static let scriptSHA256 =
        "0d64c15bb87479fde8c3e7e093f5071c821e43560223300dd4aa258641132f2b"

    /// relay.sh 下载地址：主地址 + 钉 tag 的备选镜像，
    /// 每个地址下载后都先验 sha256、通过才运行。
    static let scriptURLs = [
        "https://edge.weibreeze.com/relay.sh",
        "https://cdn.jsdelivr.net/gh/XWF8188/EdgeForge@\(scriptPinnedRef)/scripts/relay.sh",
        "https://raw.githubusercontent.com/XWF8188/EdgeForge/\(scriptPinnedRef)/scripts/relay.sh",
        "https://cdn.statically.io/gh/XWF8188/EdgeForge/\(scriptPinnedRef)/scripts/relay.sh",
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

    /// 下载固定 relay.sh 并校验 sha256 后运行的命令骨架：
    /// 依次试各地址，下载成功先验哈希，匹配才运行并透传
    /// 退出码；哈希不匹配换下一个地址，全部失败/不匹配
    /// 报错退出、绝不运行未校验脚本。服务器无 sha256 工具
    /// （sha256sum/shasum/openssl 皆无）同样拒绝运行。
    private static func downloadVerifyRunCommand(env: [String]) -> String {
        let urls = scriptURLs.map(shellQuoted).joined(separator: " ")
        return """
        export \(env.joined(separator: " ")); \
        tmp=$(mktemp /tmp/edgeforge-relay.XXXXXX.sh) || exit 1; \
        trap 'rm -f "$tmp"' EXIT; \
        expected=\(shellQuoted(scriptSHA256)); \
        sha256_of() { if command -v sha256sum >/dev/null 2>&1; then \
        sha256sum "$1" | awk '{print $1}'; \
        elif command -v shasum >/dev/null 2>&1; then \
        shasum -a 256 "$1" | awk '{print $1}'; \
        elif command -v openssl >/dev/null 2>&1; then \
        openssl dgst -sha256 "$1" | awk '{print $NF}'; \
        else echo ''; fi; }; \
        dl() { if command -v curl >/dev/null 2>&1; then \
        curl -fsSL --connect-timeout 10 --max-time 60 "$1" -o "$tmp"; \
        elif command -v wget >/dev/null 2>&1; then \
        wget -q -T 60 -O "$tmp" "$1"; \
        else echo '错误：服务器上没有 curl 也没有 wget，请先安装其一。' >&2; return 127; fi; }; \
        for url in \(urls); do \
        echo "下载 relay.sh：$url"; \
        if dl "$url" && [ -s "$tmp" ]; then \
        actual=$(sha256_of "$tmp"); \
        if [ -z "$actual" ]; then \
        echo '错误：服务器无 sha256 工具（sha256sum/shasum/openssl），无法校验，拒绝运行未校验脚本。' >&2; exit 1; fi; \
        if [ "$actual" = "$expected" ]; then \
        echo 'sha256 校验通过，开始运行 relay.sh。'; sh "$tmp"; exit $?; fi; \
        echo "校验和不匹配（期望 $expected，实际 $actual），该地址内容不可信，换下一个…" >&2; \
        else echo '该地址下载失败，换下一个…'; fi; done; \
        echo '错误：所有下载地址都失败或校验和不匹配，未运行 relay.sh。检查服务器网络后重试。' >&2; exit 1
        """
    }

    /// 一键部署命令：导出 EF_* 后下载固定版 relay.sh，
    /// sha256 校验通过才运行。SSH 执行与「只复制命令」共用。
    /// 调用前必须 validate 通过；这里仍对每个值做单引号引用双保险。
    static func installCommand(_ config: Config) -> String {
        let listen = config.listenPort.trimmingCharacters(in: .whitespaces)
        let target = config.target.trimmingCharacters(in: .whitespaces)
        let targetPort = config.targetPort.trimmingCharacters(in: .whitespaces)
        return downloadVerifyRunCommand(env: [
            "EF_MODE=\(shellQuoted(config.mode.rawValue))",
            "EF_LISTEN=\(shellQuoted(listen))",
            "EF_TARGET=\(shellQuoted(target))",
            "EF_TARGET_PORT=\(shellQuoted(targetPort))",
            "EF_PROTOCOL=\(shellQuoted(config.effectiveProtocol.rawValue))",
        ])
    }

    /// 查看部署状态：三代短码逐个检测，现行 edgeforge 的
    /// info 本身逐代列三代状态；只有旧代短码时用旧短码
    /// 查看并明示其状态可能不全，不假报未部署。
    static let statusCommand = """
    if command -v edgeforge >/dev/null 2>&1; then edgeforge; \
    elif command -v edgeIP-forge >/dev/null 2>&1; then \
    echo '检测到 edgeIP-forge 一代短码（旧版），以下为旧版状态输出，可能不全；重新部署可升级到现行版并逐代列状态。'; \
    edgeIP-forge; \
    elif command -v edge-forge >/dev/null 2>&1; then \
    echo '检测到 edge-forge 一代短码（旧版），以下为旧版状态输出，可能不全；重新部署可升级到现行版并逐代列状态。'; \
    edge-forge; \
    else echo '未检测到 edgeforge/edgeIP-forge/edge-forge 任一短码：这台机器还没部署过中转/反代（或已被卸载）。'; fi
    """

    /// 卸载全部：下载固定版 relay.sh、sha256 校验通过后
    /// ACTION=uninstall（只删本项目文件/服务，卸载后复查
    /// 文件/启用链接/进程/原监听端口，残留不报成功）。
    /// 不走服务器上可能过旧的短码卸载逻辑，避免旧版假成功。
    static var uninstallCommand: String {
        downloadVerifyRunCommand(env: ["ACTION=\(shellQuoted("uninstall"))"])
    }
}
