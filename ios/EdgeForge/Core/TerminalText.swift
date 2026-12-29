import Foundation

/// 部署终端的纯文本层：ANSI 转义剥离 + 逐行流式缓冲。
/// 选剥离而非颜色映射：relay.sh 输出以纯文本为主，剥离实现
/// 轻量且不会把远端颜色码带进界面/复制日志；成功/失败状态行
/// 由 App 自己上色。缓冲上限 500 行防长输出卡顿，不加动画/模糊。
enum TerminalText {
    /// 剥离 ANSI 转义序列（CSI 颜色/光标、OSC 标题/超链接、
    /// 字符集切换等）与除 \n \r \t 外的 C0 控制字符。
    static func stripANSI(_ text: String) -> String {
        let scalars = Array(text.unicodeScalars)
        var output = String.UnicodeScalarView()
        var index = 0
        while index < scalars.count {
            let scalar = scalars[index]
            if scalar.value == 0x1B { // ESC
                guard index + 1 < scalars.count else { break }
                let next = scalars[index + 1].value
                switch next {
                case 0x5B: // CSI: ESC [ 参数/中间字节… 终止字节 @-~
                    index += 2
                    while index < scalars.count,
                          (0x20...0x3F).contains(scalars[index].value) {
                        index += 1
                    }
                    if index < scalars.count,
                       (0x40...0x7E).contains(scalars[index].value) {
                        index += 1
                    }
                case 0x5D: // OSC: ESC ] … BEL 或 ESC \
                    index += 2
                    while index < scalars.count {
                        if scalars[index].value == 0x07 {
                            index += 1
                            break
                        }
                        if scalars[index].value == 0x1B,
                           index + 1 < scalars.count,
                           scalars[index + 1].value == 0x5C {
                            index += 2
                            break
                        }
                        index += 1
                    }
                case 0x28, 0x29, 0x2A, 0x2B: // 字符集切换 ESC ( X 等
                    index += 3
                default: // 其余 ESC + 单字符
                    index += 2
                }
                continue
            }
            if scalar.value < 0x20,
               scalar.value != 0x0A, scalar.value != 0x0D, scalar.value != 0x09 {
                index += 1
                continue
            }
            output.append(scalar)
            index += 1
        }
        return String(output)
    }
}

/// 逐行流式终端缓冲：SSH 分块输出喂 appendOutput，完整行入列、
/// 未完的尾行作 partial 实时显示；\r 按终端语义回行首覆盖
/// （下载进度条类输出不刷屏），\r\n 按换行处理。
struct TerminalBuffer: Equatable {
    enum Kind: Equatable {
        case command
        case output
        case notice
        case success
        case failure
    }

    struct Line: Identifiable, Equatable {
        let id: Int
        var text: String
        var kind: Kind
    }

    static let maxLines = 500

    private(set) var lines: [Line] = []
    private(set) var partial = ""
    private var nextID = 0
    private var pendingCR = false

    var isEmpty: Bool { lines.isEmpty && partial.isEmpty }

    /// 含未完尾行的展示列表；尾行 id 与它定稿后一致，滚动锚点稳定。
    var displayLines: [Line] {
        if partial.isEmpty { return lines }
        return lines + [Line(id: nextID, text: partial, kind: .output)]
    }

    var plainText: String {
        displayLines.map(\.text).joined(separator: "\n")
    }

    mutating func appendOutput(_ chunk: String) {
        // 按 Unicode 标量迭代：Swift 的 Character 会把 \r\n 合成单个
        // 字形簇，逐 Character 迭代永远匹配不到单独的 \r / \n。
        for scalar in TerminalText.stripANSI(chunk).unicodeScalars {
            let character = Character(scalar)
            if pendingCR {
                pendingCR = false
                if character == "\n" {
                    push(partial, kind: .output)
                    partial = ""
                    continue
                }
                partial = "" // \r 后非换行：回行首覆盖当前行
            }
            switch character {
            case "\n":
                push(partial, kind: .output)
                partial = ""
            case "\r":
                pendingCR = true
            default:
                partial.append(character)
            }
        }
    }

    /// App 自己的整行（提示/状态行）；多行文本逐行入列。
    mutating func appendLine(_ text: String, kind: Kind) {
        flushPartial()
        for part in text.split(separator: "\n", omittingEmptySubsequences: false) {
            push(String(part), kind: kind)
        }
    }

    /// 命令回显：首行 $ 开头，续行两空格对齐。
    mutating func appendCommand(_ command: String) {
        flushPartial()
        let parts = command.split(separator: "\n", omittingEmptySubsequences: false)
        for (index, part) in parts.enumerated() {
            push((index == 0 ? "$ " : "  ") + part, kind: .command)
        }
    }

    private mutating func flushPartial() {
        pendingCR = false
        if !partial.isEmpty {
            push(partial, kind: .output)
            partial = ""
        }
    }

    private mutating func push(_ text: String, kind: Kind) {
        lines.append(Line(id: nextID, text: text, kind: kind))
        nextID += 1
        if lines.count > Self.maxLines {
            lines.removeFirst(lines.count - Self.maxLines)
        }
    }
}
