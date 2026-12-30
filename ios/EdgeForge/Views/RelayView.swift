import SwiftUI
import UIKit

/// 中转/自建反代一键部署：选入口机（SSH）→ 填参数 → 一键部署/查看状态/卸载，
/// 也可以只复制命令自己去终端跑。部署脚本 relay.sh 在服务器上运行，
/// 需要 root，支持 Debian/Ubuntu/Alpine、amd64/arm64。
///
/// 安全规矩：部署、卸载、断开、首次信任指纹都先弹确认框写清
/// 对象与后果，取消不执行。首次连接先无凭据探指纹，用户确认
/// 信任后才记录并发送凭据（不再静默 TOFU）。
/// 执行输出走深色等宽终端区逐行流式追加（ANSI 剥离、上限
/// 500 行），终端实时显示保留；部署/查看状态/卸载三类操作
/// 只有成功（退出码 0）才把日志存入历史「中转部署」类，
/// 不成功不生成。
struct RelayView: View {
    @EnvironmentObject private var serverStore: ServerStore
    @EnvironmentObject private var historyStore: HistoryStore

    @State private var selectedServerID: UUID?
    @State private var mode: RelayCommand.Mode = .relay
    @AppStorage("relay.listenPort") private var listenPort = ""
    @AppStorage("relay.target") private var target = ""
    @AppStorage("relay.targetPort") private var targetPort = "443"
    @State private var relayProtocol: RelayCommand.RelayProtocol = .both

    @State private var terminal = TerminalBuffer()
    @State private var isRunning = false
    @State private var isProbingTrust = false
    @State private var runTask: Task<Void, Never>?
    @State private var showDeployConfirm = false
    @State private var showUninstallConfirm = false
    @State private var showDisconnectConfirm = false
    @State private var pendingTrust: PendingTrust?
    @State private var message: String?
    @State private var copyAlert: String?
    @State private var clientAddress: String?

    /// 首次信任待确认：指纹未记录、凭据未发送，确认后才执行。
    private struct PendingTrust {
        let server: ServerProfile
        let command: String
        let title: String
        let commandTimeoutSeconds: Int
        let fingerprint: String
        let publicKey: String
    }

    private var selectedServer: ServerProfile? {
        serverStore.servers.first { $0.id == selectedServerID }
            ?? serverStore.servers.first
    }

    private var config: RelayCommand.Config {
        RelayCommand.Config(mode: mode, listenPort: listenPort, target: target,
                            targetPort: targetPort, relayProtocol: relayProtocol)
    }

    private var isBusy: Bool { isRunning || isProbingTrust }

    var body: some View {
        NavigationStack {
            List {
                Section("入口机（SSH）") {
                    if serverStore.servers.isEmpty {
                        Text("还没有服务器。先添加一台入口机（需要 root 登录），"
                             + "或在下方填好参数只复制命令，自己去终端跑。")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    } else {
                        Picker("服务器", selection: $selectedServerID) {
                            ForEach(serverStore.servers) { server in
                                Text("\(server.displayName)（\(server.host):\(String(server.port))）")
                                    .tag(Optional(server.id))
                            }
                        }
                    }
                    NavigationLink("管理服务器") {
                        ServerListView()
                    }
                }

                Section("部署参数") {
                    Picker("模式", selection: $mode) {
                        ForEach(RelayCommand.Mode.allCases) { mode in
                            Text(mode.displayName).tag(mode)
                        }
                    }
                    .pickerStyle(.segmented)
                    HStack {
                        Text("监听端口")
                        Spacer()
                        TextField("中转机如 20000", text: $listenPort)
                            .keyboardType(.numberPad)
                            .multilineTextAlignment(.trailing)
                            .frame(maxWidth: 140)
                    }
                    HStack {
                        Text(mode == .reverse ? "目标 CF 优选 IP" : "目标节点地址")
                        Spacer()
                        TextField(mode == .reverse ? "优选测出的 IP" : "落地机 IP 或域名",
                                  text: $target)
                            .keyboardType(.URL)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .multilineTextAlignment(.trailing)
                            .frame(maxWidth: 200)
                    }
                    HStack {
                        Text("目标端口")
                        Spacer()
                        TextField("落地机如 443", text: $targetPort)
                            .keyboardType(.numberPad)
                            .multilineTextAlignment(.trailing)
                            .frame(maxWidth: 140)
                    }
                    if mode == .relay {
                        Picker("协议", selection: $relayProtocol) {
                            ForEach(RelayCommand.RelayProtocol.allCases) { proto in
                                Text(proto.displayName).tag(proto)
                            }
                        }
                    } else {
                        Text("自建反代固定 TCP（脚本强制）。入口机监听端口转发到 "
                             + "Cloudflare 优选 IP，再进隧道到落地机；节点 SNI/Host 不变。")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                    Text("NAT 机监听端口必须用商家映射端口，并确认防火墙放行"
                         + "（TCP+UDP 时两个都要放行）。两种模式可共存，监听端口不能相同。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }

                Section("操作") {
                    if isRunning {
                        Button("断开（脚本可能已在服务器上运行）…", role: .destructive) {
                            showDisconnectConfirm = true
                        }
                    } else {
                        Button("一键部署到所选服务器") {
                            deployTapped()
                        }
                        .font(.headline)
                        .disabled(selectedServer == nil || isBusy)
                        Button("查看部署状态") {
                            if let server = selectedServer {
                                startRun(server: server,
                                         command: RelayCommand.statusCommand,
                                         title: "查看部署状态", commandTimeoutSeconds: 120)
                            }
                        }
                        .disabled(selectedServer == nil || isBusy)
                        Button("卸载全部部署", role: .destructive) {
                            showUninstallConfirm = true
                        }
                        .disabled(selectedServer == nil || isBusy)
                    }
                    Button {
                        copyInstallCommand()
                    } label: {
                        Label("只复制部署命令（不连 SSH）", systemImage: "doc.on.doc")
                    }
                    if let message {
                        Text(message)
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }

                if let clientAddress {
                    Section("客户端地址（检测到的地址，请核对）") {
                        SelectableTextView(
                            plainText: clientAddress,
                            font: .monospacedScaled(.body),
                            textColor: .label,
                            isScrollEnabled: false,
                            contentInset: .zero)
                        Text("这是按入口机 SSH 地址拼出的检测到的地址，"
                             + "请核对后再填：NAT 机要填商家映射的公网 "
                             + "IP 与映射端口，域名/IPv6 入口与实际入站"
                             + "地址也可能不同。SNI/Host 保持不变（中转"
                             + "填落地节点原 SNI，反代填隧道域名）。App "
                             + "不知道节点协议/UUID，不生成完整链接。")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                        Button {
                            UIPasteboard.general.string = clientAddress
                            copyAlert = "客户端地址已复制：\(clientAddress)。复制成功只说明已进剪贴板，不代表地址正确，NAT/映射端口请自行核对。"
                        } label: {
                            Label("复制客户端地址", systemImage: "doc.on.doc")
                        }
                    }
                }

                if !terminal.isEmpty {
                    Section("执行日志（终端）") {
                        terminalView
                            .listRowInsets(EdgeInsets(top: 4, leading: 8,
                                                      bottom: 4, trailing: 8))
                        Text("长按可选段复制；日志可能含服务器 IP 与指纹（不含密码/私钥），剪贴板可被其他 App 读取。")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                        Button {
                            UIPasteboard.general.string = terminal.plainText
                            message = "日志已复制（可能含服务器 IP 与指纹，不含密码/私钥；剪贴板可被其他 App 读取，留意粘贴去向）"
                        } label: {
                            Label("复制日志", systemImage: "doc.on.doc")
                        }
                    }
                }
            }
            .navigationTitle("中转 / 反代部署")
            .alert("提示", isPresented: Binding(
                get: { copyAlert != nil },
                set: { if !$0 { copyAlert = nil } }
            )) {
                Button("好", role: .cancel) { copyAlert = nil }
            } message: {
                Text(copyAlert ?? "")
            }
            .alert("确认部署？", isPresented: $showDeployConfirm) {
                Button("取消", role: .cancel) {}
                Button("确认部署") {
                    clientAddress = nil
                    if let server = selectedServer {
                        startRun(server: server,
                                 command: RelayCommand.installCommand(config),
                                 title: "一键部署（\(mode.displayName)）",
                                 commandTimeoutSeconds: 900)
                    }
                }
            } message: {
                Text(deployConfirmMessage)
            }
            .alert("确认卸载？", isPresented: $showUninstallConfirm) {
                Button("取消", role: .cancel) {}
                Button("卸载", role: .destructive) {
                    if let server = selectedServer {
                        startRun(server: server,
                                 command: RelayCommand.uninstallCommand,
                                 title: "卸载全部部署", commandTimeoutSeconds: 300)
                    }
                }
            } message: {
                Text(uninstallConfirmMessage)
            }
            .alert("确认断开？", isPresented: $showDisconnectConfirm) {
                Button("继续等待", role: .cancel) {}
                Button("断开", role: .destructive) {
                    runTask?.cancel()
                }
            } message: {
                Text("断开只是关掉手机这边的 SSH 连接，服务器上的脚本可能还在运行，"
                     + "部署结果不确定。断开后可用「查看部署状态」确认。")
            }
            .alert("首次连接，确认信任该指纹？", isPresented: Binding(
                get: { pendingTrust != nil },
                set: { if !$0 { pendingTrust = nil } }
            )) {
                Button("取消", role: .cancel) {
                    terminal.appendLine("已取消：未记录指纹、未发送凭据、未执行。",
                                        kind: .notice)
                    pendingTrust = nil
                }
                Button("确认信任并执行") {
                    if let pending = pendingTrust {
                        HostKeyStore.store(pending.publicKey,
                                           host: pending.server.host,
                                           port: pending.server.port)
                        terminal.appendLine("指纹已确认并记录，开始执行"
                                            + "（执行连接将同连接核对该公钥后才发凭据）。",
                                            kind: .notice)
                        pendingTrust = nil
                        run(server: pending.server, command: pending.command,
                            title: pending.title,
                            commandTimeoutSeconds: pending.commandTimeoutSeconds,
                            resetTerminal: false,
                            expectedHostKey: pending.publicKey)
                    }
                }
            } message: {
                if let pending = pendingTrust {
                    Text("服务器「\(pending.server.displayName)」"
                         + "（\(pending.server.host):\(pending.server.port)）的指纹：\n"
                         + "\(pending.fingerprint)\n"
                         + "请先与服务器上 ssh-keygen 显示的指纹核对一致再确认。"
                         + "确认后将记录该指纹，并发送已保存的凭据执行"
                         + "「\(pending.title)」；取消则不记录、不发送、不执行。")
                }
            }
            .onAppear {
                if selectedServerID == nil {
                    selectedServerID = serverStore.servers.first?.id
                }
            }
        }
    }

    // MARK: - 终端区

    private var terminalView: some View {
        // 只读可选文本视图：长按跨行选段复制；流式追加贴底跟随，
        // 用户选段/上翻时不抢滚动（v0.1.7）。
        SelectableTextView(
            attributedText: terminalAttributed,
            backgroundColor: .black,
            isScrollEnabled: true,
            autoScrollToBottom: true,
            contentInset: UIEdgeInsets(top: 8, left: 8, bottom: 8, right: 8))
        .frame(height: 320)
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }

    private var terminalAttributed: NSAttributedString {
        let result = NSMutableAttributedString()
        for (index, line) in terminal.displayLines.enumerated() {
            let text = (line.text.isEmpty ? " " : line.text)
                + (index < terminal.displayLines.count - 1 ? "\n" : "")
            result.append(NSAttributedString(
                string: text,
                attributes: [
                    .font: UIFont.monospacedScaled(
                        .caption1,
                        weight: line.kind == .command ? .bold : .regular),
                    .foregroundColor: UIColor(terminalColor(line.kind)),
                ]))
        }
        return result
    }

    private func terminalColor(_ kind: TerminalBuffer.Kind) -> Color {
        switch kind {
        case .command: return .white
        case .output: return Color(white: 0.85)
        case .notice: return .cyan
        case .success: return .green
        case .failure: return .red
        }
    }

    // MARK: - 确认框文案

    private var deployConfirmMessage: String {
        guard let server = selectedServer else { return "" }
        let listen = listenPort.trimmingCharacters(in: .whitespaces)
        let targetAddress = target.trimmingCharacters(in: .whitespaces)
        let targetPortText = targetPort.trimmingCharacters(in: .whitespaces)
        var lines = [
            "将在服务器「\(server.displayName)」（\(server.host):\(String(server.port))）"
                + "上以 root 执行部署：",
            "模式：\(mode.displayName)",
            "监听端口：\(listen)",
            "目标：\(targetAddress):\(targetPortText)",
        ]
        if mode == .relay {
            lines.append("协议：\(relayProtocol.displayName)")
        }
        lines.append("若该监听端口已有部署，将被覆盖/更新。取消则不执行。")
        return lines.joined(separator: "\n")
    }

    private var uninstallConfirmMessage: String {
        guard let server = selectedServer else { return "" }
        return "将卸载服务器「\(server.displayName)」（\(server.host):\(String(server.port))）"
            + "上的中转+反代全部部署，只删本项目的文件和服务，其它文件不动；"
            + "相关监听端口将停止转发。此操作不可恢复，需要时重新一键部署即可。"
            + "取消则不执行。"
    }

    // MARK: - 操作

    private func deployTapped() {
        let problems = RelayCommand.validate(config)
        guard problems.isEmpty else {
            copyAlert = "参数不完整，未部署：\n"
                + problems.joined(separator: "\n")
            return
        }
        message = nil
        showDeployConfirm = true
    }

    private func copyInstallCommand() {
        let problems = RelayCommand.validate(config)
        guard problems.isEmpty else {
            copyAlert = "参数不完整，未复制：\n"
                + problems.joined(separator: "\n")
            return
        }
        UIPasteboard.general.string = RelayCommand.installCommand(config)
        copyAlert = "部署命令已复制：在入口机终端以 root 粘贴运行即可。"
            + "复制成功只说明已进剪贴板，不代表参数正确，请核对监听"
            + "端口与目标。命令不含 SSH 密码/私钥等凭据，但含目标"
            + "地址；剪贴板可被其他 App 读取，粘贴后留意。"
    }

    /// 执行入口：已记录指纹直接跑，但把已记录公钥作为期望公钥
    /// 传给执行连接同连接核对（不一致时 SSH 层阻断、不发凭据）；
    /// 首次连接先无凭据探指纹，弹确认框，确认的公钥原样传给
    /// 执行连接核对后才发凭据。
    private func startRun(server: ServerProfile, command: String, title: String,
                          commandTimeoutSeconds: Int) {
        guard !isBusy else { return }
        if let error = server.validationError {
            message = error
            return
        }
        message = nil
        if let stored = HostKeyStore.storedKey(host: server.host,
                                               port: server.port) {
            run(server: server, command: command, title: title,
                commandTimeoutSeconds: commandTimeoutSeconds,
                resetTerminal: true, expectedHostKey: stored)
            return
        }
        isProbingTrust = true
        terminal = TerminalBuffer()
        terminal.appendLine("【\(title)】\(server.displayName)（\(server.host):\(String(server.port))）",
                            kind: .notice)
        terminal.appendLine("首次连接：先获取服务器指纹（不发送凭据）…", kind: .notice)
        runTask = Task { @MainActor in
            let probe = await SSHService.probeHostKey(server: server)
            isProbingTrust = false
            runTask = nil
            switch probe {
            case .success(.firstSeen(let fingerprint, let publicKey, _)):
                pendingTrust = PendingTrust(server: server, command: command,
                                            title: title,
                                            commandTimeoutSeconds:
                                                commandTimeoutSeconds,
                                            fingerprint: fingerprint,
                                            publicKey: publicKey)
            case .success(.matched):
                // 探指纹期间别处已记录指纹：以已记录公钥为期望
                // 公钥执行，SSH 层同连接核对；记录已被清则不执行
                if let stored = HostKeyStore.storedKey(
                    host: server.host, port: server.port) {
                    run(server: server, command: command, title: title,
                        commandTimeoutSeconds: commandTimeoutSeconds,
                        resetTerminal: false, expectedHostKey: stored)
                } else {
                    terminal.appendLine("✗ 指纹记录已失效，未发送凭据、未执行，请重试。",
                                        kind: .failure)
                    message = "未成功，未生成历史日志（终端输出保留在上方）"
                }
            case .success(.mismatched(let stored, let presented, _)):
                terminal.appendLine("✗ 服务器指纹不一致，已阻断，未发送凭据。\n"
                                    + "已记录：\(stored)\n本次出示：\(presented)",
                                    kind: .failure)
                message = "未成功，未生成历史日志（终端输出保留在上方）"
            case .failure(let failure):
                terminal.appendLine("✗ \(failure.message)", kind: .failure)
                message = "未成功，未生成历史日志（终端输出保留在上方）"
            }
        }
    }

    private func run(server: ServerProfile, command: String, title: String,
                     commandTimeoutSeconds: Int,
                     resetTerminal: Bool, expectedHostKey: String) {
        guard !isRunning else { return }
        isRunning = true
        if resetTerminal {
            terminal = TerminalBuffer()
            terminal.appendLine("【\(title)】\(server.displayName)（\(server.host):\(String(server.port))）",
                                kind: .notice)
        }
        terminal.appendCommand(command)
        runTask = Task { @MainActor in
            var succeeded = false
            for await event in SSHService.run(
                server: server, command: command,
                expectedHostKey: expectedHostKey,
                commandTimeoutSeconds: commandTimeoutSeconds) {
                switch event {
                case .log(let text):
                    terminal.appendOutput(text)
                case .notice(let text):
                    terminal.appendLine(text, kind: .notice)
                case .finished:
                    succeeded = true
                    terminal.appendLine("✓ 完成：命令执行成功（退出码 0）。",
                                        kind: .success)
                    if title.hasPrefix("一键部署") {
                        let listen = listenPort
                            .trimmingCharacters(in: .whitespaces)
                        clientAddress = "\(server.host):\(listen)"
                        terminal.appendLine(
                            "客户端地址（检测到的地址，请核对；NAT/映射"
                            + "端口/IPv6 可能不同）：\(server.host):\(listen)"
                            + "（SNI/Host 保持不变）", kind: .success)
                    }
                case .failed(let text):
                    terminal.appendLine("✗ 失败：\(text)", kind: .failure)
                }
            }
            isRunning = false
            runTask = nil
            if succeeded {
                saveTerminalLog(server: server, title: title)
            } else {
                message = "未成功，未生成历史日志（终端输出保留在上方）"
            }
        }
    }

    /// 终端日志存入历史「中转部署」类（部署/查看状态/卸载仅成功时调用）。
    private func saveTerminalLog(server: ServerProfile, title: String) {
        guard !terminal.isEmpty else { return }
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyy-MM-dd HH:mm:ss"
        let report = """
        # 中转部署日志

        - 操作：\(title)
        - 服务器：\(server.displayName)（\(server.host):\(String(server.port))）
        - 时间：\(formatter.string(from: Date()))

        \(terminal.plainText)
        """
        if historyStore.save(report: report, category: .relay) != nil {
            message = "日志已存入历史（中转部署）"
        }
    }
}
