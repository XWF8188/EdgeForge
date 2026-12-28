import SwiftUI
import UIKit

/// 中转/自建反代一键部署：选入口机（SSH）→ 填参数 → 一键部署/查看状态/卸载，
/// 也可以只复制命令自己去终端跑。部署脚本 relay.sh 在服务器上运行，
/// 需要 root，支持 Debian/Ubuntu/Alpine、amd64/arm64。
struct RelayView: View {
    @EnvironmentObject private var serverStore: ServerStore

    @State private var selectedServerID: UUID?
    @State private var mode: RelayCommand.Mode = .relay
    @AppStorage("relay.listenPort") private var listenPort = ""
    @AppStorage("relay.target") private var target = ""
    @AppStorage("relay.targetPort") private var targetPort = "443"
    @State private var relayProtocol: RelayCommand.RelayProtocol = .both

    @State private var logText = ""
    @State private var isRunning = false
    @State private var runTask: Task<Void, Never>?
    @State private var showUninstallConfirm = false
    @State private var message: String?

    private var selectedServer: ServerProfile? {
        serverStore.servers.first { $0.id == selectedServerID }
            ?? serverStore.servers.first
    }

    private var config: RelayCommand.Config {
        RelayCommand.Config(mode: mode, listenPort: listenPort, target: target,
                            targetPort: targetPort, relayProtocol: relayProtocol)
    }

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
                                Text("\(server.displayName)（\(server.host):\(server.port)）")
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
                        TextField(mode == .reverse ? "443" : "如 20000", text: $listenPort)
                            .keyboardType(.numberPad)
                            .multilineTextAlignment(.trailing)
                            .frame(maxWidth: 140)
                    }
                    HStack {
                        Text(mode == .reverse ? "目标 CF 优选 IP" : "目标节点地址")
                        Spacer()
                        TextField(mode == .reverse ? "优选测出的 IP" : "IP 或域名",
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
                        TextField("443", text: $targetPort)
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
                        Button("断开（脚本可能已在服务器上运行）", role: .destructive) {
                            runTask?.cancel()
                        }
                    } else {
                        Button("一键部署到所选服务器") {
                            deployTapped()
                        }
                        .font(.headline)
                        .disabled(selectedServer == nil)
                        Button("查看部署状态") {
                            runOnSelected(command: RelayCommand.statusCommand,
                                          title: "查看部署状态")
                        }
                        .disabled(selectedServer == nil)
                        Button("卸载全部部署", role: .destructive) {
                            showUninstallConfirm = true
                        }
                        .disabled(selectedServer == nil)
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

                if !logText.isEmpty {
                    Section("执行日志") {
                        Text(logText)
                            .font(.footnote.monospaced())
                            .textSelection(.enabled)
                        Button {
                            UIPasteboard.general.string = logText
                            message = "日志已复制"
                        } label: {
                            Label("复制日志", systemImage: "doc.on.doc")
                        }
                    }
                }
            }
            .navigationTitle("中转 / 反代部署")
            .alert("确认卸载？", isPresented: $showUninstallConfirm) {
                Button("取消", role: .cancel) {}
                Button("卸载", role: .destructive) {
                    runOnSelected(command: RelayCommand.uninstallCommand,
                                  title: "卸载全部部署")
                }
            } message: {
                Text("将卸载所选服务器上的中转+反代全部部署，"
                     + "只删本项目的文件和服务，其它文件不动。此操作不可恢复，"
                     + "需要时重新一键部署即可。")
            }
            .onAppear {
                if selectedServerID == nil {
                    selectedServerID = serverStore.servers.first?.id
                }
            }
        }
    }

    private func deployTapped() {
        let problems = RelayCommand.validate(config)
        guard problems.isEmpty else {
            message = problems.joined(separator: "\n")
            return
        }
        message = nil
        runOnSelected(command: RelayCommand.installCommand(config),
                      title: "一键部署（\(mode.displayName)）")
    }

    private func copyInstallCommand() {
        let problems = RelayCommand.validate(config)
        guard problems.isEmpty else {
            message = problems.joined(separator: "\n")
            return
        }
        UIPasteboard.general.string = RelayCommand.installCommand(config)
        message = "部署命令已复制：在入口机终端以 root 粘贴运行即可。"
    }

    private func runOnSelected(command: String, title: String) {
        guard let server = selectedServer, !isRunning else { return }
        if let error = server.validationError {
            message = error
            return
        }
        isRunning = true
        logText = "【\(title)】\(server.displayName)（\(server.host):\(server.port)）\n"
        runTask = Task { @MainActor in
            for await event in SSHService.run(server: server, command: command) {
                switch event {
                case .log(let text):
                    logText += text
                case .notice(let text):
                    logText += text + "\n"
                case .finished:
                    logText += "\n【完成】命令执行成功（退出码 0）。\n"
                case .failed(let text):
                    logText += "\n【失败】\(text)\n"
                }
            }
            isRunning = false
            runTask = nil
        }
    }
}
