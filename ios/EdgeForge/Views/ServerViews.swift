import SwiftUI
import UIKit

/// 服务器管理：列表（含连通性三层状态）、增删改。
/// 密码/私钥/口令只进 Keychain，编辑页不回显已存凭据
/// （留空 = 不改，勾选清除才删）。
/// 安全规矩：删除服务器、忘记指纹、首次信任指纹、覆盖/清除
/// 已存凭据、改地址（清指纹记录）都先弹确认框写清对象与后果，
/// 取消不执行。
struct ServerListView: View {
    @EnvironmentObject private var serverStore: ServerStore
    @EnvironmentObject private var statusStore: ServerStatusStore
    @State private var editingServer: ServerProfile?
    @State private var isAdding = false
    @State private var serverPendingDelete: ServerProfile?

    var body: some View {
        List {
            if serverStore.servers.isEmpty {
                Text("还没有服务器，点右上角 + 添加入口机。")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            ForEach(serverStore.servers) { server in
                VStack(alignment: .leading, spacing: 6) {
                    Button {
                        editingServer = server
                    } label: {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(server.displayName)
                                .foregroundStyle(.primary)
                            Text("\(server.username)@\(server.host):\(String(server.port))"
                                 + " · \(credentialSummary(server))")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    ServerStatusRowView(server: server)
                }
                .swipeActions {
                    Button(role: .destructive) {
                        serverPendingDelete = server
                    } label: {
                        Label("删除", systemImage: "trash")
                    }
                }
            }
        }
        .navigationTitle("服务器")
        .toolbar {
            ToolbarItemGroup(placement: .topBarTrailing) {
                Button {
                    statusStore.checkAll(serverStore.servers, force: true)
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
                .accessibilityLabel("重新检测全部服务器")
                Button {
                    isAdding = true
                } label: {
                    Image(systemName: "plus")
                }
                .accessibilityLabel("添加服务器")
            }
        }
        .sheet(isPresented: $isAdding) {
            ServerEditView(server: nil)
        }
        .sheet(item: $editingServer) { server in
            ServerEditView(server: server)
        }
        .alert("删除服务器？", isPresented: Binding(
            get: { serverPendingDelete != nil },
            set: { if !$0 { serverPendingDelete = nil } }
        )) {
            Button("取消", role: .cancel) { serverPendingDelete = nil }
            Button("删除", role: .destructive) {
                if let server = serverPendingDelete {
                    statusStore.forget(server.id)
                    serverStore.delete(server)
                }
                serverPendingDelete = nil
            }
        } message: {
            if let server = serverPendingDelete {
                Text("将删除「\(server.displayName)」（\(server.host):\(String(server.port))）"
                     + "的本地记录、Keychain 里保存的密码/私钥/口令"
                     + "与已记录的服务器指纹。此操作不可恢复；"
                     + "服务器本身与已部署的中转/反代不受影响。")
            }
        }
        .onAppear {
            // 进服务器页测一次（不后台轮询；15 秒内刚测过的不重测）
            statusStore.checkAll(serverStore.servers)
        }
    }

    private func credentialSummary(_ server: ServerProfile) -> String {
        let hasPassword = !(KeychainStore.password(for: server.id) ?? "").isEmpty
        let hasKey = !(KeychainStore.privateKey(for: server.id) ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        switch (hasPassword, hasKey) {
        case (true, true): return "密码+私钥"
        case (true, false): return "密码登录"
        case (false, true): return "私钥登录"
        case (false, false): return "未存凭据"
        }
    }
}

/// 一台服务器的连通性状态行：TCP / SSH 指纹 / 认证三层分开，
/// 认证成功后补系统信息（发行版/内核/架构/主机名/运行时间）与
/// CPU/内存/硬盘/负载，带检测时间，可手动刷新。
private struct ServerStatusRowView: View {
    @EnvironmentObject private var statusStore: ServerStatusStore
    let server: ServerProfile
    @State private var showTrustConfirm = false

    private var state: ServerCheckState? {
        statusStore.state(for: server.id)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            if let state {
                tcpLine(state.tcp)
                handshakeLine(state.handshake)
                authLine(state.auth)
                metricsLines(state.metrics)
                HStack(spacing: 8) {
                    if let checkedAt = state.checkedAt {
                        Text("检测于 \(checkedAt.formatted(date: .omitted, time: .standard))")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    if state.isChecking {
                        ProgressView()
                            .controlSize(.mini)
                        Text("检测中…")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    refreshButton(isChecking: state.isChecking)
                }
            } else {
                HStack(spacing: 8) {
                    Text("尚未检测")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    refreshButton(isChecking: false)
                }
            }
        }
        .alert("首次连接，确认信任该指纹？", isPresented: $showTrustConfirm) {
            Button("取消", role: .cancel) {}
            Button("确认信任并检测") {
                statusStore.confirmFingerprint(server)
            }
        } message: {
            if case .awaitingConfirmation(let fingerprint) = state?.handshake {
                Text("服务器「\(server.displayName)」（\(server.host):\(String(server.port))）"
                     + "的指纹：\n\(fingerprint)\n"
                     + "请先与服务器上 ssh-keygen 显示的指纹核对一致再确认。"
                     + "确认后将记录该指纹，并发送已保存的凭据认证一次；"
                     + "取消则不记录、不发送凭据。")
            }
        }
    }

    private func refreshButton(isChecking: Bool) -> some View {
        Button {
            statusStore.check(server)
        } label: {
            Label("刷新", systemImage: "arrow.clockwise")
                .font(.caption)
        }
        .buttonStyle(.borderless)
        .disabled(isChecking)
    }

    @ViewBuilder
    private func tcpLine(_ tcp: TCPCheckResult) -> some View {
        switch tcp {
        case .pending:
            statusText("TCP：等待检测", color: .secondary)
        case .reachable(let milliseconds):
            statusText("TCP：可达 · \(milliseconds) ms", color: .green)
        case .timedOut(let message):
            statusText("TCP：超时 — \(message)", color: .red)
        case .unreachable(let message):
            statusText("TCP：不可达 — \(message)", color: .red)
        }
    }

    @ViewBuilder
    private func handshakeLine(_ handshake: HandshakeCheckResult) -> some View {
        switch handshake {
        case .pending:
            statusText("SSH 握手：等待检测", color: .secondary)
        case .notAttempted(let message):
            statusText("SSH 握手：\(message)", color: .secondary)
        case .matched(let fingerprint, let milliseconds):
            statusText("SSH 指纹：已核对一致"
                       + (milliseconds.map { " · 握手 \($0) ms" } ?? "")
                       + "\n\(fingerprint)", color: .green, monospaced: true)
        case .awaitingConfirmation(let fingerprint):
            VStack(alignment: .leading, spacing: 4) {
                statusText("SSH 指纹：首次连接，尚未信任（未发送凭据）\n\(fingerprint)",
                           color: .orange, monospaced: true)
                HStack(spacing: 12) {
                    Button("确认信任…") { showTrustConfirm = true }
                        .font(.caption.bold())
                    Button("拒绝", role: .destructive) {
                        statusStore.rejectFingerprint(server)
                    }
                    .font(.caption)
                }
                .buttonStyle(.borderless)
            }
        case .mismatched(let stored, let presented):
            statusText("⚠️ SSH 指纹不一致，已阻断，未发送凭据\n"
                       + "已记录：\(stored)\n本次出示：\(presented)\n"
                       + "若服务器确实重装/换过 host key，在编辑页忘记指纹后重测；"
                       + "否则可能有人冒充服务器，不要继续。",
                       color: .red, monospaced: true)
        case .failed(let message):
            statusText("SSH 握手：失败 — \(message)", color: .red)
        }
    }

    @ViewBuilder
    private func authLine(_ auth: AuthCheckResult) -> some View {
        switch auth {
        case .pending:
            statusText("认证：等待检测", color: .secondary)
        case .notAttempted(let message):
            statusText("认证：\(message)", color: .secondary)
        case .succeeded(let kindName):
            statusText("认证：成功（\(kindName)）", color: .green)
        case .failed(let message):
            statusText("认证：失败 — \(message)", color: .red)
        }
    }

    @ViewBuilder
    private func metricsLines(_ metrics: MetricsCheckResult) -> some View {
        switch metrics {
        case .idle:
            EmptyView()
        case .collecting:
            statusText("状态采集中…", color: .secondary)
        case .loaded(let values):
            if let systemText = values.systemText {
                statusText(systemText, color: .primary)
            }
            if let hostText = values.hostText {
                statusText(hostText, color: .secondary)
            }
            statusText("\(values.cpuText) · \(values.loadText)", color: .primary)
            statusText("\(values.memoryText) · \(values.diskText)", color: .primary)
        case .failed(let message):
            statusText("基本状态：\(message)", color: .secondary)
        }
    }

    private func statusText(_ text: String, color: Color,
                            monospaced: Bool = false) -> some View {
        SelectableTextView(
            plainText: text,
            font: monospaced
                ? .monospacedScaled(.caption2)
                : .preferredFont(forTextStyle: .caption1),
            textColor: UIColor(color),
            isScrollEnabled: false,
            contentInset: .zero)
    }
}

struct ServerEditView: View {
    @EnvironmentObject private var serverStore: ServerStore
    @EnvironmentObject private var statusStore: ServerStatusStore
    @Environment(\.dismiss) private var dismiss

    /// nil = 新增
    let server: ServerProfile?

    @State private var name = ""
    @State private var host = ""
    @State private var portText = "22"
    @State private var username = "root"
    @State private var authPriority: SSHAuthPriority = .privateKeyFirst

    @State private var password = ""
    @State private var clearPassword = false
    @State private var privateKey = ""
    @State private var clearPrivateKey = false
    @State private var passphrase = ""
    @State private var clearPassphrase = false

    @State private var errorMessage: String?
    @State private var fingerprintForgotten = false
    @State private var showForgetFingerprintConfirm = false
    @State private var showSaveConfirm = false
    @State private var pendingSecurityChanges: [String] = []

    private var draftID: UUID { server?.id ?? newID }
    @State private var newID = UUID()

    private var hasSavedPassword: Bool {
        guard let server else { return false }
        return !(KeychainStore.password(for: server.id) ?? "").isEmpty
    }

    private var hasSavedPrivateKey: Bool {
        guard let server else { return false }
        return !(KeychainStore.privateKey(for: server.id) ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    private var hasSavedPassphrase: Bool {
        guard let server else { return false }
        return !(KeychainStore.privateKeyPassphrase(for: server.id) ?? "").isEmpty
    }

    private var storedFingerprint: String? {
        guard let server,
              let stored = HostKeyStore.storedKey(host: server.host, port: server.port)
        else { return nil }
        return HostKeyStore.fingerprint(ofOpenSSHPublicKey: stored)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("服务器") {
                    TextField("名称（可空）", text: $name)
                    TextField("主机 IP 或域名", text: $host)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    HStack {
                        Text("SSH 端口")
                        Spacer()
                        TextField("22", text: $portText)
                            .keyboardType(.numberPad)
                            .multilineTextAlignment(.trailing)
                            .frame(maxWidth: 100)
                    }
                    TextField("用户名（部署需要 root）", text: $username)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    Picker("登录顺序", selection: $authPriority) {
                        ForEach(SSHAuthPriority.allCases, id: \.self) { priority in
                            Text(priority.displayName).tag(priority)
                        }
                    }
                }

                Section("密码登录") {
                    SecureField(hasSavedPassword ? "已保存，留空不改" : "SSH 密码",
                                text: $password)
                    if hasSavedPassword {
                        Toggle("清除已保存密码", isOn: $clearPassword)
                    }
                }

                Section("私钥登录（OpenSSH 格式）") {
                    TextEditor(text: $privateKey)
                        .font(.footnote.monospaced())
                        .frame(minHeight: 100)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    Text(hasSavedPrivateKey
                         ? "已保存私钥，留空不改；粘贴新私钥则覆盖。支持 Ed25519/ECDSA/RSA。"
                         : "粘贴 -----BEGIN OPENSSH PRIVATE KEY----- 私钥，"
                           + "支持 Ed25519/ECDSA/RSA。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    if hasSavedPrivateKey {
                        Toggle("清除已保存私钥", isOn: $clearPrivateKey)
                    }
                    SecureField(hasSavedPassphrase ? "私钥口令已保存，留空不改"
                                : "私钥口令（无口令留空）",
                                text: $passphrase)
                    if hasSavedPassphrase {
                        Toggle("清除已保存口令", isOn: $clearPassphrase)
                    }
                }

                if storedFingerprint != nil || fingerprintForgotten {
                    Section("服务器指纹（TOFU）") {
                        if fingerprintForgotten {
                            Text("已忘记，下次连接将重新确认指纹。")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        } else if let storedFingerprint {
                            Text(storedFingerprint)
                                .font(.footnote.monospaced())
                            Button("忘记已记录指纹…", role: .destructive) {
                                showForgetFingerprintConfirm = true
                            }
                            Text("仅在服务器重装/换 host key 后使用；"
                                 + "指纹无故变化可能是有人冒充服务器。")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                    }
                }

                if let errorMessage {
                    Section {
                        Text(errorMessage)
                            .font(.footnote)
                            .foregroundStyle(.red)
                    }
                }

                Section {
                    Text("密码/私钥/口令只存手机 Keychain，不进备份文件、不上传。"
                         + "密码与私钥可同时保存，部署时第一种被拒绝自动试第二种；"
                         + "保存后自动检测连通性，检测只试优先凭据一次。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            }
            .navigationTitle(server == nil ? "添加服务器" : "编辑服务器")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存") { saveTapped() }
                }
            }
            .alert("忘记已记录指纹？", isPresented: $showForgetFingerprintConfirm) {
                Button("取消", role: .cancel) {}
                Button("忘记指纹", role: .destructive) {
                    if let server {
                        HostKeyStore.forget(host: server.host, port: server.port)
                        fingerprintForgotten = true
                    }
                }
            } message: {
                if let server, let storedFingerprint {
                    Text("将忘记「\(server.displayName)」（\(server.host):\(String(server.port))）"
                         + "已记录的指纹：\n\(storedFingerprint)\n"
                         + "下次连接时将重新确认新指纹，确认前不会发送凭据。"
                         + "若指纹是无故变化的，可能是有人冒充服务器，不要忘记。")
                }
            }
            .alert("确认保存这些安全变更？", isPresented: $showSaveConfirm) {
                Button("取消", role: .cancel) {}
                Button("确认保存", role: .destructive) { performSave() }
            } message: {
                Text(pendingSecurityChanges.joined(separator: "\n")
                     + "\n旧凭据/旧指纹记录将被覆盖或清除，不可恢复。取消则不保存。")
            }
            .onAppear {
                if let server {
                    name = server.name
                    host = server.host
                    portText = String(server.port)
                    username = server.username
                    authPriority = server.authPriority
                }
            }
        }
    }

    /// 本次保存涉及的安全变更清单（覆盖/清除凭据、改地址清指纹）；
    /// 非空时先弹确认框，确认后才真正保存。
    private func securityChanges() -> [String] {
        guard let server else { return [] }
        var changes: [String] = []
        let trimmedHost = host.trimmingCharacters(in: .whitespaces)
        let port = Int(portText.trimmingCharacters(in: .whitespaces)) ?? server.port
        if trimmedHost.lowercased() != server.host.lowercased() || port != server.port {
            changes.append("· 服务器地址将从 \(server.host):\(String(server.port)) "
                           + "改为 \(trimmedHost):\(port)，旧地址的指纹记录将被清除，"
                           + "新地址首次连接需重新确认指纹")
        }
        if clearPassword && hasSavedPassword {
            changes.append("· 清除已保存的 SSH 密码")
        } else if !password.isEmpty && hasSavedPassword {
            changes.append("· 用新密码覆盖已保存的 SSH 密码")
        }
        let hasNewKey = !privateKey
            .trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        if clearPrivateKey && hasSavedPrivateKey {
            changes.append("· 清除已保存的私钥与私钥口令")
        } else if hasNewKey && hasSavedPrivateKey {
            changes.append("· 用新私钥覆盖已保存的私钥")
        }
        if !clearPrivateKey {
            if clearPassphrase && hasSavedPassphrase {
                changes.append("· 清除已保存的私钥口令")
            } else if !passphrase.isEmpty && hasSavedPassphrase {
                changes.append("· 用新口令覆盖已保存的私钥口令")
            }
        }
        return changes
    }

    private func saveTapped() {
        let changes = securityChanges()
        if changes.isEmpty {
            performSave()
        } else {
            pendingSecurityChanges = changes
            showSaveConfirm = true
        }
    }

    private func performSave() {
        guard let port = Int(portText.trimmingCharacters(in: .whitespaces)) else {
            errorMessage = "SSH 端口须为 1-65535 的数字"
            return
        }
        var profile = ServerProfile(
            id: draftID,
            name: name.trimmingCharacters(in: .whitespaces),
            host: host.trimmingCharacters(in: .whitespaces),
            port: port,
            username: username.trimmingCharacters(in: .whitespaces),
            authPriority: authPriority
        )
        if let error = profile.validationError {
            errorMessage = error
            return
        }
        profile.id = draftID

        // 凭据先写 Keychain，写失败就不保存服务器，避免存了个登不上的条目
        var credentialOK = true
        if clearPassword {
            credentialOK = KeychainStore.savePassword("", for: draftID) && credentialOK
        } else if !password.isEmpty {
            credentialOK = KeychainStore.savePassword(password, for: draftID) && credentialOK
        }
        if clearPrivateKey {
            credentialOK = KeychainStore.savePrivateKey("", for: draftID) && credentialOK
            credentialOK = KeychainStore.savePrivateKeyPassphrase("", for: draftID)
                && credentialOK
        } else if !privateKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            credentialOK = KeychainStore.savePrivateKey(privateKey, for: draftID)
                && credentialOK
        }
        if !clearPrivateKey {
            if clearPassphrase {
                credentialOK = KeychainStore.savePrivateKeyPassphrase("", for: draftID)
                    && credentialOK
            } else if !passphrase.isEmpty {
                credentialOK = KeychainStore.savePrivateKeyPassphrase(passphrase,
                                                                     for: draftID)
                    && credentialOK
            }
        }
        guard credentialOK else {
            errorMessage = "凭据写入 Keychain 失败，未保存。请重试。"
            return
        }

        if server == nil {
            serverStore.add(profile)
        } else {
            serverStore.update(profile)
        }
        // 保存后自动测一次（首次指纹会停在待确认，不发凭据）
        statusStore.check(profile)
        dismiss()
    }
}
