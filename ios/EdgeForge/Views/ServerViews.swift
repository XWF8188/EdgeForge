import SwiftUI

/// 服务器管理：列表、增删改。密码/私钥/口令只进 Keychain，
/// 编辑页不回显已存凭据（留空 = 不改，勾选清除才删）。
struct ServerListView: View {
    @EnvironmentObject private var serverStore: ServerStore
    @State private var editingServer: ServerProfile?
    @State private var isAdding = false

    var body: some View {
        List {
            if serverStore.servers.isEmpty {
                Text("还没有服务器，点右上角 + 添加入口机。")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            ForEach(serverStore.servers) { server in
                Button {
                    editingServer = server
                } label: {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(server.displayName)
                            .foregroundStyle(.primary)
                        Text("\(server.username)@\(server.host):\(server.port)"
                             + " · \(credentialSummary(server))")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                .swipeActions {
                    Button(role: .destructive) {
                        serverStore.delete(server)
                    } label: {
                        Label("删除", systemImage: "trash")
                    }
                }
            }
        }
        .navigationTitle("服务器")
        .toolbar {
            Button {
                isAdding = true
            } label: {
                Image(systemName: "plus")
            }
        }
        .sheet(isPresented: $isAdding) {
            ServerEditView(server: nil)
        }
        .sheet(item: $editingServer) { server in
            ServerEditView(server: server)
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

struct ServerEditView: View {
    @EnvironmentObject private var serverStore: ServerStore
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

                if let storedFingerprint {
                    Section("服务器指纹（TOFU）") {
                        Text(storedFingerprint)
                            .font(.footnote.monospaced())
                        if fingerprintForgotten {
                            Text("已忘记，下次连接将重新记录。")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        } else {
                            Button("忘记已记录指纹", role: .destructive) {
                                if let server {
                                    HostKeyStore.forget(host: server.host,
                                                        port: server.port)
                                    fingerprintForgotten = true
                                }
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
                         + "密码与私钥可同时保存，第一种被拒绝自动试第二种。")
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
                    Button("保存") { save() }
                }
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

    private func save() {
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
        dismiss()
    }
}
