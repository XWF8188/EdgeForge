import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// 口令输入框带眼睛显示/隐藏。
struct PassphraseField: View {
    let title: String
    @Binding var text: String
    @State private var visible = false

    var body: some View {
        HStack {
            if visible {
                TextField(title, text: $text)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
            } else {
                SecureField(title, text: $text)
            }
            Button {
                visible.toggle()
            } label: {
                Image(systemName: visible ? "eye.slash" : "eye")
                    .foregroundStyle(.secondary)
            }
            .buttonStyle(.plain)
            .accessibilityLabel(visible ? "隐藏口令" : "显示口令")
        }
    }
}

/// 备份与恢复入口（设置页折叠组内）：导出加密备份（口令）、从备份恢复。
/// 恢复选文件用 UIKit UIDocumentPicker（不用 SwiftUI
/// fileImporter，ArgoSSH 真机踩过点不了文件的坑）。
/// 覆盖恢复前二次确认写清后果；口令错误明确报错不覆盖。
struct BackupSectionView: View {
    @EnvironmentObject private var serverStore: ServerStore
    @State private var showExport = false
    @State private var showPicker = false
    @State private var pendingData: Data?
    @State private var pendingPayload: BackupService.Payload?
    @State private var restorePassphrase = ""
    @State private var showRestorePassphrase = false
    @State private var showOverwriteConfirm = false
    @State private var alertMessage: String?
    @State private var isDecrypting = false

    var body: some View {
        Group {
            Button {
                showExport = true
            } label: {
                Label("导出加密备份", systemImage: "lock.doc")
            }
            Button {
                showPicker = true
            } label: {
                Label(isDecrypting ? "解密中…" : "从备份恢复",
                      systemImage: "arrow.counterclockwise.doc")
            }
            .disabled(isDecrypting)
            Text("备份含服务器列表、设置、SSH 密码/私钥与已信任的 "
                 + "host key 指纹（公钥），口令加密（PBKDF2 60 万次 "
                 + "+ AES-GCM），明文不导出、不落临时文件。口令丢了"
                 + "备份无法恢复，请妥善保管。")
                .font(.footnote)
                .foregroundStyle(.secondary)
        }
        .sheet(isPresented: $showExport) {
            ExportBackupView()
                .environmentObject(serverStore)
        }
        .sheet(isPresented: $showPicker) {
            DocumentPicker { data in
                showPicker = false
                if let data {
                    pendingData = data
                    restorePassphrase = ""
                    showRestorePassphrase = true
                }
            } onError: { message in
                showPicker = false
                alertMessage = message
            }
        }
        .sheet(isPresented: $showRestorePassphrase) {
            NavigationStack {
                Form {
                    Section {
                        PassphraseField(title: "备份口令",
                                        text: $restorePassphrase)
                        Text("输入导出备份时设置的口令。口令错误不会覆盖任何现有数据。")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                    Section {
                        Button("解密") {
                            showRestorePassphrase = false
                            decryptPending()
                        }
                        .font(.headline)
                    }
                }
                .navigationTitle("输入备份口令")
                .toolbar {
                    Button("取消") {
                        pendingData = nil
                        restorePassphrase = ""
                        showRestorePassphrase = false
                    }
                }
            }
            .presentationDetents([.medium])
        }
        .alert("确认覆盖恢复？", isPresented: $showOverwriteConfirm) {
            Button("取消", role: .cancel) {
                pendingPayload = nil
                pendingData = nil
            }
            Button("覆盖恢复", role: .destructive) {
                if let payload = pendingPayload {
                    do {
                        let report = try BackupService.apply(
                            payload: payload, serverStore: serverStore)
                        alertMessage = "恢复完成并逐项核对通过："
                            + "\(report.serverCount) 台服务器、"
                            + "\(report.credentialCount) 组凭据、"
                            + "\(report.settingCount) 项设置、"
                            + "\(report.hostKeyCount) 把 host key"
                            + "（备份导出于 \(payload.exportedAt)，"
                            + "App 版本 \(payload.appVersion)）。"
                    } catch {
                        alertMessage = (error as? LocalizedError)?
                            .errorDescription ?? "恢复失败，未报成功"
                    }
                }
                pendingPayload = nil
                pendingData = nil
            }
        } message: {
            if let payload = pendingPayload {
                Text("将用备份覆盖当前全部服务器（\(serverStore.servers.count) 台"
                     + " → \(payload.servers.count) 台）、SSH 凭据与设置，"
                     + "当前数据不可恢复。备份导出于 \(payload.exportedAt)。"
                     + "取消则不覆盖。")
            }
        }
        .alert("提示", isPresented: Binding(
            get: { alertMessage != nil },
            set: { if !$0 { alertMessage = nil } }
        )) {
            Button("好", role: .cancel) { alertMessage = nil }
        } message: {
            Text(alertMessage ?? "")
        }
    }

    private func decryptPending() {
        guard let data = pendingData, !isDecrypting else { return }
        let passphrase = restorePassphrase
        restorePassphrase = ""
        isDecrypting = true
        // PBKDF2 后台派生，主线程不卡；完成前按钮禁用防重复
        Task { @MainActor in
            do {
                pendingPayload = try await BackupService.decryptAsync(
                    data: data, passphrase: passphrase)
                isDecrypting = false
                showOverwriteConfirm = true
            } catch {
                isDecrypting = false
                pendingData = nil
                alertMessage = (error as? LocalizedError)?.errorDescription
                    ?? "恢复失败，未覆盖任何数据"
            }
        }
    }
}

private struct ExportBackupView: View {
    @EnvironmentObject private var serverStore: ServerStore
    @Environment(\.dismiss) private var dismiss
    @State private var passphrase = ""
    @State private var confirmPassphrase = ""
    @State private var exportURL: URL?
    @State private var errorMessage: String?
    @State private var showGenerateConfirm = false
    @State private var showShare = false
    @State private var isGenerating = false

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    PassphraseField(title: "备份口令", text: $passphrase)
                    PassphraseField(title: "再输一次口令", text: $confirmPassphrase)
                    if !passphrase.isEmpty && passphrase.count < 8 {
                        Text("口令偏弱：少于 8 位容易被离线猜解，"
                             + "备份含 SSH 密码/私钥，建议至少 8 位"
                             + "并混合字母数字。")
                            .font(.footnote)
                            .foregroundStyle(.orange)
                    }
                    Text("备份含 \(serverStore.servers.count) 台服务器、设置、"
                         + "SSH 密码/私钥与 host key 指纹，口令加密导出；"
                         + "文件名只带日期、不带服务器信息。口令丢了无法恢复。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    if let errorMessage {
                        Text(errorMessage)
                            .font(.footnote)
                            .foregroundStyle(.red)
                    }
                }
                Section {
                    if let exportURL {
                        ShareLink(item: exportURL) {
                            Label("分享/保存备份文件",
                                  systemImage: "square.and.arrow.up")
                        }
                    } else {
                        Button(isGenerating ? "生成中…" : "生成加密备份") {
                            // 输完口令先跳对话框确认，再生成并分享。
                            errorMessage = nil
                            if passphrase.isEmpty {
                                errorMessage = "口令不能为空"
                            } else if passphrase != confirmPassphrase {
                                errorMessage = "两次口令不一致"
                            } else {
                                showGenerateConfirm = true
                            }
                        }
                        .font(.headline)
                        .disabled(isGenerating)
                    }
                }
            }
            .onDisappear {
                // 临时加密文件用后删，不在临时目录留副本。
                if let exportURL {
                    try? FileManager.default.removeItem(at: exportURL)
                }
            }
            .confirmationDialog("生成加密备份？",
                                isPresented: $showGenerateConfirm,
                                titleVisibility: .visible) {
                Button("生成并分享") {
                    generate()
                }
                Button("取消", role: .cancel) {}
            } message: {
                Text("将生成含 \(serverStore.servers.count) 台服务器与 SSH "
                     + "凭据的加密备份文件并打开分享。口令丢了无法恢复。")
            }
            .sheet(isPresented: $showShare) {
                if let exportURL {
                    ActivityShareSheet(items: [exportURL])
                }
            }
            .navigationTitle("导出加密备份")
            .toolbar {
                Button("关闭") { dismiss() }
            }
        }
    }

    private func generate() {
        errorMessage = nil
        guard !isGenerating else { return }
        guard !passphrase.isEmpty else {
            errorMessage = "口令不能为空"
            return
        }
        guard passphrase == confirmPassphrase else {
            errorMessage = "两次口令不一致"
            return
        }
        let payload = BackupService.makePayload(servers: serverStore.servers)
        let passphraseSnapshot = passphrase
        isGenerating = true
        // PBKDF2 后台派生，主线程不卡；成功才弹分享
        Task { @MainActor in
            do {
                let data = try await BackupService.encryptAsync(
                    payload: payload, passphrase: passphraseSnapshot)
                let formatter = DateFormatter()
                formatter.locale = Locale(identifier: "en_US_POSIX")
                formatter.dateFormat = "yyyyMMdd-HHmmss"
                let name = "edgeforge-backup-"
                    + "\(formatter.string(from: Date())).json"
                let url = FileManager.default.temporaryDirectory
                    .appendingPathComponent(name)
                try data.write(to: url, options: .atomic)
                exportURL = url
                passphrase = ""
                confirmPassphrase = ""
                isGenerating = false
                showShare = true
            } catch {
                isGenerating = false
                errorMessage = (error as? LocalizedError)?.errorDescription
                    ?? "生成备份失败"
            }
        }
    }
}

/// UIKit 文件选择器（ArgoSSH 坑：SwiftUI fileImporter 真机点不了）。
private struct DocumentPicker: UIViewControllerRepresentable {
    let onPick: (Data?) -> Void
    let onError: (String) -> Void

    func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        let picker = UIDocumentPickerViewController(
            forOpeningContentTypes: [.json, .data], asCopy: true)
        picker.delegate = context.coordinator
        picker.allowsMultipleSelection = false
        return picker
    }

    func updateUIViewController(_ controller: UIDocumentPickerViewController,
                                context: Context) {}

    func makeCoordinator() -> Coordinator {
        Coordinator(onPick: onPick, onError: onError)
    }

    final class Coordinator: NSObject, UIDocumentPickerDelegate {
        let onPick: (Data?) -> Void
        let onError: (String) -> Void
        init(onPick: @escaping (Data?) -> Void,
             onError: @escaping (String) -> Void) {
            self.onPick = onPick
            self.onError = onError
        }

        func documentPicker(_ controller: UIDocumentPickerViewController,
                            didPickDocumentsAt urls: [URL]) {
            guard let url = urls.first else {
                onPick(nil)
                return
            }
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            // 大小上限先于整读：超大文件不整份进内存
            let size = (try? url.resourceValues(
                forKeys: [.fileSizeKey]))?.fileSize
            if let size, size > BackupService.Limits.maxFileBytes {
                onError("备份文件过大（超过 10MB 上限），"
                        + "不是有效的 EdgeForge 备份，未恢复任何数据。")
                return
            }
            guard let data = try? Data(contentsOf: url) else {
                onError("备份文件读取失败，未恢复任何数据。")
                return
            }
            guard data.count <= BackupService.Limits.maxFileBytes else {
                onError("备份文件过大（超过 10MB 上限），"
                        + "不是有效的 EdgeForge 备份，未恢复任何数据。")
                return
            }
            onPick(data)
        }

        func documentPickerWasCancelled(
            _ controller: UIDocumentPickerViewController) {
            onPick(nil)
        }
    }
}

/// 系统分享面板（生成备份后直接弹出）。
private struct ActivityShareSheet: UIViewControllerRepresentable {
    let items: [Any]

    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: items,
                                 applicationActivities: nil)
    }

    func updateUIViewController(_ controller: UIActivityViewController,
                                context: Context) {}
}
