import Foundation
import CryptoKit
import Citadel
import NIOCore
import NIOSSH
import Network

/// SSH 执行层：连接 + 流式执行一条命令。
/// 自 ArgoSSH 同名文件裁剪移植（去掉终端/状态轮询/AI/日志系统，
/// 文案中文直写）；TOFU host key、密码+私钥双凭据回退、算法兼容集
/// 与 ArgoSSH 现行代码保持一致。文件末尾的连通性检测 API 更严：
/// 先无凭据探指纹、用户确认后才单凭据认证一次（见检测扩展）。

/// host key 的本地记录（TOFU：首次连接记下，之后不一致就拒绝）。
/// 存的是服务器公钥（公开信息），不是凭据，可放 UserDefaults。
enum HostKeyStore {
    private static func key(host: String, port: Int) -> String {
        "hostkey.\(host.lowercased()):\(port)"
    }

    static func storedKey(host: String, port: Int) -> String? {
        UserDefaults.standard.string(forKey: key(host: host, port: port))
    }

    static func store(_ publicKey: String, host: String, port: Int) {
        UserDefaults.standard.set(publicKey, forKey: key(host: host, port: port))
    }

    static func forget(host: String, port: Int) {
        UserDefaults.standard.removeObject(forKey: key(host: host, port: port))
    }

    /// OpenSSH 风格指纹：SHA256:<base64>（去掉末尾 =）。
    static func fingerprint(ofOpenSSHPublicKey publicKey: String) -> String {
        let parts = publicKey.split(separator: " ")
        guard parts.count >= 2, let data = Data(base64Encoded: String(parts[1])) else {
            return publicKey
        }
        let digest = SHA256.hash(data: data)
        let base64 = Data(digest).base64EncodedString()
            .trimmingCharacters(in: CharacterSet(charactersIn: "="))
        return "SHA256:\(base64)"
    }
}

struct HostKeyMismatchError: Error {}

/// 指纹尚未经用户确认（检测路径 requireStored 模式）：拒绝继续，
/// 凭据不会被发送。
struct HostKeyUnconfirmedError: Error {}

/// host key 校验模式。run() 本身仍是 deploymentTOFU，但部署界面
/// 首次连接先 probeOnly 探指纹、用户确认记录后才调用 run()，
/// 不再静默信任；检测路径同样更严：probeOnly 只拿指纹不记录、
/// 不发凭据，等用户在界面确认；requireStored 只认已记录指纹，
/// 无记录/不一致都阻断且不发凭据。
enum HostKeyValidationMode {
    case deploymentTOFU
    case probeOnly
    case requireStored
}

/// Citadel 的 .custom 委托入口：把服务器出示的 host key 和本地记录比对。
final class TOFUHostKeyDelegate: NIOSSHClientServerAuthenticationDelegate,
    @unchecked Sendable {
    enum Outcome {
        case firstSeen(fingerprint: String)
        case matched(fingerprint: String)
        case mismatched(storedFingerprint: String, presentedFingerprint: String)
    }

    private let host: String
    private let port: Int
    private let mode: HostKeyValidationMode
    private let lock = NSLock()
    private var _outcome: Outcome?
    private var _presentedPublicKey: String?

    /// 本次出示的公钥（公开信息）；检测路径确认信任后才记录它。
    var presentedPublicKey: String? {
        lock.lock()
        defer { lock.unlock() }
        return _presentedPublicKey
    }

    var outcome: Outcome? {
        lock.lock()
        defer { lock.unlock() }
        return _outcome
    }

    init(host: String, port: Int, mode: HostKeyValidationMode = .deploymentTOFU) {
        self.host = host
        self.port = port
        self.mode = mode
    }

    func validateHostKey(hostKey: NIOSSHPublicKey,
                         validationCompletePromise: EventLoopPromise<Void>) {
        let presented = String(openSSHPublicKey: hostKey)
        let fingerprint = HostKeyStore.fingerprint(ofOpenSSHPublicKey: presented)
        lock.lock()
        _presentedPublicKey = presented
        lock.unlock()

        if let stored = HostKeyStore.storedKey(host: host, port: port) {
            if stored == presented {
                setOutcome(.matched(fingerprint: fingerprint))
                validationCompletePromise.succeed(())
            } else {
                setOutcome(.mismatched(
                    storedFingerprint: HostKeyStore.fingerprint(ofOpenSSHPublicKey: stored),
                    presentedFingerprint: fingerprint
                ))
                validationCompletePromise.fail(HostKeyMismatchError())
            }
        } else {
            setOutcome(.firstSeen(fingerprint: fingerprint))
            switch mode {
            case .deploymentTOFU:
                HostKeyStore.store(presented, host: host, port: port)
                validationCompletePromise.succeed(())
            case .probeOnly:
                // 只探指纹：不记录；随后认证委托不提供任何凭据，
                // 连接以认证失败结束，密码/私钥不会被发送。
                validationCompletePromise.succeed(())
            case .requireStored:
                validationCompletePromise.fail(HostKeyUnconfirmedError())
            }
        }
    }

    private func setOutcome(_ outcome: Outcome) {
        lock.lock()
        _outcome = outcome
        lock.unlock()
    }
}

/// 双凭据回退委托：按服务器设定的优先顺序逐个尝试私钥/密码，
/// 第一种被拒绝（或服务器不提供该方式）时自动试下一种。
final class SSHFallbackAuthDelegate: NIOSSHClientUserAuthenticationDelegate,
    @unchecked Sendable {
    private let username: String
    private let password: String?
    private let parsedKey: SSHPrivateKeyParser.Parsed?
    private let lock = NSLock()
    private var queue: [SSHAuthKind]
    private var _attempted: [SSHAuthKind] = []
    private var _skipped: [SSHAuthKind] = []

    init(username: String, credentials: SSHCredentials,
         parsedKey: SSHPrivateKeyParser.Parsed?) {
        self.username = username
        self.password = credentials.password
        self.parsedKey = parsedKey
        self.queue = credentials.orderedKinds.filter { kind in
            kind == .password || parsedKey != nil
        }
    }

    var attemptedKinds: [SSHAuthKind] {
        lock.lock(); defer { lock.unlock() }
        return _attempted
    }

    var skippedKinds: [SSHAuthKind] {
        lock.lock(); defer { lock.unlock() }
        return _skipped
    }

    func nextAuthenticationType(
        availableMethods: NIOSSHAvailableUserAuthenticationMethods,
        nextChallengePromise: EventLoopPromise<NIOSSHUserAuthenticationOffer?>
    ) {
        lock.lock()
        var offer: NIOSSHUserAuthenticationOffer?
        while !queue.isEmpty {
            let kind = queue.removeFirst()
            switch kind {
            case .privateKey:
                guard availableMethods.contains(.publicKey), let parsedKey else {
                    _skipped.append(kind)
                    continue
                }
                _attempted.append(kind)
                offer = NIOSSHUserAuthenticationOffer(
                    username: username, serviceName: "",
                    offer: .privateKey(.init(privateKey: parsedKey.nioKey)))
            case .password:
                guard availableMethods.contains(.password),
                      let password, !password.isEmpty else {
                    _skipped.append(kind)
                    continue
                }
                _attempted.append(kind)
                offer = NIOSSHUserAuthenticationOffer(
                    username: username, serviceName: "",
                    offer: .password(.init(password: password)))
            }
            break
        }
        lock.unlock()
        // nil = 没有更多方式可试，连接以认证失败结束
        nextChallengePromise.succeed(offer)
    }
}

/// SSH 执行过程抛给界面的事件。
enum SSHRunEvent {
    case log(String)       // 一段原始输出（可能不以换行结尾）
    case notice(String)    // App 自己的提示，如 host key 指纹
    case finished          // 命令正常结束（退出码 0）
    case failed(String)    // 大白话错误
}

/// 流式增量 UTF-8 解码：SSH 分块可能把多字节字符劈在两块之间，
/// 尾部不完整序列留到下一块拼齐再解（自 ArgoSSH 移植，未改逻辑）。
struct IncrementalUTF8Decoder {
    private var pending: [UInt8] = []

    mutating func decode(_ bytes: some Collection<UInt8>) -> String {
        pending.append(contentsOf: bytes)
        var output: [UInt8] = []
        var index = 0
        while index < pending.count {
            let lead = pending[index]
            let length: Int
            switch lead {
            case 0x00...0x7F: length = 1
            case 0xC2...0xDF: length = 2
            case 0xE0...0xEF: length = 3
            case 0xF0...0xF4: length = 4
            default: length = 0
            }
            if length == 0 {
                output.append(contentsOf: [0xEF, 0xBF, 0xBD])
                index += 1
                continue
            }
            let available = pending.count - index
            if available < length {
                let continuationsValid = pending[(index + 1)...]
                    .allSatisfy { (0x80...0xBF).contains($0) }
                if continuationsValid { break }
                output.append(contentsOf: [0xEF, 0xBF, 0xBD])
                index += 1
                continue
            }
            let sequence = Array(pending[index..<(index + length)])
            if String(bytes: sequence, encoding: .utf8) != nil {
                output.append(contentsOf: sequence)
                index += length
            } else {
                output.append(contentsOf: [0xEF, 0xBF, 0xBD])
                index += 1
            }
        }
        pending = Array(pending[index...])
        return String(decoding: output, as: UTF8.self)
    }

    mutating func flush() -> String {
        guard !pending.isEmpty else { return "" }
        pending = []
        return "\u{FFFD}"
    }
}

enum SSHService {
    /// 从 Keychain 读一台服务器的登录凭据；两种都没存时抛中文错误。
    static func credentials(for server: ServerProfile) throws -> SSHCredentials {
        let credentials = SSHCredentials(
            password: KeychainStore.password(for: server.id),
            privateKey: KeychainStore.privateKey(for: server.id),
            privateKeyPassphrase: KeychainStore.privateKeyPassphrase(for: server.id),
            priority: server.authPriority
        )
        guard !credentials.orderedKinds.isEmpty else {
            throw SSHCredentialError(message: "这台服务器还没存 SSH 密码或私钥，"
                                     + "先在服务器编辑页填写。")
        }
        return credentials
    }

    /// 连接服务器并流式执行命令（凭据自动从 Keychain 读）。
    /// 取消订阅（界面点断开）会断开 SSH；命令统一 bash -c 包一层，
    /// 保证在任何登录 shell 下都能跑。
    static func run(server: ServerProfile, command: String,
                    connectTimeoutSeconds: Int = 20) -> AsyncStream<SSHRunEvent> {
        let credentials: SSHCredentials
        do {
            credentials = try self.credentials(for: server)
        } catch {
            let message = (error as? LocalizedError)?.errorDescription
                ?? "读取 SSH 凭据失败"
            return AsyncStream { continuation in
                continuation.yield(.failed(message))
                continuation.finish()
            }
        }
        return AsyncStream { continuation in
            let task = Task.detached(priority: .utility) {
                await execute(server: server, credentials: credentials,
                              command: command,
                              connectTimeoutSeconds: connectTimeoutSeconds,
                              continuation: continuation)
                continuation.finish()
            }
            continuation.onTermination = { _ in
                task.cancel()
            }
        }
    }

    private static func execute(
        server: ServerProfile, credentials: SSHCredentials, command: String,
        connectTimeoutSeconds: Int,
        continuation: AsyncStream<SSHRunEvent>.Continuation
    ) async {
        // 先解析私钥：解析失败且存了密码时降级为只用密码并明说；
        // 没存密码则直接报私钥解析错误，不连服务器。
        var parsedKey: SSHPrivateKeyParser.Parsed?
        var keyProblem: String?
        if let privateKey = credentials.privateKey,
           !privateKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            do {
                parsedKey = try SSHPrivateKeyParser.parse(
                    privateKey: privateKey,
                    passphrase: credentials.privateKeyPassphrase)
            } catch {
                keyProblem = (error as? LocalizedError)?.errorDescription
                    ?? "私钥解析失败"
            }
        }
        let hasPassword = !(credentials.password ?? "").isEmpty
        if parsedKey == nil, keyProblem != nil, !hasPassword {
            continuation.yield(.failed(keyProblem ?? "私钥解析失败"))
            return
        }

        let delegate = TOFUHostKeyDelegate(host: server.host, port: server.port)
        let authDelegate = SSHFallbackAuthDelegate(
            username: server.username, credentials: credentials, parsedKey: parsedKey)
        var settings = SSHClientSettings(
            host: server.host,
            port: server.port,
            authenticationMethod: { .custom(authDelegate) },
            hostKeyValidator: .custom(delegate)
        )
        settings.connectTimeout = .seconds(Int64(max(connectTimeoutSeconds, 1)))
        // 启用全部算法（含 AES-CTR、DH group14、RSA 主机密钥等兼容项），
        // 再补 rsa-sha2-256/512：只有 RSA 主机密钥的服务器也能直连。
        var algorithms = SSHAlgorithms.all
        algorithms.publicKeyAlgorihtms = .add([
            (Insecure.RSA.PublicKey.self, Insecure.RSA.Signature.self),
            (RSASHA256PublicKey.self, RSASHA256Signature.self),
            (RSASHA512PublicKey.self, RSASHA512Signature.self),
        ])
        settings.algorithms = algorithms

        var client: SSHClient?
        do {
            if let keyProblem {
                continuation.yield(.notice("私钥不可用（\(keyProblem)），改用密码登录。"))
            } else if credentials.orderedKinds.count > 1 {
                let first = credentials.orderedKinds[0].displayName
                let second = credentials.orderedKinds[1].displayName
                continuation.yield(.notice("登录顺序：先\(first)，被拒绝再试\(second)。"))
            }
            continuation.yield(.notice("正在连接 \(server.host):\(server.port) …"))
            let connected = try await SSHClient.connect(to: settings)
            client = connected

            switch delegate.outcome {
            case .firstSeen(let fingerprint):
                continuation.yield(.notice(
                    "首次连接，已记录服务器指纹 \(fingerprint)。"
                    + "如与服务器上 ssh-keygen 显示的不一致，请立即断开核查。"))
            case .matched(let fingerprint):
                continuation.yield(.notice("服务器指纹核对一致（\(fingerprint)）。"))
            case .mismatched, .none:
                break
            }
            let attempted = authDelegate.attemptedKinds
            if attempted.count > 1, let used = attempted.last {
                let failed = attempted.dropLast().map(\.displayName)
                    .joined(separator: "、")
                continuation.yield(.notice("\(failed)登录被拒绝，已改用\(used.displayName)登录成功。"))
            } else if let used = attempted.last, credentials.orderedKinds.count > 1 {
                continuation.yield(.notice("已用\(used.displayName)登录。"))
            }

            continuation.yield(.notice("已连接，开始执行…"))
            let wrapped = "bash -c \(shellQuoted(command))"
            let stream = try await connected.executeCommandStream(wrapped)
            var decoder = IncrementalUTF8Decoder()
            for try await event in stream {
                try Task.checkCancellation()
                switch event {
                case .stdout(let buffer), .stderr(let buffer):
                    let text = decoder.decode(buffer.readableBytesView)
                    if !text.isEmpty {
                        continuation.yield(.log(text))
                    }
                }
            }
            let tail = decoder.flush()
            if !tail.isEmpty {
                continuation.yield(.log(tail))
            }
            continuation.yield(.finished)
        } catch is CancellationError {
            continuation.yield(.failed("已断开。注意：服务器上的脚本可能还在运行，"
                                       + "可用「查看状态」确认部署结果。"))
        } catch {
            continuation.yield(.failed(friendlyMessage(
                for: error, delegate: delegate, authDelegate: authDelegate,
                keyProblem: keyProblem)))
        }
        if let client {
            try? await client.close()
        }
    }

    /// shell 单引号转义（自 ArgoSSH CommandBuilder 移植）。
    static func shellQuoted(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    /// 把英文错误翻成大白话（自 ArgoSSH failureInfo 裁剪移植）。
    static func friendlyMessage(for error: Error, delegate: TOFUHostKeyDelegate,
                                authDelegate: SSHFallbackAuthDelegate?,
                                keyProblem: String?) -> String {
        if case .mismatched(let stored, let presented) = delegate.outcome {
            return "服务器指纹变了，已拒绝连接。\n已记录：\(stored)\n本次出示：\(presented)\n"
                + "若服务器确实重装/换过 host key，在服务器编辑页点「忘记已记录指纹」后重连；"
                + "否则可能有人冒充服务器，不要继续。"
        }
        if error is HostKeyMismatchError {
            return "服务器指纹与已记录的不一致，已拒绝连接。"
        }
        if let failed = error as? SSHClient.CommandFailed {
            return "命令执行失败（退出码 \(failed.exitCode)），看上方输出找原因。"
        }
        let text = String(describing: error).lowercased()
        if text.contains("connecttimeout") || text.contains("timed out")
            || text.contains("timeout") {
            return "连接超时：检查主机地址/端口、服务器是否开机、防火墙是否放行 SSH 端口。"
        }
        if text.contains("connection refused") || text.contains("econnrefused") {
            return "连接被拒绝：SSH 端口可能不对，或服务器 sshd 没在运行。"
        }
        if text.contains("unknown host") || text.contains("nodename")
            || text.contains("dns") || text.contains("name resolution") {
            return "域名解析失败：检查主机地址拼写与当前网络。"
        }
        if text.contains("invalidhostkey") {
            return "服务器 host key 校验失败，已拒绝连接。"
        }
        if text.contains("channel") {
            return "SSH 通道打开失败：服务器可能限制了会话数，稍后再试。"
        }
        if text.contains("allauthentication")
            || text.contains("authenticationfailed")
            || text.contains("authentication failed")
            || text.contains("invalid credentials")
            || text.contains("permission denied") {
            return authFailureMessage(authDelegate: authDelegate, keyProblem: keyProblem)
        }
        return "连接或执行失败：\(String(reflecting: error))"
    }

    static func authFailureMessage(authDelegate: SSHFallbackAuthDelegate?,
                                   keyProblem: String?) -> String {
        let attempted = authDelegate?.attemptedKinds ?? []
        let skipped = authDelegate?.skippedKinds ?? []
        var parts: [String] = []
        if attempted.count > 1 {
            parts.append("私钥和密码都被服务器拒绝了。")
        } else if attempted == [.privateKey] {
            parts.append("私钥被服务器拒绝了。")
        } else if attempted == [.password] {
            parts.append("密码被服务器拒绝了。")
        } else {
            parts.append("登录失败。")
        }
        if skipped.contains(.privateKey) {
            parts.append("服务器未提供公钥登录方式。")
        }
        if skipped.contains(.password) {
            parts.append("服务器未提供密码登录方式。")
        }
        if let keyProblem {
            parts.append("私钥本身也不可用：\(keyProblem)。")
        }
        if attempted.count > 1 {
            parts.append("检查用户名、密码/私钥是否填对，服务器是否禁用了该登录方式。")
        }
        return parts.joined(separator: " ")
    }
}

// MARK: - 连通性检测（与部署路径分开，更严）
//
// 三层分开：① TCP 探活（NWConnection，只连不发数据）
// ② SSH 握手探指纹（probeOnly + 不提供任何凭据的认证委托：
//    拿到指纹即断开，首次未记录时等用户确认，绝不静默 TOFU
//    后直接发密码；已记录不一致直接阻断）
// ③ 认证 + 状态采集（requireStored 复核指纹后，只用已配置的
//    优先凭据试一次：不重试、不回退第二种凭据；成功后同连接
//    执行一条只读采集命令）。
// 部署执行（run/execute）保留双凭据回退；首次信任由界面层
// 先探指纹确认（RelayView.startRun），run() 不再被静默 TOFU 直达。

/// 不提供任何凭据的认证委托：探指纹连接专用。
final class NoCredentialAuthDelegate: NIOSSHClientUserAuthenticationDelegate,
    @unchecked Sendable {
    func nextAuthenticationType(
        availableMethods: NIOSSHAvailableUserAuthenticationMethods,
        nextChallengePromise: EventLoopPromise<NIOSSHUserAuthenticationOffer?>
    ) {
        nextChallengePromise.succeed(nil)
    }
}

struct SSHCheckFailure: Error {
    let message: String
}

enum HostKeyProbeOutcome {
    case matched(fingerprint: String, milliseconds: Int)
    case firstSeen(fingerprint: String, publicKey: String, milliseconds: Int)
    case mismatched(storedFingerprint: String, presentedFingerprint: String,
                    milliseconds: Int)
}

/// 认证 + 采集的结果；handshake 非 nil 时覆盖探指纹阶段的结果
/// （认证连接上发现指纹不一致/未确认时）。
struct AuthCollectOutcome {
    var handshake: HandshakeCheckResult?
    var pendingPublicKey: String?
    var auth: AuthCheckResult
    var metrics: MetricsCheckResult = .idle
}

extension SSHService {

    // MARK: TCP 层

    /// TCP 可达性 + 连接耗时。只建立连接不发数据；超时/拒绝/
    /// DNS 失败分开文案。主机名与 IPv4/IPv6 都支持。
    static func tcpProbe(host: String, port: Int,
                         timeoutSeconds: Double = 8) async -> TCPCheckResult {
        guard (1...65535).contains(port),
              let nwPort = NWEndpoint.Port(rawValue: UInt16(port)) else {
            return .unreachable("SSH 端口须为 1-65535")
        }
        let connection = NWConnection(
            to: .hostPort(host: NWEndpoint.Host(host), port: nwPort),
            using: .tcp)
        let box = OneShotContinuationBox<TCPCheckResult>()
        let start = DispatchTime.now()
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                box.install(continuation)
                let queue = DispatchQueue.global(qos: .utility)
                let timeoutWork = DispatchWorkItem {
                    box.resume(.timedOut(
                        "TCP 连接超时：检查主机地址/端口、服务器是否开机、"
                        + "防火墙是否放行 SSH 端口。"))
                    connection.cancel()
                }
                queue.asyncAfter(deadline: .now() + timeoutSeconds,
                                 execute: timeoutWork)
                connection.stateUpdateHandler = { state in
                    switch state {
                    case .ready:
                        timeoutWork.cancel()
                        let elapsed = Double(
                            DispatchTime.now().uptimeNanoseconds
                            - start.uptimeNanoseconds) / 1_000_000
                        box.resume(.reachable(
                            milliseconds: max(Int(elapsed.rounded()), 0)))
                        connection.cancel()
                    case .failed(let error):
                        timeoutWork.cancel()
                        box.resume(.unreachable(tcpFailureMessage(error)))
                        connection.cancel()
                    case .waiting(let error):
                        // DNS 失败不会自愈，立即报；其余等待状态
                        // （无路由等）交给超时统一报超时。
                        if case .dns(_) = error {
                            timeoutWork.cancel()
                            box.resume(.unreachable(tcpFailureMessage(error)))
                            connection.cancel()
                        }
                    default:
                        break
                    }
                }
                connection.start(queue: queue)
            }
        } onCancel: {
            box.resume(.unreachable("检测已取消"))
            connection.cancel()
        }
    }

    private static func tcpFailureMessage(_ error: NWError) -> String {
        switch error {
        case .dns(_):
            return "域名解析失败：检查主机地址拼写与当前网络。"
        case .posix(let code):
            switch code {
            case .ECONNREFUSED:
                return "连接被拒绝：SSH 端口可能不对，或服务器 sshd 没在运行。"
            case .ETIMEDOUT:
                return "TCP 连接超时：检查主机地址/端口与防火墙。"
            case .EHOSTUNREACH, .ENETUNREACH:
                return "主机不可达：检查 IP 是否正确、当前网络是否能到达该地址。"
            default:
                return "TCP 连接失败（\(code.rawValue)）：检查地址/端口与网络。"
            }
        default:
            return "TCP 连接失败：检查地址/端口与网络。"
        }
    }

    // MARK: SSH 握手层（探指纹，不发凭据）

    /// 连接并完成 SSH 握手拿到 host key 指纹，随即断开。
    /// 全程不提供密码/私钥，也不记录指纹；记录与否由用户
    /// 在界面确认后决定（ServerStatusStore.confirmFingerprint，
    /// 或部署前首次信任确认）。
    static func probeHostKey(
        server: ServerProfile,
        connectTimeoutSeconds: Int = 10
    ) async -> Result<HostKeyProbeOutcome, SSHCheckFailure> {
        let delegate = TOFUHostKeyDelegate(host: server.host, port: server.port,
                                           mode: .probeOnly)
        var settings = SSHClientSettings(
            host: server.host,
            port: server.port,
            authenticationMethod: { .custom(NoCredentialAuthDelegate()) },
            hostKeyValidator: .custom(delegate)
        )
        settings.connectTimeout = .seconds(Int64(max(connectTimeoutSeconds, 1)))
        applyCompatibleAlgorithms(to: &settings)

        let start = DispatchTime.now()
        func elapsedMilliseconds() -> Int {
            max(Int((Double(DispatchTime.now().uptimeNanoseconds
                             - start.uptimeNanoseconds) / 1_000_000).rounded()), 0)
        }
        do {
            // 少数服务器允许无认证登录：连上也只看指纹，立即断开。
            let client = try await SSHClient.connect(to: settings)
            try? await client.close()
        } catch {
            // 预期路径：握手完成后因不提供凭据被拒绝。下面只看
            // 指纹比对结果，不把认证拒绝当握手失败。
            if delegate.outcome == nil {
                let text = String(describing: error).lowercased()
                if text.contains("allauthentication")
                    || text.contains("authenticationfailed")
                    || text.contains("authentication failed") {
                    return .failure(SSHCheckFailure(
                        message: "SSH 握手未完成：服务器在出示指纹前结束了连接。"))
                }
                return .failure(SSHCheckFailure(message: friendlyMessage(
                    for: error, delegate: delegate, authDelegate: nil,
                    keyProblem: nil)))
            }
        }
        switch delegate.outcome {
        case .matched(let fingerprint):
            return .success(.matched(fingerprint: fingerprint,
                                     milliseconds: elapsedMilliseconds()))
        case .firstSeen(let fingerprint):
            guard let publicKey = delegate.presentedPublicKey else {
                return .failure(SSHCheckFailure(message: "未能取得服务器指纹。"))
            }
            return .success(.firstSeen(fingerprint: fingerprint,
                                       publicKey: publicKey,
                                       milliseconds: elapsedMilliseconds()))
        case .mismatched(let stored, let presented):
            return .success(.mismatched(storedFingerprint: stored,
                                        presentedFingerprint: presented,
                                        milliseconds: elapsedMilliseconds()))
        case .none:
            return .failure(SSHCheckFailure(message: "SSH 握手未完成，未取得指纹。"))
        }
    }

    // MARK: 认证层（单凭据一次）+ 同连接采集

    /// 指纹已确认/已记录后调用：requireStored 复核指纹，只用
    /// 已配置的优先凭据（authPriority 第一种）试一次，绝不重试、
    /// 不回退第二种。认证成功先回调 onAuthenticated（界面先出
    /// 连通结果），再同连接执行只读采集命令补状态。
    static func authenticateAndCollect(
        server: ServerProfile,
        connectTimeoutSeconds: Int = 10,
        onAuthenticated: @MainActor (String) -> Void
    ) async -> AuthCollectOutcome {
        let credentials: SSHCredentials
        do {
            credentials = try self.credentials(for: server)
        } catch {
            let message = (error as? LocalizedError)?.errorDescription
                ?? "读取 SSH 凭据失败"
            return AuthCollectOutcome(auth: .notAttempted(message))
        }
        guard let kind = credentials.orderedKinds.first else {
            return AuthCollectOutcome(auth: .notAttempted(
                "这台服务器还没存 SSH 密码或私钥，先在服务器编辑页填写。"))
        }

        var parsedKey: SSHPrivateKeyParser.Parsed?
        if kind == .privateKey {
            do {
                parsedKey = try SSHPrivateKeyParser.parse(
                    privateKey: credentials.privateKey ?? "",
                    passphrase: credentials.privateKeyPassphrase)
            } catch {
                let problem = (error as? LocalizedError)?.errorDescription
                    ?? "私钥解析失败"
                return AuthCollectOutcome(auth: .failed(
                    "私钥不可用：\(problem)（检测只试私钥一次，未改用密码）"))
            }
        }

        // 只保留这一种凭据：回退委托的队列里最多一个，试一次即止。
        let single = SSHCredentials(
            password: kind == .password ? credentials.password : nil,
            privateKey: kind == .privateKey ? credentials.privateKey : nil,
            privateKeyPassphrase: kind == .privateKey
                ? credentials.privateKeyPassphrase : nil,
            priority: server.authPriority)
        let delegate = TOFUHostKeyDelegate(host: server.host, port: server.port,
                                           mode: .requireStored)
        let authDelegate = SSHFallbackAuthDelegate(
            username: server.username, credentials: single, parsedKey: parsedKey)
        var settings = SSHClientSettings(
            host: server.host,
            port: server.port,
            authenticationMethod: { .custom(authDelegate) },
            hostKeyValidator: .custom(delegate)
        )
        settings.connectTimeout = .seconds(Int64(max(connectTimeoutSeconds, 1)))
        applyCompatibleAlgorithms(to: &settings)

        let client: SSHClient
        do {
            client = try await SSHClient.connect(to: settings)
        } catch {
            switch delegate.outcome {
            case .mismatched(let stored, let presented):
                return AuthCollectOutcome(
                    handshake: .mismatched(storedFingerprint: stored,
                                           presentedFingerprint: presented),
                    auth: .notAttempted("指纹不一致，已阻断，未发送凭据。"))
            case .firstSeen(let fingerprint):
                return AuthCollectOutcome(
                    handshake: .awaitingConfirmation(fingerprint: fingerprint),
                    pendingPublicKey: delegate.presentedPublicKey,
                    auth: .notAttempted("指纹尚未确认，未发送凭据。"))
            case .matched, .none:
                break
            }
            if authDelegate.skippedKinds.contains(kind) {
                return AuthCollectOutcome(auth: .failed(
                    "服务器未提供\(kind.displayName)登录方式"
                    + "（检测只试这一种，未改用其他凭据）"))
            }
            if authDelegate.attemptedKinds.contains(kind) {
                return AuthCollectOutcome(auth: .failed(
                    "\(kind.displayName)被服务器拒绝"
                    + "（只试一次，未重试、未试其他凭据；"
                    + "检查用户名与\(kind.displayName)是否填对）"))
            }
            return AuthCollectOutcome(auth: .failed(friendlyMessage(
                for: error, delegate: delegate, authDelegate: authDelegate,
                keyProblem: nil)))
        }

        let kindName = authDelegate.attemptedKinds.isEmpty
            ? "服务器未要求凭据" : kind.displayName
        await onAuthenticated(kindName)

        var outcome = AuthCollectOutcome(auth: .succeeded(kindName: kindName))
        do {
            let wrapped = "sh -c \(shellQuoted(ServerMetricsParser.command))"
            let stream = try await client.executeCommandStream(wrapped)
            var decoder = IncrementalUTF8Decoder()
            var output = ""
            for try await event in stream {
                if case .stdout(let buffer) = event {
                    let text = decoder.decode(buffer.readableBytesView)
                    if output.count < 65_536 { output += text }
                }
            }
            output += decoder.flush()
            outcome.metrics = .loaded(ServerMetricsParser.parse(output))
        } catch let failed as SSHClient.CommandFailed {
            outcome.metrics = .failed(
                "状态采集命令失败（退出码 \(failed.exitCode)）")
        } catch {
            let reason = friendlyMessage(
                for: error, delegate: delegate, authDelegate: authDelegate,
                keyProblem: nil)
            outcome.metrics = .failed("状态采集失败：" + reason)
        }
        try? await client.close()
        return outcome
    }

    /// 与部署路径相同的算法兼容集（含 rsa-sha2-256/512）。
    private static func applyCompatibleAlgorithms(
        to settings: inout SSHClientSettings
    ) {
        var algorithms = SSHAlgorithms.all
        algorithms.publicKeyAlgorihtms = .add([
            (Insecure.RSA.PublicKey.self, Insecure.RSA.Signature.self),
            (RSASHA256PublicKey.self, RSASHA256Signature.self),
            (RSASHA512PublicKey.self, RSASHA512Signature.self),
        ])
        settings.algorithms = algorithms
    }
}

/// 一次性 continuation 盒（TCP 探活的超时/状态/取消竞态只恢复一次）。
private final class OneShotContinuationBox<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<T, Never>?
    private var resumedValue: T?
    private var hasResumed = false

    func install(_ continuation: CheckedContinuation<T, Never>) {
        lock.lock()
        if hasResumed, let resumedValue {
            lock.unlock()
            continuation.resume(returning: resumedValue)
            return
        }
        self.continuation = continuation
        lock.unlock()
    }

    func resume(_ value: T) {
        lock.lock()
        guard !hasResumed else {
            lock.unlock()
            return
        }
        hasResumed = true
        resumedValue = value
        let continuation = self.continuation
        self.continuation = nil
        lock.unlock()
        continuation?.resume(returning: value)
    }
}
