import Foundation

/// 服务器连通性检测的触发与状态发布（只存内存，不落盘）。
///
/// 触发：保存服务器后自动测一次、进服务器页测一次、手动刷新。
/// 不后台轮询。并发上限 3 台。两阶段发布：TCP/握手/认证结果
/// 先出，CPU/内存/硬盘采集随后补，不整页转圈。
/// 首次指纹未确认时停在 awaitingConfirmation，不发凭据，
/// 等用户在界面确认（confirmFingerprint）才继续认证。
@MainActor
final class ServerStatusStore: ObservableObject {
    @Published private(set) var states: [UUID: ServerCheckState] = [:]

    private var tasks: [UUID: Task<Void, Never>] = [:]
    /// 待确认的服务器公钥（公开信息，非凭据），确认后才写入记录。
    private var pendingPublicKeys: [UUID: String] = [:]
    private var lastStartedAt: [UUID: Date] = [:]
    private let semaphore = AsyncSemaphore(permits: 3)

    func state(for serverID: UUID) -> ServerCheckState? {
        states[serverID]
    }

    /// 进服务器页/手动刷新全部。force=false 时 15 秒内刚测过的不
    /// 重测（防 onAppear 重复触发与反复进页刷认证尝试）；
    /// 等待指纹确认的跳过，不替用户丢掉待确认状态。
    func checkAll(_ servers: [ServerProfile], force: Bool = false) {
        for server in servers {
            if !force, let last = lastStartedAt[server.id],
               Date().timeIntervalSince(last) < 15 {
                continue
            }
            check(server, bypassAwaitingConfirmation: false)
        }
    }

    /// 测一台。正在测的不重复启动（手动刷新连点也不会连试凭据）。
    /// bypassAwaitingConfirmation=true（保存后/单台手动刷新）时
    /// 丢弃旧的待确认指纹重新探；false 时保留待确认状态。
    func check(_ server: ServerProfile, bypassAwaitingConfirmation: Bool = true) {
        guard tasks[server.id] == nil else { return }
        if !bypassAwaitingConfirmation,
           states[server.id]?.isAwaitingFingerprintConfirmation == true {
            return
        }
        pendingPublicKeys[server.id] = nil
        lastStartedAt[server.id] = Date()
        states[server.id] = ServerCheckState(startedAt: Date(), isChecking: true)
        tasks[server.id] = Task { [weak self] in
            guard let self else { return }
            await self.semaphore.wait()
            await self.performCheck(server)
            await self.semaphore.signal()
            self.tasks[server.id] = nil
        }
    }

    /// 用户确认信任首次指纹：记录指纹后才发凭据认证一次。
    /// TCP 重新探一次（确认可能隔了很久），握手层由认证连接的
    /// requireStored 复核，不一致仍阻断。
    func confirmFingerprint(_ server: ServerProfile) {
        guard tasks[server.id] == nil,
              let publicKey = pendingPublicKeys[server.id],
              var state = states[server.id],
              case .awaitingConfirmation(let fingerprint) = state.handshake
        else { return }
        HostKeyStore.store(publicKey, host: server.host, port: server.port)
        pendingPublicKeys[server.id] = nil
        state.handshake = .matched(fingerprint: fingerprint, milliseconds: nil)
        state.auth = .pending
        state.metrics = .idle
        state.isChecking = true
        states[server.id] = state
        lastStartedAt[server.id] = Date()
        tasks[server.id] = Task { [weak self] in
            guard let self else { return }
            await self.semaphore.wait()
            await self.performConfirmedCheck(server)
            await self.semaphore.signal()
            self.tasks[server.id] = nil
        }
    }

    /// 用户拒绝信任：不记录指纹、不发凭据，状态停在已拒绝。
    func rejectFingerprint(_ server: ServerProfile) {
        guard tasks[server.id] == nil,
              states[server.id]?.isAwaitingFingerprintConfirmation == true
        else { return }
        pendingPublicKeys[server.id] = nil
        update(server.id) { state in
            state.handshake = .notAttempted("已拒绝信任该指纹，未记录、未发送凭据。")
            state.auth = .notAttempted("未信任指纹，未发送凭据。")
            state.isChecking = false
            state.checkedAt = Date()
        }
    }

    /// 服务器被删除时清状态并取消在途检测。
    func forget(_ serverID: UUID) {
        tasks[serverID]?.cancel()
        tasks[serverID] = nil
        states[serverID] = nil
        pendingPublicKeys[serverID] = nil
        lastStartedAt[serverID] = nil
    }

    // MARK: - 检测流程（信号量内执行）

    private func performCheck(_ server: ServerProfile) async {
        guard !Task.isCancelled else { return finishCancelled(server.id) }

        let tcp = await SSHService.tcpProbe(host: server.host, port: server.port)
        guard !Task.isCancelled else { return finishCancelled(server.id) }
        update(server.id) { state in
            state.tcp = tcp
            state.checkedAt = Date()
        }
        guard case .reachable = tcp else {
            update(server.id) { state in
                state.handshake = .notAttempted("TCP 不通，未进行 SSH 握手。")
                state.auth = .notAttempted("TCP 不通，未发送凭据。")
                state.isChecking = false
                state.checkedAt = Date()
            }
            return
        }

        let probe = await SSHService.probeHostKey(server: server)
        guard !Task.isCancelled else { return finishCancelled(server.id) }
        switch probe {
        case .failure(let failure):
            update(server.id) { state in
                state.handshake = .failed(failure.message)
                state.auth = .notAttempted("握手未完成，未发送凭据。")
                state.isChecking = false
                state.checkedAt = Date()
            }
        case .success(.mismatched(let stored, let presented, _)):
            update(server.id) { state in
                state.handshake = .mismatched(storedFingerprint: stored,
                                              presentedFingerprint: presented)
                state.auth = .notAttempted("指纹不一致，已阻断，未发送凭据。")
                state.isChecking = false
                state.checkedAt = Date()
            }
        case .success(.firstSeen(let fingerprint, let publicKey, _)):
            pendingPublicKeys[server.id] = publicKey
            update(server.id) { state in
                state.handshake = .awaitingConfirmation(fingerprint: fingerprint)
                state.auth = .notAttempted("等待确认指纹，尚未发送凭据。")
                state.isChecking = false
                state.checkedAt = Date()
            }
        case .success(.matched(let fingerprint, let milliseconds)):
            update(server.id) { state in
                state.handshake = .matched(fingerprint: fingerprint,
                                           milliseconds: milliseconds)
                state.checkedAt = Date()
            }
            await performAuth(server)
        }
    }

    private func performConfirmedCheck(_ server: ServerProfile) async {
        guard !Task.isCancelled else { return finishCancelled(server.id) }
        let tcp = await SSHService.tcpProbe(host: server.host, port: server.port)
        guard !Task.isCancelled else { return finishCancelled(server.id) }
        update(server.id) { state in
            state.tcp = tcp
            state.checkedAt = Date()
        }
        guard case .reachable = tcp else {
            update(server.id) { state in
                state.auth = .notAttempted("TCP 不通，未发送凭据。")
                state.isChecking = false
                state.checkedAt = Date()
            }
            return
        }
        await performAuth(server)
    }

    private func performAuth(_ server: ServerProfile) async {
        let outcome = await SSHService.authenticateAndCollect(server: server) {
            [weak self] kindName in
            // 两阶段：认证成功先发布，状态采集随后补。
            self?.update(server.id) { state in
                state.auth = .succeeded(kindName: kindName)
                state.metrics = .collecting
                state.checkedAt = Date()
            }
        }
        if let pending = outcome.pendingPublicKey {
            pendingPublicKeys[server.id] = pending
        }
        update(server.id) { state in
            if let handshake = outcome.handshake {
                state.handshake = handshake
            }
            state.auth = outcome.auth
            state.metrics = outcome.metrics
            state.isChecking = false
            state.checkedAt = Date()
        }
    }

    private func finishCancelled(_ serverID: UUID) {
        update(serverID) { state in
            state.isChecking = false
        }
    }

    /// 状态已被 forget（删服务器）时不复活条目。
    private func update(_ serverID: UUID,
                        _ mutate: (inout ServerCheckState) -> Void) {
        guard var state = states[serverID] else { return }
        mutate(&state)
        states[serverID] = state
    }
}

/// 简单异步信号量：限制同时检测的服务器数。
actor AsyncSemaphore {
    private var permits: Int
    private var waiters: [CheckedContinuation<Void, Never>] = []

    init(permits: Int) {
        self.permits = permits
    }

    func wait() async {
        if permits > 0 {
            permits -= 1
            return
        }
        await withCheckedContinuation { waiters.append($0) }
    }

    func signal() {
        if waiters.isEmpty {
            permits += 1
        } else {
            waiters.removeFirst().resume()
        }
    }
}
