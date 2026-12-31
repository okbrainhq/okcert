import Foundation

struct BackendStatus: Decodable, Equatable {
    let mode: String
    let serverRunning: Bool
    let primaryUrl: String?
    let target: String?
    let caTrusted: Bool
    let clientCount: Int
    let autostart: Bool
    let serverError: String?
}

private struct BackendMessage: Decodable {
    let url: String?
    let status: BackendStatus?
    let error: String?
}

struct ShellSnapshot: Equatable {
    var url: URL?
    var status: BackendStatus?
    var errorMessage: String?
    var isRunning: Bool = false
}

@MainActor
final class BackendSupervisor {
    private let executableURL: URL
    private let arguments: [String]
    private var process: Process?
    private var stdinPipe: Pipe?
    private var stdoutPipe: Pipe?
    private var readBuffer = Data()
    private var stopping = false

    private(set) var snapshot = ShellSnapshot()
    var onSnapshotChange: ((ShellSnapshot) -> Void)?
    var onReadyURL: ((URL) -> Void)?
    var onAlreadyRunning: (() -> Void)?

    var isRunning: Bool {
        process?.isRunning ?? false
    }

    init(executableURL: URL, arguments: [String]) {
        self.executableURL = executableURL
        self.arguments = arguments
    }

    func start() {
        guard process == nil else { return }
        stopping = false
        readBuffer.removeAll()

        let proc = Process()
        proc.executableURL = executableURL
        proc.arguments = arguments

        let inPipe = Pipe()
        let outPipe = Pipe()
        proc.standardInput = inPipe
        proc.standardOutput = outPipe
        proc.standardError = FileHandle.nullDevice

        outPipe.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            Task { @MainActor [weak self] in
                guard let self else { return }
                if data.isEmpty {
                    handle.readabilityHandler = nil
                    return
                }
                self.consumeStdout(data)
            }
        }

        proc.terminationHandler = { [weak self] finished in
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.handleTermination(status: finished.terminationStatus)
            }
        }

        do {
            try proc.run()
            self.process = proc
            self.stdinPipe = inPipe
            self.stdoutPipe = outPipe
            snapshot.isRunning = true
            snapshot.errorMessage = nil
            onSnapshotChange?(snapshot)
        } catch {
            snapshot.isRunning = false
            snapshot.errorMessage = "Failed to start okcert backend: \(error.localizedDescription)"
            onSnapshotChange?(snapshot)
        }
    }

    func stop() async {
        guard let proc = process else { return }
        stopping = true

        if let writer = stdinPipe?.fileHandleForWriting {
            try? writer.write(contentsOf: Data("{\"cmd\":\"quit\"}\n".utf8))
            try? writer.close()
        }
        stdinPipe = nil

        let deadline = Date().addingTimeInterval(3.0)
        while proc.isRunning && Date() < deadline {
            try? await Task.sleep(nanoseconds: 50_000_000)
        }
        if proc.isRunning {
            proc.terminate()
            let termDeadline = Date().addingTimeInterval(1.0)
            while proc.isRunning && Date() < termDeadline {
                try? await Task.sleep(nanoseconds: 50_000_000)
            }
        }
        if proc.isRunning {
            kill(proc.processIdentifier, SIGKILL)
        }
        cleanupPipes()
        process = nil
        snapshot.isRunning = false
    }

    func terminateImmediatelyIfRunning() {
        stopping = true
        if let proc = process, proc.isRunning {
            proc.terminate()
        }
        cleanupPipes()
        process = nil
    }

    private func cleanupPipes() {
        stdoutPipe?.fileHandleForReading.readabilityHandler = nil
        try? stdoutPipe?.fileHandleForReading.close()
        try? stdinPipe?.fileHandleForWriting.close()
        stdoutPipe = nil
        stdinPipe = nil
    }

    private func consumeStdout(_ data: Data) {
        readBuffer.append(data)
        while let newlineIndex = readBuffer.firstIndex(of: 0x0A) {
            let lineData = readBuffer.subdata(in: 0..<newlineIndex)
            readBuffer.removeSubrange(0...newlineIndex)
            if lineData.isEmpty { continue }
            processLine(lineData)
        }
    }

    private func processLine(_ data: Data) {
        guard let msg = try? JSONDecoder().decode(BackendMessage.self, from: data) else {
            return
        }
        var changed = false
        if let urlStr = msg.url, let parsed = URL(string: urlStr) {
            snapshot.url = parsed
            changed = true
            onReadyURL?(parsed)
        }
        if let status = msg.status {
            snapshot.status = status
            snapshot.errorMessage = status.serverError?.isEmpty == false ? status.serverError : nil
            changed = true
        }
        if let errMsg = msg.error, !errMsg.isEmpty {
            snapshot.errorMessage = errMsg
            changed = true
            if errMsg.localizedCaseInsensitiveContains("already running") {
                onAlreadyRunning?()
            }
        }
        if changed {
            onSnapshotChange?(snapshot)
        }
    }

    private func handleTermination(status: Int32) {
        cleanupPipes()
        process = nil
        snapshot.isRunning = false
        if !stopping && snapshot.errorMessage == nil {
            snapshot.errorMessage = "Backend exited (status \(status))"
        }
        onSnapshotChange?(snapshot)
    }
}
