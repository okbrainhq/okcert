import AppKit
import Darwin
import Foundation

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    private var supervisor: BackendSupervisor?
    private var menuBar: MenuBarController?
    private var signalSources: [DispatchSourceSignal] = []
    private var isTerminating = false
    private var openOnReady = true
    private var defaultUIURL = URL(string: "http://127.0.0.1:4791/")!

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
        signal(SIGPIPE, SIG_IGN)
        installSignalHandlers()

        let info = Bundle.main.infoDictionary ?? [:]
        let appName = (info["CFBundleDisplayName"] as? String)
            ?? (info["CFBundleName"] as? String)
            ?? "OkCert"
        let isDev = (info["AppEnvironment"] as? String) == "dev"
        let port = (info["AppPort"] as? Int) ?? (isDev ? 4792 : 4791)
        defaultUIURL = URL(string: "http://127.0.0.1:\(port)/")!

        let cliArgs = Array(CommandLine.arguments.dropFirst())
        if cliArgs.contains("--no-open") {
            openOnReady = false
        }

        let selfExecPath = Bundle.main.executableURL?.path ?? CommandLine.arguments[0]
        var backendArgs = ["app", "--menu", "--port", String(port), "--launch-exec", selfExecPath]
        if isDev {
            backendArgs.append("--dev")
        }

        let backendURL = OkCertMenuEntry.bundledBackendURL
        let supervisor = BackendSupervisor(executableURL: backendURL, arguments: backendArgs)
        self.supervisor = supervisor

        let menuBar = MenuBarController(
            appName: appName,
            isDev: isDev,
            getSnapshot: { [weak supervisor] in supervisor?.snapshot ?? ShellSnapshot() },
            onOpenUI: { [weak self] in self?.openWebUI() },
            onOpenServerURL: { url in NSWorkspace.shared.open(url) }
        )
        self.menuBar = menuBar

        supervisor.onSnapshotChange = { [weak self] _ in
            self?.menuBar?.refresh()
        }
        supervisor.onReadyURL = { [weak self] url in
            guard let self else { return }
            self.defaultUIURL = url
            if self.openOnReady {
                self.openOnReady = false
                NSWorkspace.shared.open(url)
            }
        }
        supervisor.onAlreadyRunning = { [weak self] in
            guard let self else { return }
            // Another instance is already serving the UI: open its page and exit cleanly.
            NSWorkspace.shared.open(self.defaultUIURL)
            NSApp.terminate(nil)
        }

        supervisor.start()
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        openWebUI()
        return false
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard let supervisor, supervisor.isRunning else {
            return .terminateNow
        }
        if !isTerminating {
            isTerminating = true
            Task { @MainActor in
                await supervisor.stop()
                sender.reply(toApplicationShouldTerminate: true)
            }
        }
        return .terminateLater
    }

    func applicationWillTerminate(_ notification: Notification) {
        supervisor?.terminateImmediatelyIfRunning()
    }

    private func openWebUI() {
        let url = supervisor?.snapshot.url ?? defaultUIURL
        NSWorkspace.shared.open(url)
    }

    private func installSignalHandlers() {
        let signalQueue = DispatchQueue.global(qos: .userInitiated)
        for sig in [SIGTERM, SIGINT] {
            signal(sig, SIG_IGN)
            let source = DispatchSource.makeSignalSource(signal: sig, queue: signalQueue)
            source.setEventHandler {
                let mainLoop = CFRunLoopGetMain()
                CFRunLoopPerformBlock(mainLoop, CFRunLoopMode.commonModes.rawValue) {
                    MainActor.assumeIsolated {
                        NSApp.terminate(nil)
                    }
                }
                CFRunLoopWakeUp(mainLoop)
            }
            source.resume()
            signalSources.append(source)
        }
    }
}

@main
struct OkCertMenuEntry {
    static var bundledBackendURL: URL {
        Bundle.main.executableURL!
            .deletingLastPathComponent()
            .appendingPathComponent("okcert-backend")
    }

    @MainActor
    static func main() {
        umask(0o077)
        let app = NSApplication.shared
        let delegate = AppDelegate()
        app.delegate = delegate
        withExtendedLifetime(delegate) {
            app.run()
        }
    }
}
