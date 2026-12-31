import AppKit
import Foundation

@MainActor
final class MenuBarController: NSObject, NSMenuDelegate {
    private let appName: String
    private let isDev: Bool
    private let statusItem: NSStatusItem
    private let menu: NSMenu

    private let headerItem: NSMenuItem
    private let statusLineItem = NSMenuItem(title: "Starting…", action: nil, keyEquivalent: "")
    private let openUIItem = NSMenuItem(title: "Open Web UI", action: nil, keyEquivalent: "o")
    private let openServerItem = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    private let quitItem: NSMenuItem

    private let getSnapshot: () -> ShellSnapshot
    private let onOpenUI: () -> Void
    private let onOpenServerURL: (URL) -> Void

    init(
        appName: String,
        isDev: Bool,
        getSnapshot: @escaping () -> ShellSnapshot,
        onOpenUI: @escaping () -> Void,
        onOpenServerURL: @escaping (URL) -> Void
    ) {
        self.appName = appName
        self.isDev = isDev
        self.getSnapshot = getSnapshot
        self.onOpenUI = onOpenUI
        self.onOpenServerURL = onOpenServerURL

        headerItem = NSMenuItem(title: appName, action: nil, keyEquivalent: "")
        quitItem = NSMenuItem(title: "Quit \(appName)", action: nil, keyEquivalent: "q")

        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        menu = NSMenu(title: appName)
        menu.autoenablesItems = false

        super.init()
        configureMenu()
        refresh()
    }

    private func configureMenu() {
        menu.delegate = self

        headerItem.isEnabled = false
        statusLineItem.isEnabled = false

        openUIItem.target = self
        openUIItem.action = #selector(handleOpenUI)

        openServerItem.target = self
        openServerItem.action = #selector(handleOpenServerURL)
        openServerItem.isHidden = true

        quitItem.target = self
        quitItem.action = #selector(handleQuit)

        menu.addItem(headerItem)
        menu.addItem(statusLineItem)
        menu.addItem(.separator())
        menu.addItem(openUIItem)
        menu.addItem(openServerItem)
        menu.addItem(.separator())
        menu.addItem(quitItem)

        statusItem.menu = menu
    }

    func menuWillOpen(_ menu: NSMenu) {
        refresh()
    }

    func refresh() {
        let snap = getSnapshot()

        let statusText: String
        let iconState: IconState

        if let err = snap.errorMessage, !err.isEmpty {
            statusText = "Error: \(err)"
            iconState = .error
        } else if let st = snap.status {
            if st.serverRunning {
                statusText = "HTTPS Server: Running"
                iconState = .running
            } else if st.mode == "client" {
                let n = st.clientCount
                statusText = "Client Mode (\(n) \(n == 1 ? "CA" : "CAs"))"
                iconState = .idle
            } else if st.caTrusted {
                statusText = "Server Mode · Stopped"
                iconState = .idle
            } else {
                statusText = "Server Mode · Setup Needed"
                iconState = .idle
            }
        } else {
            statusText = snap.isRunning ? "Starting…" : "Stopped"
            iconState = .starting
        }

        statusLineItem.title = statusText
        openUIItem.isEnabled = snap.url != nil

        if let st = snap.status, st.serverRunning, let primary = st.primaryUrl, !primary.isEmpty {
            openServerItem.title = "Open \(primary)"
            openServerItem.isHidden = false
            openServerItem.isEnabled = true
        } else {
            openServerItem.isHidden = true
            openServerItem.isEnabled = false
        }

        updateStatusIcon(state: iconState, tooltip: "\(appName) — \(statusText)")
    }

    private enum IconState {
        case starting
        case idle
        case running
        case error
    }

    private func updateStatusIcon(state: IconState, tooltip: String) {
        guard let button = statusItem.button else { return }
        button.toolTip = tooltip

        let symbolName = isDev ? "lock.shield.fill" : "lock.shield"
        guard let base = NSImage(systemSymbolName: symbolName, accessibilityDescription: appName) else {
            button.image = nil
            button.title = isDev ? "OCD" : "OC"
            return
        }

        let canvas = NSSize(width: 18, height: 18)
        switch state {
        case .idle:
            let cfg = NSImage.SymbolConfiguration(pointSize: 13.5, weight: .regular)
            let img = base.withSymbolConfiguration(cfg) ?? base
            img.isTemplate = true
            button.image = img
            button.title = ""

        case .starting:
            let cfg = NSImage.SymbolConfiguration(pointSize: 13.5, weight: .regular)
            let configured = base.withSymbolConfiguration(cfg) ?? base
            let img = NSImage(size: canvas, flipped: false) { rect in
                let drawRect = Self.centeredRect(for: configured.size, in: rect, maxSide: 14)
                configured.draw(in: drawRect, from: .zero, operation: .sourceOver, fraction: 0.5)
                return true
            }
            img.isTemplate = true
            button.image = img
            button.title = ""

        case .running, .error:
            let dotColor: NSColor = (state == .running) ? .systemGreen : .systemRed
            let img = NSImage(size: canvas, flipped: false) { rect in
                let cfg = NSImage.SymbolConfiguration(pointSize: 13.5, weight: .medium)
                    .applying(NSImage.SymbolConfiguration(hierarchicalColor: .labelColor))
                let configured = base.withSymbolConfiguration(cfg) ?? base
                let drawRect = Self.centeredRect(for: configured.size, in: rect, maxSide: 14)
                configured.draw(in: drawRect, from: .zero, operation: .sourceOver, fraction: 1.0)

                let d: CGFloat = 5.5
                let dotRect = NSRect(x: rect.maxX - d - 0.5, y: 0.5, width: d, height: d)
                NSGraphicsContext.saveGraphicsState()
                NSGraphicsContext.current?.compositingOperation = .clear
                NSBezierPath(ovalIn: dotRect.insetBy(dx: -1.1, dy: -1.1)).fill()
                NSGraphicsContext.restoreGraphicsState()

                dotColor.setFill()
                NSBezierPath(ovalIn: dotRect).fill()
                return true
            }
            img.isTemplate = false
            button.image = img
            button.title = ""
        }
    }

    private static func centeredRect(for size: NSSize, in container: NSRect, maxSide: CGFloat) -> NSRect {
        let w = max(size.width, 1)
        let h = max(size.height, 1)
        let scale = min(maxSide / w, maxSide / h)
        let sw = w * scale
        let sh = h * scale
        return NSRect(x: container.midX - sw / 2, y: container.midY - sh / 2, width: sw, height: sh)
    }

    @objc private func handleOpenUI() {
        onOpenUI()
    }

    @objc private func handleOpenServerURL() {
        guard let urlStr = getSnapshot().status?.primaryUrl, let url = URL(string: urlStr) else {
            return
        }
        onOpenServerURL(url)
    }

    @objc private func handleQuit() {
        NSApplication.shared.terminate(nil)
    }
}
