import Foundation
import Network
import UIKit
import UniformTypeIdentifiers

/// Native UIKit / Network / Document Picker / Share Sheet bridge for Terbax iOS.
///
/// Wires:
/// - `UIPasteboard.general` clipboard access
/// - `UIDocumentPickerViewController` for `.sshx` and SSH key import/export
/// - `UIActivityViewController` Share Sheet for encrypted `.sshx` backups
/// - `NWPathMonitor` network reachability & transport transition detection
/// - `UIApplication` lifecycle, `protectedDataWillBecomeUnavailableNotification` (screen lock),
///   and `didReceiveMemoryWarningNotification`
/// - `UIResponder.keyboardWillChangeFrameNotification` soft keyboard resizing metrics
///
/// Sensitive SSH keys are NEVER stored in `UserDefaults`; Rust accesses Apple Data Protection
/// Keychain directly via `platform::IosKeychainStore`.
@objc public final class TerbaxIosBridge: NSObject {
    @objc public static let shared = TerbaxIosBridge()

    private let pathMonitor = NWPathMonitor()
    private let monitorQueue = DispatchQueue(label: "dev.terbax.ios.netmonitor")
    private var lastTransport: Int32 = 0
    private var activePickerDelegate: DocumentPickerDelegate?

    private override init() {
        super.init()
    }

    @objc public func start() {
        registerHooks()
        observeLifecycleNotifications()
        observeKeyboardNotifications()
        startNetworkMonitor()
    }

    private func registerHooks() {
        let hooks = IosNativeHooks(
            read_clipboard: {
                var result: String?
                let sem = DispatchSemaphore(value: 0)
                DispatchQueue.main.async {
                    result = UIPasteboard.general.string
                    sem.signal()
                }
                _ = sem.wait(timeout: .now() + .seconds(2))
                guard let text = result else { return nil }
                return strdup(text)
            },
            write_clipboard: { cstr in
                guard let cstr else { return false }
                let text = String(cString: cstr)
                DispatchQueue.main.async {
                    // Mark clipboard items local-only with short expiration for SSH keys/secrets
                    let options: [UIPasteboard.OptionsKey: Any] = [
                        .localOnly: true,
                        .expirationDate: Date().addingTimeInterval(180),
                    ]
                    UIPasteboard.general.setItems([[UTType.utf8PlainText.identifier: text]], options: options)
                }
                return true
            },
            pick_open_document: { extCsv in
                let extensions = extCsv.map { String(cString: $0) } ?? ""
                return TerbaxIosBridge.shared.presentOpenPickerBlocking(extensionsCsv: extensions)
            },
            pick_save_document: { suggestedNamePtr, dataPtr, len in
                guard let suggestedNamePtr, let dataPtr, len > 0 else { return false }
                let name = String(cString: suggestedNamePtr)
                let data = Data(bytes: dataPtr, count: len)
                return TerbaxIosBridge.shared.presentSavePickerBlocking(suggestedName: name, data: data)
            },
            share_file: { titlePtr, fileNamePtr, dataPtr, len in
                guard let fileNamePtr, let dataPtr, len > 0 else { return false }
                let title = titlePtr.map { String(cString: $0) } ?? "Terbax Backup"
                let fileName = String(cString: fileNamePtr)
                let data = Data(bytes: dataPtr, count: len)
                return TerbaxIosBridge.shared.presentShareSheet(title: title, fileName: fileName, data: data)
            },
            free_c_string: { ptr in
                if let ptr { free(ptr) }
            },
            free_buffer: { buf in
                if let ptr = buf.ptr { free(ptr) }
                if let name = buf.name_ptr { free(name) }
            }
        )
        terbax_ios_register_hooks(hooks)
    }

    private func observeLifecycleNotifications() {
        let nc = NotificationCenter.default
        nc.addObserver(forName: UIApplication.didBecomeActiveNotification, object: nil, queue: .main) { _ in
            terbax_ios_on_lifecycle(0) // Foreground
        }
        nc.addObserver(forName: UIApplication.willResignActiveNotification, object: nil, queue: .main) { _ in
            terbax_ios_on_lifecycle(1) // Inactive
        }
        nc.addObserver(forName: UIApplication.didEnterBackgroundNotification, object: nil, queue: .main) { _ in
            terbax_ios_on_lifecycle(2) // Background
        }
        nc.addObserver(forName: UIApplication.protectedDataWillBecomeUnavailableNotification, object: nil, queue: .main) { _ in
            terbax_ios_on_lifecycle(3) // ScreenLocked
        }
        nc.addObserver(forName: UIApplication.protectedDataDidBecomeAvailableNotification, object: nil, queue: .main) { _ in
            terbax_ios_on_lifecycle(0) // Foreground
        }
        nc.addObserver(forName: UIApplication.willTerminateNotification, object: nil, queue: .main) { _ in
            terbax_ios_on_lifecycle(4) // Terminating
        }
        nc.addObserver(forName: UIApplication.didReceiveMemoryWarningNotification, object: nil, queue: .main) { _ in
            terbax_ios_on_memory_warning(2) // Critical
        }
    }

    private func observeKeyboardNotifications() {
        let nc = NotificationCenter.default
        nc.addObserver(forName: UIResponder.keyboardWillChangeFrameNotification, object: nil, queue: .main) { note in
            guard
                let endFrame = note.userInfo?[UIResponder.keyboardFrameEndUserInfoKey] as? CGRect,
                let window = Self.activeKeyWindow()
            else { return }
            let overlap = max(0, window.bounds.maxY - endFrame.minY)
            let safeBottom = Float(window.safeAreaInsets.bottom)
            terbax_ios_on_keyboard_frame(overlap > 20, Float(overlap), safeBottom)
        }
        nc.addObserver(forName: UIResponder.keyboardWillHideNotification, object: nil, queue: .main) { _ in
            let safeBottom = Float(Self.activeKeyWindow()?.safeAreaInsets.bottom ?? 0)
            terbax_ios_on_keyboard_frame(false, 0, safeBottom)
        }
    }

    private func startNetworkMonitor() {
        pathMonitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            if path.status != .satisfied {
                self.lastTransport = 0
                terbax_ios_on_network(0, 0, false) // Offline
                return
            }
            let transport: Int32
            if path.usesInterfaceType(.wifi) {
                transport = 1
            } else if path.usesInterfaceType(.cellular) {
                transport = 2
            } else if path.usesInterfaceType(.wiredEthernet) {
                transport = 3
            } else {
                transport = 0
            }
            let state: Int32 = (self.lastTransport != 0 && self.lastTransport != transport) ? 2 : 1
            self.lastTransport = transport
            terbax_ios_on_network(state, transport, path.isExpensive)
        }
        pathMonitor.start(queue: monitorQueue)
    }

    private func presentOpenPickerBlocking(extensionsCsv: String) -> IosByteBuffer {
        let sem = DispatchSemaphore(value: 0)
        var pickedData: Data?
        var pickedName: String?

        DispatchQueue.main.async {
            guard let rootVC = Self.topViewController() else {
                sem.signal()
                return
            }
            var types: [UTType] = [.item, .data]
            if extensionsCsv.contains("sshx"), let sshx = UTType(filenameExtension: "sshx") {
                types.insert(sshx, at: 0)
            }
            let picker = UIDocumentPickerViewController(forOpeningContentTypes: types, asCopy: true)
            picker.allowsMultipleSelection = false
            let delegate = DocumentPickerDelegate(
                onPicked: { url in
                    let accessed = url.startAccessingSecurityScopedResource()
                    defer { if accessed { url.stopAccessingSecurityScopedResource() } }
                    pickedName = url.lastPathComponent
                    pickedData = try? Data(contentsOf: url)
                    self.activePickerDelegate = nil
                    sem.signal()
                },
                onCancel: {
                    self.activePickerDelegate = nil
                    sem.signal()
                }
            )
            self.activePickerDelegate = delegate
            picker.delegate = delegate
            rootVC.present(picker, animated: true)
        }

        _ = sem.wait(timeout: .now() + .seconds(300))
        guard let data = pickedData, !data.isEmpty else {
            return IosByteBuffer(ptr: nil, len: 0, name_ptr: nil)
        }
        let rawPtr = UnsafeMutablePointer<UInt8>.allocate(capacity: data.count)
        data.copyBytes(to: rawPtr, count: data.count)
        let namePtr = strdup(pickedName ?? "backup.sshx")
        return IosByteBuffer(ptr: rawPtr, len: data.count, name_ptr: namePtr)
    }

    private func presentSavePickerBlocking(suggestedName: String, data: Data) -> Bool {
        let sem = DispatchSemaphore(value: 0)
        var succeeded = false

        DispatchQueue.main.async {
            guard let rootVC = Self.topViewController() else {
                sem.signal()
                return
            }
            let tmpUrl = FileManager.default.temporaryDirectory.appendingPathComponent(suggestedName)
            do {
                try data.write(to: tmpUrl, options: [.atomic, .completeFileProtection])
            } catch {
                sem.signal()
                return
            }
            let picker = UIDocumentPickerViewController(forExporting: [tmpUrl], asCopy: true)
            let delegate = DocumentPickerDelegate(
                onPicked: { _ in
                    succeeded = true
                    try? FileManager.default.removeItem(at: tmpUrl)
                    self.activePickerDelegate = nil
                    sem.signal()
                },
                onCancel: {
                    try? FileManager.default.removeItem(at: tmpUrl)
                    self.activePickerDelegate = nil
                    sem.signal()
                }
            )
            self.activePickerDelegate = delegate
            picker.delegate = delegate
            rootVC.present(picker, animated: true)
        }

        _ = sem.wait(timeout: .now() + .seconds(300))
        return succeeded
    }

    private func presentShareSheet(title: String, fileName: String, data: Data) -> Bool {
        var presented = false
        let sem = DispatchSemaphore(value: 0)
        DispatchQueue.main.async {
            defer { sem.signal() }
            guard let rootVC = Self.topViewController() else { return }
            let tmpUrl = FileManager.default.temporaryDirectory.appendingPathComponent(fileName)
            do {
                try data.write(to: tmpUrl, options: [.atomic, .completeFileProtection])
            } catch {
                return
            }
            let activity = UIActivityViewController(activityItems: [tmpUrl], applicationActivities: nil)
            activity.setValue(title, forKey: "subject")
            activity.completionWithItemsHandler = { _, _, _, _ in
                try? FileManager.default.removeItem(at: tmpUrl)
            }
            if let popover = activity.popoverPresentationController {
                popover.sourceView = rootVC.view
                popover.sourceRect = CGRect(x: rootVC.view.bounds.midX, y: rootVC.view.bounds.midY, width: 1, height: 1)
            }
            rootVC.present(activity, animated: true)
            presented = true
        }
        _ = sem.wait(timeout: .now() + .seconds(5))
        return presented
    }

    private static func activeKeyWindow() -> UIWindow? {
        UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .flatMap { $0.windows }
            .first { $0.isKeyWindow }
    }

    private static func topViewController() -> UIViewController? {
        var vc = activeKeyWindow()?.rootViewController
        while let presented = vc?.presentedViewController {
            vc = presented
        }
        return vc
    }
}

private final class DocumentPickerDelegate: NSObject, UIDocumentPickerDelegate {
    private let onPicked: (URL) -> Void
    private let onCancel: () -> Void

    init(onPicked: @escaping (URL) -> Void, onCancel: @escaping () -> Void) {
        self.onPicked = onPicked
        self.onCancel = onCancel
    }

    func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
        if let first = urls.first {
            onPicked(first)
        } else {
            onCancel()
        }
    }

    func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
        onCancel()
    }
}
