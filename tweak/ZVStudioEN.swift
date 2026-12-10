import Darwin
import Foundation
import ObjectiveC.runtime
import SwiftUI
import UIKit

// MARK: - Runtime Dictionary & Fast CJK Translator

final class ZVTranslator: @unchecked Sendable {
    static let shared = ZVTranslator()

    private let exact: [String: String]
    private let fragmentsByFirstScalar: [UInt32: [(String, String)]]
    private let cache = NSCache<NSString, NSString>()

    private init() {
        cache.countLimit = 2048
        var exactMap: [String: String] = [:]
        var fragIndex: [UInt32: [(String, String)]] = [:]

        if let url = ZVTranslator.locateDictionaryURL(),
           let data = try? Data(contentsOf: url),
           let raw = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            if let ex = raw["exact"] as? [String: String] {
                exactMap = ex
            }
            if let frags = raw["fragments"] as? [[String]] {
                for pair in frags where pair.count == 2 {
                    let zh = pair[0]
                    let en = pair[1]
                    guard !zh.isEmpty, !en.isEmpty, let first = zh.unicodeScalars.first else { continue }
                    fragIndex[first.value, default: []].append((zh, en))
                }
            }
        }

        self.exact = exactMap
        self.fragmentsByFirstScalar = fragIndex
    }

    private static func locateDictionaryURL() -> URL? {
        if let url = Bundle.main.url(forResource: "ZVStudioEN_dict", withExtension: "json") {
            return url
        }
        // Fallback for early constructor startup inside LiveContainer before Bundle.main swizzle:
        // resolve ZVStudioEN.dylib -> .../ZVStudio.app/Frameworks/ZVStudioEN.dylib -> .../ZVStudio.app/ZVStudioEN_dict.json
        var info = Dl_info()
        let sym = unsafeBitCast(zv_install_objc_hooks as @convention(c) () -> Void, to: UnsafeRawPointer.self)
        if dladdr(sym, &info) != 0, let cpath = info.dli_fname {
            let dylibURL = URL(fileURLWithPath: String(cString: cpath))
            let appDir = dylibURL.deletingLastPathComponent().deletingLastPathComponent()
            let candidate = appDir.appendingPathComponent("ZVStudioEN_dict.json")
            if FileManager.default.fileExists(atPath: candidate.path) {
                return candidate
            }
        }
        return nil
    }

    @inline(__always)
    static func containsCJK(_ s: String) -> Bool {
        for scalar in s.unicodeScalars {
            let v = scalar.value
            if (v >= 0x3400 && v <= 0x9FFF) || (v >= 0xF900 && v <= 0xFAFF) {
                return true
            }
        }
        return false
    }

    func translate(_ input: String) -> String? {
        guard !input.isEmpty, ZVTranslator.containsCJK(input) else {
            return nil
        }

        // Stage 1: exact dictionary hit (O(1))
        if let hit = exact[input] {
            return hit
        }

        // Stage 1b: trimmed exact hit preserving surrounding whitespace
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed != input, let hit = exact[trimmed] {
            if let range = input.range(of: trimmed) {
                return input.replacingCharacters(in: range, with: hit)
            }
        }

        // Stage 2: cached dynamic translation
        let nsKey = input as NSString
        if let cached = cache.object(forKey: nsKey) {
            return cached as String
        }

        // Stage 3: indexed longest-first fragment substitution for dynamically interpolated strings
        guard !fragmentsByFirstScalar.isEmpty else {
            return nil
        }

        var working = input
        var changed = false
        var seenScalars = Set<UInt32>()

        // Collect unique scalar triggers present in the string, then apply matching longest-first candidates
        var candidates: [(String, String)] = []
        for scalar in working.unicodeScalars {
            let v = scalar.value
            if seenScalars.insert(v).inserted, let list = fragmentsByFirstScalar[v] {
                candidates.append(contentsOf: list)
            }
        }
        if !candidates.isEmpty {
            candidates.sort { $0.0.count > $1.0.count }
            for (zh, en) in candidates {
                if working.contains(zh) {
                    working = working.replacingOccurrences(of: zh, with: en)
                    changed = true
                    if !ZVTranslator.containsCJK(working) {
                        break
                    }
                }
            }
        }

        guard changed else {
            return nil
        }

        working = ZVTranslator.normalizePunctuation(working)
        cache.setObject(working as NSString, forKey: nsKey)
        return working
    }

    private static func normalizePunctuation(_ s: String) -> String {
        var out = s
        let repls: [(String, String)] = [
            ("：", ": "),
            ("，", ", "),
            ("。", ". "),
            ("；", "; "),
            ("、", ", "),
            ("（", " ("),
            ("）", ") "),
            ("「", "\""),
            ("」", "\""),
            ("【", "["),
            ("】", "]"),
        ]
        for (a, b) in repls where out.contains(a) {
            out = out.replacingOccurrences(of: a, with: b)
        }
        while out.contains("  ") {
            out = out.replacingOccurrences(of: "  ", with: " ")
        }
        out = out.replacingOccurrences(of: " .", with: ".")
            .replacingOccurrences(of: " ,", with: ",")
            .replacingOccurrences(of: " :", with: ":")
            .replacingOccurrences(of: " )", with: ")")
            .replacingOccurrences(of: "( ", with: "(")
        return out.trimmingCharacters(in: .whitespaces)
    }
}

// MARK: - SwiftUI StringProtocol & Interpolation GOT Hooks
//
// Each extension matches the exact Swift ABI signature and ownership semantics
// of the corresponding SwiftUI symbol imported in ZVStudio's __DATA_CONST,__got.
// Because GOT rebinding only patches ZVStudio's own Mach-O image, calls made
// inside this dylib go directly to SwiftUI.framework with zero recursion.

public extension Text {
    @_silgen_name("zv_hook_Text_StringProtocol")
    init<S: StringProtocol>(_zvContent content: S) {
        let raw = String(content)
        if let translated = ZVTranslator.shared.translate(raw) {
            self.init(verbatim: translated)
        } else {
            self.init(verbatim: raw)
        }
    }
}

public extension LocalizedStringKey.StringInterpolation {
    @_silgen_name("zv_hook_LSK_appendInterpolation_String")
    mutating func _zvAppendInterpolation(_ value: String) {
        let translated = ZVTranslator.shared.translate(value) ?? value
        self.appendInterpolation(translated)
    }
}

public extension Label where Title == Text, Icon == Image {
    @_silgen_name("zv_hook_Label_StringProtocol")
    init<S: StringProtocol>(_zvTitle title: S, systemImage name: String) {
        let raw = String(title)
        let translated = ZVTranslator.shared.translate(raw) ?? raw
        self.init(title: { Text(verbatim: translated) }, icon: { Image(systemName: name) })
    }
}

public extension Button where Label == Text {
    @_silgen_name("zv_hook_Button_StringProtocol")
    init<S: StringProtocol>(_zvTitle title: S, action: @escaping () -> Void) {
        let raw = String(title)
        let translated = ZVTranslator.shared.translate(raw) ?? raw
        self.init(action: action) {
            Text(verbatim: translated)
        }
    }

    @_silgen_name("zv_hook_ButtonRole_StringProtocol")
    init<S: StringProtocol>(_zvTitle title: S, role: ButtonRole?, action: @escaping () -> Void) {
        let raw = String(title)
        let translated = ZVTranslator.shared.translate(raw) ?? raw
        self.init(role: role, action: action) {
            Text(verbatim: translated)
        }
    }
}

public extension Section where Parent == Text, Content: View, Footer == EmptyView {
    @_silgen_name("zv_hook_Section_StringProtocol")
    init<S: StringProtocol>(_zvTitle title: S, @ViewBuilder content: () -> Content) {
        let raw = String(title)
        let translated = ZVTranslator.shared.translate(raw) ?? raw
        self.init(content: content, header: { Text(verbatim: translated) })
    }
}

// MARK: - Foundation & UIKit Objective-C Swizzles
//
// Covers navigationTitle<S>, alert<S>, confirmationDialog<S>, TextField<S>,
// UIKit bars/labels, and dynamic LocalizedStringKey fallback lookups.

private func swizzle(_ cls: AnyClass, _ orig: Selector, _ repl: Selector) {
    guard let m1 = class_getInstanceMethod(cls, orig),
          let m2 = class_getInstanceMethod(cls, repl) else { return }
    method_exchangeImplementations(m1, m2)
}

extension Bundle {
    @objc func zv_localizedString(forKey key: String, value: String?, table tableName: String?) -> String {
        let result = self.zv_localizedString(forKey: key, value: value, table: tableName)
        if self === Bundle.main, ZVTranslator.containsCJK(result) {
            if let translated = ZVTranslator.shared.translate(result) {
                return translated
            }
            if key != result, let translated = ZVTranslator.shared.translate(key) {
                return translated
            }
        }
        return result
    }
}

extension UINavigationItem {
    @objc func zv_setTitle(_ title: String?) {
        if let t = title, let tr = ZVTranslator.shared.translate(t) {
            self.zv_setTitle(tr)
        } else {
            self.zv_setTitle(title)
        }
    }
}

extension UIAlertController {
    @objc func zv_setTitle(_ title: String?) {
        if let t = title, let tr = ZVTranslator.shared.translate(t) {
            self.zv_setTitle(tr)
        } else {
            self.zv_setTitle(title)
        }
    }

    @objc func zv_setMessage(_ message: String?) {
        if let m = message, let tr = ZVTranslator.shared.translate(m) {
            self.zv_setMessage(tr)
        } else {
            self.zv_setMessage(message)
        }
    }
}

extension UITextField {
    @objc func zv_setPlaceholder(_ placeholder: String?) {
        if let p = placeholder, let tr = ZVTranslator.shared.translate(p) {
            self.zv_setPlaceholder(tr)
        } else {
            self.zv_setPlaceholder(placeholder)
        }
    }
}

extension UITabBarItem {
    @objc func zv_setTitle(_ title: String?) {
        if let t = title, let tr = ZVTranslator.shared.translate(t) {
            self.zv_setTitle(tr)
        } else {
            self.zv_setTitle(title)
        }
    }
}

extension UILabel {
    @objc func zv_setText(_ text: String?) {
        if let t = text, let tr = ZVTranslator.shared.translate(t) {
            self.zv_setText(tr)
        } else {
            self.zv_setText(text)
        }
    }
}

private var hooksInstalled = false

@_cdecl("zv_install_objc_hooks")
public func zv_install_objc_hooks() {
    guard !hooksInstalled else { return }
    hooksInstalled = true

    // Warm dictionary lazily on first use; swizzle immediately so early UI loads get translated
    swizzle(
        Bundle.self,
        #selector(Bundle.localizedString(forKey:value:table:)),
        #selector(Bundle.zv_localizedString(forKey:value:table:))
    )
    swizzle(
        UINavigationItem.self,
        #selector(setter: UINavigationItem.title),
        #selector(UINavigationItem.zv_setTitle(_:))
    )
    swizzle(
        UIAlertController.self,
        #selector(setter: UIAlertController.title),
        #selector(UIAlertController.zv_setTitle(_:))
    )
    swizzle(
        UIAlertController.self,
        #selector(setter: UIAlertController.message),
        #selector(UIAlertController.zv_setMessage(_:))
    )
    swizzle(
        UITextField.self,
        #selector(setter: UITextField.placeholder),
        #selector(UITextField.zv_setPlaceholder(_:))
    )
    swizzle(
        UITabBarItem.self,
        #selector(setter: UITabBarItem.title),
        #selector(UITabBarItem.zv_setTitle(_:))
    )
    swizzle(
        UILabel.self,
        #selector(setter: UILabel.text),
        #selector(UILabel.zv_setText(_:))
    )
}
