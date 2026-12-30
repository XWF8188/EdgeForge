import SwiftUI
import UIKit
import XCTest
@testable import EdgeForge

/// v0.1.7：日志选择性复制改只读可选 UITextView。
/// 本地无 Swift 工具链未运行，CI 模拟器运行；真机选段手感仍需真机验。
@MainActor
final class SelectableTextViewTests: XCTestCase {

    func testSelectableReadOnlyTextView() {
        let host = UIHostingController(
            rootView: SelectableTextView(
                plainText: "第一行\n第二行",
                font: .monospacedScaled(.footnote),
                isScrollEnabled: true))
        let window = UIWindow(frame: CGRect(x: 0, y: 0, width: 320, height: 480))
        window.rootViewController = host
        window.makeKeyAndVisible()
        host.view.layoutIfNeeded()
        RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.5))
        host.view.layoutIfNeeded()

        let textView = findTextView(in: host.view)
        XCTAssertNotNil(textView)
        XCTAssertEqual(textView?.isEditable, false)
        XCTAssertEqual(textView?.isSelectable, true)
        XCTAssertEqual(textView?.text, "第一行\n第二行")
    }

    func testVersionIs017() {
        XCTAssertEqual(AppConfig.version, "0.1.10")
        XCTAssertEqual(CFScanData.version, "0.1.10")
    }

    private func findTextView(in view: UIView) -> UITextView? {
        if let textView = view as? UITextView { return textView }
        for subview in view.subviews {
            if let found = findTextView(in: subview) { return found }
        }
        return nil
    }
}
