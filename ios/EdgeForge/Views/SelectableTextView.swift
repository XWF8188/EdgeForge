import SwiftUI
import UIKit

/// 只读可选文本视图（v0.1.7）。
///
/// 背景：v0.1.6 用 SwiftUI `Text.textSelection(.enabled)` 做长按选段复制，
/// Breeze 真机验证无效（历史日志/终端/服务器信息均选不了）。
/// 改用 UIKit `UITextView`（isEditable=false、isSelectable=true），
/// 这是 iOS 原生选段复制路径，长按出选区手柄、菜单含复制。
///
/// 流畅约束：
/// - 内容不变时不重设 attributedText，避免选区被清、避免重复排版；
/// - 终端流式追加时仅当用户已在底部且无选区才自动滚到底，
///   用户正在选段/上翻查看时不抢滚动、不清选区；
/// - 小块文本（服务器信息/客户端地址）关滚动、按内容定高，
///   不嵌套滚动手势。
struct SelectableTextView: UIViewRepresentable {
    /// 富文本内容（终端彩色行用）；与 plainText 二选一，优先 attributed。
    var attributedText: NSAttributedString? = nil
    var plainText: String = ""
    var font: UIFont = .preferredFont(forTextStyle: .footnote)
    var textColor: UIColor = .label
    var backgroundColor: UIColor = .clear
    /// true = 自身滚动（历史日志全文、终端）；false = 按内容定高（小块文本）。
    var isScrollEnabled: Bool = true
    /// 流式追加时自动滚到底（仅终端开；用户选段/上翻时不抢）。
    var autoScrollToBottom: Bool = false
    var contentInset: UIEdgeInsets = UIEdgeInsets(
        top: 8, left: 8, bottom: 8, right: 8)

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeUIView(context: Context) -> UITextView {
        let view = CopyOnlyTextView()
        view.isEditable = false
        view.isSelectable = true
        view.isScrollEnabled = isScrollEnabled
        view.dataDetectorTypes = []
        view.backgroundColor = backgroundColor
        view.textColor = textColor
        view.font = font
        view.adjustsFontForContentSizeCategory = true
        view.textContainerInset = contentInset
        view.textContainer.lineFragmentPadding = 0
        view.alwaysBounceVertical = isScrollEnabled
        view.showsVerticalScrollIndicator = isScrollEnabled
        apply(to: view, coordinator: context.coordinator, initial: true)
        return view
    }

    func updateUIView(_ view: UITextView, context: Context) {
        view.backgroundColor = backgroundColor
        view.isScrollEnabled = isScrollEnabled
        apply(to: view, coordinator: context.coordinator, initial: false)
    }

    /// 非滚动小块文本按宽度定高；滚动型由 SwiftUI 布局给高。
    func sizeThatFits(_ proposal: ProposedViewSize, uiView: UITextView,
                      context: Context) -> CGSize? {
        guard !isScrollEnabled else { return nil }
        let width = proposal.width ?? UIView.layoutFittingExpandedSize.width
        let fitted = uiView.sizeThatFits(
            CGSize(width: width, height: .greatestFiniteMagnitude))
        return CGSize(width: width, height: ceil(fitted.height))
    }

    private var resolvedAttributed: NSAttributedString {
        if let attributedText { return attributedText }
        return NSAttributedString(
            string: plainText,
            attributes: [.font: font, .foregroundColor: textColor])
    }

    private func apply(to view: UITextView, coordinator: Coordinator,
                       initial: Bool) {
        let newText = resolvedAttributed
        // 内容未变不重设：保住选区，也避免长日志重复排版。
        if !initial, coordinator.lastText?.isEqual(to: newText) == true {
            return
        }
        let wasNearBottom = isNearBottom(view)
        let hadSelection = view.selectedRange.length > 0
        let oldSelection = view.selectedRange
        // 增量追加：新文本以旧文本为前缀时只 append 尾部，
        // 避免长日志整段重设与全量重排版（终端流式追加路径）。
        if let old = coordinator.lastText, newText.length > old.length,
           (newText.string as NSString).hasPrefix(old.string) {
            let suffix = newText.attributedSubstring(
                from: NSRange(location: old.length,
                              length: newText.length - old.length))
            view.textStorage.append(suffix)
        } else {
            view.attributedText = newText
        }
        coordinator.lastText = newText
        if hadSelection {
            // 流式追加不清用户选区（范围钳制到新文本长度内）。
            let location = min(oldSelection.location, newText.length)
            let length = min(oldSelection.length,
                             max(0, newText.length - location))
            view.selectedRange = NSRange(location: location, length: length)
        }
        if autoScrollToBottom, isScrollEnabled,
           initial || (wasNearBottom && !hadSelection) {
            DispatchQueue.main.async {
                let bottom = max(
                    0, view.contentSize.height
                        - view.bounds.height
                        + view.adjustedContentInset.bottom)
                view.setContentOffset(
                    CGPoint(x: 0, y: bottom), animated: false)
            }
        }
        if !isScrollEnabled {
            view.invalidateIntrinsicContentSize()
        }
    }

    private func isNearBottom(_ view: UITextView) -> Bool {
        guard view.bounds.height > 0 else { return true }
        let visibleBottom = view.contentOffset.y + view.bounds.height
            - view.adjustedContentInset.bottom
        // 容差 40pt：贴底跟随，上翻超过容差视为用户在查看历史。
        return view.contentSize.height - visibleBottom <= 40
    }

    final class Coordinator {
        var lastText: NSAttributedString?
    }
}

extension UIFont {
    /// 等宽字体（跟随动态字体缩放），日志/终端用。
    static func monospacedScaled(
        _ style: UIFont.TextStyle, weight: UIFont.Weight = .regular
    ) -> UIFont {
        let base = UIFont.preferredFont(forTextStyle: style)
        let mono = UIFont.monospacedSystemFont(
            ofSize: base.pointSize, weight: weight)
        return UIFontMetrics(forTextStyle: style).scaledFont(for: mono)
    }
}


/// 菜单只留复制/全选：只读日志不出现粘贴/剪切/分享等无关项。
final class CopyOnlyTextView: UITextView {
    override func canPerformAction(_ action: Selector,
                                   withSender sender: Any?) -> Bool {
        action == #selector(copy(_:)) || action == #selector(selectAll(_:))
    }
}
