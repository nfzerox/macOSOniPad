import AppKit
import Combine
import QuartzCore
import SwiftUI

// Exact iOS / iPadOS 27 _UIStatusBarCellularSignalView geometry & animation constants
// extracted from UIKitCore (24C101 arm64e, tbl_420 @2x):
// - 4 bottom-aligned rounded bars: width = 3.0pt, interspace = 1.5pt (exact @2x pixel grid),
//   cornerRadius = 1.15pt, normal heights = [4.5, 6.5, 9.0, 11.5] pt.
// - No-service / searching resting height = barWidth (3.0pt baseline dots).
// - Searching wave cycle (_updateCycleAnimationNow):
//     totalSteps = 4 + 3 = 7, step = 0.175s -> duration = 1.225s
//     per-bar stagger = (i / 7.5) * 1.225s (left-to-right, i = 0..3)
//     keyTimes = [0, 1/7, 3/7, 1], calculationMode = .cubic, tensionValues = [0, -0.5, 1, 0]
//     height values = [3.0, 6.5, 3.0, 3.0]
//     alpha  values = [inactiveAlpha, 0.60, inactiveAlpha, inactiveAlpha]
enum CellularSignalMode: Equatable {
    case off
    case noService
    case searching
    case active(bars: Int)

    static func from(status: CellularStatus) -> CellularSignalMode {
        guard status.isOn else { return .off }
        switch status.state {
        case "no_sim", "error":
            return .noService
        case "booting", "searching":
            return .searching
        case "registered", "connecting":
            if status.signal_dbm < 0 {
                return .active(bars: status.clampedSignalBars)
            }
            return .searching
        case "connected", "suspended", "roaming_blocked":
            if status.signal_dbm < 0 {
                return .active(bars: status.clampedSignalBars)
            }
            // Connected before first signal poll arrives: show bars cleanly rather than empty
            return .active(bars: status.signal_bars > 0 ? status.clampedSignalBars : 3)
        default:
            return status.registered ? .active(bars: status.clampedSignalBars) : .noService
        }
    }
}

enum CellularSignalMetrics {
    static let barCount = 4
    static let barWidth: CGFloat = 3.0
    static let interspace: CGFloat = 1.5
    static let cornerRadius: CGFloat = 1.15
    static let normalHeights: [CGFloat] = [4.5, 6.5, 9.0, 11.5]
    static let restingHeight: CGFloat = 3.0
    static let searchPeakHeight: CGFloat = 6.5

    static let inactiveAlpha: CGFloat = 0.28
    static let searchPeakAlpha: CGFloat = 0.60
    static let activeAlpha: CGFloat = 1.00
    static let offBarAlpha: CGFloat = 0.30

    static let cycleDuration: CFTimeInterval = 7.0 * 0.175 // 1.225s
    static let staggerDivisor: Double = 7.5                // (N + 3) + 0.5
    static let transitionDuration: CFTimeInterval = 0.28

    static let barsWidth: CGFloat = CGFloat(barCount) * barWidth + CGFloat(barCount - 1) * interspace // 16.5pt
    static let barsHeight: CGFloat = 11.5

    // Menu bar template canvas gives 1.25pt breathing room so the diagonal slash in .off never clips.
    static let menuBarSize = NSSize(width: 19.0, height: 14.0)

    static func barX(at index: Int, originX: CGFloat) -> CGFloat {
        originX + CGFloat(index) * (barWidth + interspace)
    }

    static func targetHeights(for mode: CellularSignalMode) -> [CGFloat] {
        switch mode {
        case .noService, .searching:
            return Array(repeating: restingHeight, count: barCount)
        case .active, .off:
            return normalHeights
        }
    }

    static func targetAlphas(for mode: CellularSignalMode) -> [CGFloat] {
        switch mode {
        case .off:
            return Array(repeating: offBarAlpha, count: barCount)
        case .noService, .searching:
            return Array(repeating: inactiveAlpha, count: barCount)
        case .active(let bars):
            let clamped = max(0, min(barCount, bars))
            return (0..<barCount).map { $0 < clamped ? activeAlpha : inactiveAlpha }
        }
    }

    /// Evaluates the exact iOS 27 searching wave pulse [0, 1] for bar `index` at elapsed time `t`.
    /// Matches CAKeyframeAnimation(calculationMode: .cubic, keyTimes: [0, 1/7, 3/7, 1], tensionValues: [0, -0.5, 1, 0]).
    static func searchingWaveFactor(bar index: Int, elapsed: CFTimeInterval) -> CGFloat {
        let delay = (Double(index) / staggerDivisor) * cycleDuration
        var phase = (elapsed - delay).truncatingRemainder(dividingBy: cycleDuration)
        if phase < 0 { phase += cycleDuration }
        let u = phase / cycleDuration

        let t1 = 1.0 / 7.0
        let t2 = 3.0 / 7.0
        if u >= t2 { return 0.0 }

        if u < t1 {
            // Rising segment [0, 1/7]: smooth ease-in to plump peak (C1 matched with falling segment)
            let s = u / t1
            let s2 = s * s
            let s3 = s2 * s
            let h01 = -2.0 * s3 + 3.0 * s2
            let h11 = s3 - s2
            let val = h01 + 0.25 * h11
            return CGFloat(max(0.0, min(1.04, val)))
        } else {
            // Falling segment [1/7, 3/7]: C1 continuous from peak, tension=1.0 zero-slope landing onto baseline
            let s = (u - t1) / (t2 - t1)
            let s2 = s * s
            let s3 = s2 * s
            let h00 = 2.0 * s3 - 3.0 * s2 + 1.0
            let h10 = s3 - 2.0 * s2 + s
            let val = h00 + 0.50 * h10
            return CGFloat(max(0.0, min(1.04, val)))
        }
    }

    static func easeInOutCubic(_ t: Double) -> CGFloat {
        let x = max(0.0, min(1.0, t))
        if x < 0.5 {
            return CGFloat(4.0 * x * x * x)
        }
        let inv = -2.0 * x + 2.0
        return CGFloat(1.0 - (inv * inv * inv) / 2.0)
    }

    /// Renders a crisp @2x Retina bitmap-backed macOS template NSImage for the menu bar.
    static func renderMenuBarTemplateImage(heights: [CGFloat], alphas: [CGFloat], slashProgress: CGFloat) -> NSImage {
        let size = menuBarSize
        let scale: CGFloat = 2.0
        guard let rep = NSBitmapImageRep(
            bitmapDataPlanes: nil,
            pixelsWide: Int(size.width * scale),
            pixelsHigh: Int(size.height * scale),
            bitsPerSample: 8,
            samplesPerPixel: 4,
            hasAlpha: true,
            isPlanar: false,
            colorSpaceName: .deviceRGB,
            bytesPerRow: 0,
            bitsPerPixel: 0
        ) else {
            return NSImage(size: size)
        }
        rep.size = size

        // NSGraphicsContext(bitmapImageRep:) already maps rep.size (pt) -> pixelsWide/High (2x);
        // do NOT apply an extra scaleBy(2, 2) or coordinates double to 4x!
        NSGraphicsContext.saveGraphicsState()
        if let nsCtx = NSGraphicsContext(bitmapImageRep: rep) {
            NSGraphicsContext.current = nsCtx
            let ctx = nsCtx.cgContext

            let originX = floor((size.width - barsWidth) * 0.5 * 2.0) / 2.0
            let originY: CGFloat = 1.0

            for i in 0..<barCount {
                let h = max(restingHeight * 0.85, heights[i])
                let a = max(0.0, min(1.0, alphas[i]))
                let rect = CGRect(x: barX(at: i, originX: originX), y: originY, width: barWidth, height: h)
                let path = CGPath(roundedRect: rect, cornerWidth: cornerRadius, cornerHeight: cornerRadius, transform: nil)
                ctx.setFillColor(NSColor.black.withAlphaComponent(a).cgColor)
                ctx.addPath(path)
                ctx.fillPath()
            }

            if slashProgress > 0.01 {
                // Diagonal slash matching macOS 27 wifi.slash (top-left -> bottom-right with clean knockout gap)
                let p0 = CGPoint(x: originX + 0.75, y: originY + barsHeight + 0.75)
                let p1 = CGPoint(x: originX + barsWidth - 0.75, y: originY - 0.25)
                let endPt = CGPoint(
                    x: p0.x + (p1.x - p0.x) * slashProgress,
                    y: p0.y + (p1.y - p0.y) * slashProgress
                )

                ctx.setBlendMode(.clear)
                ctx.setLineCap(.round)
                ctx.setLineWidth(3.1)
                ctx.beginPath()
                ctx.move(to: p0)
                ctx.addLine(to: endPt)
                ctx.strokePath()

                ctx.setBlendMode(.normal)
                ctx.setStrokeColor(NSColor.black.withAlphaComponent(min(1.0, slashProgress)).cgColor)
                ctx.setLineCap(.round)
                ctx.setLineWidth(1.45)
                ctx.beginPath()
                ctx.move(to: p0)
                ctx.addLine(to: endPt)
                ctx.strokePath()
            }
        }
        NSGraphicsContext.restoreGraphicsState()

        let img = NSImage(size: size)
        img.addRepresentation(rep)
        img.isTemplate = true
        img.accessibilityDescription = L("Cellular Data")
        return img
    }

    static let searchingFrameCount = 24
    static let searchingFrameInterval: TimeInterval = cycleDuration / Double(searchingFrameCount)
    static let searchingFrames: [NSImage] = (0..<searchingFrameCount).map { idx in
        let elapsed = (Double(idx) / Double(searchingFrameCount)) * cycleDuration
        var h = [CGFloat](repeating: restingHeight, count: barCount)
        var a = [CGFloat](repeating: inactiveAlpha, count: barCount)
        for i in 0..<barCount {
            let w = searchingWaveFactor(bar: i, elapsed: elapsed)
            h[i] = restingHeight + w * (searchPeakHeight - restingHeight)
            a[i] = inactiveAlpha + w * (searchPeakAlpha - inactiveAlpha)
        }
        return renderMenuBarTemplateImage(heights: h, alphas: a, slashProgress: 0.0)
    }
}

/// Drives smooth 20fps menu bar template icon animations ONLY during searching or mode transitions;
/// uses pre-rendered frames during searching and invalidates its timer immediately when settled (0% idle CPU).
final class CellularMenuBarIconAnimator: ObservableObject {
    @Published private(set) var image: NSImage

    private var mode: CellularSignalMode = .off
    private var currentHeights: [CGFloat]
    private var currentAlphas: [CGFloat]
    private var currentSlash: CGFloat

    private var fromHeights: [CGFloat]
    private var fromAlphas: [CGFloat]
    private var fromSlash: CGFloat
    private var transitionStart: CFTimeInterval?

    private var searchEpoch: CFTimeInterval = CACurrentMediaTime()
    private var lastSearchFrameIdx: Int = -1
    private var timer: Timer?

    init(initialMode: CellularSignalMode = .off) {
        self.mode = initialMode
        let h = CellularSignalMetrics.targetHeights(for: initialMode)
        let a = CellularSignalMetrics.targetAlphas(for: initialMode)
        let s: CGFloat = (initialMode == .off) ? 1.0 : 0.0
        self.currentHeights = h
        self.currentAlphas = a
        self.currentSlash = s
        self.fromHeights = h
        self.fromAlphas = a
        self.fromSlash = s
        self.image = initialMode == .searching
            ? CellularSignalMetrics.searchingFrames[0]
            : CellularSignalMetrics.renderMenuBarTemplateImage(heights: h, alphas: a, slashProgress: s)
        if initialMode == .searching {
            startTimer()
        }
    }

    deinit {
        timer?.invalidate()
    }

    func update(mode newMode: CellularSignalMode) {
        guard newMode != mode else { return }
        let now = CACurrentMediaTime()

        // Snapshot current visual pose so every transition is completely seamless with zero jump
        fromHeights = currentHeights
        fromAlphas = currentAlphas
        fromSlash = currentSlash
        transitionStart = now
        lastSearchFrameIdx = -1

        if newMode == .searching && mode != .searching {
            searchEpoch = now
        }
        mode = newMode
        startTimer()
        tick()
    }

    private func startTimer() {
        guard timer == nil else { return }
        let t = Timer(timeInterval: CellularSignalMetrics.searchingFrameInterval, repeats: true) { [weak self] _ in
            self?.tick()
        }
        RunLoop.main.add(t, forMode: .common)
        timer = t
    }

    private func stopTimer() {
        timer?.invalidate()
        timer = nil
    }

    private func tick() {
        let now = CACurrentMediaTime()

        var targetH = CellularSignalMetrics.targetHeights(for: mode)
        var targetA = CellularSignalMetrics.targetAlphas(for: mode)
        let targetSlash: CGFloat = (mode == .off) ? 1.0 : 0.0

        var searchFrameIdx: Int?
        if mode == .searching {
            let elapsed = now - searchEpoch
            let frac = elapsed.truncatingRemainder(dividingBy: CellularSignalMetrics.cycleDuration) / CellularSignalMetrics.cycleDuration
            let norm = frac < 0 ? frac + 1.0 : frac
            searchFrameIdx = Int(norm * Double(CellularSignalMetrics.searchingFrameCount)) % CellularSignalMetrics.searchingFrameCount
            for i in 0..<CellularSignalMetrics.barCount {
                let w = CellularSignalMetrics.searchingWaveFactor(bar: i, elapsed: elapsed)
                targetH[i] = CellularSignalMetrics.restingHeight + w * (CellularSignalMetrics.searchPeakHeight - CellularSignalMetrics.restingHeight)
                targetA[i] = CellularSignalMetrics.inactiveAlpha + w * (CellularSignalMetrics.searchPeakAlpha - CellularSignalMetrics.inactiveAlpha)
            }
        }

        var stillTransitioning = false
        if let start = transitionStart {
            let rawT = (now - start) / CellularSignalMetrics.transitionDuration
            if rawT >= 1.0 {
                transitionStart = nil
                currentHeights = targetH
                currentAlphas = targetA
                currentSlash = targetSlash
            } else {
                stillTransitioning = true
                let k = CellularSignalMetrics.easeInOutCubic(rawT)
                for i in 0..<CellularSignalMetrics.barCount {
                    currentHeights[i] = fromHeights[i] + (targetH[i] - fromHeights[i]) * k
                    currentAlphas[i] = fromAlphas[i] + (targetA[i] - fromAlphas[i]) * k
                }
                currentSlash = fromSlash + (targetSlash - fromSlash) * k
            }
        } else {
            currentHeights = targetH
            currentAlphas = targetA
            currentSlash = targetSlash
        }

        if mode == .searching && !stillTransitioning, let idx = searchFrameIdx {
            if idx != lastSearchFrameIdx {
                lastSearchFrameIdx = idx
                image = CellularSignalMetrics.searchingFrames[idx]
            }
        } else {
            image = CellularSignalMetrics.renderMenuBarTemplateImage(
                heights: currentHeights,
                alphas: currentAlphas,
                slashProgress: currentSlash
            )
        }

        if mode != .searching && !stillTransitioning {
            stopTimer()
        }
    }
}

/// Real CoreAnimation replica of iOS 27 `_UIStatusBarCellularSignalView` for the menu bar panel.
/// Uses 4 real CALayers with Apple's exact `CAKeyframeAnimation` (`calculationMode = .cubic`,
/// `tensionValues = [0, -0.5, 1, 0]`, `keyTimes = [0, 1/7, 3/7, 1]`, `duration = 1.225s`).
final class NativeCellularSignalNSView: NSView {
    private var barLayers: [CALayer] = []
    private let slashMaskLayer = CAShapeLayer()
    private let slashLayer = CAShapeLayer()
    private let barsContainer = CALayer()
    private var currentMode: CellularSignalMode?
    private var scaleFactor: CGFloat = 1.0

    override var intrinsicContentSize: NSSize {
        NSSize(
            width: ceil((CellularSignalMetrics.barsWidth + 2.0) * scaleFactor),
            height: ceil((CellularSignalMetrics.barsHeight + 2.0) * scaleFactor)
        )
    }

    init(scale: CGFloat = 1.0) {
        self.scaleFactor = scale
        super.init(frame: .zero)
        wantsLayer = true
        setupLayers()
    }

    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    private func setupLayers() {
        guard let root = layer else { return }
        root.masksToBounds = false

        barsContainer.masksToBounds = false
        root.addSublayer(barsContainer)

        let w = CellularSignalMetrics.barWidth * scaleFactor
        let r = CellularSignalMetrics.cornerRadius * scaleFactor
        let restingH = CellularSignalMetrics.restingHeight * scaleFactor

        for _ in 0..<CellularSignalMetrics.barCount {
            let bar = CALayer()
            bar.anchorPoint = CGPoint(x: 0.5, y: 0.0) // bottom-aligned baseline
            bar.bounds = CGRect(x: 0, y: 0, width: w, height: restingH)
            bar.cornerRadius = r
            bar.cornerCurve = .continuous
            barsContainer.addSublayer(bar)
            barLayers.append(bar)
        }

        slashLayer.fillColor = nil
        slashLayer.lineCap = .round
        slashLayer.lineWidth = 1.45 * scaleFactor
        slashLayer.opacity = 0.0
        root.addSublayer(slashLayer)
    }

    override func layout() {
        super.layout()
        guard let root = layer else { return }
        let b = bounds
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        barsContainer.frame = b
        slashLayer.frame = b

        let totalW = CellularSignalMetrics.barsWidth * scaleFactor
        let totalH = CellularSignalMetrics.barsHeight * scaleFactor
        let originX = (b.width - totalW) * 0.5
        let originY = (b.height - totalH) * 0.5
        let w = CellularSignalMetrics.barWidth * scaleFactor
        let gap = CellularSignalMetrics.interspace * scaleFactor

        for i in 0..<barLayers.count {
            let x = originX + CGFloat(i) * (w + gap) + w * 0.5
            barLayers[i].position = CGPoint(x: x, y: originY)
        }

        let slashPath = CGMutablePath()
        slashPath.move(to: CGPoint(x: originX + 0.6 * scaleFactor, y: originY + totalH + 0.6 * scaleFactor))
        slashPath.addLine(to: CGPoint(x: originX + totalW - 0.6 * scaleFactor, y: originY - 0.4 * scaleFactor))
        slashLayer.path = slashPath

        // Update knockout mask on barsContainer when off
        updateSlashMask(bounds: b, slashPath: slashPath)
        CATransaction.commit()
        _ = root
    }

    private func updateSlashMask(bounds b: CGRect, slashPath: CGPath) {
        if currentMode == .off {
            // Even-odd mask: full rect minus thick diagonal knockout band
            let maskPath = CGMutablePath()
            maskPath.addRect(b.insetBy(dx: -4, dy: -4))
            let stroked = slashPath.copy(
                strokingWithWidth: 3.1 * scaleFactor,
                lineCap: .round,
                lineJoin: .round,
                miterLimit: 4
            )
            maskPath.addPath(stroked)
            slashMaskLayer.frame = b
            slashMaskLayer.fillRule = .evenOdd
            slashMaskLayer.fillColor = NSColor.black.cgColor
            slashMaskLayer.path = maskPath
            barsContainer.mask = slashMaskLayer
        } else {
            barsContainer.mask = nil
        }
    }

    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        if let m = currentMode {
            apply(mode: m, animated: false, forceRefresh: true)
        }
    }

    private func resolvedColors() -> (active: CGColor, inactive: CGColor, searchPeak: CGColor, offBar: CGColor) {
        var active = NSColor.labelColor
        effectiveAppearance.performAsCurrentDrawingAppearance {
            active = NSColor.labelColor
        }
        return (
            active: active.cgColor,
            inactive: active.withAlphaComponent(CellularSignalMetrics.inactiveAlpha).cgColor,
            searchPeak: active.withAlphaComponent(CellularSignalMetrics.searchPeakAlpha).cgColor,
            offBar: active.withAlphaComponent(CellularSignalMetrics.offBarAlpha).cgColor
        )
    }

    func apply(mode: CellularSignalMode, animated: Bool, forceRefresh: Bool = false) {
        let modeChanged = (currentMode != mode)
        if !modeChanged && !forceRefresh { return }
        currentMode = mode
        let colors = resolvedColors()
        let w = CellularSignalMetrics.barWidth * scaleFactor

        if mode == .searching {
            // Clear off mask & slash
            barsContainer.mask = nil
            slashLayer.opacity = 0.0

            // Set resting baseline before attaching CoreAnimation cycle group
            let minH = CellularSignalMetrics.restingHeight * scaleFactor
            let maxH = CellularSignalMetrics.searchPeakHeight * scaleFactor

            CATransaction.begin()
            CATransaction.setDisableActions(!animated || !modeChanged)
            CATransaction.setAnimationDuration(CellularSignalMetrics.transitionDuration)
            for bar in barLayers {
                bar.bounds = CGRect(x: 0, y: 0, width: w, height: minH)
                bar.backgroundColor = colors.inactive
            }
            CATransaction.commit()

            // Attach exact iOS 27 `_updateCycleAnimationNow` CAAnimationGroup if not running (or appearance changed)
            let keyTimes: [NSNumber] = [
                0.0,
                NSNumber(value: 1.0 / 7.0),
                NSNumber(value: 3.0 / 7.0),
                1.0
            ]
            let tensionValues: [NSNumber] = [0.0, -0.5, 1.0, 0.0]
            let dur = CellularSignalMetrics.cycleDuration

            for i in 0..<barLayers.count {
                let bar = barLayers[i]
                bar.removeAnimation(forKey: "searching")

                let colorAnim = CAKeyframeAnimation(keyPath: "backgroundColor")
                colorAnim.keyTimes = keyTimes
                colorAnim.calculationMode = .cubic
                colorAnim.tensionValues = tensionValues
                colorAnim.values = [colors.inactive, colors.searchPeak, colors.inactive, colors.inactive]

                let heightAnim = CAKeyframeAnimation(keyPath: "bounds.size.height")
                heightAnim.keyTimes = keyTimes
                heightAnim.calculationMode = .cubic
                heightAnim.tensionValues = tensionValues
                heightAnim.values = [minH, maxH, minH, minH]

                let group = CAAnimationGroup()
                group.duration = dur
                group.repeatCount = .infinity
                group.autoreverses = false
                group.isRemovedOnCompletion = false
                group.animations = [colorAnim, heightAnim]

                // Exact left-to-right stagger: delay(i) = (i / 7.5) * 1.225s
                let delay = (Double(i) / CellularSignalMetrics.staggerDivisor) * dur
                group.timeOffset = dur - delay

                bar.add(group, forKey: "searching")
            }
            return
        }

        // Non-searching state: capture current presentation state so leaving searching has zero jump
        var startHeights = [CGFloat]()
        var startColors = [CGColor]()
        for bar in barLayers {
            let pres = bar.presentation() ?? bar
            startHeights.append(pres.bounds.height)
            startColors.append(pres.backgroundColor ?? colors.inactive)
            bar.removeAnimation(forKey: "searching")
        }

        let targetHeights = CellularSignalMetrics.targetHeights(for: mode).map { $0 * scaleFactor }
        let targetColors: [CGColor] = {
            switch mode {
            case .off:
                return Array(repeating: colors.offBar, count: CellularSignalMetrics.barCount)
            case .noService, .searching:
                return Array(repeating: colors.inactive, count: CellularSignalMetrics.barCount)
            case .active(let bars):
                let clamped = max(0, min(CellularSignalMetrics.barCount, bars))
                return (0..<CellularSignalMetrics.barCount).map { $0 < clamped ? colors.active : colors.inactive }
            }
        }()

        // Snap model layer to captured presentation state without animation, then animate cleanly to target
        if animated && modeChanged {
            CATransaction.begin()
            CATransaction.setDisableActions(true)
            for i in 0..<barLayers.count {
                barLayers[i].bounds = CGRect(x: 0, y: 0, width: w, height: startHeights[i])
                barLayers[i].backgroundColor = startColors[i]
            }
            CATransaction.commit()
        }

        CATransaction.begin()
        CATransaction.setDisableActions(!animated)
        CATransaction.setAnimationDuration(CellularSignalMetrics.transitionDuration)
        CATransaction.setAnimationTimingFunction(CAMediaTimingFunction(name: .easeInEaseOut))

        for i in 0..<barLayers.count {
            barLayers[i].bounds = CGRect(x: 0, y: 0, width: w, height: targetHeights[i])
            barLayers[i].backgroundColor = targetColors[i]
        }

        slashLayer.strokeColor = colors.active
        slashLayer.opacity = (mode == .off) ? 0.85 : 0.0
        CATransaction.commit()

        if let p = slashLayer.path {
            updateSlashMask(bounds: bounds, slashPath: p)
        }
    }
}

struct IOSCellularSignalView: NSViewRepresentable {
    let mode: CellularSignalMode
    var scale: CGFloat = 1.0

    func makeNSView(context: Context) -> NativeCellularSignalNSView {
        let view = NativeCellularSignalNSView(scale: scale)
        view.apply(mode: mode, animated: false)
        return view
    }

    func updateNSView(_ nsView: NativeCellularSignalNSView, context: Context) {
        nsView.apply(mode: mode, animated: true)
    }
}
