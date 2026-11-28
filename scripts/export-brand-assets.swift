// Regenerate the checked-in artwork from the shared Night Moth silhouette.
// Run from the repository root using: swift scripts/export-brand-assets.swift
import AppKit
import CoreText
import ImageIO

let files = FileManager.default
let brand = "docs/design/saffev-logo"
let master = try String(contentsOfFile: "studio-web/brand-mark.svg", encoding: .utf8)
let moth = master.split(separator: "\n").first { $0.contains("<path ") }!
    .trimmingCharacters(in: .whitespaces)
let paper = "#F5F0E8"
let dark = "#161310"

func svg(_ width: Int, _ height: Int, _ label: String, _ content: String) -> String {
    """
    <svg xmlns="http://www.w3.org/2000/svg" width="\(width)" height="\(height)" viewBox="0 0 \(width) \(height)" role="img" aria-label="\(label)">
    \(content)
    </svg>

    """
}

func group(_ content: String, fill: String, transform: String) -> String {
    "<g fill=\"\(fill)\" transform=\"\(transform)\">\(content)</g>"
}

func rect(_ x: Int, _ y: Int, _ w: Int, _ h: Int, _ fill: String, radius: Int = 0) -> String {
    "<rect x=\"\(x)\" y=\"\(y)\" width=\"\(w)\" height=\"\(h)\" rx=\"\(radius)\" fill=\"\(fill)\"/>"
}

func save(_ text: String, _ path: String) throws {
    try text.write(toFile: path, atomically: true, encoding: .utf8)
}

func sips(_ arguments: [String]) throws {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/sips")
    process.arguments = arguments
    process.standardOutput = FileHandle.nullDevice
    try process.run()
    process.waitUntilExit()
    guard process.terminationStatus == 0 else {
        throw NSError(domain: "sips", code: Int(process.terminationStatus),
                      userInfo: [NSLocalizedDescriptionKey: arguments.joined(separator: " ")])
    }
}

func export(_ text: String, _ stem: String) throws {
    try save(text, stem + ".svg")
    try sips(["-s", "format", "png", stem + ".svg", "--out", stem + ".png"])
}

// Outline the wordmark so the logo renders consistently without installed fonts.
let wordmarkFont = CTFontCreateWithName("HelveticaNeue-Medium" as CFString, 148, nil)
let letters = Array("Saffev".utf16)
var glyphs = [CGGlyph](repeating: 0, count: letters.count)
precondition(CTFontGetGlyphsForCharacters(wordmarkFont, letters, &glyphs, letters.count))
var advances = [CGSize](repeating: .zero, count: glyphs.count)
CTFontGetAdvancesForGlyphs(wordmarkFont, .horizontal, glyphs, &advances, glyphs.count)
var x: CGFloat = 0
var outline = ""
for (glyph, advance) in zip(glyphs, advances) {
    var transform = CGAffineTransform(a: 1, b: 0, c: 0, d: -1, tx: x, ty: 0)
    let path = CTFontCreatePathForGlyph(wordmarkFont, glyph, &transform)!
    path.applyWithBlock { element in
        func point(_ index: Int) -> String {
            let p = element.pointee.points[index]
            return String(format: "%.2f %.2f", locale: Locale(identifier: "en_US_POSIX"), p.x, p.y)
        }
        switch element.pointee.type {
        case .moveToPoint: outline += "M" + point(0)
        case .addLineToPoint: outline += "L" + point(0)
        case .addQuadCurveToPoint: outline += "Q" + point(0) + " " + point(1)
        case .addCurveToPoint: outline += "C" + point(0) + " " + point(1) + " " + point(2)
        case .closeSubpath: outline += "Z"
        @unknown default: preconditionFailure("Unknown Core Graphics path element")
        }
    }
    x += advance.width - 4
}
let wordmark = "<path d=\"\(outline)\"/>"

let mono = [
    ("green", "#11766E"), ("pine", "#163C37"), ("mint", "#5CC4B3"),
    ("cream", paper), ("white", "#FFFFFF"), ("ink", "#1C1A16")
]
let appearances = mono.map { (name: $0.0, mark: $0.1, text: $0.1, ground: "none") } + [
    (name: "light", mark: "#11766E", text: "#1C1A16", ground: paper),
    (name: "dark", mark: "#5CC4B3", text: "#F1EBE0", ground: dark)
]

for appearance in appearances {
    let markGround = appearance.ground == "none" ? "" : rect(0, 0, 1024, 1024, appearance.ground)
    let lockupGround = appearance.ground == "none" ? "" : rect(0, 0, 820, 300, appearance.ground)
    let mark = markGround
        + group(moth, fill: appearance.mark, transform: "scale(2)")
    let lockup = lockupGround
        + group(moth, fill: appearance.mark, transform: "translate(35 22) scale(.5)")
        + group(wordmark, fill: appearance.text, transform: "translate(321 200)")
    try export(svg(1024, 1024, "Saffev Night Moth in \(appearance.name)", mark),
               "\(brand)/saffev-mark-\(appearance.name)")
    try export(svg(820, 300, "Saffev logo in \(appearance.name)", lockup),
               "\(brand)/saffev-lockup-\(appearance.name)")
}

let favicon = """
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">
  <style>
    path { fill: #11766E; }
    @media (prefers-color-scheme: dark) { path { fill: #5CC4B3; } }
  </style>
  \(moth)
</svg>

"""
try save(favicon, "studio-web/favicon.svg")

let tile = rect(100, 100, 824, 824, "#0F1715", radius: 185)
    + "<rect x=\"102\" y=\"102\" width=\"820\" height=\"820\" rx=\"183\" fill=\"none\" stroke=\"#FFFFFF\" stroke-opacity=\".12\" stroke-width=\"4\"/>"
    + group(moth, fill: "#5CC4B3", transform: "translate(160 160) scale(1.375)")
try export(svg(1024, 1024, "Saffev macOS app icon", tile), "packaging/macos/Saffev-AppIcon")

let sizes = "\(brand)/sizes"
try files.createDirectory(atPath: sizes, withIntermediateDirectories: true)
for size in [16, 24, 32, 48, 64, 128, 256, 512] {
    let px = String(size)
    try sips(["-z", px, px, "\(brand)/saffev-mark-green.png",
              "--out", "\(sizes)/saffev-mark-\(px).png"])
}

let build = "\(brand)/saffev-mark-ink.png"
for size in [16, 32] {
    let px = String(size)
    try sips(["-z", px, px, build, "--out", "\(sizes)/saffev-menubar-\(px).png"])
}

// Store just the alpha values so the native tray can tint the template without
// needing a PNG decoder or a second description of the shape.
let menuURL = URL(fileURLWithPath: "\(sizes)/saffev-menubar-32.png")
let image = CGImageSourceCreateImageAtIndex(CGImageSourceCreateWithURL(menuURL as CFURL, nil)!, 0, nil)!
let side = 32
precondition(image.width == side && image.height == side)
let bitmap = CGContext(data: nil, width: side, height: side, bitsPerComponent: 8,
                       bytesPerRow: side * 4, space: CGColorSpace(name: CGColorSpace.sRGB)!,
                       bitmapInfo: CGBitmapInfo.byteOrder32Big.rawValue |
                           CGImageAlphaInfo.premultipliedLast.rawValue)!
bitmap.draw(image, in: CGRect(x: 0, y: 0, width: side, height: side))
let pixels = bitmap.data!.assumingMemoryBound(to: UInt8.self)
let alpha = Data((0..<(side * side)).map { pixels[$0 * 4 + 3] })
try files.createDirectory(atPath: "packaging/tray", withIntermediateDirectories: true)
try alpha.write(to: URL(fileURLWithPath: "packaging/tray/saffev-status-alpha.bin"), options: .atomic)

func label(_ text: String, _ x: Int, _ y: Int, _ size: Int, _ fill: String, bold: Bool = false) -> String {
    "<text x=\"\(x)\" y=\"\(y)\" font-family=\"Helvetica Neue, sans-serif\" font-size=\"\(size)\" font-weight=\"\(bold ? 600 : 400)\" fill=\"\(fill)\">\(text)</text>"
}

var proof = rect(0, 0, 1120, 750, "#FAF7F0")
proof += label("Saffev", 42, 78, 54, "#1C1A16", bold: true)
proof += label("Night Moth identity", 46, 112, 20, "#57625D")
for (index, appearance) in appearances.suffix(2).enumerated() {
    let x = 44 + index * 526
    proof += rect(x, 148, 506, 258, appearance.ground, radius: 22)
    proof += label(index == 0 ? "Light" : "Dark", x + 22, 181, 16, appearance.text)
    proof += group(moth, fill: appearance.mark, transform: "translate(\(x + 29) 188) scale(.43)")
    proof += group(wordmark, fill: appearance.text, transform: "translate(\(x + 256) 330) scale(.56)")
}
proof += label("Single-color marks", 46, 452, 19, "#1C1A16", bold: true)
for (index, item) in mono.enumerated() {
    let x = 44 + index * 126
    proof += rect(x, 472, 108, 84, index == 2 || index == 3 || index == 4 ? "#0F1715" : "#E7EEE9", radius: 14)
    proof += group(moth, fill: item.1, transform: "translate(\(x + 18) 478) scale(.14)")
    proof += label(item.0.capitalized, x + 1, 581, 15, "#57625D")
}
proof += rect(899, 437, 170, 170, "#E7EEE9", radius: 20)
proof += "<g transform=\"translate(909 447) scale(.146484375)\">\(tile)</g>"
proof += label("macOS app icon", 905, 627, 15, "#57625D")
proof += label("macOS menu bar · 16 pt", 46, 632, 18, "#1C1A16", bold: true)
for index in 0..<2 {
    let x = 44 + index * 245
    proof += rect(x, 650, 230, 35, index == 0 ? "#E8E9E5" : "#252927", radius: 9)
    proof += group(moth, fill: index == 0 ? "#1C1A16" : "#FFFFFF",
                   transform: "translate(\(x + 107) 659) scale(.03125)")
}
try export(svg(1120, 750, "Night Moth logo variants and menu-bar preview", proof),
           "\(brand)/saffev-logo-preview")
