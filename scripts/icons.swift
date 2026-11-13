// Render all iPhone icon sizes from Quick Look's rendering of Resources/Logo.svg.
import AppKit
import Foundation

let sourceURL = URL(fileURLWithPath: CommandLine.arguments[1])
guard let image = NSImage(contentsOf: sourceURL),
      let source = image.cgImage(forProposedRect: nil, context: nil, hints: nil) else {
    fatalError("Cannot read the native SVG thumbnail")
}
let fm = FileManager.default
let catalog = "build/Roger.xcassets"
let iconset = catalog + "/RogerIcon.appiconset"
try fm.createDirectory(atPath: iconset, withIntermediateDirectories: true)

func render(_ pixels: Int, _ path: String) throws {
    guard let context = CGContext(data: nil, width: pixels, height: pixels, bitsPerComponent: 8,
        bytesPerRow: pixels * 4, space: CGColorSpaceCreateDeviceRGB(),
        bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue) else { fatalError("Cannot create icon context") }
    context.setFillColor(CGColor(gray: 1, alpha: 1))
    context.fill(CGRect(x: 0, y: 0, width: pixels, height: pixels))
    context.interpolationQuality = .high
    context.draw(source, in: CGRect(x: 0, y: 0, width: pixels, height: pixels))
    guard let output = context.makeImage(), let png = NSBitmapImageRep(cgImage: output).representation(using: .png, properties: [:]) else { fatalError("Cannot encode icon") }
    try png.write(to: URL(fileURLWithPath: path))
}

var images: [[String: String]] = []
for points in [20, 29, 40, 60] {
    for scale in [2, 3] {
        let name = "RogerIcon\(points)@\(scale)x.png"
        try render(points * scale, iconset + "/" + name)
        images.append(["filename": name, "idiom": "iphone", "size": "\(points)x\(points)", "scale": "\(scale)x"])
    }
}
try render(1024, iconset + "/RogerIcon1024.png")
try render(512, "build/AppLogo.png")
images.append(["filename": "RogerIcon1024.png", "idiom": "ios-marketing", "size": "1024x1024", "scale": "1x"])
try JSONSerialization.data(withJSONObject: ["images": images, "info": ["author": "xcode", "version": 1]], options: [.sortedKeys])
    .write(to: URL(fileURLWithPath: iconset + "/Contents.json"))
try JSONSerialization.data(withJSONObject: ["info": ["author": "xcode", "version": 1]], options: [.sortedKeys])
    .write(to: URL(fileURLWithPath: catalog + "/Contents.json"))
