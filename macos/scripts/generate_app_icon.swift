#!/usr/bin/env swift
// Generates the OkCert macOS .icns icon using pure CoreGraphics + ImageIO
// (safe in headless SSH shells without an Aqua GUI session).
import CoreGraphics
import Foundation
import ImageIO
import UniformTypeIdentifiers

let args = CommandLine.arguments
guard args.count >= 2 else {
    FileHandle.standardError.write(Data("usage: generate_app_icon.swift <output.icns> [dev|prod]\n".utf8))
    exit(2)
}

let outputURL = URL(fileURLWithPath: args[1])
let env = args.count >= 3 ? args[2] : "prod"
let isDev = (env == "dev")

let fileManager = FileManager.default
let iconsetURL = outputURL.deletingPathExtension().appendingPathExtension("iconset")

try? fileManager.removeItem(at: iconsetURL)
try? fileManager.removeItem(at: outputURL)
try fileManager.createDirectory(at: iconsetURL, withIntermediateDirectories: true)

let sizes: [(String, Int)] = [
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024),
]

func renderIcon(side: Int) throws -> CGImage {
    let s = CGFloat(side)
    let cs = CGColorSpaceCreateDeviceRGB()
    let info = CGImageAlphaInfo.premultipliedLast.rawValue
    guard let ctx = CGContext(data: nil, width: side, height: side, bitsPerComponent: 8, bytesPerRow: 0, space: cs, bitmapInfo: info) else {
        throw NSError(domain: "OkCertIcon", code: 1)
    }

    ctx.setAllowsAntialiasing(true)
    ctx.setShouldAntialias(true)
    ctx.clear(CGRect(x: 0, y: 0, width: s, height: s))

    let inset = s * 0.035
    let tile = CGRect(x: inset, y: inset, width: s - inset * 2, height: s - inset * 2)
    let tilePath = CGPath(roundedRect: tile, cornerWidth: s * 0.21, cornerHeight: s * 0.21, transform: nil)

    ctx.saveGState()
    ctx.addPath(tilePath)
    ctx.clip()

    let top = CGColor(colorSpace: cs, components: isDev ? [0.18, 0.13, 0.07, 1.0] : [0.05, 0.17, 0.15, 1.0])!
    let bottom = CGColor(colorSpace: cs, components: isDev ? [0.07, 0.05, 0.02, 1.0] : [0.02, 0.07, 0.06, 1.0])!
    if let grad = CGGradient(colorsSpace: cs, colors: [top, bottom] as CFArray, locations: [0.0, 1.0]) {
        ctx.drawLinearGradient(grad, start: CGPoint(x: s * 0.5, y: tile.maxY), end: CGPoint(x: s * 0.5, y: tile.minY), options: [])
    }

    let glowColor: [CGFloat] = isDev ? [0.95, 0.62, 0.15, 0.34] : [0.46, 0.94, 0.63, 0.30]
    let clearGlow: [CGFloat] = isDev ? [0.95, 0.62, 0.15, 0.0] : [0.46, 0.94, 0.63, 0.0]
    if let glow = CGGradient(colorsSpace: cs, colors: [CGColor(colorSpace: cs, components: glowColor)!, CGColor(colorSpace: cs, components: clearGlow)!] as CFArray, locations: [0.0, 1.0]) {
        let center = CGPoint(x: s * 0.5, y: s * 0.5)
        ctx.drawRadialGradient(glow, startCenter: center, startRadius: 0, endCenter: center, endRadius: s * 0.45, options: [])
    }
    ctx.restoreGState()

    // Border
    ctx.setStrokeColor(CGColor(colorSpace: cs, components: [1.0, 1.0, 1.0, 0.14])!)
    ctx.setLineWidth(max(1.0, s * 0.014))
    ctx.addPath(tilePath)
    ctx.strokePath()

    // Shield path
    let shield = CGMutablePath()
    shield.move(to: CGPoint(x: s * 0.50, y: s * 0.81))
    shield.addLine(to: CGPoint(x: s * 0.75, y: s * 0.71))
    shield.addLine(to: CGPoint(x: s * 0.75, y: s * 0.48))
    shield.addCurve(to: CGPoint(x: s * 0.50, y: s * 0.20), control1: CGPoint(x: s * 0.75, y: s * 0.34), control2: CGPoint(x: s * 0.63, y: s * 0.24))
    shield.addCurve(to: CGPoint(x: s * 0.25, y: s * 0.48), control1: CGPoint(x: s * 0.37, y: s * 0.24), control2: CGPoint(x: s * 0.25, y: s * 0.34))
    shield.addLine(to: CGPoint(x: s * 0.25, y: s * 0.71))
    shield.closeSubpath()

    ctx.setFillColor(CGColor(colorSpace: cs, components: isDev ? [0.95, 0.62, 0.15, 0.18] : [0.46, 0.94, 0.63, 0.18])!)
    ctx.addPath(shield)
    ctx.fillPath()

    ctx.setStrokeColor(CGColor(colorSpace: cs, components: isDev ? [1.0, 0.78, 0.36, 1.0] : [0.46, 0.94, 0.63, 1.0])!)
    ctx.setLineWidth(max(1.2, s * 0.044))
    ctx.setLineJoin(.round)
    ctx.addPath(shield)
    ctx.strokePath()

    // Padlock body inside shield
    let lockBody = CGRect(x: s * 0.39, y: s * 0.37, width: s * 0.22, height: s * 0.18)
    let lockPath = CGPath(roundedRect: lockBody, cornerWidth: s * 0.03, cornerHeight: s * 0.03, transform: nil)
    ctx.setFillColor(CGColor(colorSpace: cs, components: [1.0, 1.0, 1.0, 0.96])!)
    ctx.addPath(lockPath)
    ctx.fillPath()

    // Padlock shackle
    let shackle = CGMutablePath()
    shackle.addArc(center: CGPoint(x: s * 0.50, y: s * 0.56), radius: s * 0.065, startAngle: 0, endAngle: .pi, clockwise: false)
    ctx.setStrokeColor(CGColor(colorSpace: cs, components: [1.0, 1.0, 1.0, 0.96])!)
    ctx.setLineWidth(max(1.2, s * 0.038))
    ctx.setLineCap(.round)
    ctx.addPath(shackle)
    ctx.strokePath()

    guard let cgImage = ctx.makeImage() else {
        throw NSError(domain: "OkCertIcon", code: 2)
    }
    return cgImage
}

func writePNG(_ image: CGImage, to url: URL) throws {
    guard let dest = CGImageDestinationCreateWithURL(url as CFURL, UTType.png.identifier as CFString, 1, nil) else {
        throw NSError(domain: "OkCertIcon", code: 3)
    }
    CGImageDestinationAddImage(dest, image, nil)
    if !CGImageDestinationFinalize(dest) {
        throw NSError(domain: "OkCertIcon", code: 4)
    }
}

for (filename, side) in sizes {
    try writePNG(try renderIcon(side: side), to: iconsetURL.appendingPathComponent(filename))
}

let iconutil = Process()
iconutil.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
iconutil.arguments = ["-c", "icns", iconsetURL.path, "-o", outputURL.path]
try iconutil.run()
iconutil.waitUntilExit()
if iconutil.terminationStatus != 0 {
    exit(iconutil.terminationStatus)
}
try? fileManager.removeItem(at: iconsetURL)
