#!/bin/bash
# Native macOS test build. No Apple identity, secrets or publishing step.
set -euo pipefail

reveal=1
if [[ ${1:-} == --no-open ]]; then
    reveal=0
    shift
fi
if (( $# )); then
    echo "Usage: bash packaging/macos/build.sh [--no-open]" >&2
    exit 2
fi

cd "$(dirname "$0")/../.."
[[ $(uname -s) == Darwin ]] || exit 1
export MACOSX_DEPLOYMENT_TARGET=13.0
export CARGO_TARGET_DIR="$PWD/target"
arch=$(uname -m)
version=$(awk -F'"' '/^version = / {print $2;exit}' Cargo.toml)
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
cargo build --release --locked --bin rustpass
mkdir -p target/macos
stage=$(mktemp -d "$PWD/target/macos/build.XXXXXX")
app="$stage/RustPass.app"
p="$app/Contents"
mkdir -p "$p/MacOS" "$p/Resources"
install -m 755 target/release/rustpass "$p/MacOS/RustPass"
# Render the upstream icon with system tools. Fall back to the matching
# multi-resolution ICO on systems where AppKit cannot decode an SVG.
icons="$stage/RustPass.iconset"
mkdir "$icons"
xcrun swift - "$icons" <<'SWIFT'
import AppKit
import Foundation

let output = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
func render(_ source: String) throws -> Bool {
    guard let image = NSImage(contentsOfFile: source), image.isValid else { return false }
    for size in [16, 32, 128, 256, 512] {
        for scale in [1, 2] {
            let pixels = size * scale
            guard let bitmap = NSBitmapImageRep(bitmapDataPlanes: nil,
                pixelsWide: pixels, pixelsHigh: pixels, bitsPerSample: 8,
                samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0),
                let context = NSGraphicsContext(bitmapImageRep: bitmap) else { return false }
            NSGraphicsContext.saveGraphicsState()
            NSGraphicsContext.current = context
            context.imageInterpolation = .high
            let side = CGFloat(pixels)
            image.draw(in: NSRect(x: 0, y: 0, width: side, height: side),
                       from: .zero, operation: .copy, fraction: 1)
            NSGraphicsContext.restoreGraphicsState()
            guard let data = bitmap.representation(using: .png, properties: [:]) else { return false }
            let suffix = scale == 2 ? "@2x" : ""
            let name = "icon_\(size)x\(size)\(suffix).png"
            try data.write(to: output.appendingPathComponent(name))
        }
    }
    print("Icon source: \(source)")
    return true
}
if try render("assets/icon.svg") == false {
    guard try render("assets/icon.ico") else { fatalError("Cannot render the RustPass icon") }
}
SWIFT
iconutil -c icns "$icons" -o "$p/Resources/RustPass.icns"
cp LICENSE "$p/Resources/LICENSE"
cat > "$p/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>RustPass</string>
<key>CFBundleExecutable</key><string>RustPass</string>
<key>CFBundleIdentifier</key><string>io.github.laurentvv.RustPass.local</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleVersion</key><string>$version</string>
<key>CFBundleShortVersionString</key><string>$version</string>
<key>CFBundleIconFile</key><string>RustPass.icns</string>
<key>LSMinimumSystemVersion</key><string>$MACOSX_DEPLOYMENT_TARGET</string>
<key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
plutil -lint "$p/Info.plist"
lipo "$p/MacOS/RustPass" -verify_arch "$arch"
sips -g pixelWidth "$p/Resources/RustPass.icns"
codesign --force --sign - --timestamp=none "$app"
codesign --verify --strict --verbose=2 "$app"
"$p/MacOS/RustPass" --version | grep -F "$version"
zip="RustPass-$version-macOS-$arch-test.zip"
ditto -c -k --keepParent "$app" "$stage/$zip"
ditto -x -k "$stage/$zip" "$stage/check"
codesign --verify --strict "$stage/check/RustPass.app"
(cd "$stage" && shasum -a 256 "$zip" | tee "$zip.sha256")
mv "$stage/$zip" "$stage/$zip.sha256" target/macos/
rm -r "$stage/check" "$icons"
echo "Local test app: $app"
if [[ $reveal == 1 && -t 1 ]]; then
    open -R "$app"
fi
