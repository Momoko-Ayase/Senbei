#!/usr/bin/env bash
# Build and verify the same ZIP for CI artifacts and release assets.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

export MACOSX_DEPLOYMENT_TARGET=12.0
target_dir=${CARGO_TARGET_DIR:-target}
cargo build --release --locked --target-dir "$target_dir" \
  --target aarch64-apple-darwin --target x86_64-apple-darwin \
  -p senbei-cli -p senbei-gui

version=$(awk -F '"' '/^version = / { print $2; exit }' Cargo.toml)
# Apple's version keys need the numeric version, without any SemVer suffix.
bundle_version=${version%%[-+]*}
name="senbei-$version-universal-apple-darwin"
work=$(mktemp -d "${TMPDIR:-/tmp}/senbei-macos.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
package="$work/$name"
app="$package/Senbei.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"

make_universal() {
  lipo -create \
    "$target_dir/aarch64-apple-darwin/release/$1" \
    "$target_dir/x86_64-apple-darwin/release/$1" \
    -output "$2"
  chmod 755 "$2"
}
make_universal senbei "$package/senbei"
make_universal senbei-gui "$app/Contents/MacOS/senbei-gui"

plist="$app/Contents/Info.plist"
cp senbei-gui/macos/Info.plist "$plist"
plutil -replace CFBundleShortVersionString -string "$bundle_version" "$plist"
plutil -replace CFBundleVersion -string "$bundle_version" "$plist"
plutil -replace LSMinimumSystemVersion -string "$MACOSX_DEPLOYMENT_TARGET" "$plist"
plutil -lint "$plist"

iconset="$work/Senbei.iconset"
mkdir "$iconset"
for size in 16 32 128 256 512; do
  sips -z "$size" "$size" senbei-gui/assets/icon-256.png \
    --out "$iconset/icon_${size}x${size}.png" >/dev/null
  sips -z "$((size * 2))" "$((size * 2))" senbei-gui/assets/icon-256.png \
    --out "$iconset/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil -c icns -o "$app/Contents/Resources/Senbei.icns" "$iconset"

cp LICENSE README.md "$package/"
cp senbei-gui/assets/fonts/OFL.txt "$package/ASUL-OFL.txt"
awk '/^## Legal notice and intended use/{f=1} f && /^## / && !/Legal notice/{exit} f' \
  README.md > "$package/LEGAL-NOTICE.md"

# lipo changes the executable layout. Sign the final binaries and seal the
# app after all resources are in place. This is ad-hoc signing, not notarization.
codesign --force --sign - "$package/senbei"
codesign --force --sign - "$app"
ditto -c -k --keepParent "$package" "$work/$name.zip"

# Verify the distributed archive, not just the staging directory.
ditto -x -k "$work/$name.zip" "$work/check"
extracted="$work/check/$name"
extracted_app="$extracted/Senbei.app"
[[ $(plutil -extract CFBundleExecutable raw -o - "$extracted_app/Contents/Info.plist") == senbei-gui ]]
lipo "$extracted/senbei" -verify_arch arm64 x86_64
lipo "$extracted_app/Contents/MacOS/senbei-gui" -verify_arch arm64 x86_64
[[ -x "$extracted_app/Contents/MacOS/senbei-gui" ]]
codesign --verify --strict --all-architectures "$extracted/senbei"
codesign --verify --strict --all-architectures "$extracted_app"
[[ $("$extracted/senbei" --version) == "Senbei $version" ]]

mkdir -p stage
archive="stage/$name.zip"
mv -f -- "$work/$name.zip" "$archive"
if [[ -n ${GITHUB_OUTPUT:-} ]]; then
  printf 'archive=%s\n' "$archive" >> "$GITHUB_OUTPUT"
fi
printf 'Verified %s\n' "$archive"
