#!/usr/bin/env bash
set -euo pipefail

export PATH="$PATH:/opt/homebrew/bin:/usr/local/go/bin:/usr/local/bin"

MACOS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_ROOT="$(cd "$MACOS_DIR/.." && pwd)"
DIST_DIR="$MACOS_DIR/dist"
BUILD_DIR="$MACOS_DIR/.build"
SWIFTPM_CACHE="$BUILD_DIR/swiftpm-cache"
CLANG_CACHE="$BUILD_DIR/clang-module-cache"

ENV="prod"
for arg in "$@"; do
  case "$arg" in
    --prod) ENV="prod" ;;
    --dev)  ENV="dev" ;;
    *)
      echo "usage: $0 [--prod|--dev]" >&2
      exit 2
      ;;
  esac
done

if [[ "$ENV" == "prod" ]]; then
  APP_NAME="OkCert"
  EXECUTABLE_NAME="OkCert"
  BUNDLE_ID="hq.okbrain.okcert"
  ICON_NAME="OkCert"
  PLIST="$MACOS_DIR/Info.plist"
else
  APP_NAME="OkCert-Dev"
  EXECUTABLE_NAME="OkCert-Dev"
  BUNDLE_ID="hq.okbrain.okcert.dev"
  ICON_NAME="OkCertDev"
  PLIST="$MACOS_DIR/Info-Dev.plist"
fi

APP_BUNDLE="$DIST_DIR/$APP_NAME.app"
APP_CONTENTS="$APP_BUNDLE/Contents"
APP_MACOS="$APP_CONTENTS/MacOS"
APP_RESOURCES="$APP_CONTENTS/Resources"
APP_BINARY="$APP_MACOS/$EXECUTABLE_NAME"
GO_BINARY="$APP_MACOS/okcert-backend"
INFO_PLIST="$APP_CONTENTS/Info.plist"
ICON_FILE="$BUILD_DIR/icons/$ICON_NAME.icns"

mkdir -p "$BUILD_DIR" "$SWIFTPM_CACHE" "$CLANG_CACHE" "$BUILD_DIR/icons" "$DIST_DIR"

VERSION="${OKCERT_VERSION:-}"
if [[ -z "$VERSION" ]]; then
  if git -C "$REPO_ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    VERSION="$(git -C "$REPO_ROOT" describe --tags --always --dirty 2>/dev/null || git -C "$REPO_ROOT" rev-parse --short HEAD)"
  else
    VERSION="dev"
  fi
fi

export CLANG_MODULE_CACHE_PATH="$CLANG_CACHE"
export CODE_SIGNING_ALLOWED=NO
export CODE_SIGN_IDENTITY="-"

# Build Swift menu bar shell (with --disable-sandbox fallback in nested sandboxes).
SWIFTPM_FLAGS=(-c release --product OkCertMenu --cache-path "$SWIFTPM_CACHE")
build_log="$(mktemp)"
trap 'rm -f "$build_log"' EXIT
if ! (cd "$MACOS_DIR" && swift build "${SWIFTPM_FLAGS[@]}") >"$build_log" 2>&1; then
  if grep -q 'sandbox_apply: Operation not permitted' "$build_log"; then
    SWIFTPM_FLAGS+=(--disable-sandbox)
    (cd "$MACOS_DIR" && swift build "${SWIFTPM_FLAGS[@]}")
  else
    cat "$build_log" >&2
    exit 1
  fi
fi
rm -f "$build_log"

SWIFT_BIN_DIR="$(cd "$MACOS_DIR" && swift build "${SWIFTPM_FLAGS[@]}" --show-bin-path)"
SWIFT_BINARY="$SWIFT_BIN_DIR/OkCertMenu"

# Build Go backend binary with embedded Web UI.
STAGED_GO="$BUILD_DIR/okcert-$ENV"
(
  cd "$REPO_ROOT"
  CGO_ENABLED=0 go build \
    -trimpath \
    -ldflags "-s -w -X main.version=$VERSION" \
    -o "$STAGED_GO" \
    ./cmd/okcert
)

# Generate .icns icon.
/usr/bin/swift -module-cache-path "$CLANG_CACHE" \
  "$MACOS_DIR/scripts/generate_app_icon.swift" "$ICON_FILE" "$ENV"

# Assemble .app bundle.
rm -rf "$APP_BUNDLE"
mkdir -p "$APP_MACOS" "$APP_RESOURCES"
cp "$SWIFT_BINARY" "$APP_BINARY"
cp "$STAGED_GO" "$GO_BINARY"
chmod 0755 "$APP_BINARY" "$GO_BINARY"
cp "$PLIST" "$INFO_PLIST"
cp "$ICON_FILE" "$APP_RESOURCES/$ICON_NAME.icns"

/usr/libexec/PlistBuddy -c "Set :CFBundleExecutable $EXECUTABLE_NAME" "$INFO_PLIST" >/dev/null
/usr/libexec/PlistBuddy -c "Set :CFBundleIdentifier $BUNDLE_ID" "$INFO_PLIST" >/dev/null
/usr/libexec/PlistBuddy -c "Set :CFBundleIconFile $ICON_NAME" "$INFO_PLIST" >/dev/null
/usr/bin/plutil -lint "$INFO_PLIST" >/dev/null

# Ad-hoc sign embedded binary first, then outer bundle.
codesign --force --sign - --timestamp=none "$GO_BINARY"
codesign --force --sign - --timestamp=none "$APP_BUNDLE"
codesign --verify --deep --strict "$APP_BUNDLE"

echo "Built $APP_BUNDLE (env=$ENV, version=$VERSION)"
