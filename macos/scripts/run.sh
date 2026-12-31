#!/usr/bin/env bash
set -euo pipefail

MACOS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

ENV="prod"
REBUILD=0
FOREGROUND=0
EXTRA_ARGS=()

while (($# > 0)); do
  case "$1" in
    --prod) ENV="prod" ;;
    --dev)  ENV="dev" ;;
    --build) REBUILD=1 ;;
    --foreground) FOREGROUND=1 ;;
    --)
      shift
      EXTRA_ARGS+=("$@")
      break
      ;;
    *)
      EXTRA_ARGS+=("$1")
      ;;
  esac
  shift
done

if [[ "$ENV" == "prod" ]]; then
  APP_NAME="OkCert"
  EXECUTABLE_NAME="OkCert"
else
  APP_NAME="OkCert-Dev"
  EXECUTABLE_NAME="OkCert-Dev"
fi

APP_BUNDLE="$MACOS_DIR/dist/$APP_NAME.app"
APP_BINARY="$APP_BUNDLE/Contents/MacOS/$EXECUTABLE_NAME"

if ((REBUILD == 1)) || [[ ! -d "$APP_BUNDLE" ]]; then
  "$MACOS_DIR/scripts/build.sh" "--$ENV"
fi

if ((FOREGROUND == 1)); then
  exec "$APP_BINARY" "${EXTRA_ARGS[@]}"
fi

if ((${#EXTRA_ARGS[@]} > 0)); then
  /usr/bin/open -n "$APP_BUNDLE" --args "${EXTRA_ARGS[@]}"
else
  /usr/bin/open "$APP_BUNDLE"
fi

echo "Launched $APP_BUNDLE (env=$ENV)"
