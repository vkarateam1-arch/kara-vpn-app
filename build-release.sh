#!/bin/sh
# ------------------------------------------------------------------
# KARA VPN / SaeedVPN - release build, signing applied automatically.
#
# Run it from ANY Android terminal (AndroidIDE, Termux, "Code on the go"):
#
#     cd KARA-VPN-FIX
#     sh build-release.sh
#
# Written in plain POSIX sh so it works with mksh / dash / busybox ash
# as well as bash. It never relies on the executable bit, because most
# Android unzip tools drop it.
#
# Output: app/build/outputs/apk/release/app-release.apk
# ------------------------------------------------------------------
set -eu

# --- go to the project folder (works no matter where we were called from)
SCRIPT_DIR=$(dirname "$0")
[ -n "$SCRIPT_DIR" ] && cd "$SCRIPT_DIR" || cd .

say() { printf '%s\n' "$*"; }
die() { printf '\n%s\n\n' "$*" >&2; exit 1; }

# --- 1) load signing config -------------------------------------
if [ -f keystore.properties ]; then
    # keystore.properties is a plain KEY=VALUE file; strip comments/CR,
    # ignore anything that is not KEY=VALUE, and export the result.
    while IFS= read -r line || [ -n "$line" ]; do
        line=$(printf '%s' "$line" | tr -d '\r')
        case "$line" in
            ''|'#'*) continue ;;
            KALAN_*=*) key=${line%%=*}; val=${line#*=}
                      eval "$key=\"\$val\""   # quoted so spaces in a password survive
                      export "$key" ;;
        esac
    done < keystore.properties
    say ">> loaded keystore.properties"
elif [ -n "${KALAN_KEYSTORE_PATH:-}" ]; then
    say ">> using environment variables"
else
    die "!! keystore.properties not found here: $(pwd)
   Put it (and SaeedVPN-release-local.jks) next to build-release.sh."
fi

# --- 2) resolve the keystore path --------------------------------
KS=${KALAN_KEYSTORE_PATH:-SaeedVPN-release-local.jks}
case "$KS" in
    /*) ;;
    *)  KS="$(pwd)/$KS" ;;
esac
[ -f "$KS" ] || die "!! keystore not found: $KS
   Put SaeedVPN-release-local.jks next to build-release.sh."
KALAN_KEYSTORE_PATH=$KS
export KALAN_KEYSTORE_PATH
export KALAN_KEYSTORE_PASSWORD="${KALAN_KEYSTORE_PASSWORD:-}"
export KALAN_KEY_ALIAS="${KALAN_KEY_ALIAS:-}"
export KALAN_KEY_PASSWORD="${KALAN_KEY_PASSWORD:-}"

say ">> keystore : $KS"
say ">> alias    : ${KALAN_KEY_ALIAS:-<unset>}"
say ">> version  : ${KALAN_VERSION_NAME:-3.0.7} (code ${KALAN_VERSION_CODE:-11})"
say ""

# --- 3) find a working Gradle launcher ---------------------------
# The executable bit is often lost on extraction, so try, in order:
#   ./gradlew  ->  sh ./gradlew  ->  gradle
run_gradle() {
    if [ -f gradlew ]; then
        chmod +x gradlew 2>/dev/null || true
        if [ -x ./gradlew ]; then
            ./gradlew --no-daemon assembleRelease && return 0
        fi
        say ">> ./gradlew not executable, trying: sh gradlew"
        sh ./gradlew --no-daemon assembleRelease && return 0
    fi
    if command -v gradle >/dev/null 2>&1; then
        gradle --no-daemon assembleRelease && return 0
    fi
    die "!! no usable Gradle found (gradlew / gradle).
   Re-extract the zip, or install Gradle 9.6.1."
}

run_gradle

# --- 4) report ---------------------------------------------------
APK="app/build/outputs/apk/release/app-release.apk"
say ""
if [ -f "$APK" ]; then
    say "=================================================="
    say "  APK READY"
    say "  $(pwd)/$APK"
    say "=================================================="
    ls -l "$APK" 2>/dev/null || true
    command -v sha256sum >/dev/null 2>&1 && sha256sum "$APK" || true
else
    die "!! APK not produced - scroll up for the Gradle error."
fi
