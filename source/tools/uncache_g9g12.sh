#!/usr/bin/env bash
# Extract, uncache (slideInfo v5 + LC_DYLD_CHAINED_FIXUPS + ObjC localization),
# and retag a Darwin 27 iPadOS dyld_shared_cache image into a standalone loadable
# macOS arm64e Mach-O binary.
#
# Attribution: Uses MIT-licensed Darwin 27 DyldExtractor patches and uncache.py
# from VirtualMacOniPad (nfzerox/VirtualMacOniPad + liukaixiang817 codex/beta11-release),
# extended for iPadOS __objc_opt_ro + direct adrp/add/br branch islands
# + objc_class.cache._originalPreoptCache (div=0x9cff) zeroing.
#
# Usage:
#   tools/uncache_g9g12.sh <ipad_dsc> <dsc_image_path> <output_macho> [--add-dylib ...]
set -euo pipefail
ulimit -n 10240 2>/dev/null || true
export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"

if [ $# -lt 3 ]; then
    echo "Usage: $0 <ipad_dsc> <dsc_image_path> <output_macho> [retag_macos_macho.py args...]" >&2
    exit 1
fi

IPAD_DSC="$1"
DSC_IMG="$2"
OUT_MACHO="$3"
shift 3
RETAG_ARGS=("$@")

REPO="$(cd "$(dirname "$0")/.." && pwd)"
UNCACHE_DIR="$REPO/tools/uncache"
VENV="$REPO/.uncache_venv"
DSC_PARENT="$(dirname "$(dirname "$IPAD_DSC")")"
A2S_CACHE="${VZ_A2S_CACHE:-$DSC_PARENT/$(basename "$DSC_PARENT").a2s}"

bootstrap_venv() {
    local py312=""
    for cand in /opt/homebrew/bin/python3.12 /usr/local/bin/python3.12 "$(command -v python3.12 || true)"; do
        if [ -n "$cand" ] && [ -x "$cand" ]; then
            py312="$cand"
            break
        fi
    done
    if [ -z "$py312" ]; then
        echo "Error: python3.12 is required for DyldExtractor 2.2.2 (install via 'brew install python@3.12')" >&2
        exit 1
    fi
    echo "[uncache] Bootstrapping $VENV with $py312..."
    "$py312" -m venv "$VENV"
    "$VENV/bin/pip" install --quiet --upgrade pip
    "$VENV/bin/pip" install --quiet -r "$UNCACHE_DIR/requirements.lock.txt"

    local sp
    sp="$("$VENV/bin/python3" -c 'import sysconfig; print(sysconfig.get_path("purelib"))')"
    for p in \
        dyldextractor-2.2.2-arm64e.patch \
        dyldextractor-2.2.2-slide-v5.patch \
        dyldextractor-2.2.2-modern-load-commands.patch \
        dyldextractor-2.2.2-relative-base-lists.patch \
        dyldextractor-2.2.2-protocol-size.patch \
        dyldextractor-2.2.2-shared-method-types.patch \
        dyldextractor-2.2.2-ipad-objc-opt-ro.patch; do
        patch -d "$sp" -p1 -s < "$UNCACHE_DIR/patches/$p"
    done
}

ensure_ipsw_a2sb() {
    if command -v go >/dev/null 2>&1 && [ ! -x "$VENV/bin/ipsw-a2sb" ]; then
        echo "[uncache] Building single-open ipsw-a2sb helper..."
        local gosrc
        gosrc="$(mktemp -d /tmp/ipsw_a2sb_build.XXXXXX)"
        trap 'rm -rf "$gosrc"' RETURN
        git init --quiet "$gosrc"
        git -C "$gosrc" fetch --quiet --depth 1 https://github.com/blacktop/ipsw.git b7229017247457d7cf310c942dd9910e485624b3
        git -C "$gosrc" checkout --quiet FETCH_HEAD
        cp "$UNCACHE_DIR/dyld_a2sb.go" "$gosrc/cmd/ipsw/cmd/dyld/dyld_a2sb.go"
        (cd "$gosrc" && go build -o "$VENV/bin/ipsw-a2sb" ./cmd/ipsw)
    fi
}

if [ ! -x "$VENV/bin/dyldex" ]; then
    bootstrap_venv
fi
ensure_ipsw_a2sb

WORK="$(mktemp -d /tmp/macosonipad_uncache_work.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

ADAPTER="$WORK/a2sb_adapter.sh"
cat > "$ADAPTER" <<EOF
#!/bin/sh
exec "$VENV/bin/python3" "$UNCACHE_DIR/cache_a2s_batch.py" "\$@"
EOF
chmod +x "$ADAPTER"

echo "[uncache] dyldex: $DSC_IMG"
"$VENV/bin/dyldex" -e "$DSC_IMG" -o "$WORK/dex.macho" "$IPAD_DSC" >/dev/null

echo "[uncache] uncache.py (slideInfo v5 + LC_DYLD_CHAINED_FIXUPS): $(basename "$OUT_MACHO")"
VZ_MAC=1 \
VZ_IPSW="$ADAPTER" \
VZ_A2SB_BIN="${VZ_A2SB_BIN:-$VENV/bin/ipsw-a2sb}" \
VZ_A2S_CACHE="$A2S_CACHE" \
  "$VENV/bin/python3" "$UNCACHE_DIR/uncache.py" "$IPAD_DSC" "$DSC_IMG" "$WORK/dex.macho" "$WORK/uncached.macho"

mkdir -p "$(dirname "$OUT_MACHO")"
if [ -n "${RETAG_ARGS[*]-}" ]; then
    "$VENV/bin/python3" "$REPO/tools/retag_macos_macho.py" "${RETAG_ARGS[@]}" -o "$OUT_MACHO" "$WORK/uncached.macho"
else
    "$VENV/bin/python3" "$REPO/tools/retag_macos_macho.py" -o "$OUT_MACHO" "$WORK/uncached.macho"
fi

xcrun dyld_info -validate_only "$OUT_MACHO" >/dev/null
codesign -v --strict "$OUT_MACHO"
echo "[uncache] OK (dyld_info + codesign verified): $OUT_MACHO"
