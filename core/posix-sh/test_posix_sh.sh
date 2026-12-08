#!/bin/sh
# Self-test for STRIKA-1.0 POSIX /bin/sh client (strict POSIX, zero Bashisms)
set -eu

umask 077
SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
CLIENT="$SCRIPT_DIR/strika_wan_legacy.sh"
TMP_DIR="${TMPDIR:-/tmp}/strika_sh_test_$$"
mkdir "$TMP_DIR"
chmod 700 "$TMP_DIR" 2>/dev/null || true
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

printf '%s' "legacy-posix-interop-payload" > "$TMP_DIR/in.bin"
cat <<'EOF' > "$TMP_DIR/device.keys"
K_MAC_HEX=0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20
K_ENC_HEX=201f1e1d1c1b1a191817161514131211100f0e0d0c0b0a090807060504030201
EOF

sh "$CLIENT" \
    --sender "solaris-10-sparc-01" \
    --epoch 7 \
    --key-file "$TMP_DIR/device.keys" \
    --timestamp 1796745600 \
    --fixed-nonce "00112233445566778899aabbccddeeff" \
    --fixed-reph "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100" \
    --fixed-iv "aabbccddeeff00112233445566778899" \
    --input "$TMP_DIR/in.bin" \
    --output "$TMP_DIR/out.strk"

SIZE=$(wc -c < "$TMP_DIR/out.strk" | awk '{print $1}')
if [ "$SIZE" -lt 120 ]; then
    printf 'FAIL: envelope too small (%s bytes)\n' "$SIZE" >&2
    exit 1
fi
printf 'PASS: POSIX sh generated %s-byte STRIKA-1.0 0x0102 envelope\n' "$SIZE"
