#!/bin/sh
# STRIKA-1.0 Profile 1B (0x0102: STRIKA-WAN-LEGACY) POSIX /bin/sh Client
#
# Strict POSIX /bin/sh compliance:
# - No Bashisms (no [[ ]], arrays, local, source, echo -e/-n, process substitution)
# - External binaries restricted to standard UNIX utilities:
#   openssl, awk, dd, wc, date, curl (optional HTTP mode)
# - NEVER accepts or handles K_MASTER; uses only pre-derived K_mac_dev & K_enc_dev.
# - Zero telemetry.

set -eu

umask 077

# Global state (POSIX sh has no `local` keyword)
STRIKA_SENDER=""
STRIKA_EPOCH="1"
STRIKA_INPUT=""
STRIKA_OUTPUT=""
STRIKA_HTTP_URL=""
STRIKA_KEY_FILE=""
STRIKA_K_MAC_HEX="${STRIKA_K_MAC_HEX:-}"
STRIKA_K_ENC_HEX="${STRIKA_K_ENC_HEX:-}"
STRIKA_FIXED_TS=""
STRIKA_FIXED_NONCE=""
STRIKA_FIXED_REPH=""
STRIKA_FIXED_IV=""
STRIKA_WORK_DIR=""

usage() {
    cat <<'EOF' >&2
Usage: strika_wan_legacy.sh --sender ID --input FILE [OPTIONS]

Required:
  --sender ID            Canonical Sender_ID (UTF-8, 1..255 bytes)
  --input FILE           Plaintext input file path

Keys (provisioned per-device ONLY; NEVER pass K_MASTER):
  --key-file FILE        File containing K_MAC_HEX=<64hex> and K_ENC_HEX=<64hex>
  --k-mac-hex HEX        32-byte K_mac_dev (64 hex chars; or env STRIKA_K_MAC_HEX)
  --k-enc-hex HEX        32-byte K_enc_dev (64 hex chars; or env STRIKA_K_ENC_HEX)

Output (at least one required):
  --output FILE          Write canonical STRIKA-1.0 binary envelope (.strk)
  --http-url URL         POST envelope using 1:1 X-STRIKA-* HTTP headers via curl

Optional:
  --epoch UINT32         Key_Epoch (default: 1)
  --timestamp UINT64     Override UTC Unix timestamp (deterministic vector testing)
  --fixed-nonce HEX      Override 16-byte CSPRNG Nonce (32 hex chars, testing only)
  --fixed-reph HEX       Override 32-byte CSPRNG R_eph (64 hex chars, testing only)
  --fixed-iv HEX         Override 16-byte CSPRNG AES-CBC IV (32 hex chars, testing only)
EOF
    exit 2
}

cleanup() {
    if [ -n "$STRIKA_WORK_DIR" ] && [ -d "$STRIKA_WORK_DIR" ]; then
        rm -rf "$STRIKA_WORK_DIR"
    fi
}
trap cleanup EXIT INT TERM

# Portable POSIX octal-escape hex-to-binary emitter (zero xxd/python/perl deps)
hex_to_bin_posix() {
    _h2bp_oct=$(awk -v hex="$1" 'BEGIN {
        hex = tolower(hex)
        n = length(hex)
        if (n % 2 != 0) {
            exit 1
        }
        out = ""
        for (i = 1; i <= n; i += 2) {
            hi = index("0123456789abcdef", substr(hex, i, 1)) - 1
            lo = index("0123456789abcdef", substr(hex, i + 1, 1)) - 1
            if (hi < 0 || lo < 0) {
                exit 1
            }
            b = hi * 16 + lo
            out = out sprintf("\\%03o", b)
        }
        printf "%s", out
    }')
    # _h2bp_oct consists exclusively of \ooo octal escapes (no % characters)
    printf "$_h2bp_oct"
}

# Convert non-negative integer ($1) to fixed-width ($2 bytes) big-endian hex
uint_to_be_hex() {
    awk -v val="$1" -v width="$2" 'BEGIN {
        if (val !~ /^[0-9]+$/) {
            exit 1
        }
        n = val + 0
        hex = ""
        for (i = 0; i < width; i++) {
            byte = n % 256
            n = (n - byte) / 256
            hex = sprintf("%02x", byte) hex
        }
        if (n != 0) {
            exit 1
        }
        printf "%s", hex
    }'
}

validate_hex_len() {
    _vhl_val="$1"
    _vhl_len="$2"
    _vhl_name="$3"
    if ! awk -v s="$_vhl_val" -v want="$_vhl_len" 'BEGIN {
        if (length(s) != want || s !~ /^[0-9a-fA-F]+$/) exit 1
    }'; then
        printf 'ERROR: %s must be exactly %s hex characters\n' "$_vhl_name" "$_vhl_len" >&2
        exit 2
    fi
}

# Parse CLI arguments
while [ "$#" -gt 0 ]; do
    case "$1" in
        --sender)
            [ "$#" -ge 2 ] || usage
            STRIKA_SENDER="$2"
            shift 2
            ;;
        --epoch)
            [ "$#" -ge 2 ] || usage
            STRIKA_EPOCH="$2"
            shift 2
            ;;
        --input)
            [ "$#" -ge 2 ] || usage
            STRIKA_INPUT="$2"
            shift 2
            ;;
        --output)
            [ "$#" -ge 2 ] || usage
            STRIKA_OUTPUT="$2"
            shift 2
            ;;
        --http-url)
            [ "$#" -ge 2 ] || usage
            STRIKA_HTTP_URL="$2"
            shift 2
            ;;
        --key-file)
            [ "$#" -ge 2 ] || usage
            STRIKA_KEY_FILE="$2"
            shift 2
            ;;
        --k-mac-hex)
            [ "$#" -ge 2 ] || usage
            STRIKA_K_MAC_HEX="$2"
            shift 2
            ;;
        --k-enc-hex)
            [ "$#" -ge 2 ] || usage
            STRIKA_K_ENC_HEX="$2"
            shift 2
            ;;
        --timestamp)
            [ "$#" -ge 2 ] || usage
            STRIKA_FIXED_TS="$2"
            shift 2
            ;;
        --fixed-nonce)
            [ "$#" -ge 2 ] || usage
            STRIKA_FIXED_NONCE="$2"
            shift 2
            ;;
        --fixed-reph)
            [ "$#" -ge 2 ] || usage
            STRIKA_FIXED_REPH="$2"
            shift 2
            ;;
        --fixed-iv)
            [ "$#" -ge 2 ] || usage
            STRIKA_FIXED_IV="$2"
            shift 2
            ;;
        -h|--help)
            usage
            ;;
        *)
            printf 'ERROR: Unknown option: %s\n' "$1" >&2
            usage
            ;;
    esac
done

# Load keys from key-file if provided (strict KEY=VALUE parsing, no eval/source)
if [ -n "$STRIKA_KEY_FILE" ]; then
    if [ ! -r "$STRIKA_KEY_FILE" ]; then
        printf 'ERROR: Cannot read key file: %s\n' "$STRIKA_KEY_FILE" >&2
        exit 1
    fi
    STRIKA_K_MAC_HEX=$(awk -F= '$1 == "K_MAC_HEX" { gsub(/[ \t\r\n]/, "", $2); print $2 }' "$STRIKA_KEY_FILE")
    STRIKA_K_ENC_HEX=$(awk -F= '$1 == "K_ENC_HEX" { gsub(/[ \t\r\n]/, "", $2); print $2 }' "$STRIKA_KEY_FILE")
fi

# Validate required arguments
[ -n "$STRIKA_SENDER" ] || { printf 'ERROR: --sender is required\n' >&2; usage; }
[ -n "$STRIKA_INPUT" ] || { printf 'ERROR: --input is required\n' >&2; usage; }
[ -r "$STRIKA_INPUT" ] || { printf 'ERROR: Cannot read input file: %s\n' "$STRIKA_INPUT" >&2; exit 1; }
if [ -z "$STRIKA_OUTPUT" ] && [ -z "$STRIKA_HTTP_URL" ]; then
    printf 'ERROR: Specify --output and/or --http-url\n' >&2
    usage
fi

validate_hex_len "$STRIKA_K_MAC_HEX" 64 "K_mac_dev"
validate_hex_len "$STRIKA_K_ENC_HEX" 64 "K_enc_dev"

# Normalize hex keys to lowercase
STRIKA_K_MAC_HEX=$(awk -v s="$STRIKA_K_MAC_HEX" 'BEGIN { printf "%s", tolower(s) }')
STRIKA_K_ENC_HEX=$(awk -v s="$STRIKA_K_ENC_HEX" 'BEGIN { printf "%s", tolower(s) }')

# Create private temporary directory (umask 077 enforces 0700 on POSIX UNIX)
_tmp_base="${TMPDIR:-/tmp}"
STRIKA_WORK_DIR="$_tmp_base/strika_legacy_$$_$(date -u +%s)"
mkdir "$STRIKA_WORK_DIR"
chmod 700 "$STRIKA_WORK_DIR" 2>/dev/null || true

# Generate or validate per-message randomness and timestamp
if [ -n "$STRIKA_FIXED_TS" ]; then
    TS_VAL="$STRIKA_FIXED_TS"
else
    TS_VAL=$(date -u +%s)
fi

if [ -n "$STRIKA_FIXED_NONCE" ]; then
    validate_hex_len "$STRIKA_FIXED_NONCE" 32 "Nonce"
    NONCE_HEX=$(awk -v s="$STRIKA_FIXED_NONCE" 'BEGIN { printf "%s", tolower(s) }')
else
    NONCE_HEX=$(openssl rand -hex 16)
fi

if [ -n "$STRIKA_FIXED_REPH" ]; then
    validate_hex_len "$STRIKA_FIXED_REPH" 64 "R_eph"
    REPH_HEX=$(awk -v s="$STRIKA_FIXED_REPH" 'BEGIN { printf "%s", tolower(s) }')
else
    REPH_HEX=$(openssl rand -hex 32)
fi

if [ -n "$STRIKA_FIXED_IV" ]; then
    validate_hex_len "$STRIKA_FIXED_IV" 32 "IV"
    IV_HEX=$(awk -v s="$STRIKA_FIXED_IV" 'BEGIN { printf "%s", tolower(s) }')
else
    IV_HEX=$(openssl rand -hex 16)
fi

# Encode fixed header fields
EPOCH_HEX=$(uint_to_be_hex "$STRIKA_EPOCH" 4)
TS_HEX=$(uint_to_be_hex "$TS_VAL" 8)

SENDER_FILE="$STRIKA_WORK_DIR/sender.bin"
printf '%s' "$STRIKA_SENDER" > "$SENDER_FILE"
SENDER_LEN=$(wc -c < "$SENDER_FILE" | awk '{print $1}')
if [ "$SENDER_LEN" -lt 1 ] || [ "$SENDER_LEN" -gt 255 ]; then
    printf 'ERROR: Sender_ID byte length must be 1..255 (got %s)\n' "$SENDER_LEN" >&2
    exit 2
fi
SENDER_LEN_HEX=$(uint_to_be_hex "$SENDER_LEN" 2)

# Build canonical HDR (Magic "STRK" | Ver 0x01 | Profile 0x01 | Suite 0x0102 | Epoch | TS | Nonce | Sender_Len | Sender | Encap_Len(32) | R_eph)
HDR_FILE="$STRIKA_WORK_DIR/hdr.bin"
{
    hex_to_bin_posix "5354524b01010102${EPOCH_HEX}${TS_HEX}${NONCE_HEX}${SENDER_LEN_HEX}"
    cat "$SENDER_FILE"
    hex_to_bin_posix "0020${REPH_HEX}"
} > "$HDR_FILE"

# Derive CEK via RFC 5869 HKDF-SHA-256 (ZERO raw XOR combiners):
#   salt = SHA256(HDR)
#   PRK  = HMAC-SHA256(key = salt, msg = K_enc_dev || R_eph)
#   CEK  = HMAC-SHA256(key = PRK,  msg = "STRIKA-v1-LEGACY-CEK" || 0x0102 || 0x01)
SALT_HEX=$(openssl dgst -sha256 "$HDR_FILE" | awk '{print $NF}')

IKM_FILE="$STRIKA_WORK_DIR/ikm.bin"
hex_to_bin_posix "${STRIKA_K_ENC_HEX}${REPH_HEX}" > "$IKM_FILE"

PRK_HEX=$(openssl dgst -sha256 -mac HMAC -macopt "hexkey:${SALT_HEX}" "$IKM_FILE" | awk '{print $NF}')

INFO_FILE="$STRIKA_WORK_DIR/info.bin"
{
    printf '%s' "STRIKA-v1-LEGACY-CEK"
    hex_to_bin_posix "010201"
} > "$INFO_FILE"

CEK_HEX=$(openssl dgst -sha256 -mac HMAC -macopt "hexkey:${PRK_HEX}" "$INFO_FILE" | awk '{print $NF}')

# Bulk encrypt: Encrypted_Payload = IV(16B) || AES-256-CBC-PKCS7(CEK, IV, Plaintext)
PAYLOAD_FILE="$STRIKA_WORK_DIR/payload.bin"
{
    hex_to_bin_posix "$IV_HEX"
    openssl enc -aes-256-cbc -K "$CEK_HEX" -iv "$IV_HEX" -nosalt -in "$STRIKA_INPUT"
} > "$PAYLOAD_FILE"

# Compute canonical outer auth input: M = HDR || SHA256(Encrypted_Payload)
M_FILE="$STRIKA_WORK_DIR/m.bin"
{
    cat "$HDR_FILE"
    openssl dgst -sha256 -binary "$PAYLOAD_FILE"
} > "$M_FILE"

# Compute Encrypt-then-MAC Auth_Tag = HMAC-SHA256(K_mac_dev, M)
AUTH_TAG_HEX=$(openssl dgst -sha256 -mac HMAC -macopt "hexkey:${STRIKA_K_MAC_HEX}" "$M_FILE" | awk '{print $NF}')

# Write canonical binary envelope if --output was requested
if [ -n "$STRIKA_OUTPUT" ]; then
    PAYLOAD_LEN=$(wc -c < "$PAYLOAD_FILE" | awk '{print $1}')
    PAYLOAD_LEN_HEX=$(uint_to_be_hex "$PAYLOAD_LEN" 4)
    {
        cat "$HDR_FILE"
        hex_to_bin_posix "$PAYLOAD_LEN_HEX"
        cat "$PAYLOAD_FILE"
        hex_to_bin_posix "0020${AUTH_TAG_HEX}"
    } > "$STRIKA_OUTPUT"
fi

# Send via 1:1 HTTP/API header mapping if --http-url was requested
if [ -n "$STRIKA_HTTP_URL" ]; then
    curl -fsS -X POST "$STRIKA_HTTP_URL" \
        -H "Content-Type: application/octet-stream" \
        -H "X-STRIKA-Version: 1" \
        -H "X-STRIKA-Profile: 1" \
        -H "X-STRIKA-Suite: 0x0102" \
        -H "X-STRIKA-Epoch: ${STRIKA_EPOCH}" \
        -H "X-STRIKA-Sender: ${STRIKA_SENDER}" \
        -H "X-STRIKA-Timestamp: ${TS_VAL}" \
        -H "X-STRIKA-Nonce: ${NONCE_HEX}" \
        -H "X-STRIKA-Encap: ${REPH_HEX}" \
        -H "X-STRIKA-Signature: ${AUTH_TAG_HEX}" \
        --data-binary "@${PAYLOAD_FILE}"
fi
