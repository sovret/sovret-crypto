#!/usr/bin/env bash
set -euo pipefail

# Deterministically hardens wasm-bindgen's generated JS glue (`sovret_crypto_wasm.js`) so:
# 1. Every WASM linear-memory allocation freed by JS glue (returned Uint8Array/String buffers
#    and catch-path argument buffers) is overwritten with zeroes BEFORE `__wbindgen_free` returns
#    it to `dlmalloc` (eliminating unzeroed secret residue in WASM linear memory without using
#    `unsafe` Rust code).
# 2. `wipe_bytes(buf)` zeroes JS `Uint8Array` / `Array` buffers in-place without copying secret
#    bytes back into WASM linear memory (avoiding extra copies and doubling peak RAM on 32 MiB
#    RCSTR decrypts).

if [ "$#" -ne 1 ]; then
  echo "Usage: $0 <path/to/sovret_crypto_wasm.js>" >&2
  exit 1
fi

TARGET_JS="$1"
if [ ! -f "${TARGET_JS}" ]; then
  echo "ERROR: missing target WASM JS file: ${TARGET_JS}" >&2
  exit 1
fi

perl -0777 -i -we '
use strict;
use warnings;

my $src = do { local $/; <> };
$src =~ s/\r\n/\n/g;
$src =~ s/\r/\n/g;

if ($src =~ /\bfunction zeroAndFreeWasm0\b/) {
    print $src;
    exit 0;
}

# Detect the exact free export symbol dynamically from Uint8Array return lowering
# (supports both multi-value `ret[0], ret[1]` / `__wbindgen_free` and legacy `r0, r1` / `__wbindgen_exportN`).
my ($free_sym) = $src =~ /getArrayU8FromWasm0\((?:ret\[0\]|r0),\s*(?:ret\[1\]|r1)\)\.slice\(\);\n[ \t]+wasm\.(__wbindgen_[A-Za-z0-9_]+)\((?:ret\[0\]|r0),\s*(?:ret\[1\]|r1)\s*\*\s*1,\s*1\);/
    or die "FATAL: failed to locate wasm-bindgen free symbol in sovret_crypto_wasm.js\n";

my $free_re = quotemeta($free_sym);

# 1. Wrap every Uint8Array return copy+free in try/finally so WASM linear memory is always zeroed
#    before deallocation, even if JS `.slice()` throws.
my $u8_count = ($src =~ s{([ \t]+)var (v\d+) = getArrayU8FromWasm0\((ret\[0\]|r0), (ret\[1\]|r1)\)\.slice\(\);\n\1wasm\.$free_re\(\3, \4 \* 1, 1\);\n\1return \2;}{${1}try {\n${1}    return getArrayU8FromWasm0(${3}, ${4}).slice();\n${1}} finally {\n${1}    zeroAndFreeWasm0(${3}, ${4} * 1, 1);\n${1}}}g);
die "FATAL: expected >= 9 Uint8Array return sites in sovret_crypto_wasm.js, patched $u8_count\n"
    if $u8_count < 9;

# 2. Route all remaining JS-side frees (String returns & catch cleanup) through zeroAndFreeWasm0.
my $other_free_count = ($src =~ s/\bwasm\.$free_re\(/zeroAndFreeWasm0(/g);
die "FATAL: expected >= 1 additional free sites in sovret_crypto_wasm.js, patched $other_free_count\n"
    if $other_free_count < 1;

# 3. Wipe JS TypedArrays/Arrays in-place in `wipe_bytes` without copying secrets back into WASM.
my $wipe_count = ($src =~ s{(export function wipe_bytes\(buf\) \{\n)}{${1}    if (buf && typeof buf.fill === '\''function'\'') {\n        buf.fill(0);\n        return;\n    }\n}g);
die "FATAL: failed to harden wipe_bytes() in sovret_crypto_wasm.js (matched $wipe_count)\n"
    if $wipe_count != 1;

# 4. Inject zeroAndFreeWasm0 right before getArrayU8FromWasm0.
my $helper = <<"JS";
function zeroAndFreeWasm0(ptr, len, align) {
    const byteLen = len >>> 0;
    if (ptr && byteLen > 0) {
        getArrayU8FromWasm0(ptr, byteLen).fill(0);
    }
    wasm.${free_sym}(ptr, len, align);
}

JS

my $ins_count = ($src =~ s{(?=function getArrayU8FromWasm0\(ptr, len\) \{)}{$helper});
die "FATAL: failed to inject zeroAndFreeWasm0 helper in sovret_crypto_wasm.js\n"
    if $ins_count != 1;

# 5. Fail-closed verification: ONLY zeroAndFreeWasm0 may call wasm.<free_sym> directly.
my $direct_calls = () = $src =~ /\bwasm\.$free_re\(/g;
die "FATAL: expected exactly 1 direct wasm.${free_sym}() call (inside zeroAndFreeWasm0), found $direct_calls\n"
    if $direct_calls != 1;

print $src;
' "${TARGET_JS}"
