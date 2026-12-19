#!/usr/bin/env bash
set -euo pipefail

# Deterministic dual-path (/build-a vs /build-b) WASM + Storefront JS builder & manifest generator.
# Fails hard if even 1 bit differs between two independent workspace paths or if browsing JS exceeds budget.

SRC_DIR="${SRC_DIR:-/src}"
OUT_DIR="${OUT_DIR:-/out}"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1700000000}"
RELEASE_VERSION="${RELEASE_VERSION:-0.1.0}"
GIT_COMMIT="${GIT_COMMIT:-0000000000000000000000000000000000000000}"
BUILDER_IMAGE_DIGEST="${BUILDER_IMAGE_DIGEST:-sha256:39f68a3e8e3ff425f8945ffa91128e60ff930d53e17fbb5214e95824bdd46f1b}"
RUSTC_VERSION="$(rustc --version | awk '{print $2}')"
WASM_BINDGEN_VER="${WASM_BINDGEN_VERSION:-$(wasm-bindgen --version | awk '{print $2}')}"
BINARYEN_VER="${BINARYEN_VERSION:-version_133}"

# Strict input validation (defense-in-depth against path traversal or malformed JSON metadata).
[[ "${SOURCE_DATE_EPOCH}" =~ ^[1-9][0-9]*$ ]] || { echo "ERROR: SOURCE_DATE_EPOCH must be positive integer" >&2; exit 1; }
[[ "${RELEASE_VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$ ]] || { echo "ERROR: invalid RELEASE_VERSION" >&2; exit 1; }
[[ "${GIT_COMMIT}" =~ ^[0-9a-f]{40}$ ]] || { echo "ERROR: GIT_COMMIT must be 40 lowercase hex chars" >&2; exit 1; }
[[ "${BUILDER_IMAGE_DIGEST}" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "ERROR: BUILDER_IMAGE_DIGEST must be sha256:<64-hex>" >&2; exit 1; }
[[ "${RUSTC_VERSION}" =~ ^[0-9A-Za-z._-]+$ ]] || { echo "ERROR: invalid RUSTC_VERSION" >&2; exit 1; }
[[ "${WASM_BINDGEN_VER}" =~ ^[0-9A-Za-z._-]+$ ]] || { echo "ERROR: invalid WASM_BINDGEN_VER" >&2; exit 1; }
[[ "${BINARYEN_VER}" =~ ^[0-9A-Za-z._-]+$ ]] || { echo "ERROR: invalid BINARYEN_VER" >&2; exit 1; }

export SOURCE_DATE_EPOCH
export TZ=UTC
export LC_ALL=C.UTF-8
export LANG=C.UTF-8
export CARGO_INCREMENTAL=0

STOREFRONT_JS_FILES=(
  "checkout.js"
  "datastar.js"
  "portal.js"
  "storefront-live.js"
)

ALL_ARTIFACTS=(
  "checkout.js"
  "datastar.js"
  "portal.js"
  "sovret_crypto_wasm.js"
  "sovret_crypto_wasm_bg.wasm"
  "storefront-live.js"
)

build_in_path() {
  local label="$1"
  local work_root="$2"
  local work_src="${work_root}/src"
  local target_dir="${work_root}/target"
  local home_dir="${work_root}/home"
  local dist_dir="${work_root}/dist"

  rm -rf "${work_root}"
  mkdir -p "${work_src}" "${target_dir}" "${home_dir}" "${dist_dir}"

  # Copy only source files needed for the workspace (never host target/ or .git/).
  cp "${SRC_DIR}/Cargo.toml" "${SRC_DIR}/Cargo.lock" "${SRC_DIR}/rust-toolchain.toml" "${work_src}/"
  cp -R "${SRC_DIR}/crates" "${work_src}/crates"
  if [ -d "${SRC_DIR}/storefront-js" ]; then
    cp -R "${SRC_DIR}/storefront-js" "${work_src}/storefront-js"
  fi
  if [ -d "${SRC_DIR}/vendor" ]; then
    cp -R "${SRC_DIR}/vendor" "${work_src}/vendor"
  fi
  if [ -d "${SRC_DIR}/.cargo" ]; then
    cp -R "${SRC_DIR}/.cargo" "${work_src}/.cargo"
  fi

  local cargo_home="${CARGO_HOME:-/usr/local/cargo}"
  # Keep target_features intact for wasm-bindgen; wasm-opt strips debug/producers afterwards.
  local rustflags="--remap-path-prefix=${home_dir}=/user --remap-path-prefix=${work_src}=/src --remap-path-prefix=${cargo_home}=/cargo -C debuginfo=0 -C strip=none"

  echo "[${label}] Building sovret-crypto-wasm in ${work_src} ..."
  (
    cd "${work_src}"
    HOME="${home_dir}" \
    CARGO_TARGET_DIR="${target_dir}" \
    RUSTFLAGS="${rustflags}" \
      cargo build --locked --release --target wasm32-unknown-unknown -p sovret-crypto-wasm
  )

  wasm-bindgen \
    --target web \
    --no-typescript \
    --out-dir "${dist_dir}" \
    "${target_dir}/wasm32-unknown-unknown/release/sovret_crypto_wasm.wasm"

  local harden_script="/usr/local/bin/harden-wasm-js.sh"
  if [ -f "${SRC_DIR}/scripts/harden-wasm-js.sh" ]; then
    harden_script="${SRC_DIR}/scripts/harden-wasm-js.sh"
  fi
  bash "${harden_script}" "${dist_dir}/sovret_crypto_wasm.js"

  wasm-opt \
    -Oz \
    --strip-debug \
    --strip-producers \
    --enable-bulk-memory \
    --enable-sign-ext \
    --enable-mutable-globals \
    --enable-nontrapping-float-to-int \
    -o "${dist_dir}/sovret_crypto_wasm_bg.wasm.opt" \
    "${dist_dir}/sovret_crypto_wasm_bg.wasm"
  mv "${dist_dir}/sovret_crypto_wasm_bg.wasm.opt" "${dist_dir}/sovret_crypto_wasm_bg.wasm"

  for js_file in "${STOREFRONT_JS_FILES[@]}"; do
    if [ ! -f "${work_src}/storefront-js/${js_file}" ]; then
      echo "FATAL: missing required storefront JS file storefront-js/${js_file}" >&2
      exit 1
    fi
    # Normalize CRLF -> LF deterministically so Windows/Linux checkouts produce identical digests.
    tr -d '\r' < "${work_src}/storefront-js/${js_file}" > "${dist_dir}/${js_file}"
  done

  for fname in "${ALL_ARTIFACTS[@]}"; do
    touch -d "@${SOURCE_DATE_EPOCH}" "${dist_dir}/${fname}"
  done
}

# Build in two deliberately different directory depths & path lengths!
build_in_path "build-a" "/build-a/workspace"
build_in_path "build-b" "/build-b/alt-repro-path-check/workspace"

echo "=== Dual-Path Determinism Gate (/build-a vs /build-b) ==="
for fname in "${ALL_ARTIFACTS[@]}"; do
  hash_a="$(sha256sum "/build-a/workspace/dist/${fname}" | awk '{print $1}')"
  hash_b="$(sha256sum "/build-b/alt-repro-path-check/workspace/dist/${fname}" | awk '{print $1}')"
  echo "  ${fname}:"
  echo "    build-a: ${hash_a}"
  echo "    build-b: ${hash_b}"
  if [ "${hash_a}" != "${hash_b}" ]; then
    echo "FATAL: NON-DETERMINISTIC BUILD DETECTED for ${fname}!" >&2
    exit 1
  fi
done

mkdir -p "${OUT_DIR}"
for fname in "${ALL_ARTIFACTS[@]}"; do
  cp "/build-a/workspace/dist/${fname}" "${OUT_DIR}/${fname}"
  touch -d "@${SOURCE_DATE_EPOCH}" "${OUT_DIR}/${fname}"
done

echo "=== Buyer-Only WASM Export & Checked-In Parity Gate ==="
FORBIDDEN_ADMIN_EXPORTS=(
  "generate_recovery_mnemonic"
  "generate_recovery_mnemonic_bytes"
  "validate_recovery_mnemonic"
  "split_recovery_mnemonic_shamir_json"
  "combine_shamir_shares_to_mnemonic"
  "combine_shamir_shares_to_mnemonic_bytes"
  "generate_staff_keypair_json"
  "decrypt_rcenc_org_key"
  "decrypt_rcstr_org_key"
  "encrypt_rcstr_private_media"
  "encrypt_private_product_password_js"
  "encrypt_private_product_vip_js"
  "sign_skl_entry_json"
  "wrap_staff_org_key_json"
  "unwrap_staff_org_key_json"
  "wrap_recovery_backup_json"
  "unwrap_recovery_backup_json"
  "wrap_vip_group_key_json"
)
for sym in "${FORBIDDEN_ADMIN_EXPORTS[@]}"; do
  if grep -Eq "(^|[^A-Za-z0-9_])${sym}([^A-Za-z0-9_]|$)" "${OUT_DIR}/sovret_crypto_wasm.js"; then
    echo "FATAL: forbidden admin-tools export '${sym}' leaked into storefront buyer sovret_crypto_wasm.js!" >&2
    exit 1
  fi
done
REQUIRED_BUYER_EXPORTS=(
  "protocol_info"
  "verify_skl_json"
  "encrypt_rcenc_xwing"
  "decrypt_rcenc_strict_customer"
  "unwrap_vip_group_key_strict_customer"
  "decrypt_rcstr_with_file_dek"
  "decrypt_private_product_vip_seed"
  "opaque_register_start"
  "opaque_register_finish"
  "opaque_login_start"
  "opaque_login_finish"
  "opaque_discard_state"
  "wipe_bytes"
)
for sym in "${REQUIRED_BUYER_EXPORTS[@]}"; do
  if ! grep -Eq "^export function ${sym}\(" "${OUT_DIR}/sovret_crypto_wasm.js"; then
    echo "FATAL: required buyer export '${sym}' missing from built sovret_crypto_wasm.js!" >&2
    exit 1
  fi
done
if ! grep -Eq "^function zeroAndFreeWasm0\(" "${OUT_DIR}/sovret_crypto_wasm.js"; then
  echo "FATAL: zeroAndFreeWasm0 WASM memory-zeroization guard missing from sovret_crypto_wasm.js!" >&2
  exit 1
fi
if grep -aEq '(/home/|/mnt/|/Users/)' "${OUT_DIR}/sovret_crypto_wasm_bg.wasm"; then
  echo "FATAL: local filesystem path leaked into built sovret_crypto_wasm_bg.wasm!" >&2
  exit 1
fi
if [ "${ALLOW_CHECKED_IN_WASM_DRIFT:-0}" != "1" ]; then
  if [ ! -f "${SRC_DIR}/storefront-js/sovret_crypto_wasm.js" ] || [ ! -f "${SRC_DIR}/storefront-js/sovret_crypto_wasm_bg.wasm" ]; then
    echo "FATAL: checked-in storefront-js/sovret_crypto_wasm.{js,wasm} missing!" >&2
    exit 1
  fi
  checked_in_js_norm="$(mktemp)"
  tr -d '\r' < "${SRC_DIR}/storefront-js/sovret_crypto_wasm.js" > "${checked_in_js_norm}"
  if ! cmp -s "${checked_in_js_norm}" "${OUT_DIR}/sovret_crypto_wasm.js"; then
    rm -f "${checked_in_js_norm}"
    echo "FATAL: checked-in storefront-js/sovret_crypto_wasm.js drifted from deterministic buyer build!" >&2
    exit 1
  fi
  rm -f "${checked_in_js_norm}"
  if ! cmp -s "${SRC_DIR}/storefront-js/sovret_crypto_wasm_bg.wasm" "${OUT_DIR}/sovret_crypto_wasm_bg.wasm"; then
    echo "FATAL: checked-in storefront-js/sovret_crypto_wasm_bg.wasm drifted from deterministic buyer build!" >&2
    exit 1
  fi
fi

# Emit canonical sorted release-manifest.json matching `sovret-verify::ReleaseManifestV1`.
{
  cat <<EOF
{
  "schema_version": 1,
  "release_version": "${RELEASE_VERSION}",
  "git_commit": "${GIT_COMMIT}",
  "source_date_epoch": ${SOURCE_DATE_EPOCH},
  "builder_image_digest": "${BUILDER_IMAGE_DIGEST}",
  "toolchain": {
    "rustc": "${RUSTC_VERSION}",
    "wasm_bindgen_cli": "${WASM_BINDGEN_VER}",
    "binaryen": "${BINARYEN_VER}"
  },
  "artifacts": [
EOF

  last_idx=$(( ${#ALL_ARTIFACTS[@]} - 1 ))
  for i in "${!ALL_ARTIFACTS[@]}"; do
    fname="${ALL_ARTIFACTS[$i]}"
    media_type="text/javascript"
    if [[ "${fname}" == *.wasm ]]; then
      media_type="application/wasm"
    fi
    fsize="$(stat -c%s "${OUT_DIR}/${fname}")"
    fsha256="$(sha256sum "${OUT_DIR}/${fname}" | awk '{print $1}')"
    fsri="sha384-$(openssl dgst -sha384 -binary "${OUT_DIR}/${fname}" | openssl base64 -A)"
    comma=","
    if [ "${i}" -eq "${last_idx}" ]; then
      comma=""
    fi
    cat <<EOF
    {
      "path": "/assets/v${RELEASE_VERSION}/${fname}",
      "media_type": "${media_type}",
      "size_bytes": ${fsize},
      "sha256": "${fsha256}",
      "sri_sha384": "${fsri}"
    }${comma}
EOF
  done

  cat <<EOF
  ]
}
EOF
} > "${OUT_DIR}/release-manifest.json"
touch -d "@${SOURCE_DATE_EPOCH}" "${OUT_DIR}/release-manifest.json"

if command -v brotli >/dev/null 2>&1; then
  echo "=== Deterministic Output Sizes ==="
  browsing_br_total=0
  for fname in "${ALL_ARTIFACTS[@]}"; do
    fsize="$(stat -c%s "${OUT_DIR}/${fname}")"
    fbr="$(brotli -q 11 -c "${OUT_DIR}/${fname}" | wc -c)"
    printf "  %-28s %8s B raw / %6s B brotli-11\n" "${fname}:" "${fsize}" "${fbr}"
    if [[ "${fname}" == "datastar.js" || "${fname}" == "storefront-live.js" ]]; then
      browsing_br_total=$(( browsing_br_total + fbr ))
    fi
  done
  echo "  Browsing JS total (datastar.js + storefront-live.js): ${browsing_br_total} B brotli-11"
  if [ "${browsing_br_total}" -gt 20480 ]; then
    echo "FATAL: browsing JS brotli footprint (${browsing_br_total} B) exceeded 20 KiB sub-budget!" >&2
    exit 1
  fi
fi

echo "PASS: dual-path deterministic WASM + storefront-js build verified and release-manifest.json emitted."
