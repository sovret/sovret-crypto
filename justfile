default:
    @just --list

check:
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo check -p sovret-crypto-wasm --target wasm32-unknown-unknown

test:
    cargo nextest run --workspace

sec:
    gitleaks detect --no-git --redact
    cargo audit
    cargo deny check

build-wasm-local:
    #!/usr/bin/env bash
    set -euo pipefail
    CARGO_HOME_DIR="${CARGO_HOME:-$HOME/.cargo}"
    RUSTUP_HOME_DIR="${RUSTUP_HOME:-$HOME/.rustup}"
    SRC_ROOT="$(pwd)"
    TARGET_ROOT="${CARGO_TARGET_DIR:-$(cargo metadata --format-version 1 --no-deps | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')}"
    RUSTFLAGS="--remap-path-prefix=${HOME}=/user --remap-path-prefix=${RUSTUP_HOME_DIR}=/rustup --remap-path-prefix=${CARGO_HOME_DIR}=/cargo --remap-path-prefix=/mnt/c=/ws --remap-path-prefix=${SRC_ROOT}=/src -C debuginfo=0 -C strip=none" \
      cargo build --locked --release --target wasm32-unknown-unknown -p sovret-crypto-wasm
    wasm-bindgen \
      --target web \
      --no-typescript \
      --out-dir storefront-js \
      "${TARGET_ROOT}/wasm32-unknown-unknown/release/sovret_crypto_wasm.wasm"
    bash scripts/harden-wasm-js.sh storefront-js/sovret_crypto_wasm.js
    wasm-opt \
      -Oz \
      --strip-debug \
      --strip-producers \
      --enable-bulk-memory \
      --enable-sign-ext \
      --enable-mutable-globals \
      --enable-nontrapping-float-to-int \
      -o storefront-js/sovret_crypto_wasm_bg.wasm.opt \
      storefront-js/sovret_crypto_wasm_bg.wasm
    mv storefront-js/sovret_crypto_wasm_bg.wasm.opt storefront-js/sovret_crypto_wasm_bg.wasm
    if grep -aEq '(/home/|/mnt/|/Users/)' storefront-js/sovret_crypto_wasm_bg.wasm; then
      echo "FATAL: local path leaked into storefront-js/sovret_crypto_wasm_bg.wasm!" >&2
      exit 1
    fi

build-wasm-deterministic:
    docker build -f builder/Dockerfile.wasm -t sovret-wasm-builder:local .
    mkdir -p dist
    docker run --rm \
        -e SOURCE_DATE_EPOCH="$(git log -1 --format=%ct HEAD 2>/dev/null || echo 1700000000)" \
        -e RELEASE_VERSION="0.1.0" \
        -e GIT_COMMIT="$(git rev-parse HEAD 2>/dev/null || echo 0000000000000000000000000000000000000000)" \
        -e BUILDER_IMAGE_DIGEST="$(docker image inspect --format='{{{{.Id}}}}' sovret-wasm-builder:local)" \
        -v "$(pwd):/src:ro" \
        -v "$(pwd)/dist:/out:rw" \
        sovret-wasm-builder:local
