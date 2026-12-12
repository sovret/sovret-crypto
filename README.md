<p align="center">
  <img src="assets/sovret-wordmark.svg" alt="Sovret" width="320" />
</p>

# sovret-crypto (Public, MIT OR Apache-2.0)

Minimal, auditable, `#![forbid(unsafe_code)]` Rust + WebAssembly cryptography and verifiable-client toolkit powering 3-tier E2EE order records, post-quantum hybrid X-Wing (`ML-KEM-768 + X25519`) envelopes, Mullvad-style 128-bit Crockford Strict Account IDs, client-side private product/blog/download decryption, **minimal verifiable storefront client JS (`<= 50 KB` brotli)**, and Sigstore Rekor v2 JS-Proof verification.

## Crates & Verifiable Web Surface
- `crates/sovret-crypto-core` -- `no_std` + `wasm32` + native Rust (`RCENC` v1, `RCSTR` v1, `StaffGrantV1`, SKL, BIP-39/Shamir, Mullvad IDs, Private Products, Platform Review Tokens).
- `crates/sovret-crypto-wasm` -- Deterministic `wasm-bindgen` bindings compiled reproducibly for browser cryptography, split into two Cargo feature surfaces:
  - **Default (buyer-only, minimal storefront bundle, 14 exports):** `wipe_bytes`, `protocol_info`, Strict Account ID generation/validation/session/auth derivation, `verify_skl_json`, `encrypt_rcenc_xwing`, buyer `decrypt_rcenc_strict_customer` / `decrypt_rcstr_strict_customer`, and private product/blog unlock (`decrypt_private_product_password`, `decrypt_private_product_vip_fragment`, `inspect_vip_fragment_json`).
  - **`--features admin-tools` (+18 opt-in merchant/admin exports):** BIP-39 recovery mnemonic/Shamir split & combine, recovery backup wrap/unwrap, Ed25519 SKL signing (`sign_skl_entry_json`), staff keypair generation & `StaffGrantV1`/`RCSKW` wrapping, merchant org-key `RCENC`/`RCSTR` decrypt, private media/product/VIP encryption, and `RCVIP` group key wrapping.
- `storefront-js/` -- Minimal publicly auditable storefront client JS (`datastar.js`, `storefront-live.js`, `checkout.js`, `portal.js`) with zero-eval CSP compliance, `<script id="sovret-i18n" type="application/json">` dynamic i18n, `Intl` locale-aware currency/date formatting, and strict Brotli-11 budgets (`<= 20 KiB` browsing, `<= 50 KB` total), compiled & packaged alongside `sovret-crypto-wasm` under a single `git_commit` and signed `release-manifest.json`.
- `crates/sovret-verify` -- Independent CLI verifying live store JS/WASM hashes, RFC 3161 TSA / Sigstore Rekor v2 bundles, and Signed Key Lists, plus clean `git archive` `--rebuild` and the `js_security_harness.mjs` security test suite.
- `.github/workflows/verify-live-store.yml` -- Public GitHub Actions live-store JS/WASM checker (`workflow_dispatch` taking any store URL + scheduled reference-store audits) running `sovret-verify` against Rekor v2 and this repository's release tags.
- `builder/Dockerfile.wasm` & `scripts/build-wasm-deterministic.sh` -- Non-root digest-pinned dual-path deterministic WASM + storefront-JS builder (`cargo vendor --locked` + `--network=none`).

## Specification
See `docs/protocol-spec.md`.

## Security & Audits
See `SECURITY.md`. Every release includes deterministic dual-path CI build verification and a Rekor v2 inclusion proof.

## License
Dual-licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your option. See [LICENSE](LICENSE).
