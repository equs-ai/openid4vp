# Changelog

All notable changes to this fork are documented here.

This is a fork of [spruceid/openid4vp](https://github.com/spruceid/openid4vp),
diverged at `347814f`.

## 0.1.2

### Changed

- The holder is stricter about `wallet_nonce` (OpenID4VP 1.0 §5.10.1). After fetching the Request Object by
  `POST` with a `wallet_nonce`, it rejects the object with `invalid_request` when its `wallet_nonce` claim is
  missing or differs from the nonce it sent; before, a missing claim passed. A `GET` fetch, a `POST` without a
  nonce (`Wallet::generate_nonce` returned `None` or failed), and a Request Object passed by value need no
  claim. A claim that is present is still passed to `Wallet::validate_nonce`, as before. No public API changes.

### Fixed

- `wallet_nonce` is URL-encoded in the `POST` form body to the `request_uri`, like `wallet_metadata`; it was
  appended raw, which broke nonces containing `+`, `/`, `=` or `&`.

## 0.1.1

### Added

- DCQL `trusted_authorities` on credential queries (OpenID4VP 1.0 §6.1): `aki`, `etsi_tl` and
  `openid_federation` types, with `KeyIdentifier` for `aki` values.
- `aki` key identifiers with base64 padding are accepted when parsing.

## 0.1.0

### Added

- A delegate SD-JWT transaction-data type.
- wasm32 support.

### Changed

- Updated to OpenID4VP 1.0.
- Authorization request and response types reworked for the fetch-then-verify flow.
- `Verifier` is generic over its client; the request signer moved to a
  crate-level `Signer`.
- Published as `equs-openid4vp`; the library target stays `openid4vp`, so `use openid4vp::…` is unchanged.

### Fixed

- `presentation_definition` parsing, and wallet metadata / nonce URL encoding
  when fetching the request object by `POST`.
- `x509_hash` computed over the whole DER certificate, and claim format matching
  requires any algorithm in common rather than all.
