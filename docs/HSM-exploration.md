# HSM / Hardware-Backed Key Exploration

**Status:** Design note only. No HSM code in v1.

## Ruled out for free base
- Cloud HSMs (AWS KMS, GCP, etc.): break zero-network / offline-only guarantee.

## Viable offline options
- Built-in OS hardware (TPM 2.0, Apple Secure Enclave): zero extra cost, fully offline. Native Ed25519 support is uneven; many favour ECDSA P-256.
- PKCS#11 tokens (YubiKey, Nitrokey, tpm2-pkcs11): standard interface, non-exportable key, optional touch-to-sign as hardware human gate.

## Recommended path
- **v1 (now):** Local Ed25519 keyfile at 0o600 in `~/.immuneos-core/keys/` is the default; Ed25519 signing requires the `cryptography` package.
- **Interface:** Introduce a small `KeySigner` abstraction so signing is decoupled from storage.
- **v1.1 (optional):** Add optional `Pkcs11Signer`. Fail-closed if the user requests PKCS#11 and the token is absent — never silent fallback to a file key.

This keeps the Apache-2.0 free base free of OS-specific or hardware dependencies while leaving a clean path for hardware-backed keys later.
