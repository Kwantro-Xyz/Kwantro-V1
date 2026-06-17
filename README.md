# Kwantro V1

Kwantro V1 is a post-quantum, permissioned blockchain project intended to provide an enterprise-grade, EVM-compatible private chain with post-quantum cryptography available from genesis.

The repository is currently at **Phase 1: Crypto Foundation**. This phase implements the cryptographic primitives and interfaces that later consensus, account, transaction, EVM precompile, networking, and node layers will build on.

## Current Status

Implemented:

- ML-DSA-65 signing and verification wrappers, exposed through the project Dilithium3 API names.
- ML-KEM-768 key generation, encapsulation, and decapsulation wrappers.
- BLAKE3, SHA3-256, and SHA3-512 hash helpers.
- Kwantro address derivation: `BLAKE3(Dilithium3_PublicKey)[0:20]`.
- Raw key serialization format: `[algorithm_id_1byte][key_bytes]`.
- `SignerInterface` for validator/account signing backends.
- In-memory ML-DSA signer implementation.
- Unit tests for sign/verify, KEM roundtrip, key serialization, address derivation, and signer behavior.
- Benchmark for ML-DSA verification over 512-byte messages.

Not implemented yet:

- Core block, transaction, receipt, account, and state types.
- SHA3-backed Merkle Patricia Trie.
- Genesis builder.
- EVM fork and PQC precompiles.
- BFT consensus and validator governance.
- Networking, RPC, node binaries, CLI, Docker testnet, and built-in contracts.

## Repository Layout

```text
.
├── core/
│   └── crypto/
│       ├── algorithms.go
│       ├── crypto_test.go
│       ├── dilithium.go
│       ├── hash.go
│       ├── kyber.go
│       ├── signer.go
│       └── util.go
├── go.mod
└── README.md
```

## Cryptography

### Signatures

Kwantro uses ML-DSA-65, the FIPS 204 standard form of CRYSTALS-Dilithium Level 3. The Go package preserves the requested project-facing Dilithium3 names:

- `GenerateDilithium3KeyPair`
- `SignDilithium3`
- `VerifyDilithium3`
- `NewInMemoryDilithiumSigner`

The implementation is backed by `github.com/cloudflare/circl/sign/mldsa/mldsa65`.

### Key Encapsulation

Kwantro uses ML-KEM-768, the FIPS 203 standard form of CRYSTALS-Kyber 768:

- `GenerateKyber768KeyPair`
- `EncapsulateKyber768`
- `DecapsulateKyber768`

The implementation is backed by `filippo.io/mlkem768`.

### Hashing

The crypto package exposes:

- `BLAKE3Sum256`
- `BLAKE3Hash`
- `SHA3Sum256`
- `SHA3Hash256`
- `SHA3Sum512`
- `SHA3Hash512`

### Key Serialization

Keys are serialized as raw bytes with a one-byte algorithm prefix:

```text
[algorithm_id_1byte][key_bytes]
```

Algorithm identifiers:

- `0x01`: Dilithium3 / ML-DSA-65
- `0x02`: Kyber768 / ML-KEM-768

No ASN.1, DER, PEM, or classical key wrappers are used by the Phase 1 code.

### Address Derivation

Kwantro addresses are 20-byte identifiers derived from post-quantum public keys:

```text
BLAKE3(Dilithium3_PublicKey)[0:20]
```

This is implemented by `AddressFromDilithiumPublicKey`.

## Requirements

- Go 1.24 or newer.
- Linux amd64 is the target deployment platform, though the Phase 1 crypto package is plain Go and should build on any Go-supported platform.

## Build And Test

Run all tests:

```sh
go test ./...
```

Run the ML-DSA verification benchmark:

```sh
go test ./core/crypto -bench BenchmarkDilithium3Verify -benchmem
```

The benchmark target from the project brief is less than 5 ms per verification on commodity hardware.

## Development Notes

- Classical blockchain signing primitives such as secp256k1, ECDSA, RSA, Ed25519, and ECDH must remain absent from project code.
- Future phases should preserve raw byte key serialization and avoid PEM, DER, ASN.1, or X.509 key formats.
- `SignerInterface` is the integration point for future HSM and PKCS#11-backed validator signing.
- Later EVM compatibility work must isolate or remove classical go-ethereum wallet/signing paths before they enter the Kwantro runtime.

## Phase Roadmap

1. Crypto foundation.
2. Core types, state trie, and genesis builder.
3. EVM fork and PQC precompiles.
4. BFT consensus and validator set management.
5. Libp2p networking and Ethereum-compatible RPC.
6. Node binary, CLI, and Docker testnet.
7. Built-in Solidity governance and token contracts.

