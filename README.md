# pq-owner

Minimal, immutable, stateless post-quantum EIP-1271 owner for Safe Smart Accounts (v1.3.0, v1.4.1, v1.5.0+), backed by Ethereum Foundation's pinned [`lean-sphincs`](https://github.com/ethereum/lean-sphincs) R2 verifier.

> **FOR RESEARCH PURPOSES ONLY — UNAUDITED.**  
> This code and the upstream `lean-sphincs` R2 verifier are unaudited research software. Provided "as is", without warranty or liability of any kind (see [LICENSE](LICENSE)). **Do not deploy to mainnet or secure real funds.**

## When You Need This

On Ethereum Mainnet and any EVM chain activating **Hegotá** (`EIP-7851` + `EIP-8151`), Safe `v1.5.0+` owners won't need this contract: migrating an EOA in place disables `ecrecover` at the EVM level. Use `PQOwner` on chains that lag Hegotá, for Safe `<1.5.0` (legacy `bytes,bytes` EIP-1271), or for pure-PQ signers that never had an ECDSA key.

## Design

- **55 lines of Solidity code**, zero storage slots, zero admin functions, zero `SSTORE`/`DELEGATECALL`/`CALLCODE`/`SELFDESTRUCT`, non-payable, Shanghai EVM target (matches EF's verifier).
- Pins EF's verifier (`lean-sphincs@aa96d6bf`) via `LeanSphincs.RUNTIME_CODEHASH` (`0x99fbb65aecd99734ac1ecfd1b3a198c9da63a5e2ee2584c731effc65d3cb275c`) and rejects wrong-length or half-zero (`P == 0` or `root == 0`) 40-byte public keys.
- Supports both Safe EIP-1271 overloads: `isValidSignature(bytes32,bytes)` (`0x1626ba7e`) and legacy `isValidSignature(bytes,bytes)` (`0x20c13b0b`).
- Pre-checks `signature.length == 6772` (non-reverting `0xffffffff` on invalid signatures) and calls the pinned verifier directly so low-gas out-of-gas reverts propagate instead of faking invalid signatures.
- Deterministic `CREATE2` deployment with any standard deployer; no factory contract required.

## Signing Formula (320-bit)

```text
P = tag(32) || block.chainid(32) || address(this)(20) || caller(20) || pk(40) || input
M = keccak256(0x00 || P) || bytes8(keccak256(0x01 || P))
```

- `TAG_HASH = keccak256("PQOwner.v1.isValidSignature(bytes32,bytes)")` (`input = hash`, 32 B)
- `TAG_DATA = keccak256("PQOwner.v1.isValidSignature(bytes,bytes)")` (`input = data`, raw bytes)

Every prefix field is fixed-width, raw `input` is never pre-hashed through a 256-bit bottleneck, `pk` is bound to prevent key-substitution, and `msg.sender` prevents cross-Safe replay. Inner message-binding and per-key signing limits (`130,687` requests for `STANDARD`, enforced off-chain by the signer) remain governed by upstream `lean-sphincs` (`SECURITYMODEL.md`).

### Safe Signing Matrix

| Safe Path | Overload Called | Helper | `input` |
| --- | --- | --- | --- |
| Safe v1.3.0 / v1.4.1 `execTransaction` | `isValidSignature(bytes,bytes)` | `messageForData(safe, txBytes)` | `encodeTransactionData(...)` |
| Safe v1.5.0 `execTransaction` | `isValidSignature(bytes32,bytes)` | `messageForHash(safe, txHash)` | `getTransactionHash(...)` |
| Safe v1.4.1 `CompatibilityFallbackHandler` EIP-1271 | `isValidSignature(bytes,bytes)` | `messageForData(safe, msgPreimage)` | `encodeMessageDataForSafe(safe, abi.encode(hash))` |
| Safe v1.5.0 `CFH` / `EFH` default EIP-1271 | `isValidSignature(bytes32,bytes)` | `messageForHash(safe, msgHash)` | `getMessageHash(abi.encode(hash))` |

*Note: On `ExtensibleFallbackHandler`, signatures prefixed with `0x5fd7e97d` route to a registered `domainVerifier` and bypass `PQOwner`. `tools/pq_signer.py` is a test-only FFI harness and does not enforce `q_max`.*

## Benchmarks (Solc 0.8.39, Shanghai, Real EF `leanSPHINCS` R2)

| Metric | Value |
| --- | ---: |
| `src/PQOwner.sol` code LOC | 55 |
| Runtime bytecode | 2,517 bytes |
| Storage slots | 0 |
| Deploy (`CREATE` frame) | 549,796 gas |
| Bare EF `verify` frame | 80,720 gas |
| `isValidSignature(bytes32,bytes)` frame | 85,034 gas |
| `isValidSignature(bytes,bytes)` frame (66 B data) | 85,398 gas |
| `InnerSafe` 2-of-2 PQ `MultiSendCallOnly` across 2 OuterSafes (`v = 1`) | 383,525 gas |

## Run

```bash
./test.sh
```

## License

[MIT](LICENSE)
