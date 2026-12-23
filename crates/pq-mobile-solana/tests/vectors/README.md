# SIMD-0759 reference vectors

Produced outside this repository's code, so agreement is evidence rather than
self-consistency:

- `@solana/kit` 8.7.0-experimental-20261222145545 for addresses, bumps, message
  and transaction encoding.
- `@noble/post-quantum` 0.8.1 for ML-DSA-44 key generation and deterministic
  signing.

`typed-signer-addresses.txt`: 32 seeds with the derived ML-DSA seed, the SHA-256
of the public key, the canonical bump and the address (hex, then base58). Bumps
from 250 to 255 occur, so the search past on-curve candidates is exercised.

`transactions-v2.txt`: five signed transactions, with the zero-based data rows
of the first file that their ML-DSA-44 signers come from. One also carries an
Ed25519 signature.

`transaction-ids-v2.txt`: for the same five, the transaction ID and the encoding
before anyone has signed.

Neither SIMD-0759 nor the kit release above is final. Regenerate these when
either changes.
