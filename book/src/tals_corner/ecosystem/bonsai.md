# Bonsai

[Bonsai](https://bonsai.zakura.com/) is a 160-bit secure SPHINCS post-quantum
signature scheme for the transparent pool. It would be an application circuit
that Ragu proves.

A FORS forest signs the message, and one hypertree (a stack of Merkle trees of
one-time keys) links that forest to the public key. The one-time key at a leaf
of the upper tree produces a signature over the root of the tree below. The
hashes are SHA-256 and SHA-512, each truncated to 160 bits.

```text
                   PUBLIC KEY
                       =  root of the top tree
                       /\
          layer 3     /  \      1 tree, 2^16 leaves
                     /____\     each leaf is a one-time key (WOTS+C)
                       |
                       |  that WOTS+C key signs the root below
                       v
                       /\
          layer 2     /  \      2^8 leaves
                     /____\
                       |  WOTS+C signs
                       v
                       /\
          layer 1     /  \      2^8 leaves
                     /____\
                       |  WOTS+C signs
                       v
               FORS public key  =  hash of the 18 roots
               /\   /\   /\        /\
              /__\ /__\ /__\  ...  /__\     18 trees, 2^10 leaves each
               ^    ^    ^          ^       one secret leaf revealed per tree
               |    |    |          |
          message digest, cut into 18 chunks of 10 bits
```

Signature sizes and security levels, for comparison:

| Scheme | Signature size | Versus 64 bytes | Security level |
| ------ | -------------- | --------------- | -------------- |
| RedPallas / RedJubjub (Zcash shielded) | 64 bytes | 1x | ~126 bits classical; none against a quantum computer |
| ECDSA secp256k1 (Zcash transparent) | ~71 bytes | ~1.1x | ~128 bits classical; none against a quantum computer |
| ML-DSA-65 (lattice, NIST standard) | 3,309 bytes | ~52x | NIST level 3; about 169 quantum bits by the core-SVP estimate |
| leanSPHINCS | 4,276 bytes | ~67x | 128 bits (unconfirmed) |
| **Bonsai** | **7,812 bytes** | **~122x** | **160 bits, its own target** |
| SLH-DSA-SHA2-192s (hash-based, NIST standard) | 16,224 bytes | ~253x | NIST level 3; 192-bit hashes |
