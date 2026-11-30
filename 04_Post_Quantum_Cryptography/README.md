# Educational LWE Post-Quantum Encryption Simulation

**Level:** Undergraduate introductory cryptography / Python project.

## Objective
Implement a simplified public-key encryption scheme inspired by **Learning With Errors (LWE)**, the mathematical problem underlying several lattice-based post-quantum constructions. Demonstrate key generation, one-bit encryption, decryption, and encrypted transmission of an example temperature reading.

**This project is an educational toy, not ML-KEM or production cryptography.** Its tiny parameters, simple error distribution, unverified security assumptions, and lack of secure protocol features make it unsuitable for real confidentiality. The toy encryption is **not authenticated**.

## Requirements and running
Python 3.10+; no third-party dependencies.

```bash
python lwe_encryption.py
```

## Mathematical idea
Work modulo `q = 257`. The receiver chooses a secret vector **s**. A public random matrix **A** and small errors **e** produce a public vector:

`b = A s + e (mod q)`

To encrypt bit `m` (0 or 1), choose a random binary selector vector **r** and compute:

`u = A^T r (mod q)`

`v = b^T r + floor(q/2) m (mod q)`

Decrypt by computing `t = v - s^T u (mod q)` and deciding whether `t` is closer on the modular circle to 0 (bit 0) or to `floor(q/2)` (bit 1).

Because `t = r^T e + floor(q/2) m (mod q)`, decryption works when the accumulated error is small enough. If the noise becomes too large, errors can appear.

## Sections
1. Generate a public/private key pair.
2. Encrypt and decrypt one bit.
3. Encrypt an example 8-bit sensor temperature reading (each bit separately).
4. Repeat the encryption experiment at different noise levels and print the bit-error rate.

## What to investigate
- Why is an error vector added to the public equations?
- Why is the message encoded near 0 or q/2?
- What happens to decryption accuracy when noise increases?
- Why does a successful demonstration **not** prove cryptographic security?
- How is this educational LWE example different from standardized **ML-KEM**?

## Project summary
“Educational Python simulation of a simplified Learning With Errors public-key encryption scheme, demonstrating key generation, bit-level encryption/decryption, a simulated sensor reading, and the effects of error magnitude on decoding reliability. Not intended for real-world security.”

## Relation to the BB84 project
BB84 explores distributing shared keys through quantum-state preparation and measurement. This LWE toy illustrates a mathematical approach to **post-quantum** public-key cryptography that runs on classical computers. They address different problems and should not be claimed to provide equivalent guarantees.
