# Quantum Computing and Cryptography

A collection of independent implementations exploring quantum algorithms, the implications of quantum computing for public-key cryptography, quantum key distribution (QKD), and lattice-based post-quantum cryptography (PQC). The work progresses from basic circuits to order finding on a quantum processor and then to software demonstrations of alternative cryptographic approaches.

As an undergraduate student in Computer Engineering at Pulchowk Campus, Institute of Engineering (IOE), Nepal, my fifth-semester coursework introduced the foundations of quantum computing. These implementations were individual explorations motivated by personal interest, rather than coursework submissions. I primarily studied from Thomas Wong's *Introduction to Classical and Quantum Computing*, Michael A. Nielsen and Isaac L. Chuang's *Quantum Computation and Quantum Information*, other reference books, and IBM Quantum Learning courses.

## Development timeline

| Period | Work |
| --- | --- |
| Fifth semester (approximately late 2025) | Quantum computing fundamentals, QFT, QPE and Shor's algorithm |
| Sixth semester (2026) | BB84 and Learning With Errors (LWE) |
| 2026 | Further secure IoT software development, AES-GCM and SQLite integration, and hardware experiments (exact dates not recorded) |
| November 2026 | Repository organization and documentation |

Dates refer to the approximate development periods, not the date of repository creation.

## Repository structure

| Section | Implementation |
| --- | --- |
| [01 — Quantum Computing Fundamentals](01_Quantum_Computing_Fundamentals/) | Quantum circuits, communication protocols, oracle algorithms and QFT |
| [02 — Shor's Algorithm](02_Shors_Algorithm/) | QFT/IQFT, QPE, order finding, factorization and IBM hardware analysis |
| [03 — Quantum Key Distribution and IoT](03_Quantum_Key_Distribution_IoT/) | Simulated BB84, AES-GCM sensor messages and SQLite integration |
| [04 — Post-Quantum Cryptography](04_Post_Quantum_Cryptography/) | Educational LWE encryption and noise experiment |

## 1. Quantum computing fundamentals

The first notebook explores entanglement, teleportation, superdense coding, BB84, Deutsch and Deutsch–Jozsa algorithms, Bernstein–Vazirani, Grover search and a three-qubit quantum Fourier transform. The implementations use explicit gates, oracle constructions, statevectors and measurement results, with generalized versions of several algorithms.

## 2. Shor's algorithm

I worked through generalized QFT and inverse QFT, controlled unitary operations, quantum phase estimation, modular multiplication and classical continued-fraction post-processing before implementing factorization.

For coprime integers $a$ and $N$, the order $r$ satisfies

$$a^r\equiv1\pmod N.$$

When the order meets the required conditions, candidate factors can be obtained from $\gcd(a^{r/2}-1,N)$ and $\gcd(a^{r/2}+1,N)$.

The notebook demonstrates factorization of 15 with base 2, recovering order 4 and factors 3 and 5 in simulation. The order-finding circuit uses eight counting qubits and four modular-register qubits. I also compared hardware transpilation reports and ran the circuit on IBM Kingston, a 156-physical-qubit backend at the time of the saved experiment.

### Saved experimental results

| Metric | Value |
| --- | ---: |
| Logical qubits | 12 |
| Ideal probability of directly useful phase outcomes | 50.00% |
| Noisy simulation probability | 39.75% |
| Real hardware probability | 16.41% |
| Real hardware shots | 1,024 |
| Directly useful hardware outcomes | 168 |
| Hardware outcomes corresponding to ideal eigenphases | 362 (35.35%) |

![Shor hardware measurement histogram](figures/shor_hardware.png)

The directly useful outcomes are the phase estimates 1/4 and 3/4, which give order 4 through continued fractions. The hardware results illustrate the effects of noise and transpilation on the order-finding experiment. This is a small demonstration, not scalable cryptanalysis of practical RSA keys. The hardware execution date is not recorded here.

## 3. Quantum key distribution and secure IoT

This independent software prototype connects a simulated BB84 protocol with authenticated encryption of simulated sensor readings and database logging.

```mermaid
flowchart TD
 A[Simulated BB84: Alice, Bob, Eve] --> B[Key sifting and QBER estimation]
 B --> C{QBER accepted and keys match?}
 C -->|Yes| D[SHA-256 key derivation]
 D --> E[AES-GCM encrypt and decrypt simulated sensor message]
 E --> F[SQLite session and transmission records]
 C -->|No| G[Block transmission]
 G --> F
```

The Python implementation simulates random preparation and measurement bases, basis matching, public sampling of sifted bits and an intercept-resend attack. QBER is the fraction of publicly compared bits that disagree. The demonstration uses a 15% illustrative rejection threshold, not a production security bound.

The attached example database contains the following records:

| Saved result | Count |
| --- | ---: |
| Accepted BB84 sessions | 3 |
| Rejected sessions | 3 |
| Successful sensor transmissions | 9 |
| Blocked transmissions | 3 |

The implementation is entirely software-based; no physical ESP32, optical quantum channel or actual QKD hardware has been integrated. It does not implement full authenticated QKD, error reconciliation or privacy amplification. The database stores plaintext demonstration data alongside encrypted packets and is not an encrypted-at-rest storage solution.

See the [IoT project README](03_Quantum_Key_Distribution_IoT/README.md) for execution instructions.

## 4. Learning With Errors (LWE)

The final project explores a simplified public-key encryption construction based on noisy modular linear equations:

$$b=As+e\pmod q.$$

A random binary selector $r$ is used to encrypt a bit $m$:

$$u=A^Tr\pmod q,\qquad v=b^Tr+\lfloor q/2\rfloor m\pmod q.$$

Decryption recovers the bit by comparing the modular residue $v-s^Tu$ with the two message encodings. The implementation demonstrates key generation, bit encryption/decryption, encryption of an eight-bit simulated temperature reading and measurement of bit-error rate across different noise magnitudes.

The parameters are intentionally small ($q=257$, $n=8$, $m=32$ public equations). This is a toy implementation for mathematical understanding, not ML-KEM or a secure encryption scheme. In particular, increasing noise can impair decryption correctness, while low decryption error alone says nothing about cryptographic security.

BB84 and LWE address different problems: BB84 explores quantum-state-based shared-key distribution, whereas LWE explores classical mathematical constructions intended as foundations for post-quantum cryptography.

## Running the projects

The notebooks use Python, Jupyter, Qiskit, Qiskit Aer, NumPy and Matplotlib. Install the principal notebook dependencies with:

```bash
python -m pip install jupyter qiskit qiskit-aer qiskit-ibm-runtime numpy matplotlib pylatexenc
```

The optional hardware workflow requires an IBM Quantum account and locally configured credentials. Do not commit API tokens. Some cells reuse earlier definitions, so run the notebook sequence in order. Exact package versions have not been locked.

The IoT project requires `cryptography`; SQLite is included with Python. The LWE example uses Python's standard library only (Python 3.10+).

## Next directions

Possible extensions include studying the resource requirements of modular arithmetic circuits, more systematic noise analysis, authenticated QKD simulations with reconciliation and privacy amplification, integration with real sensor hardware, and experiments using standardized post-quantum cryptographic libraries.

All numerical results and figures reported here are taken from saved notebook outputs or the supplied example database. They are not new experimental runs.
