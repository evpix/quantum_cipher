# Quantum Cipher ![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat) ![vlang](http://img.shields.io/badge/V-0.5.x-%236d8fc5?style=flat)

**Quantum Cipher** is a symmetric cipher written in the V programming language.

It is inspired by the ideas of quantum cryptography and combines classical cryptographic methods with elements of post-quantum protection. The algorithm provides reliable data protection from modern attacks and partly from future threats from quantum computers (in particular, it is resistant to the Shor algorithm due to the use of lattice cryptography).

> Important: the "quantum" components here are **classical simulation** on a regular computer.

### The main ideas of the algorithm (inspired by quantum physics)

- **Superposition of states** — the key is generated as if it is in several states at the same time.
- **Quantum entanglement** — linked pairs are used to verify integrity.
- **Lattice cryptography** — provides post-quantum stability (protection against the Shor algorithm).
- **BB84—style encoding** - different "bases" for data transformation.

### Simulation of quantum components

| Component     | Quantum analog                | As implemented in the code                  |
|---------------|-------------------------------|---------------------------------------------|
| Superposition | \|ψ⟩ = α\/0⟩ + β\/1⟩          | The amplitudes are calculated using SHA-256 |
| Measurement   | Collapse of the wave function | Deterministic function                      |
| BB84 bases    | Z, X, Y bases                 | 4 different data conversion modes           |
| Entanglement  | Bell states                   | Correlated key pairs                        |
| Hadamard Gate | H = 1/√2 [[1,1],[1,-1]]       | Linear transformation over data             |

### Recommended key sizes

| Key size            | Security level | Recommended use            |
|---------------------|----------------|----------------------------|
| 1 024 bytes         | Basic          | Testing, non-critical data |
| 4 096 bytes         | Standard       | Personal Documents         |
| 16 384 bytes        | High           | Sensitive data             |
| 65 536 bytes        | Very high      | Financial information      |
| 1 048 576 bytes     | Maximum        | State secret               |
| 1 073 741 824 bytes | Extreme        | Long-term storage          |

### Approximate performance

Measured with V 0.5.3 (`-prod`, GCC `-O3`) on a 2-core Intel Xeon VM with SHA extensions
(the `qc_accel.h` path, auto-detected); files larger than RAM are processed as a stream. The
original implementation of the same algorithm ran at ~90 KB/s on the same machine.

| File    | Key    | Encrypt | Decrypt | Throughput (enc / dec) | Why |
|---------|--------|---------|---------|------------------------|-----|
| 1 KB    | 4 KB   | ~8 ms   | ~8 ms   | -                      | key loading (6 ms) dominates |
| 100 KB  | 4 KB   | ~29 ms  | ~29 ms  | 3.3 / 3.2 MiB/s        | keystream computed once per 64 KB period |
| 1 MB    | 4 KB   | ~38 ms  | ~37 ms  | 26 / 27 MiB/s          | keystream cache (1024 blocks), serial CBC |
| 8 MB    | 4 KB   | ~0.11 s | ~0.10 s | 75 / 82 MiB/s          | same |
| 100 MB  | 4 KB   | ~1.0 s  | ~0.86 s | 102 / 116 MiB/s        | same; decryption transforms run in parallel |
| 1 MB    | 1 MB   | ~0.33 s | ~0.34 s | 3.1 / 3.0 MiB/s        | no repetition: 1024 SHA-256 per 64-byte block |
| 8 MB    | 1 MB   | ~2.5 s  | ~2.5 s  | 3.2 / 3.2 MiB/s        | period of the stream (8 MB) is not reached |
| 100 MB  | 1 MB   | ~4.0 s  | ~3.6 s  | 25 / 28 MiB/s          | 128 MB keystream cache after the first period |

The cost of the algorithm is fixed by its specification: every byte of every one of the
16 rounds needs its own SHA-256 (plus one more SHA-256 per byte for the LWE step), so the
pure hashing throughput is the ceiling: ~1.5 MiB/s per core with SHA extensions, ~0.25 MiB/s
per core without them, scaling with the number of cores. The keystream cache removes this
cost entirely for small keys: the quantum stream of block `b` only depends on
`b % lcm(1024, key_length / 8)`, so for keys up to 8 KB the whole stream repeats every
64 KB of data and is computed once.

### Performance notes

What makes it fast (the format and the algorithm are unchanged, files stay compatible):

- **Single-block SHA-256 without allocations** - the first 8 rounds (which only depend on
  the nonce) are precomputed once per file, every hash is one compression of a fixed
  36-byte message, no `Digest` objects, no cloned buffers. On x86-64 built with GCC, Clang
  or MinGW the compression and the keystream loop run through the Intel SHA extensions
  (in `qc_accel.h`, detected per function with `target` attributes and at run time with
  `cpuid`, so the binary still runs everywhere); everything else uses the pure-V code.
- **Keystream cache** - see above; LWE masks depend only on `block_index & 0xFF`, so all
  256 slots of 4 rounds are computed once per file. Before decrypting, the worker threads
  fill the cache while the main thread verifies the authentication tag.
- **Fused rounds** - key XOR, S-box, quantum XOR, LWE XOR and the cyclic shift of a round
  are one pass over the block, no temporary arrays; the CBC chaining is the only serial
  part. On x86-64 the rounds run in C with 16-byte SSE2 XOR steps (baseline x86-64, no
  run-time detection needed) - the S-box is a table lookup per byte, which sets the
  floor of about 0.5 µs per 64-byte block and core.
- **Worker pipeline** - the keystream (and, when decrypting, the whole block transform) does
  not depend on the data, so worker threads compute it one chunk ahead of the main thread.
- **Streaming I/O** - files are read and written in 64 KB chunks, memory stays constant
  (the keystream cache is the only sizeable allocation, capped at 128 MB) and the
  authentication tag is streamed through SHA-512 instead of a copy of the whole ciphertext
  (an unrolled C SHA-512 on x86-64, the standard library elsewhere; when encrypting the
  hash runs in its own thread next to the serial CBC chain).
- Key loading: 6 ms for a 4 KB key, 16 ms for a 1 MB key (was 31 / 44 ms); the lattice,
  S-box and superposition key are regenerated from the master seed with the same fast hash.

Tuning (environment variables):

| Variable            | Effect |
|---------------------|--------|
| `QCRYPT_THREADS=N`  | number of worker threads (default: one per CPU, none for tiny files; `0` = single-threaded) |
| `QCRYPT_NO_SHANI=1` | do not use the Intel SHA extensions (force the pure-V SHA-256) |
| `QCRYPT_DEBUG=1`    | print the chosen configuration (SHA-NI on/off, workers, keystream cache) to stderr |

Build with an optimising C compiler for full speed (`-cc gcc`, `-cc clang` or `-cc msvc`;
`-prod` with `-cc tcc` is fine for development but TinyCC does not optimise and has no
SHA extensions support). The program now exits with code 1 when an operation fails.

### Protection against threats

| Type of attack          | How protected              | Status     |
|-------------------------|----------------------------|------------|
| Brute-force attack      | Long key (up to 1 GB)      | ✅ Full    |
| Known-plaintext attack  | CBC mode, round keys       | ✅ Full    |
| Chosen-plaintext attack | Nonce + IV + Multi - round | ✅ Full    |
| Side-channel attack     | Constant execution time    | ⚠️ Partial |
| Quantum Attack (Shor)   | LWE-conversions            | ✅ Full    |
| Quantum Attack (Grover) | Key ≥256 bits              | ✅ Full    |
| Data modification       | SHA-512 Auth Tag           | ✅ Full    |
| Key Substitution        | SHA-512 Key Hash           | ✅ Full    |

### Comparison with popular algorithms

| Feature                  | Quantum Cipher | AES-256 | ChaCha20 | Kyber (POSTQUANT.) |
|--------------------------|----------------|---------|----------|--------------------|
| Block size               | 512 bit        | 128 bit | 512 bit  | N/A                |
| Max. key length          | 8 Gbit         | 256 bit | 256 bit  | 6144 bit           |
| Rounds                   | 16             | 14      | 20       | N/A                |
| Post-quantum protection  | ✅ LWE         | ❌      | ❌      | ✅                 |
| Built-up autentification | ✅ built-up    | ❌      | ❌      | ❌                 |
| Standardised             | ❌             | ✅ FIPS | ✅ RFC  | ✅ NIST            |

### Known limitations

| Limitation                            | Reason                                                     | Possible improvement |
|---------------------------------------|------------------------------------------------------------|----------------------|
| ~1.5 MiB/s per core for large keys    | one SHA-256 per byte per round is the specified algorithm  | a new format version with a fast keystream generator |
| CBC encryption is serial              | chaining mode of the specification                         | a parallelisable mode (e.g. CTR) |
| Up to 128 MB of keystream cache       | cache of one period of the quantum stream                 | tune `max_cache_entries` |
| No built-in compression               | not provided by the specification                          | zlib integration |
| Only one recipient                    | symmetric cipher                                           | hybrid scheme with asymmetry |

### Dependencies (all from the V standard library)

- `crypto.rand` — random number generation
- `crypto.sha256` and `crypto.sha512` — hashing (the hot path uses the single-block
  implementation in `quantum_cipher.v` / `qc_accel.h`)
- `sync`, `sync.stdatomic`, `runtime` — the worker pipeline
- `encoding.hex` — output to hex
- `math`, `time`, `os` — auxiliary functions

### Detailed specification of the algorithm
[SPECIFICATION.md](SPECIFICATION.md)

### How to build and run

#### Cloning a repository

```shell
git clone --depth=1 https://github.com/evpix/quantum_cipher.git
cd quantum_cipher
```

#### Compilation

```shell
# Linux / macOS (use an optimising C compiler for full speed)
v -prod -cc gcc -o qcrypt quantum_cipher.v
v -prod -cc clang -o qcrypt quantum_cipher.v

# Windows
v -prod -cc gcc -o qcrypt.exe quantum_cipher.v

# Linux (static build)
v -prod -cc musl-gcc -o qcrypt quantum_cipher.v
```

`qc_accel.h` must stay next to `quantum_cipher.v`; it is included automatically only for
x86-64 builds with GCC/Clang/MinGW. On other compilers and CPUs everything is pure V.

#### Tests

```shell
v -prod test quantum_cipher_test.v
```

The test keeps a verbatim copy of the original (pre-optimisation) algorithm and checks that
the fast implementation is bit-for-bit identical to it: key material, quantum keystream, LWE
masks and the block transforms for several key lengths and block indices (including the
wrap points of every period), plus the streamed SHA-512 of the tag against the standard
library for many lengths and chunkings.

#### Launch

```shell
# Linux / macOS
./qcrypt

# Windows
qcrypt.exe
```

> Copyright (c) 2025-... EvPix.
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat)](https://opensource.org/license/mit/)
