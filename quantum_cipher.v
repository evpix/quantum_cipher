module main

import os
import crypto.rand
import crypto.sha256
import crypto.sha512
import math
import time
import encoding.hex
import sync
import sync.stdatomic
import runtime

// ============================================
// CONSTANTS
// ============================================

const min_key_length = 1024
const max_key_length = 1073741824
const magic_header = [u8(0x51), 0x43, 0x52, 0x59, 0x50, 0x54]
const version = u8(1)
const lattice_dimension = 256
const rounds = 16

// --- performance tuning (implementation only; format and algorithm are unchanged) ---
const block_size = 64 // cipher block (512 bit), fixed by the specification
const chunk_blocks = 1024 // pipeline chunk: 1024 blocks = 64 KiB of data
const max_cache_entries = 131072 // cap of the quantum keystream cache (131072 * 1 KiB = 128 MiB)
const min_blocks_for_threads = 16 // no thread pipeline for tiny inputs
const ks_bytes = rounds * block_size // quantum keystream per block: 16 * 64 = 1024 bytes
const lwe_bytes = (rounds / 4) * block_size // LWE masks per block index: 4 * 64 = 256 bytes
const chunk_bytes = chunk_blocks * block_size
const header_size = 6 + 1 + 32 + 32 + 32 + 32 + 8 // magic+version+key_hash+nonce+salt+iv+size
const tag_size = 64
const min_file_size = header_size + tag_size

// vfmt off
const sha_k = [
	u32(0x428a2f98), u32(0x71374491), u32(0xb5c0fbcf), u32(0xe9b5dba5),
	u32(0x3956c25b), u32(0x59f111f1), u32(0x923f82a4), u32(0xab1c5ed5),
	u32(0xd807aa98), u32(0x12835b01), u32(0x243185be), u32(0x550c7dc3),
	u32(0x72be5d74), u32(0x80deb1fe), u32(0x9bdc06a7), u32(0xc19bf174),
	u32(0xe49b69c1), u32(0xefbe4786), u32(0x0fc19dc6), u32(0x240ca1cc),
	u32(0x2de92c6f), u32(0x4a7484aa), u32(0x5cb0a9dc), u32(0x76f988da),
	u32(0x983e5152), u32(0xa831c66d), u32(0xb00327c8), u32(0xbf597fc7),
	u32(0xc6e00bf3), u32(0xd5a79147), u32(0x06ca6351), u32(0x14292967),
	u32(0x27b70a85), u32(0x2e1b2138), u32(0x4d2c6dfc), u32(0x53380d13),
	u32(0x650a7354), u32(0x766a0abb), u32(0x81c2c92e), u32(0x92722c85),
	u32(0xa2bfe8a1), u32(0xa81a664b), u32(0xc24b8b70), u32(0xc76c51a3),
	u32(0xd192e819), u32(0xd6990624), u32(0xf40e3585), u32(0x106aa070),
	u32(0x19a4c116), u32(0x1e376c08), u32(0x2748774c), u32(0x34b0bcb5),
	u32(0x391c0cb3), u32(0x4ed8aa4a), u32(0x5b9cca4f), u32(0x682e6ff3),
	u32(0x748f82ee), u32(0x78a5636f), u32(0x84c87814), u32(0x8cc70208),
	u32(0x90befffa), u32(0xa4506ceb), u32(0xbef9a3f7), u32(0xc67178f2)
]
// vfmt on

const sha_iv = [8]u32[0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C,
	0x1F83D9AB, 0x5BE0CD19]

// The accelerated building blocks (Intel SHA extensions keystream, SSE2 cipher
// rounds and SHA-512 in C, all in qc_accel.h next to this file) are compiled in
// only when building for x86-64 with GCC/Clang/MinGW (function-level target
// attributes, no global -msha flag); the SHA extensions are only used at run
// time when the CPU reports the feature. Everything else uses the pure-V code.
$if amd64 && (gcc || clang || mingw) {
	#include "@VMODROOT/qc_accel.h"
	fn C.qc_sha256_block_ni(h_init voidptr, w16 voidptr, out voidptr)
	fn C.qc_sha512_blocks(h &u64, p &u8, n uint)
	fn C.qc_has_sha_ni() int
	fn C.qc_keystream_block_ni(iv voidptr, nw voidptr, bases &u8, bases_len int, key_pos int,
		idx_base int, dst &u8)
	fn C.qc_xor1_64(dst &u8, a &u8)
	fn C.qc_encrypt_block_x64(src &u8, ks &u8, lwe &u8, has_lwe int, rk &u8, skw &u8,
		sbox &u8, shifts &u8, out &u8, scratch &u8)
	fn C.qc_decrypt_block_x64(src &u8, ks &u8, lwe &u8, has_lwe int, rk &u8, skw &u8,
		inv_sbox &u8, shifts &u8, out &u8, scratch &u8)
}

@[inline]
fn qc_cpu_has_sha_ni() bool {
	// cpuid is expensive (a VM exit in the cloud), so callers cache this per
	// key/session; QCRYPT_NO_SHANI=1 forces the scalar path (e.g. for a buggy CPU/VM).
	if os.getenv('QCRYPT_NO_SHANI') != '' {
		return false
	}
	$if amd64 && (gcc || clang || mingw) {
		return unsafe { C.qc_has_sha_ni() == 1 }
	} $else {
		return false
	}
}

// Number of worker threads for the keystream pipeline: 0 = none (single
// threaded), unset = one per CPU. QCRYPT_THREADS=N overrides it.
fn qc_worker_threads(num_blocks u64) int {
	if runtime.nr_cpus() <= 1 || num_blocks < min_blocks_for_threads {
		return 0
	}
	mut n := runtime.nr_cpus()
	env := os.getenv('QCRYPT_THREADS')
	if env != '' && env.int() >= 0 {
		n = env.int()
	}
	return n
}

// ============================================
// DATA STRUCTURES
// ============================================

struct QuantumState {
mut:
	alpha_real f64
	alpha_imag f64
	beta_real  f64
	beta_imag  f64
}

struct QuantumKey {
mut:
	master_seed            []u8
	superposition_key      []u8
	num_entanglement_pairs int  // the pairs were never consumed by the cipher, only the count is kept
	lattice_basis          []u8 // flattened dim*dim matrix, low byte of every element
	lattice_dim            int
	measurement_bases      []u8
	key_length             u64
	created_at             i64
	checksum               []u8
}

struct QCipher {
mut:
	key          QuantumKey
	sbox         []u8
	inverse_sbox []u8
	round_keys   [][]u8
}

// Per-file runtime: everything that depends on the nonce, the keystream cache
// and the worker pipeline.
@[heap]
struct Session {
mut:
	cipher     &QCipher
	rk         []u8          // round keys, flattened: [round * 64 + byte]
	shifts     []u8          // per-round cyclic shift of the diffusion step (16 bytes, also passed to C)
	nonce      []u8          // 32 bytes
	iv         [8]u32        // SHA-256 chaining value for the SHA-NI path
	pre        [16]u32       // scalar SHA-256: [0..8) nonce words, [8..16) state after round 8
	zero       [lwe_bytes]u8 // "no LWE" mask
	key_len    int
	bases_len  int
	dim        int
	has_lwe    bool
	use_shani  bool
	p_len      u64   // quantum keystream period in blocks
	n_entries  int   // >0: keystream cache with n_entries entries (1 KiB each); 0: ring buffer
	ks         []u8  // cache (n_entries*1024) or ring (2*chunk_blocks*1024)
	ks_ready   []u64 // per cache entry, set after the entry has been computed
	lwe_tab    []u8  // 256 slots * lwe_bytes of LWE masks
	lwe_ready  [256]bool
	num_blocks u64
	nchunks    int
	nworkers   int
	decrypting bool
	inbuf0     []u8 // double-buffered input chunks
	inbuf1     []u8
	outbuf0    []u8 // double-buffered output chunks
	outbuf1    []u8
	inlen0     int
	inlen1     int
	sem_work   &sync.Semaphore
	sem_done0  &sync.Semaphore
	sem_done1  &sync.Semaphore
	tag        &QcTag // encryption: SHA-512 of the ciphertext, used by the hashing thread
	sem_hash   &sync.Semaphore
	sem_hash0  &sync.Semaphore // chunk held in output buffer 0 has been hashed
	sem_hash1  &sync.Semaphore // chunk held in output buffer 1 has been hashed
	hash_n0    int             // valid bytes of output buffer 0 when it was handed to the hashing thread
	hash_n1    int             // valid bytes of output buffer 1 when it was handed to the hashing thread
	hash_stop  u64             // atomic: the hashing thread must exit
	hasher     thread
	hashing    bool // the hashing thread runs
	posted_end u64  // atomic: end of the posted item range
	next_item  u64  // atomic: next item to claim
	done0      u64  // atomic: finished items of the even chunk
	done1      u64  // atomic: finished items of the odd chunk
	stop       u64  // atomic: set when the workers must exit
	threads    []thread
	wscratch   []u8 // cache-line aligned scratch words of the workers
	dbg        bool // QCRYPT_DEBUG=1: print the runtime configuration
}

// ============================================
// AUXILIARY FUNCTIONS
// ============================================

// Safe modulo division (protection against division by zero)
fn safe_mod(a int, b int) int {
	if b <= 0 {
		return 0
	}
	return a % b
}

@[inline]
fn qc_gcd(a u64, b u64) u64 {
	mut x := a
	mut y := b
	for y != 0 {
		x, y = y, x % y
	}
	return x
}

@[inline]
fn qc_lcm(a u64, b u64) u64 {
	if a == 0 || b == 0 {
		return 0
	}
	return (a / qc_gcd(a, b)) * b
}

@[inline]
fn ptr8(p voidptr) &u8 {
	return unsafe { &u8(p) }
}

@[inline]
fn at8(a []u8, off int) &u8 {
	return unsafe { ptr8(a.data) + off }
}

// dst[i] ^= a[i] over one block (16 bytes at a time where SSE2 is available)
@[direct_array_access; inline]
fn xor_block(dst &u8, a &u8) {
	$if amd64 && (gcc || clang || mingw) {
		unsafe { C.qc_xor1_64(dst, a) }
	} $else {
		unsafe {
			for i in 0 .. block_size {
				dst[i] = dst[i] ^ a[i]
			}
		}
	}
}

@[inline]
fn ptr32(p voidptr) &u32 {
	return unsafe { &u32(p) }
}

// Loads a little-endian u64 of `n <= 8` bytes.
fn load_le_u64(b &u8, n int) u64 {
	mut v := u64(0)
	unsafe {
		for i in 0 .. n {
			v |= u64(b[i]) << (i * 8)
		}
	}
	return v
}

// ============================================
// SHA-256, SINGLE BLOCK (hot path)
// ============================================
//
// Every hash in the cipher is a single 512-bit block with a fixed layout:
//   W[0..8)  = nonce words (constant for a whole file)
//   W[8]     = w8      W[9] = w9 (0 or 0x80000000, the padding byte)
//   W[10..15)= 0        W[15]= bit length
// so rounds 0..7 (which depend on W[0..8) only) are precomputed once per nonce
// and the rest runs without allocations or length branching.

@[inline]
fn qc_s0(x u32) u32 {
	return (x >> 7 | x << 25) ^ (x >> 18 | x << 14) ^ (x >> 3)
}

@[inline]
fn qc_s1(x u32) u32 {
	return (x >> 17 | x << 15) ^ (x >> 19 | x << 13) ^ (x >> 10)
}

@[inline]
fn qc_bs0(x u32) u32 {
	return (x >> 2 | x << 30) ^ (x >> 13 | x << 19) ^ (x >> 22 | x << 10)
}

@[inline]
fn qc_bs1(x u32) u32 {
	return (x >> 6 | x << 26) ^ (x >> 11 | x << 21) ^ (x >> 25 | x << 7)
}

// Rounds 0..7 of one block starting from the IV.
@[direct_array_access]
fn qc_sha256_state8(nw &u32, st &u32) {
	unsafe {
		mut a := sha_iv[0]
		mut b := sha_iv[1]
		mut c := sha_iv[2]
		mut d := sha_iv[3]
		mut e := sha_iv[4]
		mut f := sha_iv[5]
		mut g := sha_iv[6]
		mut h := sha_iv[7]
		for t in 0 .. 8 {
			t1 := h + qc_bs1(e) + ((e & f) ^ (~e & g)) + sha_k[t] + nw[t]
			t2 := qc_bs0(a) + ((a & b) ^ (a & c) ^ (b & c))
			h = g
			g = f
			f = e
			e = d + t1
			d = c
			c = b
			b = a
			a = t1 + t2
		}
		st[0] = a
		st[1] = b
		st[2] = c
		st[3] = d
		st[4] = e
		st[5] = f
		st[6] = g
		st[7] = h
	}
}

// Rounds 8..63 of one block. `pre` = [nonce words (8), state after round 8 (8)].
@[direct_array_access]
fn qc_sha256_core(pre &u32, w8 u32, w9 u32, w15 u32, out &u32) {
	unsafe {
		mut w := [16]u32{}
		for i in 0 .. 8 {
			w[i] = pre[i]
		}
		w[8] = w8
		w[9] = w9
		w[15] = w15
		mut a := pre[8]
		mut b := pre[9]
		mut c := pre[10]
		mut d := pre[11]
		mut e := pre[12]
		mut f := pre[13]
		mut g := pre[14]
		mut h := pre[15]
		for t in 8 .. 64 {
			if t >= 16 {
				v1 := w[(t - 2) & 15]
				v2 := w[(t - 15) & 15]
				w[t & 15] = qc_s1(v1) + w[(t - 7) & 15] + qc_s0(v2) + w[(t - 16) & 15]
			}
			t1 := h + qc_bs1(e) + ((e & f) ^ (~e & g)) + sha_k[t] + w[t & 15]
			t2 := qc_bs0(a) + ((a & b) ^ (a & c) ^ (b & c))
			h = g
			g = f
			f = e
			e = d + t1
			d = c
			c = b
			b = a
			a = t1 + t2
		}
		out[0] = a + sha_iv[0]
		out[1] = b + sha_iv[1]
		out[2] = c + sha_iv[2]
		out[3] = d + sha_iv[3]
		out[4] = e + sha_iv[4]
		out[5] = f + sha_iv[5]
		out[6] = g + sha_iv[6]
		out[7] = h + sha_iv[7]
	}
}

// SHA-256 of a 32-byte seed (lattice and S-box generation).
@[direct_array_access]
fn qc_sha256_seed(seed &u8, out &u32, use_shani bool) {
	$if amd64 && (gcc || clang || mingw) {
		if use_shani {
			unsafe {
				mut w := [16]u32{}
				for i in 0 .. 8 {
					w[i] = u32(seed[4 * i]) << 24 | u32(seed[4 * i + 1]) << 16 |
						u32(seed[4 * i + 2]) << 8 | u32(seed[4 * i + 3])
				}
				w[8] = 0x80000000
				w[15] = 256
				C.qc_sha256_block_ni(voidptr(&sha_iv), voidptr(&w), voidptr(out))
			}
			return
		}
	}
	unsafe {
		mut pre := [16]u32{}
		for i in 0 .. 8 {
			pre[i] = u32(seed[4 * i]) << 24 | u32(seed[4 * i + 1]) << 16 |
				u32(seed[4 * i + 2]) << 8 | u32(seed[4 * i + 3])
		}
		mut st := [8]u32{}
		qc_sha256_state8(voidptr(&pre), voidptr(&st))
		for i in 0 .. 8 {
			pre[8 + i] = st[i]
		}
		qc_sha256_core(voidptr(&pre), 0x80000000, 0, 256, out)
	}
}

// The hot hash: nonce (W[0..8)) || w8 || w9 || zeros || w15, dispatched to
// SHA-NI when available. `scratch` is a private 16-word buffer of the calling
// thread; words 0..8 and 10..15 are preset once by ks_compute / lwe_fill.
@[inline]
fn (s &Session) qc_hash(scratch &u32, w8 u32, w9 u32, w15 u32, out &u32) {
	$if amd64 && (gcc || clang || mingw) {
		if s.use_shani {
			unsafe {
				scratch[8] = w8
				scratch[9] = w9
				scratch[15] = w15
				C.qc_sha256_block_ni(voidptr(&s.iv), voidptr(scratch), voidptr(out))
			}
			return
		}
	}
	unsafe {
		qc_sha256_core(ptr32(voidptr(&s.pre)), w8, w9, w15, out)
	}
}

// Deterministic "quantum measurement" of a digest. The floating point
// expression is kept exactly as in the reference implementation.
@[inline]
fn qc_prob_byte(h &u32) u8 {
	unsafe {
		// hash[0], hash[1], hash[2] and hash[3] are the four bytes of the first digest word
		h0 := h[0]
		alpha := f64((h0 >> 24) & 0xFF) / 255.0
		beta := f64((h0 >> 16) & 0xFF) / 255.0
		basis := (h0 >> 8) & 0x03
		norm := math.sqrt(alpha * alpha + beta * beta)
		if norm < 0.0001 {
			return u8(h0 & 0xFF)
		}
		prob := match basis {
			0 { (alpha / norm) * (alpha / norm) }
			1 { 0.5 + 0.25 * (alpha * beta) / (norm * norm) }
			2 { 0.5 - 0.25 * (alpha * beta) / (norm * norm) }
			else { alpha / norm }
		}
		return u8(prob * 255.0)
	}
}

// ============================================
// SESSION (per-file runtime)
// ============================================

fn new_session(c &QCipher, nonce []u8, num_blocks u64, decrypting bool, use_threads bool) !&Session {
	if nonce.len != 32 {
		return error('The nonce must be 32 bytes')
	}
	mut s := &Session{
		cipher:     c
		nonce:      nonce.clone()
		key_len:    if c.key.superposition_key.len > 0 { c.key.superposition_key.len } else { 1 }
		bases_len:  if c.key.measurement_bases.len > 0 { c.key.measurement_bases.len } else { 1 }
		dim:        c.key.lattice_dim
		has_lwe:    c.key.lattice_dim > 0
		use_shani:  qc_cpu_has_sha_ni()
		num_blocks: num_blocks
		decrypting: decrypting
		iv:         [8]u32[0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C,
			0x1F83D9AB, 0x5BE0CD19]
		sem_work:   unsafe { nil }
		sem_done0:  unsafe { nil }
		sem_done1:  unsafe { nil }
		tag:        unsafe { nil }
		sem_hash:   unsafe { nil }
		sem_hash0:  unsafe { nil }
		sem_hash1:  unsafe { nil }
	}
	s.rk = []u8{len: rounds * block_size}
	s.shifts = []u8{len: rounds}
	unsafe {
		for r in 0 .. rounds {
			for i in 0 .. block_size {
				s.rk[r * block_size + i] = c.round_keys[r][i]
			}
			s.shifts[r] = u8(int(c.round_keys[r][0]) % block_size)
		}
		for i in 0 .. 8 {
			s.pre[i] = u32(nonce[4 * i]) << 24 | u32(nonce[4 * i + 1]) << 16 |
				u32(nonce[4 * i + 2]) << 8 | u32(nonce[4 * i + 3])
		}
		qc_sha256_state8(voidptr(&s.pre), &s.pre[8])
	}
	// The quantum keystream of block b depends only on (b % p_len): the index
	// bytes wrap every 1024 blocks and the BB84 base index wraps every bases_len
	// (or key_len) positions. If the stream really repeats inside this file and
	// the period is small enough, every entry is computed once and reused.
	bl := u64(s.bases_len)
	kl := u64(s.key_len)
	p := if kl % bl == 0 { qc_lcm(1024, bl) } else { qc_lcm(qc_lcm(1024, kl), bl) }
	s.p_len = p
	if p > 0 && p <= max_cache_entries && num_blocks > p {
		s.n_entries = int(p)
		s.ks = []u8{len: s.n_entries * ks_bytes}
		s.ks_ready = []u64{len: s.n_entries}
	} else {
		s.n_entries = 0
		s.ks = []u8{len: 2 * chunk_blocks * ks_bytes}
	}
	s.lwe_tab = []u8{len: 256 * lwe_bytes}
	s.nchunks = int((num_blocks + chunk_blocks - 1) / chunk_blocks)
	s.dbg = os.getenv('QCRYPT_DEBUG') != ''
	s.inbuf0 = []u8{len: chunk_bytes}
	s.inbuf1 = []u8{len: chunk_bytes}
	s.outbuf0 = []u8{len: chunk_bytes}
	s.outbuf1 = []u8{len: chunk_bytes}
	if use_threads {
		n := qc_worker_threads(num_blocks)
		if n > 0 {
			s.start_workers(n)
		}
	}
	if s.dbg {
		cache_desc := if s.n_entries > 0 {
			'${s.n_entries} entries (period ${s.p_len} blocks)'
		} else {
			'off (period ${s.p_len} blocks)'
		}
		eprintln('qcrypt: sha-ni=${s.use_shani} workers=${s.nworkers} keystream_cache=${cache_desc}' +
			' blocks=${num_blocks} chunks=${s.nchunks} ${if s.decrypting {
				'decrypting'
			} else {
				'encrypting'
			}}')
	}
	return s
}

fn (mut s Session) start_workers(n int) {
	s.nworkers = n
	s.sem_work = sync.new_semaphore_init(0)
	s.sem_done0 = sync.new_semaphore_init(0)
	s.sem_done1 = sync.new_semaphore_init(0)
	// Each worker hashes through a private 16-word scratch. The buffers are
	// placed on separate cache lines (64-byte aligned inside a padded region):
	// two adjacent scratch buffers on one line would ping-pong the line between
	// the cores on every hash.
	s.wscratch = []u8{len: s.nworkers * 256 + 64}
	for w in 0 .. s.nworkers {
		sc := ptr32(voidptr(((int(s.wscratch.data) + w * 256 + 128) & ~63)))
		s.threads << spawn ks_worker(mut s, sc)
	}
}

fn (mut s Session) stop_workers() {
	if s.nworkers == 0 {
		return
	}
	stdatomic.store_u64(&s.stop, 1)
	for _ in 0 .. s.nworkers {
		s.sem_work.post()
	}
	for t in s.threads {
		t.wait()
	}
	s.threads = []
	s.nworkers = 0
}

fn (mut s Session) free_buffers() {
	unsafe {
		s.ks.free()
		s.ks_ready.free()
		s.shifts.free()
		s.lwe_tab.free()
		s.inbuf0.free()
		s.inbuf1.free()
		s.outbuf0.free()
		s.outbuf1.free()
		s.wscratch.free()
		s.rk.free()
	}
}

// Quantum keystream of block `b` (rounds * block_size bytes) into `dst`.
@[direct_array_access]
fn (s &Session) ks_compute(dst &u8, b u64, scratch &u32) {
	$if amd64 && (gcc || clang || mingw) {
		if s.use_shani {
			// whole block loop in C with SHA-NI: no per-hash call overhead
			C.qc_keystream_block_ni(voidptr(&s.iv), voidptr(&s.pre),
				s.cipher.key.measurement_bases.data, s.bases_len,
				int(b % u64(s.key_len)) % s.bases_len, int((b % 1024) * block_size), dst)
			return
		}
	}
	unsafe {
		// SHA-NI message form (ignored by the scalar path)
		for i in 0 .. 8 {
			scratch[i] = s.pre[i]
		}
		scratch[9] = 0x80000000
		for i in 10 .. 15 {
			scratch[i] = 0
		}
		scratch[15] = u32(36 * 8)
		mut bp := int(b % u64(s.key_len)) % s.bases_len // = (key_pos + i) % bases_len
		mut idx := int(b) * block_size
		mut h := [8]u32{}
		mut out := ptr32(voidptr(&h))
		for i in 0 .. block_size {
			hi := u32(s.cipher.key.measurement_bases[bp]) << 24 |
				u32(idx & 0xFF) << 16 | u32((idx >> 8) & 0xFF) << 8
			for r in 0 .. rounds {
				s.qc_hash(scratch, hi | u32(r), 0x80000000, u32(36 * 8), out)
				dst[r * block_size + i] = qc_prob_byte(out)
			}
			bp++
			if bp >= s.bases_len {
				bp = 0
			}
			idx++
		}
	}
}

// LWE masks of slot (block_index & 0xFF): 4 rounds * 64 bytes.
@[direct_array_access]
fn (mut s Session) lwe_fill(slot int, scratch &u32) {
	unsafe {
		mut h := [8]u32{}
		mut out := ptr32(voidptr(&h))
		mut tmp := [lwe_bytes]u8{}
		for i in 0 .. 8 {
			scratch[i] = s.pre[i]
		}
		scratch[9] = 0
		for i in 10 .. 15 {
			scratch[i] = 0
		}
		scratch[15] = u32(35 * 8)
		for r4 in 0 .. 4 {
			r := r4 * 4
			for i in 0 .. block_size {
				w8 := u32(i) << 24 | u32(r) << 16 | u32(slot) << 8 | 0x80
				s.qc_hash(scratch, w8, 0, u32(35 * 8), out)
				// hash[0] and hash[1] are the two top bytes of the first digest word
				row := int((h[0] >> 24) & 0xFF) % s.dim
				col := int((h[0] >> 16) & 0xFF) % s.dim
				tmp[r4 * block_size + i] = s.cipher.key.lattice_basis[row * s.dim + col]
			}
		}
		for i in 0 .. lwe_bytes {
			s.lwe_tab[slot * lwe_bytes + i] = tmp[i]
		}
		s.lwe_ready[slot] = true
	}
}

// LWE masks for block `b` (lwe_bytes bytes). Concurrent fillers of the same
// slot write identical bytes, so a slot is complete once `lwe_ready` is seen set.
@[inline]
fn (mut s Session) lwe_slot(b u64, scratch &u32) &u8 {
	if !s.has_lwe {
		return ptr8(voidptr(&s.zero))
	}
	slot := int(b & 0xFF)
	if !s.lwe_ready[slot] {
		s.lwe_fill(slot, scratch)
	}
	return at8(s.lwe_tab, slot * lwe_bytes)
}

// Keystream of block `b` for the worker threads: ring slots are computed for
// every block, cache entries only once.
@[inline]
fn (mut s Session) worker_keystream(b u64, scratch &u32) &u8 {
	if s.n_entries > 0 {
		e := int(b % s.p_len)
		if stdatomic.load_u64(&s.ks_ready[e]) == 0 {
			s.ks_compute(at8(s.ks, e * ks_bytes), b, scratch)
			stdatomic.store_u64(&s.ks_ready[e], 1)
		}
		return at8(s.ks, e * ks_bytes)
	}
	k := int(b) / chunk_blocks
	off := int(b) % chunk_blocks
	dst := at8(s.ks, ((k & 1) * chunk_blocks + off) * ks_bytes)
	s.ks_compute(dst, b, scratch)
	return dst
}

// Keystream of block `b` for the main thread (computes it itself when there
// are no workers; after wait_done() the workers have already produced it).
@[inline]
fn (mut s Session) ensure_keystream(b u64, scratch &u32) &u8 {
	if s.n_entries > 0 {
		// normally the workers of the pipeline have produced the entry before the
		// main thread gets here; chunks that skip the pipeline (encryption with a
		// warm cache) find it ready, otherwise it is computed here (two threads
		// computing the same entry write identical bytes)
		e := int(b % s.p_len)
		if stdatomic.load_u64(&s.ks_ready[e]) == 0 {
			s.ks_compute(at8(s.ks, e * ks_bytes), b, scratch)
			stdatomic.store_u64(&s.ks_ready[e], 1)
		}
		return at8(s.ks, e * ks_bytes)
	}
	k := int(b) / chunk_blocks
	off := int(b) % chunk_blocks
	dst := at8(s.ks, ((k & 1) * chunk_blocks + off) * ks_bytes)
	if s.nworkers == 0 {
		s.ks_compute(dst, b, scratch)
	}
	return dst
}

@[inline]
fn (s &Session) key_pos(b u64) int {
	return int(b % u64(s.key_len))
}

// ============================================
// BLOCK TRANSFORMS (16 fused rounds, no allocations)
// ============================================
//
// Reference round (encryption): key XOR, S-box, quantum XOR, LWE XOR (every 4th
// round) and a cyclic shift. The shift of round r is folded into the indexing of
// round r+1, so one round is a single pass over the block:
//   dst[i] = sbox[src[(i - prev_shift) & 63] ^ rk[r][i] ^ sk[key_pos + i]]
//           ^ quantum[r][i] ^ lwe[r][i]
// with the final shift of round 15 applied while writing the output.

@[direct_array_access]
fn (s &Session) encrypt_block_fast(src &u8, ks &u8, lwe &u8, key_pos int, out &u8) {
	mut skw := [block_size]u8{}
	unsafe {
		sk := ptr8(s.cipher.key.superposition_key.data)
		if key_pos + block_size <= s.key_len {
			// no wrap: the block uses 64 consecutive key bytes
			C.memcpy(voidptr(&skw), voidptr(at8(s.cipher.key.superposition_key, key_pos)),
				block_size)
		} else {
			mut kp := key_pos
			for i in 0 .. block_size {
				skw[i] = sk[kp]
				kp++
				if kp >= s.key_len {
					kp = 0
				}
			}
		}
		$if amd64 && (gcc || clang || mingw) {
			// SSE2 (baseline x86-64): vectorised XOR steps, same result
			mut scratch := [320]u8{}
			C.qc_encrypt_block_x64(src, ks, lwe, int(s.has_lwe), ptr8(s.rk.data),
				ptr8(voidptr(&skw)), ptr8(s.cipher.sbox.data), ptr8(s.shifts.data), out,
				ptr8(voidptr(&scratch)))
			return
		}
		mut a := [block_size]u8{}
		mut b := [block_size]u8{}
		pa := ptr8(voidptr(&a))
		pb := ptr8(voidptr(&b))
		sb := ptr8(s.cipher.sbox.data)
		mut rd := ptr8(voidptr(src))
		mut ps := 0
		for r in 0 .. rounds {
			kr := at8(s.rk, r * block_size)
			ksr := ks + r * block_size
			lr := if s.has_lwe && r % 4 == 0 {
				lwe + (r / 4) * block_size
			} else {
				ptr8(voidptr(&s.zero))
			}
			if r == rounds - 1 {
				sh := int(s.shifts[r])
				for i in 0 .. block_size {
					mut x := rd[(i - ps) & 63] ^ kr[i] ^ skw[i]
					x = sb[x]
					out[(i + sh) & 63] = x ^ ksr[i] ^ lr[i]
				}
			} else {
				wr := if r & 1 == 0 { pa } else { pb }
				for i in 0 .. block_size {
					mut x := rd[(i - ps) & 63] ^ kr[i] ^ skw[i]
					x = sb[x]
					wr[i] = x ^ ksr[i] ^ lr[i]
				}
			}
			rd = if r & 1 == 0 { pa } else { pb }
			ps = int(s.shifts[r])
		}
	}
}

// Decryption round (reverse order): inverse shift, quantum XOR, LWE XOR,
// inverse S-box, key XOR - again fused into one pass:
//   dst[i] = inv_sbox[src[(i + shift) & 63] ^ quantum[r][i] ^ lwe[r][i]]
//            ^ rk[r][i] ^ sk[key_pos + i]
@[direct_array_access]
fn (s &Session) decrypt_block_fast(src &u8, ks &u8, lwe &u8, key_pos int, out &u8) {
	mut skw := [block_size]u8{}
	unsafe {
		sk := ptr8(s.cipher.key.superposition_key.data)
		if key_pos + block_size <= s.key_len {
			C.memcpy(voidptr(&skw), voidptr(at8(s.cipher.key.superposition_key, key_pos)),
				block_size)
		} else {
			mut kp := key_pos
			for i in 0 .. block_size {
				skw[i] = sk[kp]
				kp++
				if kp >= s.key_len {
					kp = 0
				}
			}
		}
		$if amd64 && (gcc || clang || mingw) {
			mut scratch := [320]u8{}
			C.qc_decrypt_block_x64(src, ks, lwe, int(s.has_lwe), ptr8(s.rk.data),
				ptr8(voidptr(&skw)), ptr8(s.cipher.inverse_sbox.data), ptr8(s.shifts.data),
				out, ptr8(voidptr(&scratch)))
			return
		}
		mut a := [block_size]u8{}
		mut b := [block_size]u8{}
		pa := ptr8(voidptr(&a))
		pb := ptr8(voidptr(&b))
		isb := ptr8(s.cipher.inverse_sbox.data)
		mut rd := ptr8(voidptr(src))
		for r := rounds - 1; r >= 0; r-- {
			kr := at8(s.rk, r * block_size)
			ksr := ks + r * block_size
			lr := if s.has_lwe && r % 4 == 0 {
				lwe + (r / 4) * block_size
			} else {
				ptr8(voidptr(&s.zero))
			}
			sh := int(s.shifts[r])
			if r == 0 {
				for i in 0 .. block_size {
					mut x := rd[(i + sh) & 63] ^ ksr[i] ^ lr[i]
					x = isb[x]
					out[i] = x ^ kr[i] ^ skw[i]
				}
			} else {
				wr := if r & 1 == 0 { pa } else { pb }
				for i in 0 .. block_size {
					mut x := rd[(i + sh) & 63] ^ ksr[i] ^ lr[i]
					x = isb[x]
					wr[i] = x ^ kr[i] ^ skw[i]
				}
			}
			rd = if r & 1 == 0 { pa } else { pb }
		}
	}
}

// ============================================
// STREAMING SHA-512 (authentication tag)
// ============================================

// The same digest as crypto.sha512 of the standard library, streamed without
// copying; on x86-64 with GCC/Clang/MinGW the compression comes from qc_accel.h
// (qc_sha512_blocks, about 1.5-2 times the throughput of the generic code).
@[heap]
struct QcTag {
mut:
	dig  sha512.Digest // standard library implementation (portable builds)
	h    []u64         // C implementation: chaining value
	buf  []u8          // C implementation: incomplete block
	nx   int           // bytes in buf
	nlen u64           // total length in bytes
}

fn tag_new() &QcTag {
	mut t := &QcTag{ dig: sha512.new() }
	$if amd64 && (gcc || clang || mingw) {
		t.h = [u64(0x6A09E667F3BCC908), u64(0xBB67AE8584CAA73B), u64(0x3C6EF372FE94F82B),
			u64(0xA54FF53A5F1D36F1), u64(0x510E527FADE682D1), u64(0x9B05688C2B3E6C1F),
			u64(0x1F83D9ABFB41BD6B), u64(0x5BE0CD19137E2179)]
		t.buf = []u8{len: 128}
	}
	return t
}

@[direct_array_access; inline]
fn (mut t QcTag) write(data []u8) {
	$if amd64 && (gcc || clang || mingw) {
		unsafe {
			t.nlen += u64(data.len)
			mut p := ptr8(data.data)
			mut rest := data.len
			if t.nx > 0 {
				take := if 128 - t.nx < rest { 128 - t.nx } else { rest }
				C.memcpy(voidptr(at8(t.buf, t.nx)), p, take)
				t.nx += take
				p += take
				rest -= take
				if t.nx == 128 {
					C.qc_sha512_blocks(t.h.data, ptr8(t.buf.data), 128)
					t.nx = 0
				}
			}
			nb := rest & ~127
			if nb > 0 {
				C.qc_sha512_blocks(t.h.data, p, u64(nb))
				p += nb
				rest -= nb
			}
			if rest > 0 {
				C.memcpy(t.buf.data, p, rest)
				t.nx = rest
			}
		}
	} $else {
		unsafe { t.dig.write(data) or { panic(err) } }
	}
}

@[direct_array_access]
fn (mut t QcTag) sum() []u8 {
	$if amd64 && (gcc || clang || mingw) {
		// standard padding: 0x80, zeros up to 112 (mod 128), 128-bit big-endian
		// length in bits (the upper 64 bits are zero for any file that fits a u64)
		mut tmp := [128]u8{}
		unsafe {
			bits := t.nlen << 3 // length of the message itself, before the padding
			tmp[0] = 0x80
			rem := int(t.nlen % 128)
			n := if rem < 112 { 112 - rem } else { 240 - rem }
			t.write((&tmp[0]).vbytes(n))
			for i in 0 .. 8 { // the high 64 bits of the 128-bit length are zero
				tmp[i] = 0
				tmp[8 + i] = u8(bits >> (56 - 8 * i))
			}
			t.write((&tmp[0]).vbytes(16))
			mut out := []u8{len: 64}
			for i in 0 .. 8 {
				for j in 0 .. 8 {
					out[i * 8 + j] = u8(t.h[i] >> (56 - 8 * j))
				}
			}
			return out
		}
	} $else {
		return unsafe { t.dig.sum([]) }
	}
}

// ============================================
// WORKER PIPELINE
// ============================================
//
// The keystream (and, when decrypting, the block transform itself) does not
// depend on the data, only on the block index. Worker threads compute it one
// chunk ahead of the main thread, which then only has to apply the serial CBC
// chaining and write. Items are claimed in order through an atomic counter;
// T tokens per chunk wake the workers and one done-semaphore per chunk
// signals the main thread. Two chunks are in flight (double buffers).

fn ks_worker(mut s Session, scratch &u32) {
	for {
		s.sem_work.wait()
		for {
			// claim without ever losing an index
			mut i := u64(0)
			for {
				cur := stdatomic.load_u64(&s.next_item)
				if cur >= stdatomic.load_u64(&s.posted_end) {
					break
				}
				if stdatomic.compare_and_swap_u64(&s.next_item, cur, cur + 1) {
					i = cur
					break
				}
			}
			if i == 0 && stdatomic.load_u64(&s.next_item) >= stdatomic.load_u64(&s.posted_end) {
				break
			}
			s.process_item(int(i), scratch)
		}
		if stdatomic.load_u64(&s.stop) != 0 {
			break
		}
	}
}

fn (mut s Session) process_item(i int, scratch &u32) {
	k := i / chunk_blocks
	off := i % chunk_blocks
	b := u64(k * chunk_blocks + off)
	if b < s.num_blocks {
		ks := s.worker_keystream(b, scratch)
		lwe := s.lwe_slot(b, scratch)
		if s.decrypting {
			inbuf := if k & 1 == 0 { s.inbuf0 } else { s.inbuf1 }
			outbuf := if k & 1 == 0 { s.outbuf0 } else { s.outbuf1 }
			s.decrypt_block_fast(at8(inbuf, off * block_size), ks, lwe, s.key_pos(b),
				at8(outbuf, off * block_size))
		}
	}
	if k & 1 == 0 {
		if stdatomic.fetch_add_u64(&s.done0, 1) + 1 == chunk_blocks {
			s.sem_done0.post()
		}
	} else {
		if stdatomic.fetch_add_u64(&s.done1, 1) + 1 == chunk_blocks {
			s.sem_done1.post()
		}
	}
}

fn (mut s Session) post_work(j int) {
	if j >= 2 {
		if j & 1 == 0 {
			stdatomic.store_u64(&s.done0, 0)
		} else {
			stdatomic.store_u64(&s.done1, 0)
		}
	}
	stdatomic.store_u64(&s.posted_end, u64((j + 1) * chunk_blocks))
	for _ in 0 .. s.nworkers {
		s.sem_work.post()
	}
}

fn (mut s Session) wait_done(k int) {
	if k & 1 == 0 {
		s.sem_done0.wait()
	} else {
		s.sem_done1.wait()
	}
}

// Whether chunk k still benefits from the keystream workers: with a keystream
// cache every chunk fills the entries it uses itself (chunk k produces entries
// [k*1024, (k+1)*1024)), so once the cache is full the workers have nothing
// left to do for encryption. Decryption always uses them (block transforms).
@[inline]
fn (s &Session) chunk_needs_workers(k int) bool {
	return s.n_entries == 0 || u64(k * chunk_blocks) < u64(s.n_entries)
}

// Computes every entry of the quantum keystream cache with the worker threads
// while the main thread is busy elsewhere (decrypt_file verifies the tag first).
// The cache does not depend on the data, only on the block index.
fn (mut s Session) precompute_keystream() {
	s.decrypting = false // items only produce keystream, no block transform
	npre := (s.n_entries + chunk_blocks - 1) / chunk_blocks
	// same pacing as the data pass: a chunk's done-counter is only reused after
	// that chunk has been waited for (post_work(j) resets the counter of j-2)
	for j in 0 .. npre {
		if j >= 2 {
			s.wait_done(j - 2)
		}
		s.post_work(j)
	}
	if npre >= 2 {
		s.wait_done(npre - 2)
	}
	s.wait_done(npre - 1)
	// the item counters restart for the data pass (no worker can claim an item
	// while posted_end is 0, so this order is race free)
	stdatomic.store_u64(&s.posted_end, 0)
	stdatomic.store_u64(&s.next_item, 0)
	stdatomic.store_u64(&s.done0, 0)
	stdatomic.store_u64(&s.done1, 0)
	s.decrypting = true
}

// ============================================
// TAG HASHING THREAD (encryption)
// ============================================
//
// The CBC chain of encryption is serial, so once the keystream is cached the
// main thread is the bottleneck: the SHA-512 of the finished ciphertext chunks
// runs in its own thread. The main thread hands over every finished chunk (its
// valid length in `hash_n`) and, before it fills an output buffer again (chunk k
// reuses the buffer of chunk k-2), waits for the hash of that earlier chunk.

fn hash_worker(mut s Session) {
	mut k := 0
	for {
		s.sem_hash.wait()
		if stdatomic.load_u64(&s.hash_stop) != 0 {
			break
		}
		// main only writes the slot of the buffer it has just finished, which is
		// not the one being hashed, so the lengths never race
		n := if k & 1 == 0 { s.hash_n0 } else { s.hash_n1 }
		buf := if k & 1 == 0 { s.outbuf0 } else { s.outbuf1 }
		s.tag.write(unsafe { buf[0..n] })
		if k & 1 == 0 {
			s.sem_hash0.post()
		} else {
			s.sem_hash1.post()
		}
		k++
	}
}

fn (mut s Session) start_hasher(tag &QcTag) {
	s.tag = tag
	s.sem_hash = sync.new_semaphore_init(0)
	s.sem_hash0 = sync.new_semaphore_init(0)
	s.sem_hash1 = sync.new_semaphore_init(0)
	s.hasher = spawn hash_worker(mut s)
	s.hashing = true
}

@[inline]
fn (mut s Session) post_hash(k int, nb int) {
	if k & 1 == 0 {
		s.hash_n0 = nb * block_size
	} else {
		s.hash_n1 = nb * block_size
	}
	s.sem_hash.post()
}

fn (mut s Session) wait_hashed(k int) {
	if k & 1 == 0 {
		s.sem_hash0.wait()
	} else {
		s.sem_hash1.wait()
	}
}

fn (mut s Session) stop_hasher() {
	stdatomic.store_u64(&s.hash_stop, 1)
	s.sem_hash.post()
	s.hasher.wait()
	s.hashing = false
}

// ============================================
// STREAMING FILE I/O HELPERS
// ============================================

// Reads up to `len` bytes into buf[0..len], zero filling the unread tail of the
// whole buffer (so a partial last block is zero padded exactly as before).
fn read_chunk(mut fin os.File, mut buf []u8, want int) !int {
	n_want := if want > buf.len { buf.len } else { want }
	mut got := 0
	for got < n_want {
		mut rest := unsafe { buf[got..n_want] } // alias, not a copy
		// os.File.read reports end of file as an Eof error
		n := fin.read(mut rest) or {
			if err is os.Eof { 0 } else { return error('Couldnt read the file') }
		}
		if n <= 0 {
			break
		}
		got += n
	}
	if got < buf.len {
		unsafe { C.memset(voidptr(at8(buf, got)), 0, buf.len - got) }
	}
	return got
}

fn read_exact(mut fin os.File, mut buf []u8, len int) !int {
	n := read_chunk(mut fin, mut buf, len) or { return error('Couldnt read the file') }
	if n != len {
		return error('The file is corrupted or not encrypted.')
	}
	return n
}

fn write_all(mut fout os.File, buf []u8) !int {
	mut written := 0
	for written < buf.len {
		n := fout.write(buf[written..]) or { return error('Failed to write a file') }
		if n <= 0 {
			return error('Failed to write a file')
		}
		written += n
	}
	return written
}

fn progress(label string, done int, total int) {
	pct := f64(done) / f64(total) * 100.0
	print('\r   ├─ ${label}: ${pct:.1f}%')
}

// ============================================
// KEY MATERIAL
// ============================================

fn num_entanglement_pairs_for(key_length u64) int {
	return int(math.min(f64(key_length / 128), 1024.0))
}

fn lattice_dim_for(key_length u64) int {
	return int(math.min(f64(lattice_dimension), f64(key_length / 8)))
}

fn bases_len_for(key_length u64) int {
	return int(math.max(1.0, f64(key_length / 8)))
}

// Superposition key: SHA-512 chain from the master seed (64 bytes per step).
// Also returns the final chain hash, from which the measurement bases are derived.
fn derive_superposition_key(master_seed []u8, key_length u64) ([]u8, []u8) {
	mut sk := []u8{len: int(key_length)}
	mut current := master_seed.clone()
	mut pos := 0
	blocks_needed := int((key_length + block_size - 1) / block_size)
	for _ in 0 .. blocks_needed {
		hash := sha512.sum512(current)
		mut n := sk.len - pos
		if n > block_size {
			n = block_size
		}
		unsafe {
			C.memcpy(voidptr(at8(sk, pos)), hash.data, n)
			current = hash
		}
		pos += n
	}
	return sk, current
}

// BB84 measurement bases: follow the (formerly entanglement pair) SHA-256
// chain to its end and expand the final SHA-512 over the bases array.
fn derive_measurement_bases(current []u8, num_pairs int, bases_len int) []u8 {
	mut cur := unsafe { current } // alias on purpose
	if num_pairs > 0 {
		mut h := sha256.sum(cur)
		for _ in 1 .. num_pairs {
			h = sha256.sum(h[0..32])
		}
		unsafe { cur = h[0..32] }
	}
	bases_seed := sha512.sum512(cur)
	mut bases := []u8{len: bases_len}
	for i in 0 .. bases_len {
		bases[i] = bases_seed[i % 64]
	}
	return bases
}

// Lattice basis: a serial SHA-256 chain. Element k is the low byte of
// (value % 65536 + 1) with value = little-endian u32 of the first 4 hash bytes,
// i.e. simply (hash[0] + 1) & 0xFF. The first hash is taken over the 64-byte
// master seed, every next one over the previous hash.
@[direct_array_access]
fn generate_lattice_basis(seed []u8, dimension int) []u8 {
	if dimension <= 0 {
		return []u8{}
	}
	n := dimension * dimension
	mut basis := []u8{len: n}
	mut cur := sha256.sum(seed)
	mut out := [8]u32{}
	mut outp := ptr32(voidptr(&out))
	mut curp := ptr8(cur.data)
	use_shani := qc_cpu_has_sha_ni()
	for k in 0 .. n {
		basis[k] = u8((int(cur[0]) + 1) & 0xFF)
		if k + 1 < n {
			qc_sha256_seed(curp, outp, use_shani)
			unsafe {
				for i in 0 .. 8 {
					cur[4 * i] = u8(out[i] >> 24)
					cur[4 * i + 1] = u8(out[i] >> 16)
					cur[4 * i + 2] = u8(out[i] >> 8)
					cur[4 * i + 3] = u8(out[i])
				}
			}
		}
	}
	return basis
}

// S-box: Fisher-Yates shuffle driven by the same kind of SHA-256 chain
// (first hash over the 64-byte master seed, swap index j = hash[0] % (i + 1)).
@[direct_array_access]
fn generate_sbox(seed []u8) []u8 {
	mut sbox := []u8{len: 256}
	for i in 0 .. 256 {
		sbox[i] = u8(i)
	}
	mut cur := sha256.sum(seed)
	mut out := [8]u32{}
	mut outp := ptr32(voidptr(&out))
	use_shani := qc_cpu_has_sha_ni()
	for i := 255; i > 0; i-- {
		j := safe_mod(int(cur[0]), i + 1)
		tmp := sbox[i]
		sbox[i] = sbox[j]
		sbox[j] = tmp
		if i > 1 {
			qc_sha256_seed(ptr8(cur.data), outp, use_shani)
			unsafe {
				for w in 0 .. 8 {
					cur[4 * w] = u8(out[w] >> 24)
					cur[4 * w + 1] = u8(out[w] >> 16)
					cur[4 * w + 2] = u8(out[w] >> 8)
					cur[4 * w + 3] = u8(out[w])
				}
			}
		}
	}
	return sbox
}

fn generate_inverse_sbox(sbox []u8) []u8 {
	mut inv := []u8{len: 256}
	for i in 0 .. 256 {
		inv[sbox[i]] = u8(i)
	}
	return inv
}

// ============================================
// KEY GENERATION
// ============================================

fn generate_quantum_key(key_length u64) !QuantumKey {
	if key_length < min_key_length || key_length > max_key_length {
		return error('The key length must be between ${min_key_length} and ${max_key_length}')
	}
	println('Generating a quantum key with a length of ${key_length} bytes...')
	master_seed := rand.bytes(64) or { return error('Error generating random data') }
	println('   ├─ The master grain is generated')

	// Superposition key
	superposition_key, chain_end := derive_superposition_key(master_seed, key_length)
	println('\r   ├─ The superposition key has been created        ')

	// Measurement bases (follow the pair chain; the pairs themselves are not used by the cipher)
	num_pairs := num_entanglement_pairs_for(key_length)
	bases_len := bases_len_for(key_length)
	measurement_bases := derive_measurement_bases(chain_end, num_pairs, bases_len)

	// Lattice
	actual_lattice_dim := lattice_dim_for(key_length)
	lattice_basis := generate_lattice_basis(master_seed, actual_lattice_dim)
	println('   ├─ ${num_pairs} entanglement pairs created')
	println('   ├─ The grid ${actual_lattice_dim}x${actual_lattice_dim} is constructed')
	println('   ├─ BB84 measurement bases are generated')

	// Checksum
	mut checksum_data := master_seed.clone()
	checksum_len := int(math.min(1024.0, f64(superposition_key.len)))
	checksum_data << superposition_key[0..checksum_len]
	checksum := sha512.sum512(checksum_data)

	println('   └─ The key has been successfully generated')

	return QuantumKey{
		master_seed:            master_seed
		superposition_key:      superposition_key
		num_entanglement_pairs: num_pairs
		lattice_basis:          lattice_basis
		lattice_dim:            actual_lattice_dim
		measurement_bases:      measurement_bases
		key_length:             key_length
		created_at:             time.now().unix()
		checksum:               checksum[0..64].clone()
	}
}

// ============================================
// INITIALIZING THE ENCODER
// ============================================

fn new_qcipher(key QuantumKey) QCipher {
	sbox := generate_sbox(key.master_seed)
	inverse_sbox := generate_inverse_sbox(sbox)

	mut round_keys := [][]u8{len: rounds}
	mut rk_seed := key.master_seed.clone()

	for r in 0 .. rounds {
		hash := sha512.sum512(rk_seed)
		round_keys[r] = hash[0..64].clone()
		rk_seed = hash[0..64].clone()
	}

	return QCipher{
		key:          key
		sbox:         sbox
		inverse_sbox: inverse_sbox
		round_keys:   round_keys
	}
}

// ============================================
// FILE ENCRYPTION / DECRYPTION (streaming, constant memory)
// ============================================

fn encrypt_file(input_path string, output_path string, key QuantumKey) ! {
	println('\nFile encryption: ${input_path}')
	mut fin := os.open(input_path) or { return error('Couldnt read the file: ${input_path}') }
	defer { fin.close() }
	size := os.file_size(input_path)
	if size == 0 {
		return error('The file is empty')
	}
	println('   ├─ File size: ${size} bytes')

	cipher := new_qcipher(key)
	nonce := rand.bytes(32) or { return error('Nonce generation error') }
	salt := rand.bytes(32) or { return error('Salt generation error') }
	iv := rand.bytes(32) or { return error('IV generation error') }

	num_blocks := (size + block_size - 1) / block_size
	mut s := new_session(&cipher, nonce, num_blocks, false, true) or {
		return error('Couldnt initialise the cipher')
	}
	defer { s.stop_workers() }

	// header
	key_hash := sha512.sum512(key.master_seed)
	mut header := []u8{len: header_size}
	unsafe {
		C.memcpy(header.data, magic_header.data, 6)
		header[6] = version
		C.memcpy(voidptr(at8(header, 7)), key_hash.data, 32)
		C.memcpy(voidptr(at8(header, 39)), nonce.data, 32)
		C.memcpy(voidptr(at8(header, 71)), salt.data, 32)
		C.memcpy(voidptr(at8(header, 103)), iv.data, 32)
		for i in 0 .. 8 {
			header[135 + i] = u8((size >> (i * 8)) & 0xFF)
		}
	}

	mut fout := os.create(output_path) or { return error('Failed to write a file: ${output_path}') }
	defer { fout.close() }
	write_all(mut fout, header) or { return error('Failed to write a file: ${output_path}') }

	mut auth := tag_new()
	defer {
		if s.hashing {
			s.stop_hasher()
		}
	}
	mut scratch := []u32{len: 16}
	mut sp := ptr32(scratch.data)
	// CBC: the first block is XORed with the (cycled) IV, the next ones with the previous ciphertext
	mut prev := [block_size]u8{}
	mut src := [block_size]u8{}
	unsafe {
		for i in 0 .. block_size {
			prev[i] = iv[i % 32]
		}
	}
	s.inlen0 = read_chunk(mut fin, mut s.inbuf0, chunk_bytes) or {
		return error('Couldnt read the file: ${input_path}')
	}
	if s.nworkers > 0 {
		if s.chunk_needs_workers(0) {
			s.post_work(0)
		}
		s.start_hasher(auth)
	}
	for k in 0 .. s.nchunks {
		if s.hashing && k >= 2 {
			// output buffer (k & 1) was handed to the hashing thread as chunk k-2:
			// wait until it has been hashed before filling it again
			s.wait_hashed(k - 2)
		}
		if k + 1 < s.nchunks {
			// read ahead into the other input buffer
			mut other := if k & 1 == 0 { s.inbuf1 } else { s.inbuf0 }
			n := read_chunk(mut fin, mut other, chunk_bytes) or {
				return error('Couldnt read the file: ${input_path}')
			}
			if k & 1 == 0 {
				s.inlen1 = n
			} else {
				s.inlen0 = n
			}
		}
		// keystream workers only while they still produce something (cache mode)
		piped := s.chunk_needs_workers(k)
		if s.nworkers > 0 {
			if k + 1 < s.nchunks && s.chunk_needs_workers(k + 1) {
				s.post_work(k + 1)
			}
			if piped {
				s.wait_done(k)
			}
		}
		n := if k & 1 == 0 { s.inlen0 } else { s.inlen1 }
		plain := if k & 1 == 0 { s.inbuf0 } else { s.inbuf1 }
		ct := if k & 1 == 0 { s.outbuf0 } else { s.outbuf1 }
		nb := (n + block_size - 1) / block_size
		for j in 0 .. nb {
			b := u64(k * chunk_blocks + j)
			mut bl := n - j * block_size // bytes of plaintext in this block
			if bl > block_size {
				bl = block_size
			}
			// plaintext (+ PKCS7 padding of the last block) ^ previous ciphertext block
			if bl == block_size {
				// full block: CBC input = plaintext ^ previous ciphertext block
				unsafe {
					C.memcpy(voidptr(&src), at8(plain, j * block_size), block_size)
					xor_block(ptr8(voidptr(&src)), ptr8(voidptr(&prev)))
				}
			} else {
				// last block of the file: PKCS7 padding then CBC
				unsafe {
					for i in 0 .. block_size {
						mut p := u8(0)
						if i < bl {
							p = plain[j * block_size + i]
						} else {
							p = u8(block_size - bl)
						}
						src[i] = p ^ prev[i]
					}
				}
			}
			ks := s.ensure_keystream(b, sp)
			lwe := s.lwe_slot(b, sp)
			s.encrypt_block_fast(ptr8(voidptr(&src)), ks, lwe, s.key_pos(b),
				at8(ct, j * block_size))
			unsafe {
				C.memcpy(voidptr(&prev), at8(ct, j * block_size), block_size)
			}
		}
		write_all(mut fout, ct[0..nb * block_size]) or {
			return error('Failed to write a file: ${output_path}')
		}
		if s.hashing {
			// hashed by the hashing thread while the next chunk is encrypted
			s.post_hash(k, nb)
		} else {
			auth.write(ct[0..nb * block_size])
		}
		if k + 1 < s.nchunks {
			progress('Encryption', k + 1, s.nchunks)
		}
	}
	if s.hashing {
		if s.nchunks >= 2 {
			s.wait_hashed(s.nchunks - 2)
		}
		s.wait_hashed(s.nchunks - 1)
		s.stop_hasher()
	}
	auth.write(key.checksum)
	tag := auth.sum()
	write_all(mut fout, tag) or { return error('Failed to write a file: ${output_path}') }
	out_size := u64(header_size) + num_blocks * block_size + tag_size
	s.stop_workers()
	s.free_buffers()
	println('\r   ├─ Encryption is complete            ' +
		'\n   ├─ Encrypted file size: ${out_size} bytes\n' +
		'   └─ Saved in: ${output_path}')
}

fn decrypt_file(input_path string, output_path string, key QuantumKey) ! {
	println('\nDecrypting the file: ${input_path}')
	mut fin := os.open(input_path) or { return error('Couldnt read the file: ${input_path}') }
	defer { fin.close() }
	size := os.file_size(input_path)
	println('   ├─ File size: ${size} bytes')
	if size < min_file_size {
		return error('The file is corrupted or not encrypted.')
	}
	mut header := []u8{len: header_size}
	read_exact(mut fin, mut header, header_size) or {
		return error('The file is corrupted or not encrypted.')
	}
	if header[0..6] != magic_header {
		return error('Incorrect file format')
	}
	if header[6] != version {
		return error('Unsupported version: ${header[6]}')
	}
	stored_key_hash := header[7..39].clone()
	nonce := header[39..71].clone()
	iv := header[103..135].clone()
	original_size := load_le_u64(at8(header, 135), 8)
	if original_size > size * 2 {
		return error('Incorrect data size in the header')
	}
	auth_tag := fin.read_bytes_at(tag_size, size - tag_size)
	if auth_tag.len != tag_size {
		return error('The file is corrupted or not encrypted.')
	}
	ct_len := size - header_size - tag_size

	// Key verification
	key_hash := sha512.sum512(key.master_seed)
	if key_hash[0..32] != stored_key_hash {
		return error('Invalid encryption key!')
	}
	println('   ├─ The key has been verified')

	num_blocks := (ct_len + block_size - 1) / block_size
	cipher := new_qcipher(key)
	mut s := new_session(&cipher, nonce, num_blocks, true, true) or {
		return error('Couldnt initialise the cipher')
	}
	defer { s.stop_workers() }

	// Integrity: the whole ciphertext (streamed) + key checksum is hashed before any output
	mut d := tag_new()
	fin.seek(header_size, .start) or { return error('Couldnt read the file') }
	if s.nworkers > 0 && s.n_entries > 0 {
		// while the main thread verifies the tag, the workers fill the keystream cache
		s.precompute_keystream()
	}
	mut buf := []u8{len: chunk_bytes}
	mut pos := u64(0)
	for pos < ct_len {
		mut n := int(chunk_bytes)
		if ct_len - pos < u64(n) {
			n = int(ct_len - pos)
		}
		read_exact(mut fin, mut buf, n) or { return error('Couldnt read the file') }
		d.write(buf[0..n])
		pos += u64(n)
	}
	unsafe { buf.free() }
	d.write(key.checksum)
	expected := d.sum()
	if expected != auth_tag {
		return error('The file is corrupted or modified!')
	}
	println('   ├─ Integrity confirmed')

	out_total := if num_blocks * block_size < original_size {
		num_blocks * block_size
	} else {
		original_size
	}
	mut fout := os.create(output_path) or { return error('Failed to write a file: ${output_path}') }
	defer { fout.close() }

	fin.seek(header_size, .start) or { return error('Couldnt read the file') }
	mut scratch := []u32{len: 16}
	mut sp := ptr32(scratch.data)
	mut prev := [block_size]u8{}
	mut src := [block_size]u8{}
	unsafe {
		for i in 0 .. block_size {
			prev[i] = iv[i % 32]
		}
	}
	mut written := u64(0)
	s.inlen0 = read_chunk(mut fin, mut s.inbuf0, chunk_bytes) or {
		return error('Couldnt read the file: ${input_path}')
	}
	if s.nworkers > 0 {
		s.post_work(0)
	}
	for k in 0 .. s.nchunks {
		if k + 1 < s.nchunks {
			mut other := if k & 1 == 0 { s.inbuf1 } else { s.inbuf0 }
			n := read_chunk(mut fin, mut other, chunk_bytes) or {
				return error('Couldnt read the file: ${input_path}')
			}
			if k & 1 == 0 {
				s.inlen1 = n
			} else {
				s.inlen0 = n
			}
		}
		if s.nworkers > 0 {
			if k + 1 < s.nchunks {
				s.post_work(k + 1)
			}
			s.wait_done(k)
		}
		n := if k & 1 == 0 { s.inlen0 } else { s.inlen1 }
		ct := if k & 1 == 0 { s.inbuf0 } else { s.inbuf1 }
		plain := if k & 1 == 0 { s.outbuf0 } else { s.outbuf1 }
		nb := (n + block_size - 1) / block_size
		for j in 0 .. nb {
			b := u64(k * chunk_blocks + j)
			if s.nworkers == 0 {
				ks := s.ensure_keystream(b, sp)
				lwe := s.lwe_slot(b, sp)
				s.decrypt_block_fast(at8(ct, j * block_size), ks, lwe, s.key_pos(b),
					at8(plain, j * block_size))
			}
			// CBC: XOR with the previous ciphertext block
			unsafe {
				C.memcpy(voidptr(&src), at8(ct, j * block_size), block_size)
				xor_block(at8(plain, j * block_size), ptr8(voidptr(&prev)))
				C.memcpy(voidptr(&prev), voidptr(&src), block_size)
			}
		}
		mut avail := u64(nb * block_size)
		if written + avail > out_total {
			avail = out_total - written
		}
		write_all(mut fout, plain[0..int(avail)]) or {
			return error('Failed to write a file: ${output_path}')
		}
		written += avail
		if k + 1 < s.nchunks {
			progress('Decryption', k + 1, s.nchunks)
		}
	}
	s.stop_workers()
	s.free_buffers()
	println('\r   ├─ Decryption is complete          ' +
		'\n   ├─ Restored size: ${written} bytes\n' +
		'   └─ Saved in: ${output_path}')
}

// Single block API (kept for compatibility): requires a full 64 byte block.
fn (c &QCipher) encrypt_block(block []u8, block_index u64, nonce []u8) []u8 {
	if block.len != block_size {
		panic('quantum_cipher: the block must be ${block_size} bytes, got ${block.len}')
	}
	mut s := new_session(c, nonce, block_index + 1, false, false) or { panic(err.msg) }
	mut scratch := []u32{len: 16}
	mut sp := ptr32(scratch.data)
	ks := s.ensure_keystream(block_index, sp)
	lwe := s.lwe_slot(block_index, sp)
	out := []u8{len: block_size}
	s.encrypt_block_fast(at8(block, 0), ks, lwe, s.key_pos(block_index), at8(out, 0))
	s.free_buffers()
	return out
}

fn (c &QCipher) decrypt_block(block []u8, block_index u64, nonce []u8) []u8 {
	if block.len != block_size {
		panic('quantum_cipher: the block must be ${block_size} bytes, got ${block.len}')
	}
	mut s := new_session(c, nonce, block_index + 1, true, false) or { panic(err.msg) }
	mut scratch := []u32{len: 16}
	mut sp := ptr32(scratch.data)
	ks := s.ensure_keystream(block_index, sp)
	lwe := s.lwe_slot(block_index, sp)
	out := []u8{len: block_size}
	s.decrypt_block_fast(at8(block, 0), ks, lwe, s.key_pos(block_index), at8(out, 0))
	s.free_buffers()
	return out
}

// ============================================
// SAVING/LOADING THE KEY
// ============================================

fn save_key(key QuantumKey, path string) ! {
	println('\nSaving the key in: ${path}')

	mut data := []u8{cap: 153 + key.measurement_bases.len}

	data << [u8(0x51), 0x4B, 0x45, 0x59] // "QKEY"
	data << version

	for i in 0 .. 8 {
		data << u8((key.key_length >> (i * 8)) & 0xFF)
	}

	for i in 0 .. 8 {
		data << u8((u64(key.created_at) >> (i * 8)) & 0xFF)
	}

	data << key.master_seed
	data << key.checksum

	bases_len := u32(key.measurement_bases.len)
	for i in 0 .. 4 {
		data << u8((bases_len >> (i * 8)) & 0xFF)
	}
	data << key.measurement_bases

	os.write_file_array(path, data) or {
		return error('Couldnt save the key')
	}

	println('   └─ The key is saved (${data.len} byte)')
}

// Restores the parts of the key that are not stored in the file (the
// superposition key and the lattice) from the master seed.
fn finalize_key(mut key QuantumKey) ! {
	if key.key_length == 0 || key.key_length > max_key_length {
		return error('The key file is corrupted')
	}
	if key.measurement_bases.len == 0 {
		return error('The key file is corrupted')
	}
	key.superposition_key, _ = derive_superposition_key(key.master_seed, key.key_length)
	actual_lattice_dim := lattice_dim_for(key.key_length)
	key.lattice_basis = generate_lattice_basis(key.master_seed, actual_lattice_dim)
	key.lattice_dim = actual_lattice_dim
	key.num_entanglement_pairs = num_entanglement_pairs_for(key.key_length)
}

fn load_key(path string) !QuantumKey {
	println('\nLoading a key from: ${path}')

	data := os.read_bytes(path) or {
		return error('Couldnt read the key file')
	}

	if data.len < 141 { // Minimum size
		return error('The key file is corrupted')
	}

	if data[0..4] != [u8(0x51), 0x4B, 0x45, 0x59] {
		return error('Incorrect key file format')
	}

	mut pos := 5

	key_length := load_le_u64(at8(data, pos), 8)
	pos += 8

	created_at := load_le_u64(at8(data, pos), 8)
	pos += 8

	master_seed := data[pos..pos + 64].clone()
	pos += 64

	checksum := data[pos..pos + 64].clone()
	pos += 64

	bases_len := u32(load_le_u64(at8(data, pos), 4))
	pos += 4

	if u64(pos) + u64(bases_len) > u64(data.len) {
		return error('The key file is corrupted')
	}

	measurement_bases := data[pos..pos + int(bases_len)].clone()

	mut key := QuantumKey{
		master_seed:       master_seed
		superposition_key: []u8{}
		lattice_basis:     []u8{}
		measurement_bases: measurement_bases
		key_length:        key_length
		created_at:        i64(created_at)
		checksum:          checksum
	}
	println('   ├─ Key length: ${key_length} bytes\n' +
		'   ├─ Restoring components...')
	finalize_key(mut key) or { return error('The key file is corrupted') }

	println('   └─ The key has been loaded')

	return key
}

// ============================================
// MAIN
// ============================================

fn main() {
	args := os.args

	println('╔════════════════════════════════════════════════════╗\n' +
		'║     QUANTUM CIPHER v1.0 - The Quantum Encoder      ║\n' +
		'║  Post-quantum cryptography based on LWE and BB84   ║\n' +
		'╚════════════════════════════════════════════════════╝')

	if args.len < 2 {
		print_usage()
		return
	}

	match args[1] {
		'genkey' {
			if args.len < 4 {
				println('Usage: qcrypt genkey <length> <file.qkey>')
				return
			}

			key := generate_quantum_key(args[2].u64()) or {
				println('Error: ${err}')
				exit(1)
			}

			save_key(key, args[3]) or {
				println('Error: ${err}')
				exit(1)
			}
		}
		'encrypt' {
			if args.len < 5 {
				println('Usage: qcrypt encrypt <input> <output> <key>')
				return
			}

			key := load_key(args[4]) or {
				println('Error: ${err}')
				exit(1)
			}

			encrypt_file(args[2], args[3], key) or {
				println('Error: ${err}')
				exit(1)
			}
		}
		'decrypt' {
			if args.len < 5 {
				println('Usage: qcrypt decrypt <input> <output> <key>')
				return
			}

			key := load_key(args[4]) or {
				println('Error: ${err}')
				exit(1)
			}

			decrypt_file(args[2], args[3], key) or {
				println('Error: ${err}')
				exit(1)
			}
		}
		'info' {
			if args.len < 3 {
				println('Usage: qcrypt info <file.qkey>')
				return
			}

			key := load_key(args[2]) or {
				println('Error: ${err}')
				exit(1)
			}

			println('\nInformation about the key:\n' +
				'   ├─ Length: ${key.key_length} bytes\n' +
				'   ├─ Entanglement Pairs: ${key.num_entanglement_pairs}\n' +
				'   ├─ The dimension of the lattice: ${key.lattice_dim}\n' +
				'   ├─ Measurement bases: ${key.measurement_bases.len}\n' +
				'   ├─ Created: ${time.unix(key.created_at)}\n' +
				'   └─ Checksum: ${hex.encode(key.checksum[0..16])}...')
		}
		else {
			print_usage()
		}
	}
}

fn print_usage() {
	println('\nUsing:\n' +
		'  qcrypt genkey <length> <file.qkey>      Generating a new key\n' +
		'  qcrypt encrypt <input> <output> <key>   File encryption\n' +
		'  qcrypt decrypt <input> <output> <key>   Decrypting the file\n' +
		'  qcrypt info <file.qkey>                 Information about the key\n' +
		'\nExamples:\n' +
		'  qcrypt genkey 4096 secret.qkey\n' +
		'  qcrypt encrypt photo.png photo.qcrypt secret.qkey\n' +
		'  qcrypt decrypt photo.qcrypt photo_dec.png secret.qkey')
}
