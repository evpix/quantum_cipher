/*
 * qc_accel.h - accelerated building blocks of quantum_cipher.v:
 *   - single-block SHA-256 and the quantum keystream loop using the Intel SHA
 *     extensions (x86-64 with GCC/Clang/MinGW, enabled at run time by cpuid),
 *   - the 16 cipher rounds of a 64-byte block with SSE2 (baseline x86-64),
 *   - SHA-512 for the authentication tag (portable C, unrolled).
 *
 * Used by quantum_cipher.v (module main) when compiled for x86-64 with
 * GCC/Clang/MinGW (`$if amd64 && (gcc || clang || mingw)`). Every function has
 * a pure-V twin in quantum_cipher.v that is used on other platforms, and the
 * two must stay bit-for-bit identical (see quantum_cipher_test.v).
 *
 * The SHA extensions functions carry a per-function `target("sha,ssse3,sse4.1")`
 * attribute, so the rest of the generated program stays baseline x86-64 and no
 * global -msha flag is needed; the instructions are only ever executed after
 * qc_has_sha_ni() == 1.
 *
 * The round/schedule sequence of the SHA-NI code follows the public-domain
 * reference implementation by Jeffrey Walton (sha256-x86.c, based on code from
 * Intel and Sean Gulley), adapted to: take the 16 message words in host byte
 * order (the SHA-NI rounds expect native u32 lanes, so the byte-swap shuffle of
 * the reference is not needed), to compress exactly one block, and to keep the
 * chained state in the rnds2 lane layout between hashes of the same nonce.
 *
 * SHA-512 constants: the 80 fractional parts of the cube roots of the first 80
 * primes (FIPS 180-4), verified against integer cube roots.
 */
#ifndef QC_ACCEL_H
#define QC_ACCEL_H

#include <stdint.h>
#include <string.h>
#include <math.h>
#include <immintrin.h>
#include <cpuid.h>

#define QC_TARGET __attribute__((target("sha,ssse3,sse4.1")))

/* 1 if the CPU supports SHA extensions (leaf 7, EBX bit 29). */
static inline int qc_has_sha_ni(void) {
	unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
	if (__get_cpuid_max(0, NULL) < 7) {
		return 0;
	}
	if (!__get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx)) {
		return 0;
	}
	return (ebx >> 29) & 1;
}

/*
 * One full 64-round compression. The chaining value is given in the rnds2 lane
 * layout: ABEF = [f e b a], CDGH = [h g d c] (lane 0 first); the same layout
 * comes out. Message words arrive in native order, four per vector.
 */
#define QC_SHA256_NI_COMPRESS(IV_ABEF, IV_CDGH, W0, W1, W2, W3, OUT0, OUT1) \
	do { \
		__m128i STATE0 = (IV_ABEF); \
		__m128i STATE1 = (IV_CDGH); \
		__m128i MSG, TMP; \
		__m128i M0 = (W0), M1 = (W1), M2 = (W2), M3 = (W3); \
		/* Rounds 0-3 */ \
		MSG = _mm_add_epi32(M0, _mm_set_epi64x(0xE9B5DBA5B5C0FBCFULL, 0x71374491428A2F98ULL)); \
		STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG); \
		MSG = _mm_shuffle_epi32(MSG, 0x0E); \
		STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG); \
		/* Rounds 4-7 */ \
		MSG = _mm_add_epi32(M1, _mm_set_epi64x(0xAB1C5ED5923F82A4ULL, 0x59F111F13956C25BULL)); \
		STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG); \
		MSG = _mm_shuffle_epi32(MSG, 0x0E); \
		STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG); \
		M0 = _mm_sha256msg1_epu32(M0, M1); \
		/* Rounds 8-11 */ \
		MSG = _mm_add_epi32(M2, _mm_set_epi64x(0x550C7DC3243185BEULL, 0x12835B01D807AA98ULL)); \
		STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG); \
		MSG = _mm_shuffle_epi32(MSG, 0x0E); \
		STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG); \
		M1 = _mm_sha256msg1_epu32(M1, M2); \
		/* Rounds 12-15 */ \
		MSG = _mm_add_epi32(M3, _mm_set_epi64x(0xC19BF1749BDC06A7ULL, 0x80DEB1FE72BE5D74ULL)); \
		STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG); \
		TMP = _mm_alignr_epi8(M3, M2, 4); \
		M0 = _mm_add_epi32(M0, TMP); \
		M0 = _mm_sha256msg2_epu32(M0, M3); \
		MSG = _mm_shuffle_epi32(MSG, 0x0E); \
		STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG); \
		M2 = _mm_sha256msg1_epu32(M2, M3); \
		/* Rounds 16-19 */ \
		MSG = _mm_add_epi32(M0, _mm_set_epi64x(0x240CA1CC0FC19DC6ULL, 0xEFBE4786E49B69C1ULL)); \
		STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG); \
		TMP = _mm_alignr_epi8(M0, M3, 4); \
		M1 = _mm_add_epi32(M1, TMP); \
		M1 = _mm_sha256msg2_epu32(M1, M0); \
		MSG = _mm_shuffle_epi32(MSG, 0x0E); \
		STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG); \
		M3 = _mm_sha256msg1_epu32(M3, M0); \
		/* Rounds 20-23 */ \
		MSG = _mm_add_epi32(M1, _mm_set_epi64x(0x76F988DA5CB0A9DCULL, 0x4A7484AA2DE92C6FULL)); \
		STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG); \
		TMP = _mm_alignr_epi8(M1, M0, 4); \
		M2 = _mm_add_epi32(M2, TMP); \
		M2 = _mm_sha256msg2_epu32(M2, M1); \
		MSG = _mm_shuffle_epi32(MSG, 0x0E); \
		STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG); \
		M0 = _mm_sha256msg1_epu32(M0, M1); \
		/* Rounds 24-27 */ \
		MSG = _mm_add_epi32(M2, _mm_set_epi64x(0xBF597FC7B00327C8ULL, 0xA831C66D983E5152ULL)); \
		STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG); \
		TMP = _mm_alignr_epi8(M2, M1, 4); \
		M3 = _mm_add_epi32(M3, TMP); \
		M3 = _mm_sha256msg2_epu32(M3, M2); \
		MSG = _mm_shuffle_epi32(MSG, 0x0E); \
		STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG); \
		M1 = _mm_sha256msg1_epu32(M1, M2); \
		/* Rounds 28-31 */ \
		MSG = _mm_add_epi32(M3, _mm_set_epi64x(0x1429296706CA6351ULL, 0xD5A79147C6E00BF3ULL)); \
		STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG); \
		TMP = _mm_alignr_epi8(M3, M2, 4); \
		M0 = _mm_add_epi32(M0, TMP); \
		M0 = _mm_sha256msg2_epu32(M0, M3); \
		MSG = _mm_shuffle_epi32(MSG, 0x0E); \
		STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG); \
		M2 = _mm_sha256msg1_epu32(M2, M3); \
		/* Rounds 32-35 */ \
		MSG = _mm_add_epi32(M0, _mm_set_epi64x(0x53380D134D2C6DFCULL, 0x2E1B213827B70A85ULL)); \
		STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG); \
		TMP = _mm_alignr_epi8(M0, M3, 4); \
		M1 = _mm_add_epi32(M1, TMP); \
		M1 = _mm_sha256msg2_epu32(M1, M0); \
		MSG = _mm_shuffle_epi32(MSG, 0x0E); \
		STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG); \
		M3 = _mm_sha256msg1_epu32(M3, M0); \
		/* Rounds 36-39 */ \
		MSG = _mm_add_epi32(M1, _mm_set_epi64x(0x92722C8581C2C92EULL, 0x766A0ABB650A7354ULL)); \
		STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG); \
		TMP = _mm_alignr_epi8(M1, M0, 4); \
		M2 = _mm_add_epi32(M2, TMP); \
		M2 = _mm_sha256msg2_epu32(M2, M1); \
		MSG = _mm_shuffle_epi32(MSG, 0x0E); \
		STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG); \
		M0 = _mm_sha256msg1_epu32(M0, M1); \
		/* Rounds 40-43 */ \
		MSG = _mm_add_epi32(M2, _mm_set_epi64x(0xC76C51A3C24B8B70ULL, 0xA81A664BA2BFE8A1ULL)); \
		STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG); \
		TMP = _mm_alignr_epi8(M2, M1, 4); \
		M3 = _mm_add_epi32(M3, TMP); \
		M3 = _mm_sha256msg2_epu32(M3, M2); \
		MSG = _mm_shuffle_epi32(MSG, 0x0E); \
		STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG); \
		M1 = _mm_sha256msg1_epu32(M1, M2); \
		/* Rounds 44-47 */ \
		MSG = _mm_add_epi32(M3, _mm_set_epi64x(0x106AA070F40E3585ULL, 0xD6990624D192E819ULL)); \
		STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG); \
		TMP = _mm_alignr_epi8(M3, M2, 4); \
		M0 = _mm_add_epi32(M0, TMP); \
		M0 = _mm_sha256msg2_epu32(M0, M3); \
		MSG = _mm_shuffle_epi32(MSG, 0x0E); \
		STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG); \
		M2 = _mm_sha256msg1_epu32(M2, M3); \
		/* Rounds 48-51 */ \
		MSG = _mm_add_epi32(M0, _mm_set_epi64x(0x34B0BCB52748774CULL, 0x1E376C0819A4C116ULL)); \
		STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG); \
		TMP = _mm_alignr_epi8(M0, M3, 4); \
		M1 = _mm_add_epi32(M1, TMP); \
		M1 = _mm_sha256msg2_epu32(M1, M0); \
		MSG = _mm_shuffle_epi32(MSG, 0x0E); \
		STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG); \
		M3 = _mm_sha256msg1_epu32(M3, M0); \
		/* Rounds 52-55 */ \
		MSG = _mm_add_epi32(M1, _mm_set_epi64x(0x682E6FF35B9CCA4FULL, 0x4ED8AA4A391C0CB3ULL)); \
		STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG); \
		TMP = _mm_alignr_epi8(M1, M0, 4); \
		M2 = _mm_add_epi32(M2, TMP); \
		M2 = _mm_sha256msg2_epu32(M2, M1); \
		MSG = _mm_shuffle_epi32(MSG, 0x0E); \
		STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG); \
		/* Rounds 56-59 */ \
		MSG = _mm_add_epi32(M2, _mm_set_epi64x(0x8CC7020884C87814ULL, 0x78A5636F748F82EEULL)); \
		STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG); \
		TMP = _mm_alignr_epi8(M2, M1, 4); \
		M3 = _mm_add_epi32(M3, TMP); \
		M3 = _mm_sha256msg2_epu32(M3, M2); \
		MSG = _mm_shuffle_epi32(MSG, 0x0E); \
		STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG); \
		/* Rounds 60-63 */ \
		MSG = _mm_add_epi32(M3, _mm_set_epi64x(0xC67178F2BEF9A3F7ULL, 0xA4506CEB90BEFFFAULL)); \
		STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG); \
		MSG = _mm_shuffle_epi32(MSG, 0x0E); \
		STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG); \
		/* Combine state */ \
		STATE0 = _mm_add_epi32(STATE0, (IV_ABEF)); \
		STATE1 = _mm_add_epi32(STATE1, (IV_CDGH)); \
		(OUT0) = STATE0; \
		(OUT1) = STATE1; \
	} while (0)

/* iv[8] (a..h) -> rnds2 lanes: ABEF = [f e b a], CDGH = [h g d c]. */
#define QC_SHA256_NI_LOAD_IV(IV, ABEF, CDGH) \
	do { \
		__m128i t0 = _mm_loadu_si128((const __m128i*) &(IV)[0]); \
		__m128i t1 = _mm_shuffle_epi32(_mm_loadu_si128((const __m128i*) &(IV)[4]), 0x1B); \
		t0 = _mm_shuffle_epi32(t0, 0xB1); \
		(ABEF) = _mm_alignr_epi8(t0, t1, 8); \
		(CDGH) = _mm_blend_epi16(t1, t0, 0xF0); \
	} while (0)

/*
 * Compress one 512-bit block given as 16 native u32 words `w16` (w16[i] = W[i])
 * starting from the chaining value `h_init[8]`; writes the 8 resulting words
 * to `out[8]` (out[i] = H[i]).
 */
QC_TARGET
static inline void qc_sha256_block_ni(const uint32_t h_init[8], const uint32_t w16[16],
										uint32_t out[8]) {
	__m128i iv_abef, iv_cdgh, state0, state1, tmp;
	QC_SHA256_NI_LOAD_IV(h_init, iv_abef, iv_cdgh);
	QC_SHA256_NI_COMPRESS(iv_abef, iv_cdgh, _mm_loadu_si128((const __m128i*) &w16[0]),
		_mm_loadu_si128((const __m128i*) &w16[4]), _mm_loadu_si128((const __m128i*) &w16[8]),
		_mm_loadu_si128((const __m128i*) &w16[12]), state0, state1);
	/* ABEF = [h5 h4 h1 h0], CDGH = [h7 h6 h3 h2] -> back to memory order */
	tmp = _mm_shuffle_epi32(state0, 0x1B);          /* [h0 h1 h4 h5] */
	state1 = _mm_shuffle_epi32(state1, 0xB1);       /* [h6 h7 h2 h3] */
	state0 = _mm_blend_epi16(tmp, state1, 0xF0);    /* [h0 h1 h2 h3] */
	state1 = _mm_alignr_epi8(state1, tmp, 8);        /* [h4 h5 h6 h7] */
	_mm_storeu_si128((__m128i*) &out[0], state0);
	_mm_storeu_si128((__m128i*) &out[4], state1);
}

/*
 * The quantum keystream of one cipher block: rounds * 64 bytes, written as
 * dst[r * 64 + i], where byte i of round r is the "measurement" of
 *   SHA-256(nonce[32] || bases[(key_pos + i) % bases_len] || lo8(idx) || hi8(idx) || r)
 * with idx = idx_base + i (only its low 16 bits are used) and
 *   alpha = hash[0] / 255, beta = hash[1] / 255, basis = hash[2] & 3,
 *   norm  = sqrt(alpha^2 + beta^2),  hash[3] if norm < 1e-4, otherwise
 *   255 * [ (alpha/norm)^2 | 0.5 + 0.25*alpha*beta/norm^2 |
 *           0.5 - 0.25*alpha*beta/norm^2 | alpha/norm ][basis], truncated.
 * The floating point operations are exactly those of the reference code, so the
 * result is bit-for-bit identical to the scalar V implementation.
 * nw[8]      : the nonce as 8 big-endian u32 words (W[0..8))
 * bases      : BB84 measurement bases, bases_len >= 1 entries
 * key_pos    : (block_index % key_length) % bases_len
 * idx_base   : int(block_index) * 64, only its low 16 bits matter
 */
QC_TARGET
static inline void qc_keystream_block_ni(const uint32_t iv[8], const uint32_t nw[8],
											const uint8_t* bases, int bases_len, int key_pos,
											int idx_base, uint8_t* dst) {
	__m128i iv_abef, iv_cdgh, state0, state1;
	QC_SHA256_NI_LOAD_IV(iv, iv_abef, iv_cdgh);
	/* W[0..8) are the same for every hash of the file, W[12..16) is the padding */
	const __m128i MSG0 = _mm_loadu_si128((const __m128i*) &nw[0]);
	const __m128i MSG1 = _mm_loadu_si128((const __m128i*) &nw[4]);
	const __m128i MSG3 = _mm_set_epi32(288, 0, 0, 0); /* len 36 bytes, zeros */
	int bp = key_pos;
	int idx = idx_base;
	for (int i = 0; i < 64; i++) {
		uint32_t hi = ((uint32_t) bases[bp]) << 24 | ((uint32_t) (idx & 0xFF)) << 16 |
			((uint32_t) ((idx >> 8) & 0xFF)) << 8;
		uint8_t* col = dst + i;
		for (int r = 0; r < 16; r++) {
			/* W[8..12) = {base, lo8(idx), hi8(idx), round} then the padding byte */
			__m128i MSG2 = _mm_set_epi32(0, 0, 0x80000000u, (int) (hi | (uint32_t) r));
			QC_SHA256_NI_COMPRESS(iv_abef, iv_cdgh, MSG0, MSG1, MSG2, MSG3, state0, state1);
			/* ABEF = [h5 h4 h1 h0]: the first digest word (hash[0..4)) is lane 3 */
			uint32_t h0 = (uint32_t) _mm_extract_epi32(state0, 3);
			double alpha = (double) ((h0 >> 24) & 0xFF) / 255.0;
			double beta = (double) ((h0 >> 16) & 0xFF) / 255.0;
			uint32_t basis = (h0 >> 8) & 3;
			double norm = sqrt(alpha * alpha + beta * beta);
			uint8_t out;
			if (norm < 0.0001) {
				out = (uint8_t) (h0 & 0xFF);
			} else {
				double q = alpha / norm;              /* alpha / norm, computed once */
				double t = 0.25 * (alpha * beta) / (norm * norm);
				double cand[4] = { q * q, 0.5 + t, 0.5 - t, q };
				out = (uint8_t) (cand[basis] * 255.0);
			}
			col[r * 64] = out;
		}
		bp++;
		if (bp >= bases_len) {
			bp = 0;
		}
		idx++;
	}
}

/* ==================================================================
 * SHA-512 (FIPS 180-4), used for the authentication tag. Plain portable C
 * with the 80 rounds unrolled: about 4.5 cycles per byte on x86-64, i.e. 1.5-2
 * times the throughput of a generic implementation. The buffering of a stream
 * is done by the caller (see QcTag in quantum_cipher.v); this only compresses
 * whole 128-byte blocks starting from the chaining value h[8], which is
 * updated in place (h = compress(h, block)).
 * ================================================================== */
#define QC_SHA512_ROR(x, n) (((x) >> (n)) | ((x) << (64 - (n))))
#define QC_SHA512_S0(x) (QC_SHA512_ROR(x, 28) ^ QC_SHA512_ROR(x, 34) ^ QC_SHA512_ROR(x, 39))
#define QC_SHA512_S1(x) (QC_SHA512_ROR(x, 14) ^ QC_SHA512_ROR(x, 18) ^ QC_SHA512_ROR(x, 41))
#define QC_SHA512_s0(x) (QC_SHA512_ROR(x, 1) ^ QC_SHA512_ROR(x, 8) ^ ((x) >> 7))
#define QC_SHA512_s1(x) (QC_SHA512_ROR(x, 19) ^ QC_SHA512_ROR(x, 61) ^ ((x) >> 6))

static const uint64_t qc_sha512_k[80] = {
	0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
	0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
	0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
	0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
	0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
	0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
	0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
	0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
	0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
	0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
	0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
	0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
	0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
	0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
	0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
	0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
	0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
	0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
	0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
	0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL,
};

#define QC_SHA512_R16(i) do { \
	QC_SHA512_RND(a, b, c, d, e, f, g, hh, qc_sha512_k[i + 0], w[i + 0]); \
	QC_SHA512_RND(a, b, c, d, e, f, g, hh, qc_sha512_k[i + 1], w[i + 1]); \
	QC_SHA512_RND(a, b, c, d, e, f, g, hh, qc_sha512_k[i + 2], w[i + 2]); \
	QC_SHA512_RND(a, b, c, d, e, f, g, hh, qc_sha512_k[i + 3], w[i + 3]); \
	QC_SHA512_RND(a, b, c, d, e, f, g, hh, qc_sha512_k[i + 4], w[i + 4]); \
	QC_SHA512_RND(a, b, c, d, e, f, g, hh, qc_sha512_k[i + 5], w[i + 5]); \
	QC_SHA512_RND(a, b, c, d, e, f, g, hh, qc_sha512_k[i + 6], w[i + 6]); \
	QC_SHA512_RND(a, b, c, d, e, f, g, hh, qc_sha512_k[i + 7], w[i + 7]); \
	QC_SHA512_RND(a, b, c, d, e, f, g, hh, qc_sha512_k[i + 8], w[i + 8]); \
	QC_SHA512_RND(a, b, c, d, e, f, g, hh, qc_sha512_k[i + 9], w[i + 9]); \
	QC_SHA512_RND(a, b, c, d, e, f, g, hh, qc_sha512_k[i + 10], w[i + 10]); \
	QC_SHA512_RND(a, b, c, d, e, f, g, hh, qc_sha512_k[i + 11], w[i + 11]); \
	QC_SHA512_RND(a, b, c, d, e, f, g, hh, qc_sha512_k[i + 12], w[i + 12]); \
	QC_SHA512_RND(a, b, c, d, e, f, g, hh, qc_sha512_k[i + 13], w[i + 13]); \
	QC_SHA512_RND(a, b, c, d, e, f, g, hh, qc_sha512_k[i + 14], w[i + 14]); \
	QC_SHA512_RND(a, b, c, d, e, f, g, hh, qc_sha512_k[i + 15], w[i + 15]); \
} while (0)

#define QC_SHA512_RND(a, b, c, d, e, f, g, h, k, w) do { \
	uint64_t t1_ = (h) + QC_SHA512_S1(e) + (((e) & (f)) ^ (~(e) & (g))) + (uint64_t)(k) + (w); \
	uint64_t t2_ = QC_SHA512_S0(a) + (((a) & (b)) ^ ((a) & (c)) ^ ((b) & (c))); \
	(h) = (g); (g) = (f); (f) = (e); (e) = (d) + t1_; (d) = (c); (c) = (b); (b) = (a); (a) = t1_ + t2_; \
} while (0)

static inline uint64_t qc_ld_be64(const uint8_t* p) {
	uint64_t v;
	memcpy(&v, p, 8);
	return __builtin_bswap64(v);
}

/*
 * Compresses n bytes (a multiple of 128) starting at p into h[8].
 */
static inline void qc_sha512_blocks(uint64_t h[8], const uint8_t* p, size_t n) {
	uint64_t w[80];
	while (n >= 128) {
		for (int i = 0; i < 16; i++) {
			w[i] = qc_ld_be64(p + 8 * i);
		}
		for (int i = 16; i < 80; i++) {
			w[i] = QC_SHA512_s1(w[i - 2]) + w[i - 7] + QC_SHA512_s0(w[i - 15]) + w[i - 16];
		}
		uint64_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
		QC_SHA512_R16(0);
		QC_SHA512_R16(16);
		QC_SHA512_R16(32);
		QC_SHA512_R16(48);
		QC_SHA512_R16(64);
		h[0] += a;
		h[1] += b;
		h[2] += c;
		h[3] += d;
		h[4] += e;
		h[5] += f;
		h[6] += g;
		h[7] += hh;
		p += 128;
		n -= 128;
	}
}

/* ==================================================================
 * Fused block rounds, SSE2 (baseline on x86-64, no run-time detection
 * needed). They compute exactly what the pure-V rounds of quantum_cipher.v
 * compute - the XOR steps 16 bytes at a time and the S-box as 16
 * independent scalar lookups per group, which is where the time goes.
 * Encryption round r:
 *   dst[i] = sbox[src[(i - ps) & 63] ^ rk[r][i] ^ skw[i]] ^ ks[r][i]
 *            ^ (lwe[r][i] on every 4th round),  ps = shift of round r-1,
 * followed by the cyclic shift of round 15 into `out`. Decryption round r
 * (reverse order):
 *   dst[i] = inv_sbox[src[(i + shift_r) & 63] ^ ks[r][i] ^ lwe[r][i]]
 *            ^ rk[r][i] ^ skw[i].
 * ks = 16*64 quantum keystream bytes, lwe = 4*64 LWE masks (ignored when
 * has_lwe == 0), rk = 16*64 round keys, skw = 64 bytes of superposition key
 * at the block position, shifts = 16 diffusion shifts, scratch = 320 bytes.
 * The cyclic shifts cost nothing: every intermediate block is kept twice in
 * a 128-byte buffer, so a rotated view of it is always a plain 64-byte read.
 * ================================================================== */
static inline __m128i qc_ld128(const uint8_t* p) {
	return _mm_loadu_si128((const __m128i*) p);
}

static inline void qc_st128(uint8_t* p, __m128i v) {
	_mm_storeu_si128((__m128i*) p, v);
}

/* dst[i] ^= a[i] over 64 bytes */
static inline void qc_xor1_64(uint8_t* dst, const uint8_t* a) {
	for (int c = 0; c < 64; c += 16) {
		qc_st128(dst + c, _mm_xor_si128(qc_ld128(dst + c), qc_ld128(a + c)));
	}
}

/* t[i] = box[t[i]] over 64 bytes; 16 independent lookups in flight */
static inline void qc_sbox_64(uint8_t* t, const uint8_t* box) {
	for (int i = 0; i < 64; i += 16) {
		uint8_t v0 = box[t[i]], v1 = box[t[i + 1]], v2 = box[t[i + 2]], v3 = box[t[i + 3]];
		uint8_t v4 = box[t[i + 4]], v5 = box[t[i + 5]], v6 = box[t[i + 6]], v7 = box[t[i + 7]];
		uint8_t v8 = box[t[i + 8]], v9 = box[t[i + 9]], v10 = box[t[i + 10]], v11 = box[t[i + 11]];
		uint8_t v12 = box[t[i + 12]], v13 = box[t[i + 13]], v14 = box[t[i + 14]],
			v15 = box[t[i + 15]];
		t[i] = v0;
		t[i + 1] = v1;
		t[i + 2] = v2;
		t[i + 3] = v3;
		t[i + 4] = v4;
		t[i + 5] = v5;
		t[i + 6] = v6;
		t[i + 7] = v7;
		t[i + 8] = v8;
		t[i + 9] = v9;
		t[i + 10] = v10;
		t[i + 11] = v11;
		t[i + 12] = v12;
		t[i + 13] = v13;
		t[i + 14] = v14;
		t[i + 15] = v15;
	}
}

/* buf[0..64) = buf[64..128) = src */
static inline void qc_double_64(uint8_t* buf, const uint8_t* src) {
	for (int c = 0; c < 64; c += 16) {
		__m128i v = qc_ld128(src + c);
		qc_st128(buf + c, v);
		qc_st128(buf + 64 + c, v);
	}
}

static inline void qc_encrypt_block_x64(const uint8_t* src, const uint8_t* ks,
										const uint8_t* lwe, int has_lwe, const uint8_t* rk,
										const uint8_t* skw, const uint8_t* sbox,
										const uint8_t* shifts, uint8_t* out, uint8_t* scratch) {
	uint8_t* bufs[2];
	bufs[0] = scratch;
	bufs[1] = scratch + 128;
	uint8_t* tmp = scratch + 256;
	int cur = 0;
	int ps = 0; /* shift of the previous round */
	qc_double_64(bufs[0], src);
	for (int r = 0; r < 16; r++) {
		const uint8_t* rd = bufs[cur] + 64 - ps; /* rd[i] = prev[(i - ps) & 63] */
		uint8_t* wr = bufs[cur ^ 1];
		const uint8_t* kr = rk + r * 64;
		for (int c = 0; c < 64; c += 16) {
			qc_st128(tmp + c,
				_mm_xor_si128(_mm_xor_si128(qc_ld128(rd + c), qc_ld128(kr + c)),
					qc_ld128(skw + c)));
		}
		qc_sbox_64(tmp, sbox);
		const uint8_t* ksr = ks + r * 64;
		const uint8_t* lr = (has_lwe && (r & 3) == 0) ? lwe + (r >> 2) * 64 : NULL;
		for (int c = 0; c < 64; c += 16) {
			__m128i v = _mm_xor_si128(qc_ld128(tmp + c), qc_ld128(ksr + c));
			if (lr != NULL) {
				v = _mm_xor_si128(v, qc_ld128(lr + c));
			}
			qc_st128(wr + c, v);
			qc_st128(wr + 64 + c, v);
		}
		cur ^= 1;
		ps = shifts[r];
	}
	/* the cyclic shift of the last round: out[i] = last[(i - shift) & 63] */
	const uint8_t* last = bufs[cur] + 64 - shifts[15];
	for (int c = 0; c < 64; c += 16) {
		qc_st128(out + c, qc_ld128(last + c));
	}
}

static inline void qc_decrypt_block_x64(const uint8_t* src, const uint8_t* ks,
										const uint8_t* lwe, int has_lwe, const uint8_t* rk,
										const uint8_t* skw, const uint8_t* inv_sbox,
										const uint8_t* shifts, uint8_t* out, uint8_t* scratch) {
	uint8_t* bufs[2];
	bufs[0] = scratch;
	bufs[1] = scratch + 128;
	uint8_t* tmp = scratch + 256;
	int cur = 0;
	qc_double_64(bufs[0], src);
	for (int r = 15; r >= 0; r--) {
		const uint8_t* rd = bufs[cur] + shifts[r]; /* rd[i] = prev[(i + shift) & 63] */
		uint8_t* wr = bufs[cur ^ 1];
		const uint8_t* ksr = ks + r * 64;
		const uint8_t* lr = (has_lwe && (r & 3) == 0) ? lwe + (r >> 2) * 64 : NULL;
		for (int c = 0; c < 64; c += 16) {
			__m128i v = qc_ld128(rd + c) ^ qc_ld128(ksr + c);
			if (lr != NULL) {
				v = v ^ qc_ld128(lr + c);
			}
			qc_st128(tmp + c, v);
		}
		qc_sbox_64(tmp, inv_sbox);
		const uint8_t* kr = rk + r * 64;
		for (int c = 0; c < 64; c += 16) {
			__m128i v = _mm_xor_si128(_mm_xor_si128(qc_ld128(tmp + c), qc_ld128(kr + c)),
				qc_ld128(skw + c));
			qc_st128(wr + c, v);
			qc_st128(wr + 64 + c, v);
		}
		cur ^= 1;
	}
	memcpy(out, bufs[cur], 64); /* round 0 applies no shift */
}

#endif /* QC_ACCEL_H */
