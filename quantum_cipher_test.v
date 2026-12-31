module main

import crypto.sha256
import crypto.rand
import crypto.sha512
import math
import time

// ============================================
// REFERENCE: the original (pre-optimisation) algorithm, verbatim.
// Only the lattice access is adapted to the flattened [][]i64 -> []u8 layout.
// The fast implementation must be bit-for-bit identical to this.
// ============================================

fn ref_create_quantum_value(seed []u8, index int, round int) u8 {
	mut hash_input := seed.clone()
	hash_input << u8(index & 0xFF)
	hash_input << u8((index >> 8) & 0xFF)
	hash_input << u8(round & 0xFF)

	hash := sha256.sum(hash_input)

	alpha := f64(hash[0]) / 255.0
	beta := f64(hash[1]) / 255.0
	basis := hash[2] & 0x03

	norm := math.sqrt(alpha * alpha + beta * beta)
	if norm < 0.0001 {
		return hash[3]
	}

	prob := match basis {
		0 { (alpha / norm) * (alpha / norm) }
		1 { 0.5 + 0.25 * (alpha * beta) / (norm * norm) }
		2 { 0.5 - 0.25 * (alpha * beta) / (norm * norm) }
		else { alpha / norm }
	}

	return u8(prob * 255.0)
}

fn ref_lwe_transform(b u8, lattice []u8, dim int, noise_seed []u8) u8 {
	if dim == 0 {
		return b
	}
	hash := sha256.sum(noise_seed)
	row := safe_mod(int(hash[0]), dim)
	col := safe_mod(int(hash[1]), dim)
	if row < 0 || row >= dim || col < 0 || col >= dim {
		return b
	}
	return b ^ lattice[row * dim + col]
}

fn ref_encrypt_block(c &QCipher, block []u8, block_index u64, nonce []u8) []u8 {
	if block.len == 0 {
		return []u8{}
	}
	mut result := block.clone()
	key_len := if c.key.superposition_key.len > 0 { c.key.superposition_key.len } else { 1 }
	bases_len := if c.key.measurement_bases.len > 0 { c.key.measurement_bases.len } else { 1 }
	key_pos := int(safe_mod_u64(block_index, u64(key_len)))
	for round in 0 .. rounds {
		for i in 0 .. result.len {
			kp := safe_mod(key_pos + i, key_len)
			result[i] ^= c.round_keys[round][safe_mod(i, 64)]
			result[i] ^= c.key.superposition_key[kp]
		}
		for i in 0 .. result.len {
			result[i] = c.sbox[result[i]]
		}
		for i in 0 .. result.len {
			mut qseed := nonce.clone()
			qseed << c.key.measurement_bases[safe_mod(key_pos + i, bases_len)]
			quantum_val := ref_create_quantum_value(qseed, int(block_index) * 64 + i, round)
			result[i] ^= quantum_val
		}
		if round % 4 == 0 && c.key.lattice_dim > 0 {
			for i in 0 .. result.len {
				mut noise_seed := nonce.clone()
				noise_seed << u8(i)
				noise_seed << u8(round)
				noise_seed << u8(block_index & 0xFF)
				result[i] = ref_lwe_transform(result[i], c.key.lattice_basis,
					c.key.lattice_dim, noise_seed)
			}
		}
		if result.len > 1 {
			shift := safe_mod(int(c.round_keys[round][0]), result.len)
			if shift > 0 {
				mut shifted := []u8{len: result.len}
				for i in 0 .. result.len {
					shifted[safe_mod(i + shift, result.len)] = result[i]
				}
				result = shifted.clone()
			}
		}
	}
	return result
}

fn ref_decrypt_block(c &QCipher, block []u8, block_index u64, nonce []u8) []u8 {
	if block.len == 0 {
		return []u8{}
	}
	mut result := block.clone()
	key_len := if c.key.superposition_key.len > 0 { c.key.superposition_key.len } else { 1 }
	bases_len := if c.key.measurement_bases.len > 0 { c.key.measurement_bases.len } else { 1 }
	key_pos := int(safe_mod_u64(block_index, u64(key_len)))
	for round := rounds - 1; round >= 0; round-- {
		if result.len > 1 {
			shift := safe_mod(int(c.round_keys[round][0]), result.len)
			if shift > 0 {
				mut shifted := []u8{len: result.len}
				for i in 0 .. result.len {
					shifted[i] = result[safe_mod(i + shift, result.len)]
				}
				result = shifted.clone()
			}
		}
		if round % 4 == 0 && c.key.lattice_dim > 0 {
			for i := result.len - 1; i >= 0; i-- {
				mut noise_seed := nonce.clone()
				noise_seed << u8(i)
				noise_seed << u8(round)
				noise_seed << u8(block_index & 0xFF)
				result[i] = ref_lwe_transform(result[i], c.key.lattice_basis,
					c.key.lattice_dim, noise_seed)
			}
		}
		for i in 0 .. result.len {
			mut qseed := nonce.clone()
			qseed << c.key.measurement_bases[safe_mod(key_pos + i, bases_len)]
			quantum_val := ref_create_quantum_value(qseed, int(block_index) * 64 + i, round)
			result[i] ^= quantum_val
		}
		for i in 0 .. result.len {
			result[i] = c.inverse_sbox[result[i]]
		}
		for i in 0 .. result.len {
			kp := safe_mod(key_pos + i, key_len)
			result[i] ^= c.key.superposition_key[kp]
			result[i] ^= c.round_keys[round][safe_mod(i, 64)]
		}
	}
	return result
}

fn ref_safe_mod_u64(a u64, b u64) u64 {
	if b == 0 {
		return 0
	}
	return a % b
}

// The original used safe_mod_u64 (kept under another name in this test).
fn safe_mod_u64(a u64, b u64) u64 {
	return ref_safe_mod_u64(a, b)
}

fn ref_derive_superposition_key(master_seed []u8, key_length u64) []u8 {
	mut superposition_key := []u8{cap: int(key_length)}
	mut current_seed := master_seed.clone()
	blocks_needed := int((key_length + u64(64) - 1) / u64(64))
	for _ in 0 .. blocks_needed {
		hash := sha512.sum512(current_seed)
		for i in 0 .. 64 {
			if superposition_key.len >= int(key_length) {
				break
			}
			superposition_key << hash[i % 64]
		}
		current_seed = hash[0..64].clone()
	}
	return superposition_key
}

fn ref_generate_lattice_basis(seed []u8, dimension int) []u8 {
	mut basis := []u8{len: dimension * dimension}
	mut current_seed := seed.clone()
	for i in 0 .. dimension {
		for j in 0 .. dimension {
			hash := sha256.sum(current_seed)
			value := u64(hash[0]) | (u64(hash[1]) << 8) | (u64(hash[2]) << 16) |
				(u64(hash[3]) << 24)
			basis[i * dimension + j] = u8(((value % 65536) + 1) & 0xFF)
			current_seed = hash[0..32].clone()
		}
	}
	return basis
}

fn ref_generate_sbox(seed []u8) []u8 {
	mut sbox := []u8{len: 256}
	for i in 0 .. 256 {
		sbox[i] = u8(i)
	}
	mut current_seed := seed.clone()
	for i := 255; i > 0; i-- {
		hash := sha256.sum(current_seed)
		j := safe_mod(int(hash[0]), i + 1)
		tmp := sbox[i]
		sbox[i] = sbox[j]
		sbox[j] = tmp
		current_seed = hash[0..32].clone()
	}
	return sbox
}

fn ref_generate_key(master_seed []u8, key_length u64) QuantumKey {
	superposition_key := ref_derive_superposition_key(master_seed, key_length)
	mut current_seed := superposition_key[superposition_key.len - 64..].clone()
	mut bases_seed := []u8{len: 64}
	num_pairs := int(math.min(f64(key_length / 128), 1024.0))
	for _ in 0 .. num_pairs {
		pair_seed := sha256.sum(current_seed)
		// the pair itself (two SHA-512) was never used; only the chain matters
		current_seed = pair_seed[0..32].clone()
	}
	bases_seed = sha512.sum512(current_seed)
	actual_lattice_dim := int(math.min(f64(lattice_dimension), f64(key_length / 8)))
	bases_len := int(math.max(1.0, f64(key_length / 8)))
	mut measurement_bases := []u8{len: bases_len}
	for i in 0 .. measurement_bases.len {
		measurement_bases[i] = bases_seed[i % 64]
	}
	mut checksum_data := master_seed.clone()
	checksum_len := int(math.min(1024.0, f64(superposition_key.len)))
	checksum_data << superposition_key[0..checksum_len]
	checksum := sha512.sum512(checksum_data)
	return QuantumKey{
		master_seed:            master_seed
		superposition_key:      superposition_key
		num_entanglement_pairs: num_pairs
		lattice_basis:          ref_generate_lattice_basis(master_seed, actual_lattice_dim)
		lattice_dim:            actual_lattice_dim
		measurement_bases:      measurement_bases
		key_length:             key_length
		created_at:             0
		checksum:               checksum[0..64].clone()
	}
}

fn test_blocks_match_reference() {
	for key_length in [u64(1024), 4096, 65536] {
		master_seed := rand.bytes(64)!
		ref_key := ref_generate_key(master_seed, key_length)
		mut key := QuantumKey{
			master_seed:       master_seed
			measurement_bases: ref_key.measurement_bases
			key_length:        key_length
			created_at:        0
			checksum:          ref_key.checksum
		}
		finalize_key(mut key)!
		assert key.superposition_key == ref_key.superposition_key, 'superposition key (${key_length})'
		assert key.lattice_basis == ref_key.lattice_basis, 'lattice (${key_length})'
		assert key.num_entanglement_pairs == ref_key.num_entanglement_pairs
		cipher := new_qcipher(key)
		ref_sbox := ref_generate_sbox(master_seed)
		assert cipher.sbox == ref_sbox, 'sbox'
		nonce := rand.bytes(32)!
		mut indices := [u64(0), 1, 2, 63, 64, 127, 255, 256, 511, 1000, 1023, 1024, 1025, 2047,
			2048, 4095, 4096, 8191, 8192, 12345]
		if key_length == 4096 {
			indices << u64(65535)
			indices << u64(65536)
			indices << u64(70000)
		}
		if key_length == 65536 {
			indices << u64(65537)
			indices << u64(131071)
			indices << u64(131072)
		}
		for bi in indices {
			block := rand.bytes(64)!
			fast := cipher.encrypt_block(block, bi, nonce)
			ref := ref_encrypt_block(&cipher, block, bi, nonce)
			assert fast == ref, 'encrypt block ${bi} (key ${key_length})'
			fast_dec := cipher.decrypt_block(fast, bi, nonce)
			assert fast_dec == block, 'decrypt block ${bi} (key ${key_length})'
			assert ref_decrypt_block(&cipher, ref, bi, nonce) == block
		}
	}
}

fn test_keystream_and_lwe_match_reference() {
	master_seed := rand.bytes(64)!
	ref_key := ref_generate_key(master_seed, 4096)
	mut key := QuantumKey{
		master_seed:       master_seed
		measurement_bases: ref_key.measurement_bases
		key_length:        4096
		checksum:          ref_key.checksum
	}
	finalize_key(mut key)!
	cipher := new_qcipher(key)
	nonce := rand.bytes(32)!
	mut s := new_session(&cipher, nonce, 1, false, false)!
	mut scratch := []u32{len: 16}
	mut sp := ptr32(scratch.data)
	mut ks := []u8{len: 1024}
	for bi in [u64(0), 5, 1023] {
		s.ks_compute(ptr8(ks.data), bi, sp)
		for r in 0 .. 16 {
			for i in 0 .. 64 {
				mut qseed := nonce.clone()
				qseed << key.measurement_bases[safe_mod(int(bi) * 1 + i, key.measurement_bases.len)]
				rv := ref_create_quantum_value(qseed, int(bi) * 64 + i, r)
				got := unsafe { ks[r * 64 + i] }
				assert got == rv, 'ks b=${bi} r=${r} i=${i}: ${got} vs ${rv}'
			}
		}
	}
	for bi in [u64(0), 3, 300] {
		lwe := s.lwe_slot(bi, sp)
		for r4 in 0 .. 4 {
			for i in 0 .. 64 {
				mut noise := nonce.clone()
				noise << u8(i)
				noise << u8(r4 * 4)
				noise << u8(bi & 0xFF)
				rv := ref_lwe_transform(0, key.lattice_basis, key.lattice_dim, noise)
				got := unsafe { lwe[r4 * 64 + i] }
				assert got == rv, 'lwe b=${bi} r4=${r4} i=${i}: ${got} vs ${rv}'
			}
		}
	}
}

// The streaming SHA-512 of the authentication tag must be the standard digest
// whatever the chunking (the hashed chunks come from the 64 KiB pipeline buffers).
fn test_tag_matches_sha512() {
	data := rand.bytes(5000)!
	for length in [0, 1, 63, 64, 111, 112, 113, 127, 128, 129, 191, 255, 256, 257, 1000, 4999,
		5000] {
		mut t := tag_new()
		mut off := 0
		mut seed := length + 1
		for off < length {
			seed = (seed * 1103515245 + 12345) & 0x7FFFFFFF
			mut n := 1 + seed % 200 // deterministic pseudo-random chunk size
			if off + n > length {
				n = length - off
			}
			t.write(data[off..off + n])
			off += n
		}
		assert t.sum() == sha512.sum512(data[0..length]), 'tag length ${length}'
	}
	// the exact chunking of the pipeline: 64 KiB pieces, one block, the key checksum
	mut t := tag_new()
	for i in 0 .. 3 {
		t.write(data[0..4096])
	}
	t.write(data[4096..4160])
	t.write(data[0..64])
	mut ref := sha512.new()
	for i in 0 .. 3 {
		ref.write(data[0..4096]) or { panic(err) }
	}
	ref.write(data[4096..4160]) or { panic(err) }
	ref.write(data[0..64]) or { panic(err) }
	assert t.sum() == unsafe { ref.sum([]) }, 'tag pipeline chunking'
}
