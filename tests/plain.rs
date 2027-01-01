//! The hashes against SHA-1 and SHA-256 written out as FIPS 180-4 states them: the whole message padded first, then the
//! whole schedule, then steps that move every working variable. Slow and plain, to be read beside the standard.

use black_hash::{NoPrefilter, Sha1, Sha1Checked, Sha256};

/// Section 5.1.1: a 1 bit, zeros, and the length in bits, to whole blocks.
fn padded(message: &[u8]) -> Vec<u8> {
	let mut m = message.to_vec();
	m.push(0x80);
	while m.len() % 64 != 56 {
		m.push(0);
	}
	m.extend((message.len() as u64 * 8).to_be_bytes());
	m
}

/// The blocks' 16 words each.
fn blocks(message: &[u8]) -> Vec<Vec<u32>> {
	let word = |b: &[u8]| u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
	padded(message).chunks(64).map(|block| block.chunks(4).map(word).collect()).collect()
}

fn bytes(words: &[u32]) -> Vec<u8> {
	words.iter().flat_map(|w| w.to_be_bytes()).collect()
}

/// Section 6.1.2.
fn plain_sha1(message: &[u8]) -> Vec<u8> {
	let mut hash: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
	for mut w in blocks(message) {
		for t in 16..80 {
			w.push((w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16]).rotate_left(1));
		}
		let [mut a, mut b, mut c, mut d, mut e] = hash;
		for (t, word) in w.iter().enumerate() {
			let (f, k) = match t {
				0..=19 => ((b & c) ^ (!b & d), 0x5a827999),
				20..=39 => (b ^ c ^ d, 0x6ed9eba1),
				40..=59 => ((b & c) ^ (b & d) ^ (c & d), 0x8f1bbcdc),
				_ => (b ^ c ^ d, 0xca62c1d6),
			};
			let next = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*word);
			(a, b, c, d, e) = (next, a, b.rotate_left(30), c, d);
		}
		for (h, v) in hash.iter_mut().zip([a, b, c, d, e]) {
			*h = h.wrapping_add(v);
		}
	}
	bytes(&hash)
}

/// The first 32 bits of the fractional part of the `root`-th root of `n`: how section 4.2.2 and 5.3.3 define SHA-256's
/// constants. By bisection on integers: the largest x with x^root <= n * 2^(32 root), less its whole part.
fn root_fraction(n: u128, root: u32) -> u32 {
	let (mut low, mut high) = (0u128, 1 << 37);
	while high - low > 1 {
		let middle = (low + high) / 2;
		if middle.pow(root) <= n << (32 * root) { low = middle } else { high = middle }
	}
	low as u32
}

/// Section 6.2.2, with the constants computed from the first 64 primes.
fn plain_sha256(message: &[u8], primes: &[u128]) -> Vec<u8> {
	let k: Vec<u32> = primes.iter().map(|p| root_fraction(*p, 3)).collect();
	let mut hash: Vec<u32> = primes[..8].iter().map(|p| root_fraction(*p, 2)).collect();
	for mut w in blocks(message) {
		for t in 16..64 {
			let s0 = w[t - 15].rotate_right(7) ^ w[t - 15].rotate_right(18) ^ (w[t - 15] >> 3);
			let s1 = w[t - 2].rotate_right(17) ^ w[t - 2].rotate_right(19) ^ (w[t - 2] >> 10);
			w.push(s1.wrapping_add(w[t - 7]).wrapping_add(s0).wrapping_add(w[t - 16]));
		}
		let mut v = hash.clone();
		for t in 0..64 {
			let (a, b, c, e, f, g) = (v[0], v[1], v[2], v[4], v[5], v[6]);
			let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
			let t1 = v[7].wrapping_add(s1).wrapping_add((e & f) ^ (!e & g)).wrapping_add(k[t]).wrapping_add(w[t]);
			let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
			let t2 = s0.wrapping_add((a & b) ^ (a & c) ^ (b & c));
			v.rotate_right(1);
			v[4] = v[4].wrapping_add(t1);
			v[0] = t1.wrapping_add(t2);
		}
		for (h, v) in hash.iter_mut().zip(v) {
			*h = h.wrapping_add(v);
		}
	}
	bytes(&hash)
}

fn first_primes(count: usize) -> Vec<u128> {
	(2u128..).filter(|n| (2..*n).all(|d| n % d != 0)).take(count).collect()
}

/// Seeded xorshift: the same every run.
struct Noise(u64);

impl Noise {
	fn next(&mut self) -> u64 {
		self.0 ^= self.0 << 13;
		self.0 ^= self.0 >> 7;
		self.0 ^= self.0 << 17;
		self.0 >> 16
	}

	fn below(&mut self, limit: usize) -> usize {
		self.next() as usize % limit
	}
}

/// Messages of random lengths, each with the random pieces it is fed in, some of them empty. Every other message is
/// short, and so are half the pieces: that is where the buffering has its cases.
fn messages() -> Vec<(Vec<u8>, Vec<usize>)> {
	let mut noise = Noise(0x2026_1231);
	(0..400)
		.map(|n| {
			let len = noise.below(if n % 2 == 0 { 200 } else { 5000 });
			let message: Vec<u8> = (0..len).map(|_| noise.next() as u8).collect();
			let mut pieces = Vec::new();
			let mut left = len;
			while left > 0 {
				let limit = if noise.below(2) == 0 { 70 } else { 1000 };
				let piece = noise.below(limit).min(left);
				pieces.push(piece);
				left -= piece;
			}
			(message, pieces)
		})
		.collect()
}

/// `message` fed to `update` in `pieces`.
fn feed(mut message: &[u8], pieces: &[usize], mut update: impl FnMut(&[u8])) {
	for piece in pieces {
		let (now, later) = message.split_at(*piece);
		update(now);
		message = later;
	}
	assert!(message.is_empty(), "the pieces are the whole message");
}

#[test]
fn sha256_is_the_standards() {
	let primes = first_primes(64);
	for (message, pieces) in messages() {
		let mut h = Sha256::new();
		feed(&message, &pieces, |piece| h.update(piece));
		let want = plain_sha256(&message, &primes);
		assert_eq!(h.finish()[..], want, "{} bytes in pieces of {pieces:?}", message.len());
		assert_eq!(Sha256::digest(&message)[..], want, "{} bytes", message.len());
	}
}

#[test]
fn sha1_is_the_standards() {
	for (message, pieces) in messages() {
		let mut h = Sha1::new();
		feed(&message, &pieces, |piece| h.update(piece));
		let want = plain_sha1(&message);
		assert_eq!(h.finish()[..], want, "{} bytes in pieces of {pieces:?}", message.len());
		assert_eq!(Sha1::digest(&message)[..], want, "{} bytes", message.len());
	}
}

#[test]
fn checked_sha1_is_the_standards_with_either_prefilter() {
	for (message, pieces) in messages() {
		let (mut ubc, mut all) = (Sha1Checked::new(), Sha1Checked::with_prefilter(NoPrefilter));
		feed(&message, &pieces, |piece| {
			ubc.update(piece);
			all.update(piece);
		});
		let want = plain_sha1(&message);
		assert_eq!(ubc.finish().expect("noise is not an attack")[..], want, "{} bytes in pieces of {pieces:?}", message.len());
		assert_eq!(all.finish().expect("noise is not an attack")[..], want, "{} bytes in pieces of {pieces:?}, no pre-filter", message.len());
	}
}
