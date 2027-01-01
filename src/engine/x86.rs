//! The SHA instructions of x86-64 processors. This is the crate's only `unsafe` code.
//!
//! What the instructions do is from Intel's manual (volume 2, SHA1RNDS4 to SHA256RNDS2).

use std::arch::x86_64::*;

use super::Engine;
use crate::block::BLOCK;
use crate::collision::Columns;
use crate::sha1::{self, Expanded};
use crate::sha256;

/// The engine of a processor that has sha, ssse3 and sse4.1. Only [`Sha::detect`] makes one, so that holding one
/// proves that the processor has all three.
#[derive(Clone, Copy)]
pub struct Sha(());

impl Sha {
	/// The engine, if this processor can run it. The standard library asks the processor once and remembers.
	#[inline]
	pub(super) fn detect() -> Option<Self> {
		(is_x86_feature_detected!("sha") && is_x86_feature_detected!("ssse3") && is_x86_feature_detected!("sse4.1")).then_some(Self(()))
	}
}

impl Engine for Sha {
	#[inline]
	fn sha1(self, ihv: &mut sha1::State, blocks: &[[u8; BLOCK]], each: impl FnMut(&sha1::State, &Expanded, &sha1::State)) {
		// SAFETY: the function needs only sha, ssse3 and sse4.1, and `self` is the proof that the processor has them.
		#[expect(unsafe_code, reason = "calls a function compiled for instructions that not every processor has")]
		unsafe {
			sha1_blocks(ihv, blocks, each);
		}
	}

	#[inline]
	fn sha256(self, state: &mut sha256::State, blocks: &[[u8; BLOCK]]) {
		// SAFETY: the function needs only sha, ssse3 and sse4.1, and `self` is the proof that the processor has them.
		#[expect(unsafe_code, reason = "calls a function compiled for instructions that not every processor has")]
		unsafe {
			sha256_blocks(state, blocks);
		}
	}

	#[inline]
	fn columns(self, w: &Expanded) -> Columns {
		// SAFETY: the function needs only sse2, which every x86-64 processor has.
		#[expect(unsafe_code, reason = "calls a function compiled for vector instructions")]
		unsafe {
			columns_by_vectors(w)
		}
	}
}

/// The block's 16 words by fours. The compiler makes one load and one shuffle of bytes of each vector made from them.
#[inline(always)]
fn load(block: &[u8; BLOCK]) -> [[u32; 4]; 4] {
	let (words, _) = block.as_chunks::<4>();
	let four = |n: usize| [words[n], words[n + 1], words[n + 2], words[n + 3]].map(u32::from_be_bytes);
	[four(0), four(4), four(8), four(12)]
}

/// A vector of four words, the first in the highest place.
#[inline]
#[target_feature(enable = "sse2")]
fn vector([a, b, c, d]: [u32; 4]) -> __m128i {
	_mm_set_epi32(a.cast_signed(), b.cast_signed(), c.cast_signed(), d.cast_signed())
}

/// The other way round: a vector's four words, the highest first.
#[inline]
#[target_feature(enable = "sse4.1")]
fn highest_first(v: __m128i) -> [u32; 4] {
	let v = _mm_shuffle_epi32::<0b00_01_10_11>(v);
	[_mm_extract_epi32::<0>(v), _mm_extract_epi32::<1>(v), _mm_extract_epi32::<2>(v), _mm_extract_epi32::<3>(v)].map(i32::cast_unsigned)
}

/// Bits 0 to 7, then bits 24 to 31, of words 33 to 64: one `u32` for each bit, word t at bit t − 33.
#[inline]
#[target_feature(enable = "sse2")]
fn columns_by_vectors(w: &Expanded) -> Columns {
	let four = |t: usize| vector([w[t + 3], w[t + 2], w[t + 1], w[t]]);
	// Words 32 to 63, with word 64 in place of word 32: so the vectors are those the words were stored as, and can be
	// loaded at once. Turning each column by one bit at the end puts word 64 last.
	let words = [vector([w[35], w[34], w[33], w[64]]), four(36), four(40), four(44), four(48), four(52), four(56), four(60)];
	// One byte of each of 16 words, in one vector.
	let bytes = |v: [__m128i; 4]| _mm_packus_epi16(_mm_packs_epi32(v[0], v[1]), _mm_packs_epi32(v[2], v[3]));
	let low = |n: usize| _mm_and_si128(words[n], _mm_set1_epi32(0xFF));
	let high = |n: usize| _mm_srli_epi32::<24>(words[n]);
	let mut halves = [
		[bytes([low(0), low(1), low(2), low(3)]), bytes([low(4), low(5), low(6), low(7)])],
		[bytes([high(0), high(1), high(2), high(3)]), bytes([high(4), high(5), high(6), high(7)])],
	];
	let mut columns = [0; 16];
	for (columns, [first, other]) in columns.as_chunks_mut::<8>().0.iter_mut().zip(&mut halves) {
		for column in columns.iter_mut().rev() {
			// The highest bit of each byte; then the next bit becomes the highest.
			let bits = _mm_movemask_epi8(*first) | _mm_movemask_epi8(*other) << 16;
			*column = bits.cast_unsigned().rotate_right(1);
			*first = _mm_add_epi8(*first, *first);
			*other = _mm_add_epi8(*other, *other);
		}
	}
	columns
}

#[target_feature(enable = "sha,ssse3,sse4.1")]
fn sha1_blocks(ihv: &mut sha1::State, blocks: &[[u8; BLOCK]], mut each: impl FnMut(&sha1::State, &Expanded, &sha1::State)) {
	let [a, b, c, d, e] = *ihv;
	let mut abcd = vector([a, b, c, d]);
	let mut e = vector([e, 0, 0, 0]);
	for block in blocks {
		let input = *ihv;
		let (abcd_before, e_before) = (abcd, e);
		let mut w = load(block).map(|[a, b, c, d]| vector([a, b, c, d]));
		let mut words = [[0; 4]; 20];
		// The variables a to d four steps back, whose a becomes, rotated, the e of the next four steps.
		let mut back = abcd;

		// Four steps, `$n` the first one's number over 4. The last 16 words are in `w`, word t at t mod 16.
		macro_rules! four_steps {
			($function:literal, $n:expr) => {
				if $n >= 4 {
					let (w16, w12, w8, w4) = (w[$n % 4], w[($n + 1) % 4], w[($n + 2) % 4], w[($n + 3) % 4]);
					w[$n % 4] = _mm_sha1msg2_epu32(_mm_xor_si128(_mm_sha1msg1_epu32(w16, w12), w8), w4);
				}
				words[$n] = highest_first(w[$n % 4]);
				let e_and_words = if $n == 0 { _mm_add_epi32(e, w[0]) } else { _mm_sha1nexte_epu32(back, w[$n % 4]) };
				back = abcd;
				abcd = _mm_sha1rnds4_epu32::<$function>(abcd, e_and_words);
			};
		}
		// The round of 20 steps in which the instruction uses function and constant `$function`.
		macro_rules! twenty_steps {
			($function:literal) => {
				four_steps!($function, 5 * $function);
				four_steps!($function, 5 * $function + 1);
				four_steps!($function, 5 * $function + 2);
				four_steps!($function, 5 * $function + 3);
				four_steps!($function, 5 * $function + 4);
			};
		}
		twenty_steps!(0);
		twenty_steps!(1);
		twenty_steps!(2);
		twenty_steps!(3);

		e = _mm_sha1nexte_epu32(back, e_before);
		abcd = _mm_add_epi32(abcd, abcd_before);
		let [a, b, c, d] = highest_first(abcd);
		*ihv = [a, b, c, d, _mm_extract_epi32::<3>(e).cast_unsigned()];
		let mut expanded = [0; 80];
		for (to, from) in expanded.as_chunks_mut::<4>().0.iter_mut().zip(&words) {
			*to = *from;
		}
		each(&input, &expanded, ihv);
	}
}

#[target_feature(enable = "sha,ssse3,sse4.1")]
fn sha256_blocks(state: &mut sha256::State, blocks: &[[u8; BLOCK]]) {
	let [a, b, c, d, e, f, g, h] = *state;
	let mut abef = vector([a, b, e, f]);
	let mut cdgh = vector([c, d, g, h]);
	for block in blocks {
		let (abef_before, cdgh_before) = (abef, cdgh);
		let mut w = load(block).map(|[a, b, c, d]| vector([d, c, b, a]));

		// Four steps, `$n` the first one's number over 4. The last 16 words are in `w`, word t at t mod 16. The
		// instruction does two steps and gives the new a, b, e and f; the new c, d, g and h are the old a, b, e and f.
		macro_rules! four_steps {
			($n:expr) => {
				if $n >= 4 {
					let (w16, w12, w8, w4) = (w[$n % 4], w[($n + 1) % 4], w[($n + 2) % 4], w[($n + 3) % 4]);
					let w7 = _mm_alignr_epi8::<4>(w4, w8);
					w[$n % 4] = _mm_sha256msg2_epu32(_mm_add_epi32(_mm_sha256msg1_epu32(w16, w12), w7), w4);
				}
				let k = const { [sha256::K[4 * $n + 3], sha256::K[4 * $n + 2], sha256::K[4 * $n + 1], sha256::K[4 * $n]] };
				let words_and_k = _mm_add_epi32(w[$n % 4], vector(k));
				cdgh = _mm_sha256rnds2_epu32(cdgh, abef, words_and_k);
				abef = _mm_sha256rnds2_epu32(abef, cdgh, _mm_shuffle_epi32::<0b11_10>(words_and_k));
			};
		}
		macro_rules! sixteen_steps {
			($n:literal) => {
				four_steps!($n);
				four_steps!($n + 1);
				four_steps!($n + 2);
				four_steps!($n + 3);
			};
		}
		sixteen_steps!(0);
		sixteen_steps!(4);
		sixteen_steps!(8);
		sixteen_steps!(12);

		abef = _mm_add_epi32(abef, abef_before);
		cdgh = _mm_add_epi32(cdgh, cdgh_before);
	}
	let ([a, b, e, f], [c, d, g, h]) = (highest_first(abef), highest_first(cdgh));
	*state = [a, b, c, d, e, f, g, h];
}

#[cfg(test)]
mod tests {
	use std::io::Write;

	use super::*;

	/// Without this, a processor or a mistake that leaves the engine out would pass every test without testing it.
	#[test]
	fn the_engine_is_there_to_be_tested() {
		if Sha::detect().is_some() {
			return;
		}
		let without = std::env::var("BLACK_HASH_TESTS_WITHOUT").unwrap_or_default();
		assert_eq!(without, "sha", "this processor has no SHA instructions, so their code isn't tested; BLACK_HASH_TESTS_WITHOUT=sha allows that");
		writeln!(std::io::stderr(), "skipped: the SHA instructions, which this processor doesn't have").unwrap();
	}
}
