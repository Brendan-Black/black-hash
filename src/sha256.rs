//! SHA-256 (FIPS 180-4).

use std::convert::Infallible;

use crate::Hasher;
use crate::block::{BLOCK, Blocks};
use crate::engine::{self, Engine, Work};

/// The digest's length in bytes.
const LEN: usize = 32;

/// The chaining value: the variables a to h.
pub(crate) type State = [u32; 8];

const INITIAL: State = [0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19];

pub(crate) const K: [u32; 64] = [
	0x428a_2f98,
	0x7137_4491,
	0xb5c0_fbcf,
	0xe9b5_dba5,
	0x3956_c25b,
	0x59f1_11f1,
	0x923f_82a4,
	0xab1c_5ed5,
	0xd807_aa98,
	0x1283_5b01,
	0x2431_85be,
	0x550c_7dc3,
	0x72be_5d74,
	0x80de_b1fe,
	0x9bdc_06a7,
	0xc19b_f174,
	0xe49b_69c1,
	0xefbe_4786,
	0x0fc1_9dc6,
	0x240c_a1cc,
	0x2de9_2c6f,
	0x4a74_84aa,
	0x5cb0_a9dc,
	0x76f9_88da,
	0x983e_5152,
	0xa831_c66d,
	0xb003_27c8,
	0xbf59_7fc7,
	0xc6e0_0bf3,
	0xd5a7_9147,
	0x06ca_6351,
	0x1429_2967,
	0x27b7_0a85,
	0x2e1b_2138,
	0x4d2c_6dfc,
	0x5338_0d13,
	0x650a_7354,
	0x766a_0abb,
	0x81c2_c92e,
	0x9272_2c85,
	0xa2bf_e8a1,
	0xa81a_664b,
	0xc24b_8b70,
	0xc76c_51a3,
	0xd192_e819,
	0xd699_0624,
	0xf40e_3585,
	0x106a_a070,
	0x19a4_c116,
	0x1e37_6c08,
	0x2748_774c,
	0x34b0_bcb5,
	0x391c_0cb3,
	0x4ed8_aa4a,
	0x5b9c_ca4f,
	0x682e_6ff3,
	0x748f_82ee,
	0x78a5_636f,
	0x84c8_7814,
	0x8cc7_0208,
	0x90be_fffa,
	0xa450_6ceb,
	0xbef9_a3f7,
	0xc671_78f2,
];

/// SHA-256.
#[derive(Clone)]
pub struct Sha256 {
	state: State,
	blocks: Blocks,
}

impl Sha256 {
	pub const fn new() -> Self {
		Self { state: INITIAL, blocks: Blocks::new() }
	}

	/// Feed it more data.
	pub fn update(&mut self, data: &[u8]) {
		let state = &mut self.state;
		self.blocks.update_runs(data, |blocks| engine::with_best(Compress { state, blocks }));
	}

	/// The digest of everything fed in.
	pub fn finish(mut self) -> [u8; LEN] {
		let state = &mut self.state;
		self.blocks.finish_runs(|blocks| engine::with_best(Compress { state, blocks }));
		let mut out = [0; LEN];
		for (bytes, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(&self.state) {
			*bytes = word.to_be_bytes();
		}
		out
	}

	/// The digest of `data`, in one call.
	pub fn digest(data: &[u8]) -> [u8; LEN] {
		let mut h = Self::new();
		h.update(data);
		h.finish()
	}
}

struct Compress<'a> {
	state: &'a mut State,
	blocks: &'a [[u8; BLOCK]],
}

impl Work for Compress<'_> {
	type Output = ();
	fn with(self, engine: impl Engine) {
		engine.sha256(self.state, self.blocks);
	}
}

impl Default for Sha256 {
	fn default() -> Self {
		Self::new()
	}
}

impl Hasher for Sha256 {
	type Digest = [u8; LEN];
	type Error = Infallible;
	const NAME: &'static str = "sha256";
	const LEN: usize = LEN;

	fn update(&mut self, data: &[u8]) {
		Sha256::update(self, data);
	}

	fn finish(self) -> Result<[u8; LEN], Infallible> {
		Ok(Sha256::finish(self))
	}
}

impl std::io::Write for Sha256 {
	fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
		self.update(buf);
		Ok(buf.len())
	}

	fn flush(&mut self) -> std::io::Result<()> {
		Ok(())
	}
}

/// One step. It writes only what changes: `d`, and `h`, which is the next step's `a`. So no value moves from variable
/// to variable; the next step is this one with the names turned by one place.
///
/// The choice and the majority are FIPS 180-4's, with fewer operations: the next step's `b ^ c` is this one's `a ^ b`,
/// which the compiler sees.
macro_rules! step {
	($a:ident $b:ident $c:ident $d:ident $e:ident $f:ident $g:ident $h:ident, $word_and_k:expr) => {
		let choose = $g ^ ($e & ($f ^ $g));
		let majority = $b ^ (($a ^ $b) & ($b ^ $c));
		let s1 = $e.rotate_right(6) ^ $e.rotate_right(11) ^ $e.rotate_right(25);
		let s0 = $a.rotate_right(2) ^ $a.rotate_right(13) ^ $a.rotate_right(22);
		$h = $h.wrapping_add($word_and_k).wrapping_add(choose).wrapping_add(s1);
		$d = $d.wrapping_add($h);
		$h = $h.wrapping_add(majority).wrapping_add(s0);
	};
}

/// Eight steps from step `$t`, after which every name is back in its place. `$word_and_k` gives a step's word and
/// constant, added.
macro_rules! eight_steps {
	($a:ident $b:ident $c:ident $d:ident $e:ident $f:ident $g:ident $h:ident, $word_and_k:ident, $t:expr) => {
		step!($a $b $c $d $e $f $g $h, $word_and_k($t));
		step!($h $a $b $c $d $e $f $g, $word_and_k($t + 1));
		step!($g $h $a $b $c $d $e $f, $word_and_k($t + 2));
		step!($f $g $h $a $b $c $d $e, $word_and_k($t + 3));
		step!($e $f $g $h $a $b $c $d, $word_and_k($t + 4));
		step!($d $e $f $g $h $a $b $c, $word_and_k($t + 5));
		step!($c $d $e $f $g $h $a $b, $word_and_k($t + 6));
		step!($b $c $d $e $f $g $h $a, $word_and_k($t + 7));
	};
}

/// The whole compression function.
#[inline]
pub(crate) fn compress(state: &mut State, block: &[u8; BLOCK]) {
	// The last 16 words of the message schedule, word t at t mod 16. Each is computed at the step that uses it, while
	// the processor waits for the steps before; the whole schedule ahead of the steps was slower, in vectors too.
	let mut w = [0u32; 16];
	for (word, bytes) in w.iter_mut().zip(block.as_chunks::<4>().0) {
		*word = u32::from_be_bytes(*bytes);
	}
	// Inlined with a constant t, so neither the test nor a remainder is left when it runs.
	let mut word_and_k = |t: usize| {
		if t >= 16 {
			let (w15, w2) = (w[(t - 15) % 16], w[(t - 2) % 16]);
			let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
			let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
			w[t % 16] = w[t % 16].wrapping_add(s0).wrapping_add(w[(t - 7) % 16]).wrapping_add(s1);
		}
		w[t % 16].wrapping_add(K[t])
	};
	let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
	eight_steps!(a b c d e f g h, word_and_k, 0);
	eight_steps!(a b c d e f g h, word_and_k, 8);
	eight_steps!(a b c d e f g h, word_and_k, 16);
	eight_steps!(a b c d e f g h, word_and_k, 24);
	eight_steps!(a b c d e f g h, word_and_k, 32);
	eight_steps!(a b c d e f g h, word_and_k, 40);
	eight_steps!(a b c d e f g h, word_and_k, 48);
	eight_steps!(a b c d e f g h, word_and_k, 56);
	for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
		*s = s.wrapping_add(v);
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn hex(d: &[u8]) -> String {
		d.iter().map(|b| format!("{b:02x}")).collect()
	}

	#[test]
	fn fips_180_examples() {
		assert_eq!(hex(&Sha256::digest(b"")), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
		assert_eq!(hex(&Sha256::digest(b"abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
		assert_eq!(
			hex(&Sha256::digest(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
			"248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
		);
		assert_eq!(hex(&Sha256::digest(&[b'a'; 1_000_000])), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
	}

	#[test]
	fn pieces_hash_like_the_whole() {
		let data: Vec<u8> = (0..3000u32).map(|i| (i ^ (i >> 5)) as u8).collect();
		let whole = Sha256::digest(&data);
		let mut h = Sha256::new();
		for piece in data.chunks(13) {
			h.update(piece);
		}
		assert_eq!(h.finish(), whole);
	}
}
