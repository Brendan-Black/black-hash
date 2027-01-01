//! Who does the work of a hash: the safe code, which runs on any processor, or a processor's own instructions.
//!
//! [`Engine`] is the seam between the two. The hashers, the padding and the collision check know only the trait;
//! [`with_best`] is the one place that picks. An engine for another processor is a module beside `x86` and a line
//! there, and every test that runs [`with_every`](tests::with_every) engine then runs with it too.

#[cfg(target_arch = "x86_64")]
mod x86;

use crate::block::BLOCK;
use crate::collision::{self, Columns};
use crate::sha1::{self, Expanded};
use crate::sha256;

/// The work of the hashes. Every engine gives the same results, and only the speed differs.
///
/// A value of an engine's type is the proof that this processor can run it.
///
/// `pub`, like the rest here, only because the sealed half of [`crate::Prefilter`] names it: the module is private.
pub trait Engine: Copy {
	/// SHA-1's compression function on all of `blocks`. After every block it calls `each` with the chaining value before
	/// it, the expanded block, and the chaining value after it: what collision detection looks at.
	fn sha1(self, ihv: &mut sha1::State, blocks: &[[u8; BLOCK]], each: impl FnMut(&sha1::State, &Expanded, &sha1::State));

	/// SHA-256's compression function on all of `blocks`.
	fn sha256(self, state: &mut sha256::State, blocks: &[[u8; BLOCK]]);

	/// The bits of an expanded block that collision detection's pre-filter tests, turned into [`Columns`].
	fn columns(self, w: &Expanded) -> Columns;
}

/// The crate's own code, in plain Rust: for processors without an engine of their own, and what the others are tested
/// against.
#[derive(Clone, Copy)]
pub struct Safe;

impl Engine for Safe {
	#[inline]
	fn sha1(self, ihv: &mut sha1::State, blocks: &[[u8; BLOCK]], mut each: impl FnMut(&sha1::State, &Expanded, &sha1::State)) {
		for block in blocks {
			safe_sha1_block(ihv, block, &mut each);
		}
	}

	#[inline]
	fn sha256(self, state: &mut sha256::State, blocks: &[[u8; BLOCK]]) {
		for block in blocks {
			sha256::compress(state, block);
		}
	}

	#[inline]
	fn columns(self, w: &Expanded) -> Columns {
		collision::columns(w)
	}
}

/// One block of [`Safe`]'s SHA-1. Not inlined: in the loop over the blocks there are too few registers for the steps and
/// what `each` holds, which cost [`crate::Sha1Checked`] a twentieth of its speed.
#[inline(never)]
fn safe_sha1_block(ihv: &mut sha1::State, block: &[u8; BLOCK], each: &mut impl FnMut(&sha1::State, &Expanded, &sha1::State)) {
	let input = *ihv;
	let w = sha1::compress(ihv, block);
	each(&input, &w, ihv);
}

/// Something to do with an engine. A trait and not a closure, since a closure can't be generic, and the engine has to
/// be known when its loop is compiled.
pub trait Work {
	type Output;
	fn with(self, engine: impl Engine) -> Self::Output;
}

/// Do `work` with the best engine this processor can run. To be called for many blocks at a time where there are many:
/// the standard library remembers what the processor can do, but the engine's loop has to be entered again.
#[inline]
pub fn with_best<W: Work>(work: W) -> W::Output {
	#[cfg(target_arch = "x86_64")]
	if let Some(engine) = allowed(x86::Sha::detect()) {
		return work.with(engine);
	}
	work.with(Safe)
}

/// A test can forbid engines, so that the others get tested too on a processor that has a better one.
#[inline(always)]
#[cfg_attr(not(target_arch = "x86_64"), expect(dead_code, reason = "only the safe code is there to pick"))]
fn allowed<E: Engine>(engine: Option<E>) -> Option<E> {
	#[cfg(test)]
	let engine = engine.filter(|_| !tests::is_forbidden::<E>());
	engine
}

#[cfg(test)]
pub(crate) mod tests {
	use std::any::type_name;
	use std::cell::RefCell;

	use super::*;

	thread_local! {
		static FORBIDDEN: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
	}

	pub(super) fn is_forbidden<E>() -> bool {
		FORBIDDEN.with_borrow(|names| names.contains(&type_name::<E>()))
	}

	struct Name;

	impl Work for Name {
		type Output = &'static str;
		fn with(self, engine: impl Engine) -> &'static str {
			std::any::type_name_of_val(&engine)
		}
	}

	/// Run `test` once with each engine this processor can run, the safe code last. Whatever the test hashes on its own
	/// thread, [`with_best`] gives to that engine.
	pub(crate) fn with_every(test: impl Fn()) {
		FORBIDDEN.take();
		loop {
			let name = with_best(Name);
			println!("with {name}");
			test();
			if name == type_name::<Safe>() {
				break;
			}
			FORBIDDEN.with_borrow_mut(|names| names.push(name));
		}
		FORBIDDEN.take();
	}

	/// Seeded xorshift: the same every run.
	struct Noise(u64);

	impl Noise {
		fn word(&mut self) -> u32 {
			self.0 ^= self.0 << 13;
			self.0 ^= self.0 >> 7;
			self.0 ^= self.0 << 17;
			(self.0 >> 24) as u32
		}

		fn words<const N: usize>(&mut self) -> [u32; N] {
			std::array::from_fn(|_| self.word())
		}

		fn blocks(&mut self, count: usize) -> Vec<[u8; BLOCK]> {
			(0..count).map(|_| std::array::from_fn(|_| self.word() as u8)).collect()
		}
	}

	/// Runs of no blocks, of one, of a few and of many.
	const RUNS: [usize; 8] = [0, 1, 2, 3, 4, 5, 17, 300];

	#[derive(Clone, PartialEq, Debug)]
	struct Sha1Seen {
		ihv: sha1::State,
		each: Vec<(sha1::State, Expanded, sha1::State)>,
	}

	struct Sha1Work<'a>(sha1::State, &'a [[u8; BLOCK]]);

	impl Work for Sha1Work<'_> {
		type Output = Sha1Seen;
		fn with(self, engine: impl Engine) -> Sha1Seen {
			let (mut ihv, mut each) = (self.0, Vec::new());
			engine.sha1(&mut ihv, self.1, |input, w, output| each.push((*input, *w, *output)));
			Sha1Seen { ihv, each }
		}
	}

	#[test]
	fn every_engine_gives_the_safe_codes_sha1() {
		with_every(|| {
			let mut noise = Noise(0x1801);
			for run in RUNS.repeat(50) {
				let (state, blocks) = (noise.words(), noise.blocks(run));
				let got = with_best(Sha1Work(state, &blocks));
				assert!(got == Sha1Work(state, &blocks).with(Safe), "{run} blocks from {state:x?}: {:x?}", got.ihv);
				assert_eq!(got.each.len(), run);
			}
		});
	}

	struct Sha256Work<'a>(sha256::State, &'a [[u8; BLOCK]]);

	impl Work for Sha256Work<'_> {
		type Output = sha256::State;
		fn with(mut self, engine: impl Engine) -> sha256::State {
			engine.sha256(&mut self.0, self.1);
			self.0
		}
	}

	#[test]
	fn every_engine_gives_the_safe_codes_sha256() {
		with_every(|| {
			let mut noise = Noise(0x1802);
			for run in RUNS.repeat(50) {
				let (state, blocks) = (noise.words(), noise.blocks(run));
				let got = with_best(Sha256Work(state, &blocks));
				assert_eq!(got, Sha256Work(state, &blocks).with(Safe), "{run} blocks from {state:x?}");
			}
		});
	}

	struct ColumnsWork<'a>(&'a Expanded);

	impl Work for ColumnsWork<'_> {
		type Output = Columns;
		fn with(self, engine: impl Engine) -> Columns {
			engine.columns(self.0)
		}
	}

	/// Against the columns read bit by bit: here the safe code is clever too.
	#[test]
	fn every_engine_gives_the_columns() {
		with_every(|| {
			let mut noise = Noise(0x1803);
			for _ in 0..1000 {
				let w = noise.words();
				let plain = std::array::from_fn(|column| {
					let bit = if column < 8 { column } else { column + 16 };
					(0..32).fold(0, |bits, n| bits | (w[33 + n] >> bit & 1) << n)
				});
				assert_eq!(with_best(ColumnsWork(&w)), plain);
			}
		});
	}
}
