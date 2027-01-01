//! The pre-filter: which of the 32 disturbance vectors a block is still worth testing against.
//!
//! It is a speed choice and changes no result. [`Ubc`] drops a vector when the block breaks one of the vector's
//! unavoidable bit conditions, which every attack along it must meet; [`NoPrefilter`] keeps them all, and is the
//! behaviour the other is tested against.

use super::vectors::{COUNT, Family, NAMES, index};
use crate::engine::{self, Engine, Work};
use crate::sha1::Expanded;

mod sealed {
	use super::{Engine, Expanded};

	/// Only this crate's filters: a wrong one would hide attacks.
	pub trait Sealed {
		/// [`super::Prefilter::candidates`], with the work done by `engine`.
		fn candidates_by(&self, engine: impl Engine, w: &Expanded) -> u32
		where
			Self: Sized;
	}
}

/// Chooses which disturbance vectors to test a block against. The two in this crate are [`Ubc`] (the default) and
/// [`NoPrefilter`]; it is sealed, since a filter that drops a vector it shouldn't would let an attack through.
pub trait Prefilter: sealed::Sealed {
	/// The vectors still worth testing for the block with expanded message `w`, one bit per vector.
	#[doc(hidden)]
	fn candidates(&self, w: &Expanded) -> u32;
}

const _: Option<&dyn Prefilter> = None; // Callers may have one, so the sealed method asks for a `Sized` filter.

struct Candidates<'a, F> {
	filter: &'a F,
	w: &'a Expanded,
}

impl<F: Prefilter> Work for Candidates<'_, F> {
	type Output = u32;
	fn with(self, engine: impl Engine) -> u32 {
		self.filter.candidates_by(engine, self.w)
	}
}

/// Test every block against all 32 vectors: about 33 compressions per block. The reference behaviour.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct NoPrefilter;

impl Prefilter for NoPrefilter {
	fn candidates(&self, _: &Expanded) -> u32 {
		u32::MAX
	}
}

impl sealed::Sealed for NoPrefilter {
	fn candidates_by(&self, _: impl Engine, _: &Expanded) -> u32 {
		u32::MAX
	}
}

/// Test a block only against the vectors whose unavoidable bit conditions it meets (Stevens and Shumow, 2017): on
/// ordinary data, about one block in twenty costs one extra compression. The default.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Ubc;

impl Prefilter for Ubc {
	fn candidates(&self, w: &Expanded) -> u32 {
		engine::with_best(Candidates { filter: self, w })
	}
}

/// The columns hold 32 words from word 33: the relations name words 35 to 64.
const FIRST_WORD: usize = 33;

/// As it is tested, a column has word t at bit t − 33 + `MARGIN`. The margin keeps every shift in [`Template`]
/// non-negative.
const MARGIN: usize = 24;
const _: () = assert!(MARGIN + 32 <= u64::BITS as usize, "a column is the margin and 32 words, in a u64");

/// The bit positions with a column: the low byte and the high byte of each word.
const LOW: u32 = 8;
const HIGH: u32 = 24;
const COLUMNS: usize = 2 * LOW as usize;

/// The low byte's bits, then the high byte's, each bit as a column: bit n is that bit of word [`FIRST_WORD`] + n.
pub(crate) type Columns = [u32; COLUMNS];

/// The columns of the block with expanded message `w`.
#[inline(always)]
pub(crate) fn columns(w: &Expanded) -> Columns {
	// The two bytes of a word that have columns, as the low half.
	let wanted = |word: u32| (word & 0xFF) | (word >> 16 & 0xFF00);
	// Two 16×16 bit matrices side by side, a word to a row: in the low halves the first 16 words, in the high halves the
	// other 16.
	let mut rows = [0u32; COLUMNS];
	let (first, other) = w[FIRST_WORD..FIRST_WORD + 2 * COLUMNS].split_at(COLUMNS);
	for (row, (a, b)) in rows.iter_mut().zip(first.iter().zip(other)) {
		*row = wanted(*a) | wanted(*b) << 16;
	}
	// Transpose both: swap the off-diagonal quarters, then those of each quarter, and so on (Warren, Hacker's Delight).
	for (size, mask) in [(8, 0x00FF_00FF), (4, 0x0F0F_0F0F), (2, 0x3333_3333), (1, 0x5555_5555)] {
		for pair in rows.chunks_exact_mut(2 * size) {
			let (upper, lower) = pair.split_at_mut(size);
			for (u, l) in upper.iter_mut().zip(lower) {
				let t = ((*u >> size) ^ *l) & mask;
				*l ^= t;
				*u ^= t << size;
			}
		}
	}
	rows
}

/// Test template `N`. The table is read when this is compiled, so what runs is two shifts and a few operations on
/// registers, and nothing at all for a template that only fills the table up.
#[inline(always)]
fn test_template<const N: usize>(columns: &[u64; COLUMNS], broken: &mut [u64; GROUPS.len()]) {
	let t = const { TEMPLATES[N] };
	let bits = (columns[t.first] >> t.first_shift) ^ (columns[t.second] >> t.second_shift) ^ t.flip;
	broken[t.group] |= bits & t.vectors;
}

/// Test the ten templates of each of the tens named. A loop over the table gives the same and takes longer: the
/// compiler leaves it a loop.
macro_rules! test_tens {
	($columns:ident, $broken:ident, $($ten:literal)*) => {
		$(test_tens!(@ $columns, $broken, $ten, 0 1 2 3 4 5 6 7 8 9);)*
	};
	(@ $columns:ident, $broken:ident, $ten:literal, $($one:literal)*) => {
		$(test_template::<{ 10 * $ten + $one }>(&$columns, &mut $broken);)*
	};
}
const _: () = assert!(TEMPLATES.len() == 70, "the tens that `candidates` names are the table's");

impl sealed::Sealed for Ubc {
	/// Bit-sliced: vectors of one family and bit b whose K differ by one have relations shifted by one word, so a
	/// relation is tested for all of them at once, on columns of the message bits.
	#[inline]
	fn candidates_by(&self, engine: impl Engine, w: &Expanded) -> u32 {
		let columns = engine.columns(w).map(|column| u64::from(column) << MARGIN);
		// Per group, bit K − K_min set: the vector (family, K, b) broke a relation.
		let mut broken = [0u64; GROUPS.len()];
		test_tens!(columns, broken, 0 1 2 3 4 5 6);
		// Ordinary blocks break them all, nineteen in twenty.
		if broken == ALL_BROKEN {
			return 0;
		}
		let mut keep = 0;
		for (n, (group, shift)) in PLACES.iter().enumerate() {
			keep |= (!(broken[*group] >> shift) as u32 & 1) << n;
		}
		keep
	}
}

/// Bit p of W_j XOR bit q of W_k equals c, for every attack along vector `dv`.
pub(crate) struct Relation {
	pub(crate) dv: u32,
	pub(crate) j: usize,
	pub(crate) p: u32,
	pub(crate) k: usize,
	pub(crate) q: u32,
	pub(crate) c: u32,
}

impl Relation {
	/// Whether block `w` meets it: the plain reading of the table, which the bit-sliced filter is tested against.
	#[cfg(test)]
	pub(crate) fn holds(&self, w: &Expanded) -> bool {
		((w[self.j] >> self.p) ^ (w[self.k] >> self.q)) & 1 == self.c
	}
}

/// The table, as the tests read it.
#[cfg(test)]
pub(crate) static RELATIONS: [Relation; 372] = TABLE;

const _: () = assert!(COUNT == u32::BITS as usize, "a set of vectors is a u32");

/// One relation shape, tested for every vector of a group that has it: bit (K − K_min) of
/// `(columns[first] >> first_shift) ^ (columns[second] >> second_shift) ^ flip` is set when vector K breaks it.
#[derive(Clone, Copy)]
struct Template {
	group: usize,
	first: usize,
	first_shift: u32,
	second: usize,
	second_shift: u32,
	flip: u64,
	/// The vectors of the group that have this relation, at bit K − K_min.
	vectors: u64,
}

/// A family and a bit b, with the smallest K of the vectors that have them.
#[derive(Clone, Copy)]
struct Group {
	family: Family,
	b: u32,
	k_min: i32,
}

/// Each vector's group, and its bit within the group's set: K − K_min.
static PLACES: [(usize, u32); COUNT] = places();
const TEMPLATES: [Template; template_count().next_multiple_of(10)] = templates();
const GROUPS: [Group; group_count()] = groups();

/// What `broken` is when no vector is left: every vector's bit, per group.
const ALL_BROKEN: [u64; GROUPS.len()] = {
	let places = places();
	let mut out = [0; GROUPS.len()];
	let mut n = 0;
	while n < COUNT {
		let (group, shift) = places[n];
		out[group] |= 1 << shift;
		n += 1;
	}
	out
};

const fn same(a: Family, b: Family) -> bool {
	a as u8 == b as u8
}

const fn group_count() -> usize {
	let mut seen = [(Family::One, 0u32); COUNT];
	let mut count = 0;
	let mut n = 0;
	while n < COUNT {
		let (family, _, b, _) = NAMES[n];
		let mut i = 0;
		while i < count && !(same(seen[i].0, family) && seen[i].1 == b) {
			i += 1;
		}
		if i == count {
			seen[count] = (family, b);
			count += 1;
		}
		n += 1;
	}
	count
}

const fn groups() -> [Group; group_count()] {
	let mut out = [Group { family: Family::One, b: 0, k_min: i32::MAX }; group_count()];
	let mut count = 0;
	let mut n = 0;
	while n < COUNT {
		let (family, k, b, _) = NAMES[n];
		let mut i = 0;
		while i < count && !(same(out[i].family, family) && out[i].b == b) {
			i += 1;
		}
		if i == count {
			out[count] = Group { family, b, k_min: k };
			count += 1;
		} else if k < out[i].k_min {
			out[i].k_min = k;
		}
		n += 1;
	}
	out
}

const fn group_of(family: Family, b: u32) -> usize {
	let mut i = 0;
	while !(same(GROUPS[i].family, family) && GROUPS[i].b == b) {
		i += 1;
	}
	i
}

const fn places() -> [(usize, u32); COUNT] {
	let mut out = [(0, 0); COUNT];
	let mut n = 0;
	while n < COUNT {
		let (family, k, b, _) = NAMES[n];
		let g = group_of(family, b);
		let shift = k - GROUPS[g].k_min;
		assert!(shift < u64::BITS as i32, "a group's vectors fit a u64");
		out[n] = (g, shift as u32);
		n += 1;
	}
	out
}

/// The column that holds bit `p` of each word.
const fn column_of(p: u32) -> usize {
	assert!(p < LOW || (p >= HIGH && p < u32::BITS), "a relation reads a bit with a column");
	if p < LOW { p as usize } else { (p - HIGH + LOW) as usize }
}

/// The template a relation belongs to, with its vector's bit not yet set.
const fn template_of(r: &Relation) -> Template {
	let (family, k, b, _) = NAMES[r.dv as usize];
	let g = group_of(family, b);
	// Bit K − K_min of a column shifted right by s holds word K − K_min + s − MARGIN + 32; that must be W_j.
	let first_shift = r.j as i32 - k + GROUPS[g].k_min + MARGIN as i32 - FIRST_WORD as i32;
	let second_shift = r.k as i32 - k + GROUPS[g].k_min + MARGIN as i32 - FIRST_WORD as i32;
	assert!(first_shift >= 0 && second_shift >= 0, "MARGIN keeps the shifts non-negative");
	Template {
		group: g,
		first: column_of(r.p),
		first_shift: first_shift as u32,
		second: column_of(r.q),
		second_shift: second_shift as u32,
		flip: if r.c == 1 { u64::MAX } else { 0 },
		vectors: 0,
	}
}

const fn same_template(a: &Template, b: &Template) -> bool {
	a.group == b.group && a.first == b.first && a.first_shift == b.first_shift && a.second == b.second && a.second_shift == b.second_shift && a.flip == b.flip
}

/// The table grouped into templates; `count` of them are filled.
const fn template_list() -> ([Template; TABLE.len()], usize) {
	let empty = Template { group: 0, first: 0, first_shift: 0, second: 0, second_shift: 0, flip: 0, vectors: 0 };
	let mut out = [empty; TABLE.len()];
	let mut count = 0;
	let mut i = 0;
	while i < TABLE.len() {
		let t = template_of(&TABLE[i]);
		let mut m = 0;
		while m < count && !same_template(&out[m], &t) {
			m += 1;
		}
		if m == count {
			out[count] = t;
			count += 1;
		}
		out[m].vectors |= 1 << PLACES[TABLE[i].dv as usize].1;
		i += 1;
	}
	(out, count)
}

#[expect(clippy::large_const_arrays, reason = "read only at compile time, to size and fill TEMPLATES")]
const TEMPLATE_LIST: ([Template; TABLE.len()], usize) = template_list();

const fn template_count() -> usize {
	TEMPLATE_LIST.1
}

/// The templates, filled up to whole tens with ones that test no vector.
const fn templates() -> [Template; template_count().next_multiple_of(10)] {
	let (list, count) = TEMPLATE_LIST;
	let empty = Template { group: 0, first: 0, first_shift: 0, second: 0, second_shift: 0, flip: 0, vectors: 0 };
	let mut out = [empty; template_count().next_multiple_of(10)];
	let mut i = 0;
	while i < count {
		out[i] = list[i];
		i += 1;
	}
	out
}

#[expect(clippy::too_many_arguments, reason = "one argument per column of the spec's table")]
const fn r(family: Family, dv_k: i32, dv_b: u32, j: usize, p: u32, k: usize, q: u32, c: u32) -> Relation {
	Relation { dv: index(family, dv_k, dv_b) as u32, j, p, k, q, c }
}

use Family::{One, Two};

/// The unavoidable bit conditions: the spec's table (hashing.md, section 3.4), one line per relation, in its order.
/// Family One is the papers' type I, Two their type II.
#[rustfmt::skip]
const TABLE: [Relation; 372] = [
	r(One, 43, 0, 37, 4, 47, 29, 1),
	r(One, 43, 0, 39, 4, 47, 29, 0),
	r(One, 43, 0, 40, 29, 47, 29, 1),
	r(One, 43, 0, 41, 4, 47, 29, 1),
	r(One, 43, 0, 42, 29, 47, 29, 0),
	r(One, 43, 0, 43, 4, 47, 29, 0),
	r(One, 43, 0, 44, 29, 47, 29, 1),
	r(One, 43, 0, 46, 29, 47, 29, 0),
	r(One, 43, 0, 58, 0, 63, 30, 1),
	r(One, 43, 0, 59, 5, 63, 30, 0),
	r(One, 43, 0, 61, 1, 62, 6, 1),
	r(One, 44, 0, 38, 4, 48, 29, 1),
	r(One, 44, 0, 40, 4, 48, 29, 0),
	r(One, 44, 0, 40, 29, 48, 29, 1),
	r(One, 44, 0, 41, 29, 48, 29, 1),
	r(One, 44, 0, 42, 4, 48, 29, 1),
	r(One, 44, 0, 43, 29, 48, 29, 0),
	r(One, 44, 0, 44, 4, 48, 29, 0),
	r(One, 44, 0, 45, 29, 48, 29, 1),
	r(One, 44, 0, 47, 29, 48, 29, 0),
	r(One, 44, 0, 59, 0, 64, 30, 1),
	r(One, 44, 0, 60, 5, 64, 30, 0),
	r(One, 44, 0, 62, 1, 63, 6, 1),
	r(One, 45, 0, 35, 4, 39, 29, 0),
	r(One, 45, 0, 39, 4, 49, 29, 1),
	r(One, 45, 0, 41, 4, 49, 29, 0),
	r(One, 45, 0, 41, 29, 49, 29, 1),
	r(One, 45, 0, 42, 29, 49, 29, 1),
	r(One, 45, 0, 43, 4, 49, 29, 1),
	r(One, 45, 0, 44, 29, 49, 29, 0),
	r(One, 45, 0, 45, 4, 49, 29, 0),
	r(One, 45, 0, 46, 29, 49, 29, 1),
	r(One, 45, 0, 48, 29, 49, 29, 0),
	r(One, 45, 0, 60, 0, 61, 5, 1),
	r(One, 45, 0, 63, 1, 64, 6, 1),
	r(One, 46, 0, 36, 4, 40, 29, 0),
	r(One, 46, 0, 40, 4, 50, 29, 1),
	r(One, 46, 0, 42, 4, 50, 29, 0),
	r(One, 46, 0, 42, 29, 50, 29, 1),
	r(One, 46, 0, 43, 29, 50, 29, 1),
	r(One, 46, 0, 44, 4, 50, 29, 1),
	r(One, 46, 0, 45, 29, 50, 29, 0),
	r(One, 46, 0, 46, 4, 50, 29, 0),
	r(One, 46, 0, 47, 29, 50, 29, 1),
	r(One, 46, 0, 49, 29, 50, 29, 0),
	r(One, 46, 0, 61, 0, 62, 5, 1),
	r(One, 46, 2, 35, 1, 36, 6, 1),
	r(One, 46, 2, 39, 1, 47, 1, 1),
	r(One, 46, 2, 40, 6, 47, 1, 0),
	r(One, 46, 2, 42, 6, 47, 1, 0),
	r(One, 46, 2, 44, 6, 47, 1, 0),
	r(One, 46, 2, 46, 6, 47, 1, 0),
	r(One, 46, 2, 61, 2, 62, 7, 1),
	r(One, 47, 0, 37, 4, 41, 29, 0),
	r(One, 47, 0, 40, 29, 41, 29, 0),
	r(One, 47, 0, 41, 4, 51, 29, 1),
	r(One, 47, 0, 43, 4, 51, 29, 0),
	r(One, 47, 0, 43, 29, 51, 29, 1),
	r(One, 47, 0, 44, 29, 51, 29, 1),
	r(One, 47, 0, 45, 4, 51, 29, 1),
	r(One, 47, 0, 46, 29, 51, 29, 0),
	r(One, 47, 0, 47, 4, 51, 29, 0),
	r(One, 47, 0, 48, 29, 51, 29, 1),
	r(One, 47, 0, 50, 29, 51, 29, 0),
	r(One, 47, 0, 62, 0, 63, 5, 1),
	r(One, 47, 2, 36, 1, 37, 6, 1),
	r(One, 47, 2, 40, 1, 48, 1, 1),
	r(One, 47, 2, 41, 6, 48, 1, 0),
	r(One, 47, 2, 43, 6, 48, 1, 0),
	r(One, 47, 2, 45, 6, 48, 1, 0),
	r(One, 47, 2, 47, 6, 48, 1, 0),
	r(One, 47, 2, 62, 2, 63, 7, 1),
	r(One, 48, 0, 35, 4, 39, 29, 0),
	r(One, 48, 0, 38, 4, 42, 29, 0),
	r(One, 48, 0, 40, 29, 42, 29, 0),
	r(One, 48, 0, 41, 29, 42, 29, 0),
	r(One, 48, 0, 42, 4, 52, 29, 1),
	r(One, 48, 0, 44, 4, 52, 29, 0),
	r(One, 48, 0, 44, 29, 52, 29, 1),
	r(One, 48, 0, 45, 29, 52, 29, 1),
	r(One, 48, 0, 46, 4, 52, 29, 1),
	r(One, 48, 0, 47, 29, 52, 29, 0),
	r(One, 48, 0, 48, 4, 52, 29, 0),
	r(One, 48, 0, 49, 29, 52, 29, 1),
	r(One, 48, 0, 51, 29, 52, 29, 0),
	r(One, 48, 0, 63, 0, 64, 5, 1),
	r(One, 48, 2, 37, 1, 38, 6, 1),
	r(One, 48, 2, 41, 1, 49, 1, 1),
	r(One, 48, 2, 42, 6, 49, 1, 0),
	r(One, 48, 2, 44, 6, 49, 1, 0),
	r(One, 48, 2, 46, 6, 49, 1, 0),
	r(One, 48, 2, 48, 6, 49, 1, 0),
	r(One, 48, 2, 63, 2, 64, 7, 1),
	r(One, 49, 0, 36, 4, 40, 29, 0),
	r(One, 49, 0, 39, 4, 43, 29, 0),
	r(One, 49, 0, 41, 29, 43, 29, 0),
	r(One, 49, 0, 42, 29, 43, 29, 0),
	r(One, 49, 0, 43, 4, 53, 29, 1),
	r(One, 49, 0, 45, 4, 53, 29, 0),
	r(One, 49, 0, 45, 29, 53, 29, 1),
	r(One, 49, 0, 46, 29, 53, 29, 1),
	r(One, 49, 0, 47, 4, 53, 29, 1),
	r(One, 49, 0, 48, 29, 53, 29, 0),
	r(One, 49, 0, 49, 4, 53, 29, 0),
	r(One, 49, 0, 50, 29, 53, 29, 1),
	r(One, 49, 0, 52, 29, 53, 29, 0),
	r(One, 49, 2, 35, 1, 36, 6, 1),
	r(One, 49, 2, 38, 1, 40, 1, 1),
	r(One, 49, 2, 39, 6, 40, 1, 0),
	r(One, 49, 2, 42, 1, 50, 1, 1),
	r(One, 49, 2, 43, 6, 50, 1, 0),
	r(One, 49, 2, 45, 6, 50, 1, 0),
	r(One, 49, 2, 47, 6, 50, 1, 0),
	r(One, 49, 2, 49, 6, 50, 1, 0),
	r(One, 50, 0, 36, 4, 41, 29, 1),
	r(One, 50, 0, 37, 4, 41, 29, 0),
	r(One, 50, 0, 40, 4, 44, 29, 0),
	r(One, 50, 0, 42, 29, 44, 29, 0),
	r(One, 50, 0, 43, 29, 44, 29, 0),
	r(One, 50, 0, 44, 4, 54, 29, 1),
	r(One, 50, 0, 46, 4, 54, 29, 0),
	r(One, 50, 0, 46, 29, 54, 29, 1),
	r(One, 50, 0, 47, 29, 54, 29, 1),
	r(One, 50, 0, 48, 4, 54, 29, 1),
	r(One, 50, 0, 49, 29, 54, 29, 0),
	r(One, 50, 0, 50, 4, 54, 29, 0),
	r(One, 50, 0, 51, 29, 54, 29, 1),
	r(One, 50, 0, 53, 29, 54, 29, 0),
	r(One, 50, 2, 36, 1, 37, 6, 1),
	r(One, 50, 2, 39, 1, 41, 1, 1),
	r(One, 50, 2, 40, 6, 41, 1, 0),
	r(One, 50, 2, 43, 1, 51, 1, 1),
	r(One, 50, 2, 44, 6, 51, 1, 0),
	r(One, 50, 2, 46, 6, 51, 1, 0),
	r(One, 50, 2, 48, 6, 51, 1, 0),
	r(One, 50, 2, 50, 6, 51, 1, 0),
	r(One, 51, 0, 35, 3, 39, 28, 0),
	r(One, 51, 0, 37, 4, 42, 29, 1),
	r(One, 51, 0, 38, 4, 42, 29, 0),
	r(One, 51, 0, 41, 4, 45, 29, 0),
	r(One, 51, 0, 43, 29, 45, 29, 0),
	r(One, 51, 0, 44, 29, 45, 29, 0),
	r(One, 51, 0, 45, 4, 55, 29, 1),
	r(One, 51, 0, 47, 4, 55, 29, 0),
	r(One, 51, 0, 47, 29, 55, 29, 1),
	r(One, 51, 0, 48, 29, 55, 29, 1),
	r(One, 51, 0, 49, 4, 55, 29, 1),
	r(One, 51, 0, 50, 29, 55, 29, 0),
	r(One, 51, 0, 51, 4, 55, 29, 0),
	r(One, 51, 0, 52, 29, 55, 29, 1),
	r(One, 51, 0, 54, 29, 55, 29, 0),
	r(One, 51, 2, 35, 5, 39, 30, 0),
	r(One, 51, 2, 37, 1, 38, 6, 1),
	r(One, 51, 2, 40, 1, 42, 1, 1),
	r(One, 51, 2, 41, 6, 42, 1, 0),
	r(One, 51, 2, 44, 1, 52, 1, 1),
	r(One, 51, 2, 45, 6, 52, 1, 0),
	r(One, 51, 2, 47, 6, 52, 1, 0),
	r(One, 51, 2, 49, 6, 52, 1, 0),
	r(One, 51, 2, 51, 6, 52, 1, 0),
	r(One, 52, 0, 38, 4, 43, 29, 1),
	r(One, 52, 0, 39, 4, 43, 29, 0),
	r(One, 52, 0, 42, 4, 46, 29, 0),
	r(One, 52, 0, 44, 29, 46, 29, 0),
	r(One, 52, 0, 45, 29, 46, 29, 0),
	r(One, 52, 0, 46, 4, 56, 29, 1),
	r(One, 52, 0, 48, 4, 56, 29, 0),
	r(One, 52, 0, 48, 29, 56, 29, 1),
	r(One, 52, 0, 49, 29, 56, 29, 1),
	r(One, 52, 0, 50, 4, 56, 29, 1),
	r(One, 52, 0, 51, 29, 56, 29, 0),
	r(One, 52, 0, 52, 4, 56, 29, 0),
	r(One, 52, 0, 53, 29, 56, 29, 1),
	r(One, 52, 0, 55, 29, 56, 29, 0),
	r(Two, 45, 0, 36, 4, 40, 29, 0),
	r(Two, 45, 0, 41, 4, 45, 29, 0),
	r(Two, 45, 0, 43, 29, 45, 29, 0),
	r(Two, 45, 0, 44, 29, 45, 29, 0),
	r(Two, 45, 0, 47, 4, 53, 29, 1),
	r(Two, 45, 0, 49, 4, 53, 29, 0),
	r(Two, 45, 0, 49, 29, 53, 29, 1),
	r(Two, 45, 0, 50, 29, 53, 29, 1),
	r(Two, 45, 0, 52, 29, 53, 29, 0),
	r(Two, 45, 0, 60, 0, 61, 5, 1),
	r(Two, 45, 0, 63, 1, 64, 6, 1),
	r(Two, 46, 0, 37, 4, 41, 29, 0),
	r(Two, 46, 0, 40, 29, 41, 29, 0),
	r(Two, 46, 0, 42, 4, 46, 29, 0),
	r(Two, 46, 0, 44, 29, 46, 29, 0),
	r(Two, 46, 0, 45, 29, 46, 29, 0),
	r(Two, 46, 0, 48, 4, 54, 29, 1),
	r(Two, 46, 0, 50, 4, 54, 29, 0),
	r(Two, 46, 0, 50, 29, 54, 29, 1),
	r(Two, 46, 0, 51, 29, 54, 29, 1),
	r(Two, 46, 0, 53, 29, 54, 29, 0),
	r(Two, 46, 0, 61, 0, 62, 5, 1),
	r(Two, 46, 2, 36, 1, 37, 6, 1),
	r(Two, 46, 2, 41, 1, 43, 1, 1),
	r(Two, 46, 2, 42, 6, 43, 1, 0),
	r(Two, 46, 2, 47, 1, 51, 1, 1),
	r(Two, 46, 2, 48, 6, 51, 1, 0),
	r(Two, 46, 2, 50, 6, 51, 1, 0),
	r(Two, 46, 2, 61, 2, 62, 7, 1),
	r(Two, 47, 0, 35, 3, 39, 28, 0),
	r(Two, 47, 0, 35, 4, 39, 29, 0),
	r(Two, 47, 0, 38, 4, 42, 29, 0),
	r(Two, 47, 0, 40, 29, 42, 29, 0),
	r(Two, 47, 0, 41, 29, 42, 29, 0),
	r(Two, 47, 0, 43, 4, 47, 29, 0),
	r(Two, 47, 0, 45, 29, 47, 29, 0),
	r(Two, 47, 0, 46, 29, 47, 29, 0),
	r(Two, 47, 0, 49, 4, 55, 29, 1),
	r(Two, 47, 0, 51, 4, 55, 29, 0),
	r(Two, 47, 0, 51, 29, 55, 29, 1),
	r(Two, 47, 0, 52, 29, 55, 29, 1),
	r(Two, 47, 0, 54, 29, 55, 29, 0),
	r(Two, 47, 0, 62, 0, 63, 5, 1),
	r(Two, 48, 0, 35, 30, 40, 28, 1),
	r(Two, 48, 0, 36, 3, 40, 28, 0),
	r(Two, 48, 0, 36, 4, 40, 29, 0),
	r(Two, 48, 0, 39, 4, 43, 29, 0),
	r(Two, 48, 0, 41, 29, 43, 29, 0),
	r(Two, 48, 0, 42, 29, 43, 29, 0),
	r(Two, 48, 0, 44, 4, 48, 29, 0),
	r(Two, 48, 0, 46, 29, 48, 29, 0),
	r(Two, 48, 0, 47, 29, 48, 29, 0),
	r(Two, 48, 0, 50, 4, 56, 29, 1),
	r(Two, 48, 0, 52, 4, 56, 29, 0),
	r(Two, 48, 0, 52, 29, 56, 29, 1),
	r(Two, 48, 0, 53, 29, 56, 29, 1),
	r(Two, 48, 0, 55, 29, 56, 29, 0),
	r(Two, 48, 0, 63, 0, 64, 5, 1),
	r(Two, 49, 0, 36, 30, 41, 28, 1),
	r(Two, 49, 0, 37, 3, 41, 28, 0),
	r(Two, 49, 0, 37, 4, 41, 29, 0),
	r(Two, 49, 0, 40, 4, 44, 29, 0),
	r(Two, 49, 0, 42, 29, 44, 29, 0),
	r(Two, 49, 0, 43, 29, 44, 29, 0),
	r(Two, 49, 0, 45, 4, 49, 29, 0),
	r(Two, 49, 0, 47, 29, 49, 29, 0),
	r(Two, 49, 0, 48, 29, 49, 29, 0),
	r(Two, 49, 0, 51, 4, 57, 29, 1),
	r(Two, 49, 0, 53, 4, 57, 29, 0),
	r(Two, 49, 0, 53, 29, 57, 29, 1),
	r(Two, 49, 0, 54, 29, 57, 29, 1),
	r(Two, 49, 0, 56, 29, 57, 29, 0),
	r(Two, 49, 2, 36, 0, 41, 30, 1),
	r(Two, 49, 2, 37, 5, 41, 30, 0),
	r(Two, 49, 2, 39, 1, 41, 1, 1),
	r(Two, 49, 2, 40, 6, 41, 1, 0),
	r(Two, 49, 2, 44, 1, 46, 1, 1),
	r(Two, 49, 2, 45, 6, 46, 1, 0),
	r(Two, 49, 2, 50, 1, 54, 1, 1),
	r(Two, 49, 2, 51, 6, 54, 1, 0),
	r(Two, 49, 2, 53, 6, 54, 1, 0),
	r(Two, 50, 0, 37, 30, 42, 28, 1),
	r(Two, 50, 0, 38, 3, 42, 28, 0),
	r(Two, 50, 0, 38, 4, 42, 29, 0),
	r(Two, 50, 0, 41, 4, 45, 29, 0),
	r(Two, 50, 0, 43, 29, 45, 29, 0),
	r(Two, 50, 0, 44, 29, 45, 29, 0),
	r(Two, 50, 0, 46, 4, 50, 29, 0),
	r(Two, 50, 0, 48, 29, 50, 29, 0),
	r(Two, 50, 0, 49, 29, 50, 29, 0),
	r(Two, 50, 0, 52, 4, 58, 29, 1),
	r(Two, 50, 0, 54, 4, 58, 29, 0),
	r(Two, 50, 0, 54, 29, 58, 29, 1),
	r(Two, 50, 0, 55, 29, 58, 29, 1),
	r(Two, 50, 0, 57, 29, 58, 29, 0),
	r(Two, 50, 2, 37, 0, 42, 30, 1),
	r(Two, 50, 2, 38, 5, 42, 30, 0),
	r(Two, 50, 2, 40, 1, 42, 1, 1),
	r(Two, 50, 2, 41, 6, 42, 1, 0),
	r(Two, 50, 2, 45, 1, 47, 1, 1),
	r(Two, 50, 2, 46, 6, 47, 1, 0),
	r(Two, 50, 2, 51, 1, 55, 1, 1),
	r(Two, 50, 2, 52, 6, 55, 1, 0),
	r(Two, 50, 2, 54, 6, 55, 1, 0),
	r(Two, 51, 0, 38, 30, 43, 28, 1),
	r(Two, 51, 0, 39, 3, 43, 28, 0),
	r(Two, 51, 0, 39, 4, 43, 29, 0),
	r(Two, 51, 0, 42, 4, 46, 29, 0),
	r(Two, 51, 0, 44, 29, 46, 29, 0),
	r(Two, 51, 0, 45, 29, 46, 29, 0),
	r(Two, 51, 0, 47, 4, 51, 29, 0),
	r(Two, 51, 0, 49, 29, 51, 29, 0),
	r(Two, 51, 0, 50, 29, 51, 29, 0),
	r(Two, 51, 0, 53, 4, 59, 29, 1),
	r(Two, 51, 0, 55, 4, 59, 29, 0),
	r(Two, 51, 0, 55, 29, 59, 29, 1),
	r(Two, 51, 0, 56, 29, 59, 29, 1),
	r(Two, 51, 0, 58, 29, 59, 29, 0),
	r(Two, 51, 2, 38, 0, 43, 30, 1),
	r(Two, 51, 2, 39, 5, 43, 30, 0),
	r(Two, 51, 2, 41, 1, 43, 1, 1),
	r(Two, 51, 2, 42, 6, 43, 1, 0),
	r(Two, 51, 2, 46, 1, 48, 1, 1),
	r(Two, 51, 2, 47, 6, 48, 1, 0),
	r(Two, 51, 2, 52, 1, 56, 1, 1),
	r(Two, 51, 2, 53, 6, 56, 1, 0),
	r(Two, 51, 2, 55, 6, 56, 1, 0),
	r(Two, 52, 0, 36, 4, 38, 4, 1),
	r(Two, 52, 0, 39, 30, 44, 28, 1),
	r(Two, 52, 0, 40, 3, 44, 28, 0),
	r(Two, 52, 0, 40, 4, 44, 29, 0),
	r(Two, 52, 0, 43, 4, 47, 29, 0),
	r(Two, 52, 0, 45, 29, 47, 29, 0),
	r(Two, 52, 0, 46, 29, 47, 29, 0),
	r(Two, 52, 0, 48, 4, 52, 29, 0),
	r(Two, 52, 0, 50, 29, 52, 29, 0),
	r(Two, 52, 0, 51, 29, 52, 29, 0),
	r(Two, 52, 0, 54, 4, 60, 29, 1),
	r(Two, 52, 0, 56, 4, 60, 29, 0),
	r(Two, 52, 0, 56, 29, 60, 29, 1),
	r(Two, 52, 0, 57, 29, 60, 29, 1),
	r(Two, 52, 0, 59, 29, 60, 29, 0),
	r(Two, 53, 0, 37, 4, 40, 29, 0),
	r(Two, 53, 0, 39, 4, 40, 29, 1),
	r(Two, 53, 0, 41, 3, 45, 28, 0),
	r(Two, 53, 0, 41, 4, 45, 29, 0),
	r(Two, 53, 0, 44, 4, 48, 29, 0),
	r(Two, 53, 0, 46, 29, 48, 29, 0),
	r(Two, 53, 0, 47, 29, 48, 29, 0),
	r(Two, 53, 0, 49, 4, 53, 29, 0),
	r(Two, 53, 0, 51, 29, 53, 29, 0),
	r(Two, 53, 0, 52, 29, 53, 29, 0),
	r(Two, 53, 0, 55, 4, 61, 29, 1),
	r(Two, 53, 0, 57, 4, 61, 29, 0),
	r(Two, 53, 0, 57, 29, 61, 29, 1),
	r(Two, 53, 0, 58, 29, 61, 29, 1),
	r(Two, 54, 0, 36, 4, 41, 29, 1),
	r(Two, 54, 0, 38, 4, 41, 29, 0),
	r(Two, 54, 0, 40, 4, 41, 29, 1),
	r(Two, 54, 0, 42, 3, 46, 28, 0),
	r(Two, 54, 0, 42, 4, 46, 29, 0),
	r(Two, 54, 0, 45, 4, 49, 29, 0),
	r(Two, 54, 0, 47, 29, 49, 29, 0),
	r(Two, 54, 0, 48, 29, 49, 29, 0),
	r(Two, 54, 0, 50, 4, 54, 29, 0),
	r(Two, 54, 0, 52, 29, 54, 29, 0),
	r(Two, 54, 0, 53, 29, 54, 29, 0),
	r(Two, 54, 0, 56, 4, 59, 29, 0),
	r(Two, 54, 0, 58, 4, 62, 29, 0),
	r(Two, 54, 0, 58, 29, 59, 29, 0),
	r(Two, 55, 0, 37, 4, 42, 29, 1),
	r(Two, 55, 0, 39, 4, 42, 29, 0),
	r(Two, 55, 0, 40, 29, 42, 29, 1),
	r(Two, 55, 0, 41, 4, 42, 29, 1),
	r(Two, 55, 0, 43, 3, 47, 28, 0),
	r(Two, 55, 0, 43, 4, 47, 29, 0),
	r(Two, 55, 0, 46, 4, 50, 29, 0),
	r(Two, 55, 0, 48, 29, 50, 29, 0),
	r(Two, 55, 0, 49, 29, 50, 29, 0),
	r(Two, 55, 0, 51, 4, 55, 29, 0),
	r(Two, 55, 0, 53, 29, 55, 29, 0),
	r(Two, 55, 0, 54, 29, 55, 29, 0),
	r(Two, 55, 0, 57, 4, 59, 29, 0),
	r(Two, 55, 0, 59, 4, 63, 29, 0),
	r(Two, 56, 0, 38, 4, 43, 29, 1),
	r(Two, 56, 0, 40, 4, 43, 29, 0),
	r(Two, 56, 0, 40, 29, 43, 29, 1),
	r(Two, 56, 0, 41, 29, 43, 29, 1),
	r(Two, 56, 0, 42, 4, 43, 29, 1),
	r(Two, 56, 0, 44, 3, 48, 28, 0),
	r(Two, 56, 0, 44, 4, 48, 29, 0),
	r(Two, 56, 0, 47, 4, 51, 29, 0),
	r(Two, 56, 0, 49, 29, 51, 29, 0),
	r(Two, 56, 0, 50, 29, 51, 29, 0),
	r(Two, 56, 0, 52, 4, 56, 29, 0),
	r(Two, 56, 0, 54, 29, 56, 29, 0),
	r(Two, 56, 0, 55, 29, 56, 29, 0),
	r(Two, 56, 0, 60, 4, 64, 29, 0),
];
