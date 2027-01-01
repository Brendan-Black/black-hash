//! How fast each hash is, in MB/s: `cargo bench`, or `cargo bench -- sha256` for the hashes whose names contain that.
//!
//! Each figure is the best of several rounds, and a round measures everything once, so that another program running
//! for a moment slows one round and not one hash.

use std::hint::black_box;
use std::io::Write;
use std::time::{Duration, Instant};

use black_hash::{NoPrefilter, Sha1, Sha1Checked, Sha256};

const ROUNDS: usize = 15;
/// How long one measurement goes on, at the least.
const LONG_ENOUGH: Duration = Duration::from_millis(20);
const SIZES: [(&str, usize); 4] = [("64 B", 64), ("1 KiB", 1 << 10), ("64 KiB", 64 << 10), ("16 MiB", 16 << 20)];

/// A hash's name, and a function that hashes data with it and lets the digest go.
type Hash = (&'static str, fn(&[u8]));

const HASHES: [Hash; 4] = [
	("sha256", |data| {
		black_box(Sha256::digest(data));
	}),
	("sha1", |data| {
		black_box(Sha1::digest(data));
	}),
	("sha1-checked", |data| {
		black_box(Sha1Checked::digest(data).expect("noise is not an attack"));
	}),
	("sha1-checked-no-prefilter", |data| {
		let mut h = Sha1Checked::with_prefilter(NoPrefilter);
		h.update(data);
		black_box(h.finish().expect("noise is not an attack"));
	}),
];

/// Seeded xorshift bytes: the same every run.
fn noise(len: usize) -> Vec<u8> {
	let mut x = 1u64;
	(0..len)
		.map(|_| {
			x ^= x << 13;
			x ^= x >> 7;
			x ^= x << 17;
			(x >> 24) as u8
		})
		.collect()
}

/// Hash `data` again and again for [`LONG_ENOUGH`]: MB/s.
fn speed(hash: fn(&[u8]), data: &[u8]) -> f64 {
	// The clock is read once per batch, which is long beside the reading.
	let batch = (64 << 10) / data.len().min(64 << 10);
	let start = Instant::now();
	let mut hashed = 0;
	loop {
		for _ in 0..batch {
			hash(black_box(data));
		}
		hashed += batch * data.len();
		let took = start.elapsed();
		if took >= LONG_ENOUGH {
			return hashed as f64 / 1e6 / took.as_secs_f64();
		}
	}
}

fn main() -> std::io::Result<()> {
	// Cargo passes `--bench` itself; what isn't an option is a part of a name.
	let wanted: Vec<String> = std::env::args().skip(1).filter(|a| !a.starts_with('-')).collect();
	let hashes: Vec<Hash> = HASHES.into_iter().filter(|(name, _)| wanted.is_empty() || wanted.iter().any(|w| name.contains(w.as_str()))).collect();
	let data = noise(SIZES.iter().map(|(_, len)| *len).max().unwrap_or(0));
	let mut best = vec![[0f64; SIZES.len()]; hashes.len()];
	for _ in 0..ROUNDS {
		for ((_, hash), best) in hashes.iter().zip(&mut best) {
			for ((_, len), best) in SIZES.iter().zip(best) {
				*best = best.max(speed(*hash, &data[..*len]));
			}
		}
	}
	let mut out = std::io::stdout().lock();
	write!(out, "{:<28}", "MB/s")?;
	for (size, _) in SIZES {
		write!(out, "{size:>10}")?;
	}
	writeln!(out)?;
	for ((name, _), best) in hashes.iter().zip(&best) {
		write!(out, "{name:<28}")?;
		for speed in best {
			write!(out, "{speed:>10.0}")?;
		}
		writeln!(out)?;
	}
	Ok(())
}
