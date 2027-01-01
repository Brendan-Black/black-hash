# black-hash

Hash functions with **no dependencies**: the two git names its objects with, with room for more. Works on any
platform; a sibling of [black-zlib](https://github.com/Brendan-Black/black-zlib) and
[black-serde](https://github.com/Brendan-Black/black-serde).

| Type | What it is |
| --- | --- |
| `Sha1` | SHA-1 (FIPS 180-4) |
| `Sha1Checked` | SHA-1 that detects the known collision attacks and refuses data built with them, as git hashes objects |
| `Sha256` | SHA-256 (FIPS 180-4) |

Each has `new`, `update`, `finish` and a one-call `digest`, and implements `io::Write`, so `io::copy` hashes a file of
any size. The `Hasher` trait covers all of them for code that takes any algorithm (a git object ID may be SHA-1 or
SHA-256). Its `finish` returns a `Result`: `Infallible` for the plain hashes, `Collision` for `Sha1Checked`.

```rust
use black_hash::{Sha1, Sha1Checked, Sha256};

let id = Sha1Checked::digest(b"blob 5\0hello")?; // git's object ID for "hello"
assert_eq!(Sha1::digest(b"blob 5\0hello"), id);
let id256 = Sha256::digest(b"blob 5\0hello");
```

## Collision detection

`Sha1Checked` detects the SHA-1 collision attacks git refuses, written from Marc Stevens, "Counter-cryptanalysis"
(CRYPTO 2013), and Marc Stevens and Dan Shumow, "Speeding up detection of SHA-1 collision attacks using unavoidable
attack conditions" (USENIX Security 2017). Every practical collision attack on SHA-1 (SHAttered in 2017, SHA-mbles in
2020) builds near-collision blocks along one of 32 known disturbance vectors. Each block is checked against them: for
each vector, the block an attacker would pair with this one is run from the state saved mid-compression, back to its
input and forward to its output. If its output equals this block's, the data is one half of an attack, and `finish`
returns `Err(Collision)`. The error carries the plain SHA-1 of all the data (`digest()`), which is what git prints in
its "SHA-1 appears to be part of a collision attack" error, and the byte offset of the first block that completes an
attack (`offset()`, a multiple of 64). Hashing goes on as plain SHA-1 after a detection.

Ordinary data gives exactly SHA-1's digest.

A pre-filter chooses which vectors are worth testing for each block. It changes no result, only the speed:

- `Ubc`, the default (`Sha1Checked::new()`): the unavoidable bit conditions of the 2017 paper, 372 relations between
  message bits, evaluated bit-sliced. About one block in twenty needs one extra compression.
- `NoPrefilter` (`Sha1Checked::with_prefilter(NoPrefilter)`): every block against all 32 vectors, about 33
  compressions per block. The reference the default is tested against.

`Prefilter` is sealed: a filter that wrongly drops a vector would let an attack through.

0.2.0 is a breaking change from 0.1: this is a clean rewrite, `Collision` now carries the plain digest and the offset
(0.1 carried a "hardened" digest, which git does not print), and `Prefilter`, `Ubc` and `NoPrefilter` are new.

## Speed

Software only for now, measured on one core of a Ryzen 9 9900X in 64 KiB pieces (`cargo bench`):

| | black-hash | For comparison |
| --- | --- | --- |
| `Sha1` | 1450 MB/s | `sha1sum` (SHA-NI): 2010 MB/s |
| `Sha1Checked` | 800 MB/s | `git hash-object`, the C original: 743 MB/s |
| `Sha1Checked<NoPrefilter>` | 23 MB/s | |
| `Sha256` | 650 MB/s | `sha256sum` (SHA-NI): 1910 MB/s |

The crate is `#![forbid(unsafe_code)]`. Hardware SHA (x86 SHA extensions, ARMv8 crypto) for `Sha1` and `Sha256` is
planned. It needs `std::arch` intrinsics, so it will be the crate's only `unsafe`: one module, chosen at run time
when the CPU has the instructions, with each block saying why it is sound. Collision detection can't use those
instructions, since it needs the states between steps.

## Adding an algorithm

A new algorithm is a module with its type, `new`/`update`/`finish`/`digest`, and impls of `Hasher`, `Default` and
`io::Write`. A Merkle-Damgård hash with 64-byte blocks (as SHA-1 and SHA-256 are) reuses `block::Blocks` for the
buffering and padding. One with 128-byte blocks (SHA-512) needs that generalized over the block size and length
field. Other designs (BLAKE3) bring their own.

## Tests

`cargo test` runs everywhere:
- the FIPS 180 examples, whole and fed in pieces
- the SHAttered and SHA-mbles collision pairs in `tests/data`: both halves refused with the plain digest and the
  block's offset, after more data too; not refused behind a prefix, or with a byte of the colliding block changed
- the same results with the `Ubc` pre-filter as with `NoPrefilter`, and the bit-sliced filter against a plain
  reading of its table
- random messages in random pieces against SHA-1 and SHA-256 written out as the standard states them (`tests/plain.rs`)
- the disturbance vectors against SHA-1's message expansion and the published spot values

`tests/tools_crosscheck.rs` also checks against the system's `sha1sum` and `sha256sum`, and against git's object IDs
in SHA-1 and SHA-256 repositories. Each part skips itself where its tool isn't installed.

## License

MIT. See [LICENSE](LICENSE).
