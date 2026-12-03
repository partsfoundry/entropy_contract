# entropy_contract

[![check](https://github.com/partsfoundry/entropy_contract/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/partsfoundry/entropy_contract/actions/workflows/ci.yml?query=branch%3Amain)
[![proofs](https://github.com/partsfoundry/entropy_contract/actions/workflows/proofs.yml/badge.svg?branch=main)](https://github.com/partsfoundry/entropy_contract/actions/workflows/proofs.yml?query=branch%3Amain)
[![license](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](https://github.com/partsfoundry/entropy_contract#license)
[![minimum Rust version](https://img.shields.io/badge/rust-1.88%2B-blue.svg)](https://github.com/partsfoundry/entropy_contract/blob/main/Cargo.toml)

> This crate moved to the module `moho_abi::entropy` in [nifeos/moho_abi](https://github.com/nifeos/moho_abi).
> This repository is archived, and no change lands here.

The words a client and an entropy service exchange to move random bytes, and the rules for reading
what comes back. `no_std`, no dependencies, no system calls of its own: the caller supplies the
`CALL`. A `CALL` is the kernel's synchronous message call, one word in and two words back, sent to
an endpoint: a capability that names the service. The service, its clients and any library that
wraps the call share this one definition, so they cannot drift. A backend is the driver for one
kind of random-number device.

## The contract

A `CALL` carries one request word and returns two reply words.

- Request: the operation in bits 63:56 (`OPERATION_SHIFT` is 56), the byte count in bits 7:0.
  There is one operation, `Operation::GET` (1), and a count runs from 1 to `MAXIMUM_BYTES` (8).
  Build a request with `request`, which refuses a count of zero with `RequestError::ZeroCount`
  and a larger count than one reply carries with `RequestError::CountPastMaximum`. It never
  clamps or masks a count. Bits 55:8 are reserved, and a client sends zero there.
- A service reads a request with `Request::decode`. It refuses a reserved bit, an operation other
  than `GET`, and a count of zero or above `MAXIMUM_BYTES`, each with its own `DecodeError`. The
  service answers a refused request with a refusal code in reply word 1: `UnknownOperation` for
  the operation, and `InvalidInput` for a reserved bit or a count out of range.
- Reply word 1: the count of valid bytes in word 2, from 0 to `MAXIMUM_BYTES`. A count of 0 is
  `NO_ENTROPY`: the service has none to give, and it never pads, repeats an earlier answer or
  substitutes a pseudo-random stand-in. A caller that receives no randomness must find out.
- Reply word 2: those bytes, little-endian, in the low bytes, and zeros above them. A caller must
  not read the rest of the word, which carries no entropy.
- A reply word 1 above `MAXIMUM_BYTES` is a refusal code, not a count. The contract asks the
  caller's kernel to report a failed `CALL` as a word above `MAXIMUM_BYTES`. A kernel that returns
  a small negative error number meets that, since each reads as an enormous unsigned value. Then
  `delivered_bytes` returns `None` for it, and a caller with no entropy capability finds out
  without a probe.
- Readiness: a service reports its bring-up on a second endpoint, its readiness endpoint, apart
  from the one clients call. It sends `READY` there only after it holds a first draw that is not
  all zero and, for a draw of at least `MAXIMUM_BYTES` bytes, not one value repeated (`readiness`
  decides). `READY` is 0x524E475550, `BRING_UP_FAILED` is 0xDEAD_0000_0000_0000 and `NO_ENTROPY`
  is 0. Otherwise it sends `BRING_UP_FAILED | step` (`bring_up_failure`), where the step is
  `STEP_NO_FIRST_BYTES` (0x10, the device never answered), `STEP_FIRST_ALL_ZERO` (0x11, every
  byte was zero) or `STEP_FIRST_ALL_SAME` (0x12, at least `MAXIMUM_BYTES` bytes, every one equal
  and nonzero). Each is a `Step`, a one-byte type, so a step always fits the low byte and
  `bring_up_failure` returns the word with no refusal. Steps 0x01 to 0x0f belong to each backend.
  This contract reserves steps 0x00 and 0x13 to 0xff for later shared steps and assigns none of
  them, and `bring_up_failure` does not judge them. Treating an all-zero first draw as a dead device
  is wrong with probability 2^-64 for an 8-byte draw down to 2^-2048 for a 256-byte one. For eight
  equal bytes it is 255 in 2^64 or less. Both errors are the safe way round. A program that
  receives a report word reads it with `reported_readiness`, which answers `Readiness::Ready`, a
  `Readiness::Failed` step, or `None` for a word that is no report.
- `INTERFACE_ID` (12) is this interface's number. No other interface takes it, and a format
  change is a new version, never a new number.
- `VERSION` is 1.0, the breaking part in bits 31:16 and the additions part in bits 15:0, which
  stays zero. It covers the request word, the one operation, the range of a count, the two reply
  words and the readiness report. Any change to them that a peer can see raises the breaking part,
  a new operation included, and is a breaking release of this crate. A program that speaks this
  interface declares the pair of `INTERFACE_ID` and `VERSION` in the note that lists its
  interfaces.
- A service builds its reply with `reply`: the count, then the delivered bytes little-endian in
  the low bytes of the word, with zeros above them.

## EXAMPLES

```rust
use entropy_contract::{
    MAXIMUM_BYTES, Operation, Request, copy_delivered_bytes, delivered_bytes, request,
};

// Stands in for the service: it answers with a count and a word of bytes.
fn service(request_word: u64) -> (u64, u64) {
    let asked = Request::decode(request_word).expect("a well-formed request");
    (asked.byte_count as u64, 0x0807_0605_0403_0201)
}

let mut key = [0u8; 20];
let mut filled = 0;
while filled < key.len() {
    let byte_count = (key.len() - filled).min(MAXIMUM_BYTES);
    let (first_reply_word, reply_word) = service(request(Operation::GET, byte_count)?);
    let delivered = delivered_bytes(first_reply_word).expect("the service answered");
    assert_ne!(delivered, 0, "a zero count is NO_ENTROPY: fail, do not retry");
    filled += copy_delivered_bytes(delivered, reply_word, &mut key[filled..]);
}
assert_eq!(MAXIMUM_BYTES, 8);
# Ok::<(), entropy_contract::RequestError>(())
```

`fill_with(out, call)` runs a stricter form of that loop, given a closure that performs the
`CALL`: an `FnMut(u64) -> (u64, u64)` that takes the request word and returns the two reply
words. It refuses a partial count because a caller filling a key must never hold fewer random
bytes than it asked for and believe otherwise. It returns `Ok(())` for an empty slice without
calling the closure. It returns `Err(FillError::NoService { code })` when a reply is not a
count, with that word as the code. It returns `Err(FillError::WrongCount { asked, delivered })`
when a reply carries a different count than the request asked for, a larger one included. A dry
device causes the second, so a caller can tell a missing grant from an empty source. `FillError`
is `#[non_exhaustive]`, so a `match` on it needs a wildcard arm. It implements `Display` and
`core::error::Error`.

A service answers one request by decoding it and building the reply. Here `draw` stands in for
the device, and `REFUSED` for the refusal code:

```rust
use entropy_contract::{MAXIMUM_BYTES, Operation, Request, reply, request};

const REFUSED: u64 = -256i64 as u64;

fn handle(request_word: u64, draw: &mut impl FnMut(&mut [u8])) -> (u64, u64) {
    let Ok(asked) = Request::decode(request_word) else {
        return (REFUSED, 0);
    };
    let mut bytes = [0u8; MAXIMUM_BYTES];
    draw(&mut bytes[..asked.byte_count]);
    reply(&bytes[..asked.byte_count])
}

let mut device = |out: &mut [u8]| out.fill(0xab);
assert_eq!(handle(request(Operation::GET, 3)?, &mut device), (3, 0x00ab_abab));
assert_eq!(handle(request(Operation::from(2), 3)?, &mut device), (REFUSED, 0));
# Ok::<(), entropy_contract::RequestError>(())
```

## What is proven

Nine Kani harnesses in `src/lib.rs` prove these properties, each within the stated bounds:

- A request is built exactly for a count one reply carries: for any operation and any count,
  `request` refuses zero with `ZeroCount` and a count above `MAXIMUM_BYTES` with
  `CountPastMaximum`. Otherwise its word carries the operation and the count and sets no reserved
  bit, and `Request::decode` reads back the count of a `GET`.
- Decoding accepts exactly the well-formed words: for any word, `Request::decode` refuses a set
  reserved bit first, then an operation other than `GET`, then a count of zero or above
  `MAXIMUM_BYTES`. It accepts every other word with its count.
- A copy writes only the delivered bytes: for any count, any reply word and any slice of up to 12
  bytes, `copy_delivered_bytes` writes the least of the count, `MAXIMUM_BYTES` and the slice
  length. It writes them in little-endian order and leaves every other byte alone.
- A fill succeeds exactly when every reply is full: for any slice of up to 17 bytes and any
  replies, `fill_with` asks for the remainder, at most `MAXIMUM_BYTES`, each time. It answers `Ok`
  exactly when every reply delivers the bytes it asked for, and then holds those bytes in order.
  Otherwise it refuses with `NoService`, carrying the word, exactly when the reply was not a
  count. It refuses with `WrongCount`, naming the asked and delivered counts, exactly when it was.
- A reply reads back as built: for any bytes up to 12, `reply` answers the count of the least of
  their number and `MAXIMUM_BYTES`. `delivered_bytes` accepts that count, `copy_delivered_bytes`
  returns the bytes in order, and every byte of the word above them is zero.
- A step sits in the low byte of its word: for any step, `bring_up_failure` answers a word that
  is neither `READY` nor a count, whose low byte is the step and whose other bits are those of
  `BRING_UP_FAILED`.
- A report word reads back exactly when it is one: for any step, `reported_readiness` reads
  `bring_up_failure` of it as that step failed, and it reads `READY` as ready. For any word, it
  answers a failure exactly when bits 63:8 are those of `BRING_UP_FAILED`, ready exactly for
  `READY`, and `None` for every other word.
- Readiness refuses a repeated first draw: for any first draw of up to 9 bytes, `readiness` names
  `STEP_FIRST_ALL_SAME` when the draw holds at least `MAXIMUM_BYTES` bytes of one nonzero value.
  It answers `READY` for every draw that is neither empty, zero nor such a repeat.
- Readiness is `READY` exactly when a byte of the first draw is nonzero: for any first draw of up
  to 4 bytes, `readiness` answers `READY` when at least one byte is nonzero. Otherwise it names
  `STEP_NO_FIRST_BYTES` for an empty draw or `STEP_FIRST_ALL_ZERO` for a draw of zeros.

The table gives each harness's full path, the property it proves and the falsification patch that
turns it red. `cargo kani list` prints the harnesses. A patch in `falsifications/` takes the name
`verification.<harness>.patch`.

| Harness | Property | Falsification patch |
|---|---|---|
| `verification::a_request_is_built_exactly_for_a_count_one_reply_carries` | a request is built exactly for a count one reply carries | `verification.a_request_is_built_exactly_for_a_count_one_reply_carries.patch` |
| `verification::decode_accepts_exactly_the_well_formed_words` | decoding accepts exactly the well-formed words | `verification.decode_accepts_exactly_the_well_formed_words.patch` |
| `verification::a_step_sits_in_the_low_byte_of_its_word` | a step sits in the low byte of its word | `verification.a_step_sits_in_the_low_byte_of_its_word.patch` |
| `verification::a_report_word_reads_back_exactly_when_it_is_one` | a report word reads back exactly when it is one | `verification.a_report_word_reads_back_exactly_when_it_is_one.patch` |
| `verification::copying_writes_exactly_the_delivered_bytes` | a copy writes only the delivered bytes | `verification.copying_writes_exactly_the_delivered_bytes.patch` |
| `verification::a_fill_succeeds_exactly_when_every_reply_is_full` | a fill succeeds exactly when every reply is full | `verification.a_fill_succeeds_exactly_when_every_reply_is_full.patch` |
| `verification::a_reply_reads_back_as_built` | a reply reads back as built | `verification.a_reply_reads_back_as_built.patch` |
| `verification::readiness_refuses_a_repeated_first_draw_of_at_least_eight_bytes` | readiness refuses a repeated first draw | `verification.readiness_refuses_a_repeated_first_draw_of_at_least_eight_bytes.patch` |
| `verification::readiness_is_reported_exactly_when_a_first_byte_is_nonzero` | readiness is `READY` exactly when a byte is nonzero | `verification.readiness_is_reported_exactly_when_a_first_byte_is_nonzero.patch` |

Every harness carries a falsification patch in `falsifications/`, a small defect that turns the
harness red. Unit tests and doctests cover the rest, among them that no byte count collides with a
kernel error.

## Building and testing

You need `git`, a Rust toolchain installed with [rustup](https://rustup.rs) and a C linker. The
proofs also need `patch`. Get the source and build from its top directory:

```sh
git clone https://github.com/partsfoundry/entropy_contract
cd entropy_contract
cargo test
rustup target add x86_64-unknown-none aarch64-unknown-none-softfloat riscv64imac-unknown-none-elf
cargo build --lib --target x86_64-unknown-none
cargo build --lib --target aarch64-unknown-none-softfloat
cargo build --lib --target riscv64imac-unknown-none-elf
```

The crate has no features and no dependencies, so a plain `cargo test` runs every unit test and
doctest.

### Running the proofs

Install Kani first: run `cargo install --locked
kani-verifier --version 0.68.0`, then `cargo kani setup`. Both need network access. `cargo
install` builds only Kani's small installer, about ten crates. Setup downloads Kani's release
bundle, about 140 megabytes, and the nightly Rust toolchain Kani is pinned to. It then holds
about 485 megabytes in `~/.kani` and 1.5 gigabytes in `~/.rustup`. On the host measured below,
from empty Cargo and rustup directories, the install took 5 seconds and setup 30. Release bundles
exist for x86_64 and aarch64 Linux and macOS, and not for Windows. Then run every harness:

```sh
cargo kani
```

The nine harnesses take about one minute and peak near 2.2 gigabytes of memory, as
`/usr/bin/time -v cargo kani` (Linux only; macOS has no `-v`) measured on a shared 80-core x86_64 host. Almost all of the time is
`a_fill_succeeds_exactly_when_every_reply_is_full`; each other harness takes seconds. To run one harness, give its full path, because
`--exact` refuses a bare name:

```sh
cargo kani --harness verification::a_reply_reads_back_as_built --exact
```

A passing run prints lines that look alarming and mean nothing. They are the `use of an unstable
feature` warning for `register_tool`, the `Found the following unsupported constructs` warning, and
many `aborting path on assume(false)` lines, which are paths Kani discards on purpose. The answer
is the last line, `Complete - 9 successfully verified harnesses, 0 failures, 9 total.`, and
`cargo kani` exits 0.

### Running one falsification patch

Each file in `falsifications/` applies a small defect that turns its harness red. Apply one,
confirm the proof fails, then undo it with the same patch reversed:

```sh
patch -p1 --no-backup-if-mismatch < falsifications/verification.readiness_is_reported_exactly_when_a_first_byte_is_nonzero.patch
cargo kani --harness verification::readiness_is_reported_exactly_when_a_first_byte_is_nonzero --exact
patch -R -p1 --no-backup-if-mismatch < falsifications/verification.readiness_is_reported_exactly_when_a_first_byte_is_nonzero.patch
```

`patch` may report `Hunk #1 succeeded at` a line number with an `offset`; that is harmless. The
failing run prints `Failed Checks: assertion failed: word == READY` and
`VERIFICATION:- FAILED`. It ends with `Complete - 0 successfully verified harnesses, 1 failures, 1
total.`, and `cargo kani` exits 1. Each patch's opening lines name the check it expects to fail.

## Using it

The project has not published this crate, and publishing is on hold. No release tag exists yet, so
there is no tag to name; the tag is pending. Depend on it by git, pinned to a commit of this repository's `main`
and never to a branch:

```toml
[dependencies]
entropy_contract = { git = "https://github.com/partsfoundry/entropy_contract", rev = "<full commit hash>" }
```

Once a pre-release tag exists, use `tag = "<that tag>"` in place of `rev`.

The service holds the random-number device. A client holds an endpoint that names no device, sends
a request word naming a byte count, and gets the bytes back in the reply words. The service
transforms no byte on the way, so the claim stays "these are the device's bytes".

## BUGS

- A client cannot tell an unknown operation from a dry source: both are answered `NO_ENTROPY`, and
  the reply has no room for a third answer.
- `readiness` reads an all-zero first draw as a dead device: wrong with probability 2^-64 to
  2^-2048 by source, and the safe way round. It reads a first draw of eight or more equal bytes the
  same way: wrong with probability at most 255 in 2^64 for eight bytes from a uniform source. It
  does not judge a shorter draw for repeats.
- Continuous health testing of the source is not part of this contract and is a decision the project still has to make. The checks are bring-up only.
- No request carries `VERSION`, and the service answers no query for the versions it serves, so a
  client built against another version is not refused at bind.

## Minimum Rust version

Rust 1.88. To check it, install the toolchain and its bare-metal targets, then run the tests and
all three bare-metal builds with `+1.88`:

```sh
rustup toolchain install 1.88 --profile minimal
rustup target add --toolchain 1.88 x86_64-unknown-none aarch64-unknown-none-softfloat riscv64imac-unknown-none-elf
cargo +1.88 test
cargo +1.88 build --lib --target x86_64-unknown-none
cargo +1.88 build --lib --target aarch64-unknown-none-softfloat
cargo +1.88 build --lib --target riscv64imac-unknown-none-elf
```

## License

Licensed under either of MIT (LICENSE-MIT) or Apache-2.0 (LICENSE-APACHE), at your option.
