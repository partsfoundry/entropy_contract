# Changelog

Dates are UTC. One section per release, what changed and why, so a reader of the diff has the
sentence beside it.

## Unreleased

- `Refusal` implements `Display` and `core::error::Error`, so a caller can pass it on with `?`.
- `Refusal` derives `Hash`.
- `fill_with` lists its refusals under an Errors heading, and the examples use `?` in place of
  `unwrap`.
- The docs say operation where they said opcode, matching the `operation` reader.
- The manifest lists the files a package carries.
- `VERSION` is 1.0, `1 << 16`: the breaking part in bits 31:16 and the additions part, held at
  zero, in bits 15:0. Its documentation lists what the version covers.
- The operation is `Operation`, a one-byte type, and `GET` is `Operation::GET`. `operation`
  returns an `Operation`. `OperationOutOfRange` is gone, since no operation can be out of range.
- `request` takes an `Operation` and a `usize` count, and refuses a count of zero with
  `RequestError::ZeroCount` and a count above `MAXIMUM_BYTES` with
  `RequestError::CountPastMaximum`. It no longer clamps. A zero count's full answer read as
  `NO_ENTROPY`.
- `Request::decode` reads a request word and refuses a reserved bit, an unknown operation and a
  count out of range, each with its own `DecodeError`. It replaces `request_is_well_formed` and
  `requested_bytes`, which read a word that a service must refuse as if it were well formed.
- `MAXIMUM_BYTES` is a `usize`, and so is every byte count a function takes or returns. The reply
  words stay `u64`.
- `Refusal` is now `FillError`, and its `ShortReply` is now `WrongCount`, since `fill_with`
  refuses a reply longer than the request too. `FillError::NoService` carries the first reply
  word as `code`, the refusal code the kernel or the service sent.
- The documentation of `bring_up_failure` says it judges no reserved step.
- A step is `Step`, a one-byte type built like `Operation`, and the three `STEP_` constants are
  `Step` values. `bring_up_failure` takes a `Step` and returns the word, with no `Result`, and
  `StepOutOfRange` is gone, since no step can be out of range. The wire values stay the same: the
  step stays in bits 7:0 of the word.
- `reported_readiness` reads a report word back as `Readiness::Ready`, `Readiness::Failed` with the
  `Step`, or `None` for a word that is no report. A count word never reads as a failure.

## 0.1.0-pre.1

- First version.
- `request` and `bring_up_failure` return a `Result` and refuse an out-of-range opcode or step in a release build as well as a debug build, instead of panicking in one and accepting it in the other.

## BUGS

- The template's lag check guards the CI pin, not this file; a change that matters to a user of
  the crate belongs in a release line here.
