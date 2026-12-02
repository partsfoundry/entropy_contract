//! The entropy contract (entropy is a capability): the request and reply that carry random bytes
//! out of the entropy service, defined once for the service, its clients and their tests.
//!
//! One process, the service, holds the entropy device. A client holds an endpoint, a capability
//! that names the service and no device, and `CALL`s it: the kernel's synchronous message call,
//! one word in and two words back. The client sends a byte count and gets the bytes in the reply
//! words, at most [`MAXIMUM_BYTES`] per round trip. There is no shared page, although bulk data
//! usually travels in one, because random bytes are worth exactly that nobody else has seen them.
//! No byte is transformed, so the claim stays "these are the device's bytes". A backend is the
//! driver for one kind of random-number device.
//!
//! The interface number is [`INTERFACE_ID`] (12) and the version is [`VERSION`] (1.0).
//!
//! # Examples
//!
//! A service answers one request by decoding it and building the reply. A request that
//! [`Request::decode`] refuses gets a refusal code in the first reply word instead. Here `draw`
//! stands in for the device, and `REFUSED` for the code:
//!
//! ```
//! use entropy_contract::{MAXIMUM_BYTES, Operation, Request, reply, request};
//!
//! const REFUSED: u64 = -256i64 as u64;
//!
//! fn handle(request_word: u64, draw: &mut impl FnMut(&mut [u8])) -> (u64, u64) {
//!     let Ok(asked) = Request::decode(request_word) else {
//!         return (REFUSED, 0);
//!     };
//!     let mut bytes = [0u8; MAXIMUM_BYTES];
//!     draw(&mut bytes[..asked.byte_count]);
//!     reply(&bytes[..asked.byte_count])
//! }
//!
//! let mut device = |out: &mut [u8]| out.fill(0xab);
//! assert_eq!(handle(request(Operation::GET, 3)?, &mut device), (3, 0x00ab_abab));
//! assert_eq!(handle(request(Operation::from(2), 3)?, &mut device), (REFUSED, 0));
//! assert_eq!(handle(request(Operation::GET, 3)? | (1 << 8), &mut device), (REFUSED, 0));
//! # Ok::<(), entropy_contract::RequestError>(())
//! ```

//! # BUGS
//!
//! - An all-zero first draw is read as a dead device ([`readiness`]): wrong with probability
//!   2^-64 to 2^-2048 by source, and the safe way round. A first draw of eight or more equal
//!   nonzero bytes is read the same way: wrong with probability at most 255 in 2^64 from a uniform
//!   source.
//! - Continuous health testing of the source is not part of this contract and is a decision the
//!   project still has to make. The checks are bring-up only.
//! - No request carries [`VERSION`], and the service answers no query for the versions it serves,
//!   so a client built against another version is not refused at bind.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeExample;

/// The most bytes one request can carry: the reply's second word.
///
/// A `CALL` replies with two words. The first is the count, so the bytes get exactly one word.
/// [`request`] refuses a larger count, and a caller that wants more bytes loops; [`fill_with`]
/// does.
pub const MAXIMUM_BYTES: usize = 8;

/// Where a request packs its operation: bits 63:56 of the first `CALL` word.
pub const OPERATION_SHIFT: u32 = 56;

/// The protocol's version, 1.0: the breaking part in bits 31:16 and the additions part in bits
/// 15:0, which stays zero.
///
/// The version covers every number a peer compiles in: the request word (the operation in bits
/// 63:56, the reserved bits 55:8 and the byte count in bits 7:0), the one operation
/// [`Operation::GET`], the range of a count, the two reply words and the readiness report
/// ([`READY`], [`BRING_UP_FAILED`] and the shared steps). Any change to them that a peer can see
/// raises the breaking part, a new operation included, and is a breaking release of this crate. A
/// program declares the version beside [`INTERFACE_ID`]. No peer checks it at bind yet (see this
/// crate's `BUGS`).
pub const VERSION: u32 = 1 << 16;

/// This interface's number: 12, naming the entropy service request and reply.
///
/// The number is this interface's for good. No other interface takes it, and a format change is a
/// new version, never a new number. A program that speaks this interface declares the pair of
/// this id and [`VERSION`] in the note that lists its interfaces.
pub const INTERFACE_ID: u64 = 12;

/// An operation of the entropy protocol: the opcode in bits 63:56 of a request word.
///
/// A value this crate does not name survives [`operation`] and [`From<u8>`], so a service can
/// refuse it as unknown.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Operation(u8);

impl Operation {
    /// Give me this many random bytes, from 1 to [`MAXIMUM_BYTES`]. The only operation.
    pub const GET: Self = Self(1);
}

impl From<u8> for Operation {
    fn from(opcode: u8) -> Self {
        Self(opcode)
    }
}

impl From<Operation> for u8 {
    fn from(operation: Operation) -> u8 {
        operation.0
    }
}

impl From<Operation> for u64 {
    fn from(operation: Operation) -> u64 {
        operation.0 as u64
    }
}

/// Build a request word: the operation and the byte count the client wants.
///
/// A client never sends a zero count: its full answer would read as [`NO_ENTROPY`]. A service
/// answers one with the `InvalidInput` refusal code.
///
/// # Errors
///
/// - [`RequestError::ZeroCount`] for a count of zero.
/// - [`RequestError::CountPastMaximum`] for a count above [`MAXIMUM_BYTES`], which one reply
///   cannot carry. A caller that wants more bytes asks again, as [`fill_with`] does.
///
/// # Examples
///
/// ```
/// use entropy_contract::{MAXIMUM_BYTES, Operation, RequestError, request};
///
/// assert_eq!(request(Operation::GET, 3), Ok(0x0100_0000_0000_0003));
/// assert_eq!(request(Operation::GET, 0), Err(RequestError::ZeroCount));
/// assert!(request(Operation::GET, MAXIMUM_BYTES + 1).is_err());
/// ```
pub const fn request(operation: Operation, byte_count: usize) -> Result<u64, RequestError> {
    if byte_count == 0 {
        return Err(RequestError::ZeroCount);
    }
    if byte_count > MAXIMUM_BYTES {
        return Err(RequestError::CountPastMaximum { byte_count });
    }
    Ok(pack_request(operation, byte_count as u8))
}

/// Why [`request`] built no word.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RequestError {
    /// The count was zero. A client never asks for nothing.
    ZeroCount,
    /// The count was above [`MAXIMUM_BYTES`], more than one reply carries.
    #[non_exhaustive]
    CountPastMaximum {
        /// The count the caller asked for.
        byte_count: usize,
    },
}

impl core::fmt::Display for RequestError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            RequestError::ZeroCount => formatter.write_str("a request asks for at least one byte"),
            RequestError::CountPastMaximum { byte_count } => write!(
                formatter,
                "a request for {byte_count} bytes asks for more than the {MAXIMUM_BYTES} a reply \
                 carries"
            ),
        }
    }
}

impl core::error::Error for RequestError {}

/// Pack a request word from an operation and a count that is known to be in range.
const fn pack_request(operation: Operation, byte_count: u8) -> u64 {
    ((operation.0 as u64) << OPERATION_SHIFT) | byte_count as u64
}

/// Bits 55:8 of a request word: reserved, sent as zero.
const RESERVED_REQUEST_BITS: u64 = ((1u64 << OPERATION_SHIFT) - 1) & !0xff;

/// The operation of a request word: bits 63:56, whatever the rest of the word holds.
/// [`Request::decode`] is the reader that refuses a malformed word.
///
/// # Examples
///
/// ```
/// use entropy_contract::{Operation, operation, request};
///
/// assert_eq!(operation(request(Operation::GET, 4)?), Operation::GET);
/// # Ok::<(), entropy_contract::RequestError>(())
/// ```
#[must_use]
pub const fn operation(request_word: u64) -> Operation {
    Operation((request_word >> OPERATION_SHIFT) as u8)
}

/// A request word a service accepts: [`Operation::GET`] and a count from 1 to
/// [`MAXIMUM_BYTES`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Request {
    /// The operation, [`Operation::GET`].
    pub operation: Operation,
    /// How many bytes the client asks for, from 1 to [`MAXIMUM_BYTES`].
    pub byte_count: usize,
}

impl Request {
    /// Read a request word, refusing one a service does not answer with bytes.
    ///
    /// A service answers a refused word with a refusal code in the first reply word:
    /// `UnknownOperation` for an operation this contract does not define, and `InvalidInput` for a
    /// reserved bit or a count out of range. Every refusal code reads as a word above
    /// [`MAXIMUM_BYTES`], so [`delivered_bytes`] tells it from a count.
    ///
    /// # Errors
    ///
    /// The checks run in this order, and the first that fails is the refusal:
    ///
    /// - [`DecodeError::ReservedBitsSet`] when any of bits 55:8 is set. Refusing what is not
    ///   defined, rather than ignoring it, leaves those bits free for a later version.
    /// - [`DecodeError::UnknownOperation`] when the operation is not [`Operation::GET`].
    /// - [`DecodeError::CountOutOfRange`] when the count is zero or above [`MAXIMUM_BYTES`].
    ///
    /// # Examples
    ///
    /// ```
    /// use entropy_contract::{DecodeError, Operation, Request, request};
    ///
    /// let asked = Request::decode(request(Operation::GET, 5)?)?;
    /// assert_eq!((asked.operation, asked.byte_count), (Operation::GET, 5));
    /// assert!(matches!(
    ///     Request::decode(request(Operation::GET, 5)? | (1 << 8)),
    ///     Err(DecodeError::ReservedBitsSet { .. })
    /// ));
    /// assert!(matches!(
    ///     Request::decode((1 << 56) | 200),
    ///     Err(DecodeError::CountOutOfRange { .. })
    /// ));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub const fn decode(request_word: u64) -> Result<Self, DecodeError> {
        let reserved_bits = request_word & RESERVED_REQUEST_BITS;
        if reserved_bits != 0 {
            return Err(DecodeError::ReservedBitsSet { reserved_bits });
        }
        let operation = operation(request_word);
        if operation.0 != Operation::GET.0 {
            return Err(DecodeError::UnknownOperation { operation });
        }
        let byte_count = (request_word & 0xff) as u8;
        if byte_count == 0 || byte_count as usize > MAXIMUM_BYTES {
            return Err(DecodeError::CountOutOfRange { byte_count });
        }
        Ok(Self {
            operation,
            byte_count: byte_count as usize,
        })
    }
}

/// Why [`Request::decode`] refused a request word.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DecodeError {
    /// A bit of 55:8, which the contract reserves, is set.
    #[non_exhaustive]
    ReservedBitsSet {
        /// The reserved bits of the word, with every other bit clear.
        reserved_bits: u64,
    },
    /// The operation is one this contract does not define.
    #[non_exhaustive]
    UnknownOperation {
        /// The operation the word carries.
        operation: Operation,
    },
    /// The count is zero or above [`MAXIMUM_BYTES`].
    #[non_exhaustive]
    CountOutOfRange {
        /// The count the word carries.
        byte_count: u8,
    },
}

impl core::fmt::Display for DecodeError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            DecodeError::ReservedBitsSet { reserved_bits } => write!(
                formatter,
                "the request word sets reserved bits {reserved_bits:#x}"
            ),
            DecodeError::UnknownOperation { operation } => write!(
                formatter,
                "the request word carries operation {}, which the entropy contract does not define",
                operation.0
            ),
            DecodeError::CountOutOfRange { byte_count } => write!(
                formatter,
                "the request word asks for {byte_count} bytes, outside 1 to {MAXIMUM_BYTES}"
            ),
        }
    }
}

impl core::error::Error for DecodeError {}

/// The word the entropy service SENDs on its readiness endpoint once the device is up and its
/// first bytes are in hand. ASCII `RNGUP` when the number is written in hex (`0x52_4E_47_55_50`),
/// most significant byte first. A dump of the word in little-endian memory order reads
/// `50 55 47 4e 52`.
///
/// A bring-up failure reports [`BRING_UP_FAILED`]` | step` instead, a shape any driver can share
/// for its own bring-up report. "Its first bytes are in hand" is a claim about the bytes, not
/// about the handshake. A service holding nothing, or a bufferful of zeros, must not send it, and
/// [`readiness`] makes the claim.
pub const READY: u64 = 0x_52_4E_47_55_50;

/// The word a bring-up failure reports instead of [`READY`], with the step that failed in its low
/// byte: `0xDEAD_0000_0000_0000 | step`.
///
/// It lives here rather than in each driver because it is the other half of the readiness
/// contract. A reader decoding a report word should not have to find the literal in each driver.
pub const BRING_UP_FAILED: u64 = 0xDEAD_0000_0000_0000;

/// A bring-up step: the byte in bits 7:0 of a [`BRING_UP_FAILED`] report word.
///
/// Any byte converts with [`From<u8>`], so a backend can name a step of its own (`0x01..=0x0f`)
/// and a reader can hold a step this crate does not name. The type holds one byte, so a step that
/// does not fit the low byte of a report word cannot be built.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Step(u8);

impl From<u8> for Step {
    fn from(step: u8) -> Self {
        Self(step)
    }
}

impl From<Step> for u8 {
    fn from(step: Step) -> u8 {
        step.0
    }
}

impl From<Step> for u64 {
    fn from(step: Step) -> u64 {
        step.0 as u64
    }
}

/// The service asked and got nothing at all: the device never answered inside the driver's own
/// bound. A dry source, an absent one, or a register window that reads as nothing.
///
/// Steps `0x01..=0x0f` are each backend's own, so the shared steps start at `0x10` and cannot
/// collide with them. This contract reserves step `0x00` and steps `0x13..=0xff` for later
/// shared steps and assigns none of them.
pub const STEP_NO_FIRST_BYTES: Step = Step(0x10);

/// The service asked, was answered, and every byte of the answer was zero. See [`readiness`] for
/// why that is treated as a dead device rather than as randomness.
pub const STEP_FIRST_ALL_ZERO: Step = Step(0x11);

/// The service asked, was answered, and the answer was one nonzero value repeated: at least
/// [`MAXIMUM_BYTES`] bytes, every one equal to the first.
///
/// A source stuck on a latched value is the other way a generator fails at start, and it passes a
/// check that only looks for a nonzero byte. See [`readiness`].
pub const STEP_FIRST_ALL_SAME: Step = Step(0x12);

/// Build a bring-up failure's report word from the step that failed: [`BRING_UP_FAILED`] with the
/// step in bits 7:0.
///
/// A [`Step`] holds one byte, so every step fits and the word always decodes as that step. The
/// function judges no step. It builds a word for a reserved step (`0x00` or `0x13..=0xff`) as it
/// does for an assigned one, so a backend that reports a reserved step breaks the contract and no
/// check here catches it.
///
/// # Examples
///
/// ```
/// use entropy_contract::{BRING_UP_FAILED, STEP_FIRST_ALL_ZERO, Step, bring_up_failure};
///
/// assert_eq!(bring_up_failure(STEP_FIRST_ALL_ZERO), BRING_UP_FAILED | 0x11);
/// assert_eq!(bring_up_failure(Step::from(0xff)), BRING_UP_FAILED | 0xff);
/// ```
pub const fn bring_up_failure(step: Step) -> u64 {
    BRING_UP_FAILED | step.0 as u64
}

/// What a report word says about a service's bring-up: it is ready, or it failed at a step.
///
/// [`reported_readiness`] reads a word into this type. A word that is neither is not a report, and
/// the reader answers `None` for it.
///
/// A later version may add a state, so a caller matches with a final arm and treats a state it does
/// not know as not ready.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Readiness {
    /// The word is [`READY`].
    Ready,
    /// The word is [`BRING_UP_FAILED`] with this step in bits 7:0.
    Failed(Step),
}

/// Read a report word back: ready, a failed step, or neither.
///
/// The answer is [`Readiness::Ready`] for [`READY`] alone, and [`Readiness::Failed`] with the step
/// for a word whose bits 63:8 are those of [`BRING_UP_FAILED`], whatever the step. Any other word
/// is not a report, so the answer is `None`; a count word, for one, never reads as a failure. The
/// reader judges no step, as [`bring_up_failure`] judges none: a reserved step reads back as the
/// step it names.
///
/// # Examples
///
/// ```
/// use entropy_contract::{
///     READY, Readiness, STEP_FIRST_ALL_ZERO, bring_up_failure, readiness, reported_readiness,
/// };
///
/// assert_eq!(reported_readiness(READY), Some(Readiness::Ready));
/// assert_eq!(
///     reported_readiness(bring_up_failure(STEP_FIRST_ALL_ZERO)),
///     Some(Readiness::Failed(STEP_FIRST_ALL_ZERO)),
/// );
/// assert_eq!(reported_readiness(readiness([0, 0, 0, 7, 0])), Some(Readiness::Ready));
/// assert_eq!(reported_readiness(8), None);
/// ```
pub const fn reported_readiness(report_word: u64) -> Option<Readiness> {
    if report_word == READY {
        Some(Readiness::Ready)
    } else if report_word >> 8 == BRING_UP_FAILED >> 8 {
        Some(Readiness::Failed(Step(report_word as u8)))
    } else {
        None
    }
}

/// Decide what a service may say about itself, given the first bytes it drew.
///
/// The answer is [`READY`] only when the draw holds a nonzero byte and is not one value repeated.
/// Otherwise it is a [`bring_up_failure`] naming which of the three shared steps failed. Every
/// backend calls this rather than composing the word itself.
///
/// `first_bytes` is an iterator because backends hold their first draw in different places. An
/// empty iterator is [`STEP_NO_FIRST_BYTES`], a different answer from a bufferful of zeros, which
/// is [`STEP_FIRST_ALL_ZERO`]. A draw of at least [`MAXIMUM_BYTES`] bytes that repeats one nonzero
/// value is [`STEP_FIRST_ALL_SAME`]. A shorter draw is not judged for repeats, since two equal
/// bytes out of two are common for a working source. This is a start-up check, not a continuous
/// health test. Refusing these draws is a deliberate correctness claim about a random variable;
/// see this crate's `BUGS`.
///
/// # Examples
///
/// ```
/// use entropy_contract::{
///     READY, STEP_FIRST_ALL_SAME, STEP_FIRST_ALL_ZERO, STEP_NO_FIRST_BYTES, bring_up_failure,
///     readiness,
/// };
///
/// // A device that answered with real bytes.
/// assert_eq!(readiness([0, 0, 0, 7, 0]), READY);
///
/// // A device that answered with nothing, and one that answered with zeros. Two different
/// // failures, and the report word says which.
/// assert_eq!(readiness([]), bring_up_failure(STEP_NO_FIRST_BYTES));
/// assert_eq!(readiness([0; 32]), bring_up_failure(STEP_FIRST_ALL_ZERO));
/// assert_ne!(readiness([0; 32]), READY);
///
/// // A source stuck on one nonzero value answered, and answered the same thing eight times.
/// assert_eq!(readiness([0xff; 8]), bring_up_failure(STEP_FIRST_ALL_SAME));
///
/// // A draw held in a slice is passed as an iterator of its bytes.
/// let draw: &[u8] = &[0x3c, 0x91, 0x07];
/// assert_eq!(readiness(draw.iter().copied()), READY);
/// ```
pub fn readiness(first_bytes: impl IntoIterator<Item = u8>) -> u64 {
    let mut first = 0;
    let mut count = 0usize;
    let mut all_same = true;
    let mut any_nonzero = false;
    for byte in first_bytes {
        if count == 0 {
            first = byte;
        } else if byte != first {
            all_same = false;
        }
        any_nonzero |= byte != 0;
        count = count.saturating_add(1);
    }
    if count == 0 {
        bring_up_failure(STEP_NO_FIRST_BYTES)
    } else if !any_nonzero {
        bring_up_failure(STEP_FIRST_ALL_ZERO)
    } else if all_same && count >= MAXIMUM_BYTES {
        bring_up_failure(STEP_FIRST_ALL_SAME)
    } else {
        READY
    }
}

/// The reply's first word when the service has no entropy to give. Zero bytes delivered, and the
/// second word is meaningless.
///
/// The service sends this rather than padding, repeating an earlier answer, or substituting a
/// pseudo-random stand-in. A caller that cannot be given randomness must find out, because the
/// alternative is a silent degradation that no caller should have to guess at.
pub const NO_ENTROPY: u64 = 0;

/// Read a reply's first word.
///
/// `Some(count)` when the entropy service answered, with `count` the number of valid low bytes in
/// the second word (0 means [`NO_ENTROPY`]). `None` for every word above [`MAXIMUM_BYTES`]: no
/// reply carries such a count, so the word is a refusal code, the kernel's or the service's.
///
/// The rule this rests on is the caller's. The kernel it runs on must report every failure of a
/// `CALL` as a word above [`MAXIMUM_BYTES`]. A kernel that returns a small negative error number
/// meets it, since each reads as an enormous `u64`, and then a caller holding no entropy
/// capability finds out without a probe.
///
/// # Examples
///
/// A count and a kernel error cannot be confused, and "none to give" is a third answer:
///
/// ```
/// use entropy_contract::{MAXIMUM_BYTES, NO_ENTROPY, delivered_bytes};
///
/// // Every count the service can send.
/// for byte_count in 0..=MAXIMUM_BYTES {
///     assert_eq!(delivered_bytes(byte_count as u64), Some(byte_count));
/// }
/// // A small negative error number reads as an enormous u64, so none can be read as a count.
/// assert_eq!(delivered_bytes(-4i64 as u64), None); // an empty slot: no entropy capability
///
/// // And "the service has none to give" is a third answer, distinct from both.
/// assert_eq!(delivered_bytes(NO_ENTROPY), Some(0));
/// ```
#[must_use]
pub const fn delivered_bytes(first_reply_word: u64) -> Option<usize> {
    if first_reply_word <= MAXIMUM_BYTES as u64 {
        Some(first_reply_word as usize)
    } else {
        None
    }
}

/// Copy `byte_count` delivered bytes out of a reply's second word into `out`, returning how many
/// landed: the least of `byte_count`, [`MAXIMUM_BYTES`] and the length of `out`.
///
/// Little-endian, and only the low `byte_count` bytes are meaningful. The rest of the word is
/// zero: a service puts nothing but zeros past the delivered bytes (see [`reply`]). Those bytes
/// carry no entropy, so a caller that read them would be mixing zeros into a key and believing
/// otherwise. The returned count is the result: a caller that ignores it has filled less than it
/// thinks.
///
/// # Examples
///
/// A reply is eight bytes, so filling anything larger is a loop: a twenty-byte key is three round
/// trips, the last one short.
///
/// ```
/// use entropy_contract::{
///     MAXIMUM_BYTES, Operation, Request, copy_delivered_bytes, delivered_bytes, request,
/// };
///
/// // Stands in for the `CALL`, whose service decodes the request word the same way.
/// fn service(request_word: u64) -> (u64, u64) {
///     let asked = Request::decode(request_word).expect("a well-formed request");
///     (asked.byte_count as u64, 0x0807_0605_0403_0201)
/// }
///
/// let mut key = [0u8; 20];
/// let mut filled = 0;
/// let mut round_trips = 0;
/// while filled < key.len() {
///     let byte_count = (key.len() - filled).min(MAXIMUM_BYTES);
///     let (first_reply_word, reply_word) = service(request(Operation::GET, byte_count)?);
///     round_trips += 1;
///     let delivered = delivered_bytes(first_reply_word).expect("a count, not a refusal");
///     assert_ne!(delivered, 0, "a zero count is NO_ENTROPY: fail, do not retry");
///     filled += copy_delivered_bytes(delivered, reply_word, &mut key[filled..]);
/// }
/// assert_eq!(round_trips, 3); // 8 + 8 + 4, because MAXIMUM_BYTES is 8
/// assert_eq!(&key[16..], &[0x01, 0x02, 0x03, 0x04]);
/// # Ok::<(), entropy_contract::RequestError>(())
/// ```
#[must_use]
pub fn copy_delivered_bytes(byte_count: usize, reply_word: u64, out: &mut [u8]) -> usize {
    let copied = byte_count.min(MAXIMUM_BYTES).min(out.len());
    out[..copied].copy_from_slice(&reply_word.to_le_bytes()[..copied]);
    copied
}

/// Build a reply from the bytes a service delivers: the count and the word that carries them.
///
/// At most [`MAXIMUM_BYTES`] bytes are delivered, and any beyond that are left out. The word holds
/// them little-endian in its low bytes and zeros above, and a service puts nothing else in the
/// word: bytes past the delivered count are zero, so a reply never carries a byte the client did
/// not ask for, and none that another client could be handed. Reading the pair back with
/// [`delivered_bytes`] and [`copy_delivered_bytes`] yields the delivered bytes, so a service and
/// its tests make the reply with the same function the client reads it with.
///
/// # Examples
///
/// ```
/// use entropy_contract::{copy_delivered_bytes, delivered_bytes, reply};
///
/// let (first_reply_word, reply_word) = reply(&[1, 2, 3]);
/// assert_eq!((first_reply_word, reply_word), (3, 0x0003_0201));
///
/// let mut out = [0u8; 8];
/// let byte_count = delivered_bytes(first_reply_word).expect("a count");
/// assert_eq!(copy_delivered_bytes(byte_count, reply_word, &mut out), 3);
/// assert_eq!(out[..3], [1, 2, 3]);
/// ```
#[must_use]
pub fn reply(delivered: &[u8]) -> (u64, u64) {
    let count = delivered.len().min(MAXIMUM_BYTES);
    let mut bytes = [0u8; MAXIMUM_BYTES];
    bytes[..count].copy_from_slice(&delivered[..count]);
    (count as u64, u64::from_le_bytes(bytes))
}

/// Why [`fill_with`] gave up. The two refusals call for different fixes, so they are told apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FillError {
    /// A reply's first word was not a count (see [`delivered_bytes`]). No service answered with
    /// bytes: the caller holds no entropy capability, the endpoint is gone, or the service refused
    /// the request.
    #[non_exhaustive]
    NoService {
        /// The first reply word: the refusal code, the kernel's or the service's, as a
        /// two's-complement `u64`.
        code: u64,
    },
    /// A reply carried a count other than the one asked for. A count below it, zero included
    /// ([`NO_ENTROPY`]), means the service is dry. A count above it breaks the contract.
    WrongCount {
        /// The byte count the request asked for.
        asked: usize,
        /// The byte count the reply delivered.
        delivered: usize,
    },
}

impl core::fmt::Display for FillError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            FillError::NoService { code } => write!(
                formatter,
                "no entropy service answered the request (code {})",
                *code as i64
            ),
            FillError::WrongCount { asked, delivered } => write!(
                formatter,
                "the entropy service delivered {delivered} bytes where {asked} were asked for"
            ),
        }
    }
}

impl core::error::Error for FillError {}

/// Fill `out` with random bytes, one request at a time, refusing a reply of the wrong count.
/// `call` is the `CALL` on the entropy endpoint: it takes a request word and returns the two
/// reply words.
///
/// The function asks for [`MAXIMUM_BYTES`] at a time and the remainder last. The `CALL` is a
/// parameter so this crate makes no syscall, and the caller passes a real one.
///
/// A partial count is refused because a caller filling a key must never hold fewer random bytes
/// than it asked for and believe otherwise. A caller that can use a partial count calls
/// [`copy_delivered_bytes`] itself, as the loop in the crate's README does. An empty `out`
/// returns `Ok(())` without calling `call`.
///
/// # Errors
///
/// - [`FillError::NoService`] when a reply's first word is not a count. It carries that word.
/// - [`FillError::WrongCount`] when a reply delivers other than the bytes asked for.
///
/// After a refusal `out` is unspecified and must not be used.
///
/// # Examples
///
/// ```
/// use entropy_contract::{FillError, Request, fill_with};
///
/// let mut key = [0u8; 20];
/// let mut calls = 0;
/// let filled = fill_with(&mut key, |request_word| {
///     calls += 1;
///     let asked = Request::decode(request_word).expect("a well-formed request");
///     (asked.byte_count as u64, 0x0807_0605_0403_0201)
/// });
/// assert_eq!(filled, Ok(()));
/// assert_eq!(calls, 3); // 8 + 8 + 4
/// assert_eq!(key[16..], [1, 2, 3, 4]);
/// // A dry service answers a count of zero, and the fill refuses.
/// let mut out = [0u8; 4];
/// let dry = fill_with(&mut out, |_| (0, 0));
/// assert_eq!(dry, Err(FillError::WrongCount { asked: 4, delivered: 0 }));
/// ```
pub fn fill_with(out: &mut [u8], mut call: impl FnMut(u64) -> (u64, u64)) -> Result<(), FillError> {
    let mut filled = 0;
    while filled < out.len() {
        let asked = (out.len() - filled).min(MAXIMUM_BYTES);
        let (first_reply_word, reply_word) = call(pack_request(Operation::GET, asked as u8));
        let Some(delivered) = delivered_bytes(first_reply_word) else {
            return Err(FillError::NoService {
                code: first_reply_word,
            });
        };
        if delivered != asked {
            return Err(FillError::WrongCount { asked, delivered });
        }
        filled += copy_delivered_bytes(asked, reply_word, &mut out[filled..]);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A full service: sixteen bytes in two round trips, each answered with what it asked for, in
    /// order.
    #[test]
    fn sixteen_bytes_take_two_calls() {
        let mut calls = 0;
        let mut out = [0u8; 16];
        let got = fill_with(&mut out, |request_word| {
            calls += 1;
            let asked = Request::decode(request_word).unwrap();
            assert_eq!(asked.operation, Operation::GET);
            (asked.byte_count as u64, 0x0807_0605_0403_0201 * calls)
        });
        assert_eq!(got, Ok(()));
        assert_eq!(calls, 2);
        assert_eq!(out[..8], [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(out[8..], [2, 4, 6, 8, 10, 12, 14, 16]);
    }

    /// An empty slice needs no bytes, so the closure is never called.
    #[test]
    fn an_empty_slice_is_filled_without_a_call() {
        let mut out = [0u8; 0];
        let got = fill_with(&mut out, |_| panic!("an empty fill must not call"));
        assert_eq!(got, Ok(()));
    }

    /// Each of bits 55:8 is refused with the reserved bits it set, before the operation and the
    /// count are judged.
    #[test]
    fn reserved_request_bits_are_refused() {
        let word = request(Operation::GET, 8).unwrap();
        assert!(Request::decode(word).is_ok());
        for bit in 8..56 {
            assert_eq!(
                Request::decode(word | (1 << bit)),
                Err(DecodeError::ReservedBitsSet {
                    reserved_bits: 1 << bit
                }),
                "bit {bit}"
            );
        }
        assert_eq!(
            Request::decode(0xff00_0100_0000_0000),
            Err(DecodeError::ReservedBitsSet {
                reserved_bits: 0x0000_0100_0000_0000
            })
        );
    }

    /// An operation other than `GET` is refused with the operation it carried, and a count of
    /// zero or past `MAXIMUM_BYTES` with the count.
    #[test]
    fn an_unknown_operation_and_a_count_out_of_range_are_refused() {
        for opcode in [0u8, 2, 0x7f, 0xff] {
            assert_eq!(
                Request::decode(request(Operation::from(opcode), 3).unwrap()),
                Err(DecodeError::UnknownOperation {
                    operation: Operation::from(opcode)
                }),
                "{opcode:#x}"
            );
        }
        for byte_count in [0u8, 9, 0x80, 0xff] {
            assert_eq!(
                Request::decode((1 << OPERATION_SHIFT) | byte_count as u64),
                Err(DecodeError::CountOutOfRange { byte_count }),
                "{byte_count}"
            );
        }
        for byte_count in 1..=MAXIMUM_BYTES {
            let asked = Request::decode(request(Operation::GET, byte_count).unwrap()).unwrap();
            assert_eq!(asked.byte_count, byte_count);
        }
    }

    /// A reply holds zeros past the delivered count, for every length including one too long.
    #[test]
    fn a_reply_is_zero_past_the_delivered_bytes() {
        for length in 0..=12usize {
            let bytes = [0xffu8; 12];
            let (count, word) = reply(&bytes[..length]);
            let delivered = length.min(MAXIMUM_BYTES);
            assert_eq!(count, delivered as u64);
            for (index, byte) in word.to_le_bytes().iter().enumerate() {
                assert_eq!(
                    *byte,
                    if index < delivered { 0xff } else { 0 },
                    "{length}/{index}"
                );
            }
        }
    }

    /// A short answer on the second trip refuses the whole fill, and the refusal says what was
    /// asked and what came.
    #[test]
    fn a_short_answer_is_a_refusal() {
        let mut trip = 0;
        let got = fill_with(&mut [0u8; 16], |_| {
            trip += 1;
            (if trip == 2 { 7 } else { 8 }, 0)
        });
        assert_eq!(
            got,
            Err(FillError::WrongCount {
                asked: 8,
                delivered: 7
            })
        );
    }

    /// No capability: an empty slot's error in the count register, and no second call.
    #[test]
    fn a_missing_endpoint_is_a_refusal_after_one_call() {
        let mut calls = 0;
        let got = fill_with(&mut [0u8; 16], |_| {
            calls += 1;
            (-4i64 as u64, 0)
        });
        assert_eq!(got, Err(FillError::NoService { code: -4i64 as u64 }));
        assert_eq!(calls, 1);
    }

    /// A dry service (zero bytes, `NO_ENTROPY`) is a refusal too, not a loop that never ends, and
    /// it is a different refusal from a missing service.
    #[test]
    fn a_dry_service_is_a_refusal() {
        assert_eq!(
            fill_with(&mut [0u8; 8], |_| (NO_ENTROPY, 0)),
            Err(FillError::WrongCount {
                asked: 8,
                delivered: 0
            })
        );
    }

    /// A length that is not a multiple of eight asks for the remainder last, not eight.
    #[test]
    fn the_last_request_asks_for_the_remainder() {
        let mut asked = [0usize; 3];
        let mut index = 0;
        let got = fill_with(&mut [0u8; 20], |request_word| {
            asked[index] = Request::decode(request_word).unwrap().byte_count;
            index += 1;
            (asked[index - 1] as u64, u64::MAX)
        });
        assert_eq!(got, Ok(()));
        assert_eq!(asked, [8, 8, 4]);
    }

    #[test]
    fn a_request_round_trips_its_opcode_and_count() {
        let request_word = request(Operation::GET, 5).unwrap();
        assert_eq!(operation(request_word), Operation::GET);
        assert_eq!(Request::decode(request_word).unwrap().byte_count, 5);
    }

    /// Pins the wire layout as an exact word, with an operation that is not `GET`. `GET` is 1, so an
    /// `operation` that ignored its input and answered 1 would pass every round trip built from it;
    /// this is the one place the shift is checked against a number the protocol does not define.
    #[test]
    fn the_request_word_layout_is_exact() {
        let request_word = request(Operation::from(0x7f), 5).unwrap();
        assert_eq!(request_word, 0x7f00_0000_0000_0005);
        assert_eq!(operation(request_word), Operation::from(0x7f));
        assert_eq!(u8::from(operation(request_word)), 0x7f);
        assert_eq!(u64::from(Operation::GET), 1);
        assert_eq!(u64::from(Operation::from(0x7f)), 0x7f);
    }

    /// The frozen identity, as literals: the version is 1.0, the breaking part in the high half.
    #[test]
    fn the_frozen_identity_is_pinned() {
        assert_eq!(VERSION, 0x0001_0000);
        assert_eq!(INTERFACE_ID, 12);
    }

    /// A count of zero, and every count past `MAXIMUM_BYTES`, is refused rather than clamped or
    /// masked, and the refusal for a count past the maximum carries the count.
    #[test]
    fn request_refuses_a_zero_count_and_a_count_past_one_reply() {
        assert_eq!(request(Operation::GET, 0), Err(RequestError::ZeroCount));
        for byte_count in [9, 255, 256, 257, 512, usize::MAX] {
            assert_eq!(
                request(Operation::GET, byte_count),
                Err(RequestError::CountPastMaximum { byte_count }),
                "{byte_count}"
            );
        }
        assert_eq!(
            request(Operation::GET, MAXIMUM_BYTES),
            Ok((1 << OPERATION_SHIFT) | MAXIMUM_BYTES as u64)
        );
    }

    /// The property the whole error story rests on: no count the service can send collides with
    /// any error the kernel can return, so "no entropy capability" is distinguishable from "no
    /// entropy" without a probe. A kernel that answers a failed `CALL` with an error number from -1
    /// to -8 puts one of these words in the first register.
    #[test]
    fn a_kernel_refusal_is_never_mistaken_for_a_byte_count() {
        for byte_count in 0..=MAXIMUM_BYTES {
            assert_eq!(delivered_bytes(byte_count as u64), Some(byte_count));
        }
        for error in 1i64..=8 {
            assert_eq!(
                delivered_bytes((-error) as u64),
                None,
                "kernel error -{error}"
            );
        }
        assert_eq!(delivered_bytes(MAXIMUM_BYTES as u64 + 1), None);
    }

    /// A reply holds the delivered bytes low and zeros above, and leaves out any past eight.
    #[test]
    fn a_reply_packs_its_bytes_little_endian_and_clamps() {
        assert_eq!(reply(&[]), (0, 0));
        assert_eq!(reply(&[1, 2, 3]), (3, 0x0003_0201));
        assert_eq!(reply(&[0xff; 8]), (8, u64::MAX));
        assert_eq!(
            reply(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]),
            (8, 0x0807_0605_0403_0201)
        );
    }

    /// The high bytes of the reply word are not entropy and must not reach the caller's buffer.
    #[test]
    fn only_the_delivered_bytes_are_copied_out() {
        let mut out = [0xAAu8; 8];
        let copied = copy_delivered_bytes(3, 0xFFFF_FFFF_FF03_0201, &mut out);
        assert_eq!(copied, 3);
        assert_eq!(out, [0x01, 0x02, 0x03, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA]);
    }

    /// The defect this function exists to prevent: a service holding a
    /// bufferful of zeros must not be able to report [`READY`]. Asserted against every width a
    /// backend draws, because the predicate is "no nonzero byte anywhere" rather than "the first
    /// word is zero". A check written the second way would pass at 8 bytes and let a 256-byte
    /// direct memory access (DMA) page through.
    #[test]
    fn an_all_zero_first_draw_is_never_ready() {
        // The three widths a backend actually draws: the instruction's eight bytes, the JH7110's
        // thirty-two, the virtio pool's bufferful. Spelled out rather than looped because the
        // predicate is "no nonzero byte anywhere", and a check written as "the first word is zero"
        // would pass at eight bytes and let a 256-byte DMA page through.
        assert_ne!(readiness([0u8; 8]), READY, "8 zero bytes reported ready");
        assert_ne!(readiness([0u8; 32]), READY, "32 zero bytes reported ready");
        assert_ne!(
            readiness([0u8; 256]),
            READY,
            "256 zero bytes reported ready"
        );
        assert_eq!(
            readiness([0u8; 32]),
            bring_up_failure(STEP_FIRST_ALL_ZERO),
            "a zero bufferful must name its own step, not just refuse to be ready",
        );
    }

    /// A device that gave nothing is a different failure from one that gave zeros. Both refuse
    /// [`READY`]. A bench session reading the report word has to tell a gated clock from a source
    /// that answered wrongly, which is what the two steps are for.
    #[test]
    fn nothing_at_all_and_all_zero_bytes_are_distinguishable() {
        assert_eq!(readiness([]), bring_up_failure(STEP_NO_FIRST_BYTES));
        assert_ne!(
            readiness([]),
            readiness([0; 32]),
            "a dry device and a zeroing device report the same step",
        );
        assert_eq!(BRING_UP_FAILED & 0xff, 0, "a step has room in the low bits");
    }

    /// One nonzero byte anywhere is enough, including the last one. A predicate that stopped
    /// looking early would condemn a working device whose first bytes happened to be zeros, which
    /// is the false positive this trade is trying to keep rare rather than common.
    #[test]
    fn a_single_nonzero_byte_anywhere_is_ready() {
        let mut first_bytes = [0u8; 32];
        first_bytes[31] = 1;
        assert_eq!(readiness(first_bytes), READY);
        first_bytes = [0u8; 32];
        first_bytes[0] = 0x80;
        assert_eq!(readiness(first_bytes), READY);
    }

    /// A source stuck on one nonzero value is refused, under its own step, from eight bytes up.
    /// A draw that varies anywhere, a short draw and the doc example's sparse draw stay ready.
    #[test]
    fn a_repeated_nonzero_first_draw_is_refused_under_its_own_step() {
        let refused = bring_up_failure(STEP_FIRST_ALL_SAME);
        assert_eq!(readiness([0xffu8; 8]), refused);
        assert_eq!(readiness([0x5au8; 32]), refused);
        assert_eq!(readiness([1u8; 256]), refused);
        assert_eq!(refused, 0xDEAD_0000_0000_0012);
        assert_ne!(refused, bring_up_failure(STEP_FIRST_ALL_ZERO));
        assert_ne!(refused, bring_up_failure(STEP_NO_FIRST_BYTES));
        assert_eq!(
            readiness([0xffu8; 7]),
            READY,
            "a short draw is not judged for repeats"
        );
        assert_eq!(readiness([0, 0, 0, 7, 0]), READY);
        let mut varied = [0xffu8; 8];
        varied[7] = 0xfe;
        assert_eq!(readiness(varied), READY);
        varied = [0xffu8; 8];
        varied[0] = 0;
        assert_eq!(readiness(varied), READY);
    }

    /// No bring-up failure can be mistaken for the ready word or for a byte count, which is the
    /// same non-overlap property [`delivered_bytes`] rests on, one message earlier in the handshake.
    #[test]
    fn a_bring_up_failure_is_never_ready_and_never_a_count() {
        for step in [
            STEP_NO_FIRST_BYTES,
            STEP_FIRST_ALL_ZERO,
            STEP_FIRST_ALL_SAME,
            Step::from(0x01),
            Step::from(0xff),
        ] {
            let word = bring_up_failure(step);
            assert_ne!(word, READY);
            assert_eq!(delivered_bytes(word), None);
            assert_eq!(word & 0xff, u64::from(step));
        }
    }

    /// The word layout is the one the type replaced: the report marker in bits 63:8 and the step
    /// in bits 7:0, for every byte a step can hold, and the shared steps keep their values.
    #[test]
    fn a_step_sits_in_bits_seven_to_zero_of_the_report_word() {
        for byte in 0..=u8::MAX {
            let word = bring_up_failure(Step::from(byte));
            assert_eq!(word & 0xff, u64::from(byte));
            assert_eq!(word >> 8, BRING_UP_FAILED >> 8);
            assert_eq!(u8::from(Step::from(byte)), byte);
        }
        assert_eq!(bring_up_failure(Step::from(0xff)), 0xDEAD_0000_0000_00FF);
        assert_eq!(u64::from(STEP_NO_FIRST_BYTES), 0x10);
        assert_eq!(u64::from(STEP_FIRST_ALL_ZERO), 0x11);
        assert_eq!(u64::from(STEP_FIRST_ALL_SAME), 0x12);
        assert_eq!(bring_up_failure(STEP_NO_FIRST_BYTES), 0xDEAD_0000_0000_0010);
        assert_eq!(bring_up_failure(STEP_FIRST_ALL_ZERO), 0xDEAD_0000_0000_0011);
        assert_eq!(bring_up_failure(STEP_FIRST_ALL_SAME), 0xDEAD_0000_0000_0012);
    }

    /// Each refusal says in words what it refused.
    #[test]
    fn the_refusals_describe_themselves() {
        extern crate alloc;
        use alloc::string::ToString;
        assert_eq!(
            FillError::NoService { code: -4i64 as u64 }.to_string(),
            "no entropy service answered the request (code -4)"
        );
        assert_eq!(
            FillError::WrongCount {
                asked: 8,
                delivered: 3
            }
            .to_string(),
            "the entropy service delivered 3 bytes where 8 were asked for"
        );
        assert_eq!(
            RequestError::ZeroCount.to_string(),
            "a request asks for at least one byte"
        );
        assert_eq!(
            RequestError::CountPastMaximum { byte_count: 9 }.to_string(),
            "a request for 9 bytes asks for more than the 8 a reply carries"
        );
        assert_eq!(
            DecodeError::ReservedBitsSet {
                reserved_bits: 0x100
            }
            .to_string(),
            "the request word sets reserved bits 0x100"
        );
        assert_eq!(
            DecodeError::UnknownOperation {
                operation: Operation::from(2)
            }
            .to_string(),
            "the request word carries operation 2, which the entropy contract does not define"
        );
        assert_eq!(
            DecodeError::CountOutOfRange { byte_count: 0 }.to_string(),
            "the request word asks for 0 bytes, outside 1 to 8"
        );
    }

    /// The reader answers what the builders wrote, for every shared step and a backend's own.
    #[test]
    fn a_report_word_reads_back_as_built() {
        assert_eq!(reported_readiness(READY), Some(Readiness::Ready));
        for step in [
            STEP_NO_FIRST_BYTES,
            STEP_FIRST_ALL_ZERO,
            STEP_FIRST_ALL_SAME,
            Step::from(0x04),
        ] {
            assert_eq!(
                reported_readiness(bring_up_failure(step)),
                Some(Readiness::Failed(step))
            );
        }
        assert_eq!(
            reported_readiness(readiness([0u8; 8])),
            Some(Readiness::Failed(STEP_FIRST_ALL_ZERO))
        );
        assert_eq!(
            reported_readiness(readiness([7u8, 0])),
            Some(Readiness::Ready)
        );
    }

    /// A word that is neither ready nor a failure is not a report: counts, zero, a failure word
    /// with a bit set above the step, and the neighbors of `READY`.
    #[test]
    fn a_word_that_is_no_report_reads_as_none() {
        for word in [
            0,
            1,
            8,
            READY + 1,
            READY - 1,
            BRING_UP_FAILED | 0x100,
            BRING_UP_FAILED >> 1,
            0xDEAD_0000_0000_0000 ^ (1 << 63),
            u64::MAX,
        ] {
            assert_eq!(reported_readiness(word), None, "{word:#x}");
        }
    }

    /// A short buffer is the caller's business, not a panic: `copy_delivered_bytes` fills what fits.
    #[test]
    fn a_short_buffer_takes_what_fits() {
        let mut out = [0u8; 2];
        assert_eq!(copy_delivered_bytes(8, u64::MAX, &mut out), 2);
        assert_eq!(out, [0xFF, 0xFF]);
    }
}

#[cfg(kani)]
mod verification {
    use super::*;

    /// Falsification: replayable `falsifications/verification.a_step_sits_in_the_low_byte_of_its_word.patch`
    /// A step sits in the low byte of its report word. For any step, [`bring_up_failure`] answers
    /// a word whose low byte is the step and whose other bits are those of [`BRING_UP_FAILED`], so
    /// the word is neither [`READY`] nor a count.
    #[kani::proof]
    fn a_step_sits_in_the_low_byte_of_its_word() {
        let byte: u8 = kani::any();
        let word = bring_up_failure(Step::from(byte));
        assert_eq!(word & 0xff, byte as u64);
        assert_eq!(word >> 8, BRING_UP_FAILED >> 8);
        assert_ne!(word, READY);
        assert!(delivered_bytes(word).is_none());
    }

    /// Falsification: replayable `falsifications/verification.a_report_word_reads_back_exactly_when_it_is_one.patch`
    /// A report word reads back exactly when it is one. For any step, [`reported_readiness`] reads
    /// [`bring_up_failure`] of it as that step failed, and it reads [`READY`] as ready. For any
    /// word, it answers a failure exactly when bits 63:8 are those of [`BRING_UP_FAILED`], ready
    /// exactly for [`READY`], and `None` for every other word.
    #[kani::proof]
    fn a_report_word_reads_back_exactly_when_it_is_one() {
        let byte: u8 = kani::any();
        let step = Step::from(byte);
        assert_eq!(
            reported_readiness(bring_up_failure(step)),
            Some(Readiness::Failed(step))
        );
        assert_eq!(reported_readiness(READY), Some(Readiness::Ready));
        let word: u64 = kani::any();
        match reported_readiness(word) {
            Some(Readiness::Ready) => assert_eq!(word, READY),
            Some(Readiness::Failed(failed)) => {
                assert_eq!(word, bring_up_failure(failed));
            }
            None => {
                assert_ne!(word, READY);
                assert_ne!(word >> 8, BRING_UP_FAILED >> 8);
            }
        }
    }

    /// Falsification: replayable `falsifications/verification.a_request_is_built_exactly_for_a_count_one_reply_carries.patch`
    /// A request is built exactly for a count one reply carries, and reads back as built. For any
    /// operation and any count, [`request`] answers [`RequestError::ZeroCount`] for zero and
    /// [`RequestError::CountPastMaximum`] for a count above [`MAXIMUM_BYTES`]. Otherwise its word
    /// carries the operation and the count, sets no reserved bit, and [`Request::decode`] reads
    /// back the count of a `GET`.
    #[kani::proof]
    fn a_request_is_built_exactly_for_a_count_one_reply_carries() {
        let opcode: u8 = kani::any();
        let byte_count: usize = kani::any();
        match request(Operation::from(opcode), byte_count) {
            Err(RequestError::ZeroCount) => assert_eq!(byte_count, 0),
            Err(RequestError::CountPastMaximum {
                byte_count: refused,
            }) => {
                assert!(byte_count > MAXIMUM_BYTES);
                assert_eq!(refused, byte_count);
            }
            Ok(word) => {
                assert!((1..=MAXIMUM_BYTES).contains(&byte_count));
                assert_eq!(operation(word), Operation::from(opcode));
                assert_eq!((word & 0xff) as usize, byte_count);
                assert_eq!(word & RESERVED_REQUEST_BITS, 0);
                if opcode == 1 {
                    let asked = Request::decode(word).unwrap();
                    assert_eq!(asked.byte_count, byte_count);
                    assert_eq!(asked.operation, Operation::GET);
                }
            }
        }
    }

    /// Falsification: replayable `falsifications/verification.decode_accepts_exactly_the_well_formed_words.patch`
    /// Decoding accepts exactly the well-formed words. For any request word, [`Request::decode`]
    /// answers [`DecodeError::ReservedBitsSet`] with those bits when any of bits 55:8 is set.
    /// Otherwise it answers [`DecodeError::UnknownOperation`] when the operation is not
    /// [`Operation::GET`], and [`DecodeError::CountOutOfRange`] when the count is zero or above
    /// [`MAXIMUM_BYTES`]. It accepts every other word with its count.
    #[kani::proof]
    fn decode_accepts_exactly_the_well_formed_words() {
        let word: u64 = kani::any();
        let reserved_bits = word & 0x00ff_ffff_ffff_ff00;
        let opcode = (word >> 56) as u8;
        let byte_count = (word & 0xff) as u8;
        match Request::decode(word) {
            Err(DecodeError::ReservedBitsSet {
                reserved_bits: refused,
            }) => {
                assert_ne!(reserved_bits, 0);
                assert_eq!(refused, reserved_bits);
            }
            Err(DecodeError::UnknownOperation { operation }) => {
                assert_eq!(reserved_bits, 0);
                assert_ne!(opcode, 1);
                assert_eq!(u8::from(operation), opcode);
            }
            Err(DecodeError::CountOutOfRange {
                byte_count: refused,
            }) => {
                assert_eq!(reserved_bits, 0);
                assert_eq!(opcode, 1);
                assert!(byte_count == 0 || byte_count > 8);
                assert_eq!(refused, byte_count);
            }
            Ok(asked) => {
                assert_eq!(reserved_bits, 0);
                assert_eq!(opcode, 1);
                assert!((1..=8).contains(&byte_count));
                assert_eq!(asked.byte_count, byte_count as usize);
            }
        }
    }

    /// Falsification: replayable `falsifications/verification.copying_writes_exactly_the_delivered_bytes.patch`
    /// Copying writes exactly the delivered bytes, and nothing past them. For any byte count, any
    /// reply word and any slice of up to twelve bytes, [`copy_delivered_bytes`] returns the least
    /// of the count, [`MAXIMUM_BYTES`] and the slice's length. It writes that many low bytes of the
    /// word in little-endian order and leaves every other byte of the buffer as it was.
    #[kani::proof]
    #[kani::unwind(13)]
    fn copying_writes_exactly_the_delivered_bytes() {
        let byte_count: usize = kani::any();
        let reply_word: u64 = kani::any();
        let mut buffer: [u8; 12] = kani::any();
        let before = buffer;
        let length: usize = kani::any();
        kani::assume(length <= buffer.len());
        let copied = copy_delivered_bytes(byte_count, reply_word, &mut buffer[..length]);
        assert_eq!(copied, byte_count.min(MAXIMUM_BYTES).min(length));
        let bytes = reply_word.to_le_bytes();
        for index in 0..buffer.len() {
            if index < copied {
                assert_eq!(buffer[index], bytes[index]);
            } else {
                assert_eq!(buffer[index], before[index]);
            }
        }
    }

    /// Falsification: replayable `falsifications/verification.a_fill_succeeds_exactly_when_every_reply_is_full.patch`
    /// A fill succeeds exactly when every reply is full, and a refusal says which kind. For any
    /// slice of up to seventeen bytes and any replies, [`fill_with`] asks for the remainder clamped
    /// to [`MAXIMUM_BYTES`] each time. It answers `Ok` exactly when every reply delivered what it
    /// asked for, and then holds the delivered bytes in order after one request per eight bytes,
    /// rounded up. Otherwise it stops at the first reply that was not full. The refusal is
    /// [`FillError::NoService`], carrying that word, exactly when that reply's first word was not
    /// a count, and [`FillError::WrongCount`], naming what was asked and what came, exactly when it
    /// was.
    #[kani::proof]
    #[kani::unwind(19)]
    fn a_fill_succeeds_exactly_when_every_reply_is_full() {
        let length: usize = kani::any();
        kani::assume(length <= 17);
        let mut out = [0u8; 17];
        let mut expected = [0u8; 17];
        let mut first_refusal: Option<(u64, usize)> = None;
        let mut position = 0;
        let mut calls = 0;
        let result = fill_with(&mut out[..length], |request_word| {
            let asked = Request::decode(request_word).unwrap().byte_count;
            assert_eq!(asked, (length - position).min(MAXIMUM_BYTES));
            let first_reply_word: u64 = kani::any();
            let reply_word: u64 = kani::any();
            if first_reply_word == asked as u64 {
                expected[position..position + asked]
                    .copy_from_slice(&reply_word.to_le_bytes()[..asked]);
                position += asked;
            } else {
                first_refusal = Some((first_reply_word, asked));
            }
            calls += 1;
            (first_reply_word, reply_word)
        });
        match (result, first_refusal) {
            (Ok(()), None) => {
                assert_eq!(position, length);
                assert_eq!(out[..length], expected[..length]);
                assert_eq!(calls, length.div_ceil(MAXIMUM_BYTES));
            }
            (Err(FillError::NoService { code }), Some((first_reply_word, _))) => {
                assert!(first_reply_word > MAXIMUM_BYTES as u64);
                assert_eq!(code, first_reply_word);
            }
            (Err(FillError::WrongCount { asked, delivered }), Some((first_reply_word, wanted))) => {
                assert!(first_reply_word <= MAXIMUM_BYTES as u64);
                assert_eq!(delivered as u64, first_reply_word);
                assert_eq!(asked, wanted);
                assert_ne!(delivered, asked);
            }
            _ => panic!("a fill succeeds exactly when no reply was refused"),
        }
    }

    /// Falsification: replayable `falsifications/verification.a_reply_reads_back_as_built.patch`
    /// A reply reads back as built. For any bytes up to twelve, [`reply`] answers a count of the
    /// least of their number and [`MAXIMUM_BYTES`]. [`delivered_bytes`] accepts that count,
    /// [`copy_delivered_bytes`] returns exactly those bytes in order, and every byte of the word
    /// above the count is zero.
    #[kani::proof]
    #[kani::unwind(13)]
    fn a_reply_reads_back_as_built() {
        let bytes: [u8; 12] = kani::any();
        let length: usize = kani::any();
        kani::assume(length <= bytes.len());
        let (first_reply_word, reply_word) = reply(&bytes[..length]);
        let expected = length.min(MAXIMUM_BYTES);
        assert_eq!(first_reply_word, expected as u64);
        let byte_count = delivered_bytes(first_reply_word).unwrap();
        assert_eq!(byte_count, expected);
        let mut out = [0u8; 12];
        assert_eq!(
            copy_delivered_bytes(byte_count, reply_word, &mut out),
            expected
        );
        assert_eq!(out[..expected], bytes[..expected]);
        let word_bytes = reply_word.to_le_bytes();
        for &byte in &word_bytes[expected..] {
            assert_eq!(byte, 0);
        }
    }

    /// Falsification: replayable `falsifications/verification.readiness_refuses_a_repeated_first_draw_of_at_least_eight_bytes.patch`
    /// Readiness refuses a repeated first draw, and only a repeated one. For any first draw of up to
    /// nine bytes, [`readiness`] names [`STEP_NO_FIRST_BYTES`] for an empty draw and
    /// [`STEP_FIRST_ALL_ZERO`] for a draw of zeros. It names [`STEP_FIRST_ALL_SAME`] for a draw of
    /// at least [`MAXIMUM_BYTES`] bytes that repeats one nonzero value, and is [`READY`] for every
    /// other draw.
    #[kani::proof]
    #[kani::unwind(11)]
    fn readiness_refuses_a_repeated_first_draw_of_at_least_eight_bytes() {
        let first_bytes: [u8; 9] = kani::any();
        let length: usize = kani::any();
        kani::assume(length <= first_bytes.len());
        let drawn = &first_bytes[..length];
        let word = readiness(drawn.iter().copied());
        let all_zero = drawn.iter().all(|&byte| byte == 0);
        let repeated = drawn.iter().all(|&byte| byte == drawn[0]);
        if length == 0 {
            assert_eq!(word, bring_up_failure(STEP_NO_FIRST_BYTES));
        } else if all_zero {
            assert_eq!(word, bring_up_failure(STEP_FIRST_ALL_ZERO));
        } else if repeated && length >= MAXIMUM_BYTES {
            assert_eq!(word, bring_up_failure(STEP_FIRST_ALL_SAME));
        } else {
            assert_eq!(word, READY);
        }
    }

    /// Falsification: replayable `falsifications/verification.readiness_is_reported_exactly_when_a_first_byte_is_nonzero.patch`
    /// Readiness is reported exactly when a first byte is nonzero. For any first draw of up to four
    /// bytes, [`readiness`] answers [`READY`] exactly when one of them is nonzero. Otherwise it
    /// names [`STEP_NO_FIRST_BYTES`] for an empty draw and [`STEP_FIRST_ALL_ZERO`] for one of
    /// zeros. A draw this short is never judged for repeats.
    #[kani::proof]
    #[kani::unwind(6)]
    fn readiness_is_reported_exactly_when_a_first_byte_is_nonzero() {
        let first_bytes: [u8; 4] = kani::any();
        let length: usize = kani::any();
        kani::assume(length <= first_bytes.len());
        let drawn = &first_bytes[..length];
        let word = readiness(drawn.iter().copied());
        if drawn.iter().any(|&byte| byte != 0) {
            assert_eq!(word, READY);
        } else if length == 0 {
            assert_eq!(word, bring_up_failure(STEP_NO_FIRST_BYTES));
        } else {
            assert_eq!(word, bring_up_failure(STEP_FIRST_ALL_ZERO));
        }
    }
}
