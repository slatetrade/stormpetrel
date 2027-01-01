//! QUIC streams, flow control, priority scheduling, and datagrams
//! (RFC 9000 §2–§4, §7.5, §13.3, §19.4–§19.14; RFC 9221).

#[cfg(any(feature = "alloc", feature = "std"))]
pub(crate) mod control;
#[cfg(any(feature = "alloc", feature = "std"))]
pub(crate) mod datagram;
#[cfg(any(feature = "alloc", feature = "std"))]
pub(crate) mod rank;
#[cfg(any(feature = "alloc", feature = "std"))]
pub(crate) mod recv;
#[cfg(any(feature = "alloc", feature = "std"))]
pub(crate) mod send;
#[cfg(any(feature = "alloc", feature = "std"))]
pub(crate) mod store;

pub(crate) mod types;

pub use types::{Held, Rank, SendRoom, StreamId, WhenFull};

#[cfg(any(feature = "alloc", feature = "std"))]
pub(crate) use recv::Needed;
#[cfg(any(feature = "alloc", feature = "std"))]
mod state;
#[cfg(any(feature = "alloc", feature = "std"))]
pub(crate) use state::*;

#[cfg(all(test, any(feature = "alloc", feature = "std")))]
mod tests;
