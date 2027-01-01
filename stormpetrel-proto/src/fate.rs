//! Packet settlement outcome shared across `no_std` connection state machines.

/// Outcome delivered once per tracked item when its packet is resolved.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum Fate {
  /// The packet (or its key space) was acknowledged or discarded.
  Acked,
  /// The packet was declared lost, evicted, retried, or stolen for a probe.
  Lost,
}
