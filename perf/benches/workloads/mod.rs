//! The workloads the perf lane reads (peak allocation, wall clock and instruction counts), the
//! two sizes each declares, and the plumbing the two bench targets share.
//!
//! # The rows
//!
//! | Family | Rows | What one region does |
//! |---|---|---|
//! | wire | `quic_long_header`, `quic_short_header`, `quic_coalesced_3`, `quic_packet_read`, `quic_packet_write`, `quic_params_read`, `quic_params_write`, `quic_stream_frame`, `quic_ack_1`, `quic_ack_8`, `quic_ack_64` | packet header, coalesced datagram, full packet, transport parameter, STREAM, and ACK hot paths |
//! | recovery | `quic_recovery_ack_1000`, `quic_recovery_full_ring_1000`, `quic_recovery_new_path`, `quic_received_in_order`, `quic_received_encoded_len` | 1,000-packet ACK/loss sweep, full-ring churn at bound, full-ring path move, in-order ACK generation, and ACK length sizing |
//! | streams | `quic_stream_in_order_take`, `quic_stream_gap_64k`, `quic_stream_send_1m_in_order`, `quic_stream_send_1m_reverse_ack` | stream reassembly and 1 MiB chunked send/ack hot paths |
//! | keys | `quic_seal_1200`, `quic_open_1200` | 1-RTT packets of 1,200 octets sealed and opened, without the cryptography |
//! | connection | `quic_ids_rotate_1000`, `quic_end_opened_sent_1000`, `quic_paths_came_1000`, `quic_mtu_acked_1000`, `quic_handshake_client`, `quic_handshake_server`, `quic_connection_idle_poll` | connection ID rotation, end updates, path lookup, MTU accounting, client/server handshakes, and idle connection poll |
//! | endpoint | `quic_table_find_1000`, `quic_table_open_close_1000`, `quic_attempt_begin_take_1000`, `quic_nobody_reset_1000`, `quic_destination_1000` | endpoint lookup, attempts, and stranger handling |
//! | packet | `quic_packet_send_1000`, `quic_packet_receive_1000`, `quic_packet_ack_alone_1000`, `quic_packet_small_frames_1000` | full packet assembly, receive, ACK-only, and multi-frame packet hot paths |

#![allow(dead_code)]

mod quic;

use std::fmt::Write as _;

/// A closure the instrument wraps: it is handed the subject and decides what to read around it.
pub type Region<'a> = dyn FnMut(&mut dyn FnMut()) + 'a;

/// Workload family reported in perf tables.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Family {
  /// Wire-format packet header and frame hot paths.
  Wire,
  /// Loss recovery and received-packet tracking hot paths.
  Recovery,
  /// Stream receive reassembly and chunked send/settlement hot paths.
  Streams,
  /// Packet protection, less the cryptography.
  Keys,
  /// Connection state machine hot paths.
  Connection,
  /// Endpoint lookup, stranger handling, and admission state machines.
  Endpoint,
  /// Single-packet assembly and receive coordination across levels, recovery, receipts, and streams.
  Packet,
}

impl Family {
  /// Family label printed in perf tables.
  pub fn name(self) -> &'static str {
    match self {
      Self::Wire => "wire",
      Self::Recovery => "recovery",
      Self::Streams => "streams",
      Self::Keys => "keys",
      Self::Connection => "connection",
      Self::Endpoint => "endpoint",
      Self::Packet => "packet",
    }
  }
}

pub struct Workload {
  pub name: &'static str,
  pub family: Family,
  /// The small size. Reported on its own and as the denominator of the ratio.
  pub lo: usize,
  /// The large size. **Always `2 * lo`**.
  pub hi: usize,
  pub run: fn(usize, &mut Region<'_>),
}

pub const WORKLOADS: &[Workload] = &[
  Workload {
    name: "quic_long_header",
    family: Family::Wire,
    lo: 32,
    hi: 64,
    run: quic::long_header,
  },
  Workload {
    name: "quic_short_header",
    family: Family::Wire,
    lo: 32,
    hi: 64,
    run: quic::short_header,
  },
  Workload {
    name: "quic_coalesced_3",
    family: Family::Wire,
    lo: 32,
    hi: 64,
    run: quic::coalesced_3,
  },
  Workload {
    name: "quic_packet_read",
    family: Family::Wire,
    lo: 16,
    hi: 32,
    run: quic::packet_read,
  },
  Workload {
    name: "quic_packet_write",
    family: Family::Wire,
    lo: 16,
    hi: 32,
    run: quic::packet_write,
  },
  Workload {
    name: "quic_params_read",
    family: Family::Wire,
    lo: 32,
    hi: 64,
    run: quic::params_read,
  },
  Workload {
    name: "quic_params_write",
    family: Family::Wire,
    lo: 32,
    hi: 64,
    run: quic::params_write,
  },
  Workload {
    name: "quic_stream_frame",
    family: Family::Wire,
    lo: 32,
    hi: 64,
    run: quic::stream_frame,
  },
  Workload {
    name: "quic_ack_1",
    family: Family::Wire,
    lo: 32,
    hi: 64,
    run: quic::ack_1,
  },
  Workload {
    name: "quic_ack_8",
    family: Family::Wire,
    lo: 32,
    hi: 64,
    run: quic::ack_8,
  },
  Workload {
    name: "quic_ack_64",
    family: Family::Wire,
    lo: 16,
    hi: 32,
    run: quic::ack_64,
  },
  Workload {
    name: "quic_recovery_ack_1000",
    family: Family::Recovery,
    lo: 500,
    hi: 1_000,
    run: quic::recovery_ack_1000,
  },
  Workload {
    name: "quic_recovery_full_ring_1000",
    family: Family::Recovery,
    lo: 500,
    hi: 1_000,
    run: quic::recovery_full_ring_1000,
  },
  Workload {
    name: "quic_recovery_new_path",
    family: Family::Recovery,
    lo: 32,
    hi: 64,
    run: quic::recovery_new_path,
  },
  Workload {
    name: "quic_received_in_order",
    family: Family::Recovery,
    lo: 32,
    hi: 64,
    run: quic::received_in_order,
  },
  Workload {
    name: "quic_received_encoded_len",
    family: Family::Recovery,
    lo: 32,
    hi: 64,
    run: quic::received_encoded_len,
  },
  Workload {
    name: "quic_stream_in_order_take",
    family: Family::Streams,
    lo: 32,
    hi: 64,
    run: quic::stream_in_order_take,
  },
  Workload {
    name: "quic_stream_gap_64k",
    family: Family::Streams,
    lo: 2,
    hi: 4,
    run: quic::stream_gap_64k,
  },
  Workload {
    name: "quic_stream_send_1m_in_order",
    family: Family::Streams,
    lo: 32,
    hi: 64,
    run: quic::stream_send_1m_in_order,
  },
  Workload {
    name: "quic_stream_send_1m_reverse_ack",
    family: Family::Streams,
    lo: 32,
    hi: 64,
    run: quic::stream_send_1m_reverse_ack,
  },
  Workload {
    name: "quic_seal_1200",
    family: Family::Keys,
    lo: 32,
    hi: 64,
    run: quic::seal_1200,
  },
  Workload {
    name: "quic_open_1200",
    family: Family::Keys,
    lo: 32,
    hi: 64,
    run: quic::open_1200,
  },
  Workload {
    name: "quic_ids_rotate_1000",
    family: Family::Connection,
    lo: 500,
    hi: 1_000,
    run: quic::ids_rotate_1000,
  },
  Workload {
    name: "quic_end_opened_sent_1000",
    family: Family::Connection,
    lo: 500,
    hi: 1_000,
    run: quic::end_opened_sent_1000,
  },
  Workload {
    name: "quic_paths_came_1000",
    family: Family::Connection,
    lo: 500,
    hi: 1_000,
    run: quic::paths_came_1000,
  },
  Workload {
    name: "quic_table_find_1000",
    family: Family::Endpoint,
    lo: 500,
    hi: 1_000,
    run: quic::table_find_1000,
  },
  Workload {
    name: "quic_table_open_close_1000",
    family: Family::Endpoint,
    lo: 500,
    hi: 1_000,
    run: quic::table_open_close_1000,
  },
  Workload {
    name: "quic_attempt_begin_take_1000",
    family: Family::Endpoint,
    lo: 500,
    hi: 1_000,
    run: quic::attempt_begin_take_1000,
  },
  Workload {
    name: "quic_mtu_acked_1000",
    family: Family::Connection,
    lo: 500,
    hi: 1_000,
    run: quic::mtu_acked_1000,
  },
  Workload {
    name: "quic_nobody_reset_1000",
    family: Family::Endpoint,
    lo: 500,
    hi: 1_000,
    run: quic::nobody_reset_1000,
  },
  Workload {
    name: "quic_destination_1000",
    family: Family::Endpoint,
    lo: 500,
    hi: 1_000,
    run: quic::destination_1000,
  },
  Workload {
    name: "quic_packet_send_1000",
    family: Family::Packet,
    lo: 500,
    hi: 1_000,
    run: quic::packet_send_1000,
  },
  Workload {
    name: "quic_packet_receive_1000",
    family: Family::Packet,
    lo: 500,
    hi: 1_000,
    run: quic::packet_receive_1000,
  },
  Workload {
    name: "quic_packet_ack_alone_1000",
    family: Family::Packet,
    lo: 500,
    hi: 1_000,
    run: quic::packet_ack_alone_1000,
  },
  Workload {
    name: "quic_packet_small_frames_1000",
    family: Family::Packet,
    lo: 500,
    hi: 1_000,
    run: quic::packet_small_frames_1000,
  },
  Workload {
    name: "quic_handshake_client",
    family: Family::Connection,
    lo: 16,
    hi: 32,
    run: quic::handshake_client,
  },
  Workload {
    name: "quic_handshake_server",
    family: Family::Connection,
    lo: 16,
    hi: 32,
    run: quic::handshake_server,
  },
  Workload {
    name: "quic_connection_idle_poll",
    family: Family::Connection,
    lo: 500,
    hi: 1_000,
    run: quic::connection_idle_poll,
  },
];

/// One workload's pair of readings, in whatever unit the instrument works in.
pub struct Reading {
  pub name: &'static str,
  pub family: Family,
  pub lo_size: usize,
  pub hi_size: usize,
  pub lo: f64,
  pub hi: f64,
}

impl Reading {
  /// `hi / lo`, the per-doubling ratio the gate reads as an exponent base.
  pub fn ratio(&self) -> Option<f64> {
    if self.lo > 0.0 {
      Some(self.hi / self.lo)
    } else {
      None
    }
  }
}

/// Writes the readings as JSON, for `ci/perf/compare.py`.
pub fn emit_json(instrument: &str, unit: &str, rounds: usize, readings: &[Reading]) -> String {
  let mut out = String::with_capacity(readings.len() * 160 + 128);
  let _ = writeln!(
    out,
    "{{\n  \"instrument\": \"{instrument}\",\n  \"unit\": \"{unit}\",\n  \"rounds\": {rounds},\n  \"workloads\": {{"
  );
  for (index, reading) in readings.iter().enumerate() {
    let comma = if index + 1 == readings.len() { "" } else { "," };
    let _ = writeln!(
      out,
      "    \"{name}\": {{ \"family\": \"{family}\", \"lo_size\": {lo_size}, \"hi_size\": {hi_size}, \"lo\": {lo:.6}, \"hi\": {hi:.6} }}{comma}",
      name = reading.name,
      family = reading.family.name(),
      lo_size = reading.lo_size,
      hi_size = reading.hi_size,
      lo = reading.lo,
      hi = reading.hi,
    );
  }
  out.push_str("  }\n}\n");
  out
}

/// Prints the same readings as a table, so a local run says something without a comparator.
pub fn print_table(unit: &str, readings: &[Reading]) {
  let width = readings.iter().map(|r| r.name.len()).max().unwrap_or(8);
  let (workload, family, ratio) = ("workload", "family", "hi/lo");
  let (lo, hi) = (format!("lo ({unit})"), format!("hi ({unit})"));
  println!("\n{workload:<width$}  {family:>8}  {lo:>16}  {hi:>16}  {ratio:>7}");
  println!("{}", "-".repeat(width + 56));
  for reading in readings {
    let ratio = match reading.ratio() {
      Some(value) => format!("{value:.3}"),
      None => "-".to_owned(),
    };
    println!(
      "{:<width$}  {:>8}  {:>16.0}  {:>16.0}  {ratio:>7}",
      reading.name,
      reading.family.name(),
      reading.lo,
      reading.hi,
    );
  }
  println!();
}

/// One of a workload's two sizes, as the count mode names it on its command line.
#[derive(Clone, Copy)]
pub enum Size {
  Lo,
  Hi,
}

impl Size {
  pub fn name(self) -> &'static str {
    match self {
      Self::Lo => "lo",
      Self::Hi => "hi",
    }
  }

  /// The `n` this size stands for in `workload`.
  pub fn of(self, workload: &Workload) -> usize {
    match self {
      Self::Lo => workload.lo,
      Self::Hi => workload.hi,
    }
  }
}

/// What one run of a perf binary was asked to do.
pub enum Request {
  Measure {
    json: Option<String>,
    rounds: Option<usize>,
  },
  List,
  Count {
    workload: &'static Workload,
    size: Size,
    iterations: u64,
  },
}

/// Reads a perf binary's arguments.
pub fn request(args: &[String], rows: Option<&[&'static Workload]>) -> Request {
  let counting = rows.is_some();
  let mut json = None;
  let mut rounds = None;
  let mut list = false;
  let mut only = None;
  let mut size = None;
  let mut iterations = None;
  let mut index = 0;
  while index < args.len() {
    let flag = args[index].as_str();
    match flag {
      "--json" => json = Some(value(args, &mut index, flag).to_owned()),
      "--rounds" => {
        rounds = Some(
          value(args, &mut index, flag)
            .parse::<usize>()
            .ok()
            .filter(|&n| n > 0)
            .unwrap_or_else(|| panic!("--rounds needs a positive integer")),
        );
      }
      "--bench" | "--nocapture" => {}
      "--list" if counting => list = true,
      "--only" if counting => only = Some(value(args, &mut index, flag)),
      "--size" if counting => {
        size = Some(match value(args, &mut index, flag) {
          "lo" => Size::Lo,
          "hi" => Size::Hi,
          other => panic!("--size takes `lo` or `hi`, not `{other}`"),
        });
      }
      "--iterations" if counting => {
        iterations = Some(
          value(args, &mut index, flag)
            .parse::<u64>()
            .ok()
            .filter(|&n| n > 0)
            .unwrap_or_else(|| panic!("--iterations needs a positive integer")),
        );
      }
      other => panic!("unrecognised argument: {other}"),
    }
    index += 1;
  }

  let measuring = json.is_some() || rounds.is_some();
  if list {
    assert!(
      !measuring && only.is_none() && size.is_none() && iterations.is_none(),
      "--list takes no other argument"
    );
    return Request::List;
  }
  let Some(name) = only else {
    assert!(
      size.is_none() && iterations.is_none(),
      "--size and --iterations belong to the count mode, which --only <name> selects"
    );
    return Request::Measure { json, rounds };
  };
  assert!(
    !measuring,
    "--only counts one workload; --json and --rounds belong to the measuring mode"
  );
  let workload = rows
    .into_iter()
    .flatten()
    .copied()
    .find(|workload| workload.name == name)
    .unwrap_or_else(|| panic!("--only: no workload is named `{name}`; --list names them"));
  Request::Count {
    workload,
    size: size.unwrap_or_else(|| panic!("--only needs --size lo|hi")),
    iterations: iterations.unwrap_or_else(|| panic!("--only needs --iterations <n>")),
  }
}

fn value<'a>(args: &'a [String], index: &mut usize, flag: &str) -> &'a str {
  *index += 1;
  match args.get(*index) {
    Some(value) => value.as_str(),
    None => panic!("{flag} needs a value"),
  }
}

/// Where to write the JSON, read out of `--json <path>`, for a binary with no count mode.
pub fn json_destination(args: &[String]) -> Option<String> {
  match request(args, None) {
    Request::Measure { json, .. } => json,
    Request::List | Request::Count { .. } => {
      unreachable!("`request` refuses the count mode's flags where the mode is not offered")
    }
  }
}

/// Panics unless `workload`'s two sizes are a doubling.
pub fn assert_doubling(workload: &Workload) {
  assert_eq!(
    workload.hi,
    workload.lo * 2,
    "`{}` declares sizes that are not a doubling, so its ratio would not be a per-doubling \
     reading",
    workload.name
  );
}

/// Prints every one of `rows` for `--list`, one a line: `<name> <family> <lo> <hi>`.
pub fn list(rows: &[&'static Workload]) {
  for &workload in rows {
    assert_doubling(workload);
    println!(
      "{} {} {} {}",
      workload.name,
      workload.family.name(),
      workload.lo,
      workload.hi
    );
  }
}
