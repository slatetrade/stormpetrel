use core::time::Duration;
use std::vec::Vec;

use super::*;
use crate::{
  keys::{
    plain::Plain,
    testing::{KINDS, Unsealed, id, ms, unsealed},
  },
  packet_number,
  transport_params::EndpointRole,
};

const PTO: Duration = Duration::from_millis(60);

/// One side of a connection with keys at all levels.
fn all_levels(plain: Plain, side: EndpointRole) -> Levels<Plain> {
  let mut levels = Levels::new();
  let (headers, packets) = plain.initial(&id(&[7; 8]), side);
  levels.install_initial(headers, packets);
  let (headers, packets) = plain.keys(PacketType::ZeroRtt, side, 1);
  levels.install_early(headers, packets);
  let (headers, packets) = plain.keys(PacketType::Handshake, side, 2);
  levels.install_handshake(headers, packets);
  let (headers, packets) = plain.keys(PacketType::OneRtt, side, 3);
  levels.install_data(headers, packets, packets.next_generation(), u64::MAX);
  levels
}

fn both_sides(plain: Plain) -> [Levels<Plain>; 2] {
  [EndpointRole::Client, EndpointRole::Server].map(|side| {
    let mut levels = all_levels(plain, side);
    levels.complete();
    levels
  })
}

/// A client that has the keys to seal a packet of `kind`. For early data that is one without 1-RTT
/// keys.
fn client_for(kind: PacketType, plain: Plain) -> Levels<Plain> {
  let mut client = all_levels(plain, EndpointRole::Client);
  if kind.is_zero_rtt() {
    client.forget(PacketType::OneRtt);
  }
  client
}

/// A packet, and where its number begins.
fn seal(levels: &mut Levels<Plain>, kind: PacketType, number: u64) -> (Vec<u8>, usize) {
  let encoded = packet_number::encode(number, None).unwrap();
  let Unsealed {
    written,
    mut packet,
  } = unsealed(kind, encoded, 0, b"frames");
  levels
    .seal(ms(1), kind, Purpose::Traffic, number, &written, &mut packet)
    .unwrap();
  (packet, written.pn_offset())
}

fn open(
  levels: &mut Levels<Plain>,
  kind: PacketType,
  (packet, at): &mut (Vec<u8>, usize),
) -> Result<Opened, Unopened> {
  levels.open(ms(1), PTO, kind, *at, None, packet)
}

#[test]
fn each_level_opens_what_the_other_side_has_sealed_there_and_nothing_else() {
  let plain = Plain::new(0);
  let [mut client, mut server] = both_sides(plain);
  for kind in KINDS {
    let sealed = seal(&mut client_for(kind, plain), kind, 5);
    for tried in KINDS {
      let mut packet = sealed.clone();
      let opened = open(&mut server, tried, &mut packet);
      if tried == kind {
        let opened = opened.unwrap();
        assert_eq!((opened.number(), opened.generation()), (5, 0));
        assert_eq!(packet.0[opened.payload()], b"frames"[..]);
      } else {
        assert_eq!(opened, Err(Unopened::Refused), "{kind:?} as {tried:?}");
      }
      // Nobody opens what he has sealed himself.
      assert_eq!(
        open(&mut client, tried, &mut sealed.clone()),
        Err(Unopened::Refused)
      );
    }
  }
}

#[test]
fn early_data_goes_one_way_and_ends_with_the_first_one_rtt_keys() {
  let plain = Plain::new(0);
  let [mut client, mut server] = both_sides(plain);
  let number = packet_number::encode(0, None).unwrap();
  let Unsealed {
    written,
    mut packet,
  } = unsealed(PacketType::ZeroRtt, number, 0, b"frames");
  assert_eq!(
    server.seal(
      ms(1),
      PacketType::ZeroRtt,
      Purpose::Traffic,
      0,
      &written,
      &mut packet
    ),
    Err(TransportError::InternalError)
  );
  let mut early = client_for(PacketType::ZeroRtt, plain);
  let mut sealed = seal(&mut early, PacketType::ZeroRtt, 0);
  assert!(open(&mut server, PacketType::ZeroRtt, &mut sealed).is_ok());

  // With 1-RTT keys nothing more goes that way.
  let number = packet_number::encode(1, None).unwrap();
  let Unsealed {
    written,
    mut packet,
  } = unsealed(PacketType::ZeroRtt, number, 0, b"frames");
  let (kind, purpose) = (PacketType::ZeroRtt, Purpose::Traffic);
  assert_eq!(
    client.seal(ms(1), kind, purpose, 1, &written, &mut packet),
    Err(TransportError::InternalError)
  );
  assert_eq!(
    early.seal(ms(1), kind, purpose, 1, &written, &mut packet),
    Ok(())
  );
}

#[test]
fn early_data_behind_a_one_rtt_packet_is_thrown_away_and_is_no_failure() {
  let plain = Plain::new(0);
  let [mut client, mut server] = both_sides(plain);
  // This client goes on with early data, though it has 1-RTT keys.
  let mut early = client_for(PacketType::ZeroRtt, plain);
  let [mut zero, mut one, mut four] =
    [0, 1, 4].map(|number| seal(&mut early, PacketType::ZeroRtt, number));
  let [mut two, mut three] = [2, 3].map(|number| seal(&mut client, PacketType::OneRtt, number));
  assert!(open(&mut server, PacketType::ZeroRtt, &mut zero).is_ok());
  assert!(open(&mut server, PacketType::OneRtt, &mut three).is_ok());
  assert!(open(&mut server, PacketType::OneRtt, &mut two).is_ok());
  // One that was late is as good as before.
  assert!(open(&mut server, PacketType::ZeroRtt, &mut one).is_ok());
  assert_eq!(
    open(&mut server, PacketType::ZeroRtt, &mut four),
    Err(Unopened::Refused)
  );
  assert_eq!(server.failed, 0);
}

#[test]
fn a_packet_for_which_there_are_no_keys_stays_as_it_is_and_is_no_failure() {
  for kind in KINDS {
    let [_, mut server] = both_sides(Plain::new(0));
    let mut packet = seal(&mut client_for(kind, Plain::new(0)), kind, 0);
    let came = packet.clone();
    assert!(server.has(kind));
    server.forget(kind);
    assert!(!server.has(kind));
    assert_eq!(
      KINDS.map(|other| server.has(other)),
      KINDS.map(|other| other != kind)
    );
    assert_eq!(open(&mut server, kind, &mut packet), Err(Unopened::NoKeys));
    assert_eq!(packet, came);
    assert_eq!(server.failed, 0);

    let number = packet_number::encode(0, None).unwrap();
    let Unsealed {
      written,
      mut packet,
    } = unsealed(kind, number, 0, b"frames");
    assert_eq!(
      server.seal(ms(1), kind, Purpose::Traffic, 0, &written, &mut packet),
      Err(TransportError::InternalError)
    );
  }
}

#[test]
fn a_server_opens_no_one_rtt_packet_before_the_handshake_is_complete() {
  let plain = Plain::new(0);
  let mut client = all_levels(plain, EndpointRole::Client);
  let mut server = all_levels(plain, EndpointRole::Server);
  let mut packet = seal(&mut client, PacketType::OneRtt, 0);
  let came = packet.clone();
  assert_eq!(
    open(&mut server, PacketType::OneRtt, &mut packet),
    Err(Unopened::NoKeys)
  );
  assert_eq!((&packet, server.failed), (&came, 0));
  // It may seal all the same.
  seal(&mut server, PacketType::OneRtt, 0);

  server.complete();
  assert!(open(&mut server, PacketType::OneRtt, &mut packet).is_ok());
}

#[test]
fn a_retry_makes_other_initial_keys() {
  let plain = Plain::new(0);
  let [first, second] = [id(&[1; 8]), id(&[2; 20])];
  let side = |side, id| {
    let mut levels = Levels::<Plain>::new();
    let (headers, packets) = plain.initial(&id, side);
    levels.install_initial(headers, packets);
    levels
  };
  let mut client = side(EndpointRole::Client, first);
  let mut old = seal(&mut client, PacketType::Initial, 0);
  let (headers, packets) = plain.initial(&second, EndpointRole::Client);
  client.install_initial(headers, packets);
  let mut new = seal(&mut client, PacketType::Initial, 1);
  let mut server = side(EndpointRole::Server, second);
  assert_eq!(
    open(&mut server, PacketType::Initial, &mut old),
    Err(Unopened::Refused)
  );
  assert!(open(&mut server, PacketType::Initial, &mut new).is_ok());
}

#[test]
fn failures_are_counted_for_the_whole_connection_and_with_whatever_key() {
  let plain = Plain::new(0).with_limits(KeyLimits::new(1 << 20, 9));
  let [mut client, mut server] = both_sides(plain);
  let mut number = 0;
  for round in 0..3 {
    for kind in [
      PacketType::Initial,
      PacketType::Handshake,
      PacketType::OneRtt,
    ] {
      // One that opens is none, and neither is one that is too short.
      assert!(open(&mut server, kind, &mut seal(&mut client, kind, number)).is_ok());
      assert_eq!(
        open(&mut server, kind, &mut (std::vec![0x40; 21], 2)),
        Err(Unopened::TooShort)
      );
      number += 1;
      let mut damaged = seal(&mut client, kind, number);
      *damaged.0.last_mut().unwrap() ^= 0x80;
      assert_eq!(
        open(&mut server, kind, &mut damaged),
        Err(Unopened::Refused)
      );
      number += 1;
    }
    assert_eq!(server.failed, 3 * (round + 1));
  }
  // Nine may fail. The tenth ends the connection, and after it not even an honest one opens.
  let over = Err(Unopened::Broken(TransportError::AeadLimitReached));
  let mut damaged = seal(&mut client, PacketType::OneRtt, number);
  *damaged.0.last_mut().unwrap() ^= 0x80;
  assert_eq!(open(&mut server, PacketType::OneRtt, &mut damaged), over);
  let mut honest = seal(&mut client, PacketType::OneRtt, number + 1);
  let came = honest.clone();
  assert_eq!(open(&mut server, PacketType::OneRtt, &mut honest), over);
  assert_eq!(honest, came);
  // What the connection says at its end still goes out.
  seal(&mut server, PacketType::OneRtt, 0);
}

#[test]
fn every_level_counts_what_it_seals() {
  let plain = Plain::new(0).with_limits(KeyLimits::new(8, 1));
  for kind in KINDS {
    let mut client = client_for(kind, plain);
    for number in 0..8 {
      seal(&mut client, kind, number);
    }
    let encoded = packet_number::encode(8, None).unwrap();
    let Unsealed {
      written,
      mut packet,
    } = unsealed(kind, encoded, 0, b"frames");
    assert_eq!(
      client.seal(ms(1), kind, Purpose::Close, 8, &written, &mut packet),
      Err(TransportError::AeadLimitReached),
      "{kind:?}"
    );
  }
}

#[cfg(feature = "simulation")]
#[test]
fn check_and_digest_look_at_the_real_state() {
  let mut levels = all_levels(Plain::new(0), EndpointRole::Client);
  levels.check().unwrap();
  let same = all_levels(Plain::new(0), EndpointRole::Client);
  assert_eq!(levels.digest(), same.digest());
  // The keys themselves are no part of it, but whether they are there.
  let mut digests = std::vec![levels.digest()];
  for kind in KINDS {
    if !kind.is_zero_rtt() {
      seal(&mut levels, kind, 3);
      digests.push(levels.digest());
    }
  }
  levels.complete();
  digests.push(levels.digest());
  levels.confirm();
  digests.push(levels.digest());
  let _ = open(
    &mut levels,
    PacketType::Handshake,
    &mut (std::vec![0xe0; 60], 20),
  );
  digests.push(levels.digest());
  for kind in KINDS {
    levels.check().unwrap();
    levels.forget(kind);
    digests.push(levels.digest());
  }
  let count = digests.len();
  digests.sort_unstable();
  digests.dedup();
  assert_eq!(digests.len(), count);

  levels.is_over = true;
  levels.failed = 0;
  assert!(levels.check().is_err());
}
