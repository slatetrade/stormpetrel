//! Each test here plants one mistake and runs all the others with it. It is red when they have
//! caught it.

use std::{env, format, process::Command, string::String, vec::Vec};

fn run(which: u32) {
  let done = Command::new("timeout")
    .arg("180")
    .arg(env::current_exe().unwrap())
    .args(["keys::", "--skip", "keys::planted", "--test-threads", "2"])
    .env("PLANTED", format!("{which}"))
    .output()
    .unwrap();
  let text = String::from_utf8_lossy(&done.stdout).into_owned();
  let red: Vec<&str> = text
    .lines()
    .filter_map(|line| line.strip_prefix("test ")?.strip_suffix(" ... FAILED"))
    .collect();
  assert!(
    done.status.success(),
    "{:?}, caught by {red:#?}",
    done.status
  );
}

#[test]
fn n00_nothing_is_planted_and_all_is_green() {
  run(0);
}

#[test]
fn n01_the_bit_alone_decides() {
  run(1);
}

#[test]
fn n02_the_state_turns_before_the_tag_is_checked() {
  run(2);
}

#[test]
fn n03_a_change_waits_for_no_acknowledgement() {
  run(3);
}

#[test]
fn n04_in_generation_0_a_word_of_ours_is_demanded() {
  run(4);
}

#[test]
fn n05_the_old_key_goes_at_once() {
  run(5);
}

#[test]
fn n06_the_limit_counts_the_connection() {
  run(6);
}

#[test]
fn n07_reserved_bits_are_looked_at_before_the_opening() {
  run(7);
}

#[test]
fn n08_no_look_at_the_order_of_keys_and_numbers() {
  run(8);
}

#[test]
fn n09_the_first_number_divides_and_nothing_else() {
  run(9);
}

#[test]
fn n10_the_key_in_the_place_of_a_missing_one_is_believed() {
  run(10);
}

#[test]
fn n11_one_rtt_opens_before_the_handshake_is_complete() {
  run(11);
}

#[test]
fn n12_an_opening_does_not_look_at_the_clock() {
  run(12);
}

#[test]
fn n13_a_later_change_does_not_wait() {
  run(13);
}

#[test]
fn n14_a_used_up_key_waits_as_well() {
  run(14);
}

#[test]
fn n15_nothing_is_kept_for_the_close() {
  run(15);
}

#[test]
fn n16_a_number_is_sealed_twice() {
  run(16);
}

#[test]
fn n17_a_failure_is_not_counted() {
  run(17);
}

#[test]
fn n18_what_does_not_open_is_an_invalid_token() {
  run(18);
}

#[test]
fn n19_the_port_is_not_compared() {
  run(19);
}

#[test]
fn n20_the_id_is_not_compared() {
  run(20);
}

#[test]
fn n21_a_mapped_address_is_another_one() {
  run(21);
}

#[test]
fn n22_any_date_ahead_is_good() {
  run(22);
}

#[test]
fn n23_a_reset_is_as_long_as_what_it_answers() {
  run(23);
}

#[test]
fn n24_a_short_datagram_can_be_a_reset() {
  run(24);
}

#[test]
fn n25_a_long_token_ends_the_attempt_unchecked() {
  run(25);
}

#[test]
fn n26_a_retry_may_give_the_same_id() {
  run(26);
}

#[test]
fn n27_the_phase_is_not_written() {
  run(27);
}

#[test]
fn n28_a_change_before_the_handshake_is_confirmed() {
  run(28);
}

#[test]
fn n29_an_old_packet_may_acknowledge_a_new_one() {
  run(29);
}

#[test]
fn n30_a_wish_outlives_its_change() {
  run(30);
}

#[test]
fn n31_a_peer_changes_twice_without_a_word() {
  run(31);
}

#[test]
fn n32_early_data_beside_one_rtt_keys() {
  run(32);
}

#[test]
fn n33_five_bits_covered_with_a_long_header() {
  run(33);
}

#[test]
fn n34_an_old_token_for_later_is_an_error() {
  run(34);
}

#[test]
fn n35_a_reset_of_41_answers_43() {
  run(35);
}

#[test]
fn n36_early_data_opens_behind_a_one_rtt_packet() {
  run(36);
}
