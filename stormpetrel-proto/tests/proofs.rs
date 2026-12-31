//! For one run: the proofs that otherwise wait for the whole CI.

use std::{path::PathBuf, process::Command};

fn root() -> PathBuf {
  PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/.."))
}

fn show(name: &str, command: &mut Command, lines: usize) -> bool {
  let out = command.output().unwrap();
  let all = [out.stdout, out.stderr].concat();
  let text = String::from_utf8_lossy(&all);
  let all: Vec<&str> = text.lines().collect();
  let from = all.len().saturating_sub(lines);
  println!("== {name}: {}", out.status);
  for line in &all[from..] {
    println!("{line}");
  }
  out.status.success()
}

fn cargo(name: &str, args: &[&str], env: &[(&str, &str)]) -> bool {
  let mut command = Command::new(env!("CARGO"));
  command
    .current_dir(root())
    .args(args)
    .env("CARGO_TARGET_DIR", "/tmp/proofs")
    .env_remove("RUSTFLAGS")
    .envs(env.iter().copied());
  show(name, &mut command, 80)
}

#[test]
fn the_proofs() {
  let lto = [("CARGO_PROFILE_RELEASE_LTO", "fat")];
  let docs = [("RUSTDOCFLAGS", "-Dwarnings")];
  let done = [
    cargo(
      "no-panic",
      &[
        "test",
        "-p",
        "no-panic-shims",
        "--release",
        "--features",
        "test-no-panic",
        "--test",
        "no_panic",
      ],
      &lto,
    ),
    cargo(
      "shim-check",
      &["run", "-p", "xtask", "--", "shim-check"],
      &[],
    ),
    cargo(
      "doc-check",
      &["run", "-p", "xtask", "--", "doc-check", "--require-all"],
      &[],
    ),
    cargo(
      "quote-check",
      &["run", "-p", "xtask", "--", "quote-check", "--fetch"],
      &[],
    ),
    cargo(
      "docs, all features",
      &[
        "doc",
        "--workspace",
        "--exclude",
        "xtask",
        "--all-features",
        "--no-deps",
      ],
      &docs,
    ),
    cargo(
      "docs, no feature",
      &[
        "doc",
        "-p",
        "stormpetrel-proto",
        "--no-default-features",
        "--no-deps",
      ],
      &docs,
    ),
    cargo(
      "package",
      &["package", "-p", "stormpetrel-proto", "--allow-dirty"],
      &[],
    ),
    cargo(
      "lints of the benches",
      &["clippy", "-p", "perf", "--benches"],
      &[],
    ),
    cargo(
      "wall clock",
      &[
        "bench",
        "-p",
        "perf",
        "--bench",
        "wall_clock",
        "--",
        "--rounds",
        "3",
      ],
      &[],
    ),
  ];
  assert!(done.iter().all(|good| *good), "{done:?}");
  panic!("red, so that the output is shown: {done:?}");
}

#[test]
fn the_counts() {
  assert!(cargo(
    "bench build",
    &["bench", "-p", "perf", "--bench", "wall_clock", "--no-run"],
    &[],
  ));
  let script = r#"
    sudo apt-get install -y --no-install-recommends valgrind > /dev/null 2>&1
    bin=$(ls -t /tmp/proofs/release/deps/wall_clock-* | grep -v '\.d$' | head -1)
    for row in quic_seal_1200 quic_open_1200 quic_short_header; do
      for n in 10 20; do
        valgrind --tool=callgrind --callgrind-out-file=/dev/null "$bin" --only $row --size hi --iterations $n 2>&1 | grep -E 'Collected' | sed "s/^/$row $n /"
      done
    done
  "#;
  assert!(show(
    "counts",
    Command::new("bash").arg("-c").arg(script),
    40
  ));
  panic!("red, so that the counts are shown");
}
