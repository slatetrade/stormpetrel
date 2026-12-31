mod doc_check;
mod miri_test;
mod quote_check;
mod report;
mod shim_check;
mod symbols;
mod unsafe_check;

use std::{
  env,
  path::{Path, PathBuf},
  process,
};

/// Shared error type for every `xtask` subcommand.
type Error = Box<dyn std::error::Error>;

fn main() {
  if let Err(err) = run() {
    eprintln!("xtask: {err}");
    process::exit(1);
  }
}

fn run() -> Result<(), Error> {
  let mut args = env::args().skip(1);
  let Some(command) = args.next() else {
    print_help();
    return Ok(());
  };

  match command.as_str() {
    "quote-check" => {
      let mut fetch = false;
      let mut include_ignored = false;
      let mut dir = None;
      for arg in args {
        match arg.as_str() {
          "--fetch" => fetch = true,
          "--include-ignored" => include_ignored = true,
          other if other.starts_with('-') => {
            return Err(format!("unexpected quote-check argument: {other}").into());
          }
          other if dir.is_none() => dir = Some(other.to_string()),
          _ => return Err("too many quote-check arguments".into()),
        }
      }
      quote_check::run(dir.as_deref(), fetch, include_ignored)?;
    }
    "doc-check" => {
      let mut require_all = false;
      for arg in args {
        match arg.as_str() {
          "--require-all" => require_all = true,
          other => return Err(format!("unexpected doc-check argument: {other}").into()),
        }
      }
      doc_check::run(require_all)?;
    }
    "shim-check" => {
      if args.next().is_some() {
        return Err("shim-check takes no arguments".into());
      }
      shim_check::run()?;
    }
    "miri-test" => {
      let mut borrows = None;
      let mut target = None;
      let mut skip = None;
      let mut positional = Vec::new();
      while let Some(arg) = args.next() {
        if arg == "--borrows" {
          borrows = Some(args.next().ok_or("--borrows needs `stacked` or `tree`")?);
        } else if arg == "--target" {
          target = Some(args.next().ok_or("--target needs a target triple")?);
        } else if arg == "--skip" {
          if skip.is_some() {
            return Err("duplicate --skip argument".into());
          }
          let pattern = args.next().ok_or("--skip needs a test-name filter")?;
          if pattern.is_empty() || pattern.starts_with('-') {
            return Err(format!("--skip needs a test-name filter, not `{pattern}`").into());
          }
          skip = Some(pattern);
        } else if arg.starts_with("--") {
          return Err(format!("unexpected miri-test argument: {arg}").into());
        } else {
          positional.push(arg);
        }
      }
      let borrows = match borrows {
        Some(name) => Some(miri_test::Borrows::parse(&name)?),
        None => None,
      };
      let mut positional = positional.into_iter();
      let Some(crate_name) = positional.next() else {
        return Err("miri-test needs a crate name".into());
      };
      let only = positional.next();
      if positional.next().is_some() {
        return Err("too many miri-test arguments".into());
      }
      let filter = match (only.as_deref(), skip.as_deref()) {
        (Some(_), Some(_)) => {
          return Err("miri-test takes a filter or --skip, not both".into());
        }
        (Some(pattern), None) => Some(miri_test::TestFilter::Only(pattern)),
        (None, Some(pattern)) => Some(miri_test::TestFilter::Skip(pattern)),
        (None, None) => None,
      };
      miri_test::run(&crate_name, filter, borrows, target.as_deref())?;
    }
    "unsafe-check" => {
      if args.next().is_some() {
        return Err("unsafe-check takes no arguments".into());
      }
      unsafe_check::run()?;
    }
    "-h" | "--help" | "help" => print_help(),
    other => return Err(format!("unknown command: {other}").into()),
  }

  Ok(())
}

fn print_help() {
  println!(
    "\
Usage:
  cargo run -p xtask -- quote-check [--fetch] [--include-ignored] [<spec-dir>]
  cargo run -p xtask -- doc-check [--require-all]
  cargo run -p xtask -- shim-check
  cargo run -p xtask -- miri-test [--borrows <stacked|tree>] [--target <triple>] <crate> [<filter> | --skip <filter>]
  cargo run -p xtask -- unsafe-check

`quote-check` verifies RFC quotations and ABNF productions in `.rs` and `.md` comments
against cached RFC texts in `{}/` (`--fetch` downloads them from rfc-editor.org).
`doc-check` verifies private and public intra-doc links and path-qualified callee claims.
`shim-check` verifies every `#[no_panic]` shim in `no-panic-shims/tests/no_panic.rs` is written
opaque and instantiated in the release fat-LTO test binary.
`miri-test` runs `cargo +nightly miri test` with per-test and per-crate watchdogs.
`unsafe-check` verifies every library crate root holds `forbid`/`deny(unsafe_code)` with no
unlisted module lowering it.
",
    quote_check::DEFAULT_DIR
  );
}

fn workspace_root() -> Result<PathBuf, Error> {
  let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
  manifest_dir
    .parent()
    .map(Path::to_path_buf)
    .ok_or_else(|| "xtask manifest has no parent directory".into())
}
