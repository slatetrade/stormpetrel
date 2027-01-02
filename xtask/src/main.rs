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

#[cfg(test)]
mod tests {
  use std::{collections::BTreeSet, fs};

  use super::workspace_root;

  fn parse_workflow_jobs(workflow: &str) -> BTreeSet<String> {
    let lines: Vec<&str> = workflow.lines().collect();
    let mut i = 0;

    while i < lines.len() && lines[i] != "jobs:" {
      i += 1;
    }
    assert!(i < lines.len(), "missing `jobs:` section");
    i += 1;

    let mut jobs = BTreeSet::new();
    while i < lines.len() {
      let line = lines[i];
      let trimmed = line.trim();
      if trimmed.is_empty() || trimmed.starts_with('#') {
        i += 1;
        continue;
      }
      let indent = line.bytes().take_while(|&b| b == b' ').count();
      if indent == 0 {
        break;
      }
      if indent == 2 {
        let code = trimmed.split('#').next().unwrap_or("").trim();
        let name = code
          .strip_suffix(':')
          .unwrap_or_else(|| panic!("expected job header under `jobs:`, found `{line}`"));
        assert!(!name.is_empty(), "empty job header under `jobs:`");
        assert!(
          jobs.insert(name.to_string()),
          "duplicate job `{name}` under `jobs:`"
        );
      }
      i += 1;
    }

    assert!(!jobs.is_empty(), "`jobs:` section has no jobs");
    jobs
  }

  fn parse_job_needs(workflow: &str, job_name: &str) -> BTreeSet<String> {
    let job_header = format!("  {job_name}:");
    let lines: Vec<&str> = workflow.lines().collect();
    let mut i = 0;

    while i < lines.len() && lines[i] != "jobs:" {
      i += 1;
    }
    assert!(i < lines.len(), "missing `jobs:` section");
    i += 1;

    while i < lines.len() {
      let line = lines[i];
      if !line.is_empty() && !line.starts_with(' ') && !line.starts_with('#') {
        break;
      }
      if line == job_header {
        break;
      }
      i += 1;
    }
    assert!(
      i < lines.len() && lines[i] == job_header,
      "missing job `{job_name}`"
    );
    i += 1;

    let mut needs = BTreeSet::new();
    let mut found_needs = false;
    while i < lines.len() {
      let line = lines[i];
      let trimmed = line.trim();
      if trimmed.is_empty() || trimmed.starts_with('#') {
        i += 1;
        continue;
      }
      let indent = line.bytes().take_while(|&b| b == b' ').count();
      if indent <= 2 {
        break;
      }
      if let Some(rest) = line.strip_prefix("    needs:") {
        assert!(!found_needs, "duplicate `needs:` in job `{job_name}`");
        found_needs = true;
        let value = rest.split('#').next().unwrap_or("").trim();
        if let Some(inner) = value.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
          for item in inner.split(',') {
            let dep = item.trim().trim_matches(['\'', '"']);
            if !dep.is_empty() {
              assert!(
                needs.insert(dep.to_string()),
                "duplicate `needs` entry `{dep}` in job `{job_name}`"
              );
            }
          }
          i += 1;
        } else if !value.is_empty() {
          let dep = value.trim_matches(['\'', '"']);
          assert!(
            needs.insert(dep.to_string()),
            "duplicate `needs` entry `{dep}` in job `{job_name}`"
          );
          i += 1;
        } else {
          i += 1;
          while i < lines.len() {
            let item_line = lines[i];
            let item_trimmed = item_line.trim();
            if item_trimmed.is_empty() || item_trimmed.starts_with('#') {
              i += 1;
              continue;
            }
            let item_indent = item_line.bytes().take_while(|&b| b == b' ').count();
            if item_indent < 6 {
              break;
            }
            let code = item_trimmed.split('#').next().unwrap_or("").trim();
            let dep = code
              .strip_prefix("- ")
              .unwrap_or_else(|| {
                panic!("expected `- <job>` in `{job_name}.needs`, found `{item_line}`")
              })
              .trim()
              .trim_matches(['\'', '"']);
            assert!(!dep.is_empty(), "empty `needs` entry in job `{job_name}`");
            assert!(
              needs.insert(dep.to_string()),
              "duplicate `needs` entry `{dep}` in job `{job_name}`"
            );
            i += 1;
          }
        }
        continue;
      }
      i += 1;
    }

    assert!(found_needs, "job `{job_name}` has no `needs:` section");
    assert!(!needs.is_empty(), "job `{job_name}` has empty `needs:`");
    needs
  }

  #[test]
  fn pull_request_ok_needs_every_other_job() {
    let root = workspace_root().expect("workspace root");
    let pr_workflow = fs::read_to_string(root.join(".github/workflows/pull-request.yml"))
      .expect("read pull-request.yml");

    let mut expected = parse_workflow_jobs(&pr_workflow);
    assert!(
      expected.remove("ok"),
      "pull-request.yml must define an `ok` job"
    );

    let ok_needs = parse_job_needs(&pr_workflow, "ok");
    assert_eq!(
      ok_needs, expected,
      "pull-request.yml job `ok` must list every other job in `needs`"
    );
  }
}
