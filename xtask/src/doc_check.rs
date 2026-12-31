//! Checks over the claims this workspace's documentation makes.
//!
//! Covers two checks:
//! - `doc-links`: documents every workspace crate with `--document-private-items`
//!   under `-D rustdoc::broken_intra_doc_links`, catching broken intra-doc links
//!   on private items as well as public ones.
//! - `path-qualified callee`: verifies that doc comments asserting a
//!   `module::callee` name an identifier that both exists in that module and is
//!   referenced in the item's body.

use crate::{
  Error,
  report::{self, Report},
};
use std::{
  collections::HashMap,
  fs,
  path::{Path, PathBuf},
  process::Command,
};

/// Runs every documentation check.
pub fn run(require_all: bool) -> Result<(), Error> {
  let mut report = Report::new("doc-check");
  let root = crate::workspace_root()?;
  callees(&root, &mut report)?;
  intra_doc_links(&root, &mut report)?;
  report.finish(require_all)
}

/// tool's output inside a failure message.
///
/// The TAIL rather than the head: cargo prints the summary error last, and a
/// long build log's opening lines are progress rather than diagnosis.
fn indented_tail(text: &str) -> String {
  const LINES: usize = 12;
  let lines: Vec<&str> = text
    .lines()
    .filter(|line| !line.trim().is_empty())
    .collect();
  lines[lines.len().saturating_sub(LINES)..]
    .iter()
    .map(|line| format!("    {line}"))
    .collect::<Vec<_>>()
    .join("\n")
}

/// The rustdoc flags [`intra_doc_links`]'s pass runs under, set rather than
/// inherited.
///
/// SET, because the ambient value is what hid the defect this check exists
/// for: `RUSTDOCFLAGS` leaking out of a shell was the only reason the dangling
/// link was ever seen, and a gate whose answer depends on the caller's
/// environment is not a gate. `Command::env` replaces the variable for the
/// child, so this run asks the same question from CI, from a developer's
/// shell, and from a shell that happens to export something else.
///
/// ONE lint rather than `-Dwarnings`, and the boundary is deliberate. rustdoc
/// has other lints that fire on private items and each is its own backlog with
/// its own argument: run this same pass with `RUSTDOCFLAGS` set to
/// `-W rustdoc::all` and `redundant_explicit_link` alone warns twelve times, plus one
/// `missing_crate_level_docs`. This check's name is the whole of what it
/// denies, so a green run here says exactly one thing and does not imply the
/// others.
const PRIVATE_DOC_RUSTDOCFLAGS: &str = "-D rustdoc::broken_intra_doc_links";

/// Fails when an intra-doc link does not resolve — over the workspace's
/// PRIVATE items as well as its public ones.
///
/// # The hole this closes
///
/// CI already documents the workspace under `RUSTDOCFLAGS: --cfg docsrs
/// -Dwarnings`, so `rustdoc::broken_intra_doc_links` is denied there. But
/// `cargo doc` does not document PRIVATE items, and rustdoc resolves links
/// only in the items it documents — so that denial covers the public surface
/// and nothing else. A dangling `[is_mechanism]` written onto a private item
/// in `http-semantics/src/range/multipart.rs` — a file that is almost entirely
/// private, as much of that crate is — passed that build, and was seen only
/// because an ambient `RUSTDOCFLAGS` leaked into `documented_items`'s own
/// `--document-private-items` pass. The green was narrower than the name: "no
/// broken doc links" meant "no broken doc links where a doc link was
/// documented".
///
/// Turning it on found sixteen, in five of the workspace's nine crates.
///
/// # Why not `documented_items`'s pass, which already carries the flag
///
/// It was the cheaper place and it is the wrong one, for three reasons that
/// each show up in the numbers above. That pass iterates `stormpetrel`, two
/// crates holding three of the sixteen; the other thirteen are outside it and
/// a lint carried there would still be green on them. It needs nightly
/// and SKIPS without it, so the stable `docs.yml` job would carry none of this.
/// And its failure arm says "The crate most likely does not build" — a true
/// sentence about a build failure and a false one about a lint, which is one
/// exit code standing for two different facts, the shape this command exists
/// to remove.
///
/// # What decides it, and what only describes it
///
/// The VERDICT is `cargo`'s exit status and nothing else. [`unresolved_links`]
/// reads rustdoc's wording to name the sites, and a matcher over another
/// tool's output is a guess — the same argument `nightly_runs` makes. So a
/// rustdoc that reworded its diagnostic costs this check its per-site
/// messages and cannot cost it the failure: a non-zero exit with nothing
/// matched is reported as a failure that names what it could not parse, never
/// as a pass.
///
/// `--keep-going` so one crate's denied lint does not stop the workspace and
/// leave the rest unexamined; the run reports every site it found rather than
/// the first crate's.
fn intra_doc_links(root: &Path, report: &mut Report) -> Result<(), Error> {
  let members = workspace_members(root)?;
  let output = Command::new("cargo")
    .current_dir(root)
    .env("RUSTDOCFLAGS", PRIVATE_DOC_RUSTDOCFLAGS)
    .args([
      "doc",
      "--workspace",
      "--all-features",
      "--no-deps",
      "--document-private-items",
      "--keep-going",
    ])
    .output()
    .map_err(|err| format!("could not run cargo doc: {err}"))?;
  let stderr = String::from_utf8_lossy(&output.stderr);
  let found = unresolved_links(&stderr);
  for (site, link) in &found {
    report.fail(format!(
      "{site}: unresolved intra-doc link to `{link}`.\n  \
       Give it a path that resolves (`Self::name`, `module::name`, \
       `crate::path::Name`), or escape the brackets as `\\[` and `\\]` where the \
       text is a citation rather than a link."
    ));
  }
  if !output.status.success() && found.is_empty() {
    report.fail(format!(
      "doc-links: `cargo doc --document-private-items` failed and named no \
       unresolved link.\n  \
       That is NOT this check's finding: it denies one lint, and a failure it \
       cannot attribute to that lint is a build failure or a rustdoc whose \
       diagnostic no longer reads the way this parses. Either way the run is \
       reported rather than passed.\n  \
       What it printed:\n{}",
      indented_tail(&stderr)
    ));
  }
  report.checked(format!(
    "doc-links: {} workspace crate(s) documented with `--document-private-items` \
     under `{PRIVATE_DOC_RUSTDOCFLAGS}`, {} unresolved link(s)",
    members.len(),
    found.len()
  ));
  Ok(())
}

/// What [`unresolved_links`] reports in place of a `file:line` rustdoc did not
/// print — see that function for why it is not guessed.
const NO_LOCATION: &str = "<rustdoc printed no location>";

/// Every `(site, link)` pair rustdoc named in `stderr`.
///
/// rustdoc prints the diagnostic and the location on two separate lines —
/// ``error: unresolved link to `name` `` then `  --> path:line:col` — so the
/// pair is assembled across them. A diagnostic whose location line never
/// arrives (rustdoc omits it for a doc comment whose span it cannot map, which
/// happens where an outer `///` on a `mod` declaration merges with the file's
/// own `//!`) is still reported, under [`NO_LOCATION`] in place of a site,
/// because a finding this cannot place is still a finding — and a site GUESSED
/// from the last `Documenting <crate>` line cargo printed would be a wrong
/// `file:line` under `--keep-going`'s interleaving, which is worse than none.
///
/// It matches the diagnostic at BOTH levels, `error` and `warning`, though
/// this command only ever runs the lint denied. A pass that ran it as a
/// warning would otherwise report nothing at all and read as clean.
fn unresolved_links(stderr: &str) -> Vec<(String, String)> {
  const HEAD: &str = "unresolved link to `";
  let mut found: Vec<(String, String)> = Vec::new();
  for line in stderr.lines() {
    let trimmed = line.trim_start();
    if let Some(rest) = trimmed
      .strip_prefix("error: ")
      .or_else(|| trimmed.strip_prefix("warning: "))
      .and_then(|rest| rest.strip_prefix(HEAD))
      && let Some(link) = rest.strip_suffix('`')
    {
      found.push((NO_LOCATION.to_string(), link.to_string()));
      continue;
    }
    if let Some(site) = trimmed.strip_prefix("--> ")
      && let Some(last) = found.last_mut()
      && last.0 == NO_LOCATION
    {
      last.0 = site.trim().to_string();
    }
  }
  found
}

/// The workspace's own packages, by name, asked of `cargo` rather than read
/// off a list in this file.
///
/// This check's denominator, and the reason it is not a constant: every other
/// check here iterates `stormpetrel`, and `unclaimed_snapshots` exists
/// because an edit to that list silently shrinks what a run examines. A gate
/// added to close a too-narrow green must not be given a set that can be
/// narrowed the same way, so the set is `--workspace`'s own and the count is
/// cargo's answer about it.
fn workspace_members(root: &Path) -> Result<Vec<String>, Error> {
  let output = Command::new("cargo")
    .current_dir(root)
    .args(["metadata", "--no-deps", "--format-version", "1"])
    .output()
    .map_err(|err| format!("could not run cargo metadata: {err}"))?;
  if !output.status.success() {
    return Err(
      format!(
        "`cargo metadata --no-deps` failed:\n{}",
        indented_tail(&String::from_utf8_lossy(&output.stderr))
      )
      .into(),
    );
  }
  let text = String::from_utf8_lossy(&output.stdout);
  let value = json::parse(&text).map_err(|err| format!("could not parse cargo metadata: {err}"))?;
  let packages = value
    .get("packages")
    .and_then(json::Value::as_array)
    .ok_or("cargo metadata has no `packages` array")?;
  let mut names: Vec<String> = packages
    .iter()
    .filter_map(|package| package.get("name").and_then(json::Value::as_str))
    .map(str::to_string)
    .collect();
  names.sort();
  if names.is_empty() {
    return Err("cargo metadata named no workspace package".into());
  }
  Ok(names)
}

/// Every `.rs` file under `dir`, recursively.
///
/// Every io error names the directory it came from. A Rust io error carries no
/// path, so the bare `?` this used to be surfaced `No such file or directory
/// (os error 2)` as the command's ENTIRE output — a message that cannot be
/// acted on, from a check whose whole subject is saying what it could not
/// reach.
fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), Error> {
  let entries =
    fs::read_dir(dir).map_err(|err| format!("could not read {}: {err}", dir.display()))?;
  for entry in entries {
    let path = entry
      .map_err(|err| format!("could not read an entry of {}: {err}", dir.display()))?
      .path();
    if path.is_dir() {
      collect_rs_files(&path, out)?;
    } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
      out.push(path);
    }
  }
  Ok(())
}

/// The library crates whose `src/` trees are scanned for path-qualified callee
/// claims.
const GATED_CRATES: &[&str] = &["stormpetrel-proto", "stormpetrel"];

/// Every `.rs` file under each gated crate's `src/` directory, sorted, beside
/// its per-crate census.
fn gated_files(
  root: &Path,
  check: &str,
  report: &mut Report,
) -> Result<(Vec<PathBuf>, String), Error> {
  let mut files = Vec::new();
  let mut counts = Vec::new();
  for krate in GATED_CRATES {
    let dir = root.join(krate).join("src");
    if !dir.is_dir() {
      report.fail(format!(
        "{check}: `{krate}` has no `src` directory at {}.",
        dir.display()
      ));
      counts.push(format!("{krate} UNREACHED"));
      continue;
    }
    let before = files.len();
    collect_rs_files(&dir, &mut files)?;
    counts.push(format!("{krate} {}", files.len() - before));
  }
  files.sort();
  Ok((files, counts.join(", ")))
}

fn callees(root: &Path, report: &mut Report) -> Result<(), Error> {
  let (files, census) = gated_files(root, "path-qualified callee", report)?;
  let modules = module_index(&files)?;

  let mut mentions = 0usize;
  let mut exempt = 0usize;
  let mut unresolved = 0usize;
  for file in &files {
    let text = fs::read_to_string(file)?;
    let display = report::site(file.strip_prefix(root).unwrap_or(file));
    for item in items_in(&text) {
      let (comments, body) = split_comments(&item);
      // The same scope the failures are decided in ([`callee_scope`]), so the
      // printed count and the gate cannot disagree about what is exempt.
      let (markers, _) = callee_scope(&comments, &body, &text);
      for (path, _) in assertive_mentions(&comments) {
        mentions += 1;
        if exemption_reason(markers, &path).is_some_and(|reason| !reason.trim().is_empty()) {
          exempt += 1;
        } else if matches!(module_half(&modules, &path), ModuleHalf::Unresolvable) {
          unresolved += 1;
        }
      }
      for problem in callee_problems(&item, &text, &modules) {
        report.fail(format!("{display}: {problem}"));
      }
    }
  }
  report.checked(format!(
    "path-qualified callee: {mentions} mentions checked, {exempt} exempt, \
     {unresolved} whose module half is none of the scanned crates' to resolve; \
     files scanned: {census}"
  ));
  Ok(())
}

/// Every module the scanned crates — the `src` of each of `stormpetrel` —
/// declare as a FILE, by leaf name, beside that file's text.
///
/// `foo.rs` and `foo/mod.rs` are both module `foo`; `lib.rs` is a crate root
/// and names no module. Two files that land on the same leaf name — every
/// `tests.rs` in the set, and now any leaf two of the scanned crates both
/// spell — are joined, which errs towards a false PASS, the direction every
/// judgement in this check errs. One index across crates rather than one per
/// crate is that same direction taken deliberately: a mention resolves
/// against a module of the same leaf name in a sibling crate, so the widening
/// can only turn a failure into a pass, never the reverse.
///
/// A file, not the rustdoc JSON `continuity` reads: this check runs on stable
/// too, and it would be an odd trade to make the cheapest of the three
/// nightly-only for a lookup that a directory listing answers.
fn module_index(files: &[PathBuf]) -> Result<HashMap<String, String>, Error> {
  let mut index: HashMap<String, String> = HashMap::new();
  for file in files {
    let stem = file.file_stem().and_then(|stem| stem.to_str());
    let name = match stem {
      Some("mod") => file.parent().and_then(Path::file_name),
      Some("lib") => None,
      _ => file.file_stem(),
    };
    let Some(name) = name.and_then(|name| name.to_str()) else {
      continue;
    };
    let text = fs::read_to_string(file)?;
    index.entry(name.to_string()).or_default().push_str(&text);
  }
  Ok(index)
}

/// What [`module_index`] can say about the module half of a path-qualified
/// mention.
enum ModuleHalf {
  /// The module the scanned set declares under that name does name the item.
  Holds,
  /// It exists, and never names the item — the claim is checkable and false.
  Absent,
  /// No module of the scanned set answers to that name, so nothing here can
  /// settle it: `core::str`'s modules, a `crate`/`self`/`super` prefix, a
  /// module of another crate. Counted by [`callees`] rather than passed over
  /// in silence — the mention is checked on its final segment and NOT on its
  /// module half, and a run should say how many of its mentions are in that
  /// position.
  Unresolvable,
}

/// Whether the module `path` names holds `path`'s final segment.
///
/// The module half is the segment immediately before the last one, which is
/// the one the path claims the item lives in. Membership is the same
/// deliberately loose test [`names_identifier`] applies to an item's own body,
/// applied to the module's file: a re-export, a declaration, or a mention in
/// that file all count. A false PASS here costs nothing; a false FAILURE
/// costs the gate.
fn module_half(index: &HashMap<String, String>, path: &str) -> ModuleHalf {
  let segments: Vec<&str> = path.split("::").collect();
  let (Some(name), Some(module)) = (
    segments.last(),
    segments
      .len()
      .checked_sub(2)
      .and_then(|at| segments.get(at)),
  ) else {
    return ModuleHalf::Unresolvable;
  };
  let Some(text) = index.get(*module) else {
    return ModuleHalf::Unresolvable;
  };
  if names_identifier(text, name) {
    ModuleHalf::Holds
  } else {
    ModuleHalf::Absent
  }
}

/// Splits `text` into non-overlapping items: a leading run of comment lines
/// (`//`, `///`, or `//!`, any mixture) plus the source that follows it up to
/// the next such run, or EOF.
///
/// Code with no leading comment run at all — before the file's first
/// comment, or right after an item whose own run was empty — belongs to no
/// item and is not scanned. That is not a blind spot: a path-qualified
/// mention can only ever live inside a comment, so code no item's comments
/// cover has nothing this check could find in it anyway.
fn items_in(text: &str) -> Vec<String> {
  let lines: Vec<&str> = text.lines().collect();
  let is_comment = |line: &str| line.trim_start().starts_with("//");
  let mut starts = Vec::new();
  for (index, line) in lines.iter().enumerate() {
    if is_comment(line) && (index == 0 || !is_comment(lines[index - 1])) {
      starts.push(index);
    }
  }
  starts
    .iter()
    .enumerate()
    .map(|(position, &start)| {
      let end = starts.get(position + 1).copied().unwrap_or(lines.len());
      lines[start..end].join("\n")
    })
    .collect()
}

/// `item`'s leading comment lines (`//`, `///`, or `//!`, any mixture),
/// rejoined with `\n`, and everything from the first non-comment line on.
fn split_comments(item: &str) -> (String, String) {
  let lines: Vec<&str> = item.lines().collect();
  let split_at = lines
    .iter()
    .position(|line| !line.trim_start().starts_with("//"))
    .unwrap_or(lines.len());
  (lines[..split_at].join("\n"), lines[split_at..].join("\n"))
}

/// Mentions this item asserts and does not use.
///
/// Two conditions, both required, and neither alone is enough:
///
/// - **Path-qualified**, which is the whole of why this can be a gate rather
///   than a lint: an unqualified name in prose is usually an English word —
///   797 sites, `close` 74 of them — while `module::name` is a claim that
///   THIS function, from THIS module, is what runs here. Both halves of that
///   claim are checked ([`module_half`]): the module must hold the name, and
///   the item must use it. Reading only the final segment left the module
///   half — half of the very claim the qualified form is admitted here for —
///   taken on trust.
/// - **On an assertive sentence** ([`assertive_mentions`], Ruling 13): the
///   original defect's comment read "Tunnel mode decides the same thing
///   about the same fact, through `` `validate::has_close_option` ``", and
///   "through" is the whole claim. The SAME path-qualified name in a
///   "see also" sentence — a shared-invariant paragraph, a send/receive
///   counterpart, a note to a field's future writer — refers to a
///   NEIGHBOUR, not to what this item itself does, and is not a claim this
///   check can verify locally at all.
///
/// Path-qualified mentions of a crate function in `h1-proto/src`: 46.
/// Of those, on an assertive sentence: 5.
///
/// ## The limit this leaves, stated rather than assumed away
///
/// Two mentions this rule does not reach, both real: an UNQUALIFIED name (no
/// `module::` in front — the second comment in the defect this check exists
/// for read "through the same `ends_persistence`", and has no `::` for
/// [`qualified_final_segment`] to see) and a path-qualified name on a
/// sentence with NONE of [`ASSERTIVE_VERBS`] — a comment could still name the
/// wrong callee using a verb this list does not carry. Neither is "comment
/// names the wrong callee" caught in full; a reader must not take this check
/// for that. Half a class caught by a gate that stays ON beats a whole class
/// caught by a gate that gets disabled over its false-positive rate.
///
/// A third, narrower limit, and it is COUNTED rather than merely stated: a
/// mention whose module half names no module of this crate — another crate's,
/// or a `crate`/`self`/`super` prefix — has that half checked by nothing
/// ([`ModuleHalf::Unresolvable`]). [`callees`] prints how many of a run's
/// mentions are in that position, so the number this check verified in full
/// is never inferred from the number it looked at.
fn callee_problems(item: &str, file: &str, modules: &HashMap<String, String>) -> Vec<String> {
  let mut problems = Vec::new();
  let (comments, body) = split_comments(item);
  let (markers, used) = callee_scope(&comments, &body, file);
  for (path, name) in assertive_mentions(&comments) {
    if let Some(reason) = exemption_reason(markers, &path) {
      if reason.trim().is_empty() {
        problems.push(format!(
          "`{path}` is exempted without a reason after the em dash — an \
           exemption is a statement, and one that says nothing is silence"
        ));
      }
      continue;
    }
    let comment = "//";
    if matches!(module_half(modules, &path), ModuleHalf::Absent) {
      let module = path.rsplit("::").nth(1).unwrap_or_default();
      problems.push(format!(
        "the comment names `{path}`, asserting `{name}` is the one from \
         `{module}`, but `{module}` never names `{name}`.\n  \
         Name the module that declares it, or — if the mention is deliberate \
         contrast — mark it:\n  \
         `{comment} gate-exempt: {path} — <why this path is written this way>`"
      ));
    }
    if !names_identifier(used, &name) {
      problems.push(format!(
        "the comment names `{path}`, asserting it is what this item uses, but \
         the item never names `{name}`.\n  \
         If the mention is deliberate contrast, mark it:\n  \
         `{comment} gate-exempt: {path} — <why this is not the one called>`"
      ));
    }
  }
  problems
}

/// What one item's mentions are read against: where a `gate-exempt:` marker
/// counts, and what text has to name the callee.
///
/// The item's own comments and its own body — EXCEPT for an item documented
/// with `//!`, where both are the whole file.
///
/// # Why the exception is the rule and not a special case
///
/// `//!` is an INNER doc comment: it documents the module it sits inside, and
/// a module's body is the file, not whatever code happens to follow the
/// comment. [`items_in`] cannot know that — it ends an item at the next
/// comment run — so a module doc was being checked against the first code run
/// beneath it and exempted only by markers glued to it with no blank line
/// between. Both are facts about LAYOUT rather than about the module, and both
/// broke the moment a blank line was inserted for an unrelated reason: five
/// mentions in `http-semantics/src/auth/mod.rs` began failing because the
/// `use` statement that named them was no longer in the same item, and one
/// more because its marker was no longer in the same comment run. Three files
/// in this workspace sit in that position today.
///
/// So the module doc's mentions are asked the question the module doc is
/// actually making a claim about — does this MODULE use it, and has this
/// MODULE marked it exempt — and the answer stops depending on where the
/// blank lines are.
///
/// # It is the same split, over a wider extent
///
/// [`split_comments`] cuts an item into its LEADING comments and everything
/// after them, and both halves matter: the mention is read from the comments
/// and the callee is looked for in what follows. A module is that split over
/// the file — its leading comments are the file's [`prologue`], and its body
/// is everything after the prologue.
///
/// Taking the whole FILE as the body instead was written first and is wrong,
/// which the test below caught: [`names_identifier`] is deliberately loose
/// about what counts as a use, so the module doc's own sentence — which is in
/// the file — satisfies the check that the module uses what that sentence
/// names. Every module-doc mention would have passed, always, and the gate
/// would have reported a coverage number with nothing under it. Excluding the
/// prologue is what keeps the claim and the evidence apart.
///
/// The marker half is the prologue for a second reason as well: a marker
/// written against some function three hundred lines down was written for
/// that function. Reading the whole file for markers was measured and
/// rejected — it silenced `h1-proto/src/connection/outbound.rs`'s
/// module-doc mention of `validate::host_value_is_valid` with a marker
/// attached to an item far below it, one more exempt mention than `main` had.
/// The prologue admits a marker whether or not a blank line separates it from
/// the `//!` run, which is the whole point, and admits nothing else — so this
/// change moves no verdict and no printed count.
///
/// An inline `mod x { //! … }` would take the FILE's prologue rather than its
/// own, which is the wrong markers. No such module exists in the gated crates
/// — every `//!` line in them is above the first line of code — and the
/// direction of that error is a false failure, which is the one this gate's
/// own doc says it must not produce, so it is named here rather than guarded
/// against something that cannot happen yet.
fn callee_scope<'a>(comments: &'a str, body: &'a str, file: &'a str) -> (&'a str, &'a str) {
  if comments
    .lines()
    .any(|line| line.trim_start().starts_with("//!"))
  {
    let head = prologue(file);
    return (head, file.get(head.len()..).unwrap_or_default());
  }
  (comments, body)
}

/// A file's leading run of comment and blank lines: everything before its
/// first line of code.
///
/// Where a module's own `gate-exempt:` markers live, and the one thing about
/// their position that matters. Whether a blank line separates them from the
/// `//!` block above is a layout choice — `quote-check` reads the same markers
/// under a different rule and wants that blank line there ([`exemption_reason`]
/// carries both rules) — so this admits them either way.
fn prologue(file: &str) -> &str {
  let mut end = 0usize;
  for line in file.lines() {
    let trimmed = line.trim_start();
    if !trimmed.is_empty() && !trimmed.starts_with("//") {
      break;
    }
    end = end.saturating_add(line.len()).saturating_add(1);
  }
  file.get(..end.min(file.len())).unwrap_or(file)
}

/// The path-qualified mentions in `comments` that sit on an ASSERTIVE
/// sentence — one that also carries one of [`ASSERTIVE_VERBS`] — as
/// `(path, name)`.
///
/// Splits `comments` into flowing [`prose`], then that prose into
/// [`sentences`], keeps only the sentences [`has_assertive_verb`] admits, and
/// runs [`path_qualified_mentions`] over each of THOSE — never over a
/// non-assertive sentence, so a mention there is invisible to this check by
/// construction rather than found and then set aside.
fn assertive_mentions(comments: &str) -> Vec<(String, String)> {
  let text = prose(comments);
  sentences(&text)
    .into_iter()
    .filter(|sentence| has_assertive_verb(sentence))
    .flat_map(path_qualified_mentions)
    .collect()
}

/// `comments` flattened to continuous prose: each line's `//`, `///`, or
/// `//!` prefix stripped, blank lines dropped, and the survivors rejoined
/// with a single space.
///
/// [`assertive_mentions`] needs this because `comments` (as
/// [`split_comments`] returns it) keeps each line's own prefix — a sentence
/// that word-wraps across two `///` lines has that second line's `///`
/// sitting, still attached, in the middle of the flowing text. Fine for
/// [`path_qualified_mentions`]'s backtick-pairing, which does not care what
/// sits between a pair, but fatal for [`sentences`] and a verb search, which
/// read the text as a human does and would otherwise see a literal `///`
/// where a space belongs.
fn prose(comments: &str) -> String {
  let mut out = String::new();
  for line in comments.lines() {
    let trimmed = line.trim_start();
    let stripped = trimmed
      .strip_prefix("///")
      .or_else(|| trimmed.strip_prefix("//!"))
      .or_else(|| trimmed.strip_prefix("//"))
      .unwrap_or(trimmed)
      .trim();
    if stripped.is_empty() {
      continue;
    }
    if !out.is_empty() {
      out.push(' ');
    }
    out.push_str(stripped);
  }
  out
}

/// Splits `text` into sentences.
///
/// A `.`, `!`, or `?` ends a sentence when a whitespace character follows it
/// immediately AND what comes after that whitespace is either nothing or an
/// uppercase letter. Approximate rather than a real grammar — this crate's
/// own "deliberately loose" rule applied to punctuation instead of identifier
/// search — but the two conditions together are what keep it from splitting
/// `§9.3`, `9.3.6`, or `HTTP/1.0` mid-number: none of those periods has
/// whitespace immediately after it, so the check never even reaches the
/// case-of-the-next-word question for them.
fn sentences(text: &str) -> Vec<&str> {
  let bytes = text.as_bytes();
  let mut out = Vec::new();
  let mut start = 0usize;
  for (i, &byte) in bytes.iter().enumerate() {
    if byte != b'.' && byte != b'!' && byte != b'?' {
      continue;
    }
    let end = i + 1;
    let rest = &text[end..];
    let starts_with_ws = rest.starts_with(char::is_whitespace);
    if !starts_with_ws && !rest.is_empty() {
      continue;
    }
    let after_ws = rest.trim_start();
    let is_boundary = after_ws.is_empty() || after_ws.starts_with(char::is_uppercase);
    if is_boundary {
      let sentence = text[start..end].trim();
      if !sentence.is_empty() {
        out.push(sentence);
      }
      start = end;
    }
  }
  let tail = text[start..].trim();
  if !tail.is_empty() {
    out.push(tail);
  }
  out
}

/// The verbs (or verb phrases) that turn a path-qualified mention into a
/// checkable CLAIM — "this is what runs here" — rather than a cross-reference
/// to a neighbour. Closed and printed here, not left for a reader to
/// reconstruct from behavior — the same lesson `verdicts`'s em-dash rule
/// already learned (Task 6).
///
/// Ruling 13's own seed list: `through`, `asks`, `reads`, `calls`, `via`,
/// `uses`, `answered by`. Matched case-insensitively and at a word boundary
/// (via [`names_identifier`]), so `Asks` at a sentence's start still counts
/// and `via` does not fire inside `trivial`.
const ASSERTIVE_VERBS: &[&str] = &[
  "through",
  "asks",
  "reads",
  "calls",
  "via",
  "uses",
  "answered by",
];

/// Whether `sentence` carries one of [`ASSERTIVE_VERBS`], case-insensitively.
fn has_assertive_verb(sentence: &str) -> bool {
  let lower = sentence.to_ascii_lowercase();
  ASSERTIVE_VERBS
    .iter()
    .any(|verb| names_identifier(&lower, verb))
}

/// The path-qualified backtick mentions in `comments`, as `(path, name)` —
/// the full backticked text, and its final `::`-separated segment.
///
/// Regex-free: walk the backtick pairs by hand, then classify what sits
/// between a pair with [`qualified_final_segment`].
fn path_qualified_mentions(comments: &str) -> Vec<(String, String)> {
  let mut out = Vec::new();
  let mut rest = comments;
  while let Some(open) = rest.find('`') {
    let after_open = &rest[open + 1..];
    let Some(close) = after_open.find('`') else {
      break;
    };
    let span = &after_open[..close];
    if let Some(name) = qualified_final_segment(span) {
      out.push((span.to_string(), name.to_string()));
    }
    rest = &after_open[close + 1..];
  }
  out
}

/// `span`'s final segment when every `::`-separated segment is shaped like a
/// module or function name — starts with a lowercase ASCII letter or `_`, and
/// otherwise holds only lowercase ASCII letters, digits, and `_` — the final
/// segment names neither a lint nor a module this crate declares, and `span`
/// has at least one `::` to begin with. `None` in every other case.
///
/// The case restriction is what the doc on [`callee_problems`] means by
/// `module::name`, and it is what keeps this a CALLEE check rather than a
/// path-shaped-text check: it excludes a type (`` `Item::Switched` ``,
/// `PascalCase`) and a constant (`` `u64::MAX` ``, `SCREAMING_SNAKE`), neither
/// of which is a claim about what code RUNS. Confirmed against this crate's
/// own comments, not assumed: the unrestricted rule (any backtick span with
/// `::`) matches several hundred sites here, dominated by exactly these two
/// shapes.
///
/// Two more exclusions, added after running the case-restricted rule for
/// real and reading what it found:
///
/// - A **lint's own name** (`` `clippy::integer_division` ``) is lowercase on
///   both sides of the `::`, syntactically indistinguishable from a real
///   module path, but never a place this crate's code runs — the tool, not
///   this crate, owns everything after the `::`. Every `clippy::`/`rustdoc::`
///   mention here today cites a crate-wide `deny`, not a nearby `#[allow]`,
///   so the body right below it was never going to repeat the lint's name.
/// - A **module this crate declares** (`` `head::encode` ``, the `encode`
///   submodule of `head`) is where code LIVES, not a specific place it RUNS —
///   [`KNOWN_MODULES`] lists them, and `mod` itself is excluded too for the
///   one comment that writes `` `connection::mod` `` to mean "that module's
///   own file", which is not a path any real code can name. Read against
///   this crate as it stands, not derived from its grammar: a future function
///   named the same as one of its own modules — this crate already has both a
///   `body` module and a `fn body`, though never mentioned so far in this
///   qualified-and-final shape — would be missed here, the same direction
///   every choice in this function errs: a false PASS, not a false failure.
fn qualified_final_segment(span: &str) -> Option<&str> {
  if !span.contains("::") || is_lint_namespace(span) {
    return None;
  }
  let mut final_segment = None;
  for segment in span.split("::") {
    let mut chars = segment.chars();
    let first = chars.next()?;
    if !(first.is_ascii_lowercase() || first == '_') {
      return None;
    }
    if !chars.all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_') {
      return None;
    }
    final_segment = Some(segment);
  }
  match final_segment {
    Some(name) if name == "mod" || KNOWN_MODULES.contains(&name) => None,
    other => other,
  }
}

/// Whether `span` opens with a lint tool's own namespace rather than a path
/// this crate could declare — see [`qualified_final_segment`].
fn is_lint_namespace(span: &str) -> bool {
  matches!(
    span.split("::").next(),
    Some("clippy" | "rustdoc" | "rustc")
  )
}

/// Every `mod NAME` the scanned crates declare — the `src` of each of
/// `stormpetrel` — leaf name only (no path); see
/// [`qualified_final_segment`].
///
/// A fixed list, not a scan: keeping [`qualified_final_segment`] free of
/// filesystem access is what keeps it a pure function a unit test can call on
/// a literal string, the same way [`KNOWN_MODULES`]'s sibling exclusion
/// ([`is_lint_namespace`]) is. The cost of the fixed list is that a crate
/// joining `stormpetrel` brings modules this list does not know, so
/// regenerate it over the WHOLE set — reviewing, from the workspace root:
/// `grep -rhoE '(^|[[:space:]])mod [a-z_][a-z0-9_]*' h1-proto/src http-semantics/src formdata-proto/src websocket-proto/src | awk '{print $NF}' | sort -u`
const KNOWN_MODULES: &[&str] = &[
  "__alloc_gate",
  "__bench",
  "__fuzz",
  "alloc_gate_hooks",
  "bench_hooks",
  "block",
  "cid",
  "congestion",
  "control",
  "datagram",
  "decode",
  "encode",
  "error",
  "frame",
  "fuzz_hooks",
  "limits",
  "macros",
  "no_panic_internals",
  "pace",
  "packet",
  "packet_number",
  "rank",
  "received",
  "recovery",
  "recv",
  "ring",
  "send",
  "simulation",
  "state",
  "store",
  "stream",
  "tests",
  "time",
  "transport_params",
  "types",
  "varint",
];

/// The reason `comments` gives for exempting `path`, when one of its lines is
/// a `// gate-exempt: <path> — <reason>` marker whose `<path>` is exactly
/// `path` — `Some("")` when the marker is there but no `—` follows it on that
/// line, and `None` when no marker names `path` at all.
///
/// Same spelling `quote-check` already uses for the same idea
/// (`exempted_spans` reads the identical `// gate-exempt:
/// <span> — <reason>` comment for a different kind of span) — one mechanism,
/// one convention, rather than a second marker this crate's readers would
/// have to learn. The difference here is that the REASON is load-bearing: a
/// quotation's exemption only has to name its span, but an empty reason here
/// is [`callee_problems`]'s own failure, not silent success.
///
/// # One syntax, two ATTACHMENT rules — written down because they differ
///
/// Nothing said this until a one-line edit made for one gate broke the other,
/// so both rules are stated here and in `exempted_spans`,
/// where the same sentence appears:
///
/// - **`quote-check` attaches a marker to the FILE.** `exempted_spans` reads
///   every line of the source, collects the marker texts into a set, and
///   suppresses any extracted span whose text is in it — anywhere in that
///   file. Position is irrelevant; a marker at the bottom exempts a span at
///   the top.
/// - **`doc-check` attaches a marker to the ITEM.** This function is handed
///   one item's comments, and a marker exempts only the mentions read from
///   those same comments — where an item is one run of consecutive comment
///   lines plus the code beneath it, up to the next such run ([`items_in`]).
///   A blank line between a marker and the mention it was written for severs
///   them. The one widening is a module: an item documented with `//!` takes
///   the file's [`prologue`] instead, so a module's markers are the ones at
///   the top of its file, blank lines or not ([`callee_scope`]).
///
/// The two rules are why `http-semantics/src/auth/mod.rs` could satisfy one
/// gate and red the other from a single blank line. `quote-check` wanted the
/// line — the markers carry a lone quotation mark, and its block reading pairs
/// marks across the whole comment run — and `doc-check` was broken by it,
/// five times, because the markers and the `use` statement left the module
/// doc's item with it. [`callee_scope`] is what makes that layout choice
/// invisible to this side; the rules still differ, and a reader changing
/// either gate needs both in front of them.
fn exemption_reason(comments: &str, path: &str) -> Option<String> {
  for line in comments.lines() {
    let trimmed = line.trim_start();
    let Some(rest) = trimmed.strip_prefix("//") else {
      continue;
    };
    let Some(rest) = rest.trim_start().strip_prefix("gate-exempt:") else {
      continue;
    };
    let rest = rest.trim();
    let (span, reason) = match rest.split_once('—') {
      Some((span, reason)) => (span.trim(), reason.trim()),
      None => (rest, ""),
    };
    if span == path {
      return Some(reason.to_string());
    }
  }
  None
}

/// Whether `name` appears in `haystack` as its own word — bounded on each
/// side by the string's edge or a byte that is not an identifier character
/// (ASCII alphanumeric or `_`).
///
/// Deliberately loose about WHAT counts as usage: a mention inside a string
/// literal, an attribute, or even another comment counts, as long as `name`
/// appears as its own word somewhere in `haystack`. A false PASS here costs
/// nothing; a false FAILURE costs the gate — see [`callee_problems`].
fn names_identifier(haystack: &str, name: &str) -> bool {
  if name.is_empty() {
    return false;
  }
  let bytes = haystack.as_bytes();
  let is_ident = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_';
  let mut start = 0;
  while let Some(found) = haystack[start..].find(name) {
    let index = start + found;
    let before_ok = index == 0 || !is_ident(bytes[index - 1]);
    let end = index + name.len();
    let after_ok = end == bytes.len() || !is_ident(bytes[end]);
    if before_ok && after_ok {
      return true;
    }
    start = index + 1;
  }
  false
}

/// A minimal JSON reader for rustdoc's `--output-format json` output, and for
/// `cargo metadata`'s, which `unsafe_check` reads through it too.
///
/// Hand-rolled rather than an added `serde_json` dependency: `xtask` stays
/// dependency-free by policy, the same argument `fetch_specs` (in
/// `quote_check`) makes for shelling out to `curl` rather than pulling in an
/// HTTP client. It parses the grammar rustdoc's own output uses; a
/// well-formed document is the only kind this ever has to read.
pub(crate) mod json {
  use std::collections::HashMap;

  /// A JSON value, generic enough to read rustdoc's output and nothing more:
  /// no preserved key order, no distinction between integer and fractional
  /// numbers beyond what [`Value::as_u64`] needs.
  #[allow(dead_code)]
  #[derive(Debug, PartialEq)]
  pub enum Value {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<Value>),
    Object(HashMap<String, Value>),
  }

  impl Value {
    pub fn as_str(&self) -> Option<&str> {
      match self {
        Value::String(value) => Some(value),
        _ => None,
      }
    }

    pub fn as_object(&self) -> Option<&HashMap<String, Value>> {
      match self {
        Value::Object(value) => Some(value),
        _ => None,
      }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
      match self {
        Value::Array(value) => Some(value),
        _ => None,
      }
    }

    /// A non-negative, integral JSON number. rustdoc's item ids and
    /// `crate_id` are the only numbers this reader looks at, and both are
    /// always this shape.
    #[allow(dead_code)]
    pub fn as_u64(&self) -> Option<u64> {
      match self {
        Value::Number(value) if *value >= 0.0 && value.fract() == 0.0 => Some(*value as u64),
        _ => None,
      }
    }

    /// `self[key]` when `self` is an object, else `None` — including when
    /// `self` is some other JSON type, so a caller can chain `.get` across a
    /// shape it merely expects rather than matching it out by hand each step.
    pub fn get(&self, key: &str) -> Option<&Value> {
      self.as_object()?.get(key)
    }
  }

  /// Parses a complete JSON document.
  ///
  /// A minimal recursive-descent parser: it reads exactly the grammar
  /// rustdoc's JSON backend emits and does not attempt to reject every
  /// malformed document a hostile input could contain.
  pub fn parse(input: &str) -> Result<Value, String> {
    let bytes = input.as_bytes();
    let mut pos = 0;
    parse_value(bytes, &mut pos)
  }

  fn skip_ws(bytes: &[u8], pos: &mut usize) {
    while matches!(bytes.get(*pos), Some(b' ' | b'\t' | b'\n' | b'\r')) {
      *pos += 1;
    }
  }

  fn parse_value(bytes: &[u8], pos: &mut usize) -> Result<Value, String> {
    skip_ws(bytes, pos);
    match bytes.get(*pos) {
      Some(b'{') => parse_object(bytes, pos),
      Some(b'[') => parse_array(bytes, pos),
      Some(b'"') => parse_string(bytes, pos).map(Value::String),
      Some(b't') => parse_literal(bytes, pos, "true", Value::Bool(true)),
      Some(b'f') => parse_literal(bytes, pos, "false", Value::Bool(false)),
      Some(b'n') => parse_literal(bytes, pos, "null", Value::Null),
      Some(b'-' | b'0'..=b'9') => parse_number(bytes, pos),
      Some(&other) => Err(format!(
        "unexpected byte {:?} at offset {pos}",
        other as char
      )),
      None => Err("unexpected end of input".to_string()),
    }
  }

  fn parse_literal(
    bytes: &[u8],
    pos: &mut usize,
    text: &str,
    value: Value,
  ) -> Result<Value, String> {
    let end = *pos + text.len();
    if bytes.get(*pos..end) == Some(text.as_bytes()) {
      *pos = end;
      Ok(value)
    } else {
      Err(format!("expected {text:?} at offset {pos}"))
    }
  }

  fn parse_number(bytes: &[u8], pos: &mut usize) -> Result<Value, String> {
    let start = *pos;
    if bytes.get(*pos) == Some(&b'-') {
      *pos += 1;
    }
    while matches!(bytes.get(*pos), Some(b) if b.is_ascii_digit()) {
      *pos += 1;
    }
    if bytes.get(*pos) == Some(&b'.') {
      *pos += 1;
      while matches!(bytes.get(*pos), Some(b) if b.is_ascii_digit()) {
        *pos += 1;
      }
    }
    if matches!(bytes.get(*pos), Some(b'e' | b'E')) {
      *pos += 1;
      if matches!(bytes.get(*pos), Some(b'+' | b'-')) {
        *pos += 1;
      }
      while matches!(bytes.get(*pos), Some(b) if b.is_ascii_digit()) {
        *pos += 1;
      }
    }
    let text = str_slice(bytes, start, *pos)?;
    text
      .parse::<f64>()
      .map(Value::Number)
      .map_err(|err| format!("invalid number {text:?}: {err}"))
  }

  fn parse_object(bytes: &[u8], pos: &mut usize) -> Result<Value, String> {
    *pos += 1; // the opening '{'
    let mut map = HashMap::new();
    skip_ws(bytes, pos);
    if bytes.get(*pos) == Some(&b'}') {
      *pos += 1;
      return Ok(Value::Object(map));
    }
    loop {
      skip_ws(bytes, pos);
      if bytes.get(*pos) != Some(&b'"') {
        return Err(format!("expected object key at offset {pos}"));
      }
      let key = parse_string(bytes, pos)?;
      skip_ws(bytes, pos);
      if bytes.get(*pos) != Some(&b':') {
        return Err(format!("expected ':' at offset {pos}"));
      }
      *pos += 1;
      let value = parse_value(bytes, pos)?;
      map.insert(key, value);
      skip_ws(bytes, pos);
      match bytes.get(*pos) {
        Some(b',') => *pos += 1,
        Some(b'}') => {
          *pos += 1;
          break;
        }
        _ => return Err(format!("expected ',' or '}}' at offset {pos}")),
      }
    }
    Ok(Value::Object(map))
  }

  fn parse_array(bytes: &[u8], pos: &mut usize) -> Result<Value, String> {
    *pos += 1; // the opening '['
    let mut items = Vec::new();
    skip_ws(bytes, pos);
    if bytes.get(*pos) == Some(&b']') {
      *pos += 1;
      return Ok(Value::Array(items));
    }
    loop {
      items.push(parse_value(bytes, pos)?);
      skip_ws(bytes, pos);
      match bytes.get(*pos) {
        Some(b',') => *pos += 1,
        Some(b']') => {
          *pos += 1;
          break;
        }
        _ => return Err(format!("expected ',' or ']' at offset {pos}")),
      }
    }
    Ok(Value::Array(items))
  }

  fn parse_string(bytes: &[u8], pos: &mut usize) -> Result<String, String> {
    *pos += 1; // the opening DQUOTE
    let mut out = String::new();
    let mut run_start = *pos;
    loop {
      let Some(&byte) = bytes.get(*pos) else {
        return Err("unterminated string".to_string());
      };
      match byte {
        b'"' => {
          out.push_str(str_slice(bytes, run_start, *pos)?);
          *pos += 1;
          return Ok(out);
        }
        b'\\' => {
          out.push_str(str_slice(bytes, run_start, *pos)?);
          *pos += 1;
          let Some(&escape) = bytes.get(*pos) else {
            return Err("unterminated escape".to_string());
          };
          match escape {
            b'"' => out.push('"'),
            b'\\' => out.push('\\'),
            b'/' => out.push('/'),
            b'b' => out.push('\u{8}'),
            b'f' => out.push('\u{c}'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'u' => {
              *pos += 1;
              let unit = parse_hex4(bytes, pos)?;
              let code = if (0xD800..=0xDBFF).contains(&unit) {
                // A high surrogate must be followed by a low surrogate's own
                // `\u` escape; together they encode one codepoint above the
                // Basic Multilingual Plane (an emoji, for instance).
                if bytes.get(*pos) != Some(&b'\\') || bytes.get(*pos + 1) != Some(&b'u') {
                  return Err("unpaired UTF-16 surrogate".to_string());
                }
                *pos += 2;
                let low = parse_hex4(bytes, pos)?;
                if !(0xDC00..=0xDFFF).contains(&low) {
                  return Err("invalid low surrogate".to_string());
                }
                0x10000 + (u32::from(unit) - 0xD800) * 0x400 + (u32::from(low) - 0xDC00)
              } else {
                u32::from(unit)
              };
              let ch =
                char::from_u32(code).ok_or_else(|| format!("invalid code point {code:#x}"))?;
              out.push(ch);
              run_start = *pos;
              continue;
            }
            other => return Err(format!("invalid escape \\{}", other as char)),
          }
          *pos += 1;
          run_start = *pos;
        }
        _ => *pos += 1,
      }
    }
  }

  fn parse_hex4(bytes: &[u8], pos: &mut usize) -> Result<u16, String> {
    if *pos + 4 > bytes.len() {
      return Err("truncated \\u escape".to_string());
    }
    let text = str_slice(bytes, *pos, *pos + 4)?;
    let value =
      u16::from_str_radix(text, 16).map_err(|err| format!("invalid \\u escape {text:?}: {err}"))?;
    *pos += 4;
    Ok(value)
  }

  fn str_slice(bytes: &[u8], start: usize, end: usize) -> Result<&str, String> {
    std::str::from_utf8(&bytes[start..end]).map_err(|err| err.to_string())
  }

  #[cfg(test)]
  mod tests {
    use super::{Value, parse};

    // Exercises every shape `documented_items` actually reads out of
    // rustdoc's JSON: nested objects and arrays, a null array entry (a
    // stripped field), and the handful of escapes a doc comment's rendered
    // HTML realistically contains.
    #[test]
    fn parses_the_shapes_rustdoc_json_uses() {
      let value = parse(
        r#"{"index": {"1": {"id": 1, "name": "a\"b\\cé", "docs": null}}, "root": 1, "ids": [1, 2, null]}"#,
      )
      .unwrap();
      assert_eq!(value.get("root").and_then(Value::as_u64), Some(1));
      assert_eq!(
        value.get("ids").and_then(Value::as_array).map(<[_]>::len),
        Some(3)
      );
      assert_eq!(
        value
          .get("index")
          .and_then(|index| index.get("1"))
          .and_then(|item| item.get("name"))
          .and_then(Value::as_str),
        Some("a\"b\\c\u{e9}")
      );
      assert_eq!(
        value
          .get("index")
          .and_then(|index| index.get("1"))
          .and_then(|item| item.get("docs")),
        Some(&Value::Null)
      );
    }
  }
}

#[cfg(test)]
mod tests {
  use super::{NO_LOCATION, Report, unresolved_links};
  use std::collections::HashMap;

  fn modules(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
      .iter()
      .map(|(name, text)| ((*name).to_string(), (*text).to_string()))
      .collect()
  }

  #[test]
  fn a_path_qualified_name_the_body_never_uses_is_a_failure() {
    let item = concat!(
      "/// Decided through `validate::ends_persistence`, the predicate both modes ask.\n",
      "fn switch_or_fault() -> bool {\n",
      "  has_close_option()\n",
      "}",
    );
    let modules = modules(&[("validate", "pub(crate) fn ends_persistence() {}")]);
    let problems = super::callee_problems(item, item, &modules);
    assert_eq!(problems.len(), 1);
    assert!(problems[0].contains("ends_persistence"));
  }

  #[test]
  fn an_exempt_mention_is_allowed() {
    let item = concat!(
      "// gate-exempt: validate::ends_persistence — named for contrast.\n",
      "/// Asks `has_close_option`, NOT `validate::ends_persistence`.\n",
      "fn switch_or_fault() -> bool {\n",
      "  has_close_option()\n",
      "}",
    );
    let modules = modules(&[("validate", "pub(crate) fn ends_persistence() {}")]);
    assert!(super::callee_problems(item, item, &modules).is_empty());
  }

  #[test]
  fn a_module_doc_is_checked_against_its_module_across_a_blank_line() {
    let file = concat!(
      "//! Reads the value through `validate::ends_persistence`, and names\n",
      "//! `grammar::list_elements` for contrast.\n",
      "\n",
      "// gate-exempt: grammar::list_elements — named for contrast.\n",
      "\n",
      "use crate::validate::ends_persistence;\n",
      "\n",
      "/// Unrelated item.\n",
      "fn f() {}",
    );
    let modules = modules(&[
      ("validate", "pub(crate) fn ends_persistence() {}"),
      ("grammar", "pub(crate) fn list_elements() {}"),
    ]);
    let problems = super::items_in(file)
      .iter()
      .flat_map(|item| super::callee_problems(item, file, &modules))
      .collect::<Vec<_>>();
    assert!(problems.is_empty(), "{problems:#?}");

    let missing = file.replace("use crate::validate::ends_persistence;\n", "");
    let problems = super::items_in(&missing)
      .iter()
      .flat_map(|item| super::callee_problems(item, &missing, &modules))
      .collect::<Vec<_>>();
    assert_eq!(problems.len(), 1, "{problems:#?}");
    assert!(problems[0].contains("ends_persistence"), "{problems:#?}");
  }

  #[test]
  fn a_marker_below_the_prologue_does_not_exempt_the_module_doc() {
    let modules = modules(&[("validate", "pub(crate) fn something_else() {}")]);
    let below = concat!(
      "//! Reads the value through `validate::ends_persistence`.\n",
      "\n",
      "use crate::other::thing;\n",
      "\n",
      "// gate-exempt: validate::ends_persistence — written for the item below.\n",
      "/// An item of its own.\n",
      "fn f() {}",
    );
    let problems = super::items_in(below)
      .iter()
      .flat_map(|item| super::callee_problems(item, below, &modules))
      .collect::<Vec<_>>();
    assert_eq!(problems.len(), 1, "{problems:#?}");
    assert!(problems[0].contains("never names"), "{problems:#?}");

    let inside = concat!(
      "//! Reads the value through `validate::ends_persistence`.\n",
      "\n",
      "// gate-exempt: validate::ends_persistence — written for the module doc.\n",
      "\n",
      "use crate::other::thing;\n",
      "\n",
      "/// An item of its own.\n",
      "fn f() {}",
    );
    let problems = super::items_in(inside)
      .iter()
      .flat_map(|item| super::callee_problems(item, inside, &modules))
      .collect::<Vec<_>>();
    assert!(problems.is_empty(), "{problems:#?}");
  }

  #[test]
  fn an_exemption_without_a_reason_is_itself_a_failure() {
    let item = concat!(
      "// gate-exempt: validate::ends_persistence\n",
      "/// Asks `has_close_option`, NOT `validate::ends_persistence`.\n",
      "fn switch_or_fault() -> bool { has_close_option() }",
    );
    let modules = modules(&[("validate", "pub(crate) fn ends_persistence() {}")]);
    let problems = super::callee_problems(item, item, &modules);
    assert_eq!(problems.len(), 1);
    assert!(problems[0].contains("reason"));
  }

  #[test]
  fn items_in_splits_at_each_fresh_comment_run() {
    let text = concat!(
      "/// First.\n",
      "fn a() {}\n",
      "\n",
      "// Not a doc comment, still starts a fresh item.\n",
      "fn b() {\n",
      "  a()\n",
      "}\n",
    );
    let items = super::items_in(text);
    assert_eq!(items.len(), 2);
    assert!(items[0].starts_with("/// First."));
    assert!(items[0].contains("fn a"));
    assert!(items[1].starts_with("// Not a doc comment"));
    assert!(items[1].contains("fn b"));
  }

  #[test]
  fn only_the_lowercase_path_is_read_as_a_callee_claim() {
    let comments = "/// See `Item::Switched` and `u64::MAX` and `validate::ends_persistence`.";
    let mentions = super::path_qualified_mentions(comments);
    assert_eq!(
      mentions,
      vec![(
        "validate::ends_persistence".to_string(),
        "ends_persistence".to_string()
      )]
    );
  }

  #[test]
  fn a_lint_name_or_a_known_module_is_not_a_callee_claim() {
    let comments = concat!(
      "/// See `clippy::integer_division`, `packet::encode`, `frame::mod`, and\n",
      "/// `validate::ends_persistence`.",
    );
    let mentions = super::path_qualified_mentions(comments);
    assert_eq!(
      mentions,
      vec![(
        "validate::ends_persistence".to_string(),
        "ends_persistence".to_string()
      )]
    );
  }

  #[test]
  fn names_identifier_requires_a_word_boundary() {
    assert!(!super::names_identifier(
      "this connection is disclosed and closed",
      "close"
    ));
    assert!(super::names_identifier("fn close(&mut self)", "close"));
  }

  #[test]
  fn a_path_qualified_mention_on_a_non_assertive_sentence_is_not_flagged() {
    let item = concat!(
      "/// The send-side twin of `validate::ends_persistence`, over the same grammar.\n",
      "fn open_request() -> bool {\n",
      "  has_close_option()\n",
      "}",
    );
    let modules = modules(&[("validate", "pub(crate) fn ends_persistence() {}")]);
    assert!(super::callee_problems(item, item, &modules).is_empty());
  }

  #[test]
  fn sentences_does_not_split_on_a_section_or_version_number() {
    let text = "RFC 9000 §17.2 and QUIC v1.0 both matter here. A new sentence follows.";
    let parts = super::sentences(text);
    assert_eq!(parts.len(), 2);
    assert!(parts[0].contains("§17.2"));
    assert!(parts[0].contains("v1.0"));
  }

  #[test]
  fn has_assertive_verb_is_case_insensitive_and_word_bounded() {
    assert!(super::has_assertive_verb("Asks the predicate directly."));
    assert!(!super::has_assertive_verb(
      "This is a trivial, obvious detail."
    ));
  }

  #[test]
  fn a_module_that_does_not_hold_the_name_is_a_failure() {
    let item = concat!(
      "/// Decided through `grammar::ends_persistence`, the predicate both modes ask.\n",
      "fn switch_or_fault() -> bool {\n",
      "  ends_persistence()\n",
      "}",
    );
    let modules = modules(&[
      ("grammar", "pub(crate) fn token_is_valid() {}"),
      ("validate", "pub(crate) fn ends_persistence() {}"),
    ]);
    let problems = super::callee_problems(item, item, &modules);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(problems[0].contains("grammar"), "{}", problems[0]);
  }

  #[test]
  fn a_module_half_this_crate_does_not_declare_is_unresolvable() {
    let item = concat!(
      "/// Reads the field through `core::str::from_utf8` before it commits.\n",
      "fn f(bytes: &[u8]) {\n",
      "  from_utf8(bytes);\n",
      "}",
    );
    let modules = modules(&[("validate", "pub(crate) fn ends_persistence() {}")]);
    assert!(super::callee_problems(item, item, &modules).is_empty());
    assert!(matches!(
      super::module_half(&modules, "core::str::from_utf8"),
      super::ModuleHalf::Unresolvable
    ));
  }

  #[test]
  fn a_rustdoc_failure_is_fatal_where_a_toolchain_skip_is_not() {
    let mut skipped = Report::new("doc-check");
    skipped.skip("doc-links", "requires rustdoc");
    assert!(skipped.finish(false).is_ok());
    let mut failed = Report::new("doc-check");
    failed.fail("doc-links could not run: the crate did not build");
    assert!(failed.finish(false).is_err());
  }

  #[test]
  fn indented_tail_keeps_the_last_lines_and_indents_them() {
    let text = "first\n\n  \nsecond\nthird\n";
    assert_eq!(
      super::indented_tail(text),
      "    first\n    second\n    third"
    );
    let long: String = (0..20).map(|n| format!("line {n}\n")).collect();
    let tail = super::indented_tail(&long);
    assert_eq!(tail.lines().count(), 12);
    assert!(tail.starts_with("    line 8"));
  }

  #[test]
  fn a_diagnostic_and_its_location_are_read_as_one_finding() {
    let stderr = concat!(
      " Documenting stormpetrel v0.0.0 (/w/stormpetrel)\n",
      "error: unresolved link to `RFC9000`\n",
      "    --> src/frame/mod.rs:120:6\n",
      "     |\n",
      "120  | /// [RFC9000], Section 19.\n",
      "     |      ^^^^^^^ no item named `RFC9000` in scope\n",
    );
    assert_eq!(
      unresolved_links(stderr),
      vec![("src/frame/mod.rs:120:6".to_string(), "RFC9000".to_string())]
    );
  }

  #[test]
  fn a_warning_level_diagnostic_is_read_too() {
    let stderr = "warning: unresolved link to `advance`\n  --> src/lib.rs:1:1\n";
    assert_eq!(
      unresolved_links(stderr),
      vec![("src/lib.rs:1:1".to_string(), "advance".to_string())]
    );
  }

  #[test]
  fn a_diagnostic_with_no_location_is_still_a_finding() {
    let stderr = concat!(
      "warning: unresolved link to `Frame`\n",
      "  |\n",
      "  = note: no item named `Frame` in scope\n",
    );
    assert_eq!(
      unresolved_links(stderr),
      vec![(NO_LOCATION.to_string(), "Frame".to_string())]
    );
  }

  #[test]
  fn a_location_attaches_to_its_own_diagnostic_and_not_the_one_before() {
    let stderr = concat!(
      "warning: unresolved link to `Frame`\n",
      "  = note: no item named `Frame` in scope\n",
      "warning: unresolved link to `decode_frame`\n",
      "  --> src/frame/decode.rs:42:9\n",
    );
    assert_eq!(
      unresolved_links(stderr),
      vec![
        (NO_LOCATION.to_string(), "Frame".to_string()),
        (
          "src/frame/decode.rs:42:9".to_string(),
          "decode_frame".to_string()
        ),
      ]
    );
  }

  #[test]
  fn a_location_with_no_diagnostic_before_it_is_not_a_finding() {
    let stderr = "warning: redundant explicit link target\n  --> src/lib.rs:9:9\n";
    assert!(unresolved_links(stderr).is_empty());
  }
}
