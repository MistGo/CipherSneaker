# Rust Coding Standard

Applies to every Rust change. The user's explicit request wins; if rules
conflict or requirements are unclear, stop and ask.

## Correctness and safety
- Read the code, tests and docs an edit depends on. Verify APIs and feature
  flags in the source or on docs.rs — never invent them.
- Use `unsafe` only for FFI/platform calls, measured performance or a new
  sound abstraction. Keep each block minimal and preceded by `// SAFETY:`
  explaining why the invariant holds. Never use it to bypass `Send`, `Sync`
  or lifetimes; safe code must not be able to cause undefined behaviour.
  Do not remove `#![forbid(unsafe_code)]`.
- Fallible operations return `Result<T, E>` with the project's error type
  (libraries: typed errors; binaries may use `anyhow`/`eyre`). Propagate with
  `?` and keep the cause. No `unwrap()`/`expect()` in non-test code unless
  failure is impossible and the message states the invariant. Never discard
  an error with `let _ =`.
- Panics signal a bug or broken invariant, not a handled error: never panic
  on untrusted input, and do not use `catch_unwind` to continue after a panic.
- Treat files, network, user input and FFI data as untrusted: bounds-check
  before indexing or slicing, use `checked_*` arithmetic for lengths and
  offsets, return an error instead of panicking.
- Use the type system: newtypes for distinct IDs and units, enums for states,
  `Option<T>` for absence, exhaustive `match`. Default to borrowing
  (`&T`, `&mut T`); clone only when ownership is needed. Pass large types by
  reference and small `Copy` types by value; avoid hidden clones.
- Never implement your own cryptography or security primitives; use an
  established crate. Secrets must not reach logs, errors, `Debug`/`Display`,
  tests or reports; use zeroizing/secret types for secret material.

## Idioms, API and docs
- Follow the Rust API Guidelines and rustfmt. Prefer the simplest idiomatic
  code: standard traits, `From`/`AsRef`, `let ... else`, iterators for pure
  transformations. No wildcard imports outside tests/preludes.
- Public items need `///` docs: a one-line summary, plus `# Errors`,
  `# Panics` and `# Safety` sections where applicable. Describe behaviour,
  not the implementation journey. Keep comments truthful and focused on why;
  no tautological comments, commented-out code, `dbg!` or debug prints.
- Fix warnings; don't silence them. Override a lint only locally, with a
  reason, preferring `#[expect(...)]` over `#[allow(...)]`. Don't add
  `#![deny(warnings)]` to source — pass `-D warnings` in the command/CI.

## Scope and dependencies
- Change only what the task requires: no drive-by refactors, renames,
  reformatting or comment rewrites.
- Prefer std and crates already in `Cargo.toml`. Add a dependency only if
  that is not enough, and say why. Don't run `cargo update` or bump versions
  the task doesn't require; don't edit `Cargo.lock` by hand.
- Don't commit, push, rewrite history or delete files unless asked.

## Tests, benchmarks and checks
- Tests verify observable behaviour, not a restatement of the implementation;
  cover success and error paths. Never weaken, `#[ignore]`, skip or delete a
  test to get a green run. A bug fix comes with a regression test that fails
  without the fix.
- Performance claims need measurements; don't optimize speculatively. Never
  game benchmarks: don't edit them, run them in parallel, or add
  `-C target-cpu=native` / other `RUSTFLAGS`. If the project uses Criterion,
  use it in release mode.
- Before reporting done, run and report the actual result of
  `cargo fmt --all -- --check`,
  `cargo clippy --all-targets -- -D warnings`,
  `cargo test --locked`.
  State what you did not run or what failed; separate pre-existing failures
  from those you introduced.

---
Distilled from the Microsoft Pragmatic Rust Guidelines (agent edition),
Apollo GraphQL Rust Best Practices, and Max Woolf's Rust AGENTS.md template.
