# bytepeel

A recursive decoder for encoded and binary data, built for AI agents. It's a
Cargo workspace:

- `crates/bytepeel-core`: the library. It **must stay zero-dependency** (any
  future codec dependency goes behind an optional feature).
- `crates/bytepeel`: a thin CLI with hand-rolled argument parsing (no clap).
- `crates/bytepeel-wasm`: the WebAssembly build (minimal C ABI, no
  wasm-bindgen); `npm/` wraps it for JavaScript and also ships the native
  CLI as the `bytepeel` command (per-platform packages, `npm/platforms.mjs`).
- `plugins/bytepeel`: the Claude Code plugin (agent skill + MCP config);
  `.claude-plugin/marketplace.json` makes the repo its marketplace. Keep the
  skill in step with the CLI's flags, paths and error codes.

## Rules

- The JSON output schema, paths, editing rules, heuristics and error codes in
  `docs/content/02-reference/` are the public contract. Update the docs in the
  same change as the code. `docs/` is a [tryck](https://github.com/Pinta365/tryck)
  site (bytepeel.pinta.land); check it with
  `cd docs && go run github.com/Pinta365/tryck/cmd/tryck@v0.12.0 build --strict`.
- Output must stay deterministic and valid JSON. `json_is_valid_and_deterministic`
  in `tests/corpus.rs` checks this. Add new sample inputs to it.
- Every heuristic or threshold change needs a corpus test for the case that
  motivated it.
- Error codes are stable SCREAMING_SNAKE identifiers. Never rename one; only add.
- 64-bit integers are emitted as JSON strings.

## Commands

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all
cd npm && npm run build && npm test     # needs the wasm32-unknown-unknown target
```
