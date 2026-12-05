---
title: Install
description: Run bytepeel with npx, install it from npm or crates.io, or download a prebuilt binary.
---

## Command line

```sh
npx bytepeel --help                # run it without installing (Node 18+)
npm install -g bytepeel            # install the bytepeel command
cargo install bytepeel             # build it from crates.io (Rust 1.87+)
```

The npm package runs the same native binary as the others: npm installs the
one for your platform as an optional dependency (Linux x64/arm64, macOS
x64/arm64, Windows x64).

Prebuilt binaries are attached to each
[GitHub release](https://github.com/Pinta365/bytepeel/releases): a static
(musl) build for Linux x86_64 and aarch64, macOS x86_64 and arm64, and
Windows x86_64, with a `SHA256SUMS` file.

## Libraries

| Language | Package | Docs |
|---|---|---|
| JavaScript (Node, Deno, Bun, browsers) | `npm install bytepeel` or `deno add jsr:@pinta365/bytepeel` | [JavaScript](06-javascript.md) |
| Rust | `cargo add bytepeel-core` | [Rust](07-rust.md) |

## For AI agents

The same binary is an MCP server (`bytepeel mcp`); see
[MCP server](04-mcp.md). For Claude Code there is a plugin that adds the
server and a skill; see [Agents](05-agents.md).
