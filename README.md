# Unsloth — personal work-in-progress fork

**This is not the Unsloth repository.** If you want Unsloth — the installers, the
docs, the support, the actual product — go to
**[github.com/unslothai/unsloth](https://github.com/unslothai/unsloth)** or
[unsloth.ai](https://unsloth.ai).

This fork exists only to build and test **desktop remote pairing for Unsloth
Studio** on the `desktop-remote-pairing` branch. It is unreleased, unsupported,
partly unverified, and not affiliated with or endorsed by Unsloth AI. Read
[WIP.md](WIP.md) for exactly what works and what does not before running
anything.

## What is different on this branch

- Desktop Studio can pair with a Studio hub on another machine over a
  user-managed tunnel (Tailscale or cloudflared); no bundled mesh client and no
  discovery.
- A hub is verified before it is trusted, and its origin alone is admitted to the
  webview CSP through a native origin mirror.
- Remote chats are plain model chat: execution-capable request fields are stripped
  and the matching controls are disabled with a visible notice.
- The branch also carries the earlier mesh slice: passive connection inventory,
  health endpoints, and verified managed Studio node registration.

## Status

- Frontend suite: 17,808 passing, 0 failing, 11 skipped.
- Rust: compiles, 756 unit tests pass, and a debug Tauri build produces a
  runnable binary. **Not runtime-verified**: no live webview CSP run and no
  two-machine session.
- Cross-device terminal or computer execution is **not implemented**. This slice
  stops at plain chat.

## Licenses

Upstream is Apache-2.0, see [LICENSE](LICENSE). The `studio/` tree is
AGPL-3.0-only, see [studio/LICENSE.AGPL-3.0](studio/LICENSE.AGPL-3.0). New mesh
modules under `studio/backend/mesh/` are MIT-0.

All credit for Unsloth and Unsloth Studio belongs to the Unsloth team and its
contributors.
