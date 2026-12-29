# Product position / 2026-12-29

Existing tools are already good at regex/preview and undo; duplicating them is not a product strategy.

- [RnR](https://github.com/ismaelgv/rnr) — Rust, regex batch rename, undo from dump file.
- [ZRename](https://github.com/TheHolyOneZ/ZRename) — GUI rules and journal, undo across reboot.
- [Bulk Renamer Pro](https://github.com/rad03i2/bulk-renamer-pro) — hash-pinned plan and verified undo, Python.
- [renametui](https://github.com/n8henrie/renametui) — live terminal preview and rollback; documents check/rename race limitations with standard Rust rename.

METKA intentionally targets the narrow scenario of reviewed, reproducible filename transactions for project assets: immutable hash-pinned plan, strict native no-replace operations, shared root lock, two-phase staging, inspectable recovery state, and recovery after forced process interruption. Its differentiator is demonstrable end-to-end recovery rather than number of filename transformations. No claim that every competitor lacks this or that GitHub stars are guaranteed.
