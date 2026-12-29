![METKA banner](docs/banner.svg)

# METKA / МЕТКА

**Reviewable and recoverable file-name transactions.** Native Rust CLI for developers, artists and asset pipelines. Rename many files without using a destructive overwrite, and undo even after a process was stopped halfway through.

This is not a GUI clone of existing bulk renamers. See [RESEARCH.md](RESEARCH.md) for a brief comparison and the focused product position.

## Why METKA

- **Review:** calculate a complete plan without changing the source files. Save JSON with a plan checksum, SHA-256, file size, modification time and native identity per source.
- **Check:** validate every original again, including Unicode/case collisions, changed content, hardlinks, invalid components and pre-existing unrelated targets.
- **Apply:** explicit consent on CLI; two-phase staging enables swaps, cycles, and case-only changes. Linux uses `renameat2(RENAME_NOREPLACE)`; Windows uses `MoveFileExW` without `REPLACE_EXISTING`. No silent replacement fallback.
- **Audit:** local root lock, persisted journal and read-only identity/content inspection; JSON for machine-readable verification.
- **Recover:** use an existing transaction directory to restore names. It can resume after process interruption in staging, publishing or recovery. A newly occupied original path stops recovery without replacing it. Clear that conflict yourself and resume.
- **No network or accounts.** One explicit local folder, ordinary files only.

![Native terminal review output, excerpt from a verified PTY run](docs/terminal-preview.svg)

## Quick start

Extract the archive and use the Linux x86-64 binary (glibc 2.34 or later and a filesystem supporting `renameat2(RENAME_NOREPLACE)`):

```sh
chmod +x metka-linux-x64
./metka-linux-x64 --help
./metka-linux-x64 plan ./assets --out rename-plan.json --prefix shot_ --number 1 --ext png
./metka-linux-x64 inspect rename-plan.json
./metka-linux-x64 check rename-plan.json
./metka-linux-x64 apply rename-plan.json --yes
./metka-linux-x64 journal ./assets
./metka-linux-x64 status ./assets/.metka-tx-<ID>
./metka-linux-x64 audit ./assets/.metka-tx-<ID> --json
./metka-linux-x64 recover ./assets/.metka-tx-<ID> --yes
```

Substitute the actual transaction directory printed by apply/journal, not the literal placeholder.

Windows (PowerShell):

```powershell
.\metka-windows-x64.exe ui
```

The interactive terminal wizard produces a reviewed plan, then stops; apply remains a separate explicit command. You can also use `--prefix`, `--suffix`, `--replace OLD NEW`, `--number START`, `--lower` (stem only), and `--ext png` with `plan`. Default scan ignores hidden files and directories. Use `--map mapping.tsv` for explicitly selected ordinary files and arbitrary filename cycles: each line is UTF-8 old name, literal tab, new name. Cannot combine mapping with generated rules. Plans contain local paths and filenames; only share them with people who should see those paths.

## Verified release checks

Native [Linux / Windows CI](https://github.com/byteKayze/metka/actions/runs/52517466338) passed after the Windows partial-journal repair: Linux 31 default + 3 fault-injection tests, Windows 30 default + 3 fault-injection tests (Unix-only symlink test excluded). The fault tests include 12 abrupt process exits. Independent Linux release checks: 13/13, including a full 128-file cycle preserving inodes and hashes, actual SIGKILL during staging and publishing, PTY wizard, audit and conflict refusal. Consult the release notes for exact binary-level checksums and test results.

## What happens on disk

1. Read-only scan + SHA-256; plan is saved to a **new** file only.
2. Exclusive METKA folder lock; verify complete plan again; create transaction directory and sync plan plus STAGING journal.
3. Move all original filenames into unique staging locations; verify identities after each move. Record PUBLISHING before moving into destination names.
4. Commit after every target is verified. For rollback, collect targets back into staging first; restore originals with the same no-replace semantics.
5. The journal lives in the folder. `journal` lists states. An unfinished journal blocks a new batch until recovered. `audit` is read-only and tells where each expected file actually is.

A plan is intentionally single-use; if you need to repeat it, create a new plan. The journal and stage directory are needed for recovery; do not delete them while a transaction is unfinished. When recovery is blocked, do not overwrite or delete the occupied file; move your unrelated file to safety yourself and run recover once more.

An interruption before journal initialization can leave an empty `.metka-tx-*` directory. No source file has been moved in that case, but automatic recovery cannot authenticate an empty journal and a new apply is refused. Inspect it with other writers stopped. Only if the directory is proven entirely empty (including hidden and staged files) and the original files are independently verified unchanged, move that empty directory outside the batch folder for inspection and create a fresh plan. Never discard a nonempty transaction directory or any staged file.

## Safety boundary

Use only in folders you own and control, with trusted local filesystems. Close other writers; the folder lock coordinates METKA instances, not all other programs. A filesystem that does not support native no-replace returns an error. File identity + hash checks catch stale plans and many external modifications, but cannot defeat an adversarial concurrent file or directory replacement. The checksum detects accidental plan changes, not malicious tampering by someone who can recalculate it. Hardlinked files and symlink/reparse-point source files are rejected. An explicitly selected root alias may be resolved to its canonical directory; check the resolved folder shown in the plan before applying. Non-UTF8 paths, recursive directories, unsafe portable names and ambiguous case/Unicode name collisions are refused. No copying contents into backups occurs; keep a real backup of important data. Linux syncs directory metadata, but hardware/power-loss and network filesystem guarantees are **not claimed**. Native Windows CI is not a guarantee against power loss or every filesystem; test on disposable files before important data.

## Build and verification

Rust 1.85+; lockfile pins dependencies. First fetch dependencies, then offline build is possible.

```sh
cargo fetch --locked
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked
cargo test --locked --features fault-injection
cargo build --release --locked --offline
python3 qa_release.py  # Linux release, synthetic fixtures only
python3 qa_native_release.py target/release/metka  # Windows: use target/release/metka.exe
```

The test-only feature simulates interruption after each individual rename. It is not enabled for the release binary. The independent Python harness checks actual release, original inode/hash mapping, terminal input, and SIGKILL recovery. Native CI runs on Linux and Windows, with both ordinary and fault-injection suites and a release-level smoke using temporary files. macOS mutation intentionally unsupported.

This is an early MIT-licensed open-source release. See [Releases](https://github.com/byteKayze/metka/releases) for verified platform builds, checksums and limitations. Keep independent backups.
