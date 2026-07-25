# cyberpunk2077-mac-gogrichpresence-fix

Fixes the `SIGSEGV` crash when loading a save in **Cyberpunk 2077 on macOS (GOG
build)** without GOG Galaxy installed — by disabling one function inside
`libGameServicesGOG.dylib` instead of replacing the whole library with a stub.

Replacing the library works, but it also silences the additional-content API, so
the game stops recognising DLC and refuses saves that need Phantom Liberty. This
patches four bytes instead, so achievements, cloud saves and the DLC entitlement
path all keep working.

## Symptoms this fixes

- The game crashes the moment you load any save, with `SIGSEGV` /
  `EXC_BAD_ACCESS` and `libGameServicesGOG.dylib` in the faulting frames.
- GOG Galaxy is not installed / not running.
- If you already tried a no-op stub library: the crash stops, but the game no
  longer sees your DLC.
- If you already tried patching `SetRichPresence` to return immediately: the
  crash stops, but the game hangs on the loading screen (see
  [docs/ANALYSIS.md](docs/ANALYSIS.md) — the function tail-calls a completion
  callback the loader waits for).

## Quick start

```bash
# 1. see what would change — writes nothing
python3 patch_richpresence.py --mode list

# 2. patch
python3 patch_richpresence.py --mode nolog

# undo at any time
python3 patch_richpresence.py --restore
```

Default path is
`~/Documents/Cyberpunk 2077/Cyberpunk2077.app/Contents/Frameworks/libGameServicesGOG.dylib`.
Use `--dylib /path/to/libGameServicesGOG.dylib` for any other install location
(e.g. under `/Applications`, which needs `sudo`).

The script backs the original up to `libGameServicesGOG.dylib.orig` before its
first edit, and re-signs the result ad hoc — **required**, since macOS on Apple
Silicon refuses to load a dylib whose signature no longer matches.

## What it changes

`--mode nolog` writes a single `ret` at the entry of
`gs::WriteLog(char const*, ...)`.

That function only logs: `openlog` → `syslog` → `closelog`, plus an optional
user-supplied logger via `vsnprintf`. The crash happens because, with no Galaxy
session, `gs::GameServicesGOG::SetRichPresence` takes its error branch and logs
`"[GameServicesGOG]: Failed to set status '%.*s'"` with a null string pointer.
Returning from the logger immediately removes that crash — and every other
null-string log crash in the library — while leaving all program logic, callbacks
and listeners intact.

Four bytes. Nothing else in the file changes.

## Modes

| mode | effect | notes |
| --- | --- | --- |
| `list` | identity check + decoded disassembly of `SetRichPresence`, following its tail call one level | writes nothing; start here |
| `nolog` | `ret` at `gs::WriteLog` entry (4 bytes) | **recommended** — fixes every null-string log crash |
| `nop-log` | `nop` over just the two `WriteLog` calls on the rich-presence error path (8 bytes) | narrower, same effect for this crash |
| `ret` | `ret` at `SetRichPresence` entry | **known to hang the loading screen**; kept for reference |

Add `--dry-run` to any patching mode to preview the exact byte changes.

The tool parses Mach-O itself (no dependencies beyond Python 3.8+), resolves
symbols through the symbol table and `__stubs` / indirect symbol table, handles
universal binaries, is idempotent, and plans against the `.orig` backup when one
exists — so re-running never compounds edits.

## About DLC recognition

This patch fixes the crash. It does **not** fabricate DLC ownership.

`CheckAdditionalContentStatus` asks `galaxy::api::Apps()->IsDlcOwned(...)` and
forwards the result through `IsDlcOwnedListener::OnDlcCheckSuccess(id, owned)`.
With no Galaxy session, `Apps()` is null and the function skips straight to the
completion callback without reporting anything as owned. The entitlement is an
answer from GOG, not a flag in your game files.

So if you own Phantom Liberty and want the game to see it, sign in with GOG
Galaxy at least once. With a live session, `Friends()` and `Apps()` are non-null,
which means this crash cannot occur in the first place and the DLC check actually
runs. This patch is what makes the game playable *without* Galaxy — base game
saves, achievements and cloud saves included.

## Requirements

- macOS, Apple Silicon (the arm64 GOG build). Universal files are handled;
  x86_64 slices are patched in `ret` mode only.
- Python 3.8+ (system Python is fine).
- `codesign` from the Xcode Command Line Tools (`xcode-select --install`).

## Verifying a patch

```bash
python3 patch_richpresence.py --mode list        # shows what's applied
codesign -dv "…/Frameworks/libGameServicesGOG.dylib"   # must verify
```

Verification during development was done by diffing the patched file against the
original byte for byte and re-disassembling the affected functions with capstone
to confirm the completion-callback tail call survived. See
[docs/ANALYSIS.md](docs/ANALYSIS.md).

## Credits

Diagnosis of the original crash — `SetRichPresence` passing a null string into
`syslog` — comes from the community no-op-stub fix circulated on GitHub. This
repo takes that finding one level deeper and replaces the stub with a targeted
patch so DLC detection survives.

## Disclaimer

Modifies a file inside your own game install. Keep the `.orig` backup the script
makes; a game update will replace the library and you can simply re-run the tool.
No warranty — see [LICENSE](LICENSE).
