# ProxyFixCli

CLI port of **ConfuserEx Proxy Call Fixer v2** (DaviCore, WinForms GUI-only) for batch deobfuscation pipelines. Same algorithm, no GUI.

## What it does

1. **Proxy fix** — scans every method body for `call` instructions targeting a static proxy whose body matches the ConfuserEx proxy pattern (final real instruction is `newobj`/`call`/`callvirt` + `ret`, body length = param count + 2). Replaces the call site with the real opcode + operand.
2. **Static-method inlining** (default, `--no-inline` to disable) — small static helpers in static classes (the `StaticMethod*` wrappers left in helper `Class*` types after renaming), plus private helpers in `[HarmonyPatch]` classes, are spliced directly into their call sites, like the original code: stack arguments are popped into temp locals, the callee body is cloned with `ldarg`→`ldloc`, branches/exception handlers remapped, `ret`→`br` end, and generic arguments substituted per call site. Limits: ≤200 instructions (override `--inline-max-instructions N`), no byref params, no recursion, no `tail.`/`jmp`/`localloc`. Multi-statement helpers (register-plant, bundle-loading, …) inline too, not just forwarding stubs.
3. **Dead-code removal** (`--remove-junk`) — deletes proxy/inlined methods that are no longer referenced, then iteratively deletes never-referenced static helpers (unused template code; types/methods with non-`MethodImpl` attributes such as Harmony patches, byref methods, and names present as string literals are protected). Empty static classes are removed; remaining `typeof(Helper)` (`ldtoken`) references are retargeted to the caller's type, and reads of a removed type's readonly static fields are replaced with the field's initializer expression (`ldnull` / const / `newobj` for value types / `Nullable\`1`).

## Usage

```
dotnet run --project Deobfuscators/ProxyFixCli -- <input.dll|input.exe> [output] [--remove-junk] [--no-inline] [--inline-max-instructions <n>]
```

- `output` defaults to `<name>_noproxy<ext>` next to the input (same convention as the GUI).
- Prints `fixed=N removed-junk=M inlined=K dead-removed=D removed-types=T output=...`, exit 0 on success.

## Pipeline position

```
UnConfuserEx.exe <in> <deob>          # unpack + anti-tamper/cflow/constants/resources
ProxyFixCli <deob> <noproxy> --remove-junk
ilspycmd -p -o <proj> <noproxy>       # compilable project
```

Verified: 91 proxy calls fixed + 60 junk methods removed on a real ConfuserEx mod DLL; 229 + 147 on another. With inlining on the four PvZ mods in `REToolkit-Shortcuts` (FireBathCattail / MowerCattail / UltimateFlameGatling / UltimateFrostBurialCat): `fixed` 230/178/383/275, `inlined` 19/13/26/20, all `Class8`–`Class16` helper types removed, `Plugin.cs` has zero `Class*.StaticMethod*` references and decompiles with 0 IL errors. `Class0` (embedded LZMA/resources runtime) and `Class6`/`Class7` (marker attributes) intentionally remain.

## Build

Requires .NET 9 SDK. `dnlib.dll` (local copy, same folder) is the only dependency — no NuGet needed.
