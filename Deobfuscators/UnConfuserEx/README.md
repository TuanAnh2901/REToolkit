# UnConfuserEx

Removes ConfuserEx protections from a .NET assembly and writes a cleaned
module that decompiles close to the original code:

```
UnConfuserEx.exe <module path> [output path] [--game-path <game folder>]
```

When run interactively (including drag-and-drop onto the exe) it asks
`Use a game assemblies folder to resolve references? [y/N]`:

- **Yes** — pick the game folder (folder dialog, or `--game-path` when
  scripting). The folder may be a game root, a BepInEx `interop`/`core`
  folder, or a flat dll folder. All dlls in it are scanned (name +
  AssemblyVersion), matched against the module's references and logged,
  and the module is loaded with an assembly resolver searching that
  folder, so reference resolution during deobfuscation uses the real
  game assemblies.
- **No** (the default, and what scripts/CI get) — runs bare exactly as
  before, no prompt when stdin is not a terminal.

Pipeline (in order): AntiTamper → ControlFlow → Resources → Constants →
RefProxy (delegate mode) → **ProxyFix (method-mode proxies + static
inlining)** → AntiDump → Renamer → AntiDebug.

## ProxyFix stage

`Protections/ProxyFix/ProxyFixRemover.cs` handles what the delegate-mode
RefProxy remover cannot:

- method-mode proxy forwarders (`ldarg…; call/callvirt/newobj; ret`) —
  call sites are rewritten to the real target;
- small static helpers in static classes (and private helpers in
  `[HarmonyPatch]` classes) are **inlined at their call sites** like the
  original code — arguments via temp locals, branches/EH remapped,
  generic arguments substituted (≤200 instructions);
- dead code removal: proxy/inlined methods and never-referenced static
  helpers (including dead `<Module>` runtime methods) are deleted, empty
  static classes removed, leftover `typeof(Helper)` references retargeted
  to the caller's type, and reads of removed types' readonly fields
  replaced with their initializer expression.

So a single UnConfuserEx pass is enough — no separate ProxyFixCli pass
needed (the standalone CLI in `Deobfuscators/ProxyFixCli` shares the same
engine).

## Renamer

Invalid (unicode) names are renamed with inferred, meaningful names
instead of only `ClassN`/`StaticMethodN`/`FieldN` fallbacks:

- LZMA SDK shapes are recognised and restored to the original names
  (`BitDecoder`/`BitTreeDecoder`/`RangeDecoder`/`Decoder`/`LenDecoder`/
  `LiteralDecoder`/`OutWindow`/`State`, with matching member names);
- fields assigned directly from a validly-named parameter take that name
  (`NumBitLevels`, `DictionarySize`, …);
- single-forward methods take their target's name;
- surviving static helper classes are named after their dominant external
  reference (`<Type>Helper`);
- fields assigned from a property getter take the property name
  (`ManualLogSource` ← `base.Log` → `Log`), float fields decremented by
  `Time.deltaTime` become `Timer`, compiler-generated closure/cache nested
  classes become `DisplayClass`/`DelegateCache`, harmony patch methods
  become `Prefix`/`Postfix`, and `<Module>` becomes `RuntimeModule`.
  ConfuserEx-injected marker attribute types and empty explicit-layout
  placeholder structs are removed entirely.

Valid original names are always kept untouched.

## AntiDebug

In addition to the classic first-call-in-`<Module>.cctor` patterns, the
thread-watchdog variant (`Debugger.IsAttached` polling loop +
`Environment.FailFast(null)`) is detected anywhere in `<Module>`, its
startup calls are removed, and the watchdog method is deleted.

## Build

Requires .NET 9 SDK. The emulator projects live in
`NoFuserEx/UnconfuserEx-master/` and are referenced from here:

```
dotnet build UnConfuserEx/UnConfuserEx.csproj -c Debug
```

Output: `bin/Debug/net9.0-windows10.0.17763.0/UnConfuserEx.exe`
