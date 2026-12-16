# hypermap

![hypermap mapping hello_world.sys](https://raw.githubusercontent.com/jhon2f/hypermap/main/proof.png)

windows x64 driver mapper. maps a `.sys` into kernel pool and runs its DriverEntry.
hvci needs to be off. tested on win10 19045 (nt 10.0.19041.6456); nt layouts for
17763 / 19041 / 22000 / 22621 / 26100 / 28000 are in the build table and unknown
builds use pattern resolution for the scrubbed globals.

## games / anti-cheats

map the driver before starting the game, then launch it. it scans and deals with
this stuff first:

- EAC / EOS - Fortnite, Apex, Halo Infinite, Rust
- Vanguard - Valorant, League
- BattlEye - PUBG, R6, Destiny 2, Tarkov, DayZ, Arma 3
- Faceit / ESEA / GameGuard / XIGNCODE / PunkBuster / AntiCheatExpert

ac processes get killed, user mode services stopped. kernel ac services are only
flagged (stopping them gets them stuck in stop_pending), so those abort the run
unless you reboot/close them or use `--force`. running protected games are listed
with what to close.

## what it cleans up

- throttlestop is xored into the exe, dropped to `C:\Windows\Temp\pwrmon.sys`, loaded, then unloaded
- service key + drop file gone, handle closed
- helper driver's BaseDllName.Length is zeroed while it is loaded, so
  MiRememberUnloadedDriver skips it and no MmUnloadedDrivers entry is ever recorded
- known nt builds also scrub an existing piddbcache entry and any old pwrmon.sys
  unloaded-driver entries; unknown builds resolve PiDDBCacheTable/PiDDBLock
  dynamically from nt patterns and validate them against live memory before use
- piddbcache entry unlinked and deleted (DeleteCount kept consistent)
- mmunloadeddrivers cleared right away for known builds + dpc 10s later clears any leftover unload entry
- poolbigpage table slot removed with nts own hash and `Va|1` marker
  (0x18-byte entries on win10, 0x20-byte entries with ProcessBilled on win11;
  unknown builds resolve PoolBigPageTable/PoolBigPageTableSize from the
  `imul reg,reg,0x9e5f` big-pool hash lookup pattern and pick the live pair)
- pe header zeroed, nothing added to psloadedmodulelist / loader, no service left
- code cave wiped and the hooked syscall handler restored (verified by readback;
  the cave is only wiped after restore is confirmed, and left intact if restore fails)
- no pdb, no internet needed

## driver side

- proper pe64 staging: sections, relocs, imports from loaded module eats, gs cookie
- fake DRIVER_OBJECT with a real header/typeindex copied from `\Driver\disk`,
  DriverExtension + DriverSection stubs and a valid RegistryPath, so drivers
  touching MajorFunction / DriverUnload / DriverExtension / IoCreateDevice work.
  falls back to IoCreateDriver then raw call if needed
- every pointer walk (module list, piddb table, unloaded drivers, pool big pages,
  EAT) is guarded: nt image range is trusted, pool pointers go through
  MmIsAddressValid, bad pointers are skipped instead of faulting the box.
  (x64 pool code has no registered unwind table, so an unguarded fault in the
  hook would bugcheck; checking before dereference is the portable guard)
- STAC/CLAC is only used around user copies and only when CR4.SMAP is actually
  enabled (no #UD on pre-SMAP cpus, and the AC flag no longer leaks into DriverEntry)
- pool allocation stays resident til reboot

## run

```
hypermap.exe <driver.sys> [--force] [--allow-debug] [--check]
```

auto asks for uac. `--check` just stages + validates + prints nt symbol resolution
and cave info, no kernel touch. it pauses at the end and writes everything to
`hypermap.log`.

build: open `hypermap.sln` in VS or run `build.bat`.

files:
- `hypermap.exe` - compiled mapper
- `hello_world.sys` - test driver, writes `C:\Users\Public\hypermap_hello.txt`
- `src/hypermap.cpp`, `src/loader.c`, `src/dpc.c`, `src/physmem.h`, `src/loader_abi.h`
- `assets/ThrottleStop.sys` - vulnerable signed driver
- `test/last_success.log`, `proof.png` - real run

note: map before launching the game. its not a live ac bypass, if eac/vanguard is
already loaded a kernel stack walk / pool scan can see pool code.

nt builds: kBuilds has timestamp-checked rows for 19041.3324/6456/7940, 22000.3260,
22621.7714, 26100.10248, 28000.3779 and 17763.9623. any other build uses the
pattern scanners (PiDDBCacheTable/PiDDBLock via lea patterns + proximity,
PoolBig globals via the 0x9e5f hash lookup, SSDT/KSDT via KSDT candidates +
`lea r10,[KSDT]` scan). mapping needs nt Pad2 padding (present on win10 2004+ and
win11) or any executable section with enough slack; builds without a code cave
fail cleanly before touching the handler. `--check` is safe to run on any build
to see what resolves.
