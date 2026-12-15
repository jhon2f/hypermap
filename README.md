# hypermap

![hypermap mapping hello_world.sys](https://raw.githubusercontent.com/jhon2f/hypermap/main/proof.png)

windows x64 driver mapper i threw together for win10 19045 (nt 10.0.19041.6456).
drag a `.sys` onto the exe and it gets mapped into kernel pool and its DriverEntry
runs. hvci needs to be off.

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
- piddbcache entry unlinked and deleted
- mmunloadeddrivers cleared right away, then a dpc 10s later clears the unload entry
- poolbigpage table slot removed with nts own hash and `Va|1` marker
- pe header zeroed, nothing added to psloadedmodulelist / loader, no service left
- code cave wiped and the hooked syscall handler restored (all 16 bytes checked)
- no pdb, no internet needed

## driver side

- proper pe64 staging: sections, relocs, imports from loaded module eats, gs cookie
- fake DRIVER_OBJECT with a real header/typeindex copied from `\Driver\disk`, so
  drivers touching MajorFunction / DriverUnload / IoCreateDevice work. falls back
  to IoCreateDriver if needed
- pool allocation stays resident til reboot

## run

```
hypermap.exe <driver.sys> [--force] [--allow-debug] [--check]
```

auto asks for uac. `--check` just stages + validates, no kernel touch. it pauses at
the end and writes everything to `hypermap.log`.

build: open `hypermap.sln` in VS or run `build.bat`.

files:
- `hypermap.exe` - compiled mapper
- `hello_world.sys` - test driver, writes `C:\Users\Public\hypermap_hello.txt`
- `src/hypermap.cpp`, `src/loader.c`, `src/dpc.c`, `src/physmem.h`, `src/loader_abi.h`
- `assets/ThrottleStop.sys` - vulnerable signed driver
- `test/last_success.log`, `proof.png` - real run

note: map before launching the game. its not a live ac bypass, if eac/vanguard is
already loaded a kernel stack walk / pool scan can see pool code.

nt builds: full trace scrub offsets are included for 19041.3324 and 19041.6456
(both checked by nt TimeDateStamp before use). ssdt/ksdt is found dynamically
(validated over the whole syscall table + lea r10 scan fallback), nt base comes
from SystemModuleInformation. on other builds it still maps + wipes header/cave
and skips the rva based scrubs instead of touching wrong globals.
