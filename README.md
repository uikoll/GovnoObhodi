# GovnoObhodi
Bypasses and emulators made from anti-cheat dumps of various crappy projects (Rust custom servers).

## Company
### [Company/CompanyGuard-Emulator](Company/CompanyGuard-Emulator/)
Native Windows GUI emulator for CompanyGuard (CompanyRust v2, release c1409):
- pick the game folder (`RustClient.exe` dir) or auto-detect it from a running client;
- pick/preview a screenshot or capture the current screen;
- data-only screenshot substitution inside the guard's last-self-shot buffer (no code patches, no DLL injection for screenshots);
- press "Отправить сейчас" to trigger the company request bridge and make the guard replay the chosen frame;
- experimental HWID profile (`vendor/cg_hwid_spoof.dll` + `vendor/og_inject.exe`, manual map, 13 API hooks, auto-generated new-PC profile).
Exe: `Company/CompanyGuard-Emulator/CompanyEmu.exe`.

### [Company/CompanyRust-Antivirus](Company/CompanyRust-Antivirus/)
Native Windows "antivirus" against CompanyRust (C++17 + Direct2D GUI): scans and removes the game client folder, `PlayerHWID.exe` / `FixServer.exe` / `CDiscordRPC.exe`, `CompanyLauncher` data, registry keys (Run/Uninstall/Defender exclusions/WER LocalDumps), firewall rules, services, scheduled tasks, hosts entries/backup, and processes; includes "??????????" (process watchdog) and "?????????" (hosts + firewall block of magixguard domains and server IPs).
Exe: `Company/CompanyRust-Antivirus/CompanyRustAntivirus.exe`.

## OldRust
### [OldRust/OldGuard-Emulator](OldRust/OldGuard-Emulator/)
OldGuard (OldRust) emulator from the earlier dump: local mock backend, fake launcher/parent, `og_inject.exe` manual mapper, `hwid_spoof.dll` (16 hooks + SMBIOS/registry/volume/MAC/disk spoof + GDI capture substitution), `hwid_probe.exe`, GUI `OldGuardEmu.exe` with game-folder picker (`????? ?????`, saved to `%LOCALAPPDATA%\\OldGuardEmu\\settings.ini`, auto-detect from a running `RustClient.exe`).

## Notes
- CompanyGuard release c1409 offsets are validated by 16-byte signatures; after a guard update the app refuses to patch until offsets are re-derived.
- HWID spoof for CompanyGuard c1409 is experimental: the spoof module is verified on a test process (`hooks installed: ok=13 fail=0`), not verified against the live guard scanner in game.
- MinHook is MIT-licensed; license files are kept in the corresponding `vendor_src/hwid_spoof/minhook` and `third_party/minhook` folders.
- Tested on Windows 10 19045 x64 (CompanyGuard c1409 / OldGuard emulator).
