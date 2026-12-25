#!/usr/bin/env python3
# Python 3, file: mini_launcher.py, target: Windows 11 x64
# Launcher-side emulation: start the already-installed OldRust client WITHOUT
# OldRust.exe (no OAuth, no anticheat download, no OldGuard manual-map).
# Doorstop (winhttp.dll in the game dir) still loads BepInEx -> OldSafe/OldMod.
#
# Usage: python mini_launcher.py [--game-dir PATH] [--args "..."]
import argparse, os, subprocess, sys

DEFAULT_GAME = r"C:\Users\user\Documents\old\OldRust"

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--game-dir", default=DEFAULT_GAME)
    ap.add_argument("--args", default="")
    a = ap.parse_args()
    exe = os.path.join(a.game_dir, "RustClient.exe")
    if not os.path.exists(exe):
        print("RustClient.exe not found in", a.game_dir); return 1
    # The launcher log shows args are redacted; the stock client starts fine with none.
    cmd = [exe]
    if a.args.strip():
        cmd += a.args.split()
    print("[emu] starting:", cmd, "cwd:", a.game_dir)
    p = subprocess.Popen(cmd, cwd=a.game_dir)
    print("[emu] pid =", p.pid)
    try:
        rc = p.wait()
        print("[emu] exit code =", rc)
        return rc
    except KeyboardInterrupt:
        print("[emu] leaving process running, pid", p.pid)
        return 0

if __name__ == "__main__":
    sys.exit(main())
