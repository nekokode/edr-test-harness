# AV Behavior Simulator

A Windows research tool for testing how antivirus and EDR products
observe common behavioral patterns. It is built for **detection
engineering and blue-team lab work** — to see what telemetry a given
product produces when a binary touches typical system surfaces, without
performing any actual malicious action.

## What it does

The binary exercises a set of well-known behavior categories that
detection engines typically watch for, and logs what it touched:

- System inventory (hostname, user, CPU, memory, OS build)
- Registry persistence keys under `HKCU` (Run / RunOnce / Winlogon Shell)
- Self-copy into `%APPDATA%` with `HIDDEN|SYSTEM` attributes
- File drop of inert artifacts into `%TEMP%`
- Process enumeration and a read-only `lsass.exe` handle attempt
- A benign outbound TCP `HEAD` request to `example.com`
- `VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread` into
  `notepad.exe` using a single `ret` byte as the "shellcode"
- `AMSI` scan of the public AMSI test sample
- `CryptGenKey` / `CryptEncrypt` with AES-256 on a 32-byte buffer
- Hidden `cmd`/`powershell` invocation attempts of common admin
  commands (`vssadmin`, `bcdedit`, `netsh`, `wevtutil`, `schtasks`) —
  these fail without elevation and are not intended to succeed

## What it does NOT do

- No real payload is executed. The "shellcode" is one `ret` byte.
- No data leaves the machine except one `HEAD /` to `example.com`.
- No credentials are read, decrypted, or transmitted.
- No files are encrypted, deleted, or modified outside of the paths
  listed above.
- No persistence is actually registered to run anything — keys are
  written, but the referenced binaries do not exist.

The intent is to **generate telemetry**, not to cause impact.

## Why it exists

Modern AV/EDR products are tuned to detect behavior, not just file
hashes. When building detections or validating that a lab setup is
catching the right things, it helps to have a known, reproducible,
**inert** binary that produces those behaviors on demand — so you can
verify your rules fire, without needing real malware.

This tool is that fixture.

## Usage

1. Build in Visual Studio (x64, Release recommended).
2. Run in an isolated VM or lab machine with the AV/EDR under test
   installed and its logging enabled.
3. Inspect the product's console, event log, or EDR dashboard for
   which behaviors were flagged and which were missed.
4. Adjust the detection rules accordingly.

Do not run on a production machine.

## Requirements

- Windows 10 / 11 x64
- Visual Studio 2022 with C++ desktop workload
- Standard Windows SDK

## License

MIT
