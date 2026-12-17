# AV Behavior Simulator

A school research project for studying how antivirus software detects
programs. The program reproduces common behavior patterns that
antivirus products pay attention to, in a safe and inert way, so that
the reaction of different antivirus tools can be observed and compared.

## Research question

How do modern antivirus products detect programs — by file signatures,
by behavior, or by a combination of both? This project provides a
controlled example to study that question.

## What the program does

The program performs a set of actions that antivirus products
typically monitor, and records what it touched:

- Reads basic system information (computer name, user, CPU, memory)
- Writes entries to `HKCU` registry keys (Run / RunOnce / Winlogon)
- Copies itself into `%APPDATA%` with hidden attributes
- Drops inert files into `%TEMP%`
- Enumerates running processes
- Attempts a read-only handle to `lsass.exe`
- Sends one `HEAD` request to `example.com`
- Uses `VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread`
  on `notepad.exe` with a single `ret` byte as "shellcode"
- Calls `AMSI` scan on the public AMSI test sample
- Uses `CryptGenKey` / `CryptEncrypt` with AES-256 on a small buffer
- Attempts to run common administrative commands (`vssadmin`,
  `bcdedit`, `netsh`, `wevtutil`, `schtasks`) — these fail without
  administrator rights and are not expected to succeed

## What the program does NOT do

- No real malicious code is executed. The "shellcode" is one `ret` byte.
- No data is sent anywhere except one `HEAD /` request to `example.com`.
- No credentials are read, decrypted, or transmitted.
- No files are encrypted, deleted, or modified outside the paths listed.
- No persistence is actually set up to run anything — registry keys are
  written, but the referenced files do not exist.

The goal is to study detection, not to cause any harm.

## Why this project exists

Antivirus products are often described as detecting "viruses", but in
practice they use several different methods: file signatures, heuristics,
and behavioral analysis. To understand how these methods work, it helps
to have a known, reproducible, safe example that produces the behaviors
antivirus products watch for — so the reaction of each product can be
observed and compared.

## How to use

1. Build the project in Visual Studio (x64, Release).
2. Run it on an isolated test machine or virtual machine with the
   antivirus product under study installed.
3. Observe and record: did the antivirus react? At which step? What
   was the reaction (quarantine, warning, log entry, nothing)?
4. Compare the results across several antivirus products.
5. Use the results in the research report.

Do not run on a personal or production machine — only on a test machine.

## Requirements

- Windows 10 / 11 x64
- Visual Studio 2022 with C++ desktop workload
- Standard Windows SDK

## License

MIT
