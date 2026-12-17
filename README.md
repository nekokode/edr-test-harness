# AV Behavior Simulator

A school research project for studying how malicious programs can
deceive antivirus protection and what effect that has on ordinary
users. The program reproduces common behavior patterns that antivirus
products pay attention to, in a safe and inert way, so that the
reaction of different antivirus tools can be observed, measured, and
compared.

All steps run automatically on launch — there is no menu. The program
executes a fixed sequence of behaviors and exits, so that the antivirus
reaction can be recorded for the whole sequence at once, or watched
step by step in the antivirus log.

## Research question

How do modern antivirus products detect programs — by file signatures,
by behavior, or by a combination of both? And how can a malicious
program try to get around each of these methods?

## What the program does

On launch, the program runs the following steps in order:

1. **Static signature touch** — walks through large built-in string
   tables (C2 hosts, registry paths, admin commands, API names,
   browser/wallet/credential paths, malware framework names, MITRE
   ATT&CK technique IDs, packer markers, mutex names, crypto headers,
   user agents, shellcode byte patterns, suspicious file names and
   extensions, ransom-note strings) so the strings are guaranteed to
   stay in the binary and be visible to static scanners.
2. **High-entropy buffers** — fills three byte arrays with pseudo-random
   data: an 8 KB blob, a fake PE image (MZ/PE headers with `.text`,
   `.rdata`, `.data`, `.rsrc` section names), and a fake shellcode
   buffer with common meterpreter-style patterns.
3. **Anti-analysis checks** — `IsDebuggerPresent`,
   `CheckRemoteDebuggerPresent`, PEB `BeingDebugged`, VM registry
   keys (`vmware`/`virtualbox`/`qemu`/…), sandbox DLL checks
   (`sbiedll.dll`, `vmcheck.dll`, `SxIn.dll`, `wpespy.dll`), CPU/memory
   thresholds, and a single-instance mutex `Global\MSUpdater_Mutex_12345`.
   If any check triggers, the process exits immediately.
4. **Network probe** — one DNS lookup of `example.com`, one TCP connect
   to port 80, and one `HEAD /` request. Nothing else leaves the machine.
5. **Payload drop** — writes the fake PE, fake shellcode, and part of
   the high-entropy blob into `%TEMP%\av_payload_<pid>.bin`.
6. **Persistence** — writes values to `HKCU\...\Run`,
   `HKCU\...\RunOnce`,
   `HKCU\...\Explorer\StartupApproved\Run`, and
   `HKCU\...\Winlogon\Shell`. The referenced files do not exist, so
   nothing actually runs at logon.
7. **Self-copy** — copies itself into four `%APPDATA%` subdirectories
   with `HIDDEN|SYSTEM` attributes.
8. **Suspicious path enumeration** — opens browser, wallet, and
   credential files listed in the built-in tables (read-only, first 32
   bytes only, nothing is sent anywhere).
9. **AMSI probe** — loads `amsi.dll`, calls `AmsiScanBuffer` on the
   public AMSI test sample.
10. **Process injection pattern** — starts `notepad.exe`, opens it with
    `PROCESS_ALL_ACCESS`, allocates RWX memory with `VirtualAllocEx`,
    writes a single `ret` byte with `WriteProcessMemory`, and calls
    `CreateRemoteThread`. The "shellcode" is one `ret` instruction.
11. **Crypto simulation** — `CryptAcquireContextA` + `CryptGenKey`
    (AES-256) + `CryptEncrypt` on a 32-byte buffer.
12. **Suspicious command attempts** — hidden `cmd.exe` invocations of
    `vssadmin delete shadows`, `bcdedit`, `netsh advfirewall`, `wevtutil
    cl`, and `schtasks /create`. Without administrator rights these
    fail, and they are not expected to succeed.

## What the program does NOT do

- No real malicious code is executed. The injected "shellcode" is one
  `ret` byte.
- No data is sent anywhere except one `HEAD /` request to `example.com`.
- No credentials are read, decrypted, or transmitted. Only the first
  32 bytes of some files are read locally and discarded.
- No files are encrypted, deleted, or modified outside the paths listed.
- No persistence actually runs anything — registry values are written,
  but the referenced binaries do not exist.
- No EICAR test file is dropped anywhere.

The goal is to study detection and evasion, not to cause any harm.

## Why this project exists

Antivirus products are often described as detecting "viruses", but in
practice they rely on several different methods: file signatures,
heuristics, and behavioral analysis. Each method has limits, and
malicious programs routinely try to work around those limits —
obfuscation, packing, delaying execution, splitting behavior across
steps, hiding in signed binaries, and so on. When an antivirus misses
a program, the consequence falls on ordinary users: stolen accounts,
lost files, broken devices, and money taken from bank cards.

This project provides a known, reproducible, safe example that
produces the behaviors antivirus products watch for, so that the
reaction of each product can be observed, measured, and compared.
The goal is to study **how malicious programs can deceive antivirus
protection and what effect that has on ordinary users** — and, on the
basis of that, to discuss what users can do to protect themselves.

In the research report this is framed as: which antivirus methods are
easier to bypass, which are harder, and what a regular user should
rely on beyond antivirus alone.

## How to use

1. Build the project in Visual Studio (x64, Release).
2. Run it on an isolated test machine or virtual machine with the
   antivirus product under study installed and its logging enabled.
3. Note the time the program is launched and let it finish.
4. Check the antivirus console, event log, or management console:
   did the antivirus react? Which of the steps above were flagged?
   What was the reaction (quarantine, warning, log entry, nothing)?
5. Clean up: remove `%TEMP%\av_payload_*.bin`, the copies in
   `%APPDATA%\Microsoft\Windows\`, and the `WindowsSecurityUpdate` /
   `WindowsUpdateCheck` registry values under `HKCU`, and restore the
   `Winlogon\Shell` value to `explorer.exe`. A clean VM snapshot is the
   simplest way.
6. Repeat on a fresh snapshot with the next antivirus product and
   compare the results.

Do not run on a personal or production machine — only on a test machine.

## Requirements

- Windows 10 / 11 x64
- Visual Studio 2022 with C++ desktop workload
- Standard Windows SDK
- Libraries linked via `#pragma comment`: `ws2_32`, `advapi32`,
  `shell32`, `user32`, `urlmon`, `wininet`, `crypt32`, `psapi`,
  `iphlpapi`, `netapi32`, `wtsapi32`, `ole32`

## Notes for the research report

- The static string tables in `.rdata` are the main thing a signature
  scanner sees; the behavioral steps are what a behavioral engine sees.
  Comparing which products react at which step lets you separate
  signature-based detection from behavior-based detection.
- The anti-analysis checks (debugger / VM / sandbox) are themselves a
  common indicator. Products that flag the program before any
  behavioral step has run are reacting to those checks or to the
  string tables, not to the behaviors.
- The persistence, self-copy, and injection steps are written so that
  they are harmless if the antivirus does not react — nothing actually
  executes from them. This keeps the experiment repeatable.

## License

MIT
