import argparse
import hashlib
import math
import os
import re
import struct
from collections import Counter

# api names that keep popping up in suspicious binary writeups
# not proof of anything just stuff worth looking at
WATCHED_APIS = [
    "VirtualAlloc",
    "VirtualProtect",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "LoadLibrary",
    "GetProcAddress",
    "InternetOpen",
    "URLDownloadToFile",
    "ShellExecute",
    "WinExec",
    "RegSetValue",
    "CryptEncrypt",
    "IsDebuggerPresent",
]

PE_MACHINE = {
    0x014C: "x86 (32-bit)",
    0x8664: "x64 (AMD64)",
    0x01C0: "ARM",
    0xAA64: "ARM64",
    0x0200: "IA64",
}

PE_SUBSYSTEM = {
    1: "Native / driver",
    2: "Windows GUI",
    3: "Windows CUI (console)",
}

def entropy(data):
    # shannon entropy 0..8
    # higher = more random = probably packed or encrypted
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())

def parse_pe(data):
    # too small to be a pe? bail
    if len(data) < 0x40:
        return None, None, []
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\x00\x00":
        return None, None, []

    machine = struct.unpack_from("<H", data, pe_off + 4)[0]
    n_sections = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    arch = PE_MACHINE.get(machine, f"0x{machine:04X}")

    subsystem = None
    opt_off = pe_off + 24
    if opt_off + 70 <= len(data):
        sub = struct.unpack_from("<H", data, opt_off + 68)[0]
        subsystem = PE_SUBSYSTEM.get(sub, f"code {sub}")

    sections = []
    sec_off = opt_off + opt_size
    for i in range(n_sections):
        off = sec_off + i * 40
        if off + 40 > len(data):
            break
        name = data[off:off + 8].rstrip(b"\x00").decode("ascii", "ignore")
        raw_size = struct.unpack_from("<I", data, off + 16)[0]
        raw_ptr = struct.unpack_from("<I", data, off + 20)[0]
        blob = data[raw_ptr:raw_ptr + raw_size]
        sections.append((name, raw_size, entropy(blob)))

    return arch, subsystem, sections

def sniff_format(data):
    # just pe and a couple of common magic bytes
    # no elf no macho i dont care about those
    if data.startswith(b"MZ"):
        arch, subsystem, sections = parse_pe(data)
        if arch is not None:
            return "Windows PE", arch, subsystem, sections
    if data.startswith(b"PK\x03\x04"):
        return "ZIP / JAR / APK / DOCX", None, None, []
    if data.startswith(b"%PDF"):
        return "PDF document", None, None, []
    return "unknown / raw data", None, None, []

def extract_strings(data):
    # ascii first then utf16le
    # utf16le is what you see in pe files mostly - char then null char
    # dict keeps first-seen order while killing dupes
    ascii_hits = re.findall(rb"[\x20-\x7E]{6,}", data)
    utf16_hits = re.findall(rb"(?:[\x20-\x7E]\x00){6,}", data)
    ascii_strs = [s.decode("ascii", "ignore") for s in ascii_hits]
    utf16_strs = [s.decode("utf-16le", "ignore") for s in utf16_hits]
    return list(dict.fromkeys(ascii_strs + utf16_strs)), len(ascii_strs), len(utf16_strs)

def find_urls_and_ips(strings):
    joined = "\n".join(strings)
    urls = sorted(set(re.findall(r"https?://[^\s\"'<>]+", joined)))
    ips = sorted(set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", joined)))
    return urls, ips

def analyze(path):
    if not os.path.isfile(path):
        print(f"no such file: {path}")
        return

    with open(path, "rb") as f:
        data = f.read()

    size = len(data)
    ent = entropy(data)
    null_pct = (data.count(0) / size * 100.0) if size else 0.0

    fmt, arch, subsys, sections = sniff_format(data)
    strings, n_ascii, n_utf16 = extract_strings(data)
    urls, ips = find_urls_and_ips(strings)

    # case insensitive substring search across everything we pulled out
    lowered = [s.lower() for s in strings]
    apis = [api for api in WATCHED_APIS if any(api.lower() in s for s in lowered)]

    bar = "=" * 60
    dash = "-" * 60

    print(bar)
    print(f"file:          {os.path.basename(path)}")
    print(f"size:          {size:,} bytes ({size / 1024:.2f} KB)")
    print(f"format:        {fmt}")
    print(f"arch:          {arch or 'n/a'}")
    if subsys:
        print(f"subsystem:     {subsys}")

    print(dash)
    print(f"md5:           {hashlib.md5(data).hexdigest()}")
    print(f"sha1:          {hashlib.sha1(data).hexdigest()}")
    print(f"sha256:        {hashlib.sha256(data).hexdigest()}")

    print(dash)
    print(f"magic bytes:   {' '.join(f'{b:02X}' for b in data[:16])}")
    print(f"entropy:       {ent:.4f} / 8.0000")
    print(f"null bytes:    {null_pct:.2f}%")

    if sections:
        print(dash)
        print("sections (name | size | entropy):")
        for name, sec_size, sec_ent in sections:
            # over 7.2 usually means packed or encrypted
            flag = "  [!] packed / encrypted?" if sec_ent > 7.2 else ""
            print(f"  {name:<10} {sec_size:>10,} B   {sec_ent:.4f}{flag}")

    print(dash)
    print(f"strings:       {len(strings)} (ascii={n_ascii}, utf-16={n_utf16})")
    if apis:
        print(f"notable apis:  {', '.join(apis)}")
    if urls:
        print(f"urls:          {', '.join(urls[:5])}{' ...' if len(urls) > 5 else ''}")
    if ips:
        print(f"ips:           {', '.join(ips[:5])}{' ...' if len(ips) > 5 else ''}")

    samples = [s for s in strings if len(s) >= 8][:15]
    if samples:
        print(dash)
        print("sample strings:")
        for s in samples:
            print(f"  {s[:75]}")

    print(bar)

def main():
    p = argparse.ArgumentParser(description="peek inside a binary")
    p.add_argument("path", help="file to inspect")
    args = p.parse_args()
    analyze(args.path)

if __name__ == "__main__":
    main()
