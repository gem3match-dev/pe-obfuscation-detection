#!/usr/bin/env python3
"""
detect_obfuscation.py — 判定 PE 节区是否被 XOR 类变换破坏

核心论点：Shannon 熵对 XOR 完全失效（XOR 是双射，熵精确不变）。
真正的判别信号是「反汇编可解码字节覆盖率」。

用法：
    python detect_obfuscation.py <pe文件> [--section .text]
    python detect_obfuscation.py C:\\Windows\\System32\\advapi32.dll

依赖：pefile, capstone
"""
from __future__ import annotations

import argparse
import collections
import math
import os
import sys

try:
    import pefile
    import capstone
except ImportError as e:
    sys.exit(f"缺少依赖：{e}\n  pip install pefile capstone")


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = collections.Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def disasm_coverage(code: bytes, arch: str = "x64", base: int = 0x1000) -> float:
    """
    从节区开头反汇编，返回「被有效指令消耗的字节」占比。

    x64 代码里夹着对齐填充和数据，覆盖率不到 100% 是正常的；
    但 XOR 之后通常直接掉到 0%，因为第一个字节就解不出合法指令。
    """
    if arch == "x64":
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    elif arch == "x86":
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    elif arch == "arm64":
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    else:
        raise ValueError(f"不支持的架构: {arch}")

    md.skipdata = False
    covered = 0
    try:
        for ins in md.disasm(code, base):
            covered += ins.size
    except capstone.CsError:
        pass
    return covered / len(code) if code else 0.0


def pick_arch(pe) -> str:
    machine = pe.FILE_HEADER.Machine
    if machine == 0x8664:
        return "x64"
    if machine == 0x14c:
        return "x86"
    if machine == 0xAA64:
        return "arm64"
    return "x64"


def find_section(pe, name: str):
    want = name.encode() if isinstance(name, str) else name
    for s in pe.sections:
        if s.Name.rstrip(b"\0") == want.rstrip(b"\0"):
            return s
    return None


def section_perms(section) -> str:
    ch = section.Characteristics
    p = ""
    if ch & 0x40000000:
        p += "R"
    if ch & 0x80000000:
        p += "W"
    if ch & 0x20000000:
        p += "X"
    return p or "-"


def xform_cases(orig: bytes):
    """要对比的几种变换。都是双射，熵应完全不变。"""
    return [
        ("原始（未变换）", orig),
        ("XOR 0x5A", bytes(b ^ 0x5A for b in orig)),
        ("XOR 0xFF（按位取反）", bytes(b ^ 0xFF for b in orig)),
        ("XOR 0x01", bytes(b ^ 0x01 for b in orig)),
        ("分组置换（块加密风格）", bytes(orig[(i * 7 + 3) % len(orig)] for i in range(len(orig)))),
    ]


def analyze(path: str, section_name: str) -> int:
    if not os.path.isfile(path):
        print(f"文件不存在: {path}")
        return 1

    try:
        pe = pefile.PE(path, fast_load=True)
    except pefile.PEFormatError as e:
        print(f"不是有效 PE: {e}")
        return 1

    arch = pick_arch(pe)
    sec = find_section(pe, section_name)
    if sec is None:
        avail = ", ".join(s.Name.rstrip(b"\0").decode("latin1", "replace") for s in pe.sections)
        print(f"找不到节 {section_name}。可选: {avail}")
        return 1

    orig = sec.get_data()
    if not orig:
        print(f"节 {section_name} 为空")
        return 1

    print("=" * 78)
    print(f"文件      {os.path.basename(path)}")
    print(f"大小      {os.path.getsize(path):,} 字节")
    print(f"架构      {arch}   {'PE32+' if pe.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS else 'PE32'}")
    print(f"节        {section_name}   原始大小 {len(orig):,} 字节   权限 {section_perms(sec)}")
    print("=" * 78)

    print(f"\n{'情形':<26} {'熵':>9} {'反汇编覆盖率':>14}")
    print("-" * 78)

    rows = []
    for name, data in xform_cases(orig):
        e = shannon_entropy(data)
        cov = disasm_coverage(data, arch)
        rows.append((name, e, cov))
        print(f"{name:<26} {e:>9.4f} {cov * 100:>13.2f}%")

    base_e, base_cov = rows[0][1], rows[0][2]
    print("\n" + "=" * 78)
    print("结论：熵对双射变换完全不敏感，反汇编覆盖率才有区分度")
    print("=" * 78)

    flagged = 0
    for name, e, cov in rows[1:]:
        d_e = e - base_e
        print(f"\n  {name}")
        print(f"    熵变化      {d_e:+.4f}")
        print(f"    可解码率    {base_cov * 100:.2f}%  ->  {cov * 100:.2f}%")
        if abs(d_e) < 1e-6 and cov < 0.05:
            print("    判定        熵不变但代码不可解码 => 只测熵会漏检")
            flagged += 1
        elif cov < 0.05:
            print("    判定        代码不可解码（熵有变化，但覆盖率仍是主信号）")
            flagged += 1
        else:
            print("    判定        仍可解码")

    print(f"\n{flagged} 个变换情形被「覆盖率」识别出来；其中熵完全无变化的有 "
          f"{sum(1 for n, e, c in rows[1:] if abs(e - base_e) < 1e-6)} 个。")

    # 对原始节给一个诊断
    print("\n" + "-" * 78)
    if base_cov < 0.05 and base_e > 6.0:
        print("诊断：该节本身就是高熵且不可解码 —— 可能已被加密/压缩。")
    elif base_cov < 0.05:
        print("诊断：该节不可解码但熵不高 —— 可能是变换过，或被数据填满。")
    else:
        print(f"诊断：该节可正常解码（覆盖率 {base_cov * 100:.1f}%），未见变换迹象。")
    print("-" * 78)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(
        description="判定 PE 节区是否被 XOR 类双射变换破坏（熵检测失效的实证工具）")
    ap.add_argument("path", help="PE 文件路径")
    ap.add_argument("--section", default=".text", help="要分析的节名（默认 .text）")
    a = ap.parse_args()
    return analyze(a.path, a.section)


if __name__ == "__main__":
    sys.exit(main())
