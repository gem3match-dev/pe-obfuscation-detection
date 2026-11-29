#!/usr/bin/env python3
"""
peunxor.py — 恢复被单字节 XOR 加密的 PE 代码节，并验证还原结果

用途：拿到一个"突然无法加载"的 DLL，先判断它是不是被单字节 XOR 变换过；
如果是，自动找出密钥并输出还原后的文件。

方法：对 1..255 每个候选密钥解密代码节，用反汇编器统计「可解码指令覆盖率」，
选覆盖率最高的那个。合法 x64 代码的覆盖率是 20%-100%，XOR 后掉到 0%-6%，
所以正确密钥与次优之间有数量级差距，不需要人工判断。

实测（version.dll 的 .text 节，12,288 字节）：
    正确密钥 0x5A  → 覆盖率 100.00%
    次优候选 0x03  → 覆盖率   5.70%
    → 还原后与原始文件 SHA256 完全一致

用法：
    python peunxor.py encrypted.dll
    python peunxor.py encrypted.dll -o fixed.dll
    python peunxor.py encrypted.dll --section .text --verify original.dll

依赖：pefile, capstone
"""
from __future__ import annotations

import argparse
import hashlib
import os
import sys

try:
    import capstone
    import pefile
except ImportError as e:
    sys.exit(f"缺少依赖：{e}\n  pip install pefile capstone")


ARCH = {
    "x64": (capstone.CS_ARCH_X86, capstone.CS_MODE_64),
    "x86": (capstone.CS_ARCH_X86, capstone.CS_MODE_32),
    "arm64": (capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM),
}


def pick_arch(pe) -> str:
    return {0x8664: "x64", 0x14c: "x86", 0xAA64: "arm64"}.get(pe.FILE_HEADER.Machine, "x64")


def coverage(code: bytes, arch: str = "x64", base: int = 0x1000) -> float:
    """可解码指令占字节比例。"""
    if not code:
        return 0.0
    md = capstone.Cs(*ARCH.get(arch, ARCH["x64"]))
    md.skipdata = False
    n = 0
    try:
        for ins in md.disasm(code, base):
            n += ins.size
    except capstone.CsError:
        pass
    return n / len(code)


def find_section(pe, name: str):
    want = name.encode().rstrip(b"\0")
    for s in pe.sections:
        if s.Name.rstrip(b"\0") == want:
            return s
    return None


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def recover(path: str, section: str = ".text", out: str | None = None,
            verify: str | None = None) -> int:
    if not os.path.isfile(path):
        print(f"文件不存在: {path}")
        return 1

    with open(path, "rb") as f:
        raw = f.read()

    try:
        pe = pefile.PE(data=raw, fast_load=True)
    except pefile.PEFormatError as e:
        print(f"不是有效 PE: {e}")
        return 1

    arch = pick_arch(pe)
    sec = find_section(pe, section)
    if sec is None:
        avail = ", ".join(s.Name.rstrip(b"\0").decode("latin1", "replace") for s in pe.sections)
        print(f"找不到节 {section!r}。可选: {avail}")
        return 1

    off = sec.PointerToRawData
    size = sec.SizeOfRawData
    enc = raw[off:off + size]
    if not enc:
        print(f"节 {section} 为空")
        return 1

    print("=" * 72)
    print(f"文件      {os.path.basename(path)}")
    print(f"节        {section}   {size:,} 字节   @ 偏移 {off:,}   架构 {arch}")
    print(f"SHA256    {sha256_bytes(raw)[:48]}...")
    print("=" * 72)

    base_cov = coverage(enc, arch)
    print(f"\n当前状态：覆盖率 {base_cov * 100:.2f}%")

    # 关键前置判断：原文件已可解码时不应"修复"，否则会把好文件改坏。
    if base_cov >= 0.20:
        print("  → 代码本身已可正常解码，不需要恢复。")
        print("    如果这个文件确实加载失败，原因不是单字节 XOR（可能是导入表损坏、")
        print("    依赖缺失、签名问题，或该节本来就不含代码）。")
        return 0

    # 试全部 255 个密钥
    results = []
    for k in range(1, 256):
        dec = bytes(b ^ k for b in enc)
        results.append((k, coverage(dec, arch)))
    results.sort(key=lambda x: -x[1])

    best_k, best_c = results[0]
    second_c = results[1][1] if len(results) > 1 else 0.0
    gap = best_c - second_c

    print(f"\nTop-5 候选（按可解码覆盖率）")
    print(f"  {'key':>6}  {'覆盖率':>9}")
    print("  " + "-" * 20)
    for k, c in results[:5]:
        mark = "  ← 最佳" if k == best_k else ""
        print(f"  0x{k:02X}   {c * 100:8.2f}%{mark}")

    print(f"\n最佳密钥 0x{best_k:02X} ({best_k})，覆盖率 {best_c * 100:.2f}%")
    print(f"与次优差距 {gap * 100:.2f} 个百分点"
          + ("（区分明确）" if gap > 0.15 else "（差距小，结论不可靠）"))

    if best_c < 0.05:
        print("\n⚠ 所有密钥都无法恢复可解码代码。")
        print("  说明不是单字节 XOR —— 可能是多字节 XOR、块加密、压缩，或该节根本没有代码。")
        return 2

    # 还原
    if out is None:
        stem, ext = os.path.splitext(path)
        out = f"{stem}_restored{ext}"

    data = bytearray(raw)
    for i in range(off, off + size):
        data[i] ^= best_k
    restored = bytes(data)
    with open(out, "wb") as f:
        f.write(restored)

    print(f"\n已写出  {out}  ({len(restored):,} 字节)")
    print(f"SHA256  {sha256_bytes(restored)[:48]}...")

    # 验证
    if verify and os.path.isfile(verify):
        with open(verify, "rb") as f:
            ref = f.read()
        same = sha256_bytes(restored) == sha256_bytes(ref)
        print(f"\n与参照文件比对：{'✅ 逐字节一致' if same else '❌ 不一致'}")
        if not same:
            print(f"  还原  {sha256_bytes(restored)}")
            print(f"  参照  {sha256_bytes(ref)}")
            return 3
    else:
        # 自检：还原后的覆盖率
        after = coverage(restored[off:off + size], arch)
        print(f"\n还原后覆盖率 {after * 100:.2f}%"
              + ("（代码已可正常解码）" if after > 0.20 else "（仍然偏低，请人工检查）"))

    return 0


def main() -> int:
    ap = argparse.ArgumentParser(
        prog="peunxor",
        description="恢复被单字节 XOR 加密的 PE 代码节（用反汇编覆盖率定位密钥）")
    ap.add_argument("path", help="加密的 PE 文件")
    ap.add_argument("-o", "--out", help="输出文件路径（默认 <原名>_restored.<扩展名>）")
    ap.add_argument("-s", "--section", default=".text", help="要处理的节名（默认 .text）")
    ap.add_argument("--verify", help="用原始文件验证还原结果是否逐字节一致")
    a = ap.parse_args()
    return recover(a.path, a.section, a.out, a.verify)


if __name__ == "__main__":
    sys.exit(main())
