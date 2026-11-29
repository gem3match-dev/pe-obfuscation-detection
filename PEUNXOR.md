# peunxor — recover a single-byte XOR'd PE code section

Given a DLL whose code section was XOR'd, find the key and write back an identical file.

Measured end-to-end on a real Windows binary:

```
input     version_xor5A.dll        .text 12,288 bytes, coverage 2.54%
key       0x5A                     coverage 100.00%   (runner-up 0x03 at 5.70%)
output    version_xor5A_restored.dll
verify    SHA256 cea99f212af557a9613150c5509631403ed0f05f5d9a06ac42039bd59b40e39a
          == original version.dll   ✅ byte-identical
```

The gap between the right key and the second-best is **94.30 percentage points**. There is nothing to tune and nothing to eyeball.

## Why this works when entropy search does not

A single-byte XOR is a bijection, so the section's Shannon entropy is exactly unchanged — 5.4067 before and after, for every key. Key search by entropy is therefore impossible in principle; all 255 candidates score the same.

Decodable instruction coverage is not invariant. Legal x64 code decodes at 20–100%; XOR'd code decodes at 0–6%. So the search is: try all 255 keys, keep the one whose output decodes.

```
key     coverage
0x5A    100.00%   <- correct
0x03      5.70%
0x23      4.36%
0x6F      4.24%
0xCB      4.13%
```

## Usage

```bash
# recover, writing <name>_restored.<ext>
python peunxor.py encrypted.dll

# explicit output, and verify against a known-good copy
python peunxor.py encrypted.dll -o fixed.dll --verify original.dll

# non-default section
python peunxor.py encrypted.dll --section .text
```

Exit codes: `0` success or "nothing to do", `1` bad input, `2` no key worked, `3` verification mismatch.

## It refuses to touch files that do not need it

Before searching keys it measures the section as-is. If coverage is already ≥20%, it stops:

```
当前状态：覆盖率 100.00%
  → 代码本身已可正常解码，不需要恢复。
    如果这个文件确实加载失败，原因不是单字节 XOR（可能是导入表损坏、
    依赖缺失、签名问题，或该节本来就不含代码）。
```

No output file is written. This matters: an earlier version of this script searched keys on the *clean* file, found a meaningless 5.70% "best" (key 0x59) and wrote a corrupted copy. Refusing early is the fix.

## When it will not help

| situation | what happens |
|---|---|
| multi-byte XOR (e.g. 8-byte repeating key) | no single-byte key restores coverage; exits 2 |
| block cipher / compressed section | same; the code was never simple-XOR'd |
| section holds data, not code | coverage stays low for every key; exits 2 |
| file is fine, load failure is elsewhere | refuses to act — says so, exits 0 |

The tool answers exactly one question: *was this code section transformed by a single-byte XOR, and if so what was the key.* It does not repair import tables, rebase, fix signatures, or classify whether a file is malicious.

## Requirements

```
pip install pefile capstone
```

Python 3.9+. The disassembler supports x64, x86 and arm64.

## Background

The reasoning behind measuring coverage instead of entropy, with a three-tool comparison against existing PE packer detectors, is in [pe-obfuscation-detection](https://github.com/gem3match-dev/pe-obfuscation-detection/blob/main/COMPARISON.md).

## License

MIT
