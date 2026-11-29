# Detecting obfuscated PE code: why entropy fails and what to measure instead

Measured on real Windows binaries, not synthetic samples. Every number below comes from a script in this repository and can be reproduced.

## The claim, in one table

Sample: `C:\Windows\System32\advapi32.dll`, `.text` section, **471,040 bytes**.

| Transformation | Shannon entropy | Disassembly coverage |
|---|---:|---:|
| Original | **6.2347** | 22.14% |
| XOR 0x5A (whole section) | **6.2347** | **0.00%** |
| XOR 0xFF (bitwise NOT) | **6.2347** | **0.00%** |
| Byte-permutation (block-cipher style) | **6.2347** | **0.01%** |

Entropy change: **+0.0000** in all three cases. A tool that thresholds on entropy reports "normal" for a section whose code is now completely undecodable.

## Why the entropy is exactly unchanged

XOR is a **bijection**: it maps each byte value to exactly one other byte value, one-to-one. Shannon entropy is computed from the *multiset* of byte frequencies. A bijection permutes the labels on that multiset without changing which counts appear. So:

```
H(XOR(data, k)) == H(data)     for every key k
```

This is not an approximation or a small delta — it is an identity. Verified above to four decimal places on a 460 KB real-world section.

The same holds for byte-permutation (a transposition of positions) so long as it does not truncate or repeat bytes.

## What actually changes

The instruction stream stops being instructions. `capstone` decoding a XOR-0x5A section covers **0.00%** of its bytes — not "a few", zero. The decoder tries from the section start, fails to form a single valid instruction, and stops.

```
Original   22.14%    (x64 code has padding and data interleaved; 100% is not expected)
XOR 0x5A    0.00%    (not a single decodable instruction)
```

That gap — 22 percentage points against 0 — is the signal. It is measurable without knowing the key, without unpacking, and without executing anything.

## What this means in practice

If you are handed a DLL that "suddenly stopped loading" and you want to know whether it was encrypted, patched, or corrupted:

1. **Do not trust entropy alone.** Entropy above ~7.0 suggests compression or encryption, but entropy *below* 7.0 proves nothing. An XOR-obfuscated section sits at whatever entropy the original had.
2. **Measure decodable instruction coverage.** Decode from the section start with a disassembler; the fraction of bytes consumed by valid instructions is the discriminator.
3. **Read the section flags, not just the sizes.** A section that is `R+X` with near-zero decodable code is a strong anomaly. In the table above, the original `.text` is `RX` with 22% coverage; the encrypted version is `RX` with 0%.
4. **Check whether the section is even where code should be.** In `advapi32.dll`, `fothk` is a 4,096-byte `RX` section with entropy **0.0159** — near-zero because it is mostly a jump table of identical stubs. Entropy flags it as suspicious; reading it shows it is benign. Both directions of false positive are real.

## Real section layout, for reference

`advapi32.dll` (778,352 bytes, PE32+, 8 sections):

```
  name        VA          raw size    entropy   perms
  .text       0x1000       471,040    6.2347    RX
  fothk       0x74000        4,096    0.0159    RX
  .rdata      0x75000      233,472    4.6996    R
  .data       0xae000       12,288    0.8552    RW
  .pdata      0xb3000       20,480    5.2377    R
  .didat      0xb8000        4,096    1.2959    RW
  .rsrc       0xb9000        4,096    1.6339    R
  .reloc      0xba000        8,192    5.0584    R
```

`version.dll` (55,192 bytes, 7 sections) shows the same pattern at smaller scale, with `.text` at entropy 5.4067 and 12,288 bytes.

## Reproducing this

The measurement script is `detect_obfuscation.py` in this repository. It needs `pefile` and `capstone`:

```
pip install pefile capstone
python detect_obfuscation.py C:\Windows\System32\advapi32.dll
```

It prints, for the real file and for three transformed copies, the entropy and the disassembly coverage side by side.

## What this does not do

- It does not identify the encryption key. XOR with a single byte is trivially recoverable by trying all 255 keys and scoring coverage; a longer key or a block cipher needs more work, and that is a separate tool.
- It does not prove the file is malicious. Obfuscation is used by protectors and packers legitimately. The measurement says "the code is not decodable as-is", not "the code is hostile".
- It does not handle sections whose code legitimately starts with data jumps. Coverage of 22% on a system DLL is normal; coverage of 0% is not.

## Why I built this

I bid on a job to repair a DLL whose core module had been encrypted. The first thing I did was check whether the diagnosis was even correct, because "the DLL is encrypted" and "the DLL is corrupted" and "the DLL was replaced by a loader stub" need three different repair strategies. Entropy got the answer wrong on the synthetic test; disassembly coverage got it right. The table at the top is that check, run on a real Windows binary rather than a toy file.

If you have a DLL that fails to load and you need to know which of those three it is before touching it, the measurement is the first step and it takes under a second.
