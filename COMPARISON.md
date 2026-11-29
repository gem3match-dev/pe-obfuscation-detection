# Blind spot: entropy-based PE detectors miss XOR obfuscation

A side-by-side test of three tools on the same files, run 2026-11-30.

## The test files

Built from a real Windows binary, not synthetic:

```
source      C:\Windows\System32\version.dll     55,192 bytes
version_orig.dll    unchanged copy
version_xor5A.dll   .text section (offset 0x1000, 12,288 bytes) XOR'd with 0x5A
version_xorFF.dll   .text section XOR'd with 0xFF
```

All three remain valid PE files — headers, imports, section table untouched. Only the code bytes were transformed. `.text` entropy in all three: **5.4067**.

## entropystrip 1.3.0 — reports all three as OK

```
$ entropystrip version_orig.dll
│  .text  │ 0x29d0 │ 0x3000 │ 5.41 │ R+X │ ... │  OK  │

$ entropystrip version_xor5A.dll
│  .text  │ 0x29d0 │ 0x3000 │ 5.41 │ R+X │ ... │  OK  │
```

Identical output. The section whose code is entirely destroyed is marked **OK**.

With `--deep`, the full report is also identical:

```
version_orig.dll    Score 50/100   Verdict: [WARNING] Suspicious (Anomalies Present)
version_xor5A.dll   Score 50/100   (no WARNING)
```

Note the direction: the *pristine* binary got the warning, the *obfuscated* one did not. The only field that differs between the two reports is the SSDEEP fuzzy hash and SHA256 — nothing about the code.

| file | `.text` entropy | `.text` status | Triage score | Verdict |
|---|---:|---|---:|---|
| version_orig.dll | 5.41 | OK | 50/100 | WARNING Suspicious |
| version_xor5A.dll | 5.41 | **OK** | 50/100 | *(none)* |

## peobf 1.0.0 — separates them, and recovers the key

```
$ peobf check version_orig.dll
  original   5.4067   100.00%
  xor 0x5A   5.4067     2.54%   +0.0000
  xor 0xFF   5.4067     0.69%   +0.0000
  xor 0x01   5.4067     0.13%   +0.0000
  permuted   5.4067     0.41%   +0.0000
判定: looks_normal

$ peobf check version_xor5A.dll
  original   5.4067     2.54%
  xor 0x5A   5.4067   100.00%   +0.0000     ← key recovered
  xor 0xFF   5.4067     2.51%   +0.0000
  xor 0x01   5.4067     2.47%   +0.0000
  permuted   5.4067     0.61%   +0.0000
判定: undecodable_low_entropy

$ peobf check version_xorFF.dll
  original   5.4067     0.69%
  xor 0x5A   5.4067     2.51%   +0.0000
  xor 0xFF   5.4067   100.00%   +0.0000     ← key recovered
  xor 0x01   5.4067     0.69%   +0.0000
  permuted   5.4067     0.50%   +0.0000
判定: undecodable_low_entropy
```

Two things happen that entropy alone cannot do:

1. **The obfuscated file is separated from the clean one.** 2.54% coverage versus 100.00%, while entropy stays at 5.4067.
2. **The XOR key falls out of the comparison.** The transform row whose coverage jumps back to 100.00% *is* the key. `xor 0x5A` restoring 100% means the file was XOR'd with 0x5A. No brute force, no separate tool — it is a by-product of measuring coverage on each candidate.

| file | `.text` coverage | peobf verdict | key found |
|---|---:|---|---|
| version_orig.dll | 100.00% | looks_normal | — |
| version_xor5A.dll | **2.54%** | undecodable_low_entropy | **0x5A** |
| version_xorFF.dll | **0.69%** | undecodable_low_entropy | **0xFF** |

## Why this happens

XOR is a bijection. It maps each byte value to exactly one other byte value, one-to-one. Shannon entropy is computed from the multiset of byte frequencies, so the entropy is exactly unchanged:

```
H(XOR(data, k)) == H(data)     for every key k
```

Any detector that decides "packed or not" from entropy thresholds is structurally unable to see this. That is not a bug in entropystrip — it is the arithmetic of what entropy measures. Coverage is the measurement that changes, because the instruction stream stops being instructions.

## Scope of the claim

This is one class of obfuscation (single-byte XOR), tested on one real binary. It does not establish that:

- entropystrip is a bad tool. It detects what it measures — sliding-window entropy anomalies, high-entropy payloads, overlay data. It caught the 7.47-entropy overlay in both files, which is real.
- peobf is complete. It does not handle multi-byte XOR, block ciphers, or virtualized code. Single-byte XOR is the cheap case; the comparison-row trick does not scale to a 16-byte key.
- coverage is a perfect discriminator. A section legitimately holding data with code-like flags also scores near 0%.

The narrow, defensible claim: **for single-byte XOR on a PE code section, entropy is blind and disassembly coverage is not.** That is enough to justify measuring both.

## Reproducing

```
pip install pefile capstone peobf entropystrip

python -c "
import shutil, pefile
src = r'C:\Windows\System32\version.dll'
shutil.copy2(src, 'version_orig.dll')
data = bytearray(open(src,'rb').read())
pe = pefile.PE(data=bytes(data), fast_load=True)
s = [x for x in pe.sections if x.Name.rstrip(b'\0') == b'.text'][0]
for i in range(s.PointerToRawData, s.PointerToRawData + s.SizeOfRawData):
    data[i] ^= 0x5A
open('version_xor5A.dll','wb').write(bytes(data))
"

entropystrip version_orig.dll
entropystrip version_xor5A.dll
peobf check version_orig.dll
peobf check version_xor5A.dll
```
