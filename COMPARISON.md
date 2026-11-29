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


## packerscope 0.4.0 — also reports all three as unpacked

Same three files, `packerscope batch .`:

```
file            is_packed   confidence              reasons
version_orig    False       0.02040816326530612     2 suspicious APIs: GetProcAddress, LoadLibraryW
version_xor5A   False       0.02040816326530612     2 suspicious APIs: GetProcAddress, LoadLibraryW
version_xorFF   False       0.02040816326530612     2 suspicious APIs: GetProcAddress, LoadLibraryW
```

Confidence identical to all 17 decimal places. Per-detector logs:

| detector | result on all three |
|---|---|
| `entropy_detector` | `is_packed=False  max_section=5.4067` |
| `section_detector` | `is_packed=False  packer_hint=none  section_count=7` |
| `iat_detector` | `is_packed=False  dll_count=22  suspicious_count=2` |
| `entrypoint_detector` | `is_packed=False  ep_section=.text  stub_detected=False` |
| `signature_detector` | `matches=0  packer_hint=none  total_sigs=38` |
| `heuristic_detector` | `is_packed=False  score=0.0204` |
| `pe_structure_detector` | two files `is_packed=True`, one `False` — structural anomalies, unrelated to the transform; final verdict `False` for all three |

`max_section_entropy` is 5.4067 in every report. `whole_entropy` differs (4.4326 / 4.7627 / 4.7107) but that includes the overlay, not the code.

packerscope lists `capstone` in its `[analysis]` extra, but the detection reports show no decodability measurement — the extra appears to matter for post-detection unpacking, not for detection itself.

## Three-tool summary

| file | entropystrip | packerscope | peobf |
|---|---|---|---|
| version_orig.dll | `OK`, score 50 | `is_packed=False`, 0.0204 | `looks_normal`, 100.00% |
| version_xor5A.dll | **`OK`, score 50** | **`is_packed=False`, 0.0204** | `undecodable_low_entropy`, **2.54%**, key **0x5A** |
| version_xorFF.dll | `OK`, score 50 | `is_packed=False`, 0.0204 | `undecodable_low_entropy`, **0.69%**, key **0xFF** |

Neither competitor distinguishes the transformed files from the original. Both measure `.text` entropy at 5.41/5.4067 — which is correct, and is exactly why the reading cannot change.

Reported upstream, with full reproduction:

- entropystrip — https://github.com/dwexi/entropystrip/issues/1
- packerscope — https://github.com/salmanmallah/packerscope/issues/1

Both are framed as documentation gaps, not implementation bugs, because the arithmetic is not wrong: entropy is invariant under XOR by construction.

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
