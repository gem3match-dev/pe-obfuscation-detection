# Detecting XOR obfuscation in PE code — and undoing it

**Download the GUI (Windows, no Python needed):**
[PE-Doctor-Pro-1.0.0-win64.zip](https://github.com/gem3match-dev/pe-obfuscation-detection/releases/download/v1.0.0/PE-Doctor-Pro-1.0.0-win64.zip) — unzip, double-click `PE-Doctor-Pro.exe`.

**Or from the command line:**
```
pip install peobf
peobf check suspicious.dll
```

---


Two tools and the measurements behind them, built on real Windows binaries rather than synthetic samples.

The short version: **Shannon entropy is exactly unchanged by XOR, so any detector that thresholds on entropy cannot see it.** Disassembly coverage can.

```
sample    C:\Windows\System32\version.dll   .text  12,288 bytes

case          entropy    disassembly coverage
original      5.4067     100.00%
xor 0x5A      5.4067       2.54%
xor 0xFF      5.4067       0.69%
xor 0x01      5.4067       0.13%
permuted      5.4067       0.41%
```

Entropy delta: **+0.0000** on every row. Coverage: 100% → 2.54%.

## The GUI

![PE Doctor Pro](https://raw.githubusercontent.com/gem3match-dev/pe-obfuscation-detection/main/docs/screenshot.png)

Select a file, see every section with its entropy and decodable-coverage side by side, and recover an XOR'd section in one click. The tool refuses to touch a section that already decodes — that guard exists because an earlier build searched keys on a clean file and wrote a corrupted copy.

## What is in here

| file | what it does |
|---|---|
| [`detect_obfuscation.py`](detect_obfuscation.py) | measures entropy and coverage side by side for a PE section |
| [`peunxor.py`](peunxor.py) | **recovers the XOR key and writes back an identical file** |
| [`COMPARISON.md`](COMPARISON.md) | three-tool test against existing PE packer detectors |
| [`PEUNXOR.md`](PEUNXOR.md) | full documentation for the recovery tool |

Install the detector from PyPI if you just want the measurement:

```
pip install peobf
peobf check suspicious.dll
```

## Recovery, verified end to end

`peunxor.py` tries all 255 single-byte keys, scores each by how much of the section decodes, and writes back the winner:

```
$ python peunxor.py version_xor5A.dll --verify version_orig.dll

  .text   12,288 字节   @ 偏移 4,096
  当前状态：覆盖率 2.54%

  key     coverage
  0x5A    100.00%   <- 最佳
  0x03      5.70%
  0x23      4.36%

  与次优差距 94.30 个百分点（区分明确）
  已写出  version_xor5A_restored.dll
  与参照文件比对：✅ 逐字节一致
```

The gap between the right key and the runner-up is 94 percentage points. Nothing to tune, nothing to eyeball.

It also **refuses to act on files that do not need repair** — if the section already decodes above 20%, it says so and writes nothing. An earlier version searched keys on a clean file, found a meaningless 5.70% "best" and produced a corrupted copy; that is the bug this guard prevents.

## Why entropy cannot do this

XOR is a bijection: each byte value maps to exactly one other byte value, one-to-one. Shannon entropy is computed from the multiset of byte frequencies, so

```
H(XOR(data, k)) == H(data)     for every key k
```

This is an identity, not a small delta — verified above to four decimals on a 12 KB real-world section, for three different keys.

Key search by entropy is therefore impossible in principle: all 255 candidates score identically. Coverage is the measurement that moves, because the instruction stream stops being instructions.

## Tested against existing detectors

Both `entropystrip` 1.3.0 and `packerscope` 0.4.0 report the obfuscated files as clean, with numbers identical to the unmodified file:

| file | entropystrip | packerscope | this repo |
|---|---|---|---|
| version_orig.dll | `OK`, score 50 | `is_packed=False`, 0.0204 | `looks_normal`, 100.00% |
| version_xor5A.dll | **`OK`, score 50** | **`is_packed=False`, 0.0204** | `undecodable_low_entropy`, **2.54%**, key **0x5A** |
| version_xorFF.dll | `OK`, score 50 | `is_packed=False`, 0.0204 | `undecodable_low_entropy`, **0.69%**, key **0xFF** |

Full per-detector logs and reproduction steps in [COMPARISON.md](COMPARISON.md). Reported upstream as documentation gaps, not implementation bugs — the arithmetic in both tools is correct, it just does not cover this case:

- entropystrip — https://github.com/dwexi/entropystrip/issues/1
- packerscope — https://github.com/salmanmallah/packerscope/issues/1

## What this does not do

- **Multi-byte XOR, block ciphers, virtualized code.** The 255-key search does not scale; `peunxor.py` exits 2 rather than guessing.
- **Import tables, relocations, signatures.** If a file fails to load for one of those reasons, coverage will look normal and this tool will correctly tell you it is not a single-byte XOR problem — it will not fix the real cause.
- **Maliciousness.** Protectors obfuscate legitimately. The measurement says "this code is not decodable as-is", nothing more.
- **Complete coverage detection.** A section holding data with code-like flags also scores near zero. The verdicts combine entropy and coverage for that reason.

## Reproducing

```
pip install pefile capstone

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

python detect_obfuscation.py version_xor5A.dll
python peunxor.py version_xor5A.dll --verify version_orig.dll
```

## License

MIT
