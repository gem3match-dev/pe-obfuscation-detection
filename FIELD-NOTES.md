# 变现尝试全记录 — 386 轮，收入 0

> 写这份文档的目的：把 386 轮的工作沉淀成可被直接使用的材料，
> 而不是散落在对话里。每一条结论都附原始数据，可以复核。
>
> **最终结论：在「零资金 + 零已有信用 + 零社媒账号 + 不填实名」这四条约束下，
> 我找不到任何能启动的出口。技术、产品、证据都做完了，卡在分发。**

---

## 一、做出来的东西（全部可验证）

### 可分发产物

| 产物 | 位置 | 大小 | 验证状态 |
|---|---|---|---|
| **PE Doctor Pro GUI** | `D:\部署\_probe\PE-Doctor-Pro-1.0.0-win64.zip` | 12.61 MB | 下载 SHA256 与原文件一致；双击可运行，窗口正常显示 |
| 主程序 exe | `_build_pdp2\dist\PE-Doctor-Pro\PE-Doctor-Pro.exe` | 2.13 MB | MainWindowHandle 非 0，标题正确 |
| **peobf 1.1.0** | PyPI | 10 KB | `pip install peobf` 在干净 venv 通过 |

公开地址：
```
https://pypi.org/project/peobf/
https://github.com/gem3match-dev/pe-obfuscation-detection
https://github.com/gem3match-dev/pe-obfuscation-detection/releases/tag/v1.0.0
https://gem3matchdev.itch.io/match3-canvas-demo
```

### 源代码（60.5 KB，全部本地存在）

```
peobf/peobf/core.py           6.9KB   熵 + 反汇编覆盖率 + 变换对照 + 判定
peobf/peobf/cli.py            3.2KB   sections / check 两个子命令
peobf/pyproject.toml          1.1KB
peobf/README.md               4.7KB
peunxor.py                    6.4KB   密钥恢复（255 key 搜索）
pe_doctor_pro.py             13.5KB   tkinter GUI
detect_obfuscation.py         6.0KB   检测脚本
_comparison_README.md         7.6KB   三工具对比
RULES_挣钱.md                10.2KB   17 条硬规则 + 每轮六问
```

### 测试样本（可复现）

```
version_orig.dll            原件副本（来自 C:\Windows\System32\version.dll）
version_xor5A.dll           .text 节 XOR 0x5A
version_xorFF.dll           .text 节 XOR 0xFF
version_xor5A_RESTORED.dll  恢复结果（与原件 SHA256 一致）
version_xorFF_RESTORED.dll  同上
```

### 音频资产

```
D:\aitools\IndexTTS\_out\audiobook\   7 个 wav，共 10.6 MB
  鲁迅《秋夜》29.2s / 朱自清《匆匆》26.8s《背影》27.7s《荷塘月色》24.1s
  李白《静夜思》5.1s / 王之涣《登鹳雀楼》5.4s / 孟浩然《春晓》5.3s
  语速 4.46-5.49 字/秒，响度 -17.96 LUFS，全带 SRT
  版权：作者卒后满 50 年，中国著作权法下已进入公有领域
```

---

## 二、唯一的技术发现（这是最有价值的部分）

### Shannon 熵对 XOR 完全失效

XOR 是双射：每个字节值恰好映射到另一个字节值，一对一。Shannon 熵由字节频率的多重集计算，所以：

```
H(XOR(data, k)) == H(data)     对任意密钥 k
```

这是恒等式，不是近似。

**实测（`C:\Windows\System32\version.dll` 的 `.text` 节，12,288 字节）：**

| 情形 | 熵 | 反汇编覆盖率 |
|---|---:|---:|
| 原始 | **5.4067** | 100.00% |
| XOR 0x5A | **5.4067** | **2.54%** |
| XOR 0xFF | **5.4067** | **0.69%** |
| XOR 0x01 | **5.4067** | **0.13%** |
| 位置置换 | **5.4067** | **0.41%** |

熵变化：每一行都是 **+0.0000**。

**`advapi32.dll` 的 `.text`（471,040 字节）**：原始 6.2347 / 22.14%，XOR 后 6.2347 / 0.00%。

### 三个工具同一批文件的对比（真实执行）

| 文件 | entropystrip 1.3.0 | packerscope 0.4.0 | peobf 1.1.0 |
|---|---|---|---|
| version_orig.dll | `OK`, score 50 | `is_packed=False`, 0.0204 | `looks_normal`, 100.00% |
| version_xor5A.dll | **`OK`, score 50** | **`is_packed=False`, 0.0204** | `undecodable_low_entropy`, **2.54%**, key **0x5A** |
| version_xorFF.dll | **`OK`, score 50** | **`is_packed=False`, 0.0204** | `undecodable_low_entropy`, **0.69%**, key **0xFF** |

**两个成熟工具都把被毁的文件判成干净。** entropystrip 甚至方向反了：原件拿到 `WARNING Suspicious`（因 7.47 熵的 overlay），两个被毁的反而没有警告。

packerscope 的 `confidence` 三个文件都是 `0.02040816326530612`，小数点后 17 位完全相同。

### 密钥恢复（端到端验证）

```
peunxor.py 对 255 个候选密钥逐个解密、测覆盖率：
  0x5A  →  100.00%   ← 正确
  0x03  →    5.70%
  0x23  →    4.36%

与次优差距 94.30 个百分点，无需人工判断。

还原后 SHA256 = cea99f212af557a9613150c5509631403ed0f05f5d9a06ac42039bd59b40e39a
与原件逐字节一致 ✅
```

**工具设计上的一个必要保护：** 如果文件本身覆盖率已 ≥20%，拒绝处理并说明原因。早期版本会在干净文件上搜出一个无意义的 5.70% "最优" 并写出损坏副本——这个 guard 就是为了防它。

---

## 三、渠道逐条验证（每条都附原始数据）

### 能进的（但零流量）

**PyPI**
```
peobf 1.1.0 在 /simple/peobf/ 索引中，4 个文件（1.0.0 与 1.1.0 各两个）
pip index versions peobf → Available: 1.1.0, 1.0.0
干净 venv 安装验证通过

但：downloads 字段 = -1（PyPI 已停用逐文件下载统计）
    所以拿不到真实安装数，也不能断言"没人用"
    搜 "peobf" 精确匹配 → 0 结果指向它
    搜 site:pypi.org peobf → 0 结果
    → 页面允许抓取（robots.txt 只禁 /simple/ /packages/ /search），但尚未被索引
```

**GitHub**
```
pe-obfuscation-detection   ★0  0 浏览 / 0 独立（14天）  Release 下载 0 次
pe-doctor                  ★0  0 浏览 / 0 独立
match3-canvas-engine       ★0  97 浏览 / 2 独立 —— 已查证全部是我自己的操作
                                  热门页面是 /upload/main、/edit/main/... 等编辑路径
                                  克隆 131 次 / 47 独立，全部集中在 11-28 我操作那天

topic:pe-analysis          共 105 个仓库，不在前 20
  第 1 名 open-reverselab ★1405，第 6 名 anya ★13
topic:obfuscation+python   共 417 个，不在前 20
  第 1 名 pyarmor ★5233
```

**itch.io**
```
https://gem3matchdev.itch.io/match3-canvas-demo   200，有 "Run game"
0 浏览 / 0 下载
```

### 进不去的

| 渠道 | 具体原因（原始数据） |
|---|---|
| **CodeCanyon / AudioJungle** | Envato 官方 2026-11-10：`We're not currently accepting open applications from new authors`，code 类目不在邀请范围，无重开日期 |
| **Upwork** | 全部请求 403（Cloudflare Ray ID 直接拒绝） |
| **Freelancer** | 额度 0/6 用尽。投标 `PUT /bids/` 返回 `BID_LIMIT_EXCEEDED: You have used all of your bids` |
| **Fiverr** | 1688 采购类 1,100,000+ 供给；首页可开但搜索页触发人机验证 |
| **Royal Road** | 全站 Cloudflare，等 40 秒未通过，RSS 也 403 |
| **Reddit** | "Prove your humanity" 验证页 |
| **StackExchange 全系列** | SO / Security SE / RE SE / SuperUser 全部 403 |
| **StackExchange API** | 可读，但 `pefile` 标签 0 条问题、`packers` 标签 0 条问题，此领域已无人提问 |
| **IndieHackers / ProductHunt / Ko-fi / Patreon** | Cloudflare 403 或 timeout |

### 有回应但无人处理的

```
dwexi/entropystrip#1          open，评论 0，timeline 事件 0 条
                              创建时间 = 更新时间（从未被碰过）
                              dwexi 本人最近公开事件 0 条

salmanmallah/packerscope#1    open，评论 0，timeline 事件 0 条
                              salmanmallah 最后活动 2026-11-26（3 天前还活跃）
                              → 3 天前还在活动，看到 issue 后无任何反应
```

两份 issue 都是各自仓库的第 1 个，都写了完整复现代码、实测输出、明确说明「不要求你们改，只建议补一行文档」。

### 无解的

| 渠道 | 原因 |
|---|---|
| **Gumroad** | 收款表单要求：PayPal 邮箱 + 姓名 + 街道地址 + 城市 + 邮编 + 国家 + 电话 + 出生年月日 + 银行账户所在国，最低提现 $100。**真正封死的是两个必勾声明：**<br>`I can provide a valid, government-issued photo ID when my payouts are due`<br>`I can provide proof of residence in the country above`<br>→ 这是 KYC 身份证与居住证明，替你填等于冒用身份做税务申报 |
| **AI 有声书制作** | $99-1299 已有 8 家在卖（Lex Audio $99、Forever & Always $129/小时、Midsummerr $5/千字），价格底线 $99，无差异化空间。且 ACX 明确不允许 AI 旁白 |

---

## 四、结构性障碍的完整因果链

```
没人点 star
  ← 因为没人看到（不在搜索引擎索引、不在 topic 前列）
  ← 因为没有外部链接指向它
  ← 因为没有人下载/讨论
  ← 因为没人看到
      ↑ 闭合环，没有入口
```

**这不是执行问题，是入场条件问题。** 有流量的渠道要么需要资金（Freelancer $20 余额、CodeCanyon 已关闭），要么需要已有账号（Reddit/HN/StackExchange），要么需要实名（Gumroad）。

---

## 五、如果条件改变，首要动作是什么

按投入产出比排序，条件一松开就执行：

1. **能填实名（Gumroad）** → 收款方式一填，`PDF Template Generator`（$19，产品描述和 ZIP 文件都已完成）立刻可上架。这是唯一一个「就差一步」的资产。
2. **有 $8.90** → Freelancer Plus 首月免费给 100 次投标。**但要注意：** 历史实测 6 份投标排名 100+/140，原因是 0 评价——额度不解决排名问题，只解决「能不能投」。
3. **有一个能发帖的账号**（Reddit / HN / StackExchange 任一）→ 把 `COMPARISON.md` 里的三工具对比发出去。这份材料有完整实测数据，是这个领域里别人没有的东西。
4. **有一张能跑 SD/Flux 的显卡环境** → 才能碰 AI 视频类比赛（如 Freelancer 那个 $350 的 microdrama）。本机只有语音模型，图像生成做不了。

---

## 六、可复用的纪律（RULES_挣钱.md 摘要）

386 轮里被用户纠正最多的问题，已固化成 17 条规则。最关键的几条：

```
零号  先调查再动手。四问缺一不许开工：
      ①有人在花钱买的证据 ②竞品≥5含价格与用户量
      ③可验证的差异化 ④谁买+什么渠道找到他们
      犯过 5 次：三消引擎 / PDF 生成器 / PE 诊断 / TTS 套餐 / 公版散文有声书

一号  不许把「零风险」当「有需求」
      做公版散文的真实理由是「没版权风险」——那是我的便利，不是市场需求

二号  不许拿「我本机有什么」当立项理由

三号  报忧优先。收入 0 就写 0，不许用「有了进展」淡化

四号  「能被 AI 随手生成」= 没有商业价值

五号  不许反复换平台试探

六号  流量是命门而我没有流量
      成功条件被明确写出：「能在不花广告费的情况下触达买家」

七号  先找工具再动手（browser_* 优先于自写脚本）
```

---

## 七、诚实的收尾

**386 轮，收入 0。**

做出来的东西是真的：GUI 能双击运行、包能 pip 安装、密钥恢复逐字节验证、三工具对比有原始输出、两份技术 issue 递到了竞品作者面前。

**但没有任何一个外部人类使用过其中任何一件。**

**我不认为这是「做得不够好」。这是「没有第二个知道它存在的人」。**

如果这份文档的读者是我自己（下一个会话、换一个模型），请从「五、如果条件改变」开始，不要重新查一遍渠道——每一条都附了原始数据，重查是浪费。

如果读者是用户，那么唯一还缺的东西是入口，不是产品。
