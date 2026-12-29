# LCEDA-FabGate 零信任投板审校 Agent

> #嘉立创EDA AI生态热身赛

[![CI](https://github.com/ashllll/lceda-fabgate/actions/workflows/ci.yml/badge.svg)](https://github.com/ashllll/lceda-fabgate/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/ashllll/lceda-fabgate)](https://github.com/ashllll/lceda-fabgate/releases/tag/v0.5.0)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

面向嘉立创 EDA 专业版（EasyEDA Pro / `lceda-pro`）的**投板前零信任审校、子文档级独立副本自动修复、多厂商 LLM 混合深审与量产放行 Agent Workflow**。  
专攻硬件开发与 AI 辅助画板中 **“0 ERC / 0 DRC 依然打废板、贴坏板”** 的高发工程盲区，把从两块真实四层量产级板卡（折叠超 `21.8 万` 条真实 WAL 墓碑）踩坑沉淀出的确定性几何/网表引擎、反例库、14 家大模型统一适配器与官方 `lceda-pro --headless` 冷重开闭环，编译为跨模型、跨平台可复现的投板质量门禁体系。

---

## 核心定位与六道门禁（Zero-Trust Pre-Fab Gate）

现有开源硬件 Skill 多聚焦“辅助画图 / 自动连线”，默认信任模型记忆与“0 DRC = 可打样”。  
**LCEDA-FabGate** 定位为任意人工或 AI 画板流程下游的**零信任量产放行关口**，严格执行**三态裁决**（`RELEASE_ALLOWED` / `OFFLINE_CLEAN_UNVERIFIED` / `RELEASE_BLOCKED`）：

1. **Gate 1 — 权威源与流式手册门禁（`datasheet_gate`）**：以当前 `.eprj3` / EDA 工程回读为唯一权威源；流式校验本地手册 `%PDF-` 魔数（拦截 403 WAF 伪装 HTML 假 `.pdf`）与 `datasheets-manifest.json` SHA-256 漂移（`DOC-04`），采用词边界与芯片家族前缀匹配，严格拆分阻断级 `pre_fab` 冻结项与 `post_fab` 首板实测项。
2. **Gate 2 — 4.1.140 多 `DOCHEAD` WAL 折叠与原理图深度体检（`wal_parser` + `sch_gate`）**：同时支持 `.eprj3`、`.epro2` 归档与 `.epru`/`.esch2`/`.epcb2`（自动跳过备份目录并拦截多 PCB 混叠 `SCH-MULTI-PCB-01`）；隔离内嵌 `SYMBOL`/`FOOTPRINT`/`DEVICE` 库子文档，拦截 `SYMBOL ↔ FOOTPRINT` 引脚数失步（`SCH-PIN2PAD-01`，防删裸盘触发 `PIN2PAD` ERC）、单脚死端命名网（`SCH-NET-SINGLE-01`）、`$1N*..$4N*` 未命名网络、跨页同料号 `Value` 拆行（`SCH-LB-11`）、`SCH ↔ PCB` 位号失步，并审计斜线/合并离线拐点（`SCH-WR-03`/`SCH-GRID-WIRE-01`）、分域地符号错绑（`SCH-NF-04`）、`Undefined` 引脚类型 ERC 盲区（`SCH-ERC-MATRIX-01`）与原理图 PNG 截图新鲜度（`SCH-PNG-FRESH-01`）。
3. **Gate 3A & 3B — 电气/机械确定性机检 + 软硬件引脚/Strapping 对齐 + 14 厂商统一 LLM 深审（`elec_mech_gate` + `firmware_gate` + `llm_reviewer`）**：确定性执行排母+短公针+弹簧顶针 **Z 轴双向容差闭环**（`MECH-01`）、`<2.54 mm` 窄距背面顶针外径净距核验（`MECH-02`）、3D 线缆插头插拔走廊（`MECH-03`）、有轨 ESD（`USBLC6`）断电钳位（`ELEC-03`）、5V Buck 向 USB 倒灌（`ELEC-02`）、外置 5P USB 口裸引 `EN/CHIP_PU` 防 OTG 死复位（`ELEC-05`）、电池口单向 TVS 反接负压击穿（`ELEC-06`）、DC-DC 内部 `VCC` 旁路电容误回 `AGND`（`ELEC-07`）、`AGND` 星形汇地（`ELEC-08`）、功率肖特基高温反向漏电抬升 MOSFET 高阻栅压（`ELEC-09`）；内置 **`G3B-FIRMWARE`** 直接解析 ESPHome `.yaml` / C 头文件 / JSON 引脚表，拦截未布线悬空 GPIO（`FW-PIN-01`）、固件与硬件 `SDA/SCL` 接反（`FW-I2C-SWAP-01`）、I²C 地址撞车（`FW-I2C-ADDR-01`）、原生 USB 引脚抢占（`FW-USB-PIN-01`）与 `GPIO45` `VDD_SPI` 1.8V 冷启动 Strapping 死锁（`FW-STRAPPING-01`）；并支持 **14 家全球模型厂商**混合深审。
4. **Gate 4A — 双向 `.GTP` CAM 严格 DFM、HotRod 分段与嘉立创工艺防呆（`cam_dfm_gate`）**：原生解析 Gerber `.zip`/目录与 Excellon `G85`/角色分流，强制执行**双向 `.GTP` 钢网门禁**、**TI HotRod QFN 细长功率条 Gerber 级分段开窗核验**（`CAM-03-HOTROD`）、2/4 层非盘中孔拦截（`CAM-13-VIA-IN-PAD`）、4.1.140 `copperRegion` `NON_CONNECT` 十字孤槽与 `POUR.order` 吞铜（`CAM-04`）、过孔入阻焊（`CAM-05`）、底层反字（`CAM-06`）、僵尸焊盘与 M3 `NPTH` 退铜（`CAM-07`）、对称叠层与 `.GKO ≥ 1.00 mm` 隔热槽（`CAM-08`）、DC-DC `SW` 穿芯片腹部（`CAM-10-SW-BELLY`）、丝印字高/压阻焊（`CAM-11`）及嘉立创经济工艺防加价与 `0.50 mm` 密脚绿油阻焊桥预警（`CAM-14`）。
5. **Gate 4B — UTF-16LE / XLSX 纯贴片 `CPL_SMT_ONLY` 净化与 BOM 对账（`smt_filter`）**：零外部依赖解析嘉立创 EDA 原生 **UTF-16LE + TAB** `.csv` 与 `.xlsx`，结合原生 `SMD=No` 列、`200 °C` 矮排母黑名单与 PCB 真实孔径（`width > 0`）剔除插件与 DNP，强制校验 `len(CPL_SMT_ONLY) == BOM 实贴 SMD 数`（`SMT-03`）。
6. **Gate 5 — `DOCHEAD` 作用域副本修复 + 功能合同熔断守卫 + Fail-Closed 冷重开复核 + 2D/3D 预览（`safe_autofix` + `cli_runner`）**：绝不修改用户原工程；在独立 `<out>/copy/` 中按子文档作用域修复白名单缺陷（共享封装 DNP 自动克隆独立无钢网 `FOOTPRINT` UUID），内置**功能网表合同熔断器**（硬断言修复前后位号集合、元件坐标姿态、引脚→网络绑定 100% 零篡改），随后无头重导出 Gerber/CPL、逐页跑原生 `sch_Drc` + `rebuildAllCopperRegions` + `ratlineTotal==0` + `pcb_Drc.checkDetailed`，并在独立无头会话导出 2D 成品预览与 3D 多视角渲染图。

---

## 快速安装与环境自检（Windows / macOS / Linux）

### 环境要求
- Python `>= 3.10`（**核心引擎零必选第三方依赖**，仅用 Python 标准库即可运行全部解析、CAM、UTF-16LE/XLSX、自动修复与 14 厂商 LLM 评测）
- 嘉立创 EDA 专业版桌面端 `v4.1.70+`（推荐 `v4.1.140+`，跨平台自动探测 `lceda-pro` / `easyeda-pro`；无桌面端时自动进入离线审计模式并诚实标记 `OFFLINE_CLEAN_UNVERIFIED`）

### 安装步骤（Windows PowerShell 示例）

```powershell
git clone https://github.com/ashllll/lceda-fabgate.git
cd lceda-fabgate
pip install -e .

# 1. 跨平台自动探测嘉立创 EDA CLI 与桥接状态
python -m lceda_fabgate detect
python -m lceda_fabgate doctor

# 2. 运行全套自动化测试套件
pytest -v
```

---

## 随仓 3 个可运行测试案例（运行命令与预期结果）

仓库 `cases/` 目录已完整附带 3 组可一键复现的测试案例（详见 [cases/README.md](cases/README.md)）：

### Case 1：复杂对称四层扩展底板零信任全门禁放行（`XIAO 通用扩展底板 v14.1`）
- **规模**：`64` 器件 / `30` 唯一 BOM 料号 / 双页 A4 / `177` 过孔 / `790` 铜走线 / 折叠 `95,844` 条真实 `|||` 墓碑 / `42` 行纯贴片 `CPL_SMT_ONLY`。
- **运行命令**：
  ```powershell
  python -m lceda_fabgate audit cases/case1_xiao_baseboard_v14_1/project `
    --datasheets cases/case1_xiao_baseboard_v14_1/datasheets `
    --checklist cases/case1_xiao_baseboard_v14_1/fabgate-checklist.json `
    --stage3-config cases/case1_xiao_baseboard_v14_1/stage3-signoff.json `
    --gerber-dir cases/case1_xiao_baseboard_v14_1/manufacturing/gerber.zip `
    --cpl cases/case1_xiao_baseboard_v14_1/manufacturing/XIAO_UNIVERSAL_BASE_CPL_SMT_ONLY.csv `
    --deviations cases/case1_xiao_baseboard_v14_1/deviations.json `
    --format-validate --cold-reopen --markdown
  ```
- **预期结果**：`G1`–`G5` 六大硬门禁全部 `PASS`（`0` 项 P0 阻断），输出 **`RELEASE_ALLOWED`**（若加 `--no-probe` 跳过冷重开则自动降级为 **`OFFLINE_CLEAN_UNVERIFIED`**），并如实披露 `6` 项观察项与 `1` 项 `OBS-RT-33` 锁定开尔文采样几何例外。

| Case 1 — 2D 成品预览（`lceda-pro --headless` 导出） | Case 1 — 3D 渲染预览（10 顶针 + H5.7 矮排母 + USB-C 净空走廊） |
|---|---|
| ![Case 1 2D Top](docs/assets/previews/case1/pcb_2d_top.png) | ![Case 1 3D Iso](docs/assets/previews/case1/pcb_3d_iso.png) |

### Case 2：大功率 HotRod 四开关升降压四层板历史缺陷检出 → 副本自动修复 → 冷重开闭环（`XIAO PWM 风扇控制器`）
- **规模**：`133` 器件（`129` 实装 + `4` DNP）/ 四页 A4 / `360` 过孔 / `957` 铜走线 / `20` 块铺铜 / 折叠 `122,212` 条真实墓碑，含复现的 v4→v5 真实缺陷（4.1.140 `copperRegion` `NON_CONNECT` 孤槽、`POUR.order` 优先级冲突、底层反字、跨页同料号 `C307331` `Value` 拆行、混入 `23` 颗 THT 的 UTF-16LE 原始 CPL）。
- **运行命令**：
  ```powershell
  python -m lceda_fabgate autofix cases/case2_pwm_fan_v5_autofix/project `
    --out .work/case2_fixed `
    --datasheets cases/case2_pwm_fan_v5_autofix/datasheets `
    --checklist cases/case2_pwm_fan_v5_autofix/fabgate-checklist.json `
    --stage3-config cases/case2_pwm_fan_v5_autofix/stage3-signoff.json `
    --cpl cases/case2_pwm_fan_v5_autofix/manufacturing/PickAndPlace_XIAO_ESP32S3_PWM_Fan_Controller.csv `
    --firmware cases/case2_pwm_fan_v5_autofix/firmware.yaml `
    --allow-pcb-auto-nets --format-validate --cold-reopen --markdown
  ```
- **预期结果**：原工程目录 SHA-256 100% 不变；在 `.work/case2_fixed/copy/` 独立副本上自动修复铺铜规则/优先级/底层丝印/BOM `Value` 并生成 `106` 行 `CPL_SMT_ONLY.csv`，经无头重导 Gerber 与冷重开原生 ERC/DRC 二次复核后，P0 阻断从 **`27 → 0`**，达成 **`RELEASE_ALLOWED`**。

| Case 2 修复后 — 2D 成品预览（HotRod 功率融合 + SHT40 1.0mm 双槽） | Case 2 修复后 — 3D 渲染预览 |
|---|---|
| ![Case 2 2D Top](docs/assets/previews/case2/pcb_2d_top.png) | ![Case 2 3D Iso](docs/assets/previews/case2/pcb_3d_iso.png) |

### Case 3：异常条件变化与非白名单缺陷诚实阻断演示套件
- **特征**：采用真实可被 `lceda-pro 4.1.140` 打开并通过 `format validate --lenient` 零报错的 `.eprj3` 工程，同时包含白名单缺陷与必须人工介入的严重异常（403 WAF 伪装 HTML 假 `SGM62112.pdf`、`H=8.50 mm` 排母配 `10 mm` 顶针悬空开路 `MECH-01`、未决 `pre_fab` 项、`$2N101` 未命名网、`U2` 大散热盘未分段、叠层非对称及缺陷固件 `firmware_bad.yaml`）。
- **运行命令**：
  ```powershell
  python -m lceda_fabgate autofix cases/case3_defect_injection/project `
    --out .work/case3_demo `
    --datasheets cases/case3_defect_injection/datasheets `
    --checklist cases/case3_defect_injection/fabgate-checklist.json `
    --stage3-config cases/case3_defect_injection/stage3-signoff.json `
    --gerber-dir cases/case3_defect_injection/gerber `
    --cpl cases/case3_defect_injection/cpl_raw.csv `
    --firmware cases/case3_defect_injection/firmware_bad.yaml `
    --deviations cases/case3_defect_injection/deviations.json `
    --no-probe --markdown
  ```
- **预期结果**：副本自动执行 `9` 项白名单修复动作（消除 `15` 项可自动修复 P0：`27 → 12`）并产出 `5` 行 `CPL_SMT_ONLY.csv`（修复前后 `.esch2`/`.epcb2` 均通过 `lceda-pro format validate --lenient` 零报错），同时对假 PDF（`DOC-01`）、Z 轴悬空开路（`MECH-01`）、不可自动修复的过孔入阻焊（`CAM-05` 离线模式诚实结转保留）与固件抢占原生 USB / I²C 地址 `0x48` 撞车（`FW-USB-PIN-01` / `FW-I2C-ADDR-01` / `FW-PIN-01`）等非白名单风险**诚实维持 `RELEASE_BLOCKED`**，绝不伪造清零。

---

## 项目功能演示视频（1080p 实测操作 + 异常分支演示）

- **1080p 完整演示视频（含中文旁白与同步字幕）**：见 GitHub Release [`v0.5.0` — `LCEDA-FabGate-Demo-1080p.mp4`](https://github.com/ashllll/lceda-fabgate/releases/tag/v0.5.0)
- **分镜时间轴与投稿简介说明**：见 [docs/demo-video-guide.md](docs/demo-video-guide.md)

---

## 多模型厂商接入与同版本兼容评测（同版本已实测通过 5 家厂商 + 内置 14 厂商协议适配）

- **同版本实测通过存证（固定 Commit `453c00d` · `v0.5.0` + 同套 Case 1/2/3 与 `G3B-FIRMWARE`，同厂商仅计 1 次）**：已在 **DSH (`DeepSeek Harness`)** 与 **Google Antigravity** 宿主上实测通过 **Google (`Gemini Helium`)**、**DeepSeek (`DeepSeek-V4.1-Flash`)**、**Moonshot AI (`Kimi K3.2 Flash`)**、**Meituan (`LongCat-2.5`)**、**Tencent (`Hunyuan Hy4.1 Flash`)** 共 **5 家独立模型厂商**，完整命令、会话 ID 与原始输出 SHA-256 存证见 [docs/multi-model-benchmark.md](docs/multi-model-benchmark.md) 及 [evidence/models/](evidence/models/)。
- **Agent 宿主接入**：将本仓库作为 Skill 挂载至 **DSH / Google Antigravity / Claude Code / Codex / Trae / QoderWork / WorkBuddy / 嘉立创专用 Agent**，宿主按 [SKILL.md](SKILL.md) 自动按需加载 `references/` 并调用 `lceda-fabgate` CLI。
- **统一 API / 本地模型基准评测**：内置 4 协议零依赖适配器（`openai / anthropic / gemini / deepseek / moonshot / qwen / zhipu / minimax / doubao / xai / mistral / stepfun / yi / ollama`），锁定同一 Git Commit 与同一套 [cases/benchmark-suite.json](cases/benchmark-suite.json) 一键生成评测存证：
  ```powershell
  python -m lceda_fabgate benchmark --vendor deepseek --model deepseek-chat --suite cases/benchmark-suite.json
  python -m lceda_fabgate benchmark --vendor ollama --model qwen2.5:14b --suite cases/benchmark-suite.json
  ```

---

## 仓库目录与立项目标验收表

完整逐项核验表见 [docs/acceptance-matrix.md](docs/acceptance-matrix.md)，架构设计见 [docs/architecture.md](docs/architecture.md)，双板踩坑映射见 [docs/lessons-from-two-boards.md](docs/lessons-from-two-boards.md)。

| 路径 | 职责 |
|---|---|
| [SKILL.md](SKILL.md) | 标准化 Agent Skill 主入口（渐进式按需加载） |
| [references/](references/) | 电气（`pitfalls-electrical.md`）、CAM/DFM（`pitfalls-cam-dfm.md`）、机械与 SMT（`pitfalls-mechanical-smt.md`）反例库 |
| [src/lceda_fabgate/](src/lceda_fabgate/) | 零外部依赖核心引擎（16 个模块 + 13 个 CLI 子命令，含 `firmware_gate` 软硬件对齐引擎） |
| [cases/](cases/) | 3 组随仓可运行测试案例与多模型统一评测套件 `benchmark-suite.json` |
| [evidence/models/](evidence/models/) | 锁定版本 `453c00d`（`v0.5.0`）跨 5 家独立模型厂商（Google / DeepSeek / Moonshot / 美团 / 腾讯混元）实跑存证 |
| [docs/](docs/) | 架构设计、立项目标逐项验收表、双板经验映射、多模型评测矩阵与演示视频指南 |
| [tests/](tests/) | 自动化单元测试与三案例端到端回归测试套件 |

---

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。
