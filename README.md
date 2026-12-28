# LCEDA-FabGate 零信任投板审校 Agent

> #嘉立创EDA AI生态热身赛

面向嘉立创 EDA 专业版（EasyEDA Pro / `lceda-pro`）的**投板前零信任审校、独立副本原地修复与量产放行 Agent Workflow**。  
专攻硬件开发与 AI 辅助画板中 **“0 ERC / 0 DRC 依然打废板、贴坏板”** 的高发工程盲区，把从两块真实四层量产级板卡踩坑沉淀出的确定性规则、反例库与官方 CLI 冷重开闭环，编译为跨模型、跨平台可复现的质量门禁体系。

---

## 核心定位与差异化

现有开源硬件 Skill 多聚焦“辅助画图 / 自动连线”，默认信任模型记忆与“0 DRC = 可打样”。  
**LCEDA-FabGate** 定位为任意画板流程下游的**零信任量产放行关口（Pre-Fab Gate）**：

1. **权威源与手册门禁（Gate 1）**：强制以当前 `.eprj3` / EDA 工程内器件元数据为权威源，结合 `%PDF-` 魔数与 SHA-256 校验原厂数据手册（拦截官网 WAF 假 PDF），区分投板前冻结项（`pre_fab`）与首板实测项（`post_fab`）。
2. **WAL 墓碑折叠解析与原理图体检（Gate 2）**：原生解析 `.eprj3` / `.epro2` / `.esch2` / `.epcb2` 追加式事务日志并折叠 `HEADER||null|` 墓碑，拦截 `$2N*` 未命名网络、跨页同料号隐藏 `Value` 拆行、7 类图元叠字与官方 `format validate` 结构缺陷。
3. **电气与机械反例深审（Gate 3）**：覆盖跨电源域开漏脚倒灌、降压输出向 PC USB-C 倒灌、外置口 ESD 未插电钳死板载 USB、核心板背面测试点与 SoC 裸片映射错位、排母+短公针+弹簧顶针 Z 轴机械叠高闭环、USB-C 插拔净空走廊。
4. **CAM 级严格 DFM 扫描与 4.1.140 引擎排雷（Gate 4）**：解析 RS-274X Gerber 与 Excellon 钻孔，拦截通孔/顶针误开钢网、HotRod QFN 细长功率条及大 EP 焊盘未分段开窗、非塞孔过孔落入阻焊窗、底层丝印反字、物理叠层非对称、`trackConnectMode` 功率十字孤槽、零尺寸僵尸安装孔与隔热铣槽净距不足。
5. **独立副本原地修复 + 官方 CLI 冷重开复核（Gate 5）**：对高确定性缺陷（关闭顶针/DNP `-3937.008 mil` 钢网、同料号 `Value` 归一、丝印修正、自动剔除低耐温 THT 与 DNP 产出 `CPL_SMT_ONLY`）在独立副本原地修复，再经 `lceda-pro --headless` 冷重开执行原生严格 ERC/DRC 与修复前后量化对照报告。
6. **跨模型同套样例盲审（Gate 6）**：使用同一代码版本与同一组 3 个测试案例在多家主流大模型上执行交叉核验并输出可复现评测档案。

---

## 快速开始（完整端到端骨架）

### 环境要求
- Python `>= 3.10`（核心引擎零必选第三方依赖；可选 `shapely` 启用扩展几何能力）
- 嘉立创 EDA 专业版桌面端 `v4.1.70+`（推荐 `v4.1.140+`，支持 `lceda-pro` / `easyeda-pro` 跨平台自动探测；离线模式亦可直接跑通 WAL / 手册 / 原理图 / CAM / SMT / 副本修复全链路）

### 安装与一键自检（Windows PowerShell）

```powershell
# 1. 进入仓库目录并可编辑安装
cd H:\DSH-Projects\lceda-fabgate
pip install -e .

# 2. 跨平台自动探测本机嘉立创 EDA CLI（兼容 lceda-pro / easyeda-pro）与运行桥接
python -m lceda_fabgate detect
python -m lceda_fabgate doctor

# 3. 零外部依赖一键跑通随仓 Case 3 全门禁只读审计（Markdown 多口径报告）
python -m lceda_fabgate audit cases/case3_defect_injection/project `
  --datasheets cases/case3_defect_injection/datasheets `
  --checklist cases/case3_defect_injection/fabgate-checklist.json `
  --gerber-dir cases/case3_defect_injection/gerber `
  --cpl cases/case3_defect_injection/cpl_raw.csv `
  --deviations cases/case3_defect_injection/deviations.json `
  --markdown --no-probe

# 4. 独立副本原地白名单修复 + 前后量化对照（原工程字节级不动）
python -m lceda_fabgate autofix cases/case3_defect_injection/project `
  --out .work/case3_demo `
  --cpl cases/case3_defect_injection/cpl_raw.csv `
  --no-probe

# 5. 运行全套自动化单元测试
pytest -v
```

---

## 仓库结构

| 路径 | 职责 |
|---|---|
| [SKILL.md](SKILL.md) | 标准化 Agent Skill 主入口（支持 Antigravity / Claude Code / Codex / Trae 等宿主） |
| [docs/architecture.md](docs/architecture.md) | 整体系统架构、7 层门禁数据流、三通道 EDA 接入与迭代路线图 |
| [docs/acceptance-matrix.md](docs/acceptance-matrix.md) | 对照立项目标的逐项验收表（供 AI 评审与人工复核逐条核验） |
| [docs/lessons-from-two-boards.md](docs/lessons-from-two-boards.md) | 两块真实 4 层量产板实测踩坑与规则映射总表 |
| [docs/multi-model-benchmark.md](docs/multi-model-benchmark.md) | 同一版本 + 同套 3 案例的多模型厂商兼容评测矩阵 |
| [references/](references/) | 按需加载的电气、CAM/DFM、机械与 SMT 反例规范库 |
| [src/lceda_fabgate/](src/lceda_fabgate/) | 确定性解析、体检、原地修复与 CLI 编排核心代码 |
| [cases/](cases/) | 3 组可运行测试案例说明、命令与预期输出 |
| [tests/](tests/) | 自动化回归测试套件 |

---

## 3 个可运行测试案例规划

详见 [cases/README.md](cases/README.md)：
1. **Case 1（复杂四层基线放行）**：`XIAO ESP32-S3 通用扩展底板 v14.1`（64 器件 / 30 唯一料号 / 双页 A4 / 对称四层 `JLC04161H-7628` / 24 份 `%PDF-` 手册），验证零信任全门禁通过与 42 行纯贴片 `CPL_SMT_ONLY` 产出。
2. **Case 2（大功率升降压四层板 + 历史缺陷对照闭环）**：`XIAO ESP32-S3 5V/9V/12V 宽压 PWM 风扇控制器`（133 器件 / 4 DNP / 四页 A4 / `TPS552892` HotRod + `TPS54202` + 10 顶针 + `SHT40` 隔热槽），对比修复前历史缺陷快照与修复后量产定版，验证检出 → 副本原地修复 → 冷重开 DRC/DFM 二次复核与量化对照。
3. **Case 3（轻量泛化与异常处理演示板）**：最小可公开双层 `.eprj3` 缺陷注入工程（随仓附带，评委零外部依赖一键跑通），覆盖假 PDF 拦截、BOM 拆行、顶针误开钢网、底层反字丝印及异常降级恢复。

---

## 目标验收表（实时追踪）

完整核验细则见 [docs/acceptance-matrix.md](docs/acceptance-matrix.md)：

| 编号 | 立项目标 | 当前状态 | 验证方式 |
|---|---|---|---|
| `G1` | 跨平台 `lceda-pro` / `easyeda-pro` 探测、桥接与无头冷重开闭环 | ✅ 探测/桥接/`EdaCliRunner` 封装已落地 | `python -m lceda_fabgate detect/doctor` + `pytest` |
| `G2` | `.eprj3`/`.epro2` WAL 墓碑折叠解析与 `format validate` 联动 | ✅ `wal_parser` 已落地并通过单测 | `python -m lceda_fabgate inspect` + `tests/test_wal_and_docs.py` |
| `G3` | 权威源 + `%PDF-` 魔数手册门禁 + `pre_fab/post_fab` 冻结 | ✅ `datasheet_gate` 已落地并通过假 PDF 注入测试 | `python -m lceda_fabgate check-docs` |
| `G4` | CAM 严格 DFM（顶针/EP/HotRod/过孔阻焊/丝印/叠层）+ `CPL_SMT_ONLY` | ✅ `cam_dfm_gate` & `smt_filter` 已落地并通过测试 | `python -m lceda_fabgate check-cam` / `filter-cpl` |
| `G5` | 独立副本原地自动修复 + 冷重开二次复核 + 量化对照报告 | ✅ `safe_autofix` + `pipeline` + `reporting` 已落地 | `python -m lceda_fabgate autofix` + `tests/test_autofix_and_pipeline.py` |
| `G6` | 3 组可运行测试案例 + 6+ 模型厂商同套样例实测矩阵 + 演示视频 | 🚧 Case 3 已随仓跑通；Case 1/2 实板与多模型评测待推进 | [cases/README.md](cases/README.md) & [docs/multi-model-benchmark.md](docs/multi-model-benchmark.md) |

---

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。
