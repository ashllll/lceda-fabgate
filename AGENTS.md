# LCEDA-FabGate — 项目导航

## 1. 架构与目录边界
- `SKILL.md`：Agent Skill 主入口（渐进式按需路由，常驻精简）；专项反例与规则下沉至 `references/`。
- `src/lceda_fabgate/`：零必选外部依赖的确定性检验、软硬件引脚对齐、多厂商 LLM 审校与闭环修复引擎（`eda_detector` / `wal_parser` / `datasheet_gate` / `sch_gate` / `elec_mech_gate` / `firmware_gate` / `llm_reviewer` / `cam_dfm_gate` / `smt_filter` / `safe_autofix` / `cli_runner` / `pipeline` / `reporting` / `benchmark`）。
- `cases/`：3 组可运行验证工程与缺陷注入基线；禁止直接修改用户原始板卡主工程，所有写操作仅限独立临时副本。
- `docs/`：架构规划（`architecture.md`）、立项目标验收表（`acceptance-matrix.md`）、双板经验映射（`lessons-from-two-boards.md`）、多模型评测记录（`multi-model-benchmark.md`）与会话日志（`sessions/`）。

## 2. 验收命令（Windows PowerShell）
- 客户端与环境自检：`python -m lceda_fabgate detect`、`python -m lceda_fabgate doctor`
- 单元测试：`pytest -q`
- 官方格式/无头验收：`lceda-pro format validate --file <esch2|epcb2>`；冷重开 DRC 门禁统一经 `lceda-pro open --headless` 执行并在结束后 `session close --destroy`。

## 3. 工具与模型分工
- 驱动嘉立创 EDA CLI 时优先遵循全局 `easyeda-cli` Skill（运行时 `--help` + 渐进式 `doc --search` 权威查证，禁止猜参数）。
- 关键架构与多模型兼容性验证使用 `docs/multi-model-benchmark.md` 定义的同一版本 + 同套 3 案例基线，记录模型版本、命令与原始输出。
- 涉及 PCB 视觉复核与汇报时，同步输出 2D 成品预览与 3D 渲染预览图。

## 4. 硬性红线
- **原创与过程留痕**：严禁搬运社区已有画板 Skill 原包；所有核心模块保持原创并保留连续真实 Git Commit。
- **EDA 权威源与魔数门禁**：器件元数据以当前 `.eprj3`/EDA 回读为准；本地手册 PDF 必须校验 `%PDF-` 魔数与 SHA-256。
- **后台无头与副本安全**：严禁抢占前台窗口焦点；所有原地自动修复仅作用于独立工程副本，且必须经冷重开原生 ERC/DRC 二次复核方能标记 `PASS`。
- **禁止虚报清零**：硬门禁（官方 ERC/DRC/CAM）与启发式观察项分列报告，物理受阻残余项须写入 `deviations`。
