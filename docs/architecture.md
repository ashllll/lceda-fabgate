# LCEDA-FabGate 整体架构设计

> 面向 **#嘉立创EDA AI生态热身赛（AI Agent 赛道）**，基于两块真实四层量产级硬件工程的实战踩坑经验设计，目标是在 **0 ERC / 0 DRC 之后** 构建一道可复现、可闭环修复、可跨模型验证的**零信任投板前放行关口**。

---

## 1. 总体分层架构

```mermaid
flowchart TD
    U["用户 / AI Agent 宿主<br/>(Antigravity / Codex / Claude Code / DSH / Trae)"] --> SK["SKILL.md 渐进式工作流与按需反例路由"]
    SK --> ORCH["Stage 0–5 零信任放行编排器"]

    subgraph CORE["确定性引擎与多厂商适配器层 (src/lceda_fabgate, 16 模块零必选外部依赖)"]
        M1["eda_detector + cli_runner<br/>跨平台 lceda-pro 探测与无头冷重开闭环"]
        M2["wal_parser<br/>多 DOCHEAD WAL 折叠 (.eprj3/.epro2/.esch2/.epcb2)"]
        M3["datasheet_gate<br/>权威源回读 + %PDF- 魔数 + SHA-256 + pre_fab/post_fab"]
        M4["sch_gate<br/>$xN* / BOM 拆行 / PIN2PAD / 文本标签碰撞 / PNG 新鲜度"]
        M5["elec_mech_gate + firmware_gate<br/>Z 轴闭环 / ELEC-01..03·05..09 电气反例（ELEC-04 由 Stage 3 手册复核）/ GPIO·I2C·Strapping 对齐"]
        M6["cam_dfm_gate + smt_filter<br/>RS-274X·Excellon·HotRod·NPTH + UTF-16/XLSX CPL 净化"]
        M7["safe_autofix + llm_reviewer + benchmark<br/>DOCHEAD 副本修复 + 功能合同熔断 + 14 厂商统一评测"]
    end

    subgraph EDA["双轨 EDA 接入层"]
        E1["官方 lceda-pro CLI (主干)<br/>--headless 重铺铜 / 严格 ERC & DRC / format validate / 2D&3D 预览"]
        E2["离线 .eprj3 / .epro2 工程副本<br/>只读审计 + 副本修复 + SHA-256 留痕（诚实标 OFFLINE_CLEAN_UNVERIFIED）"]
    end

    subgraph REVIEW["多模型盲审与量化交付层"]
        R1["异构模型盲审协议<br/>(同一版本 + 同套 3 案例，实测通过 5 家独立厂商)"]
        R2["多口径验收报告 (reporting)<br/>(JSON + Markdown + 修复前后量化对照)"]
    end

    ORCH --> CORE
    CORE --> EDA
    EDA --> REVIEW
```

---

## 2. 核心设计原则（源自双板实战教训）

1. **确定性优先，LLM 专注判断与解释**：几何解析、WAL 折叠、钢网面积比、过孔阻焊干涉、BOM 拆行、纯贴片 CPL 过滤全部由纯 Python 确定性引擎执行，不让模型“目测猜数”；大模型负责结合 `references/` 反例库进行跨电源域电气推理、异常根因解释、修复方案抉择及视觉图审。
2. **绝不直接修改原始主工程**：所有写操作（原地修复、重铺铜、冷重开 DRC）一律先克隆到 `.work/<run_id>/copy/` 独立副本，记录修改前后 SHA-256 与 diff 摘要。
3. **官方原生结果与自研指标严格分口径**：
   - **硬门禁（阻断放行）**：官方冷重开 `sch_Drc.check` / `pcb_Drc.check(true,false,true)` 与 `checkDetailed`（`state=="passed" && totalCount==0 && failedItems==0`）、飞线 `ratlineTotal == 0`、`format validate --lenient`、P0 CAM 违例（顶针开钢网、HotRod/EP 未分段、非塞孔过孔入阻焊）、`%PDF-` 假手册、`pre_fab` 未决项与软硬件引脚/Strapping 冲突。
   - **观察项与物理例外（不伪造清零）**：允许登记至 `deviations`（包含坐标、网络、阻断几何实测、为何不可改及复测条件）。
4. **跨平台与版本自发现**：绝不硬编码 `C:\Program Files\lceda-pro\lceda-pro.EXE`；通过 `eda_detector.py` 跨 Windows/macOS/Linux 自动发现 `lceda-pro` 与 `easyeda-pro`，并遵循官方 `easyeda-cli` 规范在运行时动态核验版本、`--help` 与桥接状态。

---

## 3. 白名单「独立副本原地闭环修复」设计

对标官方选题库中「AI 辅助 DFM 检查」的高阶闭环标准，区分**可安全自动修复项**与**必须人工/模型协同决策项**：

| 类别 | 缺陷示例 | 自动修复策略（独立副本） | 二次复核闭环 |
|---|---|---|---|
| **自动修复白名单（低风险高确定性）** | 通孔/弹簧顶针/DNP 误开锡膏钢网 | 写入官方 `-3937.008 mil`（`-100 mm`）哨兵值关闭对应 `topPasteExpansion`/`bottomPasteExpansion` | 导出 `.GTP/.GBP` 复测面积 `= 0.000 mm²` + 冷重开 DRC |
| **自动修复白名单** | 同料号器件跨页隐藏 `Value` 不一致导致 BOM 拆行 | 以 `Supplier Part`/`Manufacturer Part` 分组，按工程权威值归一 `Value` | 重新扫描 `SCH-LB-11` 归零 + BOM 行数 == 唯一料号数 |
| **自动修复白名单** | 全量 CPL 混入低耐温 THT（如 `200 °C` 排母）与 DNP 件 | 按 `addIntoBom` + 封装/耐温规则自动分流生成 `CPL_SMT_ONLY.{csv,xlsx}` | 校验 `BOM 贴片数 == CPL_SMT_ONLY 行数` |
| **自动修复白名单** | 底层丝印 `mirror=true` 双重镜像反字 | 在副本中修正 `L4` 文字 `mirror=false` | CAM 复核 `0` 反字 + 2D 顶层 / 3D 底面渲染预览复核 |
| **自动修复白名单** | 4.1.140 功率铺铜 `copperRegion` 十字孤槽与 `POUR.order` 吞铜 | 在磁盘 `RULE["RULE","COPPER","copperRegion"]` 中将 `track.connType` 校准为 `"DIRECT"`，并按层唯一化 `POUR.order`（局部功率铜 `<` 整板 GND 铺铜） | 冷重开 `rebuildAllCopperRegions()` 重铺铜 + 重导 `.GTL` 核验满宽融合 + 严格 DRC |
| **建议+人工确认项（不擅自改电路）** | 跨电源域倒灌、ESD 钳死 USB、Z 轴顶针高度不匹配、HotRod 分窗重绘 | 输出带精确引脚/坐标/公式/原厂手册页码的整改方案与 ECO 建议 | 改板后重跑 Stage 1–5 形成回归台账 |

---

## 4. 六周赛期分阶段开发计划（2026-12-27 → 2027-02-12）

| 周期 | 里程碑 | 核心交付物（持续小步 Commit） |
|---|---|---|
| **Week 1（12/27–01/03）** | M1 底座与 WAL 解析 | 仓库骨架、跨平台 `eda_detector`、`models`、`wal_parser`（含 `.eprj3`/`.epro2` 折叠与单元回归） |
| **Week 2（01/04–01/10）** | M2 权威源、手册与原理图门禁 | `datasheet_gate`（`%PDF-` + SHA-256 + `pre_fab/post_fab`）、`sch_gate`（`$2N*` + BOM 拆行 + 碰撞 + `format validate`） |
| **Week 3（01/11–01/17）** | M3 CAM 严格 DFM 与 SMT 净化 | `cam_dfm_gate`（Gerber/Excellon 双引擎）、`smt_filter`（`CPL_SMT_ONLY`）、`LAYER_PHYS` 对称与 4.1.140 引擎排雷 |
| **Week 4（01/18–01/24）** | M4 原地修复与冷重开闭环 | `safe_autofix` 白名单修复 + `cli_runner`（`lceda-pro --headless` 覆铜/ERC/DRC/2D&3D 预览）+ 修复前后量化对照 Markdown/JSON 报告 |
| **Week 5（01/25–02/01）** | M5 三案例打包与多模型实测 | 固化 Case 1 / Case 2 / Case 3 一键复现脚本；用同一版本 + 同套 3 案例完成 6–10 家全球模型厂商实测归档 |
| **Week 6（02/02–02/12）** | M6 演示视频、文档打磨与提交 | 录制含异常处理的全流程演示视频、外部用户复现测试、逐项核验 `acceptance-matrix.md` 并完成最终提交 |
