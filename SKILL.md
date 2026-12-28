---
name: lceda-fabgate
description: >-
  Zero-trust pre-fab hardware review, DOCHEAD-scoped isolated-copy auto-fix,
  14-vendor hybrid Stage 3 LLM audit, and headless manufacturing release gate for
  EasyEDA Pro / JLCEDA Pro (.eprj3 / .epro2 / .esch2 / .epcb2).
  Bridges the gap after 0 ERC / 0 DRC by validating %PDF- magic bytes & manifest
  SHA-256, folding multi-DOCHEAD `|||` WAL tombstones, running Z-axis stackup &
  electrical backfeed/ESD checks, enforcing bidirectional RS-274X .GTP/Excellon
  CAM DFM and UTF-16LE/XLSX pure-SMT CPL reconciliation, cloning shared DNP
  footprints safely on an isolated copy, and re-verifying via fail-closed headless
  lceda-pro CLI cold-reopen ERC/repour/ratlines/DRC + 2D/3D previews.
  Triggers on: 投板前审校, 零信任审板, 量产放行, FabGate, CAM DFM, 纯贴片CPL,
  pre-fab gate, SMT 放行检查.
---

# LCEDA-FabGate — 零信任投板审校与量产放行 Skill

> 核心原则：**0 ERC / 0 DRC ≠ 可安全打样与贴片。** 任何 `RELEASE_ALLOWED` 结论必须同时满足全部硬门禁 `PASS`、`0` 项 P0 阻断且 `unverified_boundaries` 为空（离线/缺输入自动降级为 `OFFLINE_CLEAN_UNVERIFIED`）；严禁凭记忆估算电气参数，严禁修改用户原始主工程。

## 0. 强制纪律与按需路由

1. **只读优先、副本作用域修复**：所有审计默认只读；任何自动修复必须先克隆至独立 `<out>/copy/`，严格在所属 `DOCHEAD` 子文档作用域内写入单调 `ticket` + Unix `LF`（共享封装 DNP 须克隆独立无钢网 `FOOTPRINT` UUID，绝不误抹实贴兄弟件锡膏），再经 `lceda-pro --headless` 冷重开重导 Gerber 与严格 ERC/DRC 复验。
2. **三态零信任裁决、禁止伪清零**：严格区分 `RELEASE_ALLOWED` / `OFFLINE_CLEAN_UNVERIFIED` / `RELEASE_BLOCKED`；硬门禁、启发式观察项与锁定几何 `deviations` 分列报告。
3. **跨平台无头驱动与 WebGPU 隔离**：先运行 `python -m lceda_fabgate detect` 与 `doctor` 确认客户端状态；制造包（Gerber/BOM/CPL）与 DRC 必须在重负载 WebGPU 3D 预览**之前**于独立无头会话执行，并在 `finally` 中 `session close --destroy`。
4. **按需加载专项反例库（省 Token、零遗漏）**：

| 触发场景 | 必读模块 | 涵盖要点 |
|---|---|---|
| 电源防倒灌、有轨 ESD 钳位、冷插米勒误导通、降额核对、背面映射 | `references/pitfalls-electrical.md` | `PG/FAULT` 跨域倒灌、Buck→USB `<4.75V` 边界、`USBLC6` `BAT54C` OR 偏置、外置 5P `EN/ID` 死锁、`AO4409` 冷插与 `BAT54A` 钳位、双向 RPP、`AGND` 单点汇地与差分去地舌 |
| Gerber/Drill 双向钢网、阻焊、丝印、叠层、4.1.140 引擎深坑 | `references/pitfalls-cam-dfm.md` | `HEADER\|\|\|` 空墓碑与多 `DOCHEAD` 隔离、`hole.width>0` 零孔径 SMD 陷阱、双向 `.GTP`（实贴 `>0.02 mm²` & THT/DNP `==0`）、`layerId=7` `FILL`、`RULE copperRegion` `NON_CONNECT` 孤槽与 `POUR.order`、`.GKO ≥1.00 mm` 槽与 `NPTH` 退铜、`RULE` `"unit":"mm"` 实存 `mil` |
| 排母+顶针 Z 轴双向容差、库器件暗坑、UTF-16LE 纯贴片 SMT | `references/pitfalls-mechanical-smt.md` | `Z_gap` 压死/悬空双向容差闭环、顶针孔环 `≥0.25 mm`、USB-C 3D 插拔走廊、立创库同外观载流/引脚序陷阱、`={...}` 模板展开 `SCH-LB-11`、UTF-16LE+TAB/XLSX 原生 `SMD` 列分流与 `BOM == CPL_SMT_ONLY` 对账 |

## 1. 六阶段零信任放行流水线（Stage 0 → Stage 5）

| 阶段 | 核心动作（对应 CLI 子命令） | 阻断 / 降级条件 |
|---|---|---|
| **Stage 0 环境与基线锁定** | `detect` + `doctor` 确认 `lceda-pro`/`easyeda-pro >=4.1.70` 与桥接状态；锁定输入工程 SHA-256 | CLI 不可用时禁止 `RELEASE_ALLOWED`（离线最高为 `OFFLINE_CLEAN_UNVERIFIED`） |
| **Stage 1 权威源与手册门禁** | `check-docs`：流式校验 `%PDF-` 魔数 + `datasheets-manifest.json` SHA-256（`DOC-04`）+ 词边界/家族匹配 + `pre_fab/post_fab` 拆分 | 存在 403 HTML 假 PDF、关键器件缺手册或 `pre_fab` 未决 → `RELEASE_BLOCKED` |
| **Stage 2 多 `DOCHEAD` WAL 与原理图门禁** | `inspect` / `check-sch`：折叠 `\|\|\|` 墓碑、跑 `format validate --lenient`、查 `$1N*..$4N*`、`SCH-LB-11` BOM 拆行、`SCH↔PCB` 位号同步、5-unit 网格与叠字 | 存在未允许自动网名、BOM 拆行、`SCH↔PCB` 失步或格式错误 → `RELEASE_BLOCKED` |
| **Stage 3 电气/机械机检与多厂商 LLM 深审** | `check-elec-mech`：运行 Z 轴叠高双向公式（`MECH-01`）、网表/BOM 电气反例扫描（`ELEC-01/02/03/08`）、`stage3-signoff.json` 签核，可选 `--vendor` 调用 14 家厂商模型 | 存在任意 P0 级电气倒灌/ESD 钳死/Z 轴干涉或签核未闭环 → `RELEASE_BLOCKED` |
| **Stage 4 双向 CAM 严格 DFM 与 SMT 净化** | `check-cam` / `filter-cpl`：解析 Gerber `.zip`/目录（`RoundRect`、`G36/G37`、Excellon `G85`/角色分流）执行双向 `.GTP`、过孔入阻焊、`.GKO` 槽宽、`NPTH` 净距及 4.1.140 规则检查；解析 UTF-16LE/XLSX CPL 输出 `CPL_SMT_ONLY` 并与 BOM 对账 | 存在任意 P0 CAM 违例、实贴 SMD 缺锡膏、THT/DNP 残留在 CPL 或 `BOM != CPL_SMT_ONLY` → `RELEASE_BLOCKED` |
| **Stage 5 副本修复、冷重开复核与 2D/3D 交付** | `autofix` / `export-previews` / `benchmark`：独立副本 `DOCHEAD` 级白名单修复 → 无头重导 Gerber/CPL → 冷重开逐页 ERC + 重铺铜 + 飞线=0 + `checkDetailed=0` → 独立会话出 2D/3D 预览 → 输出前后量化对照报告 | 冷重开任一原生检查失败或未执行冷重开，严禁标记 `RELEASE_ALLOWED` |
