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
| **Stage 2 多 `DOCHEAD` WAL 与原理图门禁** | `inspect` / `check-sch`：支持 `.eprj3`/`.epro2`/`.epru`，折叠 `\|\|\|` 墓碑、拦截多 PCB 歧义（`SCH-MULTI-PCB-01`）、`SYMBOL↔FOOTPRINT` 引脚同步（`SCH-PIN2PAD-01`）、单脚死端命名网（`SCH-NET-SINGLE-01`）、`$1N*..$4N*`、`SCH-LB-11` BOM 拆行、`SCH↔PCB` 位号同步，并审计正交走线/合并离线拐点/分域地符号/ERC 引脚矩阵盲区与 PNG 新鲜度 | 存在多 PCB 混叠、符号封装引脚失步、单脚断网、未允许自动网名、BOM 拆行或格式错误 → `RELEASE_BLOCKED` |
| **Stage 3 电气/机械机检、软硬件对齐与 LLM 深审** | `check-elec-mech` / `check-firmware`：运行 Z 轴双向容差（`MECH-01`）、`<2.54 mm` 窄距顶针外径（`MECH-02`）、3D 插头走廊（`MECH-03`）、`ELEC-01/02/03/05/06/07/08/09`（含外置 5P `EN` OTG 隔离、单向 TVS 防反接、`VCC` 电容回 `AGND`、肖特基高温漏电抬升栅压）、ESPHome/C/JSON **软硬件 GPIO/I²C/Strapping Pin 对齐（`G3B-FIRMWARE`）** 及 14 厂商 LLM 深审 | 存在任意 P0 级电气倒灌/ESD 钳死/Z 轴或走廊干涉/固件引脚错位/Strapping 冲突 → `RELEASE_BLOCKED` |
| **Stage 4 双向 CAM 严格 DFM 与 SMT 净化** | `check-cam` / `filter-cpl`：解析 Gerber `.zip`/目录执行双向 `.GTP`、**HotRod 功率条 Gerber 分段核验（`CAM-03-HOTROD`）**、2/4 层非盘中孔拦截（`CAM-13-VIA-IN-PAD`）、过孔入阻焊、`.GKO` 槽宽、`NPTH` 净距、DC-DC `SW` 穿腹/丝印压阻焊/嘉立创经济工艺与 `0.5 mm` 密脚绿油预警（`CAM-10/11/14`）；净化 UTF-16LE/XLSX `CPL_SMT_ONLY` 并与 BOM 对账 | 存在任意 P0 CAM 违例、HotRod 整条开钢网、2/4 层盘中孔、实贴缺锡膏或 `BOM != CPL_SMT_ONLY` → `RELEASE_BLOCKED` |
| **Stage 5 副本修复、功能合同熔断与冷重开交付** | `autofix` / `export-previews` / `benchmark`：独立副本 `DOCHEAD` 级白名单修复 + **功能网表合同熔断守卫（零删件/零移位/零丢网硬断言）** → 无头重导 Gerber/CPL → 冷重开逐页 ERC + 重铺铜 + 飞线=0 + `checkDetailed=0` → 独立会话出 2D/3D 预览 | 功能合同熔断、冷重开任一原生检查失败或未执行冷重开，严禁标记 `RELEASE_ALLOWED` |
