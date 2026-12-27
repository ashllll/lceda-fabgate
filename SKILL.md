---
name: lceda-fabgate
description: >-
  Zero-trust pre-fab hardware review, independent-copy auto-fix, and manufacturing
  release gate for EasyEDA Pro / JLCEDA Pro (.eprj3 / .epro2 / .esch2 / .epcb2).
  Bridges the gap after 0 ERC / 0 DRC by validating datasheet magic bytes, folding
  WAL tombstones, auditing electrical/mechanical pitfalls, running CAM-level strict
  DFM and pure-SMT CPL filtering, applying deterministic fixes on an isolated copy,
  and re-verifying via headless lceda-pro CLI cold-reopen ERC/DRC.
  Triggers on: 投板前审校, 零信任审板, 量产放行, FabGate, CAM DFM, 纯贴片CPL,
  pre-fab gate, SMT 放行检查.
---

# LCEDA-FabGate — 零信任投板审校与量产放行 Skill

> 核心原则：**0 ERC / 0 DRC ≠ 可安全打样与贴片。** 任何放行结论必须附带确定性脚本输出、冷重开原生检查证据及明确未验边界；严禁凭记忆估算电气参数，严禁修改用户原始主工程。

## 0. 强制纪律与按需路由

1. **只读优先、副本修复**：所有审计默认只读；任何原地自动修复必须先克隆至独立临时副本，执行修复后再经 `lceda-pro --headless` 冷重开复验，严禁覆盖原工程。
2. **口径分列、禁止伪清零**：官方原生 ERC/DRC、CAM 几何门禁、自研确定性机检与启发式观察项必须分开报告；物理/结构锁定导致无法消除的残余项写入 `deviations`。
3. **跨平台无头驱动**：先运行 `python -m lceda_fabgate detect` 确认本机 `lceda-pro` / `easyeda-pro` 路径与版本，运行时按 `easyeda-cli` 协议查 `--help` 与 `doc --search`，始终无头后台运行并在结束时 `session close --destroy`。
4. **按需加载专项反例库（省 Token、零遗漏）**：

| 触发场景 | 必读模块 | 涵盖要点 |
|---|---|---|
| 电源防倒灌、ESD 钳位、开漏上拉、降额核对、核心板引脚映射 | `references/pitfalls-electrical.md` | `PG/FAULT` 跨域倒灌、Buck→USB 倒灌、未插电 ESD 钳死 USB、背面测试点映射错位、PTC/MOS 温升与偏置降额 |
| Gerber/Drill 钢网、阻焊、丝印、叠层、4.1.140 引擎深坑 | `references/pitfalls-cam-dfm.md` | WAL 墓碑折叠、`-3937.008 mil` 关钢网、HotRod/EP 分段开窗、`trackConnectMode` 孤槽、僵尸安装孔、隔热槽净距 |
| 排母+顶针 Z 轴叠高、3D 插拔走廊、BOM 拆行、纯贴片 SMT | `references/pitfalls-mechanical-smt.md` | 顶针自由/工作/极限压缩行程闭环、USB-C 胶壳走廊、`SCH-LB-11` 隐藏 Value 拆行、低耐温 THT/DNP 剔除产出 `CPL_SMT_ONLY` |

## 1. 六阶段零信任放行流水线（Stage 0 → Stage 5）

| 阶段 | 核心动作 | 阻断条件（任一 FAIL 禁止放行） |
|---|---|---|
| **Stage 0 环境与基线锁定** | `detect` + `doctor` 确认 `lceda-pro`/`easyeda-pro` 版本与运行模式；克隆独立审计副本并计算输入 SHA-256 | CLI 不可用且无离线降级说明、或目标工程路径不明确 |
| **Stage 1 权威源与手册门禁** | 以 `.eprj3`/EDA 回读为权威元数据；校验本地手册 `%PDF-` 魔数与 SHA-256；拆分 `pre_fab` 冻结项与 `post_fab` 首板实测项 | 存在伪装 HTML 假 PDF、活跃 IC/关键器件缺手册、或 `pre_fab` 存在未决项 |
| **Stage 2 工程 WAL 解析与原理图体检** | WAL 折叠 `.esch2`/`.epcb2` 剔除 `HEADER||null|`；跑 `lceda-pro format validate`、`$2N*` 未命名网络、跨页同料号 `Value` 一致性与 7 类图元叠撞 | 存在未命名自动网名、跨页同料号 BOM 拆行或严重图元遮挡 |
| **Stage 3 电气与机械反例深审** | 按 `references/pitfalls-electrical.md` 与 `pitfalls-mechanical-smt.md` 核查跨电源域倒灌、USB/ESD 钳位、Z 轴顶针叠高与背面映射 | 存在任意 P0 级电气倒灌/死锁/机械干涉未闭环 |
| **Stage 4 CAM 严格 DFM 与 SMT 净化** | 解析 Gerber/Excellon 检查通孔/顶针钢网、HotRod/EP 分窗、过孔入阻焊、底层反字、对称叠层；生成纯贴片 `CPL_SMT_ONLY` | 存在 `P0` CAM 违例或低耐温插件/DNP 残留在贴片坐标清单中 |
| **Stage 5 副本原地修复、冷重开复核与多模型盲审** | 对白名单确定性缺陷执行副本修复 → `lceda-pro --headless` 冷重开覆铜 + 原生严格 ERC/DRC + 2D/3D 预览导出 → 异构模型交叉复核 → 输出量化前后对照报告 | 冷重开原生 ERC/DRC/飞线未归零，或报告缺实测原始输出 |
