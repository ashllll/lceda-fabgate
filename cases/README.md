# 可运行测试案例规划（3 组基线）

为满足赛事「至少 3 个可运行测试案例」且确保评委可一键复现，仓库测试案例按**真实四层复杂板 + 真实缺陷修复前后对照 + 随仓轻量公开注入板**三层设计：

---

## Case 1：复杂对称四层扩展底板放行基线（`XIAO Universal Baseboard v14.1`）
- **载体特征**：64 器件 / 30 唯一 BOM 料号 / 双页 A4 原理图（`1_PWR` + `2_MCU`）/ `58.0 × 47.5 mm` 对称四层 `JLC04161H-7628` / 24 份 `%PDF-` 校验原厂手册 / 10 颗通孔弹簧顶针 + 22 颗后焊插件。
- **验证目标**：
  1. WAL 折叠解析统计精确匹配官方冷重开回读（64 器件 / 177 过孔 / 790 铜线）；
  2. 24 份本地手册 100% 通过 `%PDF-` 魔数与 SHA-256 校验；
  3. CAM 严格 DFM 全部为 0 违例，自动输出 42 行纯贴片 `CPL_SMT_ONLY`；
  4. 冷重开官方严格 ERC = 0、DRC = 0、飞线 = 0，同时如实披露启发式观察项与 `deviations`。

## Case 2：大功率四开关升降压四层板 + 历史缺陷修复闭环（`XIAO PWM Fan Controller v4 → v5`）
- **载体特征**：133 器件（129 实装 + 4 DNP 吸收件）/ 四页 A4 原理图 / `96.0 × 54.0 mm` 对称四层 / 12V 5A 输入 + TI `TPS552892` HotRod QFN + `TPS54202` + `AO4409` 米勒软启 + 10 顶针 + `SHT40` 1.0mm 隔热槽。
- **验证目标**：
  1. 对照修复前快照与修复后定版，检出 HotRod 功率条开窗、DNP 钢网残留、4.1.140 `trackConnectMode` 孤槽、僵尸 `padType="NONE"` 安装孔、Z 轴顶针叠高与跨域倒灌/ESD 钳位反例；
  2. 验证白名单项在独立副本中原地修复并经 `lceda-pro --headless` 冷重开二次复核通过，输出修复前后量化对照报告。

## Case 3：随仓公开轻量缺陷注入套件（`cases/case3_defect_injection/`，已可一键复现）
- **载体特征**：随 GitHub 仓库直接附带的精简 `.esch2`/`.epcb2` WAL 流 + RS-274X Gerber/Excellon + 刻意构造的故障包（含 WAL 墓碑、403 WAF 伪装 HTML 假 `.pdf`、未决 `pre_fab` 项、同料号隐藏 `Value` 拆行 `SCH-LB-11`、未命名 `$2N101` 网络、顶针/DNP 误开钢网、U2 大 EP 未分窗、4.1.140 `trackConnectMode` 孤槽与重复优先级、零尺寸 `padType="NONE"` 僵尸焊盘、底层反字丝印、非对称叠层、过孔入阻焊开窗，以及混入 `200 °C` 矮排母/顶针/DNP 的原始 CPL）。
- **一键运行命令（Windows PowerShell）**：
  ```powershell
  # 1. 只读全门禁审计（输出 Markdown 多口径报告）
  python -m lceda_fabgate audit cases/case3_defect_injection/project `
    --datasheets cases/case3_defect_injection/datasheets `
    --checklist cases/case3_defect_injection/fabgate-checklist.json `
    --gerber-dir cases/case3_defect_injection/gerber `
    --cpl cases/case3_defect_injection/cpl_raw.csv `
    --deviations cases/case3_defect_injection/deviations.json `
    --markdown --no-probe

  # 2. 独立副本原地白名单修复 + 前后量化对照（原工程 SHA-256 零修改）
  python -m lceda_fabgate autofix cases/case3_defect_injection/project `
    --out .work/case3_demo `
    --datasheets cases/case3_defect_injection/datasheets `
    --checklist cases/case3_defect_injection/fabgate-checklist.json `
    --gerber-dir cases/case3_defect_injection/gerber `
    --cpl cases/case3_defect_injection/cpl_raw.csv `
    --deviations cases/case3_defect_injection/deviations.json `
    --no-probe
  ```
- **预期结果**：
  1. 审计阶段检出全部 18 项 P0 阻断缺陷（含 2 项 Gerber 几何违例）+ 2 项观察项 + 1 项 `deviations` 物理例外，阻断放行；
  2. `autofix` 克隆至 `.work/case3_demo/copy/`，自动修复 9 项白名单确定性缺陷（含产出 5 行纯贴片 `CPL_SMT_ONLY.csv`），非白名单人工项（假 PDF、`$2N101`、EP 分窗、叠层对称等）诚实保留阻断，绝不伪造清零。
