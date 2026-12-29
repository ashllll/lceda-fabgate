# 随仓可运行测试案例（3 组真实基线，一键复现）

为严格满足赛事「至少 3 个可运行的测试案例」及真实性核验要求，仓库随仓完整附带 **两块真实四层 4.1.140 `.eprj3` 硬件工程 + 1 组轻量异常分支注入套件**，任何评委 `git clone` 后均可直接复现全流程。

---

## Case 1：复杂对称四层扩展底板零信任全门禁放行（`cases/case1_xiao_baseboard_v14_1/`）
- **真实工程载体**：`XIAO 通用扩展底板 v14.1`（折叠 `95,844` 条真实 `|||` 空墓碑 / `64` 器件 / `30` 唯一料号 / 双页 A4 / `177` 过孔 / `790` 铜走线 / `58.0 × 47.5 mm` 对称四层 `JLC04161H-7628` / `10` 颗通孔弹簧顶针 + `22` 颗后焊 THT / `42` 行纯贴片 `CPL_SMT_ONLY`）。
- **运行命令（Windows PowerShell）**：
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
- **预期结果**：
  - `G1-DATASHEET`、`G2-SCHEMATIC`、`G3-ELEC-MECH`、`G4-CAM-DFM`、`G4-SMT-CPL`、`G5-COLD-REOPEN-DRC` 六大硬门禁全部 **`PASS`（`0` 项 P0 阻断）**；
  - 最终裁决为 **`RELEASE_ALLOWED`**（离线跳过 `--cold-reopen` 时按零信任规则自动降级为 **`OFFLINE_CLEAN_UNVERIFIED`**，绝不虚假放行），同时透明披露 `6` 项观察项与 `1` 项 `OBS-RT-33` 物理例外。

---

## Case 2：大功率 HotRod 四开关升降压四层板历史缺陷检出 → 副本自动修复 → 冷重开闭环（`cases/case2_pwm_fan_v5_autofix/`）
- **真实工程载体**：`XIAO ESP32-S3 PWM 风扇控制器`（折叠 `122,212` 条真实墓碑 / `133` 器件含 `4` 颗 DNP / 四页 A4 / `360` 过孔 / `957` 铜走线 / `20` 块铺铜 / `TPS552892` HotRod + `TPS54202` + `10` 顶针 + `SHT40` `1.00 mm` 隔热槽）。工程内复现了 v4→v5 真实历史缺陷（4.1.140 `copperRegion` `NON_CONNECT` 功率孤槽、`POUR.order` 优先级冲突、底层丝印 `mirror=true` 反字、跨页同料号 `C307331` `Value` 拆行、以及混入 `23` 颗 THT 的 UTF-16LE 原始 CPL）。
- **运行命令（Windows PowerShell）**：
  ```powershell
  python -m lceda_fabgate autofix cases/case2_pwm_fan_v5_autofix/project `
    --out .work/case2_fixed `
    --datasheets cases/case2_pwm_fan_v5_autofix/datasheets `
    --checklist cases/case2_pwm_fan_v5_autofix/fabgate-checklist.json `
    --stage3-config cases/case2_pwm_fan_v5_autofix/stage3-signoff.json `
    --cpl cases/case2_pwm_fan_v5_autofix/manufacturing/PickAndPlace_XIAO_ESP32S3_PWM_Fan_Controller.csv `
    --allow-pcb-auto-nets --format-validate --cold-reopen --markdown
  ```
- **预期结果**：
  - 修复前只读审计精准检出全部白名单缺陷并判定 **`RELEASE_BLOCKED`**；
  - `autofix` 在 `.work/case2_fixed/copy/` 独立副本上执行 `5` 项白名单修复（修复 `copperRegion` `"DIRECT"` 与 `POUR.order`、修正底层丝印镜像、归一 `Value` 并输出 `106` 行纯贴片 `CPL_SMT_ONLY.csv`，P0 从 `27 → 0`，原工程目录 SHA-256 零变动）；
  - 经 `lceda-pro 4.1.140 --headless` 重导出 Gerber + `format validate --lenient` + 冷重开逐页 ERC/重铺铜/飞线=0/`checkDetailed=0` 二次复核后，达成 **`RELEASE_ALLOWED`**。

---

## Case 3：异常分支与非白名单人工缺陷诚实阻断演示套件（`cases/case3_defect_injection/`）
- **载体特征**：真实 EasyEDA Pro `4.1.140` `.eprj3` 缺陷注入验证工程（`Case3_Defect_Board.eprj3`，可通过 `lceda-pro open --headless` 与 `format validate --lenient` 零报错检验），同时注入**可自动修复项**与**严禁自动篡改电路的人工/异常项**（403 WAF 伪装 HTML 假 `SGM62112.pdf`、`H=8.50 mm` 排母配 `10 mm` 顶针悬空开路 `MECH-01`、未决 `pre_fab` 项、`$2N101` 未命名网络、`U2` 大散热盘未分段、叠层非对称及缺陷固件 `firmware_bad.yaml`）。
- **运行命令（Windows PowerShell）**：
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
- **预期结果**：
  - 副本自动执行 `9` 项白名单确定性修复（消除 `15` 项可自动修复 P0：`27 → 12`）并产出 `5` 行 `CPL_SMT_ONLY.csv`，而假 PDF（`DOC-01`）、Z 轴机械悬空（`MECH-01`）、`$2N101`、`U2` EP 分窗、过孔入阻焊（`CAM-05` 离线诚实结转）、叠层非对称与固件抢占 USB/I²C `0x48` 撞车等人工决策项**诚实维持 `RELEASE_BLOCKED`**，完整验证“异常条件变化下的零信任阻断（绝不伪造清零）”。
