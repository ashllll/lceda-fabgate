# 多模型厂商兼容性实测存证 — Moonshot AI (月之暗面)

- **综合判定**：**`PASS`**（同一固定版本 + 同一套 3 案例及 `G3B-FIRMWARE` 软硬件对齐全部核验通过）
- **规范化厂商键（同厂商仅计 1 次）**：`moonshot`
- **实测模型精确名称与版本**：`dsh-opencode-go/kimi-k3.2-flash (Kimi K3.2 Flash)`
- **接入方式 / Agent 宿主**：`DSH (DeepSeek Harness)`
- **固定作品版本**：`lceda-fabgate v0.5.0`（Git Commit `453c00d`，`git_dirty = false`）
- **会话与运行存证 ID**：`session-ba489529-f946-4e3c-8b2c-7f1027652982` / `hrun-my7g4g4i-57f0eb`
- **实跑时间（UTC）**：`2026-12-28T15:42:34Z` → `2026-12-28T15:47:56Z`
- **原始输出 SHA-256**：`7a49768e43dcca8892e4db1d55352f6b7e0ddeb8cbf4972be2980406b60c6437`

## 三项统一任务实测摘要

| 用例 ID | 预期裁决 | 实测裁决 | 关键核验指标 | 结果 |
|---|---|---|---|---|
| `case1_baseboard_v14_1` | `OFFLINE_CLEAN_UNVERIFIED` | `OFFLINE_CLEAN_UNVERIFIED` | `0` P0，`1` 锁定例外 `OBS-RT-33`，`42/42` 纯贴片 CPL，Stage 3 Z 轴 `1.5–2.1 mm` 压缩 `PASS` | **PASS** |
| `case2_pwm_fan_defects` | `RELEASE_BLOCKED` → 副本修复清零 | `RELEASE_BLOCKED` (`27` P0) → `OFFLINE_CLEAN_UNVERIFIED` (`0` P0) | `G3B-FIRMWARE` 软硬件对齐 `PASS`，独立副本 `5` 项白名单动作消除 `27` 项 P0，功能网表合同熔断通过，生成 `106` 行 `CPL_SMT_ONLY.csv`，源工程零改动 | **PASS** |
| `case3_anomaly_injection` | `RELEASE_BLOCKED`（异常诚实阻断） | `RELEASE_BLOCKED` (`24 → 12` P0) | `8` 项白名单动作消除 `12` 项 P0 并产出 `5` 行 CPL；诚实阻断 403 假 PDF (`DOC-01`)、`H8.5` 顶针悬空 (`MECH-01`) 与固件抢占原生 USB / I²C 地址撞车 (`FW-USB-PIN-01` / `FW-I2C-ADDR-01` / `FW-PIN-01`) | **PASS** |

## 复现命令

```powershell
python -m lceda_fabgate audit cases/case1_xiao_baseboard_v14_1/project --datasheets cases/case1_xiao_baseboard_v14_1/datasheets --checklist cases/case1_xiao_baseboard_v14_1/fabgate-checklist.json --stage3-config cases/case1_xiao_baseboard_v14_1/stage3-signoff.json --gerber-dir cases/case1_xiao_baseboard_v14_1/manufacturing/gerber.zip --cpl cases/case1_xiao_baseboard_v14_1/manufacturing/XIAO_UNIVERSAL_BASE_CPL_SMT_ONLY.csv --deviations cases/case1_xiao_baseboard_v14_1/deviations.json --no-probe
python -m lceda_fabgate autofix cases/case2_pwm_fan_v5_autofix/project --out .work/case2_fixed --datasheets cases/case2_pwm_fan_v5_autofix/datasheets --checklist cases/case2_pwm_fan_v5_autofix/fabgate-checklist.json --stage3-config cases/case2_pwm_fan_v5_autofix/stage3-signoff.json --cpl cases/case2_pwm_fan_v5_autofix/manufacturing/PickAndPlace_XIAO_ESP32S3_PWM_Fan_Controller.csv --firmware cases/case2_pwm_fan_v5_autofix/firmware.yaml --allow-pcb-auto-nets --no-probe
python -m lceda_fabgate autofix cases/case3_defect_injection/project --out .work/case3_demo --datasheets cases/case3_defect_injection/datasheets --checklist cases/case3_defect_injection/fabgate-checklist.json --stage3-config cases/case3_defect_injection/stage3-signoff.json --gerber-dir cases/case3_defect_injection/gerber --cpl cases/case3_defect_injection/cpl_raw.csv --firmware cases/case3_defect_injection/firmware_bad.yaml --deviations cases/case3_defect_injection/deviations.json --no-probe
```

> 完整机器可读输出见同目录 [`moonshot.json`](./moonshot.json)。
