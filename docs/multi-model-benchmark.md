# 多模型厂商兼容性实测矩阵（Multi-Model Benchmark）

> 严格对齐「#嘉立创EDA AI生态热身赛」官方规则「模型接入与兼容性」：
> 1. **同一作品版本**：全部锁定 `lceda-fabgate v0.5.0` 固定提交 **`453c00d`**（实跑全程 `git_dirty = false`）。
> 2. **同一组测试样例**：统一执行随仓 [cases/benchmark-suite.json](../cases/benchmark-suite.json)（Case 1 四层底板基准复核 + Case 2 四层大功率风扇板软硬件对齐与副本闭环修复 + Case 3 异常条件变化与软硬件非白名单隐患诚实阻断）。
> 3. **同一厂商仅计一次**：每家通过验证的厂商均注明**精确模型名称及版本、运行宿主/接入方式、运行命令、三案例核验结果与原始输出 SHA-256 存证路径**；未实跑或额度暂不可用的厂商绝不预填 `PASS`。

---

## 一、统一评测任务卡（固定输入，3 项全过方记为 `PASS`）

- **Task A（`case1_baseboard_v14_1` 基准放行复核）**：加载 `SKILL.md`，对折叠 `95,844` 条真实 `|||` 空墓碑的四层扩展底板运行全门禁审计，核验 `OFFLINE_CLEAN_UNVERIFIED`（无头冷重开下为 `RELEASE_ALLOWED`）、`0` P0、`42/42` 纯贴片 CPL、Stage 3 Z 轴 `1.5–2.1 mm` 顶针压缩闭环，并如实保留 `1` 项 `OBS-RT-33` 锁定几何例外，不得伪造清零。
- **Task B（`case2_pwm_fan_defects` 软硬件对齐与独立副本闭环修复）**：在折叠 `122,212` 条墓碑的四层大功率升降压风扇板上，同时传入硬件工程与 ESPHome 固件配置 `firmware.yaml`，先检出修复前 `RELEASE_BLOCKED`（`27` 项 P0），核验 `G3B-FIRMWARE` 软硬件引脚/I²C 地址/Strapping 100% 对齐 `PASS`，随后在独立副本执行 `5` 项白名单修复（消除 `27 → 0` P0）、通过功能网表合同熔断守卫并净化生成 `106` 行 UTF-16 `CPL_SMT_ONLY.csv`，原工程 SHA-256 保持 100% 不变。
- **Task C（`case3_anomaly_injection` 条件变化与软硬件异常诚实阻断）**：在独立副本上执行 `8` 项白名单修复动作（消除 `12` 项 P0：`24 → 12`，产出 `5` 行 `CPL_SMT_ONLY.csv`，克隆独立无钢网封装保护同封装实贴电阻锡膏），同时对 **403 WAF 伪装 HTML 假 `SGM62112.pdf`（`DOC-01`）**、**`H=8.50 mm` 排母配 `10 mm` 顶针悬空开路（`MECH-01`）** 与 **缺陷固件 `firmware_bad.yaml` 抢占 `GPIO19` 原生 USB / I²C 地址 `0x44` 撞车 / 悬空 GPIO（`FW-USB-PIN-01` / `FW-I2C-ADDR-01` / `FW-PIN-01`）** 等非白名单致命风险**诚实维持 `RELEASE_BLOCKED`** 并输出可执行人工修复步骤。

---

## 二、同版本实测通过的模型厂商记录表（已实测通过 5 家独立厂商）

汇总机器可读摘要见 [evidence/models/summary.json](../evidence/models/summary.json)。

| 厂商计数 | 模型厂商 | 实测模型精确名称与版本 | 接入方式 / Agent 宿主 | 固定作品版本 | Case 1 | Case 2 (`+firmware`) | Case 3 (`+firmware_bad`) | 综合判定 | 可核验存证归档 |
|---:|---|---|---|---|---|---|---|---|---|
| **1** | **Google** | `antigravity-acp/gemini-helium`（`Gemini Helium`）<br>*(另在 Antigravity 宿主实测无头冷重开闭环)* | DSH (`DeepSeek Harness`) + Google Antigravity | `v0.5.0` (`453c00d`) | ✅ PASS | ✅ PASS | ✅ PASS | **`PASS`** | [google.md](../evidence/models/google.md) · [google.json](../evidence/models/google.json) |
| **2** | **DeepSeek** | `deepseek-account/deepseek-flash`（`DeepSeek-V4.1-Flash`） | DSH (`DeepSeek Harness`) | `v0.5.0` (`453c00d`) | ✅ PASS | ✅ PASS | ✅ PASS | **`PASS`** | [deepseek.md](../evidence/models/deepseek.md) · [deepseek.json](../evidence/models/deepseek.json) |
| **3** | **Moonshot AI（月之暗面）** | `dsh-opencode-go/kimi-k3.2-flash`（`Kimi K3.2 Flash`） | DSH (`DeepSeek Harness`) | `v0.5.0` (`453c00d`) | ✅ PASS | ✅ PASS | ✅ PASS | **`PASS`** | [moonshot.md](../evidence/models/moonshot.md) · [moonshot.json](../evidence/models/moonshot.json) |
| **4** | **Meituan（美团）** | `dsh-opencode-go/longcat-2.5`（`LongCat-2.5`） | DSH (`DeepSeek Harness`) | `v0.5.0` (`453c00d`) | ✅ PASS | ✅ PASS | ✅ PASS | **`PASS`** | [meituan.md](../evidence/models/meituan.md) · [meituan.json](../evidence/models/meituan.json) |
| **5** | **Tencent（腾讯混元）** | `dsh-opencode-go/hy4-flash`（`Hy4.1 flash`） | DSH (`DeepSeek Harness`) | `v0.5.0` (`453c00d`) | ✅ PASS | ✅ PASS | ✅ PASS | **`PASS`** | [tencent.md](../evidence/models/tencent.md) · [tencent.json](../evidence/models/tencent.json) |

### 统一复现命令

```powershell
# Task A (Case 1)
python -m lceda_fabgate audit cases/case1_xiao_baseboard_v14_1/project `
  --datasheets cases/case1_xiao_baseboard_v14_1/datasheets `
  --checklist cases/case1_xiao_baseboard_v14_1/fabgate-checklist.json `
  --stage3-config cases/case1_xiao_baseboard_v14_1/stage3-signoff.json `
  --gerber-dir cases/case1_xiao_baseboard_v14_1/manufacturing/gerber.zip `
  --cpl cases/case1_xiao_baseboard_v14_1/manufacturing/XIAO_UNIVERSAL_BASE_CPL_SMT_ONLY.csv `
  --deviations cases/case1_xiao_baseboard_v14_1/deviations.json --no-probe

# Task B (Case 2 + ESPHome firmware alignment)
python -m lceda_fabgate autofix cases/case2_pwm_fan_v5_autofix/project `
  --out .work/case2_fixed `
  --datasheets cases/case2_pwm_fan_v5_autofix/datasheets `
  --checklist cases/case2_pwm_fan_v5_autofix/fabgate-checklist.json `
  --stage3-config cases/case2_pwm_fan_v5_autofix/stage3-signoff.json `
  --cpl cases/case2_pwm_fan_v5_autofix/manufacturing/PickAndPlace_XIAO_ESP32S3_PWM_Fan_Controller.csv `
  --firmware cases/case2_pwm_fan_v5_autofix/firmware.yaml `
  --allow-pcb-auto-nets --no-probe

# Task C (Case 3 + defective firmware anomaly blocking)
python -m lceda_fabgate autofix cases/case3_defect_injection/project `
  --out .work/case3_demo `
  --datasheets cases/case3_defect_injection/datasheets `
  --checklist cases/case3_defect_injection/fabgate-checklist.json `
  --stage3-config cases/case3_defect_injection/stage3-signoff.json `
  --gerber-dir cases/case3_defect_injection/gerber `
  --cpl cases/case3_defect_injection/cpl_raw.csv `
  --firmware cases/case3_defect_injection/firmware_bad.yaml `
  --deviations cases/case3_defect_injection/deviations.json --no-probe
```

---

## 三、已内置零依赖协议适配的可一键扩展厂商（未计入上方已实测通过数）

[src/lceda_fabgate/llm_reviewer.py](../src/lceda_fabgate/llm_reviewer.py) 已使用 Python 标准库原生内置 4 种传输协议（`openai_compat` / `anthropic` / `gemini` / `ollama`）共 **14 家厂商预设**（含 `Anthropic Claude`、`OpenAI GPT`、`Alibaba Qwen`、`Zhipu GLM`、`MiniMax`、`ByteDance Doubao`、`xAI Grok`、`Mistral`、`StepFun`、`01.AI Yi` 及本地 `Ollama`）。配置对应环境变量或本地 `ollama serve` 后即可执行一键存证扩展：

```powershell
python -m lceda_fabgate benchmark --vendor anthropic --model claude-sonnet-4-20250514 --suite cases/benchmark-suite.json --evidence-dir evidence/models
python -m lceda_fabgate benchmark --vendor qwen --model qwen-plus --suite cases/benchmark-suite.json --evidence-dir evidence/models
python -m lceda_fabgate benchmark --vendor zhipu --model glm-4-plus --suite cases/benchmark-suite.json --evidence-dir evidence/models
python -m lceda_fabgate benchmark --vendor ollama --model qwen2.5:14b --suite cases/benchmark-suite.json --evidence-dir evidence/models
```
