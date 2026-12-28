# 项目功能演示视频说明与投稿指南（Demo Video Guide）

> #嘉立创EDA AI生态热身赛

本指南对齐官方赛事「02 · 功能演示：项目演示视频」全部评审要点（使用场景、真实操作过程与可核验结果、条件变化与异常处理、立项目标完成情况与复现方法）。

- **高清 1080p 演示视频（含中文旁白与同步字幕，时长 `02:38`）**：已随 GitHub Release [`v0.5.0`](https://github.com/ashllll/lceda-fabgate/releases/tag/v0.5.0) 公开提供在线下载与观看（资产文件名：`LCEDA-FabGate-Demo-1080p.mp4`）。

---

## 一、视频分镜与时间轴核验导览（`00:00 – 02:38`）

| 时间段 | 对应官方评审模块 | 演示内容与可核验证据 |
|---|---|---|
| `00:00 – 00:31` | **01 · 使用场景与定位** | 说明目标用户（嘉立创 EDA 专业版工程师、创客与 AI 画板用户）、核心痛点（0 ERC/0 DRC 之后的假 PDF、顶针漏开钢网、HotRod 功率条连锡、4.1.140 十字孤槽、底层反字、Z 轴悬空开路、软硬件 `SDA/SCL` 或原生 USB 脚冲突）以及三态零信任裁决契约（`RELEASE_ALLOWED` / `OFFLINE_CLEAN_UNVERIFIED` / `RELEASE_BLOCKED`）。 |
| `00:31 – 01:01` | **02 · 操作演示（Case 1 实板放行）** | 真实运行 `detect` 自动识别 `lceda-pro 4.1.140`，对随仓 `case1_xiao_baseboard_v14_1`（折叠 `95,844` 条 `\|\|\|` 空墓碑）执行无头全门禁与冷重开双页 ERC/DRC，24 秒达成 `RELEASE_ALLOWED`（保留 1 项 `OBS-RT-33` 锁定例外），同屏展示无头导出的 2D 成品预览与 3D 渲染图。 |
| `01:01 – 01:34` | **03 · 操作演示（Case 2 软硬件对齐与闭环修复）** | 对随仓 `case2_pwm_fan_v5_autofix`（折叠 `122,212` 条空墓碑，`133` 器件）同时传入硬件工程与 `firmware.yaml`，核验 `G3B-FIRMWARE` 软硬件引脚/I²C 地址/Strapping 100% 对齐 `PASS`；在不改动原工程一字节的前提下，于独立副本修复 `27` 项 P0、通过功能网表合同熔断器硬断言（位号/坐标/引脚网络零篡改）并净化 `106` 行纯贴片 CPL，无头重铺铜、重导 Gerber 与冷重开 4 页 DRC 复核达成 `RELEASE_ALLOWED`。 |
| `01:34 – 02:10` | **04 · 条件变化与异常处理演示** | ① **环境条件变化（`--no-probe` / CI 容器无桌面端）**：自动跳过冷重开并将裁决上限封顶为 `OFFLINE_CLEAN_UNVERIFIED`，杜绝伪成功；② **遭遇非白名单软硬件严重异常（`Case 3 + firmware_bad.yaml`）**：独立副本执行 `8` 项白名单动作（消除 `12` 项 P0：`24 → 12`、克隆独立无钢网封装保护同封装实贴电阻锡膏、产出 `5` 行纯贴片 CPL），同时对 **403 HTML 假 `SGM62112.pdf`（`DOC-01`）**、**`H=8.50 mm` 排母顶针悬空开路（`MECH-01`）** 以及 **固件抢占 `GPIO19` 原生 USB / I²C 地址 `0x44` 撞车（`FW-USB-PIN-01` / `FW-I2C-ADDR-01` / `FW-PIN-01`）** 诚实维持 `RELEASE_BLOCKED` 并给出可执行人工整改清单。 |
| `02:10 – 02:38` | **05 · 完成情况、边界限制与复现方法** | 对照 `AC-01` ~ `AC-10` 立项目标（`63/63` 测试全绿 + Windows/Linux/macOS 三平台 CI）、同一锁定版本 `453c00d` 跨 **5 家模型厂商**（Google / DeepSeek / Moonshot AI / 美团 LongCat / 腾讯混元）实测全部 `PASS`、现有物理改线/结构选型/接口冲突安全边界，以及三步克隆复现命令。 |

---

## 二、视频平台（B 站 / 立创开源平台）简介文案模板（可直接复制）

```text
【作品名称】LCEDA-FabGate 零信任投板审校 Agent (v0.5.0)
#嘉立创EDA AI生态热身赛

面向嘉立创 EDA 专业版（lceda-pro 4.1.140+）的投板前零信任审校、软硬件引脚对齐、子文档级独立副本自动修复、多厂商 LLM 混合深审与量产放行 Agent（AI Agent 赛道）。
专治“0 ERC / 0 DRC 依然打废板、贴坏板”的工程盲区：流式 %PDF- 魔数拦截 403 假手册、.eprj3/.epro2 多 DOCHEAD + 21.8 万条 ||| 空墓碑精准折叠、ESPHome/C/JSON 固件引脚与 Strapping 对齐（G3B-FIRMWARE）、Z 轴排母+顶针双向容差闭环、双向 .GTP 与 TI HotRod 分段钢网防漏防连锡、UTF-16LE/XLSX 纯贴片 CPL 对账、功能网表合同熔断守卫、共享封装 DNP 独立无钢网 UUID 克隆与 lceda-pro --headless 冷重开二次复核。

- GitHub 公开仓库（含 3 组可运行实板案例、三平台 CI 与 5 家模型厂商同版本实测存证）：https://github.com/ashllll/lceda-fabgate
- 立项目标验收表：https://github.com/ashllll/lceda-fabgate/blob/main/docs/acceptance-matrix.md
```
