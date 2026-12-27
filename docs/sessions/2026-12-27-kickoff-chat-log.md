# 2026-12-27 赛题立项、环境打通与架构启动会话记录

- **日期**：2026-12-27（UTC+8）
- **来源会话**：`conversation://8bedfd8c-e1e9-48ce-93e2-a8f84701baee`
- **赛事主页**：`https://oshwhub.com/activities/ai-hardware-tool-ecosystem`（#嘉立创EDA AI生态热身赛）
- **独立仓库落点**：`H:\DSH-Projects\lceda-fabgate`（已自 `C:\Users\llll\orca\projects\lceda-fabgate` 迁移并同步）

---

## 1. 赛道决策与立项信息

1. **本机资产盘点结论**：
   - 已有社区 Skill（`lceda-layout-skill`、`lceda-sch-rules`、`easyeda-pro-design`、`hw-review`）与官方 `easyeda-gateway`；其中 `lceda-layout-skill` 原仓库本身也在参赛，**严禁改名换壳直接参赛**。
   - 用户自有两块高完整度四层实板工程（`XIAO 通用扩展底板 v14.1` 与 `XIAO ESP32-S3 PWM 风扇控制器 v5.0`），并在实战中沉淀了大量 0 DRC 之后的原创排雷经验与增量检验能力。
2. **最终赛道选择**：**方案 A — `AI Agent 赛道（Agent / Skill / Workflow）`**（官方名额显著倾斜：铜奖 5 vs 3，优胜奖 14 vs 6；且切中用户多模型协同与规则工作流优势）。
3. **已提交报名立项核心信息**：
   - **项目名称（≤30 字符）**：`LCEDA-FabGate 零信任投板审校 Agent`（27 字符）
   - **核心定位**：区别于“AI 自动画板”，聚焦 **0 ERC / 0 DRC 之后的投板前零信任审校、独立副本原地闭环修复与纯贴片 SMT 放行**。
   - **计划接入模型厂商**：Google (Gemini)、OpenAI、Anthropic (Claude)、DeepSeek、Moonshot AI (Kimi)（赛期扩展实测 6–10 家，同一版本 + 同套 3 案例）。

---

## 2. 官方赛事关键条款摘录

- **时间线**：报名与提交 `2026-12-03 ~ 2027-02-12`；公示 `2027-03-01 ~ 03-08`；特/金/银奖须本人出席 2027 年 5–6 月星火会现场领奖。
- **6 条不予立项红线**：仅加按钮换界面、缺少真实场景、简单复刻无明显提升、未实质接入嘉立创 EDA 或预设结果、赛前成品改名换壳、与已有申报高度雷同。
- **硬性提交要求**：
  - 赛期内**新建 GitHub 公开仓库**，保留真实、连续 Commit / PR 记录；
  - 中文 `README.md` + 逐项对照的**目标验收表** + **至少 3 个可运行测试案例**；
  - README 与演示视频简介均须完整保留必填话题：`#嘉立创EDA AI生态热身赛`；
  - 演示视频须包含真实输入、操作过程、可核验结果及**条件变化/异常处理演示**；
  - 多模型兼容性加分规则：同一作品版本 + 同一组测试样例，按实测通过的模型厂商数累计（同厂商计一次）。

---

## 3. 官方 `easyeda-cli-skill` 全局安装与实跑记录

1. **安装与三端全局联动**：
   - 下载自 `https://github.com/easyeda/easyeda-cli-skill` 并安装至 `C:\Users\llll\.agents\skills\easyeda-cli`。
   - 建立 Junction 联动：`C:\Users\llll\.claude\skills\easyeda-cli`、`C:\Users\llll\.codex\skills\easyeda-cli`。
   - 同步写入全局触发规则至 `.gemini\config\GEMINI.md`、`.agents\AGENTS.md`、`.codex\AGENTS.md`、`.claude\CLAUDE.md`（凡任意板卡项目/切板默认先启用 `easyeda-cli`，优先 `--headless` 后台不抢焦点）。
2. **本机实测回执**：
   - 探测器识别：`lceda-pro 4.1.140.8cc86230`（`C:/Program Files/lceda-pro/lceda-pro.exe`，`on PATH: true`）。
   - `lceda-pro doctor`：`connected: true, versionMatch: true`（`3 ms`）；`mode query`：`HALF_OFFLINE`。
   - `lceda-pro open --headless` → `invoke` 读回 `version: "4.1.140", isClient: true, isHalfOffline: true` → `session close --destroy` 全链路通过且无弹窗残留。
   - 额外发现 `4.1.140` 原生内置 `lceda-pro format validate --file <esch2|epcb2>` 校验命令，已纳入 `LCEDA-FabGate` Stage 2 流水线设计。

---

## 4. 两块本地项目核心经验沉淀

详见 [docs/lessons-from-two-boards.md](../lessons-from-two-boards.md)：
- **项目一（`XIAO Universal Baseboard v14.1`）**：64 器件 / 30 料号 / 24 份 `%PDF-` 手册 / 22 颗后焊 THT（含 `200 °C` 排母）剔除生成 42 行 `CPL_SMT_ONLY` / 顶针 0 钢网 / EP 田字格钢网 / 过孔退阻焊 / `$2N*` 清零 / 7 类原理图叠字 / 底层丝印镜像 / USB-C 净空走廊。
- **项目二（`XIAO ESP32-S3 PWM Fan Controller v5.0`）**：133 器件（含 4 DNP）/ `H=5.7mm` 矮排母 + 短公针 + 10 顶针 Z 轴叠高闭环 / `TPS54202` `4.57V` 防 PC USB 倒灌 / `BAT54C` 双轨 OR 偏置防 `USBLC6` 钳死板载 USB / `TPS552892` `PG` 防跨域上拉 & `C17` 接 `PGND` / 4.1.140 `trackConnectMode=0` 消 HotRod 十字孤槽 / `-3937.008 mil` 关 DNP 与顶针钢网 / 清理零尺寸 `padType="NONE"` 僵尸安装孔 / `SHT40` 1.0mm 隔热槽净距 / `JLC04161H-7628` 对称叠层。

---

## 5. Day 1 仓库初始化与下一步

- 已完成 `H:\DSH-Projects\lceda-fabgate` 独立项目目录创建与迁移、完整架构规划文档、3 份专项反例库、`SKILL.md`、可运行的跨平台 CLI 探测骨架（`detect` / `doctor`）与单元测试，并完成初始 Git 提交。
- **下一步开发重点（Week 1）**：实现 `src/lceda_fabgate/wal_parser.py`（`.eprj3`/`.epro2`/`.esch2`/`.epcb2` WAL 墓碑折叠解析器）并在 Case 1 / Case 2 上与 `lceda-pro` 官方冷重开回读做 100% 一致性校验。
