# 双板实测踩坑经验 → LCEDA-FabGate 规则映射总表

本项目所有核心门禁与反例库均非凭空设想，而是直接提炼自两块基于嘉立创 EDA 专业版 `4.1.140` 迭代定版的真实四层硬件工程：

- **基准板 A（`Board-A`）**：`XIAO ESP32-S3 通用 2.54 mm 排母扩展底板 v14.1`（64 器件 / 30 唯一料号 / 双页 A4 / `58.0 × 47.5 mm` 对称四层 `JLC04161H-7628` / 1S 锂电保护 + 双向防反接 + 降升压 + 库仑计 + 10 顶针）
- **基准板 B（`Board-B`）**：`XIAO ESP32-S3 5V/9V/12V 宽压智能温控 PWM 风扇控制器 v5.0`（133 器件含 4 DNP / 四页 A4 / `96.0 × 54.0 mm` 对称四层 `JLC04161H-7628` / 12V 5A 输入 + `TPS552892` HotRod 升降压 + `TPS54202` 降压 + `AO4409` 米勒软启快关断 + 10 顶针 + `SHT40` 隔热槽 + 外置 USB/EN 口）

---

## 真实 0 DRC 工程盲区与 FabGate 对应能力

| 编号 | 来源板卡 | 真实踩坑现象（原生 ERC/DRC 未拦住） | 潜在量产后果 | LCEDA-FabGate 应对机制 |
|---|---|---|---|---|
| `L01` | Board-A / B | `.eprj3`/`.epcb2` 追加式 WAL 日志残留历史覆盖与 `HEADER\|\|null\|` 墓碑 | 脚本统计器件/过孔翻倍、Gerber 比对误报 | `wal_parser` 按 `(type, id)` + 递增 `(ticket, seq)` 折叠并剔除墓碑 |
| `L02` | Board-A / B | 官网/商城下载的 `.pdf` 实为 403 WAF HTML 页面；或凭记忆写错 `CSD25402Q3A` `-1.8V R_DS(on)`、`SGM62112` 升压区 `800mA` 上限与 PTC 温升曲线 | 误判器件耐压/载流，首板烧毁或过温保护误动作 | `datasheet_gate` 强制校验 `%PDF-` 魔数 + SHA-256，器件属性强制以 EDA 工程回读为权威源 |
| `L03` | Board-A | 全量 CPL 混入 22 颗后焊 THT（含最高耐温 `200 °C` 的 `H5.7` 矮排母）；Board-B 4 颗 DNP 吸收件若残留贴片坐标会被贴错 | 回流焊烤化塑体母座、DNP 错贴或 SMT 审单打回 | `smt_filter` 按 `addIntoBom` + THT/耐温标签自动剔除并输出 `CPL_SMT_ONLY.{csv,xlsx}` |
| `L04` | Board-A / B | 通孔/弹簧顶针（`YZ160415119P-01`）双叠 SMD+THT 焊盘或 DNP 焊盘在 `.GTP` 开钢网 | 锡膏灌死弹簧顶针致接触失效、DNP 留多余锡珠 | `cam_dfm_gate` 拦截 `.GTP/.GBP` 命中；`safe_autofix` 写入 `-3937.008 mil` 哨兵值关闭钢网 |
| `L05` | Board-A / B | 大散热焊盘（`MAX17260` EP `≥2.0 mm²`）或 TI HotRod QFN（`TPS552892`）细长功率条整块 100% 开钢网 | 锡量过多导致器件浮起、桥连或空洞 | `cam_dfm_gate` 强制校验 EP 田字格 `50%–70%` 分窗与 HotRod 细长条分段开窗 |
| `L06` | Board-B | `TPS552892` HotRod 功率铺铜受 `4.1.140` `trackConnectMode` 枚举语义影响形成十字孤槽 | 大电流功率焊盘载流瓶颈与局部过热 | `cam_dfm_gate` + `safe_autofix` 校验/校准 `trackConnectMode=0 (DIRECT)` + `singleLayerPadModel=1` |
| `L07` | Board-B | `JX1/JX2` 用 `H=8.5mm` 常规排母配 `10mm` 自由高顶针导致板间 `11.0mm` 顶针悬空开路（换 `H=5.7mm` 矮排母 + `PA=4.0mm` 短公针锁定 `Z_gap=8.20±0.30mm` 闭环） | 0 ERC / 0 DRC，但装机后背面 10 路顶针全部虚接/开路 | `references/pitfalls-mechanical-smt.md` Z 轴叠高闭环校验（排母+公针塑高 vs 顶针自由/工作/极限压缩区间） |
| `L08` | Board-B | ① `TPS54202` 输出 `4.95V` 向 `4.75V` PC USB-C 倒灌；② `USBLC6-2SC6` 在 `J9` 未插电（`VBUS=0V`）时将板载 USB `D+/D-` 钳死在 `0.7V`；③ `TPS552892 PG` 跨域上拉超 `VCC+0.3V` | 烧 PC USB 口、板载 USB 永久失联、或芯片 ESD 保护二极管长期倒灌 | `references/pitfalls-electrical.md` 电气反例清单 + Stage 3 多模型定向核查 |
| `L09` | Board-A / B | 同料号排针跨页隐藏 `Value` 不一致导致 BOM 拆行；残留 `$2N*` 自动网名；原理图 7 类文字/符号叠撞 | 采购多买料/SMT 换料费翻倍、网表变更后追踪失效 | `sch_gate` 执行 `SCH-LB-11` BOM 拆行体检、`$2N*` 清零校验与 7 类包围盒碰撞审计 |
| `L10` | Board-B | 四角安装孔遗留零尺寸 `padType="NONE"` 僵尸焊盘记录导致 DRC 引擎异常；`SHT40` 隔热铣槽过窄或铜皮侵入；物理叠层 `LAYER_PHYS` 不对称 | DRC 异常中断、温湿度传感器受板面热传导偏高、回流焊板翘 | 4.1.140 引擎排雷清单：纯 `NPTH` 安装孔检查、`.GKO` 铣槽铜净距检查、对称叠层校验 |
| `L11` | Board-A | 非塞孔过孔落入贴片阻焊开窗；底层丝印 `mirror=true` 导出反字；新增器件默认大位号互相撞字；USB-C 线缆插头插拔走廊受阻 | 过孔虹吸虚焊、丝印不可读、外壳/线缆插不进去 | `cam_dfm_gate` 过孔阻焊干涉 + 丝印镜像检测 + 2D/3D 预览视觉复核 |
| `L12` | Board-A / B | 核心模块（XIAO ESP32-S3）物理背面测试点与 SoC 裸片默认 JTAG 引脚复用错位；Windows 中文路径子进程 CP936 崩溃 | 0 ERC / 0 DRC 下硬件 JTAG 失效；Windows 下 CLI 自动化脚本直接崩 | 反例库显式核对模块原理图背面映射 + 全链路显式 `UTF-8` 管道解码 |
