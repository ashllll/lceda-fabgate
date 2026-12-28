# 立项目标逐项验收表（Acceptance Matrix）

> 对齐「#嘉立创EDA AI生态热身赛」AI 评审与专家评审核验标准：每一项立项承诺均绑定明确的**代码落点、可运行命令、预期输出与证据文件**，杜绝口头宣称完成。

| 验收 ID | 对应立项目标 | 验收标准（可客观复现） | 运行命令 / 检查方式 | 证据落点 | 当前状态 |
|---|---|---|---|---|---|
| `AC-01` | 跨平台官方 CLI 自动探测与版本核验 | 自动探测 Windows/macOS/Linux 上的 `lceda-pro` 或 `easyeda-pro`，输出 JSON（版本、`onPath`、`executable`、`cliCapable`），不硬编码路径 | `python -m lceda_fabgate detect` | `src/lceda_fabgate/eda_detector.py`、`tests/test_detector_and_models.py` | ✅ 已落地并实测通过（`lceda-pro 4.1.140`） |
| `AC-02` | 官方 CLI 桥接、模式查询与无头冷重开闭环 | `doctor`、`mode query`、`open --headless`、`invoke`、`session close --destroy` 全程无弹窗且无残留会话 | `python -m lceda_fabgate doctor` + `EdaCliRunner.run_cold_reopen_drc` | `src/lceda_fabgate/eda_detector.py`、`src/lceda_fabgate/cli_runner.py` | ✅ 封装已落地（待真实 `.eprj3` 工程回归） |
| `AC-03` | `.eprj3`/`.epro2` WAL 事务日志折叠与 `format validate` | 准确剔除 `HEADER\|\|null\|` 删除墓碑，器件/过孔/走线计数与官方冷重开回读 100% 一致；联动 `lceda-pro format validate` | `python -m lceda_fabgate inspect <project>` | `src/lceda_fabgate/wal_parser.py`、`tests/test_wal_and_docs.py` | ✅ 骨架与单测通过（待 Case 1/2 实板对账） |
| `AC-04` | 权威源回读与 `%PDF-` 魔数手册门禁 | 拦截 HTML 伪装假 `.pdf` 与缺失手册；区分 `pre_fab` 阻断项与 `post_fab` 待实测项 | `python -m lceda_fabgate check-docs <project> --datasheets <dir>` | `src/lceda_fabgate/datasheet_gate.py`、`tests/test_wal_and_docs.py` | ✅ 已落地并通过 Case 3 假 PDF 拦截测试 |
| `AC-05` | 原理图体检（`$2N*` / BOM 隐藏 `Value` 拆行 / 7 类叠撞） | 准确检出未命名网络、跨页同料号不同 `Value` 拆行及图元重叠，输出规则编号与坐标 | `python -m lceda_fabgate check-sch <project>` | `src/lceda_fabgate/sch_gate.py`、`tests/test_sch_cam_smt.py` | ✅ 已落地并通过 Case 3 校验 |
| `AC-06` | CAM 级严格 DFM + 纯贴片 `CPL_SMT_ONLY` 净化 | 检出顶针/DNP 误开钢网、EP/HotRod 未分段、过孔入阻焊、底层反字、叠层非对称；输出预剔除低耐温 THT/DNP 的纯贴片 CPL | `python -m lceda_fabgate check-cam <project_or_gerber>` & `filter-cpl` | `src/lceda_fabgate/cam_dfm_gate.py`、`src/lceda_fabgate/smt_filter.py` | ✅ 已落地并通过 Case 3 PCB+Gerber+CPL 测试 |
| `AC-07` | 独立副本白名单原地修复 + 冷重开二次复核 | 不改原始主工程；在临时副本完成白名单缺陷修复，输出修复前后量化对照报告与 `CPL_SMT_ONLY.csv` | `python -m lceda_fabgate autofix <project> --out <dir>` | `src/lceda_fabgate/safe_autofix.py`、`src/lceda_fabgate/pipeline.py`、`src/lceda_fabgate/reporting.py` | ✅ 副本修复+前后对照已落地（待真实板冷重开复核） |
| `AC-08` | 至少 3 个可运行测试案例（含异常处理） | Case 1（底座 v14.1）、Case 2（风扇板 v5.0 + 缺陷对照）、Case 3（随仓公开缺陷注入套件）一键跑通并给出预期结果 | 详见 `cases/README.md` | `cases/case3_defect_injection/` + `tests/` | 🚧 Case 3 已随仓一键跑通；Case 1/2 待挂载实测 |
| `AC-09` | 多模型厂商同套样例兼容性实测矩阵 | 同一代码版本 + 同一组 3 案例，在 `≥6` 家全球模型厂商上逐项实测并留存模型版本、命令与输出日志 | 详见 `docs/multi-model-benchmark.md` | `docs/multi-model-benchmark.md` | 📋 协议已定稿 |
| `AC-10` | 开源规范、连续开发记录与演示视频 | 赛期连续 Commit、中文 README、必填话题 `#嘉立创EDA AI生态热身赛`、可访问演示视频（含异常分支处理） | Git log + 视频链接 | 根目录 + 视频平台 | 🚧 仓库已启动并留痕 |
