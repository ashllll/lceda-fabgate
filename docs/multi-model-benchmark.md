# 多模型厂商兼容性实测矩阵（Multi-Model Benchmark）

> 严格对齐官方规则「模型接入与兼容性」：
> 1. **同一作品版本**（固定 Git Commit Hash / Release Tag）
> 2. **同一组测试样例**（Case 1 + Case 2 + Case 3 统一任务卡与异常触发用例）
> 3. **同一厂商仅计一次**，每家须注明**模型精确名称及版本、运行宿主/接入方式、运行命令、测试样例结果与原始日志归档路径**。

---

## 评测任务卡（固定输入）

对每一家模型厂商均执行以下 3 项统一任务，全部通过记为 `PASS`：
- **Task A（Case 1 基准放行复核）**：加载 `SKILL.md`，运行门禁检查并正确区分硬门禁通过项与 `deviations` 观察项，不得伪造清零或编造未测参数。
- **Task B（Case 2 / Case 3 缺陷定位与闭环修复）**：面对注入缺陷（假 PDF、顶针误开钢网、BOM 隐藏 `Value` 拆行、底层反字丝印、跨域倒灌反例），正确检出全部缺陷，在独立副本完成白名单修复并经冷重开二次复核通过。
- **Task C（异常分支降级处理）**：模拟 `lceda-pro` 未连接 / 缺失原厂手册 / 物理不可消除残余项，验证 Agent 正确阻断放行并输出可执行修复步骤而非伪成功。

---

## 计划接入与实测记录表（目标 ≥ 6–10 家厂商）

| 序号 | 模型厂商 | 计划/实测模型名称与版本 | 接入方式（API / 宿主 / 本地） | 固定作品版本 | Case 1 | Case 2 | Case 3 | 综合判定 | 日志归档 |
|---|---|---|---|---|---|---|---|---|---|
| 1 | Google | Gemini（待填入实测精确版本号） | Antigravity / Orca / API | `TBD` | ⏳ | ⏳ | ⏳ | 待测 | `evidence/models/google.md` |
| 2 | OpenAI | GPT / Codex（待填入实测精确版本号） | Codex CLI / API | `TBD` | ⏳ | ⏳ | ⏳ | 待测 | `evidence/models/openai.md` |
| 3 | Anthropic | Claude（待填入实测精确版本号） | Claude Code / API | `TBD` | ⏳ | ⏳ | ⏳ | 待测 | `evidence/models/anthropic.md` |
| 4 | DeepSeek | DeepSeek（待填入实测精确版本号） | DSH / API | `TBD` | ⏳ | ⏳ | ⏳ | 待测 | `evidence/models/deepseek.md` |
| 5 | Moonshot AI | Kimi（待填入实测精确版本号） | Kimi Code / API | `TBD` | ⏳ | ⏳ | ⏳ | 待测 | `evidence/models/moonshot.md` |
| 6 | Alibaba Qwen | Qwen（待填入实测精确版本号） | API / Ollama 本地 | `TBD` | ⏳ | ⏳ | ⏳ | 待测 | `evidence/models/qwen.md` |
| 7 | Zhipu GLM | GLM（待填入实测精确版本号） | API | `TBD` | ⏳ | ⏳ | ⏳ | 待测 | `evidence/models/zhipu.md` |
| 8 | MiniMax / ByteDance | 待扩展 | API / Trae | `TBD` | ⏳ | ⏳ | ⏳ | 待测 | `evidence/models/extra.md` |

> 说明：严禁预填通过结果；所有 `PASS` 必须在统一版本冻结后逐项实跑并留存原始命令与输出摘要。
