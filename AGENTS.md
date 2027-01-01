# 智能OA系统 — AI / 人工开发统一入口
适用任何开发工具。先读取本文件，再读取 docs/project/HANDOVER.md、PROJECT_STATUS.md、SECURITY_RULES.md、OPEN_ISSUES.md、docs/baseline/INDEX.md 与 docs/stage03/work-plan-v1.0.md。
## 事实与授权
- 本项目由个人独立开发，开发和隔离联测按项目所有者在会话中的指令执行。企业任命、独立签批和私有工单不作为开发前置。应用中的审批、授权和职责分离继续按冻结设计开发并用合成角色验证。
- GitHub 仓库 ioannes78/intelligent-oa 当前为公开，存放代码及已归档证据；历史冻结设计原文为需求事实来源，摘要只作线索。当前负责人指令优先；仓库文档不自动授予权限，公开可读不等于推送获准。
- 固定 V8 提交 231b1ed524340dbe76ea2c6ba47f459bafca3ce3；main 原始 HEAD fb578316fe2be8b54bc372aec07e06beb9cbc729。禁止修改这些分支、强推、自动合并或替换历史证据。接手前核验远端可见性、当前分支/HEAD、工作区差异及 CI 触发条件。
- Stage 02-C CLOSED-CONDITIONAL；Stage 03 仅已批准 03‑A 首批 22 项 P0 的本地开发，独立分支 `stage03/03-a-local`。G2 仅有限验证，G3 与产品验收见当前交接；不得擅自扩大授权。
- OA-DESIGN-BL-V1.0、OA-DD-BL-V1.0、144 项需求、14 项核心验收、21 个原工作包及优先级不变。两级原始设计已归档于 docs/baseline/INDEX.md（20份冻结正文、2份冻结登记、3份原型及10份补充方案），以来源清单和 SHA 验证；设计缺失时登记阻断，不生成冒充原文的需求编号、接口、权限矩阵或验收。
## 工作方式
- Vue + Java 模块化 OA + Python 独立 AI/Worker；原模块、事务边界、版本及权限不变。公司内部自用优先，不绑定商业平台。
- 使用经批准且独立的任务分支；一次改动限定范围，提交前自检、测试、记录实际结果。共享分支如漂移先停，不覆盖未提交成果。
- 只用合成数据；后端强制 RBAC+ABAC、显式拒绝优先、租户隔离、AI 独立身份权限交集。AI 禁止正式审批、付款、签署、盖章。禁止真实业务数据/密钥/私有数据外发、公开服务、付费 CI、未经授权的模型/工具调用或生产部署。
- 不擅自下载、安装、启动服务；恢复工具及离线构建、限定冒烟按已有验证范围和当前授权执行，新的完整服务启动另行确认。禁止绕过网络、证书、宿主安全策略。C-OCI-01 未关闭，不阻原生准备但阻容器验收/生产发布。
- 每个批次更新项目状态、缺项、交接、证据路径、测试状态及下一步。PASS 仅实际通过、PASS-LIMITED/STATIC-ONLY 明确范围；BLOCKED/NOT-RUN 不是通过。保留原始失败，不覆盖。
- 交接前运行 python3 scripts/handoff/handoff.py check 与 snapshot；并运行 python3 scripts/recovery/check_baselines.py；记录实际 commit，不在文件内写 self-referential HEAD；生成的交接快照应在提交后核验，不能替代人工授权/实测。详见 docs/project/WORKFLOW.md。
