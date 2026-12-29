# 跨 AI 开发协作、项目知识持久化及自动交接机制 V1.0
实施日期：2026-12-30；管理编号 XAI-01（独立 03-0 前置，不占原21包、不变更两级冻结设计）。
## 实施内容及验收
| 项目 | 实施结果 |
|---|---|
| XAI-01.1 基线隔离 | 私库只读核验：main fb578316fe2be8b54bc372aec07e06beb9cbc729；V8 231b1ed524340dbe76ea2c6ba47f459bafca3ce3；178 blob，原 V8 ZIP SHA-256 62cc5f7d08ca7913d5940538030e900947150d5c0625aba64628f3869301b05f 复算一致 |
| XAI-01.2 统一 AI 入口 | AGENTS.md、CLAUDE.md、GEMINI.md（后两者为显式阅读入口，不保证第三方客户端自动加载） |
| XAI-01.3 知识管理 | 归档现有 Stage 03 V1.0 可读文本（提取文本+末尾换行，与保存大小42515字节一致；未做源文件字节级恢复校验）、历史交接副本；批准范围摘要；冻结设计缺项索引 |
| XAI-01.4 工程治理 | 状态、缺项、路线、安全、交接、分支及测试记录；原设计及 21包不得改号 |
| XAI-01.5 自动交接 | Python3 标准库 check/environment/snapshot；只读、本地 stdout；快照校验基线 tree/祖先、本地 Git 状态，不读取凭据及内容，无网络或安装 |
| XAI-01.6 测试 | qa/handoff/test_handoff.py 六项实际通过（正常/缺项/非法状态/无进程环境盘点/无Git阻断/实际临时Git含脏状态与错误tree），V8+增量离线文件检查 PASS |
| XAI-01.7 环境 | 只读存在性：git/python3/java/node/npm/tesseract/pdftoppm 存在；javac/mvn/psql/pg_config/docker/podman/runc 未在 PATH 中；npm lock 存在，临时复本无 node_modules 与 Python venv；完整工具和实际运行验收 NOT-RUN |
| XAI-01.8 同步 | 使用独立 cross-ai-handover-v1 分支，固定 V8 为单亲本；不变更 main 与 V8；实际远端 HEAD、tree SHA 见完成后的 Git 记录和执行回执；不创建 CI、PR、Release |
## 限制
- 本次资料检索未找到五份总体设计、15份详细设计及原144项/21包逐项原文；不能宣告全量知识归档完成，XAI-DOC-01—03 继续 BLOCKED。即使用户提供原件仍要核验版本及审核状态。可读方案不是冻结设计。
- 仅有限静态秘密模式初筛，无匹配；不是完整安全扫描。无真实业务数据、外部 AI 调用、付费模型、安装、启动服务或正式业务编码。
- 外部 AI 实际接手、完整原生环境自动安装与启动停止、容器验收、产品验收未执行；不是端到端 AI 协作或一键全栈复现验收。C-OCI-01 保持 BLOCKED。
- 阶段决议：本次为已批准工程管理任务的增量实现，不意味着 Stage 03 总方案批准、G1/G2 通过或正式编码授权。
## 交接
新 AI 首先读取根 AGENTS.md 和 docs/project/HANDOVER.md，核验远端后按 docs/project/WORKFLOW.md 执行。设计补齐、Stage 03 方案审批和 G1/G2 仍是下一步。
