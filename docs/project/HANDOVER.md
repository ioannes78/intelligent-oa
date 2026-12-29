# 最新交接入口 V1.0
- 仓库：ioannes78/intelligent-oa（私有）。
- 固定 V8：231b1ed524340dbe76ea2c6ba47f459bafca3ce3，tree 8088f0e290892e65f3f48829a74da821c2030b39；main 原始 HEAD fb578316fe2be8b54bc372aec07e06beb9cbc729。
- 本次工程准备使用独立分支 cross-ai-handover-v1；实际 HEAD 由 Git 读取，不能用本文猜测。stage03-foundation 尚未创建。不得从 main 开发。
- 请先读 AGENTS.md、本目录 status/state、SECURITY_RULES.md、OPEN_ISSUES.md、WORKFLOW.md、../baseline/INDEX.md、../stage03/work-plan-v1.0.md；再按 V8 证据复核环境。
- 先运行 `python3 scripts/handoff/handoff.py check`、`python3 scripts/handoff/handoff.py environment`、`python3 scripts/handoff/handoff.py snapshot`（要求 Python3、Git；只读，输出 stdout）。报告不上传、不执行任何安装或网络请求。
- 下一步：恢复两级设计原文/工作包/需求映射，审核 Stage 03 方案，确认授权，再按 G1/G2 准入；不要在本次交接任务名义下正式业务编码。
- 当前分支仅包含独立工程准备增量；切换 AI 时明确传入该分支与实际固定 HEAD。后续正式开发分支须经批准从包含本增量的确认提交建立；不得直接合并至 main。
