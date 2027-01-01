# 跨 AI 协作、项目知识持久化及自动交接机制 V1.0
## 适用范围
XAI-01 是 Stage 03-0 独立工程管理增量，不修改冻结设计。不绑定 AI 平台；任何 AI 或人工只需获准访问 Git、Python3 和仓库。

各阶段默认执行 [AI 开发额度优化及高效工程执行 V1.0](AI-ENGINEERING.md)。接手先从 `handoff.py snapshot` 获取当前任务、下一步和规则入口，再按影响范围阅读和验证。
## 接手
1. 核对仓库当前可见性、远端分支、固定提交和 CI 触发。当前 `ioannes78/intelligent-oa` 为公开仓库；只读可见不授予写入权限，只同步已获准公开的源码与脱敏资料。禁止外部 AI 未经企业授权获取项目数据；不要复制个人 token。
2. 以指定交接提交检出独立工作副本。读取 AGENTS.md、HANDOVER 和当前任务涉及的状态、遗留、冻结条目及源证据。若远端 HEAD 与交接不一致，先停并核对。
3. 运行只读交接快照，快照会执行入口检查。单独诊断结构失败时用 `python3 scripts/handoff/handoff.py check`。新宿主或环境变化时用 `python3 scripts/handoff/handoff.py environment`，它只盘点命令、锁文件和隔离环境是否存在。输出不含远端 URL、环境变量值或修改文件内容。
4. 按 AGENTS.md 运行冻结清单校验。恢复环境时从 [环境 Runbook](ENVIRONMENT.md) 选择受影响制品及验证，遵循既有安装、网络和服务启动授权。
## 一次迭代
独立任务分支（建议 feature/<task>-<agent>）；一个写入责任者每分支。多 AI 各自工作树，不共享未提交修改；先完成模块契约及任务分界。代码变更须对应真实原需求/工作包或已批准变更，缺设计不编码。测试、审计、回滚方案及证据随提交维护；禁止自动合并或强推。
## 交接
变更前后记录范围、任务、实际命令与证据、PASS/FAIL/BLOCKED/NOT-RUN/PASS-LIMITED/PASS-STATIC-ONLY、版本、风险及后续。维护 state.json 与 HANDOVER.md；更新 OPEN_ISSUES、文档索引、测试证据；含有效凭据或真实业务数据的结果不得归档。check 只核验入口/状态结构及基线文件存在，不证明资料完整；snapshot 由本地 Git 生成 commit、tree、分支、干净状态、设计门禁和下一步，不包含自引用 commit。应在提交后运行并交给新 AI；须在推送后核验实际远端。快照 stdout 仅在获准范围内提供。外部 IDE 不保证自动读取 AGENTS.md，明确要求人工读取。
## 终止条件
发现漂移、秘密、未获授权外发、CI 触发、版本/来源不符、测试失败或 G1/G2 阻断，停止受影响操作，记录并报告；绝不通过修改门禁使其假通过。
