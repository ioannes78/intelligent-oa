# 最新跨 AI 交接入口 V1.1
- 私库 ioannes78/intelligent-oa；交接分支 cross-ai-handover-v1，实际 HEAD 由 Git 或远端读取，不能用本文猜测；原 V8 231b1ed524340dbe76ea2c6ba47f459bafca3ce3 固定不变；main fb578316fe2be8b54bc372aec07e06beb9cbc729 未改。
- 原设计现已完整归档 [索引](../baseline/INDEX.md)。20份冻结正文、2份冻结记录、3原型及10补充方案；设计引用权限/读取口径以原版为准。先读 AGENTS.md、PROJECT_STATUS/state、SECURITY_RULES、OPEN_ISSUES、WORKFLOW，核验原文。
- 运行 python3 scripts/handoff/handoff.py check、environment、snapshot（本地只读），再运行 python3 scripts/recovery/check_baselines.py。新环境按 ENVIRONMENT.md 进行离线核验及恢复；需要原制品与缓存，未授权不得下载或外发。
- 本轮已在新的本地工作副本恢复实际Git对象与196原文件，35份制品全部匹配；Java/Vue/Python离线构建与合成HTTP/Worker冒烟通过。完整生产依赖锁/SBOM、完整服务运行与容器未本轮通过。严禁将历史PoC与恢复检查当产品验收。
- 下一步：审批Stage03方案和03-A原工作包的精确实施映射；当前不启动正式业务编码。未创建 stage03-foundation。将来经授权从含本报告的固定提交建开发分支，禁止从main开发、覆盖V8或自动合并。
- 真实外部AI需由用户授权私库及数据范围后，执行上述只读检查。无须分享密码/Token；该步尚未实际运行。
