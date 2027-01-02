# 03-A 业务离线回归：目录会话与审计分页

本批在 `stage03/03-a-local` 上继续本地候选，不等待 PM‑01 浏览器宿主或自助恢复批准。工作树基于 `dbc636ab0974491964b2408af91d150acc8faab6`，与本轮只读核对的公开 GitHub 分支一致；保留此前未提交的升阶候选。使用合成数据和离线构建，不注册新的入口，不变更应用权限、生产源码或冻结编号，不启动 OA、IdP、数据库、浏览器或 Worker。

| 切片 | 本轮实测 | 证据边界 |
|---|---|---|
| PM‑04 目录续页 | 两项[页面控制器回归](../../apps/web/tests/pm01-page.test.mjs#L196-L274)：重复点下一页只发一个请求；切岗立即取消旧请求并清页，切岗收据不能代替资料重新读取，选岗确认后不用旧游标。旧响应即使晚到也不干扰新读取；本地退出立即清目录并拒绝后续读取。 | 合成 Fetch 与页面状态；不证明目标浏览器、实际跨公司权限或真实 OA 撤权。支撑 QA‑ORG‑06、QA‑IAM‑06 的前端切片。 |
| PM‑07 批准／拒绝 | 复跑既有[决定事务回归](../../apps/oa-server/oa-authorization/src/test/java/internal/intelligentoa/authorization/GrantReviewDecisionTransactionTest.java#L61-L128) 5/5。批准和拒绝的决定日志、收据与最小审计同事务确认；关键写入或提交失败回滚。 | 未修改决定逻辑；未证明真实上游审批、目标运行角色或 PostgreSQL 事务接线。支撑 QA‑ORG‑05、QA‑SEC‑04 的事务编排切片。 |
| PM‑55 查询续页 | 新增[分页绑定回归](../../apps/oa-server/oa-audit/src/test/java/internal/intelligentoa/audit/AuditAccessTest.java#L72-L105)。分别更换同公司任职、公司和租户；即使重新获得当前范围的精确读授权，旧游标也在查行前拒绝。原范围可继续读取，且传递 `(occurredAt, id)` 两段位置；两条合成记录使用同一时点。 | 只证明应用层绑定及传参，不证明 SQL 排序、真实 V011 历史、HTTP、导出或实际角色。支撑 QA‑ORG‑06、QA‑IAM‑06、QA‑SEC‑05 的查询切片。 |

## 构建与复跑

- [离线构建器](../../scripts/dev/stage03a-offline-build.py#L87-L115)收录 `apps/web/tests` 下所有 `*.test.mjs`，缺少任一原有必测套件则在执行构建命令前失败。为复用上一批已验证的构建方式，将 Rayon 与 libuv 工作线程分别限制为 2；补测新增套件纳入执行、普通助手文件不当作套件、缺必测项即拒绝。仅影响离线工具，不改运行配置。
- 已有缓存和私有运行副本中，进程级验证 IPv4／IPv6 套接字创建被拒。最终副本与工作树的 184 份 Java 源码／配置、15 份 Web 源码／配置逐字节一致。Maven 19/19，Java **483 通过、3 项真库测试按配置跳过**，Vue 类型检查及默认打包通过，Node **63/63**。PM‑07 决定事务 5/5、PM‑55 `AuditAccessTest` 21/21 已包含在 Java 计数内。
- 恢复／预检 **142/142**、交接 **7/7**、浏览器探针独立离线 **6/6**，冻结 35 份材料及编号映射通过。Git 外私有目录 `pm04-pm07-pm55-integrated-02/` 保存最终构建与测试报告；`-01/` 保留首轮通过的副本，仅缺 PM‑55 断言失败时的诊断文字。日志、制品和缓存不入库。
- Git 外恢复点 `stage03a-business-regression-checkpoint-v3/changes.patch` 同时保留前两轮升阶与预检改动。仅在相同且干净的 `dbc636ab` 基线上先执行 `git apply --check`；不要在现有工作树重复应用。

**未变更门禁：** [正式 QA](03a-qa-evidence.md) **0/22，22/22 `NOT-RUN`**，`C-OCI-01 BLOCKED`。PM‑01 浏览器、自助恢复与业务真实联调仍按[剩余输入](03a-remaining-inputs.md)独立安排；历史送签样表不是本地合成开发前置，不以其替代运行授权。
