# 03‑A JDBC 回环实测（2026-12-31）

`jdbc-batch-01` **3/3 真库用例通过，13/13 计划步骤通过**，运行与清理耗时 14.66 秒。经负责人单独授权，复用已签核 PostgreSQL 17.12 Debian 12 制品和 Maven 缓存，源码与最近一次禁网构建逐文件一致。独立两库，仅一个本机 `127.0.0.1` 非默认端口，初始化和迁移使用私有 Unix socket；运行者分别以两种最小测试身份直连，无共享 owner 池。仅合成数据，未启动 OA、Keycloak、浏览器或 Worker；无新下载、安装、推送或部署。

| 隔离库 | 前置 | 实测 | 结果 |
|---|---|---|---|
| `oa_stage03a_fence_fixture` | 专用非超管 `oa_fence_owner` 迁 V001–V007 | [双连接围栏](../../apps/oa-server/oa-bootstrap/src/test/java/internal/intelligentoa/bootstrap/OrganizationPolicyFenceLiveTest.java)：不同 PID、共享/互斥锁、V005 触发器争用、他租户及未绑定不可见、提交/回滚释放；选岗锁争用阻止进入策略、收据和审计，并核无部分写入。 | 2/2，通过 |
| `oa_stage03a_pool_fixture` | 独立 `oa_pool_fixture_owner` 迁 V001–V003 并加载身份合成数据；用 `oa_runtime` 直连 | [Hikari 池](../../apps/oa-server/oa-bootstrap/src/test/java/internal/intelligentoa/bootstrap/pm01/Pm01PoolLiveTest.java)：单物理后端跨租户复用，实际角色检查、提交/回滚之后自动提交和隔离级别恢复、无租户上下文且不可读、两个租户交替仍隔离。 | 1/1，通过 |

**取证和清理。** 汇总 `jdbc-batch-01/result.json` SHA‑256 `7c80f120dfa1004a3fd397f0ed1d279e085925f26c4f203583e31cd1ef0d393d`；计划 SHA‑256 `a4648f6f51ca6d7b9a8807563893b830eb01230148e6c45879df141201178022`。JUnit 两报告匹配精确方法、无失败和跳过；原始日志和逐文件摘要留在 Git 外。已确认 PostgreSQL 停止、临时集群和 socket 被删除且端口已关闭；未保留凭据。此前 [SQL 单独批次 44/44](03a-db-verification-result.md) 证据仍独立有效。

**未覆盖。** 本轮不是 OA/Keycloak/浏览器联调，不证明真实登录、跨公司规则、应用池配置部署、多租户业务 API 或字段隔离已就绪。PM-07/PM-55 新候选未做真库事务，实际应用最小角色、批准来源、独立锚及 Worker 未验收。[22 项产品 QA](03a-qa-evidence.md) 仍全数 `NOT-RUN`，`C-OCI-01 BLOCKED` 不变；本次授权不外延到其他服务或下一次启动。
