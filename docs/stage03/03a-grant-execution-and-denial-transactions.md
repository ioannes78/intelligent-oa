# 03‑A：授权执行与拒绝审计的事务边界

本批复用固定 03‑A 分支与一次性 PostgreSQL 环境，只用合成数据。与前批的[决定日志](03a-native-transaction-guards.md)及[审计排队同键竞争](03a-queue-contention-and-directory-expiry.md)分别取证。仍无生产入口、Worker、真实治理或正式角色。

## PM‑08：授权执行候选

**`PASS-LIMITED`：PostgreSQL 17.12 定向 3/3，原样迁移 V001–V011 11/11，清理通过。** [执行 IT](../../apps/oa-server/oa-bootstrap/src/test/java/internal/intelligentoa/authorization/Pm08GrantExecutionPostgresIT.java)连接实际执行事务、授权事实、收据和关键审计适配：无批准即 `ACCESS_DENIED` 且无变更；激活提交 `ACTIVE v0`、epoch `9→10`，撤销提交 `REVOKED v1`、epoch `10→11`，独立连接在提交前见旧状态、提交后见执行日志、授权、epoch、审计与收据，原激活收据仍为 `ACTIVE v0`。独立连接锁住账号行时，V011 真正返回 JDBC SQLSTATE `55P03`，已经暂存的执行日志、授权、epoch 全部回滚，未调用收据及 Outbox。没有走 HTTP 错误映射。

报告 `pm08-native-execution-01/result.json` SHA‑256 `4363b6e438bd28bae604934d9e6be2908771a993fb51bab33d7db4bfea81649a`，回环 `verify-full`；会话、治理、理由和 Outbox 确认为合成端口，未持久化或投递 Outbox，也未启用发放／撤销入口。

## PM‑55：拒绝后的独立事务

**`PASS-LIMITED`：PostgreSQL 17.12 定向 5/5，既有拒绝边界 21/21，持久边界静态 3/3；V001–V016 原样迁移 16/16，清理通过。** [独立事务 IT](../../apps/oa-server/oa-bootstrap/src/test/java/internal/intelligentoa/audit/AuditAccessDenialPostgresIT.java)确认业务连接回滚并物理关闭后，才由另一 PID、另一事务写临时探针；读与导出拒绝各成功一次。真实 `23505` 及端口返回 0 或 2 时，探针回滚，只触发一次固定健康信号。健康回调抛错也不改变原 `ACCESS_DENIED`。业务 epoch 回到原值，队列／审计／尝试三表均无变更，另租户或无绑定均不可见；验证了协议状态映射，未经过 HTTP 流量。

脱敏 `pm55-native-denial-jdbc-01/result.json` SHA‑256 `023e8d5b092ed41949d64bc2b68534e8d2f11cddb9fe53ba44d4f70e7703507f`。临时探针只存整数标记，不是拒绝审计持久化证据；两个连接使用同一个一次性非超管所有者，不验证正式角色隔离。生产 schema、ACL、告警和独立锚仍是未接项，见[持久化边界评审](03a-audit-denial-persistence-review.md)。

## 验收范围

正式 QA **0/22**，`C-OCI-01 BLOCKED`；[真实来源与角色](03a-remaining-inputs.md)仍逐项确认。未开放正式业务入口或部署。
