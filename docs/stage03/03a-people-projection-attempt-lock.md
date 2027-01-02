# 03‑A：人员最小投影与尝试行锁

在固定分支和 v9 恢复点上继续独立验证。只用已获准的一次性回环环境和合成资料，不运行真实治理、正式连接角色、业务 HTTP、Worker、文件生成或领取。

## PM‑05 人员最小投影

**`PASS-LIMITED`：PostgreSQL 17.12 定向 JDBC 3/3，零失败、错误或跳过。** [实际受限 JDBC](../../apps/oa-server/oa-bootstrap/src/test/java/internal/intelligentoa/organization/JdbcRestrictedPeoplePostgresIT.java)在 `READ COMMITTED` 只读事务中先过滤再分页，三条有效同公司但不在白名单的任职不占分页名额，首／续／末页分别为 2／2／0；扩大白名单的正对照为 7 行。两页数据库列类型只有 `smallint, uuid, varchar`。保持同一组可见 ID，只改变姓名白名单时，姓名数为 1／1／0；同租户姐妹公司两人均列入两张白名单，对两家公司各自查询仍只得本公司一人。

Git 外 `pm05-native-restricted-people-01/result.json` SHA‑256 `828ec7c7761e3e128abdc55b2a7b878228f2519a1cb37dd4e82e034e3437fb8c`。回环 TLS `verify-full`，清理通过；只测 JDBC 投影，不以测试白名单替代生产治理，不证明正式只读角色、真实人员来源、游标撤权或 HTTP。

## PM‑55 尝试行锁

**`PASS-LIMITED`：PostgreSQL 17.12 定向 1/1，V001–V016 原样迁移 16/16，清理通过。** [争用 IT](../../apps/oa-server/oa-bootstrap/src/test/java/internal/intelligentoa/audit/AuditExportAttemptContentionPostgresIT.java)以独立后端持同一尝试行锁：`readLocked` 返回 SQLSTATE `55P03`，`consume` 返回 `0` 且事务仍可用；`lock_timeout=0`、`statement_timeout=4s`，不是等到 `57014` 超时。释放后同一租约只消费一次，独立连接提交前读 `AVAILABLE`、提交后读 `CONSUMED`，再读无记录、再消费为 `0`，不改写队列或关键审计。

Git 外 `pm55-native-attempt-contention-jdbc-01/result.json` SHA‑256 `3527303d9cbb6f8b759e392ec94fe5aac39715d3f5b5c18e4f25febb7bfa437c`。区别于[排队同键竞争](03a-queue-contention-and-directory-expiry.md)和[执行候选尝试消费](03a-native-transaction-guards.md)，本批只验证直接 JDBC store，不签发租约、不运行 Worker、不证明受控生成或交付。

## 验收范围

正式 QA **0/22**，`C-OCI-01 BLOCKED`；[实际运行的独立前置](03a-remaining-inputs.md)不变。合成授权或一次性测试所有者不作为放行依据。
