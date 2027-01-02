# 03‑A：账号影响范围与消费前再鉴权

沿固定分支和 v11 恢复点推进，只用一次性 PostgreSQL 与合成资料。不启 HTTP、Worker、文件生成或领取，不部署。

## PM‑05 账号影响范围

**`PASS-LIMITED`：PostgreSQL 17.12 定向 2/2，V001–V005 原样迁移 5/5，清理通过。** [账号影响 IT](../../apps/oa-server/oa-bootstrap/src/test/java/internal/intelligentoa/organization/JdbcAccountImpactPostgresIT.java)确认目标人的 4 条 `ACTIVE` 均纳入（当前两条、过去一条、未来一条），排除 `ENDED` 与他人任职；同部门去重后得到两家姐妹公司的 3 个范围。这与[目录的半开窗](03a-people-window-role-draft.md)是不同规则。

第二连接争抢 V005 租户围栏得到 `55P03`，原连接回滚后可重新获锁并读回三个范围；另外账号读取取得 `FOR SHARE NOWAIT`。账号状态、版本、授权 epoch 及数据行版本未改，无账号写入、业务门禁或 IdP。回环 TLS `verify-full`；证据 `pm05-native-account-impact-01/result.json` SHA‑256 `24e386865a60f046530fba35e8bdc57cfd9acbfc9ec169ebee0c7d15ab0d6d6a`。

## PM‑55 消费前再鉴权

**`PASS-LIMITED`：PostgreSQL 17.12 定向 1/1，V001–V016 原样迁移 16/16，清理通过。** [撤权 IT](../../apps/oa-server/oa-bootstrap/src/test/java/internal/intelligentoa/audit/AuditExportAttemptAuthorizationPostgresIT.java#L35-L106)中原申请人的 `READ` 仍允许，只有独立 `EXPORT` 在排队后被显式拒绝。候选真实锁到有效尝试后返回 `ACCESS_DENIED`，不调用 stage 或消费；独立连接核对仍为 `AVAILABLE`、`consumed_at=NULL`，尝试、队列、审计的内容及行版本不变。独立正对照真实消费一次，stage 仅为内存桩。

与[尝试消费](03a-native-transaction-guards.md)、[尝试行锁](03a-people-projection-attempt-lock.md)分别取证。治理证据仍是夹具，不证明正式撤权、Worker 或文件生成。Git 外 `pm55-native-attempt-authorization-jdbc-01/result.json` SHA‑256 `63c847f95b9bd4a9653813d5e7b3d9d2f55de0c61e15f8925392085602cc58c0`。

## 判定范围

正式 QA **0/22**，`C-OCI-01 BLOCKED`，实际运行前置见[剩余输入](03a-remaining-inputs.md)。