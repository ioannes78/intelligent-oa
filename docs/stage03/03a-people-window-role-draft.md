# 03‑A：人员任职窗口与角色草稿资格

延续 [v10 两条限定切片](03a-people-projection-attempt-lock.md)，只使用一次性环境和合成数据；不注册正式入口，不发布角色或批准，不部署。

## PM‑05 人员任职窗口

**`PASS-LIMITED`：PostgreSQL 17.12 定向 2/2，V001–V005 原样迁移 5/5，清理通过。** [独立 JDBC 用例](../../apps/oa-server/oa-bootstrap/src/test/java/internal/intelligentoa/organization/JdbcPeopleAppointmentWindowPostgresIT.java#L33-L72)用固定 UTC 微秒分别在 `from−1µs / from / to−1µs / to / to+1µs` 得到 0／2／2／1／1 条；到 `to` 时有界任职不可见，无上界任职仍可见。实库确认同一人在本公司有两条同时有效、部门和岗位均不同的任职，按人员键三页返回 2／2／0 条且该人只出现一次；主岗到期后仍靠兼岗可见，兼岗到期时消失。

只直测数据库投影和人员键，不证业务时钟、应用游标撤权、正式角色或权威人员可见性。回环 TLS `verify-full`，Git 外 `pm05-native-appointment-window-01/result.json` SHA‑256 `da135ee5517279f08d47ac5806ce9f26f994615022b607fcfc491f46cffc6833`。

## PM‑06 角色草稿资格

**`PASS-LIMITED`：禁网 Maven 25/25，零失败、错误或跳过。** [门禁测试](../../apps/oa-server/oa-authorization/src/test/java/internal/intelligentoa/authorization/LockedRoleDraftAuthorityTest.java#L146-L179)新增两组正反对照：决策时点恰逢委托到期、提案与动作能力仍有效时拒绝，换成覆盖提案的有效委托才返回内存计划（负例同时触及当前有效和覆盖提案两项，不归因于其中单项）；提案和动作能力均绑 v2 但有效委托只绑 v1 时拒绝，换成 v2 委托才返回计划。这是草稿版本，不是生产策略修订。

禁 IPv4/IPv6，日志 `pm06-role-draft-boundaries.0ZJyyECz/maven.log` SHA‑256 `6665be13e7758d5148e8c9469f0ba55978ef713c6fb2b7fa8c0b9fc2f0230ed5`。只验证 JDBC 代理与合成证据，未验证真实数据库围栏、权威委托或正式写事务；不补造 `policy.draft` 子类型，不装配发布。冻结要求与候选范围见[授权说明](03a-grant-review.md)。

## 判定范围

正式 QA **0/22**、`C-OCI-01 BLOCKED`，真实来源和角色仍按[剩余输入](03a-remaining-inputs.md)核对。