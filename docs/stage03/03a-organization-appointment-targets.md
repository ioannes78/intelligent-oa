# 03‑A：组织变更目标与任职创建锚点

只用既有许可下的 PostgreSQL 回环环境和合成数据；沿用 [v12 相关证据](03a-account-impact-attempt-reauthorization.md)。本批核 JDBC 目标解析与锁，不运行组织写入、任职创建、HTTP、IdP 或正式治理。

## PM‑04 组织变更目标

**`PASS-LIMITED`：PG 17.12 4/4，原样迁移 5/5，清理通过。** [独占 IT](../../apps/oa-server/oa-bootstrap/src/test/java/internal/intelligentoa/organization/JdbcOrganizationPolicyTargetsPostgresIT.java)核公司、部门主目标取真实行归属；换父及保留原父均独立解析精确父节点。建部门要求同公司有效父节点和独立创建范围；跨公司、跨租户（含 UUID 碰撞）、停用、缺失、类型不符或缺分级均不放行。解析成功不授予写入，分类、范围和规则均为合成证据。

回环 TLS `verify-full`；脱敏报告 `pm04-native-org-targets-03/result.json` SHA‑256 `20f9c8f3065a0bb79b63dd7f58246f3316edca89f5ff614dbb19f5840016a644`。保留 `01` 测试字面量类型错误、`02` 合成规则漏 `state` 的原失败；三轮清理均通过。

## PM‑05 任职创建锚点

**`PASS-LIMITED`：PG 17.12 3/3，原样迁移 5/5，清理通过。** [独占 IT](../../apps/oa-server/oa-bootstrap/src/test/java/internal/intelligentoa/organization/JdbcAppointmentCreationTargetsPostgresIT.java)核人员、公司、部门和岗位四锚点：姐妹公司各自组合有效，混用部门或岗位及错绑租户在读取批准前被拒；批准恰好到期，或主岗标记、策略版本、主体错配，均不分类、不构造目标。独立连接实测 V005 围栏及 tenant/person/position 锁的 `55P03`；反向争抢岗位也即时失败，回滚后可重新解析。两租户任职表均为零行。主体、批准与分类均为合成端口，不证明正式任职权限。

回环 TLS `verify-full`，脱敏报告 `pm05-native-appointment-targets-01/result.json` SHA‑256 `e5f8ed80c08ab9796e6d1f439004dbdcd582f7845c37325690a8865b87e4fb1e`。

## 判定范围

正式 QA **0/22**、`C-OCI-01 BLOCKED`。实际业务来源和运行角色分别按[剩余输入](03a-remaining-inputs.md)核验。
