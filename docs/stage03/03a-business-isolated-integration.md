# 03-A 业务隔离联调：PM‑04 目录与 PM‑55 审计查询

本批不等 Chrome。`stage03/03-a-local` 与只读核对的公开分支均为 `dbc636ab0974491964b2408af91d150acc8faab6`，保留原未提交候选。没有改生产源码、默认开关、迁移或冻结编号；没有提交、推送、部署、触发 CI 或运行 Worker。

## PM‑04：当前候选的合成回环联调

**`PASS-LIMITED`，18/18 组，清理通过。** 复用既有 [PM‑04 受控 HTTPS 探针](../../evidence/stage03a-cloud/reproduction/PM-04-live-pool/DirectoryLoopback.java)和[固定查询 SQL](../../evidence/stage03a-cloud/reproduction/parallel-pm04/fixed-pilot.sql)。从当前经禁网构建的 OA JAR 加载实际目录控制器、认证与事务代码，核对 **116** 份生产源码和 Maven 配置与构建树一致；真实 Keycloak **26.8.4**、PostgreSQL **17.12**，仅本机回环，保留证书校验。探针用合成任职和授权夹具，不是完整 OA 服务装配或实际选岗写入。

- 同公司首页与续页 `200`，仅批准的公司／部门投影。另一租户的有效签名令牌到达固定查询，首页和旧游标均 `403`；本租户切到姐妹公司 `403`，切回后旧游标 `400`。到期、撤权或显式拒绝均阻断续页；真实 IdP 注销后原令牌 `401`，且未到 JDBC。
- 独立非所有者读角色的 6 项直接操作均被拒：公司、人员、授权、续页表直读，公司直写，切换执行角色。Hikari 单物理连接反复复用，拒绝后再借出无租户标签残留。
- Git 外 `pm04-native-fixed-result-z3_9c4fe/result.json`，SHA‑256 `67a544ef89f03fb092121fa50e83718356db08e4e63a003da0e6deb7b9144272`。前两次未通过探针分别为「假定 IdP 仅有一个监听」及「本机 Python 3.11 不支持用 `version=8` 构造 UUID」；原报告分别保存在 `pm04-native-fixed-result-xjshrp_0/`、`pm04-native-fixed-result-_wnzf07l/`，清理均通过。复跑仍拒非 IPv4 回环监听并验证所有观察到的监听关闭；UUID 按应用既定版本位生成，未改认证逻辑。没有浏览器、真实组织数据或生产授权，不把合成角色当实际运行角色。

## PM‑55：查询控制器到 JDBC 投影调用的离线回归

[MockMvc 回归](../../apps/oa-server/oa-bootstrap/src/test/java/internal/intelligentoa/bootstrap/pm01/Pm55AuditReadRegistrationTest.java#L67-L131)通过命名测试端口连接实际 `AuditAccess`、游标、租户事务及 `JdbcAuditGrantRows`；[测试夹具](../../apps/oa-server/oa-bootstrap/src/test/java/internal/intelligentoa/audit/Pm55AuditReadFixture.java#L27-L56)使用合成授权、选岗、内省和 JDBC 代理，不装配持久运行端口。

- 两条同一时点的记录分两页；[验证 JDBC 续页传入时间戳和 UUID 两段键](../../apps/oa-server/oa-bootstrap/src/test/java/internal/intelligentoa/audit/Pm55AuditReadFixture.java#L125-L140)。响应只出 `id`、`action`、`outcome`、`occurredAt` 四个行字段。
- 每页重新查当前任职和授权。撤权返回 `403 ACCESS_DENIED`；改用另一个公司且有该公司的精确新授权时，原游标仍返回 `400 INVALID_REQUEST`。两者均不准备或执行投影查询、不返回数据或游标。导出 POST 仍 `404`。
- 定向 Maven 离线禁网 **38/38**：`AuditAccessTest` 21、`JdbcAuditGrantRowsTest` 6、`AuditAccessHttpTest` 7、`Pm55AuditReadRegistrationTest` 4。JDBC 代理验证应用接线、选用固定 SQL 以及键的绑定，**不执行 PostgreSQL SQL**，不证明 RLS、真实 ACL、活跃 IdP 或目标公司实际数据。既有 V011→V012 真库投影证据是另一批，不与此拼成真实审计 HTTP 结果。

## 仍待实际运行输入

本页为前一批历史记录。PM‑07 与 PM‑55 的后续切片见[并行验证](03a-decision-audit-boundary-verification.md)；两批结果不合并为产品验收。

[剩余输入](03a-remaining-inputs.md)按切片独立确认。PM‑04 仍需实际组织主档、单公司范围、授权／撤权来源与最小运行角色；PM‑07 决定没有新的可信治理来源，本轮不再重复此前的 5/5 合成事务回归；PM‑55 真库 HTTP 仍缺可追溯的 V011 历史、授权来源和运行角色，排队／生成／领取未开放。历史企业送签资料不是本地开发前置。

[正式 QA](03a-qa-evidence.md) 仍 **0/22、22/22 `NOT-RUN`**，`C-OCI-01 BLOCKED`。未验证新 Chrome 或自助恢复。
