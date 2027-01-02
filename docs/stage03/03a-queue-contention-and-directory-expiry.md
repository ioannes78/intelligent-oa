# 03‑A：导出排队同键竞争与目录令牌到期

从[排队和历史可见性](03a-queue-and-history-verification.md)、[尝试消费、决定日志与目录响应](03a-native-transaction-guards.md)的证据继续。本批使用合成输入，不启动浏览器、HTTP 服务或 Worker，不生成文件或使用实际业务角色。

## PM‑55 同键竞争

**`PASS-LIMITED`：PostgreSQL 17.12 定向 JDBC 1/1，V001–V016 原样迁移 16/16，清理通过。** [独占 IT](../../apps/oa-server/oa-bootstrap/src/test/java/internal/intelligentoa/audit/AuditExportQueueContentionPostgresIT.java)验证两个独立事务同时争用同一租户／账号／任职的幂等键：第二连接不等待并得到 `55P03`/`DEPENDENCY_UNAVAILABLE`，写事务仍未提交；提交后独立连接见一条队列和一条关键审计，未见尝试消费行；随后缺独立可见性时拒绝重放，具备精确可见性时返回原作业，重授权四次但队列插入和关键追加各一次、行内容未变。它和提交后顺序重试、V014 审计锁回滚及 V016 消费是不同场景。数据库测试角色只用于一次性合成环境，不是正式应用角色。

脱敏报告 `pm55-native-queue-contention-race-01/result.json` SHA‑256 `6a632a39a97534fa8ee5c2969746899870094006f433c612cbac89c7bb35f4a0`；runner SHA‑256 `4689f1c643d9adc98735b9fb4c0bf5b8c68d813f696143085d4c60c47f3a51c1`。

## PM‑04 令牌到期

**`PASS-LIMITED`：禁网 Maven 9/9，零失败、错误或跳过。** [PM‑04 控制器测试](../../apps/oa-server/oa-bootstrap/src/test/java/internal/intelligentoa/bootstrap/pm01/DirectoryOrgReadControllerTest.java#L247-L303)以可控时钟验证：续页内省返回 `active=true` 但旧 bearer 恰好到达 `exp` 时，响应为 `401 AUTH_REQUIRED`，不读组织端口、不返回数据或游标；同一会话的新签名 bearer 使用原游标得到 `200`。该测试未启动服务或浏览器；既有真库目录与围栏证据不被替代。

构建从固定 v7 快照和独占 PM‑04 测试组成，Git 外补丁 SHA‑256 `638ba9058d152aeb9aa4658aefc777f58ff8197c09af825a9213a270cc8504ac`，日志位于 `pm04-org-expiry-adapter.evTt1u68/maven.log`。不重复验证目录 SQL、撤权、会话退出或 Chrome；使用合成控制时钟和签名令牌，不启动新的 IdP。

## 未放行项

正式验收 **0/22**，`C-OCI-01 BLOCKED`。生产来源与最小角色按[剩余输入](03a-remaining-inputs.md)逐项核验。本批不验证生成、领取、真实角色、外部审计锚或实际身份提供方性能。
