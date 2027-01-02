# 03‑A 并行验证：授权决定与审计查询

本批沿用 `stage03/03-a-local` 的未提交候选，起始 HEAD 与只读核对的远端均为 `dbc636ab0974491964b2408af91d150acc8faab6`。两项只使用合成数据，不接真实治理、任职或运行角色，不等待 Chrome；不改变冻结设计、默认开关或 22 项产品 QA。

## PM‑07：批准与拒绝的 HTTP 接线

**`PASS-LIMITED`：定向 Maven 11/11（既有 5 项、新增 6 项），0 失败、0 跳过。** 私有副本执行 `mvn -o -B -ntp -s <settings> -Dmaven.repo.local=<m2> -pl oa-bootstrap -am -Dtest=Pm07GrantDecisionRegistrationTest -Dsurefire.failIfNoSpecifiedTests=false test`，IPv4/IPv6 套接字均先证实被禁用；Git 外 `pm07-policy-mvc.NHnYcG/maven.log` SHA‑256 `65b29f0a2f9c051c8c6dbcf01a3818dc6b642d67a3a743b9227af20bba75686c`。

[注册回归](../../apps/oa-server/oa-bootstrap/src/test/java/internal/intelligentoa/bootstrap/pm01/Pm07GrantDecisionRegistrationTest.java#L101-L145)用命名测试端口接 [实际决定事务与资格门禁](../../apps/oa-server/oa-bootstrap/src/test/java/internal/intelligentoa/authorization/Pm07GrantDecisionFixture.java#L61-L87)，另经实际当前任职适配读取 JDBC 代理返回的合成数据。核对批准和拒绝的独立动作、组织管理员不能默认决定、申请人回避、显式拒绝、提交前第二次读取时任职失效。成功时只返回 `decisionRef`，此前确认决定、收据和最小审计；无权时不返回决定数据或版本冲突细节。该模型不执行 SQL 或持久化理由、收据及审计。

## PM‑55：当前公司审计查询的 PostgreSQL 接线

**`PASS-LIMITED`：真库 MockMvc 5/5（0 失败、0 跳过），V001–V012 迁移 12/12，清理通过。** [显式启用的 IT](../../apps/oa-server/oa-bootstrap/src/test/java/internal/intelligentoa/bootstrap/pm01/Pm55PostgresQueryIT.java)连实际查询适配、`AuditAccess`、单连接 Hikari 与 PostgreSQL 17.12 V012 固定查询；JDBC 仅 IPv4 回环 `verify-full`，迁移走私有 Unix socket。认证、当前任职及治理规则是合成测试来源；只在一次性库中额外配置投影权限和一张合成授权表，未改生产迁移。

- [V011 验证器](../../db/verification/stage03a_grant_execution_audit.sql)在一次性副本中提交真实追加函数生成的合成发放／撤销事件，两页回读成功；另用 [V012 验证器](../../db/verification/stage03a_audit_grant_read_projection.sql#L90-L169)植入同微秒、UUID 跨最高位的投影边界行，验证数据库与 Java 的排序一致。后者不证明写入链；前者不证明运行了 PM‑08 应用。响应仅四个行字段 `id/action/outcome/occurredAt`。
- 撤权和显式拒绝均为 `403`，不调用行投影。以新授权修订重新授予后，旧游标仍 `400`，新查询可分页。换公司／租户后旧游标 `400`，各自的新查询只读本范围的行。导出 POST `404`。成功页归还连接后，无租户标签残留。
- 无／错数据库租户标签触发 `42501`。独立只读角色的基础表直读、删除、追加函数、改授权表及切换所有者均被拒；原 `oa_runtime` 的投影执行与审计表直读也被拒。拒绝审计为测试回调，不写事件；这不是独立安全审计的验收。
- Git 外复跑：`python3 -B /work/oa-stage03a-offline/run-pm55-native-query.py --approved-disposable-pg17 --run-id <新编号>`。首轮退出 `0`；脱敏 `pm55-native-01/result.json` SHA‑256 `c18dfb784a3cc9b8ccedf574fd02d3608db9f30a8500286551651c8edc368f48`，含 205 份输入清单摘要、原始及派生 SQL 摘要和试验用例结果。临时监听、套接字、数据库及 TLS 材料已清理；未监听 OA HTTP、运行真实 IdP、独立审计锚或执行导出。

## 判定范围

本页保留前批结果；已有决定可见性与排队事务另见[后续并行验证](03a-queue-and-history-verification.md)，不合并为正式验收。

- PM‑07 的批准／拒绝与 PM‑08 的发放／撤销不是同一操作。请求经默认关闭的 MVC 候选，只在测试配置里接命名端口；真实治理、受控理由、结果可见性、写入角色及持久事务仍需独立证据。
- PM‑55 真库联调只针对 `audit.read` 的当前公司固定投影。合成 V011 事实不证明实际历史获准；测试专用函数连接角色不是生产运行角色，租户 GUC 不是鉴权。MockMvc 不经过应用网络监听或真实 IdP；不装配查询以外的入口。
- [剩余输入](03a-remaining-inputs.md)分别追踪 PM‑04 实际组织只读、PM‑07 决定、PM‑55 查询和导出。先接输入齐备的一线；1 个环节通过不替代下一环节。正式 QA **0/22**，`C-OCI-01 BLOCKED`。
