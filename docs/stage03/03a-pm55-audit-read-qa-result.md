# 03‑A｜PM‑55 单公司审计只读正式 QA 切片

**`EXECUTED-PASS`（切片）；`PASS-LIMITED`（范围）；整项 `NOT-RUN`。** 复测 **19/19**：3 组环境／历史、6 组 ACL／RLS、10 组 HTTPS 和池断言。归入原 QA‑ORG‑01/06/07/14、QA‑IAM‑05/06、QA‑SEC‑04/05；不关闭其中任何一项。与 PM‑04 切片合计，11 个原编号有正式增量证据，另 11 个尚无正式切片执行；整项仍 **0/22**。

## 环境与事实来源

- `stage03/03-a-local` 固定基点 `dbc636ab0974491964b2408af91d150acc8faab6`，复用 [v14 候选及检查点](03a-replay-admission-regression.md#累计离线回归与验收)；JAR SHA‑256 `d386407d68f2875932481d4648baae6153cda14f70beb85d4d38f29a9d667741`，117 个生产源码与 POM 输入一致。探针编译到实例临时目录；没有重打包、修改默认路由、ACL 迁移或生产代码。
- PostgreSQL 17.12 V001–V012、Keycloak 26.8.4 与实际 `LabApplication`；随机端口仅 IPv4 回环，HTTPS/JDBC 验证证书和名称。两名合成人员各用真实授权码/S256 获取令牌；OA 走实际验签、实时内省、选岗请求与独立资料读回。两个 Boot 上下文分别按固定租户配置，使用同一个独立业务投影池；不代表单实例多租户路由，也不把跨实例游标拒绝单独视为租户绑定证明。
- 复用 [V011 历史验证器](../../db/verification/stage03a_grant_execution_audit.sql#L115-L165)生成历史，只在临时副本把第一事务改为提交，启用已有 V012 验证分支，第二事务仍回滚。主公司有发放、撤销两条真实追加；异租户复用公司和事件 ID，但只含自身发放事件；姐妹公司无这些历史。查询不靠手填审计行，也不开放 PM‑08。
- [合成授权与权限配置](../../evidence/stage03a-cloud/reproduction/PM-55-live-read/fixture.sql)按租户、公司、账号、任职、R19、`audit.read`、S2 固定字段、查询窗和授权有效窗限定；审批身份与受益人分离。`pm55_reader` 不是迁移角色、`oa_runtime`、超级用户或 `BYPASSRLS`；它只调用固定投影并读取实际选岗与测试授权所需字段。PostgreSQL 行锁所需的列级 `UPDATE` 权由 RLS 禁止实际写入，已实测身份行写入拒绝。独立 `pm55_governor` 在相同 tenant fence 内提交测试授权变更，不是产品授权写入口。

## 可复核结果

| 增量 | 实际结果 |
|---|---|
| 身份与选岗 | 未选岗 `403 CONTEXT_INVALID`，未命中投影。两名合成人都实际选岗并独立读回。 |
| 当前公司与时间窗 | 页长 1 首续页只含发放／撤销；每行四字段 `id/action/outcome/occurredAt`，无总数等额外数据，`Cache-Control: no-store`。下界事件可见，上界事件排除。 |
| 两个隔离对照 | 姐妹公司实际切岗后获准新查询为空，旧游标拒绝，切回后仍无效。异租户读其自身复用 ID 的历史，不见主租户撤销行；在主配置下请求拒绝，也不能用主配置的游标续页。 |
| 撤权与显式拒绝 | 两种变更分别提交，续页均 `403 ACCESS_DENIED`，固定投影调用数不变；新修订重新授予后旧游标 `400 INVALID_REQUEST`，新首页可读。拒绝持久化未接，仅记录未确认探针，不当作留存。 |
| 角色与清理 | 6 组拒绝：底表读、审计追加、治理修改、切换迁移角色、私有人员字段、用锁权限写身份行。成功及拒绝后复用同一物理 JDBC 连接，无租户会话残留；导出路由 `404`。两轮均确认临时实例和监听清理；临时令牌、口令与原始响应未保留。 |

首轮 ACL 断言只匹配 `permission denied`，到 RLS 拒绝项中止，未进入 Boot/HTTPS。修正执行器以 `42501` 和 RLS 诊断共同判定，不改夹具 ACL 或生产代码。首轮及复测的脱敏明细与宿主专用执行器仅留原工作区，不随 Git 交接；应用适配见 [只读端口](../../evidence/stage03a-cloud/reproduction/PM-55-live-read/Pm55DisposableRead.java)、[HTTPS 探针](../../evidence/stage03a-cloud/reproduction/PM-55-live-read/Pm55Https.java)。

不覆盖实际运维角色、生产治理、持久拒绝留存、独立锚、导出排队／生成／领取或 Chrome。下一步按 [PM‑07 合成矩阵](03a-pm07-pm55-synthetic-qa-cases.md)接决定、受控理由、真实收据和关键审计同一事务；不因查询通过开启任何导出环节。`C-OCI-01 BLOCKED` 与生产默认关闭不变。
