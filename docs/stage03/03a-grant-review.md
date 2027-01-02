# 03-A 授权草稿与批准日志（未启用）

冻结依据：[PM-06/07/08 API](../baseline/OA-DD-BL-V1.0/DEL-11.md#L49-L53)、[候选角色与职责分离](../baseline/OA-DD-BL-V1.0/DEL-13.md#L228-L233)、[TX-01 与 TX-15](../baseline/OA-DD-BL-V1.0/DEL-12.md#L132-L153)。新增 [六项写入接口草案](../../contracts/openapi/stage03a-grant-writes.json)，[PM‑07 approve/reject](../../apps/oa-server/oa-bootstrap/src/main/java/internal/intelligentoa/bootstrap/pm01/Pm07GrantDecisionController.java) 已有默认关闭的 MVC 注册，显式启用仍要求命名运行端口且不注册草稿/执行；没有新增申请、发布或授予实现，不改变 V004 的 PM-01。草案区分审批日志的待决序号和提案版本、发放时目标不存在、撤销时精确授权行版本。理由正文是受保护输入，不是批准或内部 `reasonRef`；引用须由可信理由来源签发，未接正文存储。所有写入独立授权，禁止请求自报主体或权限，重放还须核验当前结果可见性。[静态测试](../../qa/recovery/test_stage03a_grant_contract.py) 不等同 HTTP 或持久事务测试。

[未注册 HTTP 适配](../../apps/oa-server/oa-bootstrap/src/main/java/internal/intelligentoa/bootstrap/pm01/GrantWriteHttp.java) 按六条固定路由读取有界 UTF‑8 JSON，转交已核验的人类、独立动作及窄类型输入，仅返回受控草稿/决定引用或授权状态。`policy.draft` 因未核准子类型来源，在合法输入下也返回 503，不调用写端口。授权决策与撤销的非零版本由可信端口先鉴权并检查结果可见性，不能应用或重放；版本冲突只在有权获知时对外返回。未连接当前任职/生产事务、理由库、发布、批准和 Outbox；合成端口返回不证明持久效果。

- [PM-06 草稿校验](../../apps/oa-server/oa-authorization/src/main/java/internal/intelligentoa/authorization/GrantPolicyDraft.java) 分开 `role.draft` 与 `policy.draft`。只接受七项已登记组织写动作的同公司草稿，要求当前人类任职的完整动作授权和与草稿逐项绑定的委托证据；拒绝未支持范围、复杂条件与未登记动作，不给予发布或实际操作权限。
- [PM-07/08 决策计划](../../apps/oa-server/oa-authorization/src/main/java/internal/intelligentoa/authorization/GrantReviewWorkflow.java) 仅使用已核实的上游请求，保留确切提案版本；批准或拒绝只能发生一次，执行必须引用原批准并使用不同自然人。发放要求当前合格受益人、目标授权不存在；撤销要求相同历史受益人和有效目标的确切版本，不因受益人已离任就保留授权。每一步单独校验动作、范围、委托上限和显式拒绝。
- [V008](../../db/oa/V008__stage03a_grant_approval_journal.sql) 与 [JDBC 日志适配](../../apps/oa-server/oa-authorization/src/main/java/internal/intelligentoa/authorization/JdbcGrantReviewJournal.java) 只持久化分离和顺序证据；适配只提供读取与追加已计划的批准/拒绝，不提供执行写入。V008 未向现有运行角色授权；签约的提案引用不等于已验证内容，日志也不是授权事实或独立审计锚。

## PM-06 同公司角色草稿计划（未启用）

- [角色草稿资格门禁](../../apps/oa-server/oa-authorization/src/main/java/internal/intelligentoa/authorization/LockedRoleDraftAuthority.java) 在借用的绑定租户事务里复用围栏、可信选岗和数据库时间；核同一主体、精确提案内容、独立委托和完整拒绝。畸形拒绝证据不得作为未命中放行。只返回内存计划；不分配草稿 ID、不写入、不发布、不授予权限。上游治理来源和真正写事务仍需核准并重新授权；`policy.draft` 保持关闭。

## PM-07 决策资格门禁候选（未启用）

- [决策资格适配](../../apps/oa-server/oa-authorization/src/main/java/internal/intelligentoa/authorization/LockedGrantReviewAuthority.java) 在借用的同一租户事务内，按人和任职核同公司 S2、精确上游提案、发布的审核角色及动作版本、目标角色版、独立的决策委托和完整拒绝。委托必须绑定同一主体、提案、动作和目标版，核准人不是执行本次决策的自然人；批准发放另须受益人当前合格、目标版当前发布且委托涵盖全部拟授权窗口。历史发布与历史人员归属不能支持新发放，仅可支撑核准的撤回授权或拒绝流程。
- 缺事实或显式拒绝不读决定历史；已有历史须另核当前可见性修订和半开时间窗，才可能返回版本冲突。合法待决只生成内存计划，不写日志、收据、理由或关键审计，不发放或撤销权限，也不把决定权当作历史查询权。当前端口没有治理持久实现；V008 只是历史事实，不作为独立委托、原审批有效性或权限来源。真实接线前仍须签核上游请求、发布、委托、理由/可见性、幂等与审计，验证事务内原子性、时限与相同围栏覆盖。[合成测试](../../apps/oa-server/oa-authorization/src/test/java/internal/intelligentoa/authorization/LockedGrantReviewAuthorityTest.java) 没有执行 SQL。

### PM-07 新决定事务候选（无正式运行接线）

[事务组合](../../apps/oa-server/oa-authorization/src/main/java/internal/intelligentoa/authorization/GrantReviewDecisionTransaction.java) 按围栏、租户、当前选岗顺序持锁，读取 V008 请求与 V009 精确提案；同一事务再次读取数据库时钟并复核人、决定资格、理由及版本。只在确认新决定时追加 V008 序号 1；随后同连接要求精确收据和一条关键审计，否则回滚。保护理由只用可信引用，关键审计不携带理由原文或引用；不查老收据、不重放、不执行授予或撤销。当前无理由、审批治理、收据和关键审计的真实实现或获准运行角色；[JDBC 代理回归](../../apps/oa-server/oa-authorization/src/test/java/internal/intelligentoa/authorization/GrantReviewDecisionTransactionTest.java)、[新决定的合成接线](03a-decision-audit-boundary-verification.md#L5-L9)和[已有决定的可见性验证](03a-queue-and-history-verification.md)均不代替真库写事务、真实可见性来源或独立拒绝审计。

## PM-08 版本化授权与 TX-01 候选（未启用）

- [V009](../../db/oa/V009__stage03a_versioned_grant_facts.sql) 只表示同公司 S2 人类任职授权。先固定确切提案条款再作决定；发放须连接 V008 序号 2 执行凭证，产生 `ACTIVE` 版本 0；撤销仅从版本 0 转至 `REVOKED` 版本 1，保留原批准、任职与时窗，不受受益人离任或授权已过期阻碍。全表 FORCE RLS、仅迁移所有者可访问，不改 PM-01 V004。角色发布版 UUID 是待核实引用，不证明已发布；原始所有者 SQL 本身不能保证 TX-01。
- [事务编排](../../apps/oa-server/oa-authorization/src/main/java/internal/intelligentoa/authorization/GrantExecution.java) 与 [JDBC 事实适配](../../apps/oa-server/oa-authorization/src/main/java/internal/intelligentoa/authorization/JdbcVersionedGrantStore.java) 先拿租户围栏及租户行锁，再验当前人类会话、确切提案与审批、动作及委托。成功时在一条绑定租户的连接上追加执行凭证、授予 CAS、递增租户 epoch、追加关键审计、写入本地 Outbox 及幂等收据；任一步未确认恰写一行或抛错即回滚。租户 epoch 候选上使旧选岗失效，不宣称缓存和撤权链路已验。收据按租户、账号、任职和键隔离；匹配原指令与日志后还须重新鉴权和核验结果可见性，不二次写入。
- [当前人类会话适配](../../apps/oa-server/oa-authorization/src/main/java/internal/intelligentoa/authorization/JdbcGrantHumanSession.java) 复用 PM-01 已认证人类类型和服务器 issuer→租户白名单，独立于动作授权证据；在事务内读取真实选岗、主体和 epoch。这个适配只支持持有围栏的候选事务，尚未接任何 HTTP 或运行角色。
- 权威事实的持久读取、受控理由原文服务、独立拒绝审计和 Outbox 提供者尚未装配；无运行权限、HTTP 或事件发布。不定义未经确认的 TX-01 事件。V008、V009 及其[批准日志](../../db/verification/stage03a_grant_approval_journal.sql)和[授权事实](../../db/verification/stage03a_versioned_grant_facts.sql)回滚验证器已随[独立 PostgreSQL 批次](03a-db-verification-result.md)通过；[合成双连接 JDBC 批次](03a-grant-execution-and-denial-transactions.md)已验执行日志、授权 CAS、epoch、关键审计和收据提交及审计冲突回滚；真实服务、治理、理由与 Outbox 仍未联调。

## PM-08 执行收据、理由绑定和关键审计（未启用）

- [V010](../../db/oa/V010__stage03a_grant_execution_receipts.sql) 和 [JDBC 收据适配](../../apps/oa-server/oa-authorization/src/main/java/internal/intelligentoa/authorization/JdbcGrantExecutionReceipts.java) 持久化原指令的类型化标识和对应执行效果。仅限绑定租户的迁移所有者，主键包含实际账号、任职和命令键；写时核对原批准、自然人和实际授予结果；历史读取不因后续撤销而更改。相同键不覆盖，重放仍须重新鉴权和核验结果可见性。
- 事务要求独立的受控理由来源，返回与执行人、确切提案、审批、命令和半开时窗绑定的不可变引用元数据。新执行时必须有效；重放校验其覆盖原执行时间且持有当前读取权限。无解析器或证据不匹配则拒绝。原文不进入收据、审计或 Outbox；只在所有者专用收据中引用理由。受控原文的保留和持久化仍待明确，不新增理由写入口。
- [V011](../../db/oa/V011__stage03a_grant_execution_audit.sql) 和 [JDBC 审计适配](../../apps/oa-server/oa-authorization/src/main/java/internal/intelligentoa/authorization/JdbcGrantExecutionAudit.java) 在执行凭证、授权 CAS 与 epoch 之后追加 `grant-execution-v1` 成功审计；只传已核实主体、执行标识、epoch 和服务端 trace，不传理由引用或原文。数据库从精确记录推导动作、策略版本和结果，适配要求确认恰一行。链式摘要不是独立锚点，所有者原始 SQL 也不能独立证明跨表操作都在同一事务。独立拒绝审计仍待实现。
- V010/V011 及其[收据验证器](../../db/verification/stage03a_grant_execution_receipts.sql)和[审计验证器](../../db/verification/stage03a_grant_execution_audit.sql)已在[独立 PostgreSQL 批次](03a-db-verification-result.md)通过。两适配未注册到任何运行角色或 HTTP；未装配权威证据、理由或已核准 Outbox 时继续拒绝。

## PM-08 收据前权威证据门禁（未启用）

- [证据适配](../../apps/oa-server/oa-authorization/src/main/java/internal/intelligentoa/authorization/LockedGrantAuthority.java) 在借用的租户事务中把当前任职、独立动作、同公司 S2、精确用途、执行角色及动作发布版本、目标发布版本、委托上限和原批准绑定为同一次决策。原批准必须覆盖原决定与当前执行时点，由独立自然人批准；当前拒绝证据必须完备且无匹配。委托必须自身有效并独立批准；发放时授权有效期须完全落在委托上限内，撤销仍校验动作与目标版本但不因原授权已到期而跳过撤销。目标版本不再当前发布时，只允许对经证明曾发布的历史版本走撤销候选。
- [任职 JDBC 读取](../../apps/oa-server/oa-authorization/src/main/java/internal/intelligentoa/authorization/GrantAppointmentReader.java) 只证明实际申请目标的同租户/公司人事归属；发放须受益任职当前合格，撤销保留确切历史归属。不存在不等于历史；未到起期、离任或相关主体停用不允许新发放。读取依赖 V005 围栏及先前已核实会话，对受益人及岗位行使用 `FOR SHARE NOWAIT`；不保证表级锁不等待。
- [执行与重放](../../apps/oa-server/oa-authorization/src/main/java/internal/intelligentoa/authorization/GrantExecution.java) 在读收据前统一检查当前授权、原批准和理由；重放从执行日志推导预期效果并单独核验当前可见性，再匹配收据，不读实时 grant 或重写。原批准不能用于另一目标的版本探查；已完成结果的版本冲突须先证明独立可见性。缺证据、过期、错版、超委托、显式拒绝和覆盖不全均不读收据、不写入。
- PM-07 [决策计划](../../apps/oa-server/oa-authorization/src/main/java/internal/intelligentoa/authorization/GrantReviewWorkflow.java) 在解释历史/序号前核当前动作授权和自然人分离，拒绝者不能从计划错误区分待决与已决；拒零 UUID 和不可移植的日期/精度。计划校验不替代实际 PM-07 历史可见性、理由及幂等收据端口，仍不可装配写入口。
- `LockedGrantAuthority.Source` 仍无治理发布库、独立批准/委托记录或结果可见性的真实提供者。完整拒绝集、版本真实性、独立批准状态与锁一致性必须由该提供者证明；V004、V008/V009、IdP 角色名或请求参数均不可替代。没有新增迁移、运行权限、事件或路线；PostgreSQL 与双连接锁行为 `NOT-RUN`。
