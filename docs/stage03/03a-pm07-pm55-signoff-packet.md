# 03‑A｜PM‑07 决定／PM‑55 查询与导出签核空表

**待签核，保持关闭。** 与 [PM‑04 空表](03a-pm04-signoff-packet.md) 并列，按[业务权限与审计批次](03a-final-acceptance.md#L29-L39)集中送审，但 **PM‑07 决定、PM‑55 查询、PM‑55 导出分别签**，可分别暂缓。签核仅确认输入、边界及是否可送下一道隔离验收门禁，不任命、不授 ACL、不启用入口、不授权运行或发布。仅在获准的私有治理记录回填；公开仓库不留真实人员/账号映射、业务数据、连接地址、凭据、理由正文、导出文件或原始日志。缺事实填「待建立」，缺签、版本不符或证据失效继续关闭。依[当前项目状态](../project/PROJECT_STATUS.md)及[原 QA 台账](03a-qa-evidence.md)，产品 **0/22 已验收**，G3 未关闭，`C-OCI-01 BLOCKED`。

## 1. 三张签核单：签什么，现有到哪一步

范围依据：[DEL‑11 PM‑07/08](../baseline/OA-DD-BL-V1.0/DEL-11.md#L50-L53)、[DEL‑11 PM‑55](../baseline/OA-DD-BL-V1.0/DEL-11.md#L100)、[DEL‑13 原子动作与不拼权](../baseline/OA-DD-BL-V1.0/DEL-13.md#L219-L232)、[独立审计与运维](../baseline/OA-DD-BL-V1.0/DEL-13.md#L279)。只审单租户、单公司（S2），人类入口从已核验 Bearer 和现选任职派生身份与公司，不接受客户端自报。监控、告警处置、备份及恢复不在本表内。OpenAPI 为候选契约；注册状态以控制器及[交接](../project/HANDOVER.md#L9-L15)为准。

### PM‑07｜只记录批准或拒绝

- **动作与状态：** `POST /api/v1/grant-requests/{id}/approve` → `grant.approve`；`POST /api/v1/grant-requests/{id}/reject` → `grant.reject`，分别授权。R11 须有专用批准权；R02/R03 须另行独立授权。两条 [MVC 映射](../../apps/oa-server/oa-bootstrap/src/main/java/internal/intelligentoa/bootstrap/pm01/Pm07GrantDecisionController.java#L20-L42)默认关闭，缺具名[治理端口](../../apps/oa-server/oa-bootstrap/src/main/java/internal/intelligentoa/bootstrap/pm01/Pm07GrantDecisionRuntime.java#L8-L26)不启；[新决定事务](../../apps/oa-server/oa-authorization/src/main/java/internal/intelligentoa/authorization/GrantReviewDecisionTransaction.java#L59-L99)尚未接线。不包含申请、PM‑06 草稿、角色发布或 PM‑08 执行。
- **签核输入：** 核准的上游请求、不可变提案引用/版、发放或撤销操作、目标/受益人/用途和时窗；审核角色、独立动作与目标的发布版、独立批准且绑定动作/提案/目标版的委托、有效窗及上限。决定者不是申请人、受益人或给其签发委托的批准人（按自然人，换账号/任职不算分离）。批准发放还须受益人当前合格、目标当前发布、委托覆盖拟授权全窗；历史版不能支持新发放。
- **只写一次：** 待决序号 `0`（不是提案版）只追加序号 `1`，拒绝没有可供执行的批准结果。[HTTP 契约](../../contracts/openapi/stage03a-grant-writes.json#L50-L90)拒绝理由必填、批准理由可省略；须签明省略处理及可信 `reasonRef` 绑定，不能传空值或自报引用绕过事务门禁，关键审计不收理由原文或引用。现行历史可见性独立且精确绑定；仅有权时披露版本冲突，不重放决定或返回旧收据。见[资格与治理缺口](03a-grant-review.md#L15-L22)。

### PM‑55｜查询单

- **动作与状态：** `GET /api/v1/audit` → `audit.read`，仅 R19 独立授权、`CURRENT_COMPANY` / S2。[只读映射](../../apps/oa-server/oa-bootstrap/src/main/java/internal/intelligentoa/bootstrap/pm01/Pm55AuditReadController.java#L18-L49)默认关闭，缺具名[授权读端口](../../apps/oa-server/oa-bootstrap/src/main/java/internal/intelligentoa/bootstrap/pm01/Pm55AuthorizedAuditRead.java#L9-L25)拒绝，不回退基础表。查询不附带导出、跨公司（S4）、平台（S7）、任意查询或业务原文权；R01/R02 运维身份不因此取得业务或审计读权。
- **签核输入：** 精确动作、历史流、时窗，覆盖全部相关行/四字段的授权与分级、发布版、完整拒绝和撤销源。[V012 固定投影](../../db/oa/V012__stage03a_audit_grant_read_projection.sql#L100-L120)只取历史资源公司明确的 V011 `grant-execution-v1` `ALLOW`（`grant.activate` 或 `grant.revoke`），不从执行人现在的归属反推。条目仅 `id/action/outcome/occurredAt`，无正文、人员、目标、理由、单条 trace、总数或聚合。UTC `[from,to)` ≤31 天，先过滤再分页（默认 20、最大 100，按时间与 ID）；逐页重新验权，换岗、授权窗变化、到期、撤权或异租户旧游标不得读取。[查询及游标边界](03a-audit-access.md#L5-L19)。

### PM‑55｜导出单（排队、生成、领取分别列出）

- **动作与状态：** `POST /api/v1/audit/exports` → `audit.export`；同一 R19/S2、流、范围和投影同时独立校验 `audit.read`。现有[契约](../../contracts/openapi/stage03a-audit.json#L36-L60)与[编排](03a-audit-access.md#L21-L26)是候选，未注册生产排队映射、Worker 或交付入口。`202` 仅表示已提交的作业引用或经重新授权的原引用，不表示文件生成、可领取/下载；没有状态路由。
- **签核输入：** 独立治理源解析 `approvalRef`，核请求人/公司/用途/流/时窗/投影一致的有效 `APPROVED` 版，以及绑定该批准版的现行批准者资格修订；批准者非请求人，UUID、PM‑07 决定和队列都不是批准证据。重放复核双权、批准、原作业归属及独立可见性（原窗/投影，不用新请求缩窗替代），无权不披露、不再排队。生成及领取另须可信服务身份/尝试签发、独立授权、受控交付目的地、到期及留存；缺项继续关闭，不标导出通过。见[尝试和交付边界](03a-audit-access.md#L35-L42)。

**PM‑08 是历史数据依赖，不是本表准入动作。** `grant.activate`／`grant.revoke` 无生产映射；R04 或另获独立授权的 R02/R03 与原审批人、申请人、受益人按自然人分离。只可执行匹配确切提案、目标和操作、作出时及执行时均有据的原批准；非批准或发放批准不得充当撤销批准。候选 TX‑01 同连接提交执行序号、授权 CAS、epoch、V011 关键审计、已批准的本地 Outbox 和收据，任一失败全回滚；未批准事件/目的地不接空实现、不发布。见 [PM‑08 候选](03a-grant-review.md#L24-L44)与[冻结 TX‑01/TX‑15](../baseline/OA-DD-BL-V1.0/DEL-12.md#L132-L153)。PM‑07 决定不产生执行历史；PM‑55 查询／导出同一投影的**有数据正例**须有经治理核准、可追溯的 [V011 执行历史](../../db/oa/V011__stage03a_grant_execution_audit.sql#L98-L124)（原提案 `companyId`），可用合规既有历史，不要求为本包启用 PM‑08。没有合格历史时，即使 PM‑08 后续获准，也须等实际执行产出该证据；正例保持 `NOT-RUN`。V002/V007、PM‑07 决定、PM‑55 排队/拒绝记录或空 `200` 均不可替代。

## 2. 最小私有回填（每张单独一条）

- [ ] **决定及范围**：切片/精确动作 `____`；一租户/一试点公司、主体/现任职及对象范围 `____`；适用窗 `[生效, 到期)` `____`；同意送隔离验收／暂缓／拒绝、缺项及依据、签字/日期 `____`。导出单另列排队、生成、领取是否纳入下一道验收，未列即不纳入。
- [ ] **权威与职责分离**：事实维护方及其职责依据 `____`；独立业务权限批准人、专用批准资格及签字 `____`；配置执行者及不同人的复核者 `____`；必要的申请人、受益人、决定人、委托/导出批准人、PM‑08 执行人自然人分离证据 `____`。附本单要求的源、不可变修订/窗、完整拒绝集合及证明、撤销/双 epoch、结果/作业可见性和写端围栏覆盖 `____`。PM‑01 仅供可信人类身份及选岗，不授业务动作；V004、V008/V009、IdP 组、模板角色、合成名单及收据/日志都不是当前授权权威，缺证据不拼权。
- [ ] **角色、回退与验收证据**：参照[最小角色现行要求](03a-final-acceptance.md#L31-L35)，逐库列出直连身份/独立池、固定入口、对象/列、锁、事务/回退、角色独立复核 `____`。治理决定 vs 执行、审计读 vs 排队/关键追加 vs 独立拒绝追加 vs Worker/核验分开；运行身份非 owner、非 superuser、非 `BYPASSRLS`，不复用迁移或 `oa_runtime`/PM‑01 池。约定信任边界，GUC、会话 UUID 不作身份。复核 `session_user/current_user`、继承/切换、`PUBLIC`/默认 ACL、`FORCE RLS`、固定入口（适用时核可信 `search_path`）、无通用查写/直读正文或越域权限；在另获许可的合成环境实测未绑定拒绝、两公司/两租户及池清理、争用和同连接回滚。不以现行 ACL 或代理测试当目标角色通过。独立拒绝归属/追加、锚、留存与保全的批准及证据引用 `____`，缺项按对应切片保留。

## 3. 放行前必留的正负例（本包不执行）

| 切片 / 现有 QA 追踪 | 在获准合成环境必须看到的证据 |
|---|---|
| **PM‑07** · `grants`：QA-ORG-05/08、QA-IAM-04/05、QA-SEC-04（PM‑08 另有 QA-SEC-08） | 批准与拒绝分别正例；请求及提案版固定、授权/理由/同连接数据库时钟再核；自批（含另一账号）、缺专用动作/委托、错公司/租户、到期/撤权、显式拒绝优先、拒绝集不完整、无历史可见性不泄露。并发待决/重复提交最多一条决定；强制收据不匹配或关键审计失败证明**决定＋收据＋关键审计同回滚**，无 grant/epoch/Outbox 更改。合成回归定位：[默认关闭及端口隔离](../../apps/oa-server/oa-bootstrap/src/test/java/internal/intelligentoa/bootstrap/pm01/Pm07GrantDecisionRegistrationTest.java)、[资格](../../apps/oa-server/oa-authorization/src/test/java/internal/intelligentoa/authorization/LockedGrantReviewAuthorityTest.java)、[新决定原子编排](../../apps/oa-server/oa-authorization/src/test/java/internal/intelligentoa/authorization/GrantReviewDecisionTransactionTest.java)。 |
| **PM‑55 查询** · `audit-and-export`：QA-ORG-01/06/07/14、QA-IAM-06、QA-SEC-04/05 | 有权同公司首/续页有合格历史、等时记录排序、上下界、过滤先于限行、最小响应和 `no-store`。无权/拒绝/撤权、另一公司/租户（含相同 ID）、失效旧游标及错误/缺历史归属不得返回行、总数或隐含状态；拒绝不转查基础表。合成回归定位：[只读注册](../../apps/oa-server/oa-bootstrap/src/test/java/internal/intelligentoa/bootstrap/pm01/Pm55AuditReadRegistrationTest.java)、[审计访问](../../apps/oa-server/oa-audit/src/test/java/internal/intelligentoa/audit/AuditAccessTest.java)。 |
| **PM‑55 导出** · `audit-and-export`：同上，另 QA-IAM-04、QA-SEC-01/08 | 缺任一权、同人批准、错/过期/撤销批准或资格、跨域、原作业不可见均不披露/不排队。正向排队仅一条 V013 作业/收据与 V014 关键追加；关键追加不确认则同事务回滚，合格重放不再写。另证 Worker 以已认证服务 ID/修订绑定独占短期尝试与已提交的队列+审计，复核原人类及服务权限交集、双权、原批准/资格及可见性；最早截止不含端点，最终消费与暂存效果同事务，争用、撤权、超时或零行不留效果。生成和领取分别重新鉴权、脱敏、审计，撤权后不能领取旧文件。合成回归定位：[HTTP 适配](../../apps/oa-server/oa-bootstrap/src/test/java/internal/intelligentoa/bootstrap/pm01/AuditAccessHttpTest.java)、[执行与截止回滚](../../apps/oa-server/oa-audit/src/test/java/internal/intelligentoa/audit/AuditExportExecutionTest.java)。 |

**拒绝与退回：** 关键成功审计与业务同事务；拒绝在失败事务退出后独立安全追加，不借 V012 投影或 V014 成功流，不拿独立追加给成功写入兜底。PM‑55 合成拒绝候选只处理可信选岗建立后的 `ACCESS_DENIED`，只带可信租户/自然人/任职、固定尝试动作与服务端 trace；非认证、格式、冲突或依赖错误的替代日志。追加不确认时保持原拒绝，只报告无标识健康信号，不宣称已留存。PM‑07 不借用该候选冒充拒绝持久化。独立拒绝存储、锚点与留存仍待签核/实测，本地链或 V015 存在性证明不等于独立锚。见[拒绝持久化评审](03a-audit-denial-persistence-review.md#L13-L31)和[冻结审计规则](../baseline/OA-DD-BL-V1.0/DEL-09.md#L193-L201)。签核撤回、证据失效、泄露或不一致则维持/恢复对应入口关闭，停止排队/执行/领取，失效旧游标和交付资格，隔离并核对未决效果；保留失败证据和历史，不手改/删审计、不重放未知提交，按已批准更正/撤销流程及独立复核后再开放。此为退回要求，不是可直接执行的运维授权。

## 4. 离线复核与证据交接

仓库根目录直接运行；仅 Python 标准库和本地 Git，读文件/输出到 stdout，无网络、服务、SQL 执行或写库。测试查冻结动作库存、契约/源码与迁移文本边界、原 QA 及合并格式；`--template` 只输出空报告。

```bash
python3 -B scripts/handoff/handoff.py check
python3 -B scripts/handoff/handoff.py snapshot
python3 -B scripts/recovery/check_baselines.py
python3 -B -m unittest \
  qa.recovery.test_stage03a_entry_inventory qa.recovery.test_stage03a_grant_contract \
  qa.recovery.test_stage03a_audit_contract qa.recovery.test_stage03a_audit_projection \
  qa.recovery.test_stage03a_audit_export_queue qa.recovery.test_stage03a_denial_storage_boundary \
  qa.recovery.test_stage03a_qa_evidence qa.recovery.test_stage03a_acceptance_batches \
  qa.recovery.test_stage03a_acceptance_evidence
python3 -B scripts/dev/stage03a-acceptance-evidence.py --template business
```

本包准备时：冻结核验 **35 个归档文件**及原编号映射通过，交接结构/本地固定树核验通过，定向离线检查 **35/35**，业务模板 **33 条 lane/QA 均 `NOT-RUN`**（条目可重叠，不是新增 QA）。[既有合成构建](03a-local-implementation.md#L364-L387)、[PostgreSQL 44/44](03a-db-verification-result.md)及[独立 JDBC 3/3](03a-jdbc-verification-result.md)是既有切片，此次未重跑 Java、SQL/数据库或服务；SQL 夹具不证明目标角色、应用事务/竞争、独立锚或真实交付。无正式签字或产品 QA 结果。

按 [DEL‑14 记录格式](../baseline/OA-DD-BL-V1.0/DEL-14.md#L12-L21)，私有记录留运行 ID、原 QA/切片子例、固定源码/配置摘要、获准环境与合成主体/输入、预期/实际、退出状态、证据引用及失败/复验/独立复核；沿用[机器可读批次](../../qa/fixtures/stage03a-acceptance-batches.json#L13-L20)的 `business/grants` 与 `business/audit-and-export`，查询和导出作不同子例，不新增 QA。实际执行的报告项由[合并器](../../scripts/dev/stage03a-acceptance-evidence.py#L54-L109)核格式：`PASS`/`FAIL` 带 `source_sha256`、`runtime_ref`、`evidence.ref`、`evidence.sha256`（两批同一源码摘要）；保留真实失败，部分或未执行不能报完整通过，未运行项 `evidence: null`。实测后可本地运行 `python3 -B scripts/dev/stage03a-acceptance-evidence.py /private/business.json`（路径替换为获准的脱敏报告，可另传配套身份报告）。合并仅查完整性；`REVIEW-REQUIRED` 不是来源认证、签字或验收，仍以现有 QA 台账为准。
