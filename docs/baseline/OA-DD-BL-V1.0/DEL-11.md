# DEL-11｜智能OA系统API及事件契约设计 V1.0

**Stage 02-A.8｜2026-12-29｜最终审核批准、阶段关闭｜非可执行接口代码**

以[DEL-10 数据字典](https://chatgpt.com/space/page_c3cb82bc2ecc81918ce31874ee49f4fe)、[DEL-04](https://chatgpt.com/space/page_6eee1d82c3c081918acef88c0563b24e)、[DEL-05](https://chatgpt.com/space/page_c24caf2336a081919f611d4a56f6e865)、[DEL-06](https://chatgpt.com/space/page_fd3f191fb7f88191b53a866de4ce2dbe)、[DEL-07](https://chatgpt.com/space/page_aa9e17226fc88191b0737ad063e33df9)、[DEL-08](https://chatgpt.com/space/page_aeaf18de99d8819184a8d3f36b3f5bfe)、[DEL-09](https://chatgpt.com/space/page_9a44d3edc88081918df853dd9697fb1a)为依据。保持144 SRS、14 AT、16专项、LIC及架构冻结。不实现接口、不生成可执行SDK、不接入真实系统。

## 1. 通用协议

建议公开业务API统一 /api/v1，服务间限定接口同版本且网络/身份隔离，方法GET只读、POST命令或创建、PATCH仅合法草稿/配置，禁止任意硬删除正式数据。统一HTTPS及Keycloak认证；自然人令牌与OA当前有效任职映射，服务账号有专用执行授权。tenant、company、actor、状态、审批、金额累计从可信服务派生；客户端不得自报权威归属。所有请求先认证、完整授权链、对象/字段/附件、状态、SOD、分级、版本及数据验证；响应同权限投影。路径id为UUID，金额用十进制字符串，时间ISO 8601带时区，业务日期YYYY-MM-DD，版本/序号为整数或不透明ID，非空/条件强制按字典与Schema。禁止额外字段越权赋值。

请求头：Authorization（凭证不记录）、X-Request-Id（服务校验/生成）、Idempotency-Key（所有有副作用命令）、If-Match或expectedRowVersion（修改/审批等并发动作），当前任职切换由专用context接口验证；trace由可信网关归一。查询filter按白名单字段，默认候选pageSize=20、上限100，cursor不透明绑定权限和查询，导出异步；不允许任意SQL、无权字段排序、计数或聚合推断。返回 envelope：requestId, traceId, data, meta（cursor/version等可选）；错误 error{code,safeMessage,fieldErrors?,retryable}，内部理由只授权安全角色。创建201，正常200，异步202+job/run引用，已授权无内容204，幂等重试返回原效果引用且再次鉴权。未授权不返对象存在性。外部API与Agent不开放审批、付款、开票、签署、盖章、核验等正式动作。

## 2. 公共请求/响应模型（字段契约）

必填R，条件C，可选O；id=UUID，Decimal=十进制字符串，Code=发布字典，Version=UUID/整数版本引用。命令共同：expectedRowVersion C、reason C、idempotency key R（头）、evidenceRefs C；任何正式动作均服务端校验权限与已批准版本。草稿创建返回objectId、revisionId、rowVersion、state；执行返回factRef/version/state及授权可见汇总；任务决定返回decisionRef、taskState、instanceState（不冒充实际执行）。

| 模型 | 请求字段 |
|---|---|
| Money | amount Decimal R、currency V(3) R、basis Code R；不得浮点、不默认换算 |
| ContractDraft | category/subtype R、name R、signingPartyId/counterpartyId R、Money R、purpose R、terms C、projectId C、items C、fileVersionIds R（提交时）、sealRequirement C、扩展fields O |
| SealDraft | category/subtype R、reason R、sealId R、fileName R、copies正整数R、plannedDate R、fileVersionIds R、projectId C |
| PaymentDraft | category R（研发/日常/项目）、payerParty/payeeParty R、accountId C、Money R、purpose R、salesContractId C（项目必填且单一）、procurementContractId/planId C、proofRefs C |
| Plan | contractId/revisionId R、stage R、Money或ratio C、dueDate或triggerRule C、responsibleId R |
| Decision | action R（APPROVE/REJECT/RETURN），taskId取路径、expectedRowVersion R、reason在拒绝/退回R、returnTarget C、opinion O、evidenceRefs C |
| Verify | factId取路径、expectedRowVersion R、outcome R、evidenceRefs R、allocations C、reason C；核验人与登记按SOD |
| PaymentFact | approvedRequestId/revisionId R、payer/payee R、paidDate R、Money R、externalRef C、proofRefs R、result R |
| InvoiceFact | requestId C（开票必填）、invoiceType/identity R、issuer/buyer R、issueDate R、netAmount/grossAmount/currency R、taxAmount C、receivedDate C、fileVersionIds R |
| Allocation | factId R、targetContractId R、targetPlanId/targetRequestId C、Money R、direction R；总额验证 |
| Correction | originalFactId R、kind R、reason R、approvalRef R、Money R、proofRefs R；原事实不可覆盖 |
| Upload | purpose R、targetObject/revision C、filename R、expectedSize R、expectedHash O、mimeHint O；响应uploadId/expiry及受限上传凭证，完成后返回fileVersionId/scanState |
| Parse | fileVersionId/sourceHash R、profileVersion R、targetRevision C；响应jobId/state；页块/引用按DEL-06授权 |
| Candidate | runId、objectId/revisionId、targetPath、typedValue（未知为空）、schemaVersion、status、evidenceIds、expectedRowVersion；服务只写候选 |
| AgentRun | objectId/revisionId、taskId C、bindingVersion、purpose、triggerRef；执行授权由OA发行；响应runId/status/可见progress |
| KnowledgeSearch | query、kbVersionScope、taskContext C、topK（受配额）、filters；返回授权chunkId、version、score、evidenceId、snippet；不存在足够证据明确未知 |
| EventReplay | eventId、consumer、reason、approvalRef、expectedVersion；响应replayId/status，不创建新事实 |
| Export/Import | templateVersion、fileVersion及映射/filters、purpose R；响应jobId/state、授权逐行错误；导出领取仍校验 |

合成示例：项目类付款draft的category=PROJECT、salesContractId=示例UUID、amount="12000.00"、currency="CNY"、basis="GROSS"；省略销售合同返回VALIDATION_FAILED。提交成功仅返回审批状态IN_REVIEW及占用引用；审批成功返回APPROVED、PENDING_EXECUTION，不产生paymentFact；实际凭证登记、独立核验确认后才生成净事实。示例不是真实合同数据。

## 3. API资源及动作目录

PM-01—56与UI-01—48沿用已批准矩阵。以下逐路径动作码按相同顺序一一对应；每动作独立授权，不因同组而共享权力。路径示例省略共同前缀；斜线参数按对象UUID。表中的专用模型依第2节，额外字段按DEL-10字典和DD-01—07；最终OpenAPI机器文件在正式开发授权后生成，不在本阶段编写程序。

| PM | UI | 方法及路径（统一前缀 /api/v1） | 独立动作代码（按路径顺序） | 请求→返回摘要 | 权威表/约束 |
|---|---|---|---|---|---|
| PM-01 | 01/44 | GET /me; POST /me/context | profile.read, context.switch | appointmentId; context | account/appointment；不接受任意租户 |
| PM-02 | 42/43 | GET /ops/platform; PATCH /ops/platform/config | platform.read, platform.configure | configVersion, changes; configSummary | incident/backup_run；技术元数据 |
| PM-03 | 33/43 | GET /tenants; POST /tenant-requests; PATCH /companies/{id}/settings | tenant.read, tenant.request, company.configure | code/name或settings; requestRef | tenant/company；租户启停另批 |
| PM-04 | 33 | GET /orgs; POST /orgs; PATCH /orgs/{id}; POST /orgs/{id}/deactivate | org.read, org.create, org.update, org.deactivate | kind,parentId,code,name; org | company/department；无环 |
| PM-05 | 34/35 | GET /people; POST /people; PATCH /accounts/{id}; POST /appointments; POST /appointments/{id}/end | person.read, person.create, account.update, appointment.create, appointment.end | personNo/name, accountState, orgRefs, validity; person/assignment | person/account/appointment；离任交接 |
| PM-06 | 36/37 | POST /roles/drafts; POST /policies/drafts | role.draft, policy.draft | code,actions,scope,conditions; draftId | role_version/deny_policy/scope_rule；不自助提权 |
| PM-07 | 37 | POST /grant-requests/{id}/approve; POST /grant-requests/{id}/reject | grant.approve, grant.reject | reason; decisionRef | role_grant；SOD-03 |
| PM-08 | 37 | POST /grants/{id}/activate; POST /grants/{id}/revoke | grant.activate, grant.revoke | approvalRef,reason; grantState | role_grant；批准链、实时撤权 |
| PM-09 | 37 | POST /share-requests; POST /share-requests/{id}/approve; POST /shares/{id}/revoke | share.request, share.approve, share.revoke | source/targetCompany,object,actions,scope,validity; shareRef | share_grant；同租户 |
| PM-10 | 39 | GET /masterdata/{kind}; POST /masterdata/{kind}; PATCH /masterdata/{kind}/{id}; POST /number-rules/versions | master.read, master.create, master.update, number.configure | kind,code,name,typedFields; record | party/project/bank_account/seal/dictionary；按档案权限 |
| PM-11 | 39 | POST /batches/import/previews; POST /batches/{id}/commit; POST /batches/export; GET /batches/{id} | batch.preview, batch.commit, batch.export, batch.read | fileVersion,template,mapping,filter; jobId | batch_job/batch_row；预览后再核验 |
| PM-12 | 02—04 | GET /workbench; GET /tasks; GET /messages; POST /messages/{id}/read | workbench.read, task.list, message.read, message.mark_read | filter,cursor; scopedItems | task/recipient_message；权威待办 |
| PM-13 | 12—14 | POST /applications; PATCH /applications/{id}/draft; POST /applications/{id}/submit | application.create, application.edit, application.submit | type,category,fields,relations; object/revision | object/object_revision/procurement_request；WA-01/02 |
| PM-14 | 05—14 | GET /objects; GET /objects/{id} | object.list, object.read | type,filters,revision; permittedFields | object/object_revision；不泄漏字段 |
| PM-15 | 15—18/39 | POST /categories/versions; POST /relation-rules/versions | category.configure, relation.configure | type,fields,relationRule; draftRef | object_type_version/dictionary_item；发布独立 |
| PM-16 | 05—08 | POST /contracts/sales; PATCH /contracts/sales/{id}/draft; POST /contracts/sales/{id}/submit | sales.create, sales.edit, sales.submit | ContractDraft; object/revision | contract；销售分类 |
| PM-17 | 05—08 | POST /contracts/purchases; PATCH /contracts/purchases/{id}/draft; POST /contracts/purchases/{id}/submit | purchase.create, purchase.edit, purchase.submit | ContractDraft; object/revision | contract；采购分类 |
| PM-18 | 07/08 | GET /contracts/{id}/versions; POST /contracts/{id}/revision-requests | contract.compare, contract.revise | fromRevision,reason,changes; revisionRef | object_revision；实质改动重审 |
| PM-19 | 08 | POST /tasks/{id}/business-decisions | task.business_decide | Decision; decisionRef | task_decision；WA-03/04/05 |
| PM-20 | 08 | POST /tasks/{id}/finance-decisions | task.finance_decide | Decision; decisionRef | task_decision；金额规则 |
| PM-21 | 08 | POST /tasks/{id}/legal-decisions | task.legal_decide | Decision; decisionRef | task_decision；原文权限 |
| PM-22 | 08/14 | POST /tasks/{id}/final-decisions | task.final_decide | Decision; decisionRef | task_decision/approval_ballot；阈值/回避 |
| PM-23 | 07/14 | POST /objects/{id}/withdraw; POST /objects/{id}/resubmit; POST /objects/{id}/terminate | object.withdraw, object.resubmit, object.terminate | reason,revision; state | object/process_instance；WA-05/06/07 |
| PM-24 | 38/44 | POST /delegations; POST /delegations/{id}/approve; POST /delegations/{id}/revoke | delegation.request, delegation.approve, delegation.revoke | targetAssignment,scope,validity,reason; delegationRef | delegation；原/实际人 |
| PM-25 | 03/08/38 | POST /tasks/{id}/transfer; POST /tasks/{id}/handover | task.transfer, task.handover | targetAssignment,reason; newTaskRef | task_assignment_history；不新增席位 |
| PM-26 | 22/42 | GET /exceptions; POST /exceptions/{id}/reassign; POST /exceptions/{id}/resolve | exception.read, exception.reassign, exception.resolve | target,reason,evidence; state | exception_case/incident；无自动批准 |
| PM-27 | 09/10 | POST /seal-requests; PATCH /seal-requests/{id}/draft; POST /seal-requests/{id}/submit | seal_request.create, seal_request.edit, seal_request.submit | SealDraft; object/revision | seal_request；合同内不重复申请 |
| PM-28 | 08/10 | POST /tasks/{id}/seal-decisions | task.seal_decide | Decision; decisionRef | task_decision；印章权限 |
| PM-29 | 10 | POST /seal-executions | seal.execute_record | approvedObject/revision,sealId,copies,executedAt,result,proofRefs; factRef | seal_execution；WA-13人工 |
| PM-30 | 10/11 | POST /seal-executions/{id}/scans; POST /archives/{id}/correction-files | seal.scan_upload, archive.correction_upload | fileVersionIds,reason; evidenceRefs | file_link/archive_item；固定版本 |
| PM-31 | 11 | POST /archives; POST /archives/{id}/verify; POST /archives/{id}/return | archive.submit, archive.verify, archive.return | approvedRevision,executionRefs,scanRefs,decision; archiveRef | archive_record；核验分权 |
| PM-32 | 11/40 | GET /archives/{id}; POST /archives/{id}/hold; POST /archives/{id}/disposition-requests; POST /archives/{id}/dispose | archive.read, archive.hold, archive.disposition_request, archive.dispose | reason,policy,approvalRef; state | archive_record/hold；到期不自动删 |
| PM-33 | 07/45 | POST /receipt-plans; POST /receipt-plans/{id}/change-requests; POST /receipt-plans/{id}/confirm | receipt_plan.create, receipt_plan.change, receipt_plan.confirm | Plan; planRef | receipt_plan；版本化 |
| PM-34 | 45 | POST /receipts; PATCH /receipts/{id}/draft; POST /receipts/{id}/submit | receipt.create, receipt.edit, receipt.submit | Money,parties,receivedDate,proofRefs,allocations; factDraft | receipt_fact；仅待核验 |
| PM-35 | 45 | POST /receipts/{id}/confirm; POST /receipts/{id}/corrections | receipt.confirm, receipt.correct | Verify/Correction; factRef | receipt_fact/fact_allocation/fact_correction；核验及净额 |
| PM-36 | 46 | POST /invoice-requests; PATCH /invoice-requests/{id}/draft; POST /invoice-requests/{id}/submit | invoice_request.create, invoice_request.edit, invoice_request.submit | salesContract,Money,customer,invoiceType,content; object | invoice_request/quota_reservation；销售合同必填 |
| PM-37 | 46/08 | POST /tasks/{id}/invoice-decisions | task.invoice_decide | Decision; decisionRef | task_decision/quota_movement；审批不等于开票 |
| PM-38 | 47 | POST /issued-invoices; POST /issued-invoices/{id}/confirm; POST /issued-invoices/{id}/corrections | issued_invoice.record, issued_invoice.confirm, issued_invoice.correct | InvoiceFact/Verify/Correction; factRef | issued_invoice/quota_movement；实际凭证与人工 |
| PM-39 | 07/14 | POST /payment-plans; POST /payment-plans/{id}/change-requests; POST /payment-plans/{id}/confirm | payment_plan.create, payment_plan.change, payment_plan.confirm | Plan; planRef | payment_plan；采购合同 |
| PM-40 | 12—14 | POST /payment-requests; PATCH /payment-requests/{id}/draft; POST /payment-requests/{id}/submit | payment_request.create, payment_request.edit, payment_request.submit | PaymentDraft; object | payment_request/quota_reservation；项目一主销售合同 |
| PM-41 | 08/14 | POST /tasks/{id}/payment-decisions | task.payment_decide | Decision; decisionRef | task_decision/quota_movement；非实际付款 |
| PM-42 | 14 | POST /payments; POST /payments/{id}/confirm; POST /payments/{id}/corrections; POST /payment-requests/{id}/cancel-remainder | payment.record, payment.confirm, payment.correct, payment.cancel_remainder | PaymentFact/Verify/Correction,reason; factRef/state | payment_fact/quota_movement；分批/核验/释放 |
| PM-43 | 48 | POST /received-invoices; PATCH /received-invoices/{id}/draft; POST /received-invoices/{id}/submit | received_invoice.create, received_invoice.edit, received_invoice.submit | InvoiceFact,allocationCandidates; factDraft | received_invoice；OCR候选 |
| PM-44 | 48 | POST /received-invoices/{id}/confirm; POST /received-invoices/{id}/allocations; POST /received-invoices/{id}/corrections | received_invoice.confirm, received_invoice.allocate, received_invoice.correct | Verify/Allocation/Correction; factRef | received_invoice/fact_allocation；核验/分配/冲正 |
| PM-45 | 05/07/45—48 | GET /contracts/{id}/ledger; POST /ledger/exports | ledger.read, ledger.export | currency,basis,filters; scopedTotals/jobId | quota_bucket/confirmed facts；按权限聚合 |
| PM-46 | 15—21 | POST /form-versions; POST /workflow-versions; POST /object-type-versions; POST /design-tests | form.draft, workflow.draft, object_type.draft, design.test | schema,graph,rules; draft/testRef | form_version/workflow_version；无任意脚本 |
| PM-47 | 18/21 | POST /releases/{id}/approve; POST /releases/{id}/publish; POST /releases/{id}/disable; POST /releases/{id}/rollback | release.approve, release.publish, release.disable, release.rollback | version,approvalRef,reason; releaseRef | release_binding；配置发布分离 |
| PM-48 | 40/07 | POST /uploads; POST /uploads/{id}/complete; GET /files/{id}/versions; GET /file-versions/{id}/preview; POST /file-versions/{id}/download; POST /parse-jobs | file.upload, file.complete, file.versions, file.preview, file.download, file.parse | Upload/Version/Parse; version/job | file_document/file_version/parse_job；附件独立ACL |
| PM-49 | 23—27/31/32 | POST /agent-versions; POST /model-configs; POST /tool-versions; POST /agent-tests | agent.configure, model.configure, tool.configure, agent.test | schema,refs,budget; draft/test | agent_version/model_version/tool_version；测试独立授权 |
| PM-50 | 18/23/28 | POST /ai/releases/{id}/approve; POST /ai/releases/{id}/publish; POST /ai/releases/{id}/disable; POST /ai/releases/{id}/rollback | ai_release.approve, ai_release.publish, ai_release.disable, ai_release.rollback | version,approvalRef,reason; state | agent_release/knowledge_version；版本门禁 |
| PM-51 | 28—30 | POST /knowledge-bases; POST /knowledge-versions/{id}/documents; POST /knowledge-versions/{id}/index; POST /knowledge/search; GET /evidence/{id} | kb.manage, kb.ingest, kb.index, kb.search, evidence.read | sourceVersion,query,kbScope; hits/evidence | knowledge_version/chunk/evidence_ref；前后过滤 |
| PM-52 | 08/23—27 | POST /agent-runs; GET /agent-runs/{id}; POST /agent-runs/{id}/cancel; POST /agent-runs/{id}/retry; POST /conversations/{id}/turns | agent.run, agent.read, agent.cancel, agent.retry, conversation.ask | object/revision/task,agentBinding,question; run/turn | agent_run/conversation_turn；异步 |
| PM-53 | 07/08/14 | POST /ai-candidates; POST /ai-candidates/{id}/decide; POST /ai-analyses/{id}/share; POST /ai-analyses/{id}/opinion-draft | candidate.write, candidate.decide, analysis.share, opinion.draft | Candidate/decision,shareScope; ref | ai_candidate/candidate_decision；仅候选/人确认 |
| PM-54 | 31/32 | POST /gateway/model-calls; POST /gateway/tool-calls; POST /egress-policies/{id}/approve | model.call, tool.call, egress.approve | grantRef,version,parameters/payloadRef; result | model_call/tool_call；R20限定，L4本地 |
| PM-55 | 41/42 | GET /audit; POST /audit/exports; GET /ops/health; POST /backup-runs; POST /restore-runs | audit.read, audit.export, ops.monitor, backup.run, restore.run | scope,criteria,approvalRef; job/summary | audit_record/backup_run；独立技术/审计 |
| PM-56 | 42/43 | POST /subscriptions; POST /webhooks/{subscriptionId}/receipts; POST /event-replays; POST /sync-jobs; GET /integration-jobs/{id} | integration.subscribe, webhook.receive, event.replay, sync.run, integration.read | Event/Scope/Replay; receipt/job | event_subscription/event_replay/sync_mapping；事件非授权 |

补充：候选类型BO-05/15—18统一从application入口映射类型；BO-04档案、BO-03执行与事实使用专用接口。查询及下载必须同时匹配对应读取与导出/下载动作，配置批准和实际发布分别授权；WA-09委托办理不是另一个审批通道，现有decision接口按有效代理及原实际资格办理；WA-11提醒由受限后台系统策略执行，不提供人/模型自动批准入口；WA-12回调仅候选。上传分片及解析结果查询、批量领取、评测运行/报告、消息偏好、告警确认等共用对应组下新增独立细动作（file.part、file.parse_read、batch.download、evaluation.run/read、notification.preference、incident.ack），须专用授权，规范下列补充路径。

| 补充API | 动作 | 请求/约束 |
|---|---|---|
| PUT /uploads/{id}/parts/{no} | PM-48 file.part | bytes,hash；会话权限及限额 |
| GET /parse-jobs/{id} | PM-48 file.parse_read | 按授权返回状态、错误、证据ID |
| POST /batches/{id}/download | PM-11 batch.download | 重新授权、短期受控领取 |
| POST /evaluations; GET /evaluations/{id} | PM-49 evaluation.run/read | datasetVersion、actualVersions；授权合成/脱敏集 |
| PATCH /me/notification-preferences | PM-12 notification.preference | 渠道偏好不得突破强制安全规则 |
| POST /incidents/{id}/ack | PM-55 incident.ack | 原因、版本；不等于业务恢复完成 |
| POST /invoice-requests/{id}/cancel-remainder | PM-38 issued_invoice.cancel_remainder | 已批准、未执行余额及独立授权 |
| POST /facts/{id}/return-for-correction | PM-35/38/42/44按fact类型选择专用 *.return | 待核验、原因；退回非后续已确认事实冲正 |
| GET /agent-runs/{id}/candidates | PM-53 candidate.read | 当前任务及源证据ACL |
| POST /conversations | PM-52 conversation.create | 绑定对象/修订、默认私人 |
| GET /conversations/{id} | PM-52 conversation.read | 每轮源权限、私人/共享隔离 |
| POST /archives/{id}/release-hold | PM-32 archive.release_hold | 独立审批、保全解除 |

## 4. 错误码及并发

| HTTP/业务码 | 含义和处理 |
|---|---|
| 400 INVALID_REQUEST / VALIDATION_FAILED | Schema/字段、分类、金额口径、项目主合同缺失；逐字段安全信息 |
| 401 AUTH_REQUIRED | 无有效身份，重新认证 |
| 403 ACCESS_DENIED / CONTEXT_INVALID / SECURITY_EGRESS_DENIED | 不泄漏资源、上下文失效、外发拒绝 |
| 404 RESOURCE_NOT_FOUND | 仅安全查询语义；无权与不存在统一不可推断 |
| 409 TASK_STALE / VERSION_CONFLICT / POLICY_CONFLICT | 当前任务或版本改变/规则异常，刷新或授权处理 |
| 409 SOD_VIOLATION / QUOTA_EXCEEDED | 职责冲突或额度不足；不自动放行 |
| 409 IDEMPOTENCY_CONFLICT / DUPLICATE_FACT | 同键不同载荷、疑似重复事实；查证 |
| 413 FILE_LIMIT_EXCEEDED / 415 UNSUPPORTED_MEDIA | 安全文件限制 |
| 422 EVIDENCE_REQUIRED / SOURCE_STALE | 缺证据或来源版本不符，补正，不假归档 |
| 429 RATE_LIMITED / BUDGET_EXCEEDED | 限流/预算，策略允许才重试 |
| 503 DEPENDENCY_UNAVAILABLE / AUDIT_UNAVAILABLE | 暂时故障，强制门禁不降低 |
| 202 ACCEPTED_ASYNC | 任务已受理并持久化，不等于成功或正式操作 |

幂等键绑定tenant、可信actor/service、动作、目标范围及标准化请求hash；同键同载荷返回原结果引用但实时重新授权，同键不同载荷409；重试周期/保留策略需覆盖恢复窗口，正式事实另有永久业务去重约束。并发用row_version，审批/额度/事实额外组锁和事务不变量。所有正式业务动作需真实人及其独立授权，Agent安全拒绝记录，不降级为另一个身份。

## 5. 事件契约与26组目录

统一事件信封（版本1设计）：eventId UUID R、eventType R、schemaVersion=1、tenantId R、companyScope C、aggregateType/id R、aggregateRevision C、sequence L R（同聚合单调）、occurredAt TS R、publishedAt C、producer R、actorRef（类型/ID）R、correlationId/causationId C、traceId R、classification R、purpose R、payload J R、payloadSchemaRef R、integrityMetadata C。payload仅ID、状态和版本，不放正文、账号、Prompt或长期令牌，已提交事实/受控请求语义明确。外部投影按订阅授权生成，实际读取再授权。

| 编号/事件类型 | 生产者→主要消费者及语义 |
|---|---|
| EV-01 ObjectSubmitted | 对象/流程→任务、审计；已提交对象修订 |
| EV-02 TaskAssigned | 工作流→消息；有效任务生成/分配 |
| EV-03 TaskDecisionRecorded | 工作流→消息/审计；人类决定已提交 |
| EV-04 TaskReassignedOrClosed | 工作流→待办/提醒；转办、关闭、取消或回收 |
| EV-05 WorkflowExceptionRaised | 工作流→异常/告警；无候选、权限或状态异常 |
| EV-06 ContractApproved | 合同→用章待办、台账；批准非实际盖章 |
| EV-07 ContractRevisionChanged | 合同→旧候选/提醒更新；实质变更与重审 |
| EV-08 SealExecuted | 用章→扫描提醒；实际登记已核验的状态按DD-06 |
| EV-09 FileReady/FileRejected | 文件→OCR、表单/消息；检查通过或拒绝 |
| EV-10 FileVersionCreated/FileIntegrityFailed | 文件→候选失效/异常；固定版本不被覆盖 |
| EV-11 ParseCompleted/ParseFailed | 文档Worker→候选/提醒；解析结果非业务事实 |
| EV-12 ArchiveVerified/ArchiveCorrectionRequested | 档案→台账/提醒；归档核验或补正 |
| EV-13 RetentionDue | 档案→到期提醒；不等于自动处置 |
| EV-14 ReceiptConfirmed | 财务域→销售台账；人工核验净收款事实提交 |
| EV-15 InvoiceIssuedConfirmed | 财务域→开票台账；人工确认实际开票 |
| EV-16 PaymentConfirmed | 财务域→采购台账；实际付款核验事实提交 |
| EV-17 PurchaseInvoiceConfirmed | 财务域→收票台账；实际收票核验事实提交 |
| EV-18 AllocationAdjusted/FactReversed | 财务域→台账重算；授权分配/冲正事实 |
| EV-19 PlanChanged/BusinessReminderDue | 合同域→调度/消息；计划变更或到期 |
| EV-20 AgentRunRequested/Started | OA/AI→运行调度/监控；限定任务请求或运行开始 |
| EV-21 AgentRunCompleted/Partial/Failed/Blocked/Cancelled | AI→候选/异常；不代替审批 |
| EV-22 CandidateCreated/Confirmed | 候选服务→对象视图/审计；候选生成或人工确认 |
| EV-23 KnowledgeVersionPublished/Revoked/FileAccessRevoked | 知识/权限/文件→索引、缓存失效 |
| EV-24 ModelUsageRecorded/EvaluationCompleted | AI→成本/评测监控；不含敏感原文 |
| EV-25 SecurityPolicyDenied | 权限/网关→安全审计/告警；拒绝事件 |
| EV-26 IntegrationDeliveryFailed/RecoveryRecorded | 集成/异常中心→告警/审计；失败和恢复记录 |

| EV | payload专属必填ID/状态字段（其余继承信封） |
|---|---|
| 01 | objectId, revisionId, releaseId, approvalState |
| 02 | instanceId, taskId, occurrenceId, assignmentRef（受控）, taskState |
| 03 | instanceId, taskId, decisionId, decisionCode, taskState |
| 04 | taskId, state, priorTaskId/newTaskId（转办C） |
| 05 | exceptionId, instanceId, reasonCode |
| 06 | contractId, approvedRevisionId, approvalState |
| 07 | contractId, oldRevisionId, newRevisionId, revisionState |
| 08 | executionId, approvedRevisionId, executionState |
| 09 | fileVersionId, scanState |
| 10 | fileVersionId, priorVersionId（创建C）, integrityState（损坏C） |
| 11 | parseJobId, sourceVersionId, parseState, resultId（成功C）, reasonCode（失败C） |
| 12 | archiveId, archiveVersion, archiveState |
| 13 | archiveId, retentionPolicyVersion, dueAt |
| 14 | receiptFactId, factState |
| 15 | issuedInvoiceId, requestId, factState |
| 16 | paymentFactId, requestId, factState |
| 17 | receivedInvoiceId, factState |
| 18 | allocationId或correctionFactId, originalFactId, direction |
| 19 | planId/version（计划变更C）, occurrenceKey（提醒C）, sourceRevisionId |
| 20 | runId, objectRevisionId, bindingVersion, runState, grantRef（仅内部请求C） |
| 21 | runId, objectRevisionId, runState, resultRef（成功/部分C）, reasonCode（异常C） |
| 22 | candidateId, targetRevisionId, candidateState |
| 23 | resourceId, resourceVersion, policyVersion, state |
| 24 | usageId或evalRunId, modelVersion（用量C）, state |
| 25 | decisionId, resourceType, reasonCode（受限安全订阅） |
| 26 | deliveryCaseId或recoveryActionId, eventRef, state |

每个事件型独立Schema；同组的不同类型按必填/条件字段区分；未知类型/不兼容版本隔离，新增主版本需兼容期、消费者测试及受控迁移。事件消费需来源身份、tenant/schema/sequence、权限、业务状态、幂等校验；回放原eventId不变，replayId标识尝试。消息确认不代表业务完成。

## 6. 外部回调与异步状态

Webhook订阅经批准，目标固定、TLS、安全出口限制、签名（候选HMAC/签名算法经安全验证）、时间窗/nonce、原始body摘要、订阅ID及密钥版本。接收先认证验签、拒绝重放、schema/租户权限及去重，持久化收据后返回202或幂等收据。返回不代表真实付款/开票/签署。超时未知先对账，不能盲目重试副作用。OCR/Agent任务创建返回202及job/run id，查询返回QUEUED/RUNNING/SUCCEEDED/PARTIAL/FAILED/BLOCKED/CANCELLED/STALE等；退出任务或对象换版则迟到结果隔离。取消请求不保证外部模型已停止计费。

## 7. 契约验证及交接

APT-01 身份/任职及跨租户；APT-02 无权字段/统计；APT-03 输入额外字段及状态伪造；APT-04 同键同载荷与冲突；APT-05 版本并发审批；APT-06 项目付款/开票额度；APT-07 事实确认分批和冲正；APT-08 文件ACL/原文；APT-09 Agent候选红线；APT-10 知识及L4外发；APT-11事件版本/顺序/重复；APT-12 Webhook验签/重放；APT-13 批量预览/撤权；APT-14 故障降级及异步状态。验证设计未实测；全部PM-01—56和EV-01—26映射在本文列出，最终逐请求字段Schema及实际OpenAPI、适配版本和外部签名参数在经批准实施时实现和验证。与DEL-12/13拦截条件交叉核对，不改变冻结编号。

## 附录A 工程交叉核对补充动作

| 方法及路径（/api/v1） | 动作 | 条件与响应 |
|---|---|---|
| POST /contracts/{id}/lifecycle-confirmations | PM-18 contract.lifecycle_confirm | targetState、expectedRowVersion、reason、evidenceRefs；R06/R11独立授权、配置生效/履约证据人工确认，返回businessState；不代表法律判断，也不写财务/档案/签章状态 |
| GET /ops/events/{id}/metadata | PM-55 event.metadata_read | 授权技术元数据及状态；不返回正文，无回放权 |
| POST /ops/incidents/{id}/recover | PM-55 ops.recovery | approvalRef、reason、recoveryScope；执行技术恢复，非正式业务更正；返回recoveryRef |

上述补充动作不得扩大初版权限；回放仍由PM-56 event.replay单独授权。本阶段路径和数据契约为设计规格，实际机器Schema和可执行接口仍须正式开发授权。

## Stage 02-A.8 正式审核结论与交接

2026-12-29，项目负责人十项审核全部批准，补充说明暂无：DEL-10数据库分域、149张建议物理表、18 BO/13 REL及数据隔离；DEL-11 API/26事件契约；DEL-12多维状态、16审批动作及16类事务；DEL-13定稿20身份、48页面、56动作组及独立动作映射；12项职责分离、AI安全红线、交叉追踪及验证场景与遗留安排全部批准。DEL-10—13 V1.0正式生效，Stage 02-A.8关闭，进入02-A.9编制DEL-14/15。仅设计批准，不代表已实现或已通过实际测试，不授权编码、仓库变更、真实数据/模型调用或部署。