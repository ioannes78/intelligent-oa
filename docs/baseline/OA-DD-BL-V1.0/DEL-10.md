# DEL-10｜智能OA系统数据库详细设计与数据字典 V1.0

**阶段：Stage 02-A.8｜2026-12-29｜状态：最终审核批准、阶段关闭｜非DDL、不开始正式编码**

Stage 02-A.7十项审核全部批准。基于OA-DESIGN-BL-V1.0、[SRS](https://chatgpt.com/space/page_42b0585784bc81919a2e9317788b8c50)和已批准[DD-01](https://chatgpt.com/space/page_52f8807343948191a116ca3eb18b31a5)、[DD-02](https://chatgpt.com/space/page_6eee1d82c3c081918acef88c0563b24e)、[DD-03](https://chatgpt.com/space/page_c24caf2336a081919f611d4a56f6e865)、[DD-04](https://chatgpt.com/space/page_fd3f191fb7f88191b53a866de4ce2dbe)、[DD-05](https://chatgpt.com/space/page_aa9e17226fc88191b0737ad063e33df9)、[DD-06](https://chatgpt.com/space/page_aeaf18de99d8819184a8d3f36b3f5bfe)、[DD-07](https://chatgpt.com/space/page_9a44d3edc88081918df853dd9697fb1a)。本稿为可审核的建议物理模型、字段字典、约束及索引设计；不是已创建数据库、实际DDL或供应商版本锁定。内部框架表由实际选定发行版管理，不臆造其列。

## 1. 数据库与隔离

PostgreSQL作为关系型权威存储，JSONB仅用于审批表单扩展、版本化Schema/规则、受控快照和非权威派生内容；金额、币种、版本、租户、组织、唯一业务标识及关键关联使用类型化关系字段。建议逻辑schema：iam（身份授权）、base（基础档案）、biz（对象合同财务）、wf（OA流程适配）、doc（文件档案）、ai（Agent元数据）、kb（知识和向量）、ops（消息集成审计）。可同PostgreSQL集群部署但各专用数据库/连接角色隔离；OA应用拥有业务读写边界，AI运行服务不持OA主库账号。跨服务关联使用受控API校验来源、租户、版本，不能假定跨库外键或共享事务。Keycloak、Flowable OSS实际内部表随发行版迁移，由专用账号维护，OA不直接写引擎表。对象存储仅保二进制，DB保元数据/hash和引用。

## 2. 字典规范及公共字段

以下每一行为一张建议物理表或明确列出的独立表。字段记法：U=UUID，V(n)=VARCHAR(n)，T=TEXT，J=JSONB，I=INTEGER，L=BIGINT，B=BOOLEAN，TS=TIMESTAMPTZ，D=DATE，M=NUMERIC(20,6)，P=NUMERIC(12,6)，H=CHAR(64) SHA-256十六进制，C=VARCHAR(32)受控代码；问号表可空或条件字段，无问号为必填。除tenant及明确平台级元数据，均继承G公共字段：tenant_id U、id U、created_at TS、created_by U（服务主体亦记录其类型）、created_actor_type C；PK(tenant_id,id)，所有id引用同租户复合FK。可变记录继承row_version L默认0、updated_at TS、updated_by U、updated_actor_type C；不可变记录禁止普通UPDATE/DELETE，无更新字段。拥有业务归属的记录另继承O：owner_company_id U、owner_org_id U?、owner_person_id U?、classification C；不直接由前端传入。归属由可信业务规则生成，跨公司共享单独授权。状态、代码及版本不单用字符串随意变动；默认初始值见DEL-12。敏感字段按DEL-13分级和加密，密钥引用非明文；金额统一ISO货币代码V(3)+口径C，实际币种精度及舍入需批准配置，M精度为设计选择而非企业现行标准。编号、日期、时区、字段上限均受模板/企业策略。状态机、业务不变量和跨行约束复核在权威事务；RLS不替代ABAC。

## 3. 身份、组织、授权与基础档案数据字典（DD-01）

| 建议表 | 专属字段（G/O按适用继承） | 约束/主要索引 |
|---|---|---|
| iam.tenant | id U(PK), code V(64), name V(200), state C, effective_from TS, effective_to TS?, authz_epoch L | code唯一；平台生命周期独立批准 |
| iam.company | code V(64), name V(200), parent_id U?, legal_party_id U?, state C | 租户+code唯一；parent_id索引；同租户无环 |
| iam.department | company_id U, parent_id U?, code V(64), name V(200), state C | 公司+code唯一；父公司一致及无环 |
| iam.person | person_no V(64), name V(100), contacts_enc T?, state C | tenant+person_no唯一；敏感字段ACL |
| iam.account | person_id U, issuer V(255), subject V(255), state C, authz_epoch L | tenant+issuer+subject唯一；不存密码 |
| iam.position | company_id U, code V(64), name V(100), state C | 同公司编号唯一 |
| iam.appointment | person_id U, company_id U, department_id U, position_id U, primary_flag B, valid_from TS, valid_to TS?, state C | person/company/state/时间索引；有效主岗及一致性校验 |
| iam.role | code V(64), template_code C?, name V(100), state C, current_version_id U? | code唯一；R20不可作为人类角色 |
| iam.role_version | role_id U, version_no I, actions J, checksum H, release_state C | role+version唯一；不可变发布 |
| iam.scope_rule | code V(64), version_no I, scope_kind C, condition_ast J, state C | 合法受控条件；禁止任意SQL |
| iam.role_grant | principal_kind C, principal_id U, role_version_id U, scope_id U, company_id U?, purpose C, valid_from TS, valid_to TS?, approved_by U, revoked_at TS?, state C | principal/state/有效期；完整授权链及委托上限 |
| iam.deny_policy | subject_kind C, subject_id U, resource_kind C, action_code V(80), scope_id U, policy_version I, valid_from TS, valid_to TS?, state C | 显式拒绝优先 |
| iam.share_grant | source_company_id U, target_company_id U, object_id U, subject_id U?, actions J, field_rule J, purpose C, valid_from TS, valid_to TS?, approval_ref U, state C | 同租户、资源与动作限权 |
| iam.field_policy | object_type_id U, field_key V(128), action_code V(80), scope_id U, level C, mask_rule J?, policy_version I, state C | field+action+version索引；read/mask/write/export分离 |
| iam.attachment_policy | purpose C, action_code V(80), scope_id U, level C, policy_version I, state C | 附件用途/动作/范围独立 |
| iam.delegation | principal_assignment_id U, delegate_assignment_id U, scope_id U, actions J, valid_from TS, valid_to TS, approval_ref U, reason T, state C | 原/实人员资格实时检查；无循环代理 |
| iam.service_identity | service_code V(64), credential_ref V(255), allowed_purpose J, state C | code唯一；凭证托管 |
| iam.execution_grant | service_id U, run_id U, object_id U?, revision_id U?, scope_spec J, purpose C, expires_at TS, policy_version I, state C | 短时限定；无业务全能账号 |
| iam.authorization_decision | actor_id U, assignment_id U?, resource_ref J, action_code V(80), decision C, reason_code C, policy_version I, trace_id V(64), decided_at TS | 追加；敏感值不入日志 |
| base.party | code V(64), name V(200), party_kind C, registration_ref T?, state C | tenant+code唯一；客户/供应商/主体由角色标签区分 |
| base.project | code V(64), name V(200), owner_company_id U, state C, responsible_id U? | 公司+code唯一 |
| base.bank_account | party_id U, bank_name V(200), account_enc T, account_fingerprint H, state C | 仅授权脱敏查阅，hash不可暴露 |
| base.seal | company_id U, code V(64), name V(100), seal_type C, custodian_position_id U, valid_from TS, valid_to TS?, state C, scope_rule_id U | 公司+code唯一；状态有效 |
| base.expense_category | code V(64), parent_id U?, name V(100), state C | 无环 |
| base.dictionary | code V(64), name V(100), state C | code唯一 |
| base.dictionary_item | dictionary_id U, stable_code V(64), parent_id U?, label V(200), version_no I, sort_order I, state C | 字典+code+version唯一；历史保留 |
| base.number_rule | resource_kind C, scope_id U, version_no I, pattern J, state C | 发布规则不可变 |
| base.number_counter | rule_id U, period_key V(32), scope_key V(128), next_no L | 组合唯一；并发行锁、允许间断不重复 |

## 4. 低代码与业务对象（DD-02/06）

| 表 | 专属字段 | 约束/主要索引 |
|---|---|---|
| biz.object_type | code V(64), name V(200), domain_kind C, current_version_id U?, state C | code唯一，BO保护类别不可配置绕过 |
| biz.object_type_version | type_id U, version_no I, field_schema J, relation_rules J, state C, checksum H | type+version唯一 |
| biz.form_definition | type_id U, code V(64), name V(200), current_version_id U?, state C | code唯一 |
| biz.form_version | form_id U, version_no I, schema J, layout J, validation_ast J, field_acl_ref U, checksum H, state C | 不可变发布 |
| biz.release_binding | type_version_id U, form_version_id U, workflow_version_id U, agent_binding_version_id U?, category_version_id U, policy_version I, checksum H, valid_from TS, state C | 匹配唯一发布集合 |
| biz.object | O, type_id U, object_no V(80), current_revision_id U?, approved_revision_id U?, approval_state C, execution_state C, archive_state C, business_state C | tenant+编号规则域唯一；owner/state/date索引 |
| biz.object_revision | O, object_id U, revision_no I, release_id U, parent_revision_id U?, answers J, change_reason T?, submitted_at TS?, snapshot_hash H?, state C | object+revision唯一；提交快照冻结 |
| biz.object_item | revision_id U, line_no I, name V(200), quantity M?, unit V(32)?, unit_price M?, amount M?, currency V(3)?, extensions J? | revision+line唯一；明细精确校验 |
| biz.object_relation | relation_code C, source_object_id U, source_revision_id U, target_object_id U, target_revision_id U, amount M?, ratio P?, currency V(3)?, basis C?, state C | REL-01—13；双向索引；同租户；禁止跨版本无效引用 |
| biz.contract | O, object_id U, revision_id U, kind C, subtype_code C, name V(200), signing_party_id U, counterparty_id U, opposing_no V(80)?, project_id U?, amount M, currency V(3), basis C, tax_amount M?, estimated_margin P?, cost_estimate M?, purpose T, terms J, start_date D?, end_date D?, effective_rule J?, seal_required B | revision唯一；金额合同>或=规则允许值；销售/采购分类 |
| biz.seal_request | O, object_id U, revision_id U, category_code C, subtype_code C, reason T, file_name V(255), seal_id U, copies I, planned_date D, project_id U? | 独立BO-02；copies>0 |
| biz.seal_execution | O, object_id U, approved_revision_id U, seal_id U, executor_id U, executed_at TS, copies I, result C, purpose T, error_reason T? | BO-03；执行记录唯一；累计份数限额 |
| biz.procurement_request | O, object_id U, revision_id U, category C, purpose T, supplier_id U?, project_id U?, amount M, currency V(3), needed_date D? | BO-05；明细biz.object_item |
| biz.payment_request | O, object_id U, revision_id U, category C, payer_party_id U, payee_party_id U, account_id U?, sales_contract_id U?, procurement_contract_id U?, plan_id U?, purpose T, amount M, currency V(3), basis C, desired_date D?, expense_category_id U? | BO-06；项目类sales_contract_id必填且仅一个主合同 |
| biz.receipt_plan | O, object_id U, contract_id U, contract_revision_id U, plan_version I, stage V(100), amount M, ratio P?, currency V(3), basis C, due_date D?, trigger_rule J?, responsible_id U, state C | BO-07；合同、版本、期次；日期或条件必有 |
| biz.receipt_fact | O, object_id U, payer_party_id U, receiver_party_id U, account_id U?, received_date D, amount M, currency V(3), basis C, external_ref V(200)?, state C, confirmed_by U?, confirmed_at TS? | BO-08；确认需凭证；重复流水检测 |
| biz.invoice_request | O, object_id U, revision_id U, sales_contract_id U, approved_contract_revision_id U, issuer_party_id U, customer_id U, invoice_type C, amount M, currency V(3), basis C, content T, billing_info_enc T? | BO-09；销售合同必填，额度 |
| biz.issued_invoice | O, object_id U, request_id U, invoice_identity V(200), invoice_type C, issuer_party_id U, buyer_party_id U, issued_date D, net_amount M, tax_amount M?, gross_amount M, currency V(3), state C, confirmed_by U?, confirmed_at TS? | BO-10；票种+主体+标识去重；确认冻结 |
| biz.payment_plan | O, object_id U, contract_id U, contract_revision_id U, plan_version I, stage V(100), amount M, ratio P?, currency V(3), basis C, due_date D?, trigger_rule J?, responsible_id U, state C | BO-11；合同版本固定 |
| biz.payment_fact | O, object_id U, request_id U, approved_revision_id U, payer_party_id U, payee_party_id U, account_id U?, paid_date D, amount M, currency V(3), basis C, external_ref V(200)?, result C, state C, confirmed_by U?, confirmed_at TS? | BO-12；批准、凭证及金额核验 |
| biz.received_invoice | O, object_id U, supplier_id U, buyer_party_id U, invoice_identity V(200), invoice_type C, issue_date D, received_date D, net_amount M, tax_amount M?, gross_amount M, currency V(3), state C, confirmed_by U?, confirmed_at TS? | BO-13；票种/主体/标识唯一事实或核验异常 |
| biz.fact_allocation | O, object_id U, fact_object_id U, target_contract_id U, target_plan_id U?, target_request_id U?, amount M, currency V(3), basis C, direction C, original_allocation_id U?, confirmed_at TS?, state C | BO-14；同口径；分配总额及逆向限额在事务校验 |
| biz.leave_application | O, object_id U, revision_id U, person_id U, kind C, start_at TS, end_at TS, duration M, duration_unit C, reason T | BO-15；时间合法 |
| biz.travel_application | O, object_id U, revision_id U, start_at TS, end_at TS, destination V(200), purpose T, budget M, currency V(3) | BO-16；预算口径 |
| biz.reimbursement | O, object_id U, revision_id U, expense_category_id U, total M, currency V(3), reason T | BO-17；明细/凭证合计 |
| biz.custom_application | O, object_id U, revision_id U, title V(200), reason T | BO-18；动态字段在object_revision.answers |
| biz.quota_bucket | O, authority_object_id U, dimension C, currency V(3), basis C, allowed_amount M, confirmed_net M, pending_amount M, approved_remaining M | 组合唯一；余额锁；派生统计须核对事实 |
| biz.quota_reservation | bucket_id U, request_id U, request_revision_id U, reserved_amount M, pending_remaining M, approved_remaining M, state C | bucket+request+revision唯一；不可负 |
| biz.quota_movement | bucket_id U, reservation_id U?, fact_id U?, original_movement_id U?, direction C, delta_e M, delta_p M, delta_q M, action_code V(80), idempotency_ref U | 追加唯一动作，权威余额重算 |
| biz.fact_correction | original_fact_id U, correction_fact_id U, correction_kind C, approved_ref U, reason T, amount M, currency V(3), basis C, confirmed_at TS | 追加；不覆盖旧事实 |

每个BO有稳定object_id及权威修订，域专表保存类型化字段；重复同名核心字段以域专表为权威，JSONB仅扩展及只读快照。业务API统一写入事务，拒绝客户端写归属、状态、余额、审批、核验。BO-04对应doc.archive_record（见第6节），不重复创建档案实体。正式事实可由对象管理外壳支持草稿阶段，确认后以追加更正方式变动；事实状态标记与净额不可直接编辑。计划及合同历史版本保留，旧审批不得移植。

## 5. 工作流与审批（DD-03）

| 表 | 专属字段 | 约束/索引 |
|---|---|---|
| wf.workflow_definition | code V(64), type_id U, name V(200), current_version_id U?, state C | code唯一 |
| wf.workflow_version | workflow_id U, version_no I, bpmn T, manifest J, checksum H, release_state C | 版本唯一 |
| wf.node_definition | workflow_version_id U, node_key V(80), node_type C, candidate_rule J, action_set J, required_fields J, deadline_rule J?, agent_binding_id U?, sod_rule J | version+node唯一 |
| wf.edge_definition | workflow_version_id U, from_key V(80), to_key V(80), condition_ast J?, default_flag B | 图验证 |
| wf.process_instance | O, object_id U, revision_id U, release_id U, workflow_version_id U, engine_ref V(128), state C, round_no I | 业务实例关联唯一，engine_ref索引 |
| wf.node_occurrence | instance_id U, node_key V(80), round_no I, branch_key V(80), entered_at TS, exited_at TS?, assignment_snapshot J, state C | 实例+轮次/分支索引 |
| wf.task | O, occurrence_id U, original_person_id U?, assignee_id U?, assignment_id U?, group_id U?, state C, deadline TS?, decision_at TS? | assignee/state/deadline索引 |
| wf.task_assignment_history | task_id U, original_person_id U?, actual_person_id U?, assignment_id U?, delegation_id U?, reason T, policy_version I, assigned_at TS | 追加 |
| wf.approval_group | occurrence_id U, roster J, threshold_rule J, denominator I, state C, closed_at TS? | 一节点轮次组；按组锁定 |
| wf.approval_ballot | group_id U, person_id U, actual_person_id U, decision_id U, vote C | group+真实席位唯一，防多任职重复投票 |
| wf.task_decision | task_id U, actor_id U, actual_actor_id U, action_code C, opinion_ref U?, policy_version I, prior_state C, new_state C, idempotency_ref U, decided_at TS | 追加；终局决定唯一 |
| wf.business_execution_link | instance_id U, approved_revision_id U, fact_object_id U, operation_kind C, state C, correlation_id V(64) | 实例/事实唯一 |
| wf.async_wait | instance_id U, task_id U?, run_id U, revision_id U, deadline TS, state C | run唯一；迟到隔离 |
| wf.exception_case | O, instance_id U?, task_id U?, category C, reason_code C, responsible_scope J, state C, retry_count I, resolved_at TS? | 责任/状态查询 |

同库事务优先方案仅在POC-03验证成功后实施；Flowable内部ACT_*表不纳入自研字段字典，专用适配层不直接改引擎表。

## 6. 文件、OCR和电子档案（DD-04）

| 表 | 专属字段 | 约束/索引 |
|---|---|---|
| doc.file_document | O, display_name V(255), current_version_id U?, state C | 归属/状态索引 |
| doc.file_blob | storage_key V(512), sha256 H, byte_size L, encryption_key_ref V(255), scan_state C, integrity_state C | tenant+hash+size去重候选；私有key |
| doc.file_version | O, file_id U, version_no I, blob_id U, original_name V(255), detected_mime V(128), byte_size L, sha256 H, source_type C, parent_version_id U?, state C | file+version唯一；内容固定 |
| doc.file_link | O, object_id U, revision_id U, file_version_id U, purpose C, required_flag B, classification_override C?, state C | 版本+用途；多对象ACL独立 |
| doc.upload_session | actor_assignment_id U, expected_size L, expected_hash H?, allowed_type J, expires_at TS, state C, idempotency_ref U | 过期索引 |
| doc.parse_job | source_version_id U, source_hash H, profile_version V(80), state C, deadline TS, active_run_id U? | 文件/版本索引 |
| doc.parse_run | job_id U, attempt I, result_id U?, state C, error_code C?, started_at TS?, ended_at TS? | job+attempt唯一 |
| doc.parse_result | run_id U, source_hash H, status C, page_count I, failed_pages J? | run唯一 |
| doc.parse_page | result_id U, page_no I, width P, height P, rotation I, coordinate_system C | result+page唯一 |
| doc.parse_block | page_id U, block_key V(80), bbox J?, text T, char_range J?, confidence P?, reading_order I, source_kind C | page+block唯一；文本继承ACL |
| doc.evidence_ref | file_version_id U, source_hash H, result_id U?, page_id U?, block_id U?, position J, excerpt_hash H?, purpose C, target_ref J | 不可变、引用需再次鉴权 |
| doc.archive_record | O, object_id U, source_revision_id U, archive_no V(80), archive_version I, approved_version_set J, execution_refs J, retention_policy_version U, state C, verified_by U?, verified_at TS? | BO-04；档案号/版本唯一 |
| doc.archive_item | archive_id U, file_version_id U, purpose C, item_order I, sha256 H | 清单冻结 |
| doc.archive_action | archive_id U, action_code C, actor_id U, reason T, approval_ref U?, occurred_at TS | 追加 |
| doc.retention_policy | code V(64), version_no I, classification C, start_rule J, duration_rule J, disposition_rule J, state C | 企业规则发布 |
| doc.hold | resource_kind C, resource_id U, reason T, placed_by U, placed_at TS, released_by U?, released_at TS?, approval_ref U? | 保全阻断处置 |

## 7. Agent、模型工具与知识库（DD-05）

下列AI/KB表归独立服务边界，跨OA引用仅ID+tenant+修订/hash，必须走受控API，不跨库写主业务。密级同源、向量不混用不同模型空间。

| 表 | 专属字段 | 约束/索引 |
|---|---|---|
| ai.agent_definition | O, code V(64), category C, name V(200), current_version_id U?, state C | code唯一 |
| ai.agent_version | agent_id U, version_no I, instruction T, input_schema J, output_schema J, triggers J, policy_id U, checksum H, state C | 发布不可变 |
| ai.agent_binding | version_no I, release_ref U, scene C, role_code C?, node_key V(80)?, trigger C, graph_version_id U?, agent_version_id U?, condition_ast J, state C | 有效规则唯一 |
| ai.agent_policy_version | route_version_id U, knowledge_versions J, tool_versions J, scope_spec J, budget_rule J, egress_rule J, state C | 版本锁定 |
| ai.orchestration_version | code V(64), version_no I, graph J, checksum H, state C | DAG无环 |
| ai.orchestration_node | graph_version_id U, node_key V(80), node_type C, dependencies J, io_map J, condition_ast J?, timeout_ms L, max_retry I, failure_policy C | graph+key唯一 |
| ai.agent_test | agent_version_id U, dataset_ref U?, input_ref J, result_ref J?, status C | 授权测试 |
| ai.agent_release | agent_version_id U, approver_id U, publisher_id U, effective_at TS, status C | SOD |
| ai.agent_run | O, agent_version_id U, binding_id U, object_ref U, revision_ref U, task_ref U?, grant_ref U, trigger_id V(128), trace_id V(64), state C, deadline TS, budget_rule J | 触发幂等；版本固定 |
| ai.step_run | run_id U, node_key V(80), attempt I, state C, actual_versions J, result_ref J?, error_code C?, usage J? | run+node+attempt唯一 |
| ai.ai_candidate | O, run_id U, object_ref U, revision_ref U, target_path V(255), schema_version V(80), typed_value J?, confidence_hint P?, status C, evidence_refs J, target_row_version L | 幂等候选；不权威写入 |
| ai.candidate_decision | candidate_id U, human_actor_ref U, outcome C, confirmed_value J?, reason T?, decided_at TS | 追加 |
| ai.analysis | O, run_id U, kind C, visibility_rule J, content_ref J, evidence_refs J, state C | 个人/共享/草稿分离 |
| ai.conversation | O, actor_ref U, task_ref U?, object_ref U, revision_ref U, visibility_rule J, state C | 默认私人 |
| ai.conversation_turn | conversation_id U, turn_no I, role C, content_ref J, evidence_refs J?, run_id U? | conversation+turn唯一 |
| ai.model_provider | code V(64), endpoint_ref V(255), secret_ref V(255), location_kind C, state C | 凭证托管 |
| ai.model_version | provider_id U, model_key V(128), version_label V(128), capabilities J, license_ref V(255), route_constraints J, rate_plan J, state C | provider+model+version |
| ai.model_route_version | code V(64), version_no I, rules J, state C | 安全过滤优先 |
| ai.model_call | run_id U, model_version_id U, policy_decision_ref U, call_no I, tokens_in L?, tokens_out L?, cost M?, currency V(3)?, state C, error_category C? | 计费事实；未知不填0 |
| ai.tool_definition | code V(64), purpose C, state C | 注册白名单 |
| ai.tool_version | tool_id U, version_no I, param_schema J, result_schema J, endpoint_ref V(255), action_level C, scope_spec J, state C | 不可注册正式执行 |
| ai.tool_call | run_id U, tool_version_id U, idempotency_ref U?, policy_decision_ref U, state C, target_ref J, error_category C? | 参数/目标审计 |
| ai.budget_bucket | scope_key V(160), period_key V(32), currency V(3), limit_amount M, reserved M, settled M, token_limit L?, state C | 原子预算 |
| ai.budget_movement | bucket_id U, call_id U, reserved_delta M, settled_delta M, recorded_at TS | 追加 |
| kb.knowledge_base | O, code V(64), name V(200), current_version_id U?, state C | scope及ACL |
| kb.knowledge_version | kb_id U, version_no I, chunk_profile J, embedding_version_id U, vector_dim I, state C, effective_from TS?, effective_to TS? | 原子发布指针 |
| kb.knowledge_document | kb_version_id U, source_file_ref U, source_hash H, acl_ref J, classification C, state C | 同源授权 |
| kb.chunk | knowledge_document_id U, block_key V(128), position J, text T, text_hash H, acl_ref J, keyword_vector TSVECTOR?, embedding_ref U? | B-tree租户/ACL；GIN全文 |
| kb.embedding | chunk_id U, model_version_id U, dimension I, vector VECTOR(按所选版本), state C | 向量空间按模型/维度隔离；pgvector索引策略待POC-08 |
| kb.index_job | kb_version_id U, state C, attempt I, error_code C? | 索引失败不可发布部分结果 |
| ai.eval_dataset_version | O, code V(64), version_no I, consent_ref J, split_rule J, state C | 来源组隔离 |
| ai.eval_case | dataset_version_id U, source_group V(128), split C, input_ref J, gold_ref J, grading_rule J | 金标版本冻结 |
| ai.eval_run | dataset_version_id U, actual_versions J, metrics J, state C | 分子/分母/版本 |
| ai.eval_result | eval_run_id U, case_id U, prediction_ref J, score J, outcome C | run+case唯一 |
| ai.feedback | run_id U?, case_id U?, human_actor_ref U, kind C, correction_ref J, created_reason T? | 不直接训练 |

## 8. 消息、事件、审计及运维（DD-07）

| 表 | 专属字段 | 约束/索引 |
|---|---|---|
| ops.notification_template | code V(64), version_no I, event_type V(100), template J, recipient_rule J, channel_policy J, classification C, state C | 发布版本 |
| ops.notification | O, event_id U?, object_ref U?, revision_ref U?, task_ref U?, template_id U, purpose C | 事件+模板去重 |
| ops.recipient_message | notification_id U, person_id U, assignment_id U?, channel C, dedup_key V(160), visibility C, read_at TS?, state C | tenant+dedup唯一；person+state/date |
| ops.delivery_attempt | recipient_message_id U, attempt_no I, provider_ref V(128)?, state C, next_retry TS?, error_category C?, receipt_ref J? | 消息+attempt唯一 |
| ops.reminder_schedule | source_revision_id U, occurrence_key V(160), due_at TS, recipient_rule_version I, state C | occurrence唯一；due/state索引 |
| ops.notification_preference | person_id U, assignment_id U?, channel C, preference J, address_ref U?, policy_version I | scope |
| ops.event_outbox | event_id U, aggregate_type C, aggregate_id U, revision_id U?, seq L, event_type V(100), schema_version I, envelope J, payload_hash H, state C, lease_until TS?, attempt I, next_retry TS?, confirmed_at TS? | event_id唯一；aggregate+seq唯一；state/next_retry |
| ops.event_inbox | consumer_code V(80), event_id U, payload_hash H, state C, applied_at TS?, effect_ref J?, error_code C? | tenant+consumer+event唯一 |
| ops.event_delivery_attempt | event_id U, destination_ref V(128), attempt_no I, broker_receipt V(128)?, outcome C, error_code C? | event+dest+attempt |
| ops.dead_letter_case | event_id U, consumer_code V(80), reason_code C, retry_count I, state C, responsible_scope J, resolution_ref U? | event/consumer/state |
| ops.idempotency_record | actor_id U, action_code V(80), target_ref V(128), idempotency_key V(160), request_hash H, result_ref J?, state C, expires_at TS? | tenant+actor+action+target+key唯一 |
| ops.event_subscription | code V(64), version_no I, subscriber_id U, event_schema J, scope_spec J, endpoint_ref V(255), grant_ref U, delivery_policy J, state C | 版本固定 |
| ops.external_execution_intent | external_key V(160), operation C, request_hash H, state C, receipt_ref J?, reconcile_state C | tenant+operation+external_key唯一 |
| ops.event_checkpoint | consumer_code V(80), aggregate_id U, last_seq L | consumer+aggregate唯一 |
| ops.event_replay | event_id U, replay_id U, reason T, operator_id U, approval_ref U, state C, result_ref J? | 原事件不变 |
| ops.integration_endpoint | code V(64), version_no I, provider C, endpoint_ref V(255), secret_ref V(255), scope_spec J, state C | 固定批准目标 |
| ops.sync_mapping | endpoint_id U, external_type C, external_id V(160), internal_id U, external_version V(100)?, state C | endpoint+external_type+id唯一 |
| ops.batch_job | O, template_version V(80), file_version_id U?, direction C, scope_spec J, state C, progress I, output_file_id U?, expires_at TS? | 状态及幂等 |
| ops.batch_row | job_id U, row_no I, row_hash H, validation_result J, state C, result_ref J? | job+row唯一 |
| ops.audit_record | O(按适用), actor_type C, actor_id U, assignment_id U?, original_actor_id U?, actual_actor_id U?, action_code V(80), resource_ref J, prior_ref J?, after_ref J?, policy_version I, outcome C, reason_code C?, trace_id V(64), occurred_at TS, stream_key V(128), seq L, prev_hash H, record_hash H | 追加；stream+seq唯一；tenant/resource/time |
| ops.audit_anchor | stream_key V(128), first_seq L, last_seq L, head_hash H, signer_key_ref V(255), signature T, anchored_at TS | 锚点独立受控存储 |
| ops.incident | O, category C, severity C, resource_ref J, responsible_scope J, state C, first_at TS, last_at TS, resolution_ref J? | severity/state |
| ops.recovery_action | incident_id U, operator_id U, approval_ref U?, action_code C, reason T, result_ref J?, occurred_at TS | 追加 |
| ops.backup_run | environment_ref V(128), scope_spec J, checkpoint_ref J, manifest_hash H, state C, started_at TS, ended_at TS?, protected_ref V(255) | 备份目录非业务原文 |
| ops.restore_run | backup_id U, authorization_ref U, isolated_target V(128), result_manifest J?, rpo_seconds L?, rto_seconds L?, state C | 恢复演练 |
| ops.alert_rule | code V(64), version_no I, metric_key V(128), threshold_rule J, routing J, state C | 已发布策略 |

监控时序指标由可观测性候选组件维护，不将全量时序写OA业务库。具体保留/分区阈值以实际容量与许可确认。

## 9. 全域ER关系与业务关系约束

| 主实体 | 基数及关联 |
|---|---|
| tenant→company/department/person/account/role | 1:N；人员→任职1:N；部门/公司独立树；任职→岗位、部门N:1 |
| object_type→type_version/form_version/release_binding | 1:N；每份对象修订固定一个发布集合 |
| object→object_revision→typed domain record | 1:N；每修订对应类型化域快照；实际事实另对象 |
| object_revision→process_instance/task/decision | 1:N；节点轮次与审批组、席位投票固定 |
| file_document→file_version→blob | 1:N→N:1；file_link N:M对象版本 |
| object_revision→seal_execution→archive_record/item | 1:N执行及档案修订；所有附件指向固定版本 |
| agent_definition→agent_version→run/step/candidate | 1:N；候选及引用关联对象修订但不成为正式字段 |
| knowledge_base→knowledge_version→document→chunk→embedding | 1:N逐层；来源与ACL受控 |
| 权威事务→audit_record/event_outbox→event_inbox/notification | 1:N；投影不替代权威事实 |

| REL | 数据约束及落表 |
|---|---|
| REL-01 | biz.object_relation销售→采购申请1:N/N:M；类别需关联时校验 |
| REL-02 | object_relation销售↔采购合同N:M，金额/比例分摊受控 |
| REL-03 | object_relation采购申请→采购合同1:N/N:M，有效批准依据 |
| REL-04 | receipt_plan.contract_id/contract_revision_id，1:N |
| REL-05 | fact_allocation收款事实→合同/计划N:M，未分配单列 |
| REL-06 | invoice_request.sales_contract_id必填，1:N |
| REL-07 | issued_invoice.request_id，1:N，分批净额限批准额 |
| REL-08 | payment_plan及payment_request采购合同引用，条件必填 |
| REL-09 | payment_request.sales_contract_id项目类单一主合同，研发/日常非必填 |
| REL-10 | payment_fact.request_id/approved_revision_id，分批1:N |
| REL-11 | fact_allocation收票→采购合同N:M，供应商及分配校验 |
| REL-12 | seal_execution/ archive_record /file_link；合同一体化或独立用章 |
| REL-13 | process_instance/file_link/task_decision/AI候选；固定修订及独立ACL |

## 10. 金额与唯一性、并发及历史

A=有效允许额、E=净确认事实、P=待审批占用、Q=已批未执行余量；可用R=A−E−P−Q。quota_bucket按权威对象+维度+币种+口径唯一，已确认事实、reservation及movement是核对依据。正式提交、批准、执行确认、拒绝/撤回及合法释放在领域事务锁定同一额度行，多个桶固定顺序锁定并重算；不使用浮点，不将跨币种或税价口径直接累加。不处理不明币种换算，授权方式另定。实际确认事实唯一键及原始凭证、外部流水/发票标识校验；外部标识不充分或疑似重复进入异常，不强行合并。分配合计不得超过合法净额，同一实际事实不重复计入集团合计。冲正关联原事实，逆向金额限可冲余额；允许再申请额度按批准规则。历史变更追加，不能以直接修改列消除真实执行。

## 11. 索引、查询、RLS、安全及生命周期

所有租户数据表索引以tenant_id或等价分区边界为首要选择；高频索引按公司/对象类型/状态/时间、当前任务责任人/状态、合同编号、关系双向、凭证标识、待发/待重试和审计时间。查询计划使用真实授权过滤后再排序/聚合；JSONB按经批准的有限字段建立表达式/GIN索引（不对敏感扩展字段默认全文索引）；FTS/向量按源ACL前后复核。索引设计候选需保留查询性能、写放大及容量实测；不提前确定分区数量、近邻索引参数或物理部署容量。

RLS适用业务/元数据表FORCE RLS；非owner、非超级用户、无BYPASSRLS的业务连接；事务开始可信租户设置、缺失拒绝、连接归还清理，不能把设置权限开放给外部请求；专用服务/迁移/备份权限隔离。应用层RBAC+ABAC对象和字段策略不可由RLS替代。跨服务没有跨库FK的引用记录以权威API、签名/版本、恢复核对验证；不因关联可见授予目标权限。密级、文件、索引、审计、备份及缓存继承源策略；到期提醒不自动销毁，保全优先。

## 12. 迁移、恢复、验证及交接

Flyway按拥有域版本化迁移；正式编码后才生成SQL，需经审核、兼容性、空库初始化、升级、回滚及数据一致性验证。不可逆迁移需专门授权，禁止损坏历史。备份覆盖OA/引擎、身份映射、AI/KB、原文件、审计锚点和Outbox/Inbox等；隔离恢复校验hash、关系、额度与审计，真实外部发送暂停并核对。保持RPO≤1小时/RTO≤4小时初步目标，尚未验证。

DBT-01复合租户FK/RLS及连接池；DBT-02组织树无环及任职有效期；DBT-03 BO/修订/REL固定；DBT-04文件及证据hash；DBT-05金额精度及并发占用；DBT-06实际事实与分配/冲正唯一；DBT-07审批组并发；DBT-08候选不覆盖正式字段；DBT-09知识ACL向量；DBT-10事件去重及审计链；DBT-11版本迁移及恢复；DBT-12授权查询/索引性能。均为验证设计，未实际运行。最终实际数据库列级DDL、框架内部表、精度政策、保留、索引参数和容量需实施/PoC核验。本阶段DEL-11/12/13以本稿建议表与逻辑键交叉核对；DEL-14完成需求逐项追踪，不变更144项SRS及冻结验收编号。

## 附录A 全域逻辑ER关系图（概要视图）

图中各节点为逻辑聚合/表族，对应本文逐表字段字典；不代表已执行DDL。18类BO及13类REL的详细基数以第4、6、9节为准，跨服务箭头为授权引用而非跨库FK。

```mermaid
erDiagram
 TENANT ||--o{ COMPANY : contains
 COMPANY ||--o{ DEPARTMENT : contains
 TENANT ||--o{ PERSON : contains
 PERSON ||--o{ ACCOUNT : maps
 PERSON ||--o{ APPOINTMENT : holds
 DEPARTMENT ||--o{ APPOINTMENT : assigns
 POSITION ||--o{ APPOINTMENT : assigns
 APPOINTMENT ||--o{ ROLE_GRANT : receives
 ROLE ||--o{ ROLE_GRANT : grants
 OBJECT_TYPE ||--o{ RELEASE_BINDING : versions
 RELEASE_BINDING ||--o{ OBJECT_REVISION : binds
 OBJECT ||--o{ OBJECT_REVISION : revisions
 OBJECT_REVISION ||--o{ PROCESS_INSTANCE : starts
 PROCESS_INSTANCE ||--o{ TASK : contains
 TASK ||--o{ TASK_DECISION : records
 OBJECT_REVISION ||--o{ FILE_LINK : attaches
 FILE_VERSION ||--o{ FILE_LINK : links
 FILE_DOCUMENT ||--o{ FILE_VERSION : versions
 FILE_BLOB ||--o{ FILE_VERSION : stores
 OBJECT_REVISION ||--o{ ARCHIVE_RECORD : archives
 ARCHIVE_RECORD ||--o{ ARCHIVE_ITEM : contains
 FILE_VERSION ||--o{ ARCHIVE_ITEM : references
```

```mermaid
erDiagram
 SALES_CONTRACT ||--o{ RECEIPT_PLAN : plans
 SALES_CONTRACT ||--o{ INVOICE_REQUEST : authorizes
 INVOICE_REQUEST ||--o{ ISSUED_INVOICE : records
 SALES_CONTRACT ||--o{ SALES_PURCHASE_LINK : relates
 PURCHASE_CONTRACT ||--o{ SALES_PURCHASE_LINK : relates
 PURCHASE_REQUEST ||--o{ PROCUREMENT_LINK : links
 PURCHASE_CONTRACT ||--o{ PROCUREMENT_LINK : links
 PURCHASE_CONTRACT ||--o{ PAYMENT_PLAN : plans
 PURCHASE_CONTRACT o|--o{ PAYMENT_REQUEST : supports
 SALES_CONTRACT o|--o{ PAYMENT_REQUEST : main_project
 PAYMENT_REQUEST ||--o{ PAYMENT_FACT : records
 RECEIPT_FACT ||--o{ RECEIPT_ALLOCATION : allocates
 SALES_CONTRACT ||--o{ RECEIPT_ALLOCATION : receives
 RECEIVED_INVOICE ||--o{ INVOICE_ALLOCATION : allocates
 PURCHASE_CONTRACT ||--o{ INVOICE_ALLOCATION : receives
 QUOTA_BUCKET ||--o{ QUOTA_RESERVATION : controls
 QUOTA_RESERVATION ||--o{ QUOTA_MOVEMENT : traces
 APPROVED_OBJECT ||--o{ SEAL_EXECUTION : authorizes
 APPROVED_OBJECT ||--o{ ARCHIVE_RECORD : archives
```

图中SALES/PURCHASE_CONTRACT是biz.contract的类别视图，LINK对应biz.object_relation，ALLOCATION对应biz.fact_allocation的类别视图，APPROVED_OBJECT为批准修订；PAYMENT_REQUEST为项目时main_project必填且最多一个。非项目可为空。不是额外物理表。

```mermaid
erDiagram
 AGENT_DEFINITION ||--o{ AGENT_VERSION : publishes
 AGENT_VERSION ||--o{ AGENT_RUN : runs
 AGENT_RUN ||--o{ STEP_RUN : executes
 AGENT_RUN ||--o{ AI_CANDIDATE : proposes
 AGENT_RUN ||--o{ MODEL_CALL : calls
 AGENT_RUN ||--o{ TOOL_CALL : calls
 CONVERSATION ||--o{ CONVERSATION_TURN : contains
 KNOWLEDGE_BASE ||--o{ KNOWLEDGE_VERSION : publishes
 KNOWLEDGE_VERSION ||--o{ KNOWLEDGE_DOCUMENT : includes
 KNOWLEDGE_DOCUMENT ||--o{ CHUNK : splits
 CHUNK ||--o{ EMBEDDING : embeds
 EVAL_DATASET_VERSION ||--o{ EVAL_CASE : includes
 EVAL_RUN ||--o{ EVAL_RESULT : measures
 EVENT_OUTBOX ||--o{ EVENT_INBOX : consumes
 EVENT_OUTBOX ||--o{ NOTIFICATION : triggers
 NOTIFICATION ||--o{ RECIPIENT_MESSAGE : routes
 RECIPIENT_MESSAGE ||--o{ DELIVERY_ATTEMPT : retries
 AUDIT_RECORD }o--|| AUDIT_ANCHOR : verifies
```

第三图事件跨服务边界为逻辑关系，审计锚点覆盖链范围（并非每条日志直接FK）；具体完整性锚定方案待PoC。图形预览以Page渲染能力为准，本文字段及关系表为权威设计文本。

## Stage 02-A.8 正式审核结论与交接

2026-12-29，项目负责人十项审核全部批准，补充说明暂无：DEL-10数据库分域、149张建议物理表、18 BO/13 REL及数据隔离；DEL-11 API/26事件契约；DEL-12多维状态、16审批动作及16类事务；DEL-13定稿20身份、48页面、56动作组及独立动作映射；12项职责分离、AI安全红线、交叉追踪及验证场景与遗留安排全部批准。DEL-10—13 V1.0正式生效，Stage 02-A.8关闭，进入02-A.9编制DEL-14/15。仅设计批准，不代表已实现或已通过实际测试，不授权编码、仓库变更、真实数据/模型调用或部署。