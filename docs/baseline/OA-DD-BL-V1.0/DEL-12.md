# DEL-12｜智能OA系统状态机与事务一致性设计 V1.0

**Stage 02-A.8｜2026-12-29｜最终审核批准、阶段关闭｜不开始正式编码**

依据[DD-03工作流](https://chatgpt.com/space/page_c24caf2336a081919f611d4a56f6e865)、[DD-04文件档案](https://chatgpt.com/space/page_fd3f191fb7f88191b53a866de4ce2dbe)、[DD-05 Agent](https://chatgpt.com/space/page_aa9e17226fc88191b0737ad063e33df9)、[DD-06核心业务](https://chatgpt.com/space/page_aeaf18de99d8819184a8d3f36b3f5bfe)、[DD-07消息审计](https://chatgpt.com/space/page_9a44d3edc88081918df853dd9697fb1a)、[DEL-10数据字典](https://chatgpt.com/space/page_c3cb82bc2ecc81918ce31874ee49f4fe)、[DEL-11 API及事件](https://chatgpt.com/space/page_97e8523f0cf4819193e8f8d24533d8bb)。状态码是统一候选工程契约，保留已有原始业务编号及语义。未列转换默认拒绝；不允许通用PATCH状态。每个动作执行必须通过DEL-13的独立动作、完整授权链、实时状态/版本、职责分离、必要证据及幂等校验。以下无实际执行结果。

## 1. 状态多维隔离

| 维度 | 归属/状态集合 |
|---|---|
| 审批 | object.approval_state/process_instance.state：DRAFT、IN_REVIEW、RETURNED、REJECTED、APPROVED、WITHDRAWN、TERMINATED、EXCEPTION |
| 任务 | task.state：PENDING、ACTIVE、DELEGATED、TRANSFERRED、COMPLETED、CANCELLED、EXCEPTION、EXPIRED（只作异常，不自动同意） |
| 执行 | object.execution_state：NOT_REQUIRED、NOT_STARTED、PENDING_EXECUTION、PARTIAL、EXECUTED、FAILED、REMAINDER_CANCELLED、EXCEPTION |
| 档案 | object.archive_state/archive_record.state：NOT_REQUIRED、PENDING_SCAN、DRAFT、PENDING_VERIFY、NEEDS_CORRECTION、ARCHIVED、SUPERSEDED、VOID（授权） |
| 签署/合同履约 | object.business_state：DRAFT、PENDING_SIGN、SIGNED、EFFECTIVE_PENDING、EFFECTIVE_CONFIRMED、PERFORMING、FULFILLED、EXPIRED、TERMINATED、VOID |
| 财务事实核验 | 各fact.state：DRAFT、PENDING_VERIFY、CONFIRMED、RETURNED、PARTIALLY_REVERSED、REVERSED |
| 计划 | 计划状态：DRAFT、CONFIRMED、SUPERSEDED、CANCELLED；显示派生PENDING_DUE/DUE/PARTIAL/COMPLETED/OVERDUE/EXCEPTION |
| 额度占用 | reservation：PENDING、APPROVED、PARTIALLY_EXECUTED、EXECUTED、RELEASED、EXCEPTION |
| 异步 | AI/OCR/集成独立状态，不替代业务状态 |

审批通过不等于实际支付、开票、签署、盖章；真实盖章与扫描上传不等于归档核验，归档完成不等于履约、财务或票据结清。合同实际生效条件由企业配置且人工确认，不能用系统状态代替法律判断。各状态版本及事件记录独立；如档案补正只变更档案维度，保持原批准和已确认事实。

## 2. 审批对象与任务全局转换（WA-01—16）

| WA/原子动作 | From→To及前置 | PM授权与事务结果 |
|---|---|---|
| WA-01 发起草稿 | 无→DRAFT；类别、任职、模板有效 | PM-13/16/17/27/36/40等独立create；生成对象修订 |
| WA-02 提交/重提 | DRAFT/RETURNED→IN_REVIEW；完整字段/文件/关系、唯一规则，锁定发布集合 | PM相应submit或PM-23 resubmit；对象、P占用、流程任务、审计Outbox |
| WA-03 同意 | 活动任务→COMPLETED，实例依汇聚/路由保持IN_REVIEW或APPROVED | PM-19—22/28/37/41；真实人、节点、SOD；只形成决定与必要P→Q |
| WA-04 拒绝 | 活动→COMPLETED，按规则拒绝/收口；原因必填 | 相应decide；释放允许未执行占用，不抹事实 |
| WA-05 退回 | 当前节点→RETURNED或已发布被退目标新轮次；取消/冻结影响任务 | 相应decide RETURN；旧决定保留、修订及重审；占用按规则释放/重新核验 |
| WA-06 撤回 | IN_REVIEW→WITHDRAWN，仅无有效后续处理且不可逆执行尚未发生等批准条件 | PM-23 withdraw；释放合法未执行额 |
| WA-07 终止/撤销 | 合法状态→TERMINATED；核验已发生事实 | PM-23 terminate，人工受控撤销/更正；不能消灭实付/实章 |
| WA-08 转办 | ACTIVE→TRANSFERRED且产生关联ACTIVE；目标资格与版本 | PM-25 transfer；原席位不增加 |
| WA-09 委托 | 有效ACTIVE/DELEGATED→真实代理办理；原/实际资格同时满足 | PM-24代理批准+相应decide动作；记录双身份 |
| WA-10 交接/重新分配 | EXCEPTION/ACTIVE→合法ACTIVE，原因及目标 | PM-25/26；仅业务授权，技术人员不代批 |
| WA-11 超时 | ACTIVE保持或EXCEPTION/EXPIRED标记 | 受限系统任务按发布期限提醒/升级；禁止默认同意 |
| WA-12 AI候选回写 | 合法run且修订/权限匹配，候选生成或PARTIAL/FAILED | PM-53 candidate.write；不产生正式审批或正式值 |
| WA-13 用章登记 | APPROVED+PENDING_EXECUTION→PARTIAL/EXECUTED/FAILED；有效印章/份数/证据 | PM-29 seal.execute_record，实际人工；发EV-08 |
| WA-14 扫描/核验 | EXECUTED→PENDING_SCAN→PENDING_VERIFY→ARCHIVED或NEEDS_CORRECTION | PM-30/31分别授权；固定版本，发EV-12 |
| WA-15 财务登记/核验 | 批准待执行或授权收款/收票→草稿→待核验→确认/退回 | PM-34/35/38/42/43/44分离动作；仅确认迁移E/Q、实际事实 |
| WA-16 更正/冲正/作废/取消剩余 | 已确认事实→部分/完全反向，未执行余量取消 | PM-35/38/42/44独立correct或cancel_remainder；批准依据及反向记录 |

任务进入节点由引擎适配层和OA领域守卫配合。候选人为空或冲突→EXCEPTION，不跳过。动态候选按岗位、角色、上下级、业务关联及已发布规则解析，外部权限撤销实时阻止决定。会签group固定分母/席位及批准阈值，默认全员会签、任何拒绝按规则收口；或签首个有效同意完成并关闭余任务，全拒绝才拒绝。对同一自然人席位去重，代理实际人及双人规则分别检查；同一组并发锁定组行及投票唯一键，最后一票只产生一次结果。退回新轮次与重审不覆盖旧投票，旧任务不可继续办理。人工决定发生后不得因AI迟到修改决定。

## 3. 发布版本状态机

对象类型、表单、流程、Agent、知识、工具、规则采用统一基本生命周期：DRAFT→TESTING→REVIEW_PENDING→PUBLISHED；失败回DRAFT（记录测试）；PUBLISHED→DISABLED/SUPERSEDED（保留历史）。PM-46/49配置与测试，PM-47/50批准、发布、停用、回滚分别授权。发布冻结版本内容/hash，表单+对象+流程+Agent绑定唯一集合。回滚创建新的生效指针指向已批准兼容版本，不改旧快照；运行实例持原版本，撤权/紧急停用仍实时阻断。知识新版本索引未完全可用不得发布，旧版本只在仍授权且有效情况下保留，安全失效不因回滚恢复。

## 4. 合同、独立用章与电子档案

| 动作/状态 | 转换条件/失败 |
|---|---|
| 新建合同/独立用章 | DRAFT→IN_REVIEW，按销售/采购/非金额用章入口规则；原始文件READY，绑定批准修订 |
| 审批及用章授权 | IN_REVIEW→APPROVED，同时执行PENDING_EXECUTION；合同FP-02/03在同一业务对象，独立用章FP-01另对象 |
| 实际盖章 | PENDING_EXECUTION→PARTIAL/EXECUTED/FAILED；逐次登记、印章/份数/计划限制，已实际盖章不可技术撤销 |
| 扫描上传 | 实际执行后PENDING_SCAN→PENDING_VERIFY；SIGNED_SCAN固定版本、完整页；缺件或不一致待补正 |
| 档案核验 | PENDING_VERIFY→ARCHIVED/NEEDS_CORRECTION；授权档案员，检查有效批准版本、执行、完整扫描hash |
| 档案补正 | NEEDS_CORRECTION→PENDING_VERIFY；已归档更正经授权产生新档案修订，原ARCHIVED修订保留 |
| 合同生效/履行 | PENDING_SIGN→SIGNED→EFFECTIVE_PENDING→EFFECTIVE_CONFIRMED→PERFORMING→FULFILLED/EXPIRED；按批准条件及真实证据人工记录，执行/档案不自动驱动 |
| 实质变更 | 现行批准版本保留；新revision DRAFT→重审；原批准只对原版有效，已执行事实不覆盖 |
| 终止/作废 | 经授权记录终止/作废及依据；实际支付/盖章/票据仍须事实更正或业务处理 |

核验前需文件READY、完整扫描件与已批准清单/实际执行匹配、SOD-04/05；非实体用章例外必须明确企业规则，仍保留有效最终签署文件。档案保全状态独立，hold→授权release_hold后方可考虑按政策处置；到期仅提醒。印章累计份数以已合法登记实际执行数计，锁批准对象/执行余量，不能超批。

## 5. 四类财务事实与通用付款

| 维度 | 状态/动作门禁 |
|---|---|
| 销售收款计划（BO-07） | 草稿→人确认→生效/计划修订；到期状态由确认分配计算 |
| 实际收款（BO-08） | DRAFT→PENDING_VERIFY（凭证、主体、日期、Money）→CONFIRMED/RETURNED；核验后才统计，反向事实更正 |
| 开票申请（BO-09） | 草稿→提交P占用→批准Q→待实际开票；拒绝/撤回合法释放 |
| 实际开票（BO-10） | 登记→待核验→确认，分批每笔x≤Q且真实票据；红冲/作废以已授权反向事实 |
| 付款计划（BO-11） | 合同/修订绑定、计划版本管理；已确认事实不随计划改写 |
| 通用付款（BO-06） | 研发/日常不强制关联销售合同；项目必须且每单一个主销售合同；属于采购合同项下按规则必关联采购合同/计划 |
| 实际付款（BO-12） | 批准后授权人工真实外部支付再登记凭证，待核验→确认；失败/部分、取消剩余不等于退款 |
| 采购收票（BO-13） | 上传原件→OCR候选→人工确认→待核验→确认/退回；重复/冲突待处置；红冲作废留痕 |
| 分配（BO-14） | 待核验/确认/部分冲正/已冲正；同币种口径，净额和各目标限制；未分配单列 |

确认状态和执行状态并行：例如付款申请APPROVED且执行PARTIAL，实际付款记录CONFIRMED且Q余量仍存在。取消未执行余量将相应Q释放、申请执行REMAINDER_CANCELLED/PARTIAL（保留已执行金额），不产生逆向资金事实。“失败”可能表示外部结果未知，必须先核对真实结果。重复流水、票据唯一标识按票种/主体等规则检测，缺少标识或疑似重复转人工核验，禁止凭猜测直接认定重复或入账。已确认事实不允许退回草稿；更正生成引用原事实的新记录，允许部分逆向。

## 6. 金额事务与锁定顺序

每个quota_bucket以权威对象/维度/币种/金额口径唯一：A允许额，E净确认事实，P在途占用，Q批准未执行余量，R=A−E−P−Q。各桶约束E/P/Q及可冲余额；异常历史可显示负差额并阻止新增申请，不隐藏。确认事实与movement、reservation、bucket、审计及Outbox同一领域事务；不把下游台账当权威。

| 命令 | 条件及原子变化 |
|---|---|
| 提交本次x | x>0，R≥x，各附加桶均满足；P+=x，建立reservation |
| 批准 | 仍有合法P余额；P−=x、Q+=x，不增加E |
| 拒绝/合法撤回 | P−=对应未批准余量，记录释放 |
| 实际核验x | x>0且Q≥x；唯一fact确认，E+=x、Q−=x，分配及凭证一致 |
| 批准未执行部分取消 | Q−=合法未执行余量，真实事实不变 |
| 更正/冲正y | 绑定原已确认可冲额度，净事实E减少或等价反向；是否允许产生新可申请额按发布政策处理 |
| 合同基数调整 | 新A须核对E/P/Q、已批准版本及现有事实，冲突进入授权调整；不得强制释放 |

候选实施锁序：查并锁请求/授权版本→额度主体按确定性主键顺序→对应reservation→事实及分配唯一键→必要审计和事件；相互重叠的命令统一排序以减少死锁，全部锁定后复验数据与权限；死锁/竞争仅有限重试且同幂等键，不持锁跨外部调用。有多个子额度约束同一事实时，各约束更新同事务，集团统计事实只计一次。具体锁粒度及隔离级别须并发PoC-03/06/11验证。

合成例：A=100,000，E=30,000，P=10,000，Q=20,000，R=40,000；确认8,000后E=38,000，Q=12,000，R仍40,000；取消余量12,000后R=52,000。两笔并发提交30,000且仅剩40,000，仅一笔获占用。分配合计为净事实上限，单一付款同时约束采购与项目额度不产生两个实际事实。

## 7. 财务事实、台账和外部未知结果

实际事实以经人工核验的不可变确认记录为准，台账按确认/冲正/分配重算；P、Q未确认不得算入E。销售收款、开票、采购付款、收票独立计算；按同币种及口径展示，逾期按计划确认分配，未分配单列；聚合权限不允许反推无权合同。事实的业务日期与确认时间分别记录。外部实际操作未在OA确认时，在异常中心标记待核对，不能再次执行；MVP不直接支付、税务开票、签署。以真实凭证和独立核验确认后唯一生成事实；外部重复回调只提供授权候选/收据，不自动确定财务事实。

## 8. 文件、OCR、知识及Agent状态

| 资源 | 转换与约束 |
|---|---|
| upload_session/file_version | UPLOADING→QUARANTINED→READY/REJECTED；超时EXPIRED；READY损坏INTEGRITY_ERROR，恢复同hash或新版本；RETIRE/DISPOSE需审批/保全检查 |
| parse_job/run | QUEUED→RUNNING→SUCCEEDED/PARTIAL/FAILED/CANCELLED；重试新run；源文件变更/撤权结果STALE |
| ai.agent_run | QUEUED→RUNNING→SUCCEEDED/PARTIAL/FAILED/BLOCKED/CANCEL_REQUESTED→CANCELLED/STALE；仅允许RUNNING合法结果落候选 |
| ai.ai_candidate | CANDIDATE/UNKNOWN/CONFLICT/INVALID→ACCEPTED/EDITED/REJECTED/STALE；真实用户确认、版本和字段权限；不覆盖已修改正式字段 |
| kb.knowledge_version | DRAFT→INDEXING→TESTING→REVIEW_PENDING→PUBLISHED/DISABLED；失败FAILED或退回；撤权即拒绝、缓存异步清理 |
| eval_run | QUEUED→RUNNING→SUCCEEDED/FAILED/CANCELLED；缺样本不能宣称达标；发布门禁独立 |

AI取消为尽力停止，已发生用量仍记录；模型失败或超时走人工路径，必需文件和权限门禁不许被降级。模型版本或知识不可用不隐式替换为违规云端。个人问答、共享分析、正式意见分别持权；AI只能草稿及授权候选，正式意见由人确认后受WA动作记录。

## 9. 消息、集成、导入导出及异常状态

| 对象 | 转换及恢复 |
|---|---|
| Outbox | PENDING→CLAIMED→CONFIRMED；确认未知/租约过期重领；RETRY_WAIT/DEAD；同eventId |
| Inbox | RECEIVED→PROCESSING→APPLIED或FAILED/BLOCKED/STALE；成功与本地效果同事务，提交后ACK |
| 通知投递 | PENDING→SENDING→ACCEPTED→DELIVERED（有可靠凭据）；UNKNOWN、FAILED、RETRY_WAIT、SUPPRESSED/CANCELLED；阅读UNREAD/READ独立 |
| 订阅/回调 | DRAFT→REVIEW_PENDING→ACTIVE→DISABLED；回调验签、去重、权限；接收成功≠业务确认 |
| 外部执行意图 | PENDING→SENT→ACKNOWLEDGED/UNKNOWN→RECONCILED/FAILED；未知先对账，不盲重试 |
| 导入 | UPLOADED→PREVIEWED→CONFIRMED→RUNNING→SUCCESS/PARTIAL/FAILED/CANCELLED；逐行合法性与幂等 |
| 导出 | QUEUED→RUNNING→READY/FAILED/EXPIRED；领取前复验权限 |
| 异常工单 | OPEN→ASSIGNED→IN_PROGRESS→RESOLVED→CLOSED；可ESCALATED/REOPENED；恢复须证据及授权 |

事件至少一次投递、同聚合sequence顺序与缺口核查；不兼容事件隔离。重放不变eventId，新增replayId只标识尝试；已确认事实不再执行。邮件不保证已送达或已读；消息/投影失败不能回滚已真实完成的业务。授权撤销、任务结束及计划变更时取消过期提醒。

## 10. 事务边界清单

| TX | 原子边界/涉及表 | 跨域失败处置 |
|---|---|---|
| TX-01 权限变更 | iam.role_grant/deny_policy/share_grant/authz_epoch、audit、outbox | 缓存失效异步；实时拒绝旧授权 |
| TX-02 草稿/提交 | object/revision、类型专表、quota_reservation/bucket、流程适配、audit/outbox | Flowable共享事务须POC-03通过，否则另行评审持久协调 |
| TX-03 决定/会签 | task/decision/group/ballot、批准指针、occupancy movement、audit/outbox | 并发唯一；回滚无虚假任务或占用 |
| TX-04 重审/撤回/终止 | 修订、任务轮次、未执行占用释放、audit/outbox | 实际事实保留；旧任务失效 |
| TX-05 盖章登记 | seal_execution、执行余量、状态、audit/outbox | 真实盖章不可补偿为未盖；缺扫描走补正 |
| TX-06 档案核验 | archive_record/item，固定version/hash，状态、audit/outbox | 对象存储不共享事务，先验证READY；失败禁止假归档 |
| TX-07 财务提交/批准 | 请求修订、quota_bucket/reservation/movement、audit/outbox | 版本冲突释放需依据；不双写 |
| TX-08 真实事实核验 | fact/allocation、quota_bucket/reservation/movement、audit/outbox | 确认唯一事实；投影异步重建 |
| TX-09 冲正/更正 | 原fact引用、反向fact、allocation、movement、audit/outbox | 完整审批/凭证，不删历史 |
| TX-10 文件安全发布 | file_version/link 与Outbox；blob先隔离及核验 | 孤立对象清理，损坏状态及恢复 |
| TX-11 AI候选回调 | AI独立持久化run，OA结果服务校验授权/修订/幂等，仅候选及审计 | 跨服务不共享主库；迟到不覆盖 |
| TX-12 知识发布/撤权 | kb指针/版本、权威ACL及失效事件 | 索引更新异步，撤权立即严格拒绝 |
| TX-13 事件消费 | inbox+本地投影/合法效果+outbox | 提交后ACK，重复重放无新效果 |
| TX-14 批量处理 | 预检快照及已授权行/批事务、行幂等结果 | 部分成功显示，失败行再校验 |
| TX-15 审计 | 关键审计与权威业务事务共享；拒绝独立安全审计 | 审计必要写入失败阻断；锚点异步校验 |
| TX-16 恢复 | 授权恢复工单、检查点、核对结果及恢复审计 | 隔离恢复，真实外部发送暂停，核对后恢复 |

事务建议以单领域权威记录优先，跨域都使用持久意图、事务Outbox/Inbox、状态守卫及受控补偿。不假定数据库和RabbitMQ、文件对象存储、AI、邮件或外部系统构成分布式原子事务；不使用无审计双写或把分布式锁当一致性保证。Flowable引擎与OA数据库事务整合仍待PoC-03，若不可行需另行ADR审批替代方案，未通过不实施正式流程。

## 11. 统一恢复与验收

失败默认记录权威状态、trace、事件ID、对象修订、实际操作者及责任范围。可安全重试→有限退避；非法授权/外发→阻断；旧状态→刷新/STALE；重复及未知外部效果→核对；需修正→真实授权更正；死信→授权回放、投影重建或人工升级。业务恢复必须有实际验证证据，不能只把异常标为关闭。恢复环境暂停外部发送，DB、文件、审计锚点、Outbox/Inbox、执行意图及外部凭证交叉核对。RPO≤1小时、RTO≤4小时保持初步目标。

SMT-01 未提交不发事件；SMT-02 并发任务/会签只决定一次；SMT-03 动态候选失效不跳过；SMT-04 退回/重审旧任务失效；SMT-05 版本发布回滚；SMT-06 盖章和扫描归档门禁；SMT-07 真实业务已执行不能撤销技术记录；SMT-08 项目付款必选一主销售合同；SMT-09 额度锁定并发不超；SMT-10 分批确认余额不双计；SMT-11 已确认事实冲正保留历史；SMT-12 分配及多维台账不重复；SMT-13 文件损坏及复核；SMT-14 迟到AI候选不覆盖；SMT-15 L4/撤权及知识失效；SMT-16 Outbox确认丢失重放；SMT-17 Inbox ACK丢失幂等；SMT-18 外部未知结果先核对；SMT-19 导入部分及导出撤权；SMT-20 恢复一致性核查；SMT-21 审计不可普通改删；SMT-22 人工故障降级但强制门禁不降。均为设计场景未实测。

待核定企业实际阈值、金额及税价/精度、合同生效、回避/双人细节、印章份数及扫描覆盖、冲正再申请、批准中退回余量策略、超时及例外处理、RPO/RTO实际口径。与DEL-10/11/13形成工程规格；DEL-14/15完成测试与综合评审前不得开始正式编码。

## Stage 02-A.8 正式审核结论与交接

2026-12-29，项目负责人十项审核全部批准，补充说明暂无：DEL-10数据库分域、149张建议物理表、18 BO/13 REL及数据隔离；DEL-11 API/26事件契约；DEL-12多维状态、16审批动作及16类事务；DEL-13定稿20身份、48页面、56动作组及独立动作映射；12项职责分离、AI安全红线、交叉追踪及验证场景与遗留安排全部批准。DEL-10—13 V1.0正式生效，Stage 02-A.8关闭，进入02-A.9编制DEL-14/15。仅设计批准，不代表已实现或已通过实际测试，不授权编码、仓库变更、真实数据/模型调用或部署。