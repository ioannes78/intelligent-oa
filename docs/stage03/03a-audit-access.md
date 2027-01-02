# 03-A PM-55 独立审计读取与导出命令候选

## 实施边界

- [DEL-11 PM-55](../baseline/OA-DD-BL-V1.0/DEL-11.md#L100) 将 `audit.read` 与 `audit.export` 拆权；[DEL-13](../baseline/OA-DD-BL-V1.0/DEL-13.md#L126) 含 R19 和 S2/S4/S7，但不是默认授予。当前 [OpenAPI 草案](../../contracts/openapi/stage03a-audit.json) 只覆盖 `GET /api/v1/audit` 与 `POST /api/v1/audit/exports` 的 R19/S2 当前公司安全投影，不注册路由，不给 R01/R02 业务审计读取权，也不实现平台视图、跨公司共享或原文下载。
- [内部服务](../../apps/oa-server/oa-audit/src/main/java/internal/intelligentoa/audit/AuditAccess.java) 依次用受信租户事务、当前任职和双 epoch、可信时间、动作与准确范围/投影判定。独立授权证据必须明确覆盖整片指定数据及字段，显式拒绝、覆盖不全、授权已过期或缺失均不查数据。调用方不能提交租户、公司、任何外部字段或任意排序/查询。只展示 `id/action/outcome/occurredAt`，没有内部理由、人员、目标、单条 trace、正文或总数。
- [JDBC 查询](../../apps/oa-server/oa-audit/src/main/java/internal/intelligentoa/audit/JdbcAuditGrantRows.java) 只覆盖 [V011](../../db/oa/V011__stage03a_grant_execution_audit.sql#L98-L124) 的 `grant-execution-v1` 成功流：公司来自写入时匹配的不可变提案，查询使用事件上存下的 `companyId`，不以执行者的当前任职反推公司。[选岗审计](../../db/oa/V002__stage03a_audit_append.sql) 与[组织审计](../../db/oa/V007__stage03a_org_audit.sql) 未存可信目标公司，不纳入，不回填历史。[V012 最小投影](../../db/oa/V012__stage03a_audit_grant_read_projection.sql) 在数据库内先按已绑定租户、精确历史公司、动作、流和半开 UTC 窗口过滤，再按 `(occurred_at,id)` 取页；JDBC 只调用固定函数，不再准备基础表查询，拒绝异常结果或未授权访问，不回退。函数只返回验证范围所需租户/公司标记与 `id/action/outcome/occurredAt`；标记不会对外返回。31 天范围、默认 20/最大 100（数据库多取一行）限制取数，不保证扫描成本。
- V012 固定 `search_path`，表继续 FORCE RLS；`PUBLIC` 和现有 `oa_runtime` 均不能执行新函数，也未获得任何基础表权限。此函数不核发 R19、公司或字段权限；租户 GUC 只帮助约束事务，不是认证依据。接线时必须另审可信运行身份、独立查询授权和连接池隔离，不能向可直接执行任意 SQL 的调用者放行。SQL 迁移与[回滚验证器](../../db/verification/stage03a_audit_grant_read_projection.sql)已在[独立 PostgreSQL 批次](03a-db-verification-result.md)执行；该批不验证应用接线。
- [续页句柄](../../apps/oa-server/oa-audit/src/main/java/internal/intelligentoa/audit/AuditPageHandles.java) 只在成功事务之后签发，绑定会话、任职、选岗版本、双 epoch、动作、批准的策略版本及其完整有效窗口、固定投影、查询时窗及页大小；同一版本的授权窗口发生变更，也须从首屏重查。保存的是键，不含审计行和授权缓存。每次续页重新鉴权；过期、重启或不同进程均可能需要从首屏重查，不承诺快照。

## 人类会话适配（未装配）

- [审计会话端口](../../apps/oa-server/oa-audit/src/main/java/internal/intelligentoa/audit/AuditHumanSessions.java) 把已核验身份原样传给 [身份模块适配](../../apps/oa-server/oa-identity/src/main/java/internal/intelligentoa/identity/JdbcAuditSessions.java)，不把 UUID 对当作认证。借连接前由可信 issuer 映射租户；同一连接按围栏→租户行→选岗锁顺序校验，精确绑定 issuer/subject、选岗关系及双 epoch，所有锁取得后按数据库时点再核半开窗。组织目录共用这段 JDBC 读逻辑，未改变生产角色。
- 该路径是所有者侧数据库资格候选，不是业务授权或运行角色。会话错配、无效、过期或争用不继续查审计/收据。已认证身份无需保存到收据；Worker 仍须独立服务认证及原请求人的活性证明，不得从已存 session UUID 构造已认证人类。PM-01 运行池不可用于此路径，真实 IdP、应用装配、数据库角色、锁写端覆盖和连接池均未验收。

## 默认关闭的查询与未注册的导出 HTTP

- [适配](../../apps/oa-server/oa-bootstrap/src/main/java/internal/intelligentoa/bootstrap/pm01/AuditAccessHttp.java) 复用固定人类 Bearer 核验，把查询窗口及分页或审批查找引用和幂等键传给分离的端口。[查询合成接线](03a-decision-audit-boundary-verification.md#L11-L18)通过测试端口连接内部服务及独立一次性 PostgreSQL 的固定投影；没有装配实际治理授权或正式运行角色。导出测试的 202 不代表作业真正排队。
- GET 只接收固定范围和限定查询键，拒额外或重复参数、请求体与命令头。POST 无查询参数、只接受不超过 4 KiB 的 UTF‑8 JSON，拒重复/额外字段、尾随 JSON、歧义长度、传输和内容编码；时间统一为 UTC 微秒、半开且不超过 31 天。两者均不接受租户、公司、角色或批准修订自报。GET 仅返回固定元数据，POST 202 仅返回作业引用；所有适配结果 `no-store`，无 Location、下载、状态路由或原文。[只读控制器](../../apps/oa-server/oa-bootstrap/src/main/java/internal/intelligentoa/bootstrap/pm01/Pm55AuditReadController.java) 默认关闭；显式启用仍需命名鉴权和获批的 R19/S2 读端口，缺读端口返回 503。导出排队接口、Worker 和交付仍无生产注册。

## 导出命令与重放

- 同一事务内分别核验 `audit.read`、`audit.export`，并从独立治理源查 `approvalRef`：精确主体、当前公司、流、窗口和投影，只接受 `APPROVED` 且处于半开有效期的决定，批准人与请求人为不同自然人。[证据门禁](../../apps/oa-server/oa-audit/src/main/java/internal/intelligentoa/audit/AuditExportEvidence.java) 另核批准者资格：适用于同一批准引用及修订、同一用途与范围，并带有当前有效的独立资格判定修订；缺失、不完整、撤销、拒绝或错配均不可继续。调用方提供 UUID 不构成批准。冻结设计明确批准引用及职责分离，未给出本切片可直接读取的审计批准/资格权威表；不从 PM-07 角色授予记录或队列补造权威。命令成功只返回受控异步作业引用，不生成或传输文件。
- [V013 队列/收据候选](../../db/oa/V013__stage03a_audit_export_queue.sql) 只存一个不可变 `QUEUED` 行：作业引用与幂等收据共用同一行。命名空间为已核验租户/账号/任职/请求键，固定范围、历史流及字段；收据保存原上下文、半开区间、批准引用及其不可变修订、不同自然人的批准人标识和两个授权修订。不存审批正文、审计内容、文件或下载凭据，给定引用不证明批准。
- [JDBC 队列](../../apps/oa-server/oa-audit/src/main/java/internal/intelligentoa/audit/JdbcAuditExportJobs.java) 在同一绑定租户的 READ COMMITTED 事务按键获取非等待事务锁，查询保存的原上下文（不从当前主体替换）；写入须恰好一行，不用 upsert。重放先重查当前权限和有效审批，再在收据锁内核原作业的归属；跨租户、跨公司、不同自然人、账号或任职不返回作业或冲突。属同一主体时，按当前会话和原作业的时窗/投影查询独立可见性决定，精确核作业引用、判定修订、允许态与有效期，再比较命令。不能用新请求的较窄时窗替代原作业，也不能用队列存在或 `audit.export` 资格替代可见性。批准修订变化不会成为原命令的重放。排队收据与关键审计必须同事务成功。[V014 关键追加](../../db/oa/V014__stage03a_audit_export_queued_audit.sql) 与 [JDBC 适配](../../apps/oa-server/oa-audit/src/main/java/internal/intelligentoa/audit/JdbcAuditExportQueuedAudit.java) 仅传可信租户、作业引用和服务端 trace，从确切排队行取归属与显式批准的策略数字修订（不同于策略 UUID 或任一 epoch）。只追加 `audit-export-queue-v1` 的 `audit.export` 成功记录，资源引用只有作业与公司，不写批准正文、查询条件或文件信息。追加异常或未返回唯一的 `1` 不确认排队，重放不追加。独立审批/授权/可见性来源、Worker、真实 HTTP、运行 ACL 及 Outbox 均未装配。不调用查询方法作为导出 Worker；未来生成和下载还须重新鉴权、独立审计及控制留存与分发。V013 及[回滚验证器](../../db/verification/stage03a_audit_export_queue.sql)已随[独立 PostgreSQL 批次](03a-db-verification-result.md)实测；[排队事务增量](03a-queue-and-history-verification.md)另记应用候选边界，均不授权导出执行。
- V011 本地链只支持链式一致性验证，不构成不变前缀的独立证明。独立锚与外部日志仍缺；下面的拒绝分支不改变只读投影，也不构成持久审计已验收。

## 拒绝独立审计候选（未持久化）

- 依据 [DEL-09 AU-12](../baseline/OA-DD-BL-V1.0/DEL-09.md#L193-L197) 和 [DEL-12 TX-15](../baseline/OA-DD-BL-V1.0/DEL-12.md#L150)，只处理已有可信人类选岗后 `audit.read` 或 `audit.export` 返回的 `ACCESS_DENIED`。导出缺独立读权仍记尝试 `audit.export`，不记实际阻断阶段。无有效主体/选岗、未知 issuer、格式错误、游标错误、幂等冲突、依赖失败和关键写审计失败均不伪装为该类事件；认证失败与无归属异常需各自批准的安全入口和日志分流。
- [事件类型](../../apps/oa-server/oa-audit/src/main/java/internal/intelligentoa/audit/AuditAccessDenial.java) 只带数据库核实的租户、自然人和选岗引用、固定动作、服务器生成的 trace；结果固定 `DENY/ACCESS_DENIED`，写入端口要求服务端 UTC 时点。没有原始 `requestId`、会话/账户号、Bearer、issuer/subject、查询、审批、版本、字段、对象、作业、理由正文、源地址或请求自报的归属。**选岗是主体上下文，不证明被拒对象的公司。** V012 `grant-execution-v1` 历史安全查询不读取这些拒绝候选。
- 业务事务先失败并退出连接，再在独立注入的租户事务尝试追加一次；只接受写入端口确认恰好一条，其他情况回滚且产生不含标识、凭据或异常的固定健康信号。原拒绝不变，没有业务成功、重试、排队或降级；不把连接失败当作已记录，也不把应用代理测试当成真实回滚。正式排队的 V014 关键成功追加仍必须与业务同事务，失败继续阻断。
- [持久化与最小写权评审](03a-audit-denial-persistence-review.md) 列明现有追加不可复用、历史主体与缺政策版的表示、信任边界及未运行的验收清单。当前没有拒绝审计流、存储实现、迁移、ACL、告警装配或运行入口；不借用 V014 排队成功流或推定 EV-25 Outbox 已批准。生产前须审核专用追加身份、主体引用的关联与保留、数据库时间和并发完整性、固定健康信号及真实失败响应时延；仍须独立历史锚与真实端到端证据。

## 执行前再鉴权（未装配）

- [内部执行边界](../../apps/oa-server/oa-audit/src/main/java/internal/intelligentoa/audit/AuditExportExecution.java) 要求可信服务凭据独立认证；同一绑定租户事务内，必须取得与服务身份、作业和尝试一致且未过期的独占执行尝试。适配器须验证已提交的队列及精确排队审计，不能从收据或人类身份导出服务授权，也不能把已保存的会话 UUID 当凭据。
- 以权威当前时点重核原申请人会话、任职、范围、选岗版本及双 epoch；重核精确服务授权、用途、时窗与投影，再重核两项 R19 动作、原批准和资格、修订以及作业可见性。任一缺失、失效或错配均不进入受保护阶段。适配器须按锁顺序稳定可撤权事实，编排把会话、独占尝试、服务授权、人类两项授权、批准、批准者资格和可见性中最早的有效截止传给受保护阶段。受保护阶段须在同一连接按数据库时钟核截止，只暂存一项可回滚效果；随后执行最终消费，任一步未确认恰好一项即回滚；不得用事务开始时点延长已到期的授权，也不把检查结果交给事务外重用。
- [V015 排队证据谓词](../../db/oa/V015__stage03a_audit_export_queue_proof.sql) 在同租户内只返回布尔值：要求 `QUEUED` 行与 V014 审计的作业、公司、请求账号与任职、策略数字修订及固定成功事件完全匹配。未开放表或函数权限、不返回审计内容。此匹配不证明历史不可篡改、独立锚、已获执行许可，或两行原先同事务提交；执行必须在未写排队数据的新事务里取事实。
- [JDBC 尝试读取](../../apps/oa-server/oa-audit/src/main/java/internal/intelligentoa/audit/JdbcAuditExportAttempts.java) 先取租户＋作业的非等待事务围栏，再在同一 SQL 语句匹配队列与排队审计；仅在匹配时读取独立租约，精确核服务和认证修订、作业、尝试、状态及区间。该围栏不授予或签发租约，不替代持久独占/CAS，执行编排仍核当前时点。
- [V016 持久尝试候选](../../db/oa/V016__stage03a_audit_export_attempt.sql) 每租户/作业最多一条短期尝试，绑定服务及其认证修订；[JDBC](../../apps/oa-server/oa-audit/src/main/java/internal/intelligentoa/audit/JdbcAuditExportAttemptStore.java) 用同一已认证服务 ID 与认证修订过滤后才请求行锁，返回后再核租户、作业、尝试、服务和修订；不签发尝试。[V015→V016 交接回归](../../apps/oa-server/oa-audit/src/test/java/internal/intelligentoa/audit/JdbcAuditExportJobsTest.java) 通过 JDBC 代理核当前服务与旧/错误身份只能匹配其自身行，最终消费沿用同组标识及截止；[尝试消费真库集成](03a-native-transaction-guards.md)用独立连接验证过期、回滚与单次消费；[同一尝试行锁](03a-people-projection-attempt-lock.md)另验读取 `55P03`、消费 `0` 及释放后仅一次提交；Worker 仍未验证。最终消费再次核 V015、租约与最早截止，在非等待行锁后用数据库实时时钟按半开区间更新；零行、错误或不确定结果不能提交暂存效果。消费不代表完成导出，不授运行权限。
- 仍无权威租约签发、服务/会话活性证据、运行角色或生成器。没有真实 Worker、执行授权发放、文件、外部 I/O、下载或交付；后续交付须独立授权和审计。

## 运行放行前验证

[一次性 PostgreSQL 批次](03a-db-verification-result.md) 已按下列迁移顺序和角色运行所有现有审计 SQL 夹具并通过；真实应用角色与连接池、双连接竞争、独立锚及 Worker 流程仍未运行。

1. **数据库：** 在另行授权的合成 PostgreSQL 依序应用 V004–V016；先在 V013 上运行其回滚验证器，再应用 V014 及运行[排队审计验证器](../../db/verification/stage03a_audit_export_queued_audit.sql)，应用 V015 并运行[排队证据验证器](../../db/verification/stage03a_audit_export_queue_proof.sql)，最后应用 V016 并分别以专用所有者和 `oa_runtime` 运行[尝试回滚与 ACL 验证器](../../db/verification/stage03a_audit_export_attempt.sql)。另用双连接验证竞争及跨事务的逾期回滚。V014 对非空旧队列拒绝迁移，不用零值或 epoch 回填；SQL 不自行证明排队行与追加在同一事务，生产必须由受控服务协调。核验隔离的最小权限角色、FORCE RLS、无已绑定租户时拒绝、无基础表直接读权、缓存连接归还不携带租户、同公司有权和跨公司/跨租户拒绝。分别植入相同时间的两条记录、缺/错公司记录、非本流记录，验证边界、输出和排序。并发检查组织/任职变化与权限撤销、导出键冲突、关键审计失败回滚及独立链核验；没有运行角色装配时不执行模拟 SQL 权限绕过。
2. **浏览器和 IdP：** 恢复签核且与现有版本兼容的完整 OIDC 适配依赖；确认回调/state/nonce 和退出返回、实际活动内省和撤销、MFA 与重置，再联通 Vue、Keycloak 和 PostgreSQL。验证前端菜单隐藏之外直接请求仍被拒，跨租户/公司、原文和受控导出不泄漏；所有样本仅合成。真实启动和网络条件仍须明确批准，`C-OCI-01` 不因此关闭。
