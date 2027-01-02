# 03-A 组织与任职变更的离线规则

依据 [DEL-03 的生命周期与治理](../baseline/OA-DD-BL-V1.0/DEL-03.md#L15-L45)、[PM-04/05 API](../baseline/OA-DD-BL-V1.0/DEL-11.md#L49-L50) 和 [权限矩阵](../baseline/OA-DD-BL-V1.0/DEL-13.md#L67-L76)。本批不新增权限管理路由，不开放组织表给运行角色写入，也不假造离任交接或事件。

| 切片 | 实现与边界 |
|---|---|
| PM-04 公司／部门树 | [OrganizationTree](../../apps/oa-server/oa-organization/src/main/java/internal/intelligentoa/organization/OrganizationTree.java) 支持创建、改名／移动和停用的域内预检。父节点必须在同租户，部门父节点还必须在同公司；阻断间接环、停用父链和版本不符。停用不级联，必须由可信依赖检查器确认岗位、任职、存量工作及交接条件。 |
| PM-05 人员、账号状态 | [PersonRegistration](../../apps/oa-server/oa-organization/src/main/java/internal/intelligentoa/organization/PersonRegistration.java) 预检人员编号与状态，不隐式注册账号或任职。[AccountLifecycle](../../apps/oa-server/oa-organization/src/main/java/internal/intelligentoa/organization/AccountLifecycle.java) 不改写人员与 IdP 映射，状态和授权 epoch 一同推进；独立核验重新启用资格与交接去向。未实现紧急失效、IdP 注销、委托暂停或实际交接队列。|
| PM-05 任职 | [AppointmentLifecycle](../../apps/oa-server/oa-organization/src/main/java/internal/intelligentoa/organization/AppointmentLifecycle.java) 校验可信组织关系，采用开始含、结束不含的窗口；同租户同人员同公司主岗（包括历史结束窗口）不得交叠，结束任职要求验证交接引用并保留历史归属。允许跨公司任职及同公司兼岗。 |

[V005](../../db/oa/V005__stage03a_org_invariants.sql) 是数据库完整性候选，不是写权限开关。它扫描既有树与主岗历史，并在受控写入时使用租户级写入锁、只接受 READ COMMITTED，对最终图和半开区间复查。遇到写入锁冲突需回滚完整事务，不能只重做最后一个 SQL。迁移、[单连接 SQL 验证器](../../db/verification/stage03a_org_invariants.sql) 和两连接并发都未执行。获准后，用非超级迁移所有者的两条物理连接做如下验证：

1. 两会话分别绑定同一合成租户；A 把公司甲移到乙下但不提交，B 尝试把乙移到甲下。B 应遇到写入锁冲突并整笔回滚；A 提交后，B 开新事务重试，应被树循环约束拒绝。部门树同样复验。
2. A、B 为同一公司同一人在各自事务创建重叠主岗。B 若在 A 持锁时提交写入，应先遇到锁冲突；A 提交后，B 新事务重试应被区间约束拒绝。相邻半开窗口、其他公司的主岗与同公司的兼岗应通过。
3. B 改为绑定另一合成租户并写入独立组织，确认不受 A 的租户写入锁影响；再确认运行角色没有基础组织写权，不可以所有者验证代替授权验证。

## 命令事务（未启用）

[OrganizationCommands](../../apps/oa-server/oa-organization/src/main/java/internal/intelligentoa/organization/OrganizationCommands.java) 串接恰好七项写动作，先占租户锁、按动作和可信目标校验，再读幂等收据。幂等键按租户、账号和当前任职隔离、跨动作唯一；同键参数变更拒绝。重放既要满足当前命令权限，又要独立检查结果可见性，不重复写入。业务变更、同事务收据和成功审计缺一不可；拒绝在回滚后另开事务记审计，不记录被拒对象或参数。

[权限适配](../../apps/oa-server/oa-organization/src/main/java/internal/intelligentoa/organization/OrganizationAuthorityAdapter.java) 拒绝过期任职、错误目标和未解析的移动目的地；它依赖真实的完整规则来源、批准的创建范围和结果可见性检查，不把请求当成资源归属。不启用跨公司 S4 写入，不凭演员任职推定根级创建权。

[写入计划](../../apps/oa-server/oa-organization/src/main/java/internal/intelligentoa/organization/OrganizationMutationPlans.java) 调用本页域规则；[JDBC 存储](../../apps/oa-server/oa-organization/src/main/java/internal/intelligentoa/organization/JdbcOrganizationCommandStore.java) 实现锁、[版本化写入](../../apps/oa-server/oa-organization/src/main/java/internal/intelligentoa/organization/JdbcOrganizationWrites.java) 和 [V006 收据](../../db/oa/V006__stage03a_org_command_receipts.sql)。没有将数据库所有者接入运行时，也没有新增 `oa_runtime` 权限。[JDBC 事实读取](../../apps/oa-server/oa-organization/src/main/java/internal/intelligentoa/organization/JdbcOrganizationFacts.java) 使用同一租户事务；组织树和人员任职各读取至多 4,097 行，超过 4,096 行拒绝，不能用截断快照放行。数据库只能证明已有身份和组织依赖，交接、恢复资格、存量工作的证据接口默认拒绝。

[组织审计适配](../../apps/oa-server/oa-organization/src/main/java/internal/intelligentoa/organization/JdbcOrganizationAudit.java) 与 [V007](../../db/oa/V007__stage03a_org_audit.sql) 追加独立组织链；保留决策时的策略版本，成功仅记返回对象及版本，拒绝不记目标或参数。没有向运行角色授予 V007 权限，原身份审计入口不变；未增加独立锚、授权查询或导出。

[当前会话校验](../../apps/oa-server/oa-organization/src/main/java/internal/intelligentoa/organization/JdbcSelectedOrganizationSession.java) 在租户写锁之后、授权和读取收据之前执行。它以非等待方式尝试 PM-01 共用的事务会话锁，争用中止事务；取得锁后校验可信会话 ID、选定任职、账号和租户 epoch，并验证关联主体均处于有效状态。缺失或过期的选岗在策略判断前失败，不生成虚构策略版本的 V007 记录；认证失败及会话失效的入口审计仍待装配。[合成 SQL 验证器](../../db/verification/stage03a_org_selected_session.sql) 仅供之后独立库验证，未运行。

[组织授权证据装配](../../apps/oa-server/oa-organization/src/main/java/internal/intelligentoa/organization/LockedOrganizationAuthoritySource.java) 把当前会话证据、精确动作、独立策略修订版本和 [角色/规则快照](../../apps/oa-server/oa-organization/src/main/java/internal/intelligentoa/organization/OrganizationRuleSnapshot.java) 对齐；R02/R03/R04 只是候选。缺失、截断、不一致、非当前或已撤销的正向规则不产生授权；显式拒绝不依赖角色批准。重放还需要独立可见性判断。

[JDBC 目标读取](../../apps/oa-server/oa-organization/src/main/java/internal/intelligentoa/organization/JdbcOrganizationPolicyTargets.java) 定位现有公司/部门调整或停用、账号受影响范围及现有任职结束；移动需另行定位目标部门。数据分级必须来自权威策略，缺值不默认放行。不实现根级移动或跨公司写入，也未持久化角色、批准、分级及可见性的新来源。

非根部门创建候选仅支持选定任职的同公司放置。`companyId`、`parentId` 只用来查 V001 现有启用部门及其启用公司；选岗、策略快照及 V005 围栏有效后，还须独立取得同一主体、公司、父部门、政策修订和半开时窗的已批准创建范围。范围 ID 既不是父部门，也不是待生成部门；范围字段和父部门放置分别评估 `org.create`，适用的显式拒绝优先。重放重新核创建权限、已生成部门的当前公司与父级，再查独立读权限；缺现有记录、放置变化或读权限不足不返回编号。未装配权威范围或分类源时保持拒绝。

[账号影响读取](../../apps/oa-server/oa-organization/src/main/java/internal/intelligentoa/organization/JdbcAccountImpact.java) 在 V005 围栏内按已绑定租户锁定精确账号（`FOR SHARE OF a NOWAIT`），仅取身份关联和状态，不取凭据。扫描该人所有仍标为 ACTIVE 的任职，不按当前公司/部门、组织启用状态或当时有效期截断；未来或已过窗口但未结束的行仍纳入。上限 256 行，多一行、重复、无归属或畸形不能产生部分授权；完整验证后才按公司、部门去重。账号无适用任职或分级缺失时不放行。[账号决策](../../apps/oa-server/oa-organization/src/main/java/internal/intelligentoa/organization/OrganizationCommandAuthority.java) 要求每个影响部门都有完整 `account.update` 字段授权，任一显式拒绝优先，任何其他公司均不支持；不可用第一个部门替代全覆盖。重放同样重核，且读取旧效果需另外授权。账号锁需要最小运行权限，当前读角色不可直接用锁路径；实际写入仍须可信交接跟踪或重启用资格，不替代 IdP 撤销。

真正启用前仍须接通经过内省的可信人类会话、上述授权证据和独立读权限的权威存储、真实交接证据、相同锁协议下的权限撤销、独立最小写权限和 HTTP。选岗校验不是 IdP 注销、撤销或并发联调的证据。组织状态变更不改写历史业务归属。[独立 SQL](03a-db-verification-result.md) 与[双连接围栏/池](03a-jdbc-verification-result.md)已验证各自夹具；组织实际业务、角色/权限接线与产品验收未运行。

### PM-04/05 写入契约和可授权范围（未启用）

[七项 OpenAPI 草案](../../contracts/openapi/stage03a-organization-writes.json) 与 [独立请求映射](../../apps/oa-server/oa-bootstrap/src/main/java/internal/intelligentoa/bootstrap/organization/OrganizationWriteRequest.java) 采用冻结路径和独立动作。[未注册 HTTP 适配](../../apps/oa-server/oa-bootstrap/src/main/java/internal/intelligentoa/bootstrap/pm01/OrganizationWriteHttp.java) 将 PM-01 已核验的人类会话原样传给命令端口，复核返回的资源及版本。未注册的组合入口可把会话交给 [JDBC 写入主体解析](../../apps/oa-server/oa-organization/src/main/java/internal/intelligentoa/organization/JdbcOrganizationWriteActors.java) 和命令事务：先由已配置 issuer 映射租户，未知 issuer 不借连接；已绑定事务按共同写围栏、租户 `FOR NO KEY UPDATE NOWAIT`、选岗锁顺序，核精确 issuer/subject、当前自然人和任职及双 epoch。无匹配不进策略或收据；同一连接完成鉴权和写入，不把事务外读取的主体交给命令重用。此组合没有默认池、可信业务策略、权限配置或已注册控制器，不可使用 PM‑01 运行池。服务端查引用、鉴权，再读收据或执行 CAS，不以客户端传来的 ID、组织种类、状态或交接字段替代任何权威事实。请求只收 4 KiB 内的 UTF-8 JSON，拒绝重复键、未知字段、尾随 JSON、查询参数、重复关键头和不明确长度。所有写动作均需幂等键；现有对象须带强数字 `If-Match` 或 `expectedRowVersion`，同时提供必须完全一致。创建不得提交既有版本，成功响应至多返回资源引用和行版本，重放须重验可见性。

| 动作 | 可信范围及关键边界 | 当前候选可定位性 |
|---|---|---|
| `org.create` | `companyId`、`parentId` 只是定位；同公司非根部门的范围和父部门分别鉴权。不得从操作者任职推定根域或创建授权。 | 已有非根部门候选；缺权威范围来源仍拒绝；公司创建、根部门、跨公司不支持 |
| `org.update` | 只修改完整的可编辑字段 `parentId/code/name`，不改公司归属。部门有目的地时必须同公司并独立核权；未知目标、根级移动、公司重新挂靠不放行。 | 现有目标可解析；带非空父级的公司更新当前不支持 |
| `org.deactivate` | 同租户精确现有资源；需服务端查子组织、岗位、任职及存量工作。不是级联停用或删除。 | 可解析目标；真实依赖与交接源未装配 |
| `person.create` | 人员属租户、与账号及任职分离；同租户 ID/编号唯一。建档须有独立批准的同公司管理范围，不能给档案推定组织归属或隐式创建账号、任职。 | 已有建档范围及精确重放候选；缺权威审批/分级仍拒绝 |
| `account.update` | 只管理 ACTIVE/DISABLED，不修改人与 IdP 绑定；必须覆盖受影响的任职范围并确认启用资格或交接跟踪。不是紧急撤销或 IdP 注销。 | 同公司多部门影响范围候选通过合成测试；跨公司、空范围或证据不全拒绝，实际授权与交接未装配 |
| `appointment.create` | 人员、公司、部门和岗位均是待查引用；仅支持当前任职同公司。独立批准需绑定精确人员、目的地、主/兼岗与有效区间；变更计划仍须读完整在任和历史区间。 | 已有归属、权限与结果重放候选；权威创建批准或分类源未接入时仍拒绝 |
| `appointment.end` | `endAt` 仅是请求时点；服务器需按确切任职、版本和时点核验交接。没有可由调用者填写的「已交接」标志或直接信任的引用。不得重写历史归属。 | 可解析目标；权威交接源未装配 |

[PM-05 人员建档候选](../../apps/oa-server/oa-organization/src/main/java/internal/intelligentoa/organization/JdbcPersonCreationTargets.java) 先取独立批准的管理范围，绑定原 `personNo/name`、当前主体、策略修订与半开时窗，再核实启用的同公司建档部门。该部门不必是操作者所在部门，但必须有对应范围内两个字段的 `person.create` 授权；不把管理范围当人员归属，也不建账号、任职或 IdP 绑定。重放只确认同租户 `ACTIVE/0` 结果及其精确原始字段，SQL 仅投影 ID，再由独立策略核结果可见性；不因建档许可或收据存在而返回编号。缺权威批准/分类或读取来源时不放行。

[PM-05 任职创建候选](../../apps/oa-server/oa-organization/src/main/java/internal/intelligentoa/organization/JdbcAppointmentCreationTargets.java) 在 V005 围栏与现有会话门禁内，用同一条 SQL 绑定租户并核验启用人员、公司、部门及岗位；岗位与部门各自归属公司，不据此声称岗位归属部门。对租户、人员、岗位取非等待共享行锁，再取绑定当前策略修订的独立审批范围，并分别检查任职范围与四个资源锚点的 `appointment.create` 字段授权。其他公司、缺分级/正向授权、任一适用拒绝或过期审批均不放行。重放只核仍为 `ACTIVE/0`、与原命令所有创建字段一致的生成结果，再独立核结果读取；不改写或重复创建。[合成锚点真库批](03a-organization-appointment-targets.md)已核精确范围、批准失败及双连接非等待锁；未接权威批准和最小运行角色，未验证选岗／撤权竞争或真实任职写入的原子回滚。

[重放读取门禁](../../apps/oa-server/oa-organization/src/main/java/internal/intelligentoa/organization/OrganizationReplayVisibility.java) 在同租户事务中要求独立 `org.read`（公司/部门）或 `person.read` 证据，绑定当前会话、任职、双 epoch、对象类型及确切收据 ID/行版本。读取需独立发布范围、批准、完整拒绝覆盖、有效时窗及逐字段分级；`resourceId`、`rowVersion` 任一缺权则不重放。`GET /people` 不自动提供账号或任职的精确对象读能力，故结构化门禁对这些重放路径保持关闭。不从建档部门推定人员归属。现有 V004 是 PM-01/S0 专用，V009 的发布引用不证明发布状态，二者均不得作为 PM-04/05 读取证据。权威来源仍待签核与接线；当前仅合成验证，不改变冻结接口、迁移或 ACL。

组织跨公司共享写、权威策略与字段等级、销权与交接、运行最小权限及实际 HTTP/数据库验证仍不在本批通过范围；不将草案当成可运行接口。

## 组织与人员只读目录（未启用）

- [只读编排](../../apps/oa-server/oa-organization/src/main/java/internal/intelligentoa/organization/OrganizationDirectory.java) 对应已登记的 `GET /orgs` → `org.read`、`GET /people` → `person.read`；[OpenAPI 草案](../../contracts/openapi/stage03a-organization-reads.json) 不注册 HTTP。只支持可信当前人类任职同租户、同公司 S2；R02/R03/R04 不代表授权。`org.read` 仍需整切片授权；`person.read` 必须配置独立逐人决策和受限读取；缺配置在借连接前拒绝。已删除 JDBC 整公司人员姓名读取路径，即使有整片动作授权也不替代逐人及逐字段决策。动作级拒绝、来源缺失、过期、证据不完整均整页拒绝，不取样后放行。审批、真实企业字段等级以及完整拒绝的权威持久来源仍未接通。
- [只读会话适配](../../apps/oa-server/oa-organization/src/main/java/internal/intelligentoa/organization/JdbcDirectorySessions.java) 借同一租户事务，按 V005 组织围栏 → 租户行 → PM-01 选岗锁顺序不等待行级锁，随后取数据库时点并复核半开时窗。实际接线前必须证明所有会影响正向、拒绝、分级与成员范围的改动都遵循这组锁，或在同一权威快照内按行应用；V005 不自动覆盖全部权限或人员生命周期写入。既有运行池不可使用所有者锁定路径。
- [只读 JDBC](../../apps/oa-server/oa-organization/src/main/java/internal/intelligentoa/organization/JdbcOrganizationDirectory.java) 仅查询当前启用公司及其启用部门，或在同公司有效任职的启用人员；当前公司、部门、岗位和半开任职窗口由数据库核验。最小投影至多 `kind/id/name`，无权人员姓名不返回，不披露人员编号、账号、联系方式、角色或其他公司归属。无任意筛选、搜索、排序、直接对象读取、导出或总数；范围及投影在 SQL 限行前处理，使用合成键顺序 `(kind, id)` 和 `pageSize+1` 探测下一页，不依赖 OFFSET。
- [游标](../../apps/oa-server/oa-organization/src/main/java/internal/intelligentoa/organization/DirectoryCursors.java) 为有界、短时的进程本地随机句柄，不包含客户端可解读的游标行、租户或权限值；绑定会话、主体、公司、任职、选岗版本、双 epoch、已发布角色/规则、策略版本、动作、批准有效窗两端及页长。即使新有效窗仍覆盖请求时点，变更也不能沿用旧游标。翻页重新鉴权；过期、驱逐、换实例或权限变更须从首页重新查询。它不是多实例快照，不缓存任何页面或权限，更不保证跨页数据不变。
- [人员可见性候选](../../apps/oa-server/oa-organization/src/main/java/internal/intelligentoa/organization/PeopleVisibility.java) 对接的事实必须来自同一事务和同一完整发布授权链，精确绑定动作、上下文、规则/角色版本与已批准字段策略；逐人记录权威分类、允许和适用显式拒绝。缺失行授权或 ID 读取权则整行不可见（含 `kind`）；缺失姓名权限、等级不匹配或显式拒绝姓名只省略字段。等不到完整证据、人员重复或超过 256 条决策则拒绝，不截断。此限制是候选的策略集合上限，不是产品人员规模承诺。
- restricted SQL 用绑定 UUID 数组在限行前圈定已授权人员，且仅对独立获准的 ID 投影数据库姓名；未授权名不由 JDBC 返回。[目录 HTTP 适配](../../apps/oa-server/oa-bootstrap/src/main/java/internal/intelligentoa/bootstrap/pm01/DirectoryReadHttp.java) 按固定字段重建 JSON，省略不可见姓名，不直接序列化内部记录。适配复用 PM‑01 人类 Bearer 核验，只接受确切 GET 路径、无请求体及一次 `pageSize`/`cursor`，成功和拒绝均 `no-store`。生产代码没有控制器、路由注册、Bean 或开关，只在离线 MockMvc 用合成端口验证。游标附绑字段策略版及实际可见集合指纹，权限变更即使版本未抬升也不能沿用旧页；仍不是数据快照。不从角色名称、公用组织关系或示例级别自动推定权限；没有写、脱敏替代值、搜索、下载、权威表或 ACL 新增。
- 持久接入前先核准人员资源类型和稳定字段键，以及逐人归属、发布/批准、适用拒绝和字段等级如何组成同一决策修订。[DEL-10 字段策略](../baseline/OA-DD-BL-V1.0/DEL-10.md#L26-L32) 是建议数据字典，不是逐人 ACL；不得把 `object_type_id` 指向人员实例或自造常量来证明资源类型。[V004](../../db/oa/V004__stage03a_pm01_authority.sql) 的 S0 自助授权及 V009 未验证的发布引用不证明 PM-05 的 S2 决策；组织写规则快照也不转换成读权限。来源确认前不持久化替身决策、不放宽默认拒绝。
- 候选联调须用两个合成租户、同租户两家公司，在真实 PostgreSQL 上验证同名、相同 UUID 不同类型、停用/未来/结束和同公司兼岗去重；覆盖靠前的隐藏行与靠后的可见行（页数/游标按可见行）、同页姓名拒绝、撤销后复用游标、错公司/跨租户行和真实 JDBC UUID 数组绑定。还须验证选岗与权限改动锁顺序、连接池清理、非所有者最小权限及只读 API。[PM‑05 受限 JDBC 真库批](03a-people-projection-attempt-lock.md)已限定验证 UUID 白名单先于限行、独立姓名字段权限与同租户姐妹公司隔离；上列未覆盖的组合、撤权与锁顺序、运行角色和真实入口仍未验收。
