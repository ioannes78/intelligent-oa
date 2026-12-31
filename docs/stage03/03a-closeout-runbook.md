# 03-A 收尾与实测接续清单

[原工作计划](work-plan-v1.0.md#L211-L243)的 A.1–A.5 是并行工作流，不是必须等待五轮的串行阶段。**本地候选、离线自检、产品验收分开记证。** 当前只运行离线验证；本清单不放开服务启动、安装、下载、联网、部署、运行权限或发布。产品状态以 [22 项原 QA](03a-qa-evidence.md) 为准，`C-OCI-01` 保留。

## 入口范围：19 个候选动作，不是 19 项验收

按 [DEL-11 PM-01/04–08](../baseline/OA-DD-BL-V1.0/DEL-11.md#L44-L53) 和 [PM-55](../baseline/OA-DD-BL-V1.0/DEL-11.md#L100)，以 METHOD＋路径＋独立动作三元组核验；不会把同一路径的 GET/POST 混成一个权限，也不从一个动作推出另一个动作。非本切片的运维健康/备份/恢复运作、真实审计导出交付、根级或跨公司扩展均不因写了库存而获准。

| 切片 | 草案范围 | 放行前尚缺 |
|---|---:|---|
| [PM-01 身份](../../contracts/openapi/stage03a-identity.json) | 2 | 目前默认关闭；经签核的完整 OIDC 客户端、真实回调/注销、MFA 和密码重置及联调。 |
| [PM-04/05 目录](../../contracts/openapi/stage03a-organization-reads.json) | 2 | 独立权威读授权、人员逐行字段证据、最小运行角色、真实连接池及撤权校验。 |
| [PM-04/05 写入](../../contracts/openapi/stage03a-organization-writes.json) | 7 | 真实创建范围、许可字段、目标归属及过渡/交接，现有作用域、版本、事务、拒绝和审计实测。 |
| [PM-06/07/08 授权写入](../../contracts/openapi/stage03a-grant-writes.json) | 6 | 角色与策略草稿权威、审批和委托来源、受控理由、重放可见性、最小权限及批准后的事件。 |
| [PM-55 审计](../../contracts/openapi/stage03a-audit.json) | 2 | 独立查询/导出权威、历史归属、拒绝事件持久化、独立核验、排队/执行/交付及运行权限。 |

[库存校验](../../qa/recovery/test_stage03a_entry_inventory.py) 从冻结表读取三元组，核对 **4 个只读、15 个带幂等键的写契约**，拒绝丢项或重复动作。契约通过不能证明路由、生产角色或业务操作已经可用。

## 并行收尾与放行顺序

| 批内阶段 | 当前可离线结束的工作包 | 必须另外拿到的事实或许可 | 放行证据（当前未运行） |
|---|---|---|---|
| A.1 工程公共层 | 入参/出参、相关 ID、状态与错误、版本/幂等、契约库存、构建证据 | 按环境批准真实路径、组件配置、运行角色和测试时限 | 实际空库迁移及失败/恢复，真实 API 分页、重放、并发版本和不泄露；不是 MockMvc 结果 |
| A.2 身份与租户会话 | Keycloak 客户端声明、签名与同令牌内省、Vue 本页生命周期与清理 | 签核完整 OIDC 客户端和配置；批准限时隔离的 IdP、OA、PostgreSQL 及浏览器调用 | 两合成人类的实际登录/切岗/退出、密码重置及 MFA；过期、撤销、错误客户端及错误租户负向证据 |
| A.3 组织人事 | 同公司受控候选、目录分页、创建及更新的请求映射、数据库夹具 | 权威范围/字段/交接来源、工作角色、锁写端覆盖及真实运行许可 | 两租户和同租户多公司并发、任职启停、角色隔离、连接池复用、事务回滚和重放重新鉴权 |
| A.4 授权审计 | 动作拆分、候选事务、只读安全字段、拒绝与成功证据区分 | 真正的发布/批准/委托/显式拒绝、字段、理由及作业可见性；保留与锚、独立写入/查询/服务权限；已批准事件 | 实际角色发放撤销、SOD、审批/关键审计原子性、审计追加/独立链核验、导出前后双鉴权；不能用候选本地链代替独立锚 |
| A.5 前端联调 | 前端会话、自身选岗、安全错误与最小业务导航的离线依据 | 有真实权威权限、已批准回调、可供浏览器/数据库使用的隔离服务环境 | 浏览器 PC/窄屏、实际 API 访问及拒绝证据，22 项按原编号判定，保留所有未运行理由 |

### 待签核的决定（一次收齐）

以[两批执行清单](03a-final-acceptance.md)为集中回填入口。已完成的 SQL/JDBC 验证不重跑；身份输入、业务治理与运行许可并行准备，缺项不启相应组件。

| 决定 | 需要明确的输入 | 未签核时的行为 |
|---|---|---|
| 身份及联调许可 | 可用的完整 OIDC 依赖与版本、回调/退出和 MFA/重置策略；是否允许运行隔离 OA、Keycloak、PostgreSQL 与浏览器，宿主、回环端口、时限和清理要求 | 延续离线测试，保持默认关闭，不接收客户端身份事实，不启动服务 |
| 组织与通用授权 | 指定发布/批准/委托、完整拒绝、业务归属、字段等级和交接的可信写入者、版本、撤销语义及围栏覆盖；决定目录和命令各自用的最小角色及其连接凭据边界 | 缺证据拒绝；不授基础表权限，不推断跨公司或根级范围，不用 owner 运行 |
| PM-06/07 决策来源 | `policy.draft` 的可信子类型绑定，PM-07 上游请求及独立审批资格，既有决定可见性、受控理由、决策幂等及关键审计的真实来源 | 保持未注册；草稿不是发布，决策日志不是批准有效性或执行授权 |
| PM-55 与事件 | 审计查询独立授权，导出批准与资格、作业可见性、Worker 活性/签发、生成/领取；拒绝最小角色、留存及独立锚；允许的 Outbox 事件和目的地 | 不生成或交付文件；不复用成功流写拒绝，不新增事件、锚点或外发默认值 |

### PostgreSQL 夹具逐版清单（已执行）

首次完整真库批次 `pg-batch-03` **44/44 PASS**，两库均已清理；仅证明下表存储与最小权限断言；双连接 Java 单独见后续回环批次。见 [实测记录](03a-db-verification-result.md)。

在获准的一次性本地库按版本检查，应用下一版前完成该检查点；不预先把所有库迁到 V016。所有权、独立直连、回滚/清理以各脚本为准。`owner` 指批准的非超管、非 `BYPASSRLS` 专用迁移角色，绝非应用池。目录夹具用其固定库和独立 owner；带固定库名和变量的夹具不在其他库复用。

| 检查点 | 检查脚本（不等于产品验收） | 连接身份 |
|---|---|---|
| V003 | 经批准加载[身份合成输入](../../qa/fixtures/stage03a_identity.sql)，再跑 [身份 RLS](../../db/verification/stage03a_identity_rls.sql) 与 [选岗会话](../../db/verification/stage03a_org_selected_session.sql) | RLS：`oa_runtime`；选岗：owner |
| V004 | 身份及[权限合成输入](../../qa/fixtures/stage03a_pm01_authority.sql)就绪后跑 [PM-01 权限](../../db/verification/stage03a_pm01_authority.sql) | `oa_runtime` |
| V005 | [组织约束](../../db/verification/stage03a_org_invariants.sql)；另在固定目录库跑[投影](../../db/verification/stage03a_directory_projection.sql)、[基线 ACL](../../db/verification/stage03a_directory_runtime_acl.sql) | 约束/投影：各自 owner；基线 ACL：`oa_runtime` |
| V006 | [组织命令收据](../../db/verification/stage03a_org_command_receipts.sql) | owner |
| V007 | [组织审计](../../db/verification/stage03a_org_audit.sql)；独立固定夹具库另跑[双连接围栏](03a-organization-authority-sources.md#双连接验证夹具常规构建默认跳过) | owner；双连接用夹具专用角色 |
| V008 | [批准日志](../../db/verification/stage03a_grant_approval_journal.sql) | owner |
| V009 | [版本化权限事实](../../db/verification/stage03a_versioned_grant_facts.sql) | owner |
| V010 | [授权执行收据](../../db/verification/stage03a_grant_execution_receipts.sql) | owner |
| V011 | [授权执行审计](../../db/verification/stage03a_grant_execution_audit.sql) | owner |
| V012 | [授权审计读投影](../../db/verification/stage03a_audit_grant_read_projection.sql) | owner → `oa_runtime` 两次直连 |
| V013 | [导出队列](../../db/verification/stage03a_audit_export_queue.sql)；通过后才迁 V014 | owner → `oa_runtime` 两次直连 |
| V014 | [队列关键追加](../../db/verification/stage03a_audit_export_queued_audit.sql) | owner → `oa_runtime` 两次直连 |
| V015 | [队列及追加同事务证明](../../db/verification/stage03a_audit_export_queue_proof.sql) | owner |
| V016 | [尝试消费](../../db/verification/stage03a_audit_export_attempt.sql)；双连接与真实 Worker 不由该脚本证明 | owner → `oa_runtime` 两次直连 |

### 第一批运行许可：只测 PostgreSQL

该批已由负责人单独批准并执行完毕。所批范围不外延到下一次启动或其他服务。

建议先批准本工作区一次性 PostgreSQL 17.12 原生批次，最长 30 分钟，仅复用五个已验签并再次核对大小和摘要的 Debian 12 制品。主库与目录专用库均只用合成数据、私有 Unix socket、无 TCP；不同身份直连，无应用 owner 池。结束停止实例并清理临时集群及凭据，保留 Git 外证据。此次不启动 OA、Keycloak、浏览器，不运行需回环 TCP 的 Java 双连接夹具，不安装、不下载、不部署，不等 OIDC 或正式策略来源签核。

[离线计划生成器](../../scripts/dev/stage03a-db-verification-plan.py) 以 `python3 -B scripts/dev/stage03a-db-verification-plan.py` 输出两个数据库的 44 个顺序步骤：21 个迁移步骤（目录库另应用 V001–V005）、2 次加载合成输入、17 份验证脚本共 21 次调用，各列路径、SHA‑256、版本、直连身份和变量。它没有执行功能。获准后先核实际目标和输入摘要，按数据库及连接身份执行；某版本验证失败，该库不迁下一版，保留首个失败和未运行步骤。即使全过也只记存储/权限边界验证，不把 22 项产品 QA 改成通过。

### 下一次集中实测：双连接与池复用

本批经单独授权已执行：[JDBC 实测](03a-jdbc-verification-result.md) **3/3**，两个库的计划步骤 **13/13**，实例已清理。上一批 Unix socket 授权未沿用；未启动 OA、Keycloak、浏览器或 Worker，不依赖正式审批或 OIDC。`python3 -B scripts/dev/stage03a-db-verification-plan.py --jdbc` 只生成 [JDBC 批次计划](../../scripts/dev/stage03a-db-verification-plan.py)，按顺序给出 10 个迁移步骤、1 个合成输入和 2 个 Java 测试类（合计 3 个测试）的输入摘要、库名、直连角色与变量名，不执行任何操作。

- `oa_stage03a_fence_fixture`：用专用非超管 `oa_fence_owner` 应用 V001–V007，只跑 [双连接围栏用例](../../apps/oa-server/oa-bootstrap/src/test/java/internal/intelligentoa/bootstrap/OrganizationPolicyFenceLiveTest.java)，检查锁争用、提交/回滚、跨租户和不发生部分写入。
- `oa_stage03a_pool_fixture`：用专用非超管迁移角色应用 V001–V003，加载[身份合成数据](../../qa/fixtures/stage03a_identity.sql)，再用独立 `oa_runtime` 跑 [单物理连接池验证](../../apps/oa-server/oa-bootstrap/src/test/java/internal/intelligentoa/bootstrap/pm01/Pm01PoolLiveTest.java)。显式设置 `OA_STAGE03A_RUN_POOL_FIXTURE=disposable-loopback`、`OA_STAGE03A_POOL_PORT` 及临时凭据 `OA_STAGE03A_POOL_PASSWORD`；先核直连角色、数据库名、回环及未绑租户，确认同一后端跨提交/回滚、两租户复用和未绑定不可读。不是浏览器选岗产品验收。
- 只在批准的本地非默认端口运行，角色凭据不进 Git 或命令文本；锁与池用例可由同一次离线 Maven reactor 指定 `-Dtest=OrganizationPolicyFenceLiveTest,Pm01PoolLiveTest -Dsurefire.failIfNoSpecifiedTests=false`。当前禁用 IPv4/IPv6 的离线构建策略下保持跳过。运行批权限须单列，不通过改运行器绕过网络限制。获准并运行后，用 `python3 -B scripts/dev/stage03a-db-verification-plan.py --check-jdbc-reports /path/to/surefire-reports` 只读核对两个测试类的精确方法、数量和退出结果；缺失或跳过一律不成立。另核真实启动和清理证据，该检查器不认定报告来源或产品通过。

### JDBC 批次的集中批准边界

本批已另获一次性授权：当前工作区使用现有 PostgreSQL 17.12 与 Maven 缓存，最长 30 分钟，仅监听 `127.0.0.1` 的一个确认空闲的非默认端口，两个一次性合成库、各自专用直连角色、退出后停库并销毁临时角色/凭据/数据，保留 Git 外摘要。不连接其他宿主，不开放公网，不使用生产账号，不安装或下载，不启动 OA 或 IdP。若仅允许 Unix socket，则按 `NOT-RUN` 保留 JDBC 项；不可将上一批或本地构建标为已执行。

### 获准环境后的执行顺序

1. **先确认验收边界。** 负责人明确获准宿主、可用签核制品与完整依赖、各服务回环地址/时限/清理、数据库角色及用例的数据和记录范围。不将本地开发授权转读为运行许可。日志、构建缓存和数据库制品不入 Git。若供生产使用，仍须单独通过容器门禁而非以回环结果替代。
2. **先验证存储与隔离，再接 HTTP。** 安全存放一次性凭据，迁移所有者与运行角色直连分查（不通过应用以 owner 连库）；按 [审计迁移顺序](03a-audit-access.md#运行放行前验证)先测 V013 再迁 V014，随后跑 V015/V016。用两租户复用相同 ID、同租户不同公司及同一物理连接验证 RLS、未绑定拒绝、清池、并发锁和失败回滚。历史 V001–V003 冒烟与独立 Keycloak H2 仅作背景，不计为新联调。
3. **再验证授权与可见性。** 在已有真实权威来源时，实际注册范围内入口；先核正向、并行取越权负向、字段最小化、分页和版本/幂等，按 [组织](03a-organization-authority-sources.md)／[授权](03a-grant-review.md)／[审计](03a-audit-access.md)追溯记录。缺失权威、未经批准的动作或不完整发布保持拒绝，不补造数据。最后验证合成浏览器登录/选岗/撤销及审计查询与受控导出。
4. **只按实际结果关闭。** 每条原 QA 至少能定位到输入版本、所用合成主体和环境、预期/实测、失败/跳过原因和日志；合成代理、编译、未跑夹具不得升级成产品 PASS。结束清理一次性服务、连接、凭据与数据。关批前核对 22 项及相关 AT 归属，发现未处理 P0/P1 或未证实的租户越界不得关闭。
