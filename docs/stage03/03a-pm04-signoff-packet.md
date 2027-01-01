# PM‑04 同公司组织读取｜正式签核空表

**待签核；不是任命、授权、启用或验收记录。** 本页是公开模板；以下空栏只在获准的私有治理记录中回填。姓名、账号/任职映射、真实组织数据、内网地址、凭据和原始日志不入仓。来源尚未建立就记「待建立」，缺失或不符继续默认关闭。22 项产品 QA 仍为 `NOT-RUN`；本包不改变 G3 或 `C-OCI-01`。

## 谁签、签什么（私有回填）

| 签核席位 | 必填信息与签字边界 |
|---|---|
| 组织主数据负责人 | 姓名 `____`；岗位 `____`；职责/任命记录号 `____`；组织权威源及维护人 `____`；部门层级、公司归属、状态、生效及同步/变更机制证据号 `____`；事实确认及日期 `____`。若公司主档另有维护者，另附其归属确认 `____`。只确认事实，不批准访问。 |
| 独立权限批准人 | 姓名 `____`；岗位 `____`；企业书面专用批准权记录号、适用范围和有效窗 `____`；本次精确申请及批准/拒绝记录号 `____`；与数据负责人、申请人、受益人和配置执行者逐一核对为不同自然人的证据 `____`；签字/日期 `____`。R11 是候选；R02/R03 仅可另获专用授权。头衔、登录和模板均不授批准权，不自批、不代执行。 |
| 技术执行与独立复核 | 配置执行者 `____`；非执行者的复核人 `____`；批准版 ACL/固定查询、挂接范围及回退记录号 `____`；复核结论/日期 `____`。不以技术复核替代业务批准。 |

依据：[集中确认的定人与回填](03a-final-acceptance.md#L46-L56)、[两席合成草案](03a-pm04-synthetic-role-slots.md#L3-L16)、[冻结动作与职责分离](../baseline/OA-DD-BL-V1.0/DEL-13.md#L219-L232)。两个 `SYN-PM04-*` 拟任席位不绑定真人，也不取得读取、批准或执行权限。

## 最小范围与授权证据

- [ ] **一个租户、一个试点公司、一个动作。** 租户/公司内部引用 `____`，受益主体及当前任职 `____`，批准的对象范围 `____`。仅 `GET /api/v1/orgs` → `org.read`（S2），公司从服务端核验的活跃人类当前任职派生。仅明确获准、启用的 `COMPANY`/`DEPARTMENT`，业务条目只有 `kind`、`id`、`name`；无 `code`、`parentId`、根级/全租户范围、组织写入、人员/账号/任职读取或写入、统计/导出、跨公司共享或跨租户访问。见[冻结动作](../baseline/OA-DD-BL-V1.0/DEL-11.md#L44-L53)及[候选请求与投影契约](../../contracts/openapi/stage03a-organization-reads.json#L10-L25)、[条目及分页定义](../../contracts/openapi/stage03a-organization-reads.json#L51-L97)。
- [ ] **精确且可核验的授权链。** 记录治理来源和维护人 `____`、单一现行不可变发布版及独立批准 `____`、对象归属/字段分级规则及修订 `____`、现行发放与半开有效窗 `[生效, 到期)` `____`、停用/撤销信号与双 epoch 来源 `____`、适用显式拒绝集合与完整性证据 `____`。同一发布链须覆盖主体/现选任职、动作、整片对象和字段，不拼接角色；没有拒绝记录不等于拒绝集完整。V004 仅 PM‑01/S0，V008 的单次决定、V009 的发布引用、日志/收据、IdP 组和合成名单均不能替代现行业务授权。见[权威事实表及围栏](03a-organization-authority-sources.md#L5-L28)。

## 最小数据库角色与拒绝验收

- [ ] **目标角色与信任边界先签。** 直连目录角色/独立池、精确固定入口、允许列/锁和事务回滚边界的审查记录 `____`。目录身份非 owner、非 superuser、非 `BYPASSRLS`，不复用 `oa_runtime` 或迁移账号。若采纳[推荐固定入口](03a-directory-runtime-proposal.md#L5-L16)，登录角色仅有必要 schema `USAGE` 和批准重载 `EXECUTE`；独立非登录执行主体仅有必要列权限，固定可信 `search_path`，保持适用表 `FORCE RLS`，无业务 DML 或通用锁/查询入口。用真实直连核 `session_user/current_user`、继承/切换、`PUBLIC`/默认 ACL：不得直读基础表（含人员/选岗）、调用内部 helper、写入、切 owner/执行主体或借用 PM‑01/审计端口。签明是否要求目录凭据失陷后仍不能冒用他人活动会话；若要求，先具备目录身份不可自行签发或篡改的执行上下文。租户 GUC 和会话 UUID 均不是认证。
- [ ] **事务与失效。** 记录所有影响资格/归属/发布/分级/拒绝/撤销的写端及围栏覆盖（或已审查的等价一致性） `____`。实测两条物理连接：同一连接 `READ COMMITTED` 先租户围栏、再租户及选岗锁，锁后同一数据库时点取证；争用整笔回滚、不降级，归还连接无残留租户上下文。真实 JDBC 分别核授权、拒绝、到期和撤销；不把锁当成外部 IdP 撤销已生效的证明。见[固定查询与实测边界](03a-directory-runtime-proposal.md#L18-L35)。
- [ ] **默认拒绝、显式拒绝优先。** 有效允许与显式拒绝同时存在时拒绝；无活跃人类会话/有效现选任职、客户端自报租户或公司、同租户兄弟公司、另一租户（复用 ID）、权威证据缺失/拒绝集不完整/字段超范围均验证拒绝或不可见。先验证有权同公司首/续页、过滤先于限行；续页重新验权，异租户、换岗、授权到期或撤权后旧游标不得读取目录数据。负向须有实际无投影/无部分成功的证据；正负例核真实 HTTP 的最小 JSON、`no-store`、无总数/隐藏字段或错误侧漏，浏览器缓存另验。见[合成事务回归](../../apps/oa-server/oa-organization/src/test/java/internal/intelligentoa/organization/JdbcOrgReadTransactionTest.java#L63-L101)、[拟验真实链路](03a-organization-authority-sources.md#L30-L34)。

## 依赖与证据交接

1. PM‑01 提供可信身份、当前选岗和撤销证据，**不**提供业务读权。[Bearer 8/8](03a-pm01-native-api-result.md) 与 [SDK/Servlet 7/7](03a-pm01-native-servlet-result.md) 仅为有限回环切片，后者实测 PM‑04 未注册；浏览器终验另行。先在私有渠道确认来源、两席任命、授权链及角色设计，再按[业务批次前置](03a-final-acceptance.md#L25-L42)审查 ACL、目标角色直连与实际 JDBC/HTTP。仅用获准隔离环境和合成数据；不借签字自动注册入口，不依赖 PM‑05 读或 PM‑07/08 入口已经启用。
2. 可复用但不可升级为产品证据：[双席静态 6/6](03a-pm04-synthetic-role-slots.md#L14)、[PM‑04 定向合成组合 58 项](03a-local-implementation.md#L379-L382)、[独立 SQL 44/44](03a-db-verification-result.md) 与 [JDBC 3/3](03a-jdbc-verification-result.md)。不重复已完成批次；当前 `oa_runtime` 夹具的通过**预期仍可读基础字段**，不是目标角色通过。目标角色、正式来源及实际目录联动尚无通过记录。
3. 仓库根目录可运行以下**离线**命令（不启动服务）：原校验仅验证合成席位，业务报告模板保持未运行。另用[签核预检器](../../scripts/dev/stage03a-pm04-signoff-preflight.py)检查私有脱敏记录的形状、范围和角色分离；`READY_FOR_HUMAN_REVIEW` 只表示可以送人审阅，不证明记录真实、签核完成或已授予权限。输入用专门生成的随机引用，同一自然人必须在所有席位使用同一个别名；不填真实标识、人员映射、凭据、连接地址或其编码。人审须核对私有记录和同人映射，脚本只能比较别名文本。

   ```bash
   python3 -B -m unittest qa.recovery.test_stage03a_pm04_role_slots
   python3 -B scripts/dev/stage03a-acceptance-evidence.py --template business
   python3 -B scripts/dev/stage03a-pm04-signoff-preflight.py --template
   python3 -B scripts/dev/stage03a-pm04-signoff-preflight.py /private/sanitized-pm04-index.json
   python3 -B scripts/dev/stage03a-pm04-signoff-preflight.py --status /private/sanitized-pm04-index.json
   ```

   `--status` 一次列出尚未回填的字段名。接受结构正确、未填写处仍为 `null` 的索引，继续检查已填写的格式、职责冲突和试点范围。有效但未齐的索引输出 `NEEDS_INPUT` 并返回退出码 1。格式错误仍拒绝处理。全部齐备时输出 `READY_FOR_HUMAN_REVIEW`，由相关人员在私有渠道实际核验。

4. 审核证据按[冻结 QA 记录格式](../baseline/OA-DD-BL-V1.0/DEL-14.md#L15-L21)保留：运行 ID、原 QA 与子例、源码/配置摘要、获准环境、合成主体与输入、预期/实际、退出状态、证据引用、异常/复验及复核者。按[机器可读批次](../../qa/fixtures/stage03a-acceptance-batches.json#L13-L19)归入 `business` / `directory-organization`。私有报告使用[现有合并器格式](../../scripts/dev/stage03a-acceptance-evidence.py#L39-L105)：实测 `PASS`/`FAIL` 附 `evidence.ref`、`evidence.sha256`，报告给出 `source_sha256`、`runtime_ref`；未运行 `evidence: null`。两批使用同一源码摘要；部分切片证据不标整个 QA 通过。将本切片证据关联到[现有 QA 矩阵](03a-qa-evidence.md)，不新增编号或用单公司切片关闭 `QA-ORG-01/06/07/08`、`QA-IAM-05/06`。合并结果仅供复核，不替代签字；缺证据保持 `NOT-RUN`。
