# 遗留及阻断台账

Cloud 技术验证新增证据见 [03-A Cloud 记录](../stage03/03a-cloud-integration.md)。项目自管 Chrome 的限定用例已实测。[PM‑01 OA 发起升阶](../stage03/03a-pm01-oa-step-up-result.md) 已接线；[并行预检](../stage03/03a-parallel-preflight.md)记录浏览器升阶、自助恢复及独立业务运行缺项；[业务离线回归](../stage03/03a-business-offline-regression.md)补强目录与审计分页，[目录隔离联调](../stage03/03a-business-isolated-integration.md)及[决定／审计查询并行验证](../stage03/03a-decision-audit-boundary-verification.md)补充可重复的合成证据；后续的[排队事务与已有决定可见性](../stage03/03a-queue-and-history-verification.md)、[尝试消费与决定日志](../stage03/03a-native-transaction-guards.md)和[同键竞争与目录到期](../stage03/03a-queue-contention-and-directory-expiry.md)仍不验证下列实际运行角色或改变业务权限。

| 编号 | 状态 | 事项 / 关闭条件 |
|---|---|---|
| XAI-DOC-01 | CLOSED | 原 5 份 BL、冻结报告已恢复，登记修订和块数匹配。 |
| XAI-DOC-02 | CLOSED | DEL‑01–15、3 份 HTML 原型和冻结登记已归档，摘要通过。 |
| XAI-DOC-03 | CLOSED | 144 项需求/工程/DEL‑14、21 工作包、14 AT、8 CF、12 ADR、18 TDR、12 PoC 集合核对通过。 |
| XAI-ENV-01 | PASS-LIMITED | 已有离线恢复、构建和隔离冒烟。换宿主须核可用签核制品、完整实测、依赖锁/SBOM 和安全评审。 |
| XAI-REVIEW-01 | PARTIAL | 已批准 03‑A 首批 22 项 P0、固定起点和本地编码，其余批次不在本次授权。 |
| C-OCI-01 | BLOCKED | 真实 OCI/Compose 宿主验收未运行，不能用隔离原生检查替代，不准据此发布生产。 |
| 03A-ENV | PASS-LIMITED | [真库批次 44/44](../stage03/03a-db-verification-result.md) 已验证主库 V001–V016、目录库 V001–V005，未启动 OA 或 IdP，旧 ABI 失败保留。[JDBC 批次](../stage03/03a-jdbc-verification-result.md) 3/3，独立实测围栏和连接池并已清理；[身份批](../stage03/03a-final-acceptance.md#批次一真实身份) OIDC 私有制品已通过禁网编译，同源桥三个边界已作孤立合成验证；SDK、Servlet、Vue 已接入默认关闭入口；当前工作区隔离组件启动许可已确认；Chrome 五库私有补齐且链接通过，用户命名空间仍不可用；[独立 IdP 回环 HTTPS、授权码/S256 和内省](../stage03/03a-pm01-https-idp-result.md)已有限通过；[三方 Bearer API 回环联调](../stage03/03a-pm01-native-api-result.md) 8/8 组通过，含 OA HTTPS、TLS JDBC、选岗/审计持久化和真实 IdP 会话撤销。[真实 SDK/Servlet 7/7](../stage03/03a-pm01-native-servlet-result.md)实测服务器 Cookie 响应、CSRF 和本地退出；[生命周期切片](../stage03/03a-pm01-native-lifecycle-result.md)补充合成 MFA、IdP 撤销后 OA 拒绝和管理员辅助恢复；重置后单会话定向撤销复测 3/3；[用户在 IdP 确认退出](../stage03/03a-pm01-native-user-logout-result.md)6/6，已证原 OA 会话被拒；[固定退出返回契约](../stage03/03a-pm01-native-logout-return-result.md)5/5，仅签发方；[OA 发起退出离线候选](../stage03/03a-pm01-oa-logout-offline-result.md)6/6 组。[真实退出往返](../stage03/03a-pm01-native-oa-logout-result.md)8/8，受控 HTTP；后续 [OA 发起 SSO 升阶 10/10](../stage03/03a-pm01-oa-step-up-result.md) 已有限实测；本机仍缺正常浏览器沙箱与该候选的实际 Cookie 策略验证，[自助恢复隔离与策略](../stage03/03a-pm01-self-service-recovery-plan.md)也未批准或运行。 |
| 03A-DESIGN | OPEN | [19 个入口](../stage03/03a-closeout-runbook.md) 与 [22 项原 QA](../stage03/03a-qa-evidence.md) 已追踪；0/22 产品通过。基线角色 ACL 通过不等于目标运行角色获批；禁止 owner 运行池。具体欠项见下。 |
| XAI-TAG-01 | PENDING | V8 正式 Git Tag 未建；须另获授权，不用 Release 代替。 |
| XAI-CROSS-01 | NOT-RUN | 当前对话已验证 GitHub MCP 可读 `stage03/03-a-local`，但尚未实测另一 AI 客户端从 GitHub 独立检出并完成交接检查。以实际分支 HEAD 和[交接入口](HANDOVER.md)为准；公开可读不等于可以写入或外发未批准资料。 |

**03A-DESIGN 关闭条件**

[v14 全量禁网回归](../stage03/03a-replay-admission-regression.md#累计离线回归与验收)已过，PM‑04 单公司只读仍缺可核验的试点组织主档、授权／撤权来源及独立最小只读角色；合成角色不作正式替代。

- [组织目录和写入](../stage03/03a-organization-authority-sources.md)：签核独立读/写运行角色，明确发布、范围、逐行及字段、拒绝、人员归属、跨公司、离任交接来源，验证实际角色及围栏覆盖后再注册。基线运行账号已有部分基础字段权限，不能冒充受控目录角色。账号/任职重放没有独立精确读权，保持关闭。
- [授权草稿、决定和执行](../stage03/03a-grant-review.md)：治理来源提供可验证发布、委托、上游请求、受控理由、当前拒绝与结果可见性；核决策与执行分离、收据和关键审计原子性。`policy.draft` 无批准子类型来源，不调用写端口；不得以 V004/V008/V009 单独代替当前授权。无已批准事件和目的地不发 Outbox。
- [PM‑55 审计](../stage03/03a-audit-access.md)：独立查询、排队及 Worker 权限、真实队列可见性、批准资格、尝试签发、独立锚、留存、受控生成和领取均未正式验收。[PM‑55 审计只读回环 HTTPS](../stage03/03a-pm55-audit-read-qa-result.md)合成切片复测 19/19，尚不验证生产角色、持久拒绝或独立锚。排队候选的合成事务证据与实际放行分开；不得用队列行或关键追加冒充已可领取的导出。现有 SQL 验证覆盖了 V012–V016，不证明正式应用事务、角色或交付；[拒绝存储](../stage03/03a-audit-denial-persistence-review.md) 的独立角色和可信事件模型仍待签核。

原 OI‑01–10、PRE‑01–12 不变。历史工作不替代当前验收；保持 `C-OCI-01` 和每项 `NOT-RUN` 的具体范围。
