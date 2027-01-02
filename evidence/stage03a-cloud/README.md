# Stage 03-A Cloud 证据归档

本目录归档 Cloud 批次的合成测试结果、源证据摘要及复跑源码。当前正式验收为 **0/22**。容器与生产发布门禁 `C-OCI-01` 仍为 `BLOCKED`。每批结果保留各自的测试范围。

最新 [PM-01 四组 Chrome 结果与接手入口](../../docs/stage03/03a-pm01-cloud-chrome-results.md) 覆盖升阶、定向撤销和自助恢复，按实际分轮状态取证。下表保留此前批次的范围。

| 工作包 | Cloud 验证证据 |
|---|---|
| PM-01 浏览器身份 | 受信回环 HTTPS、Chrome 沙箱、真实 Keycloak S256 登录、选岗、会话轮换和绝对到期已有限通过。独立验证了正常跨系统退出、迟到的 OA 回跳、迟到的 Keycloak 确认。 |
| PM-01 MFA 与 SSO | Chrome 中单因素资料读取 403、错误 OTP 被拒，正确双因素通过。独立受控客户端验证已有 SSO 的交互升阶和静默复用时的认证时间。OA 发起升阶、浏览器会话轮换和自助恢复仍待接通或实测。 |
| PM-04 组织目录 | 独立角色固定查询、回环 HTTPS/JDBC、真实 Keycloak 双租户令牌、连接池复用和越域拒绝已通过限定验证。真实 Chrome 已验证选岗后读取目录及桌面和 390px 窄屏分页，失效后清除目录并提示登录。 |
| PM-55 审计 | 实际 PostgreSQL 上从合成 V011 发放及撤回事件验证 V012 投影、分页、公司与租户隔离，合成数据回滚为零。审批、审计 HTTP 与导出仍待联调。 |
| 合并构建 | 离线 Maven 19/19，Java 479 项通过且 3 项真库用例按配置跳过，前端 56/56。后续仅记录既有应用制品的 MFA 与 SSO 实测证据。 |

[结果索引](results.json) 含已核对的脱敏断言和私有源摘要。原始日志、账户凭据、证书、浏览器配置、一次性数据库、依赖和构建缓存由已授权工作区保管。

[复跑源码](reproduction/) 以原合成夹具的目录结构保存 Cloud 运行脚本、探针和 SQL。脚本依赖工作区原有绝对路径和已核验离线构建制品。复跑前按 [恢复说明](../../docs/project/ENVIRONMENT.md) 核对路径与输入，使用独立回环环境及临时生成的凭据。浏览器验证保持沙箱和 TLS 证书校验。

后续本地候选的服务端升阶见 [OA 升阶结果](../../docs/stage03/03a-pm01-oa-step-up-result.md)；浏览器及恢复准备见 [并行预检](../../docs/stage03/03a-parallel-preflight.md)。这两份记录不回填上表的 Cloud 历史证据。

[当前开发及交接](../../docs/project/HANDOVER.md) · [集成证据](../../docs/stage03/03a-cloud-integration.md) · [正式 QA 矩阵](../../docs/stage03/03a-qa-evidence.md) · [两批验收计划](../../docs/stage03/03a-final-acceptance.md)
