# 03‑A 跨客户端交接

本次 GitHub 同步包含当前应用代码、工程规则、[Cloud 脱敏证据及复跑源码](../../evidence/stage03a-cloud/README.md)。恢复时先运行交接快照，按实际 Git 提交核对状态。

各阶段按 [高效工程执行 V1.0](AI-ENGINEERING.md) 增量开发和验证。先读取交接快照中的当前任务、规则入口和下一步，按需查阅下方历史记录。

项目所有者已确认采用个人开发流程。本地开发与隔离联测按其直接指令推进，企业签核及私有工单已从开发前置中移除。下方签核资料保留为历史记录或应用功能测试材料。当前技术证据和缺项见 [Cloud 集成记录](../stage03/03a-cloud-integration.md)。

Cloud 开发续接请先看[技术证据与集成交接](../stage03/03a-cloud-integration.md)。项目自管 Chrome 已在开启沙箱和 TLS 校验的独立配置中完成限定用例。下文保留原批次结果。

## 从哪里接手

- 从公开仓库 [03‑A 开发分支](https://github.com/ioannes78/intelligent-oa/tree/stage03/03-a-local) 接手。本批增量以远端快照 `bb32f5b441c2eaa5a4a1e00b6730aa8c9fe2b082` 为同步基点，固定起点为 `32c6f0d1083e3e9842497e51a79862b3a50d95d4`；用实际 Git 分支 HEAD 核对最新快照。本次同步只覆盖该分支，不改 `main` `fb578316fe2be8b54bc372aec07e06beb9cbc729`、V8 `231b1ed524340dbe76ea2c6ba47f459bafca3ce3` 或历史交接分支，不自动合并。
- 先读 [项目指令](../../AGENTS.md)、[安全规则](SECURITY_RULES.md)、[项目状态](PROJECT_STATUS.md)、[当前台账](state.json)、[未决项](OPEN_ISSUES.md) 和 [冻结索引](../baseline/INDEX.md)。按 [环境说明](ENVIRONMENT.md) 核对手头依赖；原始日志、私有缓存和离线制品不在 Git，换宿主不能假定已有。
- 运行 `python3 -B scripts/handoff/handoff.py check`、`snapshot` 和 `python3 -B scripts/recovery/check_baselines.py`；这些只核结构、冻结编号和本地状态，不授权运行或代替产品验收。接手按 [工作流程](WORKFLOW.md) 执行，凭据不要写入共享文件或聊天。

## 已验证到哪一步

- **数据库独立批次 44/44。** [PostgreSQL 实测](../stage03/03a-db-verification-result.md) 包含主库 V001–V016、目录 V001–V005、17 个脚本共 21 次验证；仅私有 Unix socket、合成数据、独立角色，临时集群已清理，两次早期失败及修正留证。单连接 SQL 和目录当前角色验证通过，不代表连接池、双连接、字段隔离角色或应用联调；现有 `oa_runtime` 的基础字段读权与未来批准投影不同。
- **本地候选已覆盖 19 个冻结 API 动作的契约。** 最新实际构建见 [本地实施](../stage03/03a-local-implementation.md) 与 [22 项 QA 证据矩阵](../stage03/03a-qa-evidence.md)。PM‑04 组织读、PM‑07 批准/拒绝、PM‑55 查询已有默认关闭 MVC 注册；没有可信生产端口，人员、组织写、PM‑06/08 与导出排队仍无生产映射。`policy.draft` 不默认子类型；账号/任职重放未获独立读权，保持关闭。组织写会话桥只在事务内核可信主体，不能替代正式审批、范围、分级或离任交接。
- **最新禁网复核：** Maven 19/19、Java 469 项通过（3 项真库用例另有实测，本轮跳过）、前端 53/53、Vue 类型检查与打包通过；恢复及静态测试 114/114、交接 6/6。[验证记录](../stage03/03a-local-implementation.md)
- **PM‑04 合成回归：** 同公司可续页并重验授权，跨租户或撤权后拒绝旧游标，不准备或执行目录投影 SQL。正式权威来源、批准人和最小运行角色未签核，入口继续关闭。
- **PM‑01 三方联调 8/8 组有限通过。** [Bearer API 实测](../stage03/03a-pm01-native-api-result.md)覆盖实际验签/内省、选岗/独立读回、真库收据和审计，以及 IdP 注销后未过期令牌被拒绝；临时三组件均已清理。另有[真实 SDK/Servlet 回调 7/7](../stage03/03a-pm01-native-servlet-result.md)，验证实际 Cookie 响应、会话轮换、CSRF、选岗及本地退出。这两个批次未运行浏览器、MFA 或重置；独立生命周期切片见下文。完整产品验收仍 **0/22**，`C-OCI-01 BLOCKED` 不变。

## 下一批按依赖推进

1. [双连接与池复用](../stage03/03a-jdbc-verification-result.md) 已真库通过 3/3，计划 13/13，临时实例已清理；不再重复申请该批。下一步是正式应用最小权限与身份环境，不以 Hikari 夹具代替应用联调。
2. 签核 [组织权威事实和运行角色](../stage03/03a-organization-authority-sources.md)、[授权发布与独立审批](../stage03/03a-grant-review.md)、[独立审计和受控导出](../stage03/03a-audit-access.md) 后再注册适用入口。区分发布/批准/委托、结果可见性、受保护的理由和拒绝；缺事实不拼接、不以合成白名单或审计记录充当真实授权。Worker 交付、独立锚、拒绝持久化和已批准事件不得提前启用。
3. [两批终验及集中签核](../stage03/03a-final-acceptance.md) 管理运行边界与证据。当前工作区已获 03‑A 隔离联调组件启动许可，仅限本机、合成数据，不等于系统安装、业务签核或部署。[同源登录桥](../stage03/03a-oidc-browser-bridge.md) 已接入默认关闭的 SDK 安全链、Servlet 单次轮换和 Vue；[合成 Keycloak 的回环 HTTPS、授权码/S256 和实时内省已有限通过](../stage03/03a-pm01-https-idp-result.md)，随后已贯通 PostgreSQL 与 OA，受控 HTTP 客户端也已把真实回调交给 SDK/Servlet；[身份生命周期](../stage03/03a-pm01-native-lifecycle-result.md)已实测合成 MFA、IdP 撤销后 OA 拒绝和管理员辅助恢复，重置不自动撤销旧令牌；独立定向复测已通过（仅删除重置前会话，保留新会话），原失败记录保留。[用户确认退出](../stage03/03a-pm01-native-user-logout-result.md)已实测 6/6，原 OA Cookie 的读写被拒、同账号另一会话仍可用；[固定退出返回契约](../stage03/03a-pm01-native-logout-return-result.md)另验 5/5。[OA 发起退出候选](../stage03/03a-pm01-oa-logout-offline-result.md)默认关闭，离线 6/6 组通过；[真实两侧退出联动](../stage03/03a-pm01-native-oa-logout-result.md)受控 HTTP 8/8，晚到 OA 回跳不影响新登录；Vue 和浏览器未扩展。[剩余输入](../stage03/03a-remaining-inputs.md)可并行确认。[自助恢复方案](../stage03/03a-pm01-self-service-recovery-plan.md)待批准捕获器、隔离边界和恢复策略；自助恢复证据、Chrome 沙箱观察与 PM‑04 签核均可[离线预检](../stage03/03a-local-implementation.md#终验前离线预检)，不替代实测或签字。完整浏览器实测待正常沙箱；[Chrome 私有库已补齐且链接通过](../stage03/03a-identity-artifact-intake.md)，宿主拒绝用户命名空间，正常沙箱仍未就绪。业务侧已有 [PM‑04 正式签核空表](../stage03/03a-pm04-signoff-packet.md)及[双席位合成草案](../stage03/03a-pm04-synthetic-role-slots.md)；企业仍须任命实际组织主数据负责人、独立权限批准人并提供权威输入。[PM‑07 决定、PM‑55 查询与导出](../stage03/03a-pm07-pm55-signoff-packet.md)已备三份独立签核单；未签核保持关闭。凭实际结果更新 22 项原 QA，不用新编号，不用历史冒烟代替。
