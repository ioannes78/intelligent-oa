# 项目状态

- Stage 00/01、02-A 已关闭；02-B 方案设计关闭；02-C 有条件关闭。03‑A 已批准在固定起点 `32c6f0d1083e3e9842497e51a79862b3a50d95d4` 上实现首批 22 项 P0，不等于整个 Stage 03 放行。开发和交接都沿用独立分支 `stage03/03-a-local`；本次进度更新以前一远端快照 `bb32f5b441c2eaa5a4a1e00b6730aa8c9fe2b082` 为父版本，最新提交以 GitHub 分支实际 HEAD 为准。
- **终验收敛为两批。** [集中确认清单](../stage03/03a-final-acceptance.md) 覆盖 22 个原编号；身份批已补齐 OIDC 及浏览器制品；SDK 安全链、Servlet 会话和 Vue 已接入默认关闭的应用入口，隔离合成回归通过；[真实 Keycloak 回环 HTTPS、授权码/S256 和内省切片](../stage03/03a-pm01-https-idp-result.md)已有限通过；尚无 OA 三方联调、真实 cookie 或浏览器联调。业务批 PM‑04 组织读、PM‑07 批准/拒绝及 PM‑55 查询已有默认关闭注册，缺真实授权来源和最小运行角色。已通过的数据库夹具不重跑。
- **产品验收 0/22，22 项仍未运行。** [QA 证据矩阵](../stage03/03a-qa-evidence.md) 保留原编号及单项缺口；[本地实施](../stage03/03a-local-implementation.md) 记录构建和合成回归，不以候选入口、旧 PoC 或 SQL 断言替代产品通过。
- **PostgreSQL 独立批次 44/44。** [数据库实测](../stage03/03a-db-verification-result.md) 确认主库 V001–V016、目录库 V001–V005 和 17 份验证脚本 21 次调用；本批实例已清理、未启用应用。[JDBC 回环批次](../stage03/03a-jdbc-verification-result.md) 3/3 实测通过，覆盖组织围栏双连接及 Hikari 单物理连接租户复用。现有角色不满足目录最终字段隔离，OA/IdP/浏览器仍未联调。
- **运行状态。** PM‑01 HTTP、池和 OIDC 默认关闭，已获当前工作区隔离组件启动许可；[Chrome 私有依赖链接通过](../stage03/03a-identity-artifact-intake.md)，宿主沙箱仍阻断浏览器；真实客户端配置与 MFA/重置尚未验证。PM‑04 已配置[合成双席位](../stage03/03a-pm04-synthetic-role-slots.md)，正式数据负责人、独立权限批准人和权威来源仍待指定。PM‑07 已有新决定/收据/关键审计事务编排，PM‑55 已收紧服务尝试的行锁绑定；两者仍无获准的真实权威来源及运行接线。PM‑05、组织写、PM‑06/08、PM‑55 导出仍无生产路由；PM‑04 组织读、PM‑07 和 PM‑55 查询的注册默认关闭；审批、范围、委托、显式拒绝、结果可见性、独立锚、Worker 与受控交付按 [未决项](OPEN_ISSUES.md) 等待真实来源和验收，不开放 owner 运行池。

G1 `03-A-SCOPE-APPROVED`；G2 `PASS-LIMITED`，服务联调未运行；G3 `IN-PROGRESS; PRODUCT-ACCEPTANCE-NOT-RUN`；`C-OCI-01 BLOCKED`。以 [结构化状态](state.json) 与 [交接入口](HANDOVER.md) 为准，不把历史原生冒烟当 OCI/Compose 或正式运行验收。
