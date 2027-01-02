# 03‑A｜PM‑04 单公司只读正式 QA 切片

**切片正式执行，复测 20/20；原 QA 整项验收仍为 0/22。** 本轮只在一次性隔离环境验证 `org.read`，新增实测不等同完整产品通过。

| 原 QA | 实测证据 | 仍未覆盖 |
|---|---|---|
| QA‑ORG‑01/06 | 当前公司三条许可记录，页长 1、2 均可续页；姐妹公司和异租户有效会话不可读取本公司数据，异租户夹具复用部门 ID；连接复用无残留。 | 其他范围、直访、搜索、统计及导出。 |
| QA‑ORG‑04、QA‑IAM‑03 | 从没有当前任职开始；真实 `POST /api/v1/me/context` 选岗，独立 `GET /api/v1/me` 读回。经实际 API 切到姐妹公司时目录拒绝，切回后旧游标仍失效。 | 任职结束与交接、账号状态和其他生命周期。 |
| QA‑ORG‑08、QA‑IAM‑05/06 | 显式拒绝优先，授权到期／撤权拒绝续页；同时推进账户和租户授权版本后，原游标 `403`，实际重新选岗后旧游标仍 `400`，新首页可读。只读角色六类 ACL 负例通过。 | 双版本由隔离夹具持围栏推进，不代表产品治理写入口；其他适用动作、字段与入口另验。 |

固定输入为 v14 JAR `d386407d68f2875932481d4648baae6153cda14f70beb85d4d38f29a9d667741`、真实 OA `LabApplication`、Keycloak 26.8.4、PostgreSQL 17.12、受信回环 TLS、[合成用例](../../qa/fixtures/stage03a_pm04_synthetic_approval.json)。选岗走产品配置和独立身份池；目录仍用测试专用最小角色与固定投影。未用私有业务数据，未启用真实浏览器或生产入口。

- 首轮失败保留在 Git 外 `oa-stage03a-offline/pm04-native-fixed-result-zpvxazg7`：探针拼出的任职 UUID 多一位，实际 API 返回 `400`。只修正[测试探针](../../evidence/stage03a-cloud/reproduction/PM-04-live-pool/DirectoryQaSelection.java)，未改生产源码或放宽校验。更早两次适配脚本生成失败，未启动服务或执行用例。
- 复测记录 `oa-stage03a-offline/pm04-native-fixed-result-n1aifz9c/result.json`；复跑器 `oa-stage03a-offline/run-pm04-qa-v14.R2JoW0sm.py`，SHA‑256 `d7e1c3bd821fe2e071effa85445ed8aa1a0cf83c2d89dd09e8a985630fa62377`。两次运行的临时实例均清理；诊断与结果分开保存。结果中的 `org_read_slice` 记录切片执行，`formal_acceptance` 指整项终验，不可互换。

下一步可沿用已有合成数据模式独立接 PM‑07 决定或 PM‑55 审计查询，不重跑本切片。`C-OCI-01 BLOCKED`，未推送或部署。
