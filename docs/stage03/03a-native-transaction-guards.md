# 03‑A：尝试消费、决定日志与组织目录边界

仅在既有一次性环境使用合成数据。当前分支 `stage03/03-a-local` 的本地与远端 HEAD 核对一致，冻结主线未变。无正式入口、Worker、文件生成或领取，也不以本地技术测试更改正式 QA。

## PM‑55：尝试消费

**`PASS-LIMITED`：PostgreSQL 17.12 原样迁移 16/16，定向 JDBC 1/1（零失败、零跳过）。** 承接[排队提交与关键审计](03a-queue-and-history-verification.md#L5-L12)，[本批 IT](../../apps/oa-server/oa-bootstrap/src/test/java/internal/intelligentoa/audit/AuditExportAttemptPostgresIT.java#L42-L138)用实际 JDBC 验证缺少 V014 审计的队列、错误身份认证修订、已到期尝试均不能消费。双连接确认未提交消费不可见，回滚后恢复 `AVAILABLE`；实际执行候选提交消费一次，重用返回 `ACCESS_DENIED`，队列和审计内容及行版本不变。尝试消费不等于生成或发放文件，租约、授权及身份使用合成输入。

Git 外 `pm55-native-attempt-jdbc-02/result.json` SHA‑256 `276a2044265bed5848f951d06581bf25add99bb172a33ca7f89cf8159728fc56`；JDBC 回环 `verify-full`，迁移走私用 socket，清理通过。`jdbc-01` 因 Python 解包接口不兼容在数据库启动前失败，保留原结果。

## PM‑07：决定日志

**`PASS-LIMITED`：PostgreSQL 17.12 日志 3/3（零失败、零跳过），原样迁移 9/9。** [本批 IT](../../apps/oa-server/oa-bootstrap/src/test/java/internal/intelligentoa/authorization/Pm07GrantDecisionPostgresIT.java#L55-L97)使用实际决定事务与 V008/V009 JDBC；批准和拒绝各写一条序号 1 决定，独立连接提交前为 0，提交后为 1。失败场景中写连接已读到决定，合成关键审计端口返回 0 后应用报 `AUDIT_UNAVAILABLE`，回滚后独立连接仍见 0，组织围栏恢复；无版本化授权写入或授权 epoch 变化。

Git 外 `pm07-native-decision-tx-02/result.json` SHA‑256 `bc99a54aaa5baa1560aafda830069ad1858f8acec8d1cf059e8779d5d2ec91a5`；JDBC 回环 `verify-full`，临时库清理通过。`tx-01` 在数据库启动前因 Python 解包参数不兼容失败。承接[历史可见性](03a-queue-and-history-verification.md#L14-L19)，本批只证明候选日志持久化和回滚；理由、收据、审计、会话和治理为测试夹具，未写真实收据或审计，不发放或撤销权限。

## PM‑04：组织目录响应拒绝有歧义的 JSON

目录客户端对响应逐层检查解码后的重复 JSON 成员：根、分页元数据和每行独立判定，拒绝后不展示组织或保留游标，已确认任职不被错误登出。包含花括号、方括号、引号的合法名称仍可显示，元数据原有整数与深度限制不变。无需改后端接口、切岗或目录默认开关。

[定向用例](../../apps/web/tests/pm01-page.test.mjs#L196-L218)对照正常组织名称、重复 `data`、重复 `cursor` 和转义后同名的 `name`。前端 **64/64**（无失败或跳过），Vue 类型检查和默认构建通过；使用既有依赖副本，未下载或运行浏览器。首次定向运行 23 通过／1 失败，断言错误地期望目录不可用状态带提示文案（文案由 Vue 映射）；修正断言后通过。Git 外 `pm04-json-boundary.hDZ5HLvd`：`node.log` 摘要 `1596bd745dc33c64f9a6957ebcfd1a78ec19bf0a962d7edd95383218a837f4a1`，`build.log` 摘要 `d0f29bcea0317ea591e5c83863e79d6cec5da98888cf15b3a148be1d3ab09f26`。

## PM‑04 增量

目录端在有效内省响应到达旧 bearer `exp` 的边界时拒绝续页，且不调用业务目录端口；新签名 bearer 才能继续。这一切片见[同键竞争与目录到期记录](03a-queue-contention-and-directory-expiry.md)。

## 正式边界

正式验收 **0/22**、`C-OCI-01 BLOCKED` 不变。生产权威来源、角色和实际运行控制分别按[剩余输入](03a-remaining-inputs.md)核对；不把测试用数据库角色用作运行角色。
