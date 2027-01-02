# 03‑A 并行验证：审计排队事务与已有决定可见性

本批沿用 `stage03/03-a-local` 未提交候选，HEAD `dbc636ab0974491964b2408af91d150acc8faab6` 与公开远端一致。首次只读远端核对超时（退出 124），限时重试成功，无漂移。只用合成数据；不等 Chrome，不启动 Worker、不注册导出、决定或下载的新入口，不提交、推送或部署。

## PM‑55：排队记录与关键审计

**`PASS-LIMITED`：PostgreSQL 17.12 通过 1/1 个集成用例（提交、回滚、重复请求三个场景）；V001–V014 原样迁移 14/14。** [显式启用的测试](../../apps/oa-server/oa-bootstrap/src/test/java/internal/intelligentoa/audit/AuditExportQueuePostgresIT.java#L53-L132)调用实际 `AuditAccess.requestExport`、队列 JDBC 和 V014 审计追加。只用一次性库的非超管、无 `BYPASSRLS` 迁移所有者，JDBC 仅 IPv4 回环 `verify-full`；任职、读权／导出权、批准、批准者资格及可见性为合成来源，不作为正式权限。

- **同事务提交：** 队列／收据与关键审计行的写入事务 ID 相同；第二连接提交前看不到两行，提交后两行均可读。关键审计只带批准的作业和公司资源引用。
- **真库回滚：** 第二连接持组织围栏锁，插入排队行后 V014 遇到真实 `55P03`；应用返回 `AUDIT_UNAVAILABLE`。独立连接按失败的幂等键、作业和 trace 查验，两表均无残留，成功记录不变。
- **重复请求不重写：** 重新校验两项权限、批准与独立可见性后，同键返回原作业；队列和审计仍各一行，内容和行版本不变，无新审计事件。此例不覆盖同键并发、实际治理或正式连接角色。
- Git 外复跑：`timeout --signal=TERM 240s python3 -B /work/oa-stage03a-offline/run-pm55-native-queue.py --approved-disposable-pg17 --run-id <新编号>`。`tx-02` 退出 `0`；脱敏报告 `pm55-native-queue-tx-02/result.json` SHA‑256 `7d460824bdb0c3d6271c9e3fa9bcd6acbefe81879e040cbe4cd152e20051d39a`。`tx-01` 为测试中 UUID 校验调用冲突，编译失败保留；两轮均确认清理。未启动 HTTP、Worker、生成或领取，也未验证独立历史锚。

## PM‑07：已有决定的独立可见性

与[前批的新决定回归](03a-decision-audit-boundary-verification.md#L5-L9)不同，[本批回归](../../apps/oa-server/oa-bootstrap/src/test/java/internal/intelligentoa/bootstrap/pm01/Pm07GrantDecisionRegistrationTest.java#L148-L179)关注已有决定：当前批准或拒绝的动作授权不等于历史结果可见，也不授予重放。批准和拒绝分别覆盖精确、缺失、历史行错配以及恰好到期四种可见性证据，并对照原序号 `0` 与当前序号 `1`。历史事实及其可见性均来自 JDBC 代理与合成治理，不装配实际治理。首轮私有构建镜像复制了另一线尚未完成的测试，编译失败且未执行 PM‑07 用例；原日志保留在 Git 外 `pm07-history-mvc.tvz2P5bh/maven.log`，后续镜像按 v5 基线与本线两个源文件独立组装。

- 新增定向离线回归 **8/8**（0 失败、0 跳过），共 16 次 MockMvc 请求。4 次具备精确当前可见性，仅返回 `409 VERSION_CONFLICT`；其余 12 次统一 `403 ACCESS_DENIED`。所有响应不带原请求／决定标识、理由、历史数据、ETag 或 Location。事务只读到可见性并回滚，不解析理由、不写决定、收据或关键审计，也不重放。
- 定向证据：Git 外 `pm07-history-mvc.g2g7SfjU/maven.log` SHA‑256 `aff7114ca0de9ae08208bf1f19fc5774d025e735066a59fdf0f9b72567bac26a`。同一夹具整类再验 **19/19**（原有 11、新增 8），`pm07-history-compat.3QZt41gI/maven.log` SHA‑256 `08234774be21080631ae92290bdd2cd01133862a025e0a8db69dd9eaa94ddd6b`。两轮 IPv4／IPv6 套接字均被禁用；未验证真实数据库、治理可见性存储或持久审计。

## 状态与后续

- 冻结 35 份资料及 144 项需求／工程／DEL‑14 映射核验通过；恢复／静态回归 142/142，交接回归 7/7。仅定向 Java 验证，不重复前批完整构建或已经通过的组织目录／审计查询联调。
- 生产入口、运行角色、22 项原 QA 与 `C-OCI-01` 不变；正式验收 **0/22**。各线正式接入按[剩余输入](03a-remaining-inputs.md)独立判断。优先接实际输入齐备的一线；若只齐备单公司组织只读或审计排队，就只验证该切片。实际组织、治理、历史和交付控制不能用测试数据补齐。
