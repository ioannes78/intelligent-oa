# 03‑A｜PM‑04 单公司目录合成接线预检

**v14 预检：`PASS-LIMITED`，18/18 组，清理通过。** 这是对固定构建的合成回环实测，不是完整产品 QA。生产入口、开关与数据库迁移未修改；未用真实业务数据，未提交、推送或部署。

- **固定输入。** [v14 合并候选](03a-replay-admission-regression.md#累计离线回归与验收)，OA JAR SHA‑256 `d386407d68f2875932481d4648baae6153cda14f70beb85d4d38f29a9d667741`；核对 117 个服务生产源文件及 POM。复用已核 PostgreSQL 17.12、Keycloak 26.8.4、本地正向校验的回环 TLS，不启动完整 OA。独立 Servlet 载入该构建的控制器、认证及事务代码。
- **夹具落库。** 将[合成用例](../../qa/fixtures/stage03a_pm04_synthetic_approval.json)的公司、两个本公司部门、一个姐妹公司部门、异租户同 ID 部门映射进一次性库。按页长 1 和 2 核对三条许可组织记录及最终无游标；同租户另一公司或异租户不返回数据。独立目录登录角色的六项 ACL 负例全部通过：不能直读公司、人员、授权、游标表，不能改公司、不能切换执行角色。
- **失效与隔离。** 续页重新授权；许可到期、撤权、显式拒绝均拒绝，切回原公司也不能重用过时游标。真实 Keycloak 注销后旧令牌在 JDBC 前被拒；同一物理连接无残余租户标签。失效由一次性数据库实时时钟与夹具许可修订触发，未实测 JSON 的示意绝对时点、双 epoch 更新链或完整业务治理来源。合成 SQL 中的固定受控查询不是生产授权端口。
- **恢复点。** Git 外 `oa-stage03a-offline/run-pm04-synthetic-v14.UFgC39Bt.py` 记录模型到探针的适配，SHA‑256 `3d909c0cc38e21991bd6a0d4b3f8e8816b716f78830e5cbfef8c98c1f763896b`；`oa-stage03a-offline/pm04-native-fixed-result-uipgyuc9/result.json` 记录 18 组断言、输入摘要及清理。复跑用固定构建及已核组件，临时实例和凭据不保留。

## v14 实际 Spring Boot 装配复验

**18/18 `PASS-LIMITED`，清理通过。** 使用相同 JAR，但把独立 Servlet 换成该 JAR 的 `LabApplication` 及 Spring Boot 内置 HTTPS，核实际 `/api/lab/health` 与 `/api/v1/orgs` 同时可用。[测试专用上下文](../../evidence/stage03a-cloud/reproduction/PM-04-live-pool/DirectoryBootContext.java)只编译到临时探针，不随 JAR 发布；用隔离的认证、最小角色和固定投影适配，重验同公司续页、跨公司/租户拒绝、旧游标失效与 ACL。QA‑ORG‑01/06/08、QA‑IAM‑05/06 追加目录切片证据，任何整项均未关闭。

Git 外结果在 `oa-stage03a-offline/pm04-native-fixed-result-zcha775s/result.json`；复跑器 `oa-stage03a-offline/run-pm04-boot-v14.gHUgk1CK.py` SHA‑256 `109d075ced0fbcc6655347c49113ec582b1831a036a7c0cb10d581be959abd9f`。运行未启用 PM‑01 自带选岗/浏览器链，也未接生产治理、写入、搜索或导出。测试端口不等同正式发布装配。正式 QA **0/22**；后续按原用例复核独立合成授权来源的完整证据，包括正式选岗流程与双 epoch 变更，再把单公司 `org.read` 结果送验，不用真实业务数据或等待 Chrome。生产授权、容器验收和发布另行处理；`C-OCI-01 BLOCKED` 不变。
