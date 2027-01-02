# 可恢复环境 Runbook V1.0

恢复前先读 `python3 -B scripts/handoff/handoff.py environment` 返回的规则入口，按 [高效工程执行 V1.0](AI-ENGINEERING.md) 比较当前任务的宿主、工具、依赖和配置。复用未受影响的恢复证据，使用已有脚本预检或定向恢复；失败时保留摘要与日志路径。
历史版本以 ../architecture/dependencies.json、../stage02c/dependency-inventory.json、closeout.md 为依据（实际观察版本，不等于发布锁）。Node 24.24.0、npm 11.21.3、Java 21、Maven 3.10.3、Python 3.12.16、PostgreSQL 17.12/pgvector 0.8.0、Keycloak 26.8.4、RabbitMQ 4.4.2、SeaweedFS 4.59、Tesseract 5.5.0 为已观察/实测候选。
1. 使用 handoff.py environment 及现存 scripts/dev/preflight.py 作只读盘点。命令存在不证明完整 JDK/版本/可运行。
2. 对缺项在授权宿主核验官方来源、精确版本、摘要、许可和风险，优先复用已验证隔离制品；不使用浮动包、未知镜像、禁用证书、默认公网暴露。已有 npm lock；Java/Python 完整发布锁/SBOM 尚未完成。历史 Maven 3.9.16 风险不自动重用。
3. 在获批准后按 V8 offline-inputs.md、prepare-python.sh、with-stage02c-maven.sh 的适用范围复核执行；恢复原生工具及依赖后再实际构建，验证最小健康、合成身份/租户、数据库和消息等受影响链路。此处不提供盲目自动安装指令。
4. 记录环境差异、准确版本、命令、结果及清理；只在授权后启动回环/隔离服务。停止与清理限定本任务资源；不删除他人数据。原 skeleton checker 的 SAFE-04/05 是历史隔离门禁，不应直接作为正式 Git 工作区的通过标准。
5. C-OCI-01 按 [容器续验清单](../stage02c/host-acceptance.md) 续验。历史 rootless runc 实际报 `no cgroup mount found in mountinfo`；当前工作区只读复查已能看到 cgroup v1 挂载，但 `user.max_user_namespaces=0`，PATH 无 Docker/Podman 或常用 OCI runtime，标准本地容器套接字未见。没有重跑 OCI、没有更改宿主策略；完整 Compose 尚未验收，不影响已授权的原生开发。
## XAI-03 实测离线恢复（2026-12-30）
环境输入是经过历史摘要核验的制品根目录（含 downloads、postgresql-lab 等）及独立 Maven、npm 缓存。示例路径仅为参数，非宿主固定要求。缓存不得入Git或发送给未经授权服务。源清单见 recovery/artifact-manifest.json；官方来源证据见 V8 stage02c-verified.json/ dependency-inventory.json。新宿主如缺文件按授权从官方取精确版本并匹配摘要，不自动联网。
```bash
python3 scripts/recovery/recover.py verify --summary --source /authorized/verified-tools
python3 scripts/recovery/recover.py restore-tools --source /authorized/verified-tools --destination /isolated/new-build-tools
python3 scripts/recovery/recover.py restore-services --source /authorized/verified-tools --destination /isolated/new-service-files
bash scripts/recovery/build-offline.sh /isolated/new-build-tools /authorized/m2-repository /authorized/npm-cache /isolated/new-build-run
python3 scripts/recovery/smoke-local.py --build-tools /isolated/new-build-tools
```
- restore-tools: JDK/Maven原归档复核，安全检查、私有暂存二次哈希、限定普通目录/文件解包、全新目标。
- restore-services: PostgreSQL/pgvector、Keycloak、RabbitMQ/Erlang、SeaweedFS、OCR/OCI已验证制品隔离恢复，Debian只解包，不执行维护脚本；Python wheels仅暂存。Linux amd64/Debian候选专用，不等同Windows/macOS安装。完整服务配置、启动/停止及集成复验仍按受权环境计划。
- build-offline: 只复制隔离缓存、不复制秘密配置；Maven -o、npm ci --offline --ignore-scripts、Vue类型检查/构建、Python使用原宿主已验证包的隔离venv（非完全可搬移Python锁）。运行目录必须全新，现有依赖不覆盖。
- smoke-local: 仅启动V8 lab Java/Agent/静态Web的127.0.0.1临时端口，Worker不消费；有限时、停止自有进程。真实模型、DB/broker/storage完整新实例联调、生产及容器验收未执行，必须保留门禁。
本轮实际35/35制品匹配、JDK/Maven/服务文件隔离恢复、19个Java工程离线package、Vue离线ci/build、Python venv、5项冒烟通过。新宿主仍需制品及缓存输入，不将数百MB制品/缓存提交Git，也不宣称独立于宿主的全栈一键恢复完成。

## 当前 03-A：先离线构建，后原生联调

负责人已授权在当前隔离工作区使用内部制品，对公开仓库的本地副本做离线构建；制品、缓存及原始日志不得入库或外传。构建仅使用经核验的 Corretto JDK 21 / Maven 3.10.3、Maven 本地仓库（含单测依赖）和 npm 缓存（含 `_cacache`）。工具摘要与发布签名均与历史记录匹配，不代表新做了完整供应链审计。

有效输入位于 Git 工作树外：私有 `input-01/` 提供 `build-tools/` 和 `npm-cache/_cacache/`；旧 `input-01/m2-repository/` 不含当前同源登录所需的 OAuth 客户端，须使用含已核验增量的私有 `oidc-download-01/m2/`，见[制品接收](../stage03/03a-identity-artifact-intake.md)。Python 3.11.2 缺 `tarfile` 数据过滤 API；已在 [恢复工具](../../scripts/recovery/recover.py) 增加仅供构建工具使用的严格解包分支，只写私有暂存目录内的普通文件和目录。批量服务还原工具仍要求原安全过滤；后续单次原生实验只对签核 PostgreSQL 和 Keycloak 做了定向私有解包。

在同一获批宿主复跑时，须使用未创建的新运行目录；日志留在仓库外。先加 `--check-only` 做路径预检，确认后再离线运行：

```bash
PRIVATE=/work/oa-stage03a-offline
INPUT="$PRIVATE/input-01"
python3 -B scripts/dev/stage03a-offline-build.py --check-only \
  --build-tools "$INPUT/build-tools" \
  --m2-cache "$PRIVATE/oidc-download-01/m2" \
  --npm-cache "$INPUT/npm-cache" \
  --run-dir "$PRIVATE/build-run-new"
```

[本地实施记录](../stage03/03a-local-implementation.md)汇总历次构建；Java/Vue 复核在私有目录中使用现有缓存，执行批次另以进程级限制禁止创建 IPv4/IPv6 套接字。离线构建器使用固定的小线程池，并执行私有副本中的全部顶层 `*.test.mjs`，缺必测套件则失败；见[回归记录](../stage03/03a-business-offline-regression.md)。3 项 JDBC 真库测试在常规禁网构建默认跳过，在[单独回环批次](../stage03/03a-jdbc-verification-result.md)全部通过。目录与授权的正式运行角色、Keycloak 回调和浏览器、真实 Worker 与 Python 业务环境、OCI 未实测；现有[验收矩阵](../stage03/03a-qa-evidence.md) 不记录产品通过。

历史批次曾获准在当前工作区还原并启动原签核的 PostgreSQL、Keycloak、OA，仅限回环、合成数据和限时联调；当前持续开发不启动服务。原签核的 PostgreSQL 17.12 Debian 13 制品需 glibc ≥ 2.38 及相应 LDAP/ICU 运行库；当前 Debian 12 宿主的 glibc 2.36 无法加载该制品，服务未起。不替换系统库、不用 H2 验证 PostgreSQL 语义。

后续经授权，仅从官方源查询并下载 Debian 12 amd64 候选，不自动使用。PGDG 归档签名与索引校验通过；`postgresql-17`、`postgresql-client-17`、`libpq5` 固定为 `17.12-1.pgdg12+1`，`pgvector` 保留 `0.8.0-1.pgdg120+1`。另从 Debian 12 官方源取得 `libllvm19` `1:19.1.7-3~deb12u1`；五个 `.deb` 的大小及 SHA-256 均与已验签索引一致，其依赖声明匹配本机已有的 glibc 2.36、LDAP 2.5 和 ICU 72。完整系统安装计划会触及基础包，仅作诊断，未执行。负责人已签核这五包用于当前宿主的隔离原生测试，私有解包后动态链接、版本检查、V001–V003 和单物理连接 RLS 均通过；无 TCP 监听，测试实例已停止并清理。不是完整系统安装包；下载、索引和验收日志留在 Git 外私有目录。

[PM-01、OIDC 内省及数据库池入口](../stage03/03a-pm01-runtime.md) 已默认关闭接入，PM-01 S0 授权亦有实现。V004 及其合成夹具、授权验证脚本已随独立 SQL 批次通过；真实连接池复用、Keycloak PostgreSQL 后端、三方登录及租户联调尚未验证。原生联调不替代 Compose 或生产验收。

最新一次性 [PostgreSQL 实测](../stage03/03a-db-verification-result.md)：主库 V001–V016、目录库 V001–V005 及全部 17 份 SQL 验证器已运行并通过；上文未运行描述为本批前状态。无 TCP、实例已清理。随后获准的 [JDBC 回环实测](../stage03/03a-jdbc-verification-result.md) 3/3，通过双连接围栏与隔离池复用并已清理。真实应用池、Keycloak、OA、浏览器和 Worker 仍未联调。

