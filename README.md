# 智能 OA — 03‑A 开发分支

仅开发与验收准备，非生产版本。本分支 `stage03/03-a-local` 只覆盖首批 22 项 P0；不从 `main` 或固定 V8 基线接续本批开发。

- 接手先读[交接记录](docs/project/HANDOVER.md)、[当前状态](docs/project/PROJECT_STATUS.md)和[环境说明](docs/project/ENVIRONMENT.md)。
- [PM‑01 三方回环联调](docs/stage03/03a-pm01-native-api-result.md) 8/8 组有限通过：Keycloak、PostgreSQL 与 OA 验证了 Bearer 鉴权、选岗、审计落库及 IdP 注销后旧令牌被拒。独立 SQL 44/44、JDBC 3/3 不计入产品通过项。
- PM‑01 同源会话、PM‑04 组织读取、PM‑07 授权决定和 PM‑55 审计查询仍默认关闭。[PM‑04 合成回归](docs/stage03/03a-local-implementation.md)覆盖同公司续页、跨租户和撤权游标拒绝，不替代正式角色签核。
- [产品 QA](docs/stage03/03a-qa-evidence.md) 仍为 **0/22**。按[两批验收](docs/stage03/03a-final-acceptance.md)继续推进：[真实 SDK/Servlet 回调与本地退出](docs/stage03/03a-pm01-native-servlet-result.md)已通过受控 HTTP 客户端验证；[身份生命周期实测](docs/stage03/03a-pm01-native-lifecycle-result.md)补充合成 MFA、管理员辅助恢复及仅撤销旧会话的定向实测；[用户在 IdP 确认退出](docs/stage03/03a-pm01-native-user-logout-result.md)后，原 OA 会话被拒；[Keycloak 的固定退出返回](docs/stage03/03a-pm01-native-logout-return-result.md)已验证精确回跳与原状态；[OA 发起退出候选](docs/stage03/03a-pm01-oa-logout-offline-result.md)离线 6/6 组通过，默认关闭。[OA→Keycloak→OA 三方退出联动](docs/stage03/03a-pm01-native-oa-logout-result.md)已有限验证 8/8；真实浏览器与自助恢复仍待验。`C-OCI-01` 仍阻断容器验收和生产发布。

## Stage 02-C 历史技术验证

以下是固定 V8 前后的历史骨架及 PoC 指引，不代表当前分支状态。不要用历史冒烟替代 03‑A 验收。

## 离线检查
`bash scripts/dev/prepare-python.sh` 重新创建当前宿主的两个离线验证虚拟环境（Agent复用预置包；Worker不继承系统包，非正式依赖锁）。`bash scripts/test/check-local.sh` 运行结构、契约及 FastAPI/Worker 冒烟。`python3 scripts/dev/preflight.py` 输出完整栈阻断状态；非零表示未就绪。

## 完整栈（等待官方制品和依赖）
候选依赖见 docs/architecture/dependencies.json。Vue、Spring Boot、Flowable已完成实际开发构建/技术验证（Flowable仅H2测试）；PostgreSQL、Keycloak、RabbitMQ、SeaweedFS 已分别完成真实组件 PoC，容器运行时及整栈一体化尚未验收。配置不等于完整验收。`infra/compose/compose.dev.yaml` 为内网、无公开端口的基础设施模板，镜像摘要及独立密码必须由本地环境提供；未启动。禁止使用默认密码、真实业务数据、外部模型或公网端口。工程组件不自动执行正式动作。npm锁文件已生成；Java/全栈版本仍为技术验证候选，未完成正式锁定，不得发布。

## 2026-12-30 构建复现
`bash scripts/dev/with-stage02c-maven.sh -f apps/oa-server/pom.xml verify` 使用已隔离安装的工具及工作区提供的代理/CA；`bash scripts/dev/with-stage02c-maven.sh -f qa/integration/flowable-probe/pom.xml test` 运行独立H2/Flowable兼容测试。前端在 `apps/web` 下执行 `npm ci --ignore-scripts`、`npm run build`。`python3 qa/integration/run_lab_stack.py` 在三个回环端口进行实际HTTP联通检查后自动关闭服务。确保工具、缓存和两个虚拟环境已经准备，禁止生产数据。

## V6 文件存储 PoC
运行 `python qa/integration/seaweedfs-probe/run.py`（前提：隔离工具及依赖已准备），19 项真实测试通过。证据索引见 `docs/architecture/stage02c-verified.json`，测试边界见该 PoC 的 README。仍非正式业务应用，未提交 GitHub。

## V7 综合技术验证及交接
AG01—26 实际验证全部通过：真实 S3→RabbitMQ→PDF OCR→PostgreSQL+pgvector→FastAPI→Spring Security，Vue/OA/FastAPI 并行健康测试。AI 模型为确定性模拟器；不是正式业务产品。OCI 标准 rootless 实际运行因无 cgroup 挂载而阻断，Compose 仅静态输入校验。详情见 docs/stage02c/closeout.md；阶段严格准入尚未全通过。
