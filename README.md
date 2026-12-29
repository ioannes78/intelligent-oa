# 智能 OA — Stage 02-C 隔离工程骨架

内部自用优先，非正式产品。依据 OA-DESIGN-BL-V1.0、OA-DD-BL-V1.0 和 EB-02。18 个 OA 模块保留职责与构建声明，17 个为空模块，不包含正式业务实现。未克隆、未连接 GitHub，无生产数据、真实模型、真实外部接口、有效凭证。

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
