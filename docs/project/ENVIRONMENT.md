# 可恢复环境 Runbook V1.0
历史版本以 ../architecture/dependencies.json、../stage02c/dependency-inventory.json、closeout.md 为依据（实际观察版本，不等于发布锁）。Node 24.24.0、npm 11.21.3、Java 21、Maven 3.10.3、Python 3.12.16、PostgreSQL 17.12/pgvector 0.8.0、Keycloak 26.8.4、RabbitMQ 4.4.2、SeaweedFS 4.59、Tesseract 5.5.0 为已观察/实测候选。
1. 使用 handoff.py environment 及现存 scripts/dev/preflight.py 作只读盘点。命令存在不证明完整 JDK/版本/可运行。
2. 对缺项在授权宿主核验官方来源、精确版本、摘要、许可和风险，优先复用已验证隔离制品；不使用浮动包、未知镜像、禁用证书、默认公网暴露。已有 npm lock；Java/Python 完整发布锁/SBOM 尚未完成。历史 Maven 3.9.16 风险不自动重用。
3. 在获批准后按 V8 offline-inputs.md、prepare-python.sh、with-stage02c-maven.sh 的适用范围复核执行；恢复原生工具及依赖后再实际构建，验证最小健康、合成身份/租户、数据库和消息等受影响链路。此处不提供盲目自动安装指令。
4. 记录环境差异、准确版本、命令、结果及清理；只在授权后启动回环/隔离服务。停止与清理限定本任务资源；不删除他人数据。原 skeleton checker 的 SAFE-04/05 是历史隔离门禁，不应直接作为正式 Git 工作区的通过标准。
5. C-OCI-01 按 ../stage02c/host-acceptance.md 续验。不得绕过安全策略。完整容器和生产验收仍未通过。
## XAI-03 实测离线恢复（2026-12-30）
环境输入是经过历史摘要核验的制品根目录（含 downloads、postgresql-lab 等）及独立 Maven、npm 缓存。示例路径仅为参数，非宿主固定要求。缓存不得入Git或发送给未经授权服务。源清单见 recovery/artifact-manifest.json；官方来源证据见 V8 stage02c-verified.json/ dependency-inventory.json。新宿主如缺文件按授权从官方取精确版本并匹配摘要，不自动联网。
```bash
python3 scripts/recovery/recover.py verify --source /authorized/verified-tools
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

