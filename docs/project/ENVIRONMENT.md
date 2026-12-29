# 可恢复环境 Runbook V1.0
历史版本以 ../architecture/dependencies.json、../stage02c/dependency-inventory.json、closeout.md 为依据（实际观察版本，不等于发布锁）。Node 24.24.0、npm 11.21.3、Java 21、Maven 3.10.3、Python 3.12.16、PostgreSQL 17.12/pgvector 0.8.0、Keycloak 26.8.4、RabbitMQ 4.4.2、SeaweedFS 4.59、Tesseract 5.5.0 为已观察/实测候选。
1. 使用 handoff.py environment 及现存 scripts/dev/preflight.py 作只读盘点。命令存在不证明完整 JDK/版本/可运行。
2. 对缺项在授权宿主核验官方来源、精确版本、摘要、许可和风险，优先复用已验证隔离制品；不使用浮动包、未知镜像、禁用证书、默认公网暴露。已有 npm lock；Java/Python 完整发布锁/SBOM 尚未完成。历史 Maven 3.9.16 风险不自动重用。
3. 在获批准后按 V8 offline-inputs.md、prepare-python.sh、with-stage02c-maven.sh 的适用范围复核执行；恢复原生工具及依赖后再实际构建，验证最小健康、合成身份/租户、数据库和消息等受影响链路。此处不提供盲目自动安装指令。
4. 记录环境差异、准确版本、命令、结果及清理；只在授权后启动回环/隔离服务。停止与清理限定本任务资源；不删除他人数据。原 skeleton checker 的 SAFE-04/05 是历史隔离门禁，不应直接作为正式 Git 工作区的通过标准。
5. C-OCI-01 按 ../stage02c/host-acceptance.md 续验。不得绕过安全策略。完整容器和生产验收仍未通过。
当前工具自动化为本地盘点/状态验证/快照生成；一键安装、一键全栈启动停止和真实 smoke 仍待 G2，不能虚称已经实现。
