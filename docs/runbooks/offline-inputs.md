# 历史离线获取方案（2026-12-30更新）
网络已恢复，JDK、Maven、npm锁文件及当前开发构建依赖已经直接通过官方来源取得。无需继续人工上传本节所列已完成的工具。尚缺PostgreSQL、pgvector、Keycloak、RabbitMQ、SeaweedFS及OCI运行能力，下一步先验证原生用户级部署或受支持的容器运行条件。不修改系统配置、不绕过网络或证书检查。

# Remaining inputs for actual full-stack execution
1. Complete official Linux x64 JDK 21 archive + vendor checksum/signature evidence; current JRE compiler is not a full JDK.
2. Maven 3.10.3 official archive, checksum and signature evidence; previously received 3.9.16 remains isolated because of registered security risk. https://maven.apache.org/download.cgi
3. Verified offline Maven repository bundle, including transitive dependencies and build plugins for the reactor; resolve using official Maven Central on a machine with authorized connectivity.
4. Verified npm cache + genuine package-lock generated from apps/web/package.json against official npm registry. Do not fabricate a lock or bypass peer conflicts. Install with npm ci --offline after review.
5. Offline OCI engine/Compose capability and verified image archives/digests for PostgreSQL, pgvector, Keycloak, RabbitMQ, then SeaweedFS; no default exposed ports or credentials.
6. Use isolated files and verify source/digest prior to actual installation. Network limitations are retained; no workaround through tunnels, unknown mirrors or private tokens.
