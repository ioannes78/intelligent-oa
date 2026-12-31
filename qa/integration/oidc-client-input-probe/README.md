# PM‑01 OIDC 客户端制品探针

这是独立的 Maven 编译探针，不是 OA 模块、浏览器客户端实现、Keycloak 配置或产品验收。POM 与 OA 使用同一 Spring Boot 4.0.10 父版本；只核对受支持的 Web OIDC 客户端依赖能完整解析，以及授权码回调和退出所需公开类能编译引用。不启动服务、浏览器或 Spring 上下文，也不发网络请求。此处不设置应用依赖；后续已在应用中直接使用 Spring Security OAuth2 Client 库，不引入 Boot Security starter，实际 SDK 边界和回归见[同源登录桥](../../../docs/stage03/03a-oidc-browser-bridge.md)。

## 制品到齐后的执行顺序

1. 由有权的提供方交付 Maven repository 目录：复用现有已审制品；补齐 `org.springframework.boot:spring-boot-starter-security-oauth2-client:4.0.10` 及其 POM、JAR 和完整传递依赖。附精确版本、来源和逐制品摘要；审核合并到私有副本，不覆盖原签核缓冲。另由操作方指定可用浏览器，浏览器和自动化不属于此编译探针。
2. 用临时目录中的探针副本及私有 Maven 仓库执行 `mvn -o -B -ntp -s "$PRIVATE_SETTINGS" -Dmaven.repo.local="$PRIVATE_M2" test-compile`。`PRIVATE_SETTINGS` 为经核准、不含秘密和在线插件的设置；不要复用个人默认设置。只在已有签核 JDK/Maven 上运行。
3. 先确认 `BUILD SUCCESS` 且 `target/test-classes/internal/intelligentoa/probe/OidcClientInputs.class` 存在，再进入适配开发；它不证明真实 IdP、MFA、重置、退出或角色可用。失败时保留原日志，不切换在线解析或加其他依赖来源；补入缺件后才复验。

## 当前实测

原签核缓存的私有副本离线解析返回 **1**，未进入编译。受本次授权，已从官方 Maven Central 补齐 7 个坐标（14 个 POM/JAR）到独立缓存，再用禁止 IPv4/IPv6 socket 的 Maven 运行 `test-compile`，结果 **0 / PASS-COMPILE-ONLY**。原失败、下载核验、成功日志与源摘要均保留；见[身份制品接收](../../../docs/stage03/03a-identity-artifact-intake.md)。这次最初的制品探针未安装、启动或修改当时的应用依赖。
