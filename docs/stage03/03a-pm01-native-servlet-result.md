# 03‑A PM‑01：真实 OIDC 回调和 Servlet 会话（本机 HTTPS）

**结果：7/7 组通过（PASS-LIMITED）。** 本次由受控 HTTP 客户端发起 OA 登录并实际把 Keycloak 回调交给 OA，区别于[只捕获回调地址的独立 IdP 探针](03a-pm01-https-idp-result.md)与[直接提交 Bearer 的三方联调](03a-pm01-native-api-result.md)。无浏览器运行或 Vue 页面执行。

## 实测范围

| 检查 | 实际观察 |
|---|---|
| PostgreSQL | 一次性 PostgreSQL 17.12 应用 V001–V004 与合成夹具。迁移经私有 Unix socket 使用独立角色；OA 使用非所有者 `oa_runtime`、TLS/SCRAM，未放开 `verify-full`。 |
| Keycloak | Keycloak 26.8.4、独立内存 realm；通过受信 HTTPS 核对实际 endpoint 与唯一 RS256 签发证书；OA 固定公钥验签和实时内省仍启用。 |
| OA 入口 | 三组件只走回环、本批专用证书；未信任的 OA 证书被客户端拒绝。PM‑04 组织读、PM‑07 决策、PM‑55 查询继续返回 404；只有 PM‑01 所需入口在临时进程启用。 |
| 真实 SDK/Servlet 回调 | 从 OA 发起，验证准确 client、回调地址、`state`、nonce 和 S256 参数；不由探针兑换授权码。Keycloak 真回调进入 Spring OIDC SDK 并成功 `303 /`；无 Cookie、错误 `state`、回调重放均返回空 400，不新建会话。成功响应不带 OAuth 凭据，登录前会话 Cookie 被更换，旧值无法取会话。 |
| Cookie 与服务端会话 | 实际 Tomcat `Set-Cookie` 使用 `__Host-OA_PM01`、`Secure`、`HttpOnly`、`SameSite=Lax`、`Path=/`、无 `Domain`；登录前不能取元数据。登录后元数据只给到期时间、会话代际标记和 CSRF，验证了 180 秒上限；单独标记不认证，带 Cookie 的请求不能当 Bearer，桥拒绝混用凭据。抽检 OA 消息体不含 OAuth bearer 或 JWT，不将正常回调码描述成页面令牌。 |
| 选岗及 CSRF | 缺 CSRF、错误的同形 CSRF 和错误 `Origin` 均返回 403，数据库无命令收据；正确请求选岗后独立 GET 读回。独立 SQL 核对唯一命令收据与成功 HTTP trace 对应审计。 |
| 本地退出 | 错误 Origin 返回 403 且原会话仍有效；正确 Origin、会话标记和 CSRF 返回空 204。用旧 Cookie 加原标记重试，元数据和本人读取均返回 401。只验证本地 Servlet 销毁，不等同于触发 Keycloak 退出；旧访问令牌经 IdP 注销失效的证据见独立 Bearer 联调。 |

## 留证、清理与下一步

- 对照本地 `2157a0362bf94e34831ccf76ea671413ac658983` 的应用源码和 POM，复用同一已核对 OA JAR；独立复算 JAR 和 7 个 SQL/夹具/客户端候选摘要。私有报告 SHA‑256：`6884f5ddf9b136e9d85f3e6ff383c3063605fd5051a41fcd680c7334de93643c`，不把原始日志、口令、密钥、令牌、会话值或授权码写入仓库。三个进程已停止，观察到的回环端口已关闭，临时库、realm 和 TLS 材料已清理。
- 此次仅实测原生 HTTP 行为及 `Set-Cookie` 属性；HTTP 客户端不是 Chrome，不证明真实跨站导航、SameSite 执行、页面状态、浏览器沙箱、MFA、密码重置或端到端退出。容器与生产验收继续受 `C-OCI-01` 阻断，原 22 项产品 QA 保持 `NOT-RUN`。
