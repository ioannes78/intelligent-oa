# PM‑01 登录接线候选：同源、服务端持有令牌

**同源桥默认关闭；[真实 SDK/Servlet 回调与本地退出](03a-pm01-native-servlet-result.md)在回环 HTTPS 上 7/7 组通过。** 受控 HTTP 客户端验证了真实 `Set-Cookie` 和会话失效，不代表浏览器 Cookie 策略、Vue 页面或跨系统退出。前一[三方 Bearer API 批次](03a-pm01-native-api-result.md)独立于本桥。[终验清单](03a-final-acceptance.md)仍控制真实环境、MFA/重置与撤销验收。现有 [PM‑01 API](../../contracts/openapi/stage03a-identity.json) 的签名、同令牌实时内省和 OA 选岗授权不变；`/api/v1/me` 与 `/api/v1/me/context` 不因浏览器已有 cookie 而直接信任来访者。

## 接线选择

当前由 Spring Security OAuth2 Client 承载授权码/S256 和登录回调。SDK 使用 ID Token 校验身份与回调，但不在 Servlet 会话中持久保存；OA 会话只持有原 access token 及其身份和期限绑定。浏览器不读、存储或回传 access/ID/refresh token；跨系统退出接线仍待评审。不把现有页面的合成 `BrowserSession` 传输样例直接改成返回 bearer 的接口。浏览器只接收所需的最小业务投影和明确安全错误；本候选不定义冻结契约之外的业务授权动作。

- **入口隔离。** 单一已登记 HTTPS origin（隔离实验的回环例外另批），回调和退出精确匹配配置；不接收客户端决定的 issuer、租户、目标、回跳地址或代理转发头。Spring Security 登录 filter 仅覆盖限定的技术入口。正常登录、失败、退出跳转无 session token 或令牌出现在页面 URL、日志、响应正文和浏览器存储。
- **授权码安全。** 客户端向固定已签核的 issuer/端点发请求，启用真正 S256；单次使用原始授权请求，核 state、nonce、浏览器会话、时间、期望 issuer 和 ID token audience/签名。由 SDK 执行协议，不手写交换；不得退回弱模式。人类客户端目前是候选公有客户端，明确以 `none` 客户端认证与强制 S256 配对，绝不用内省 secret 代替登录客户端凭据；如改为机密客户端，必须重新签核实际 client 和 PKCE 约束。先确认实际 Keycloak client 对本客户端启用正确认证方式、固定会话行为和 access token audience。ID token 不作 API bearer。
- **浏览器和 API 分层。** 浏览器会话 cookie 采用 host-only、`HttpOnly`、`Secure`（HTTPS）、适合回调且经实测的 `SameSite` 以及最小生命周期。登录后轮换本地会话标识；上下文切换和注销为带 CSRF 保护的写操作，不用 GET 写；不关闭框架全局 CSRF。适配器服务端把同一个真实 access token 交给已有 PM‑01 鉴权，不能通过用户名、注册 ID 或浏览器标记从其他会话查找授权客户端，不能用 cookie、IdP principal 的组/角色、请求字段或旧缓存绕过验签、内省与任职/epoch 查询。浏览器业务接口保持 `no-store`。如采用会话桥，把服务层复用点放在原 bearer 认证与业务投影之间，不用 localStorage 或将令牌注入页面；同一业务判断不得因两种传输分裂。对换岗继续采用写入确认后独立读核对。测试另一个标签页退出、切换登录者后旧页不得把新会话响应拼成旧页的选岗过程；接线时将请求与已确认的服务端会话标记关联，不用客户端标记作为认证。
- **撤销与失败。** 默认不刷新令牌，不发资格证明、不自动重试写。令牌、服务器会话或 OA 选岗失效即清理浏览器视图和本地授权会话；检查 IdP logout、工作区注销及有效 access token 内省分别如何影响既有会话，不能用退出成功页代替旧 token 拒绝。重置/MFA 由签核的 IdP 策略和合成渠道实施；不在 OA 接收密码/验证码。关闭时无 IdP 自动发现、外呼、回调注册或新路由。引入 starter 可能激活 Spring Boot 的默认安全过滤链；先做默认关闭回归，确认不会启用默认表单登录、随机生成密码或重写既有 API/健康端点行为，再接显式技术端点。

[SDK 注册候选](../../apps/oa-server/oa-bootstrap/src/main/java/internal/intelligentoa/bootstrap/pm01/Pm01OidcClientCandidate.java) 已在隔离探针实现固定 HTTPS 精确 URL 和公有授权码入口；[注册自检](../../apps/oa-server/oa-bootstrap/src/test/java/internal/intelligentoa/bootstrap/pm01/Pm01OidcClientCandidateSelfTest.java) 在应用测试中核 S256/state/nonce 生成与弱化、URI 错配拒绝；[SDK 安全链](../../apps/oa-server/oa-bootstrap/src/main/java/internal/intelligentoa/bootstrap/pm01/Pm01SpringOidcLogin.java) 与 [安全链自检](../../apps/oa-server/oa-bootstrap/src/test/java/internal/intelligentoa/bootstrap/pm01/Pm01SpringOidcLoginSelfTest.java) 另以合成签名和内存 HTTP 验实际提供方、OIDC 校验、签名/受众/nonce 错误、回放及精确回调。请求只向固定 token/JWKS 端点发出，禁代理和重定向，有限连接/读取等待；无发现、UserInfo 或 refresh。Vue 已在显式 `VITE_PM01_WEB_SESSION_ENABLED=true` 且 HTTPS 时接入无令牌页面流，默认不发请求。

## 已通过的离线边界

- [SDK 回调模型](../../apps/oa-server/oa-bootstrap/src/main/java/internal/intelligentoa/bootstrap/pm01/Pm01OidcCallbackCandidate.java) 用真正的 Spring Security 回调结果转换器，拒绝缺 `sid`、身份对象不匹配或带 refresh 的结果；合成 filter 测试覆盖保存前拒绝。生产代码仍要求 SDK 验证回调，禁止用存储中的同名主体代替。当前测试只证合成 IdP 输入，不证真实 Keycloak 客户端或 Cookie。
- [服务端边界](../../apps/oa-server/oa-bootstrap/src/main/java/internal/intelligentoa/bootstrap/pm01/Pm01WebSessionBoundary.java) 建立会话前，将已获 SDK 确认的身份与同一 access token 的本地验签和实时内省 `iss/sub/sid` 绑定；浏览器会话截止取已验 token、SDK deadline 和受控本地时限的最早值，SDK deadline 不冒充 JWT `exp`。每次重新核同一令牌，禁用旧实验 unsigned 路径；会话并发变化时抑制旧响应，但不把已提交的事务说成回滚。
- [HTTP 候选](../../apps/oa-server/oa-bootstrap/src/main/java/internal/intelligentoa/bootstrap/pm01/Pm01WebSessionHttp.java) 与 [同源 Fetch](../../apps/web/src/identity/pm01.ts) 约定两个**默认关闭**的技术路径 `GET /oidc/pm01/me`、`POST /oidc/pm01/me/context`。 `X-OA-Web-Session` 是非全零的 32 位小写十六进制会话代际标记，必须与框架当前会话一致，不能用于加载或认证会话。写另需精确 HTTPS `Origin` 和与当前会话/请求绑定的 CSRF 验证；`X-CSRF-TOKEN` 格式正确也不足以通过。继续使用原 PM‑01 请求验证、CAS、幂等和业务服务，不复用 bearer 入口替换 cookie 或给 cookie 增设业务权限。

### Servlet 会话与本地退出

[Servlet 适配器](../../apps/oa-server/oa-bootstrap/src/main/java/internal/intelligentoa/bootstrap/pm01/Pm01ServletWebSessions.java) 只接受 HTTPS、来自 cookie 且已存在的授权请求会话；拒绝 URL session ID、旧代际和二次附着。只在 SDK 完成后轮换框架 session ID，并把新的随机标记及 CSRF 绑定到该会话；单 JVM 的锁在调用 token 校验时不持有。不得将此描述为已支持集群或持久化凭据。

另两个技术路径也**默认关闭**：`GET /oidc/pm01/session` 只返回经同令牌实时检查的到期时间、代际标记和 CSRF（严格四键包络、空 `meta`），不会查询个人信息；前端仍需独立读取 profile。`POST /oidc/pm01/logout` 只在精确 Origin、标记和对应会话 CSRF 通过时移除并销毁本地会话；无正文 `204` 表示本地结束，不证明 IdP 或旧 token 已撤销，也不自动重发。[浏览器元数据模块](../../apps/web/src/identity/pm01-web-session.ts) 仅由已启用的页面使用。

### 启用条件（仅合成回环实测）

[应用注册](../../apps/oa-server/oa-bootstrap/src/main/java/internal/intelligentoa/bootstrap/pm01/Pm01BrowserRuntime.java) 只用 Spring Security Client 库，不引入 Boot Security starter 或全局链；`oa.pm01.web.enabled=true` 也要求已启用原 PM‑01 和签名校验。候选只允许明确的直连 HTTPS、禁转发头、根 context、cookie-only 跟踪、`__Host-OA_PM01`、Secure/HttpOnly/SameSite=Lax、根路径、无 Domain 和有限 TTL。Servlet 只在两条登录技术路径和 REQUEST dispatcher 挂 SDK，四条会话/业务桥方法只在同一选项开启时注册；SDK 成功后 OA 会话仅轮换一次。本地退出不调用 Keycloak，不能替代 IdP 撤销。[用户在 IdP 直接退出](03a-pm01-native-user-logout-result.md)后原 OA Cookie 被实时拒绝；这不是 OA 发起 RP 退出。[固定退出返回](03a-pm01-native-logout-return-result.md)已核对 Keycloak 的精确返回及 `state` 原样传递，OA 发起及回跳的一次性校验已完成[三方受控 HTTP 实测](03a-pm01-native-oa-logout-result.md)，真实浏览器仍未运行。真实代理、证书、浏览器和运行配置尚不可沿用 mock 结论。

## OA 发起跨系统退出：默认关闭的离线候选

[新入口](../../apps/oa-server/oa-bootstrap/src/main/java/internal/intelligentoa/bootstrap/pm01/Pm01ProviderLogoutController.java)仅在 `oa.pm01.web.enabled=true` 且 `oa.pm01.web.provider-logout.enabled=true` 时注册；先满足上面的签名、直连 HTTPS 和 Cookie 前置，禁止带查询的访问记录、请求详情或其他凭据日志。Vue 不接新入口，原本地 `204` 不变。

| 步骤 | 接线约束与待验证结果 |
|---|---|
| 从 OA 发起 | `POST /oidc/pm01/logout/provider` 复用本地退出请求校验：Cookie、当前会话标记、精确 Origin、CSRF。IdP 及回跳取固定配置，拒绝请求自报地址或客户端。通过后才在共享 Servlet 锁内校验并注销相同会话。 |
| 结束本地授权，继续 IdP 确认 | OA 本地会话先结束，不能因 IdP 不可达、用户取消或未返回而重新获得访问。退出状态与本地授权凭据分开：只保留高熵、短时、单次的服务端退出事务及独立浏览器绑定；不保存旧认证、不传 ID Token 或 access token。仅导航至固定 IdP 端点，不重用本地会话标记、CSRF 或登录 `state`。 |
| 固定返回 | `GET /oidc/pm01/signed-out` 只接受与独立浏览器绑定 Cookie 匹配的一次性 `state`，成功空 `204`。进程内最多 1,024 笔、90 秒，不支持集群；绑定 Cookie 让它自然过期，避免旧回包覆盖新绑定。拒绝缺失、重复、过期、其他浏览器和重放；返回不得读取、重建或终止当前已重新登录的会话，也不得自动登录；另测“退出未回跳时重新登录，随后旧回跳到达”。IdP 原样回传 `state` 不代表 OA 已验证它，也不能单凭回跳成功推定旧会话均已撤销。 |
| 判定两侧结果 | 区分「已退出 OA」与「IdP 退出已实证」；不得承诺注销其他独立会话。隔离实测需覆盖本地旧 Cookie、IdP 当前令牌和独立会话对照、错误返回与失败后的本地封闭。真实浏览器的 IdP Cookie、导航及回跳另验。 |

## 一次接续验证

| 验证层 | 最小证据 |
|---|---|
| 制品（离线） | [编译探针](../../qa/integration/oidc-client-input-probe/README.md)验证固定依赖和入口类。浏览器 ZIP 只做制品核验不等于可运行、沙箱有效或联调。 |
| 适配（离线） | 默认关闭，不覆盖现有 bearer 路由；缺精确配置 fail closed；技术入口边界、错误不透出秘密、CSRF、会话轮换和无 token 输出。复用已验证的 SDK 制品，不写自制协议替代。SDK、Servlet 和 Vue 已可按关闭默认进行应用装配；服务器实际 Cookie 响应属性和 Keycloak 回调已另行实测；真实浏览器行为待验。不得为便于 IdP RP 退出把 ID token hint 放入浏览器 URL。 |
| 身份批（另需许可） | 回读 actual redirect/logout/origin/PKCE 和 mapper，真实浏览器登录→MFA→选岗→独立读；重复或错配回调不建立新会话、登录期间 session ID 不保留到授权态；重置、双侧退出及旧 token 拒绝。应用 cookie 安全、受控本地回复链和日志脱敏同批测。 |
| 业务批（独立签核） | 始终走 OA 可信权限来源、最小角色和证据；本桥不产生业务批准、组织范围、审计锚或 Worker 权力。 |
