# 03-A PM-01 HTTP、身份和运行边界

## 状态

[本机三方联调](03a-pm01-native-api-result.md)已独立验证 Bearer API、TLS JDBC、实际选岗及审计、IdP 会话撤销；[后续回调实测](03a-pm01-native-servlet-result.md)验证了真实 SDK/Servlet、Cookie 响应属性和本地退出；浏览器策略、MFA 和重置仍未运行。下文早期候选段落的未运行状态保留为当时记录。

[PM-01 OpenAPI 草案](../../contracts/openapi/stage03a-identity.json) 的 `GET /api/v1/me`（`profile.read`）和 `POST /api/v1/me/context`（`context.switch`）已接入 [OA HTTP 适配](../../apps/oa-server/oa-bootstrap/src/main/java/internal/intelligentoa/bootstrap/pm01/Pm01Controller.java)，默认不开启。没有公司或租户请求字段；租户由单个可信 issuer 的服务器配置取得，组织与有效任职从 OA 读取。请求要求单一 Bearer 头，选岗正文限 4 KiB，拒绝重复键、尾随 JSON、未知字段和非法并发版本；`Idempotency-Key` 必须提供，`If-Match` 与正文版本二选一或一致。成功和错误响应不缓存，不返回令牌、主体内部键或依赖异常。

## 启用约束（当前未部署）

- [配置](../../apps/oa-server/oa-bootstrap/src/main/java/internal/intelligentoa/bootstrap/pm01/Pm01Configuration.java) 只有 `oa.pm01.enabled=true` 才加载。此时必须提供 `oa.pm01.issuer`、`audience`、`human-client-id`、`introspection-client-id`、`introspection-client-secret`、`tenant-id` 和 `oa.pm01.db.host/port/name/password`，并确保 PostgreSQL 已应用 V001–V004。数据库连接惰性创建；缺迁移、连接失败或权限查询异常时，请求失败而非放行。不要通过配置文件或命令行提交真实凭据。
- 非实验模式还必须配置 `oa.pm01.signature.key-id` 和 `oa.pm01.signature.public-key-spki`（固定签发公钥的标准 Base64 DER SPKI，不是私钥或 URL）。使用已有 Nimbus JOSE 库，仅验 `RS256` 和这个 `kid`；不发现、下载或接受令牌指定的密钥。缺半组、不合法或不符合固定配置均失败。必须经受信渠道取得并核对公钥；换钥需要重新配置，旧或未知钥不会回退，当前没有无中断自动轮换。实测须确认安全操作员固定的是实际 access token 的签发钥、Keycloak 发出受支持的头部和必需声明；此候选不接受 ID Token、未签名、刷新或非配置算法的令牌。
- 在固定签名和本地声明通过后，将**同一个** Bearer 交给已配置 realm 的固定内省端点，不跟重定向、不走代理、不缓存结果。两份证据必须一致：确切签发者、自然人 subject、IdP 会话、完整 audience 集合、专用人类客户端和到期时间；内省未活动、不可用或请求途中已过期均拒绝。仅显式 `loopback-lab` 且三端固定回环时可不提供两项签名配置，保留独立合成内省切片，不产生 MFA 证据。服务器不信任浏览器自报身份或 IdP 角色；真实签发、内省一致性和撤销仍未验证。
- 默认 IdP 要求 HTTPS，数据库要求 `verify-full`。仅当显式设置 `oa.pm01.loopback-lab=true` 且 OA 监听、Keycloak、数据库全部固定为 `127.0.0.1` 时，允许合成实验 HTTP 和无 TLS 的本地数据库连接；不能用来远程访问或生产运行。当前仅支持配置一个可信 issuer，不能把匹配规则扩展为通配或令牌自报租户。
- 连接池固定使用 `oa_runtime`；在绑定租户之前校验会话/当前角色、特权和 IAM/审计表所有权边界。业务事务按已有机制写持久化选岗、命令收据和审计，不在 HTTP 层授予权限。单连接 SQL 验证不能替代连接池验证；新增 [Hikari 单物理连接夹具](../../apps/oa-server/oa-bootstrap/src/test/java/internal/intelligentoa/bootstrap/pm01/Pm01PoolLiveTest.java) 复用运行角色校验，已在[获准回环批次](03a-jdbc-verification-result.md)实测通过；常规构建仍默认关闭，真实 OA HTTP/池/IdP 联调未运行。

## 自助授权范围

- [V004](../../db/oa/V004__stage03a_pm01_authority.sql) 与 [JDBC 读取器](../../apps/oa-server/oa-identity/src/main/java/internal/intelligentoa/identity/JdbcPm01Authority.java) 只实现两项 S0 动作：同租户、有效人类账号、本人有效任职、R01–R19 的 ACTIVE 角色及授权固定指向的 PUBLISHED 版本。当前迁移只允许单动作发布版本；无默认授权、不会自动升级到最新版。通用矩阵和多动作角色版本需后续增量迁移，不由此切片推定。同租户的批准账号不得与被授权人属于同一自然人；这只防止自批，不证明批准人具备审批权限。适用的账号或任职级显式禁止覆盖所有可用角色。无权条目不出现在档案，切换与重放对目标任职单独验权。
- 迁移不写入任何角色、授权或禁止记录。`oa_runtime` 无权管理这些表；仅经单独授权的测试操作员可在隔离库加载[合成夹具](../../qa/fixtures/stage03a_pm01_authority.sql)。PM-06—08 管理、批准、发布、撤销事务与统一 Outbox 不在这个只读切片内；并发撤权与在途命令的序列化边界尚未实测。V004 及其[数据库验证脚本](../../db/verification/stage03a_pm01_authority.sql) 本轮未执行。

## 当前任职与多因素证明候选

- [当前人类任职读取](../../apps/oa-server/oa-identity/src/main/java/internal/intelligentoa/identity/JdbcCurrentHumanSession.java) 供持有租户围栏和租户行锁的内部写事务使用。以受信 issuer 映射租户、以已认证 session 找精确的服务器选岗，并复查身份、启用状态、半开有效期和双 epoch。与 PM-01 选岗使用同一事务锁键；写边界不等待抢占中的 session 或主体行。不接受任职、账号或租户请求值，不构成任何动作授权。需要独立最小写角色，不使用现有只读运行池；PostgreSQL 查询和双连接并发未执行。
- [MFA 证据判定](../../apps/oa-server/oa-bootstrap/src/main/java/internal/intelligentoa/bootstrap/pm01/Pm01MfaEvidencePolicy.java) 默认不注册。必须由可信上游对同一人类访问令牌验证签名和实时内省；仅识别已核准签发方签名中的 `acr`、`amr`、`auth_time`、`exp`，准确匹配已配置的 ACR 和两个独立因素类别，拒绝缺失、未知、过期或陈旧证据。不把内省额外字段、ID Token 或浏览器请求当作签名证据。签名与实时内省联合门禁可以为同一请求提取证据；当前两条 PM-01 路由没有把它当作 MFA 授权，识别策略、适用动作及真实认证流和时限仍待安全确认。没有接入密码重置和退出撤销。

## 前端通信与选岗界面（登录入口未配置）

- [PM-01 TypeScript 客户端](../../apps/web/src/identity/pm01.ts) 仅访问同源的两项登记操作；把临时访问令牌放在 Bearer 头，不持久化、不自动重试、不附带 cookie，不允许重定向。选岗只传目标任职和版本/幂等键；浏览器不会提交租户或角色。客户端校验安全响应结构、读写版本与串联 ID，区分需重登、拒绝、冲突与链路失败。
- [会话编排](../../apps/web/src/identity/pm01-session.ts) 只在内存接收可信登录适配器交付的短时凭证与截止时间，不自行解码令牌获得身份或权限。选岗须用户显式确认，并用服务端版本和一次性命令键提交；切换时隐藏旧任职和可见列表，成功后再以 `profile.read` 独立读取实际可见的新上下文，不复用切换结果或旧列表。版本回退、拒绝、冲突和不确定的写入均不恢复旧视图或重发；已确认的 POST 若无法读取新视图，只提示已确认写入但未核对当前任职，手动刷新只发 GET。会话到期、服务端需重登或本地结束时取消请求、清除凭证和页面数据，迟到响应不能复活状态。取消在途请求并不能撤回服务端可能已经提交的操作。
- [Vue 界面](../../apps/web/src/app/App.vue) 接入已登记的两项身份操作；未装配可信登录入口时不调用 PM-01。离页同步隐藏身份区、取消本页会话并使旧登录结果失效；回到页面须等待旧视图清除。页面没有密码或令牌输入、没有模拟登录、不持久化身份，也不给任何业务导航或写权限。本地结束不是 Keycloak 注销或授权撤销；真实登录回调、密码重置、强认证配置和端到端浏览器验收仍未接通。旧工程健康检测不属于身份检查。

## Keycloak 专用客户端配置候选（均关闭）

- [配置候选](../../infra/config/pm01-keycloak-candidate.json) 是供评审的 Keycloak 26.8.4 客户端对象和 OA 配置映射，**不是**可导入 realm、运行配置或 OA 路由登记。仅用两个不同的 `.example.invalid` HTTPS 主机。两个客户端 `enabled=false`；不包含用户、密码、密钥、默认角色、租户映射或认证流覆盖，也未绑定 Compose、Vite 和 Spring。CLI [静态校验器](../../scripts/dev/check_pm01_keycloak_client.py) 只读取仓库候选，拒绝未知/重复键、错误类型、启用标志、非合成地址、不精确回调或退出、宽授权范围与人类/内省/资源 audience 混用；不写文件或连接网络。
- 专用人类客户端只准备标准授权码 + PKCE S256，固定一个预留的登录回调 URI、一个不同的退出返回 URI 和一个 Web Origin；OA 不接受这些 URI 提供的身份或权限事实。内省客户端是独立的机密客户端，没有交互式回调、Web Origin 或服务账号。`oa.pm01.issuer`、`human-client-id`、`introspection-client-id`、`audience` 分别与候选映射对应；机密客户端凭据由安全操作员独立配置，仅服务器读取。两条独立 mapper 将 OA API 与机密内省客户端同时列入签出访问令牌的 `aud`，并在内省结果保留；均不改 ID Token 的受众。Keycloak 26.8.4 内省默认检查 token 的 audience 包含实际内省客户端，不能只给 OA API 加 audience，也不启用全局或客户端的豁免。候选不启用轻量访问令牌、刷新或标准 Token Exchange；实际 realm 策略仍需回读。空 scope 列表只是候选约束：新建语义不代表普通客户端更新能清理现有分配，后者须使用专用 scope 配置并回读实际有效列表和 mapper。[真实 IdP 切片](03a-pm01-https-idp-result.md)发现空 scope 配置缺少 `sub`；候选仅增加内建 `oidc-sub-mapper`，让访问令牌与实时内省使用同一稳定主体。两端都不能用 IdP 组或角色替代 OA 权限。
- 启用前：采用受支持的 OIDC 适配器；校验授权响应的预期 issuer 与一次性状态、绑定原始请求及 S256，验证 ID Token 的签名、nonce、预期人类客户端 audience 和有效期，将访问令牌另交给 OA 的实时校验。预留路径未注册，不能提供任意返回路径；回调、退出和认证错误不得在日志或引用地址中暴露凭据。本地结束会话、IdP 退出、实时内省撤销分别验收，不能互相替代。
- 必须在获授权合成环境分别确认：真实回读无多余 grant、scope、mapper；同令牌拥有正确 `iss/aud/azp`（若有 `client_id` 也必须一致）、`sid/exp` 和 `active`；错误或重复回调不建立会话；IdP 退出/重置后旧访问令牌不能完成受保护操作；旧任职的请求和视图不能进入新上下文。密码重置仅在单独批准恢复流程、邮件/渠道及审计后启用；此候选不更改恢复、MFA、SSO/LDAP 或生产会话时限。MFA 仍需在同一经验证的访问令牌上取证。

## SSO / LDAP 预留边界

SSO 身份代理与 LDAP 用户联合仅预留在 Keycloak 内。OA 不直接连 LDAP、不接收目录密码、不使用组或同名/同邮箱自动绑定人员，也不把新 realm 或新 IdP 接入当成默认可信。若扩到新签发场景，先批准 realm、租户映射和账户生命周期，验证稳定的 `issuer + subject`、重名/碰撞、禁用和脱离联合后的拒绝；人员、任职、MFA 适用性和授权仍分别核对。当前只允许已配置的单一 OA issuer，无连接对象或凭据预留值，未验证 SSO/LDAP。

## 当前签核缓存能支持什么

原签核缓存只有 Spring Security JOSE 7.0.9、Nimbus JOSE+JWT 10.4 和服务端资源服务器内省组件，应用仍使用该边界。经本次下载许可，新建的 Git 外私有缓存已补齐 Spring Security OAuth2 Client 7.0.9 的所需增量，独立探针禁网编译通过；详见[制品接收](03a-identity-artifact-intake.md)。该客户端随后接入了默认关闭的 [SDK／Servlet／Vue 同源登录桥](03a-oidc-browser-bridge.md)；OA 的实际回调、浏览器会话、退出和撤销仍 `NOT-RUN`。

## 证据边界

MockMvc、合成内省及本地解析测试不启动服务，不能证明真实登录、吊销、对称/非对称密钥配置、持久化选岗、数据库故障恢复或端到端权限。宿主运行证据与后续检查见 [本地实施记录](03a-local-implementation.md)。
