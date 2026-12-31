# 03‑A PM‑01｜OA 发起跨系统退出：离线结果

**6/6 组 `PASS-LIMITED`，新增 13 个 Java 测试。** 仅 Servlet/MVC、合成令牌和本进程状态；未启动 OA HTTP 容器、Keycloak、数据库、Chrome 或 SMTP。原 `POST /oidc/pm01/logout` 和 Vue 本地退出保持不变。无 ID Token、access token 或 OA 会话凭据进入退出 URL。

| 离线覆盖组 | 实际验证 |
|---|---|
| 默认关闭 | 新的发起/返回路径默认 404；只开退出标志不能激活；两级开启后才装配；开启内置原始访问记录或请求详情记录时拒绝初始化；原本地退出仍 `204`。 |
| 发起校验 | 直连 HTTPS 和精确 Origin；拒绝缺失/错误/重复 Origin 或 CSRF、错误会话标记、旧 Servlet ID、URL 会话、请求自行提供目标和转发分派；被拒不注销、不发 Cookie 或重定向。 |
| 正常返回 | 先结束本地会话再发固定 Keycloak `303`，目标只含 `client_id`、固定 `post_logout_redirect_uri` 和 `state`；原请求重复发起被拒。独立 host-only Cookie，`Secure`、`HttpOnly`、`SameSite=Lax`、`Path=/`，90 秒；合法回跳只消费一次，空 `204`，不加载或改写本地会话。 |
| 非法返回 | 缺失、重复、非规范或过期状态，缺失、重复或不匹配的绑定 Cookie，非直连入口、HEAD/ERROR 和重放均被拒；绑定不匹配不消费合法状态；并发消费只有一方成功。 |
| 退出中断 | 不跟随 IdP 地址、收到取消形状或一直没有有效回跳时，旧本地 Cookie 仍拒绝；状态存储已满也不恢复会话，返回 `503`，不重定向。这里未启动 IdP 模拟真实网络中断或取消行为。 |
| 会话隔离 | 旧请求携带新会话也不能据旧标记/CSRF 注销新会话；迟到的旧 OA 回跳不获取、清除或轮换重新登录后的 OA 会话，也不返回替换 Cookie。 |

[接线和启用条件](03a-oidc-browser-bridge.md#oa-发起跨系统退出默认关闭的离线候选)。回跳只确认本地退出事务匹配，不证明 IdP 已撤销指定会话。无 ID Token 的 Keycloak 确认使用浏览器当时的 IdP Cookie；如果该浏览器换了 IdP 会话，迟到的 **IdP 确认** 与迟到的 **OA 回跳** 是不同场景，前者仍要在真实验收时单独验证。Vue 不导航到候选入口；本离线批未验真实浏览器导航、Cookie、IdP 确认与取消、独立会话对照；后续 [三方回环实测](03a-pm01-native-oa-logout-result.md)另取服务端往返及会话隔离证据，未执行 Chrome。不得依据此报告开启候选或业务入口。

**构建证据：** 采用私有现存缓存，进程树 IPv4/IPv6 Socket 创建被拒。首次测试编译因 Spring `HttpHeaders` 测试断言使用了旧 API 失败，保留日志（SHA‑256 `1b3a9b6829c400ec3daab4665f76f814125526c9635e2876a4cbd24ef5bcfc0d`）。修正后 Maven 19/19，Java 469 通过、3 个依赖真库的测试跳过；Vue 类型检查与构建通过，Node 53/53。私有 Maven 日志 SHA‑256 `ffda627370920698062e4d49ff0d512a298ba72f31a7c114ec870f739edacff2`，Node 日志 `c2f5f09053850fa0ddf1c2a6904615a1dd3f608f7719de3822b78e3ac372ea6a`。八份变更的 Java 源文件与离线构建副本逐一核对一致。正式产品 22 项仍全为 `NOT-RUN`，`C-OCI-01` 继续 `BLOCKED`。
