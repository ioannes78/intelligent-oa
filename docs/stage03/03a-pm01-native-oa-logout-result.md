# 03‑A PM‑01｜OA 发起、Keycloak 确认、OA 回跳

**8/8 组 `PASS-LIMITED`。** 用完成[离线验证](03a-pm01-oa-logout-offline-result.md)的 OA JAR、Keycloak 26.8.4、PostgreSQL 17.12、一次性合成 realm/库与 IPv4 回环受信 TLS。仅在本次实例配置开启退出候选；未改默认、Vue、业务配置或正式验收。用受控 HTTP 客户端，OA 和 IdP 端分用 Cookie jar：回环地址相同而端口不同，不能把端口当浏览器 Cookie 隔离；探针未向 IdP 发送 OA Cookie。不启动 Chrome 或 SMTP。

| 检查组 | 实际结果 |
|---|---|
| 隔离库 | V001–V004 与合成夹具；非所有者 `oa_runtime` 经 TLS/SCRAM，既有验证的 JDBC `verify-full` 接线。 |
| Keycloak | 固定 realm 端点、S256 及受信 JWKS 下的固定签名证书核对通过。 |
| OA HTTPS 与关闭的入口 | 仅受信直连 HTTPS；未认证 Bearer 入口拒绝访问，PM‑04/07/55 仍不注册。 |
| 两份独立会话 | 同一合成账号的独立 Keycloak 与 OA 会话均走真实授权码/S256 → SDK 回调；两份 OA Cookie 均由第三客户端原样提交，初始读取成功。 |
| OA 发起 | 错 Origin、CSRF、会话标记和客户端自报目标均被拒，无 Cookie 或跳转，原会话仍有效。合法 POST 返回 303；发出响应后且未访问 IdP 之前，第三客户端送相同 OA Cookie 已 `401`。跳转只带 `client_id`、固定返回地址和 `state`，无 ID Token、access token 或会话凭据；浏览器绑定另用 90 秒独立 Secure/HttpOnly/host-only/SameSite=Lax Cookie。 |
| IdP 原生确认 | 原合成会话的 IdP Cookie 得到 Keycloak 原生确认页；提交后 302 返回已登记的 OA 路径和原样唯一 `state`。固定目标和表单路径经核对；不使用临时管理撤销。 |
| OA 错误、迟到与重放 | 无绑定客户端、无状态、重复状态及错误状态均为空 `400`，不消费正确事务；在接收回跳前使用原两端客户端重新完成真实登录，获得新 OA Cookie 与新 IdP 会话。实际回跳仅一次空 `204`，重放为空 `400`，均不设置会话 Cookie；重新登录后的会话仍能独立读取。 |
| 原会话及对照 | 原 OA Cookie 尚未到期时，元数据、读取及合法选岗均 `401 AUTH_REQUIRED`，无选岗收据。与退出独立的另一份同账号 OA 会话始终能读取。 |

**不能外推：** 本批证明受控 HTTP 下的服务端往返和 OA 会话隔离；回跳 `204` 本身不证明指定 IdP 访问令牌已撤销，本批没有提取或单独内省原 SDK 持有的同一令牌。先前 [Keycloak 固定返回切片](03a-pm01-native-logout-return-result.md)单独证实该合成配置下确认令原未到期访问令牌失效。迟到的 **IdP 确认** 与本批已验证的迟到 **OA 回跳** 不同：如果用户先换了 IdP 会话，无 ID Token 提示的确认如何处理仍需单测实测，不承诺指定会话。Vue 仍是本地退出按钮；浏览器自动跟跳、Cookie 策略及取消时的真实 UX 待验。见[剩余输入](03a-remaining-inputs.md)。

**证据和清理：** 私有脱敏报告 SHA‑256 `de435716b2021f5b1ff489fabdd53b9565ce39d82b010429095af30871f57941`；OA JAR `2b14683c48b536e9e5f64982b44562c5c043f00438fc69c1ea69b20d79684d2a`。独立复核探针、JAR、七份输入的摘要及日志中无令牌或回跳/授权值。三方进程与回环端口关闭，临时库、realm、凭据及 TLS 文件已清理。正式 22 项 QA 全部仍 `NOT-RUN`，`C-OCI-01` 不变。
