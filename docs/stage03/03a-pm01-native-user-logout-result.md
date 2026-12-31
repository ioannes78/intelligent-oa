# 03‑A PM‑01：用户在 Keycloak 确认退出后，OA 拒绝原会话

**6/6 组 `PASS-LIMITED`。** 使用 Keycloak 26.8.4、PostgreSQL 17.12 和已验 OA JAR；只走受信 IPv4 回环 HTTPS、一次性合成数据、非所有者 `oa_runtime` TLS/SCRAM。受控 HTTP 客户端，不是 Chrome。未启动 SMTP，应用默认开关未改。

1. 两个独立客户端使用同一合成账号，经 OA → Keycloak 授权码/S256 → Spring SDK/Servlet 实际回调建立各自会话；两份 IdP 会话标识、Servlet Cookie 及 OA 会话标记不同。用第三个客户端带原始 Cookie 读 OA，两份会话均成功。
2. 第一客户端带自己的 Keycloak Cookie 向签发方的固定退出端点发起请求，只传已登记的 `client_id`；未提交确认时，第三客户端带同一原始 OA Cookie 取元数据仍成功。按 Keycloak 原生表单提交确认，固定同一 IdP 路径，无 OA 本地退出、无管理撤销、无 `id_token_hint`、无回跳。未合成用户状态或换 Cookie 来制造拒绝。
3. 确认退出后，第三客户端原样带第一份尚未到期的 OA Cookie（原会话标记、写入时原 CSRF 和正确 Origin）：会话元数据、本人读取与合法选岗请求均返回 `401 AUTH_REQUIRED`，无数据，独立 SQL 检查无选岗收据。第二份同账号会话元数据和本人读取仍成功。三方基线另核隔离库与角色、真实签发证书、OA 的 TLS 及关闭的业务路由。

**边界：** 这验证的是用户在 IdP 确认退出后，OA 对原会话的实时拒绝；不等于 OA 发起 RP 退出、OIDC backchannel、浏览器跨站导航或 Cookie 策略验收。与 [OA 本地退出](03a-pm01-native-servlet-result.md)、[管理员撤销及密码重置](03a-pm01-native-lifecycle-result.md)分别留证。22 项原产品 QA 仍 `NOT-RUN`。

**证据和清理：** 私有脱敏报告 SHA‑256 `936240c684cbd51240016869a64dad84850214af6b80753c46e8acd4cfe66552`。前两次失败分别是探针误认表单路径、未接受原生表单的会话查询项，未提交确认；原报告保留（SHA‑256 `358105f5a479453670eca19cc781a8dd2aecdb27429cafbfb33e43355f81c34f`、`81164148d34563c47a8d39034c74c764526f6516ed884c28d169347711ad151f`）。三次均校验 JAR 与七份输入的摘要，服务已停止、监听端口已关闭，库、realm、凭据、证书已清理。授权码、令牌和会话值不入仓。
