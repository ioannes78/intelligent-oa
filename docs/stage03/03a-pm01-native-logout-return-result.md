# 03‑A PM‑01：Keycloak 固定退出返回契约

**5/5 组 `PASS-LIMITED`。** 仅启动 Keycloak 26.8.4 的临时内存 realm，使用 IPv4 回环、受信 HTTPS、两个合成账号和原公有候选客户端的 S256；未启动 OA、PostgreSQL、Chrome 或 SMTP。OA 登录与退出返回地址是事先登记的未跟随目标，不是已启用的 OA 路由。

| 检查 | 实际结果 |
|---|---|
| Keycloak 与 TLS | 精确发现端点与 S256 一致；未受信证书被客户端拒绝。 |
| 双会话对照 | 两个合成账号各完成授权码/S256；各自访问令牌实时内省的主体、会话、issuer 与期限对应。 |
| 返回地址拒绝 | 错路径、额外查询参数、其他来源，以及指定回跳却缺失 `client_id`，均返回 400、无 `Location`、不回显 `state`。每个拒绝后原会话令牌仍 active；未访问外部目的地。 |
| 固定地址与返回状态 | 只传已登记 `client_id`、精确返回地址与测试 `state`，不传 `id_token_hint`。用户保有的 Keycloak Cookie 得到原生确认表单；仅显示确认页时目标令牌仍 active。提交后由 Keycloak 返回重定向，`Location` 恰为已登记路径加单一原始 `state`，无额外参数和片段；探针只检查，不跟随。 |
| 退出生效 | 目标会话的原访问令牌尚未到期，实时内省已 inactive；独立对照账号仍 active。 |

**不计作 OA 发起退出或回跳接线。** [本地退出](03a-pm01-native-servlet-result.md) 只销毁本地会话；[用户在 IdP 确认退出](03a-pm01-native-user-logout-result.md) 实测 OA 拒绝原 Cookie。这次补充签发方对固定返回的契约，不证明 OA 已校验或一次性消费退出 `state`、已编排本地与 IdP 两侧，也不证明浏览器会携带正确的 IdP Cookie。未来若评审接线，仍需固定配置返回地址、服务端短时一次性绑定状态、拒绝错误或重放状态；不能把 IdP 原样回传当作 OA 的状态校验。不把 ID Token 写入 URL。

**证据和清理：** 私有脱敏报告 SHA‑256 `baa17105f04fdadabbe2431fb05f5c468c5ef03a5f34762880edb22efc7ab544`。独立核对探针、客户端候选输入和报告摘要，进程与回环端口已关闭，realm、证书和临时合成凭据已清理；令牌、Cookie 与状态值不入仓。原产品 QA 仍 `NOT-RUN`，`C-OCI-01` 不变。
