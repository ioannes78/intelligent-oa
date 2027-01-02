# PM‑01 自助恢复｜邮件捕获组件

首次离线验证覆盖组件、恢复首段和撤销范围。当前续测结果见下文。 没有可直接启动的 CLI。离线测试用 AF_UNIX socket pair 执行 STARTTLS，其余模拟接线不创建 TCP 监听、不启动服务栈、不接邮箱。首轮切换专用 realm 后，错误 realm 的测试仍替换旧名称，导致 1 项失败；修正测试输入后 22/22。

- [捕获组件](capture.py)：构造器仅绑定 `127.0.0.1` 上非默认端口，拒绝未经 TLS 的邮件、非预设发件人／收件人和多收件人；有界内存、每受测邮箱 60 秒最多收一封、按单连接限时。捕获后的邮件仅同进程读取，无管理接口、转发、落盘和消息日志。关闭会丢弃内存引用；不宣称运行时内存覆写。
- [链接校验](recovery_link.py)：只取指定 `127.0.0.1` HTTPS issuer、realm、客户端的一条不含重复或额外查询字段的恢复链接；无查网或终端输出。Keycloak 的实际消息格式仍须由受控发信验证。
- 捕获限额只是夹具的最后一道限制，不等于应用按账号限频或未知／停用账号的统一响应；捕获保留时间也不等于 Keycloak 签发链接的过期策略。两者须分别验收。实际连接必须开启强制 STARTTLS、证书路径验证和名称匹配；不得把 socket pair 的负例当 Keycloak Java 邮件客户端证据。

## 首次发信复跑顺序

1. [开跑条件](../../../../docs/stage03/03a-pm01-self-service-recovery-plan.md#L5-L11)获准后，在目标端独立证明同一 Keycloak 运行身份仅可连接指定的 IPv4 回环 SMTP，其他回环端口与外部目标不可达。不修改既有出站限制。配置独立的一次性 CA，SMTP 证书包含 IP SAN `127.0.0.1`；Keycloak 仅在该试验配置内信任测试 CA，并保持名称验证。先准备同一配置的不受信 CA、错 SAN 负例。开跑前用 [证书输入检查](tls_controls.py) 离线核对三张叶证书：正例链与 IP 都正确，错 CA 的叶证书仅在另一测试根下有效，错名证书在同一受信根下有效但不匹配回环 IP。此检查用 OpenSSL 3，不证明 Keycloak 实际加载了相同信任库；仍须在获准试验环境跑三个实际对照。
2. [邮件专用 realm 生成器](realm_fixture.py)仅在内存生成 `pm01-recovery-mail-synthetic`，指向一处回环 STARTTLS，合成地址、随机密码，浏览器回调固定。由获准夹具装配一次性 Keycloak 26.8.4，不向已有 realm导入，不开公开监听，不输出 realm 或凭据。该 realm 仅供首轮发信，不是后续带 OA、MFA 与定向撤销的验收配置。
3. [首段驱动](first_live_slice.py)默认关闭；仅在确认边界后，由同进程夹具调用 `run_reviewed_mail_slice`，传入相同 SMTP 端口、合成发件/收件人、可信材料和专用 HTTPS issuer，再显式选择执行。`run_approved=True` 不是权限证据。[原生请求适配器](native_request.py)用固定 S256 登录入口、验证证书与同 realm 表单，仅提交一次，不跟随重定向；[邮件验证](mail_slice.py)验证链接但不返回、不打开。驱动关闭捕获器、清空收件箱，仅报告固定聚合计数。首轮正例要求恰好一次连接、一次成功 TLS、一次 MAIL、一次 DATA、一次收信，且没有捕获限额拒收。调用方负责清理 Keycloak、realm 和 TLS 材料，并保留正反对照。负例各自用干净实例或夹具，分别传 `expected='reject-untrusted-ca'` 或 `expected='reject-wrong-name'`，每次仅改变受测 SMTP 证书的信任或名称。驱动要求原生提交响应、一次 SMTP 连接、一次 STARTTLS 尝试、一个证书类 TLS 告警且无成功 TLS、MAIL 或 DATA；单纯断开、没连上或没收到邮件不算通过。标签不能证明实际换了哪张证书，须由运行者独立核验配置及 JVM 脱敏诊断。
4. 捕获一封不代表服务端限频。离线 STARTTLS 对照已观察到两次发送尝试、仅一次收信且第二次被捕获器拒绝；首段驱动会拒绝这种结果。后续必须看到重复请求在 SMTP 之前被限制，以及未知／停用响应一致、链接一次性与失效、保留 MFA、只撤销目标账号旧会话、审计与 Chrome。只有这些通过后才接入整批最后一步。 [撤销范围校验](revocation_scope.py)已补离线验证：只选重置前属于目标账号、且提交撤销时仍在线的会话；后验检查应恰好少这些会话，其他账号及目标新会话不变。该校验不读取实际 IdP、不执行撤销，也不代替真实重置与登录顺序的证据；外部夹具要使用经过认证的完整会话清单并保证观察窗口可核验。

```sh
python3 -B -m unittest discover -s evidence/stage03a-cloud/reproduction/PM-01-recovery -p 'test_*.py'
```

## 原生限频与恢复策略续测

[限频探针](cooldown_slice.py) 与 [60 秒 realm 配置](realm_fixture.py) 已在单节点 Keycloak 26.8.4 的合成隔离实例联测。未知和停用账号返回相同的通用成功提示且未连接 SMTP；同一账号用户名和邮箱别名并发只发一封。超过默认 30 秒且仍在 60 秒窗口内的请求无 SMTP 连接，窗口结束后恢复一次投递，两封实际邮件均通过链接结构校验，捕获器拒收次数为零。

[定向撤销候选](../../../../qa/integration/keycloak-recovery/README.md) 只用于可丢弃的独立 realm。[原生恢复探针](reset_slice.py) 已在合成 Keycloak 实测：旧密码被拒，改密后的新登录仍要求 OTP；未到期的目标旧 IdP 会话返回 401，新会话和另一个账号仍返回 200；已使用链接未再显示改密表单。Chrome 恢复页面、OA 旧 Cookie 拒绝和人工 IdP 定向撤销分别取证。
