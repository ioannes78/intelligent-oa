# 03‑A PM‑01｜OA 发起 SSO 升阶与会话替换

- **范围：** 仅 PM‑01 同源会话的资料读取 MFA，关联现有 QA‑IAM‑01、QA‑SEC‑03/06；不新增冻结业务 API/权限，不改变 Bearer、任职选择或目录规则，不开启 03‑B。
- **起点：** `stage03/03-a-local` 仅快进从 `60e86fdacdc109eb893b8166f0898f3740f53796` 到本轮核对的远端 `dbc636ab0974491964b2408af91d150acc8faab6`，无分叉。未推送、部署或触发 CI。

## 候选实现（默认关闭）

1. 页面在已绑定 Cookie 会话但资料 `ACCESS_DENIED` 时，可由用户主动选择额外验证。仅向固定同源 `POST /oidc/pm01/step-up` 发送原会话标记和 CSRF，禁止跨源 fetch 跟跳。后端核精确 HTTPS Origin、当前 Cookie、标记、CSRF 和同令牌实时证据；不接受请求指定动作、ACR、issuer 或返回地址。空 `204` 的 `X-OA-Step-Up-Location` 只含 SDK 生成的固定授权地址；页面校验配置的 Keycloak issuer、端点和 OA 回调后执行顶层导航。OA 不收集 OTP。
2. 复用既有 Spring Security 授权码、S256、nonce 和固定回调，并把短期单次 `state` 绑定到原 Cookie 会话和授权上下文。服务端要求配置的 ACR，并使用同一个新 access token 的固定验签和实时内省结果；须匹配原 issuer、subject 和 IdP `sid`，满足可信 ACR、两类独立因子及新 `auth_time`。Keycloak 时间精度为整秒：新时间必须严格晚于旧因子事件，且不早于本次开始所在秒。
3. 匹配的 IdP 取消消耗原 `state` 后只回固定首页，不换 Cookie；错误、失败或旧回调不得更新原会话。成功只在原会话仍有效时轮换 Servlet ID、标记和 CSRF，不延长原绝对到期；旧 Cookie／旧标记不再认证。不会注销独立会话、撤销其他 Bearer 凭据或赋予业务权限。单节点会话模型不变。

### 显式试验输入

- 后端仅允许已启用浏览器桥和隔离资料 MFA 的受信回环 HTTPS；`oa.pm01.web.step-up.enabled=true`，`oa.pm01.web.step-up.acr` 指定一个已列入 `oa.pm01.web.profile-mfa.trusted-acrs` 的值。实际 Keycloak 必须发送经过核验的 ACR/AMR/`auth_time`，默认不开启访问日志和请求详情日志。
- OA 与 Keycloak **必须使用不同主机名**，如 OA `localhost`、Keycloak `127.0.0.1`，TLS SAN 分别匹配；不同端口不能隔离 Cookie。前端需同时显式启用 `VITE_PM01_WEB_SESSION_ENABLED=true` 并设置 `VITE_PM01_STEP_UP_ISSUER` 为固定 HTTPS realm。仅为合成回环使用，不是部署配置。关闭开关即可回退入口，不涉及迁移或生产数据。

## 验证

| 层 | 本轮结果 |
|---|---|
| 定向 Java | `PASS`：99 项通过、1 项真库用例按配置跳过；覆盖默认关闭、错误启动、错误状态、匹配取消、错误主体/`sid`、过旧认证时间、弱因素、轮换及旧会话拒绝。原测试编译失败因新断言缺少 `ErrorCode` 限定，已修复并保留首轮日志。 |
| 定向 Web | `PASS`：61/61，包含禁用默认、安全导航、错误目标及卸载期间抑制迟到响应；首次新测试使用不匹配的错误包络，修正夹具后通过。Vue 默认和启用构建皆通过；首轮 Rolldown 线程池遇宿主资源限制，以 `RAYON_NUM_THREADS=2`、`UV_THREADPOOL_SIZE=2` 定向复测通过，保留失败日志。 |
| OA／Keycloak／PostgreSQL 受信回环 HTTPS | `PASS-LIMITED`：10/10 组，合成库、真实 Keycloak 与当前 JAR，进程及临时材料已清理。原错误启动无跳转；真正的 IdP `access_denied` 只用一次，OA 回固定首页、不换 Cookie，资料仍为 `403`。既有 SSO 只提示 OTP；错 OTP 留在挑战页，OA 仍 `403`；正确 OTP 后新 Cookie 读取 `200`，原 Cookie 未到期即变为 `401`，原绝对到期不延长。 |
| 浏览器、正式验收 | 默认 Chrome 沙箱未就绪，本机升阶浏览器链路 `NOT-RUN`。原正式 QA **0/22，22 项 `NOT-RUN`**；`C-OCI-01 BLOCKED`。未验证隔离自助恢复或生产配置。 |

**私有证据：** 定向 Java 日志及构建在工作区 Git 外 `pm01-step-up-build-90p69wby`（`maven.log`、`maven-retry.log`；OA JAR SHA‑256 `b91ba06e17aebc1a41b46f9d2eb52061733a6356e5cb4b83c575fa4c62e0dfc5`）；Vue 构建在 Git 外 `pm01-step-up-web-zc99uoo1`（`npm.log`、`npm-retry-default.log`、`npm-retry-opt-in.log`）。不归档原运行日志、私有缓存、临时账号或密钥。

**原生复跑与边界：** Git 外 `pm01-native-stepup-evidence-4chu96kh/result.json`（SHA‑256 `912a7e7803e58dec80ebc24a05599a922ac99ab13f5ae7ffc2f913f6d1362bb5`），探针在 `pm01-native-stepup-runner-VqRIEg`。取消使用独立 IdP Cookie jar、Keycloak 密码表单内置取消动作和本次 OA 的真实 `state`；不是 OTP 页面取消按钮，该模板未提供该按钮。正确与错误 OTP 分别使用原 SSO；另用该 SSO 的独立签名、实时内省见证，确认同一 `sub`/`sid`、ACR 2、密码和 OTP、`auth_time` 严格前进。首轮探针对 Spring SDK 的带填充 `state` 断言过严，失败保留在 `pm01-native-stepup-evidence-fwdpxla1/result.json`，两轮均通过清理。两端保持 TLS 证书校验，未运行浏览器。

**交接校验：** 交接工具回归 7/7，原 QA 矩阵结构测试 3/3，35 份冻结原件及 144 条需求、21 个原工作包、14 项核心验收核对通过。Git 外 `pm01-step-up-checkpoint-v1/changes.patch` 以固定起点 `dbc636ab` 为恢复边界；对相同干净基线先执行 `git apply --check`，不要在本工作树重复应用。不自动提交或推送。

**下一步：** [并行预检](03a-parallel-preflight.md)承接实际 Cookie 策略与页面往返、自助恢复输入、组织和审计分线。浏览器须使用获准且开启正常沙箱的环境；恢复须先确认捕获器、隔离及撤销策略。
