# Stage 03‑A · PM‑01 OA 发起升阶｜Chrome 复跑探针

**本轮：`STATIC-ONLY`；当前宿主 Chrome 场景 `NOT-RUN`。** 本探针不启动 OA、Keycloak 或数据库，不下载制品，不修改应用、宿主信任或 QA。历史[受控 HTTP 升阶 10/10](../../../../docs/stage03/03a-pm01-oa-step-up-result.md#验证)不是本探针的浏览器结果；原 QA **0/22**、`C-OCI-01 BLOCKED` 不变。

## 已获准隔离实例的输入

- 只连接现有、单节点、合成的回环 OA + Keycloak 26.8.4 夹具，数据库继续用既有合成账号映射。复用 [MFA 浏览器的独立 NSS 模式](../PM-01-live-mfa/browser.cjs)及 [SSO 夹具](../PM-01-sso-stepup/run.py#L77-L133)的 `auth-cookie`、LoA 1 密码／LoA 2 OTP、ACR／AMR／`auth_time` 真实映射；不要直接运行任何旧批次启动脚本来代替本次浏览器夹具。新登录必须默认 ACR 1，升阶必须在已有 SSO 中仅提示 OTP。既有 `oa-pm01-human` 需预先登记精确 OA 回调 `https://localhost:3443/oidc/pm01/callback`、固定 issuer、S256，以及原有签名验证和实时内省。
- 建议 OA `https://localhost:3443`（无尾 `/`，DNS SAN `localhost`），Keycloak `https://127.0.0.1:3543/realms/pm01-synthetic`（IP SAN `127.0.0.1`）；主机名必须不同，仅改端口不会隔离 Cookie。两端由同一个一次性专用 CA 签发，浏览器只在临时 NSS 数据库导入该 CA；TLS 证书验证与 Chromium 沙箱始终开启。使用已批准并预验证为仅回环出站的夹具宿主：Playwright 本身的请求过滤不是系统级隔离。既有 Chrome/Playwright/`certutil` 应在运行前已获准可用；不安装、不提权、不改变宿主策略。
- 服务沿用[现有显式开启参数](../../../../docs/stage03/03a-pm01-oa-step-up-result.md#显式试验输入)：浏览器桥、资料 MFA 与 OA 发起升阶全部显式开，受信 ACR `2`、因子 `pwd=knowledge,otp=possession`、访问及请求详情日志关闭，Cookie 为 `__Host-OA_PM01`。Vue 构建设置 `VITE_PM01_WEB_SESSION_ENABLED=true` 与精确 `VITE_PM01_STEP_UP_ISSUER`。关闭默认值不要改。
- 为隔离 **OA 绝对到期**与 IdP 到期，建议临时实例 `oa.pm01.web.session-ttl-seconds=90`、Keycloak access token lifespan `420` 秒、证据最大年龄 `120` 秒、Servlet/IdP 空闲及绝对期限均长于测试窗口；参数仅供已获准试验夹具，非生产配置。脚本只接受 60–120 秒，比较 `expiresAtMs` 必须相等；若以短 IdP token 运行则不能声称隔离了 OA 截止时间。不快进任何时钟，不验证 Spring 授权请求自身的五分钟期限、IdP 到期、闲置超时或生产期限。

## 用法

在工作树之外，以当前 UID 建立 `0600` 的小型私有 settings JSON；只填临时合成输入，不提交，不传到命令行或聊天。下面是占位示意（不能直接运行）：

```json
{
  "oa": "https://localhost:3443",
  "issuer": "https://127.0.0.1:3543/realms/pm01-synthetic",
  "chrome": "/private/path/to/approved/chrome",
  "ca": "/private/path/to/disposable-ca.crt",
  "username": "pm01-strong",
  "password": "<disposable fixture password>",
  "otp": "<fixture's 20 lowercase ASCII hex characters>",
  "sessionTtlSeconds": 90
}
```

`otp` 与现有夹具一致：`secrets.token_hex(10)` 的字符串直接存为 Keycloak `secretData.value`，作 HmacSHA1 原文输入（不解码成 hex bytes）；周期 30 秒、6 位、look-ahead 1。Chrome 与 IdP 使用真实同宿主时钟。以下命令从仓库根目录运行；Playwright 通过既有本地 Node 模块解析（需要时由操作者设置指向已批准模块目录的 `NODE_PATH`）。

```sh
probe=evidence/stage03a-cloud/reproduction/PM-01-oa-step-up-browser
# 离线：不启动浏览器、不请求服务
node --check "$probe/browser.cjs"
node --test "$probe/browser.test.cjs"

# 仅在获准且正常沙箱可用的隔离环境，待夹具已就绪后手动运行
node "$probe/browser.cjs" --run /private/browser-settings.json
```

Chrome 无头启动，显式 `chromiumSandbox:true`、`ignoreHTTPSErrors:false`；先读 Chrome 自己的 `chrome://sandbox/`（含 Seccomp-BPF）和 `chrome://version/` 的实际启动参数，再访问应用。默认只输出脱敏 JSON，不写结果文件、HAR、截图或 trace；每次使用一次性浏览器 HOME/NSS/Profile，结束关闭和清理，夹具的启停和清理由操作者按既有批准流程负责。不要打开 Playwright/Node 调试、浏览器网络抓包或 TLS 密钥日志。只有全部断言及浏览器清理成功才输出 `PASS-LIMITED`；配置或浏览器就绪前失败输出 `BLOCKED`，其余失败输出 `FAIL`，必要时附固定的脱敏断言名。

## 断言

1. 真实 Vue 登录按钮、顶层 S256 跳转及固定回调；同一弱 OA 会话读取元数据 `200`，资料 `403/ACCESS_DENIED` 无数据；显示补做验证按钮。
2. Vue 同源空 POST 带现有标记及 CSRF，收到 `204`，无 HTTP `Location` 或新 Cookie；仅走固定 `X-OA-Step-Up-Location` 顶层导航，ACR 2 为 essential，OA Cookie 和头不进入 IdP。已有 SSO 直接进入 Keycloak OTP 表单。
3. 在原生 OTP 页**放弃**（从该页普通导航返回 OA）：未触及 OA 回调，Cookie、标记、CSRF、期限均不变，资料仍 `403`。现有 OTP 模板没有取消按钮；**不是**真实 IdP `access_denied` 或 state 消耗证明。匹配取消属于原受控 HTTP 证据，不合并计为本场景通过。
4. 新启动取得新的 state，错误 OTP 保持原生挑战且不触及 OA 回调，独立 OA 标签页仍见原绑定及 `403`。
5. 正确 OTP 触发匹配的真实回调 `303 /`，返回 OA 后页面显示任职，新 Cookie 和标记/CSRF 替换，资料 `200`。使用浏览器临时 Cookie jar 验证旧 Cookie 在原期限尚未到时的元数据／资料均 `401`，再恢复新 Cookie 验证 `200`。证明仅在试验内存保留，不输出实际 Cookie 值。
6. `expiresAtMs` 精确不变；正常等到原期限后，新 Cookie 仍在但元数据／资料均 `401`，页面清除任职并出现「重新登录」。

## 当前宿主的只读诊断

UID `1000`；`/proc/sys/user/max_user_namespaces` 为 `0`，`/proc/self/status` 显示 `NoNewPrivs: 1`、`Seccomp: 2`；`unshare --user /usr/bin/true` 退出 `1`（`Operation not permitted`）。Chrome、`certutil` 不在 PATH，默认 Node 模块搜索无法加载 Playwright；已有私有 ELF 链接探针的 Chrome 文件模式为 `0600`，不能当浏览器启动器。没有执行 Chrome、没有访问任何实例、没有修改宿主。当前执行证据只来自语法检查和 [离线测试](browser.test.cjs)。
