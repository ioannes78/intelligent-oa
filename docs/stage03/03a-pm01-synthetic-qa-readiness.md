# 03‑A PM‑01｜合成身份 QA 就绪清单

**结论：可以离线预检，不能在当前工作区开始端到端。** 现有宿主的正常 Chrome 沙箱未获证实，真实浏览器升阶 `NOT-RUN`；自助恢复的隔离捕获通道和恢复策略均未确认，自助恢复 `NOT-RUN`。两条线分别放行，不相互等待。本页仅准备合成验证；不启动服务、不安装制品、不更改安全策略，不要求提供私有业务数据、真实账号或历史企业签核。原[正式 QA 矩阵](03a-qa-evidence.md) **0/22、22 项 `NOT-RUN`**；`C-OCI-01 BLOCKED` 不变。

## 可复用证据，不重复计为通过

| 既有证据 | 能证明／不能证明 |
|---|---|
| [Cloud 浏览器切片](03a-cloud-integration.md#已完成的-cloud-技术切片)与[真实 Chrome MFA](03a-cloud-integration.md#并行增量) | 其他已获准 Cloud 环境曾有限验证登录、选岗、绝对到期、本地/跨系统退出及新登录双因素；不能证明当前宿主沙箱可用，也不能证明 OA 发起升阶。 |
| [OA 升阶 10/10](03a-pm01-oa-step-up-result.md#验证) | 真实 OA／Keycloak／PostgreSQL 的受控 HTTPS `PASS-LIMITED`，含真实 IdP `access_denied`、错误/正确 OTP、Cookie 替换和原期限；客户端不是浏览器。[浏览器复跑探针](../../evidence/stage03a-cloud/reproduction/PM-01-oa-step-up-browser/README.md) 尚无端到端结果。 |
| [生命周期实测](03a-pm01-native-lifecycle-result.md#已实测管理员辅助恢复) | 管理员辅助换密不自动使旧令牌失效。后续独立 Keycloak 定向撤销 `3/3 PASS-LIMITED`，保留同账号新会话和另一账号会话；不代表原批失败被覆盖，也不代表自助恢复已接通或自动撤销。 |

## 开跑门槛：只确认合成环境与策略

1. **共同夹具：** 在有明确运行许可的目标环境，复用同一快照的 Java 21 OA JAR 与同源 Vue 静态构建、已核验的 Keycloak 26.8.4 与 PostgreSQL 17.12。只用一次性单节点 OA、合成 realm 和独立合成库；按目标版本迁移，使用非库所有者运行角色。最少一个活动合成账号（密码和 OTP、已登记的稳定 subject、至少一个可见任职）、一个独立会话对照账号；恢复再准备一个停用槽位和一个未注册地址。都使用预置合成数据，不借现网、人事主档、生产凭据或真实邮箱。所有监听仅回环，禁止公网及非白名单出站；精确配置 issuer→租户、client、回调及退出返回，核授权码/S256、固定签名验证和同令牌的实时内省。应用和 IdP 用不同主机名，例如 OA `https://localhost:3443`、IdP `https://127.0.0.1:3543/realms/pm01-synthetic`；证书 SAN 各自匹配，仅改端口不足以隔离 Cookie。服务和客户端保留 TLS 校验；测试 CA 只进入一次性信任配置。制品与版本核对见[环境恢复说明](../project/ENVIRONMENT.md#L25-L47)和[身份制品记录](03a-identity-artifact-intake.md)。
2. **浏览器线：** 当前有加载通过的历史记录，但 `user.max_user_namespaces=0`、普通用户命名空间创建被拒，正常沙箱仍未确认。须先得到获准目标、运行身份、固定 Chrome/Playwright 与 `certutil` 的可用性及该目标的沙箱观察；由 Chrome 自身诊断和实际参数确认沙箱（含 Seccomp-BPF），浏览器仅信任临时 NSS 中的测试 CA。不得改宿主政策、禁用沙箱或忽略证书错误；Playwright 请求过滤不是出站边界证明。仅在隔离配置显式打开浏览器桥、资料 MFA、升阶，Keycloak 默认 ACR 1、升阶目标 ACR 2（`pwd`、`otp` 分属独立因子并有可信 `auth_time`）；用固定 issuer 构建 Vue。按[探针说明](../../evidence/stage03a-cloud/reproduction/PM-01-oa-step-up-browser/README.md)核对端点、私有 `0600` 设置及版本。若测绝对期限，可用 OA 90 秒、IdP 令牌 420 秒、MFA 证据最大年龄 120 秒的试验配置，确保其他期限覆盖测试窗口；不快进时钟、不外推生产期限。
3. **恢复线：** [合成恢复方案](03a-pm01-self-service-recovery-plan.md#开跑前一次确认)的**通道与策略须分别经人工确认**。通道仅允许受信 TLS 到指定 IPv4 回环端点的内存 SMTP 捕获器，限定预设 `.invalid` 地址，不转发、不投递、不落盘、不启用邮箱 Web UI；开跑前还需证明其他目标不可达。不得放松现有全出站禁令来临时跑通。策略只需合成运行范围、负责/审计核验角色、一次性链接有效期、限频、未知/停用账号相同的对外响应、保留 MFA 与旧会话处理。不预设重置即撤销；[并行预检](03a-parallel-preflight.md#L11-L15)中的 5 分钟、每账号每 60 秒最多一封及定向撤销旧会话是未批准的建议。任何一项未确认，不启动捕获器，不启用恢复入口。

## 最小用例与可观察的预期

| 顺序 | 操作与通过条件 | 证据范围 |
|---|---|---|
| 浏览器·登录和基础会话 | Vue 发起真实 S256 登录，固定回调成功；选岗后独立读回并核对预置任职及最小投影。在单因素会话中，元数据 `200`、受保护资料 `403` 且无数据，页面提示额外验证。 | [登录/选岗历史复跑](../../evidence/stage03a-cloud/reproduction/oidc-trial/browser.cjs)和[升阶探针](../../evidence/stage03a-cloud/reproduction/PM-01-oa-step-up-browser/README.md#断言)分项记录；后者不替代完整选岗复跑。 |
| 浏览器·OA 发起升阶 | 同源 POST 发出当前会话标记及 CSRF；返回空 `204`，不设新 Cookie，只接受固定的 IdP 顶层导航。已有 SSO 仅提示 OTP，OA Cookie/头不进入 IdP。放弃 OTP（普通导航返回 OA）与输错 OTP 分别不触发回调、不轮换、不提升权限；正确 OTP 后匹配回调，Cookie、标记、CSRF 换代，资料 `200`。原会话在原期限前用旧 Cookie 请求即 `401`；新会话的绝对截止须完全不变，到原期限后也 `401`，页面清除任职并提示重新登录。 | 使用专用升阶探针；浏览器「放弃」不是提供方 `access_denied`，后者单列历史受控 HTTPS 证据。 |
| 浏览器·退出和撤销 | 分别记录 OA 本地退出和经已登记返回地址的跨系统退出。核原 OA 会话读写拒绝，另一独立会话仍可用；迟到的旧回跳不得影响新登录。另用 IdP 对目标合成会话执行适用的撤销，在不先做 OA 退出的情况下确认未到期原令牌实时内省已失效、原 OA 会话保护读写被拒且无业务写入。 | [退出往返实测](03a-pm01-native-oa-logout-result.md)、[Cloud 浏览器切片](03a-cloud-integration.md#已完成的-cloud-技术切片)、[生命周期撤销](03a-pm01-native-lifecycle-result.md#L5-L12)各有边界；不把退出、撤销或自然到期混作同一结果。 |
| 恢复·申请和使用 | 在 Keycloak 原生页面申请；活动合成主体仅按已批准限频生成预期信件，未知/停用主体不获有效链接且对外响应一致。有效单次链接只进固定 HTTPS realm；旧密码失败、新密码在干净会话成功；独立过期链接及已用链接均不得再改密，原 MFA 保留。 | 确认通道及策略后按[恢复试验顺序](03a-pm01-self-service-recovery-plan.md#最小实测顺序)执行；实际浏览器邮件链接导航另标，受控 HTTP 不算浏览器通过。 |
| 恢复·旧会话和审计 | 重置前保留合成旧会话作对照；记录仅改密与显式撤销的分别结果，按已确认策略检查实时内省、未到期旧 OA 会话拒绝（若策略要求）及同账号新会话、另一账号不误伤。只核恢复请求、凭据更新和实际撤销的审计关联与作用范围。 | 不把管理员辅助恢复、恢复模板或空报告作为自助恢复通过。 |

对照既有 [QA‑IAM‑01／03、QA‑SEC‑03／06](03a-qa-evidence.md#L50-L60)记录适用切片，不新增 QA 或修改冻结标准；账号停用后既有会话及代理执行、任职生命周期联动、正式时限和其他未覆盖项不从本清单推定通过。

## 退出及留证

- **何时停止：** 缺授权、沙箱、TLS、回环隔离、恢复通道或策略，立即结束受影响线的预检，门槛记 `BLOCKED`、未执行用例记 `NOT-RUN`；运行后断言不符记 `FAIL`，不把后续重跑覆盖原失败。为每次尝试设时限，停止该批资源；同因连续两次失败，保留原因及恢复条件，不改策略求通过。不得用模板退出码冒充用例通过：浏览器探针只有实测断言和浏览器清理均成功才报 `PASS-LIMITED`（退出 `0`），`1` 看 `BLOCKED`／`FAIL` 状态，`2` 为未正确显式调用。恢复预检齐备也只到 `REVIEW-REQUIRED`；[沙箱预检](03a-identity-artifact-intake.md#沙箱证据的离线预检)也只是材料审阅。
- **每次留证：** 日期/时间带时区、运行记录标识和证据位置、源码快照及 OA/Vue/浏览器/探针版本或 SHA‑256、脱敏配置摘要（受信 TLS、沙箱、回环边界及期限）、合成主体别名、各用例预期/实测状态码及断言、撤销/到期时间先后和审计关联、退出码与清理结论。只存脱敏 JSON 或摘要；不输出口令、OTP 种子、Cookie、令牌、一次性链接、邮件正文或私钥；不启用截图、HAR、trace、网络调试或详细请求日志。需要输入时只记录技术决定和脱敏引用，不索取私有业务数据。
- **退出清理：** 正常、失败、取消都关闭该批浏览器和探针，复核临时 profile/NSS 已清理。获准操作者停止该批 OA、IdP、数据库及适用捕获器，核监听已关闭、合成库/realm、捕获内容、临时配置/证书/凭据已销毁；不动共享资产。未证明清理不得给整批 `PASS-LIMITED`。不同源码的证据不得合成同一通过结论。

### 本轮可执行的离线入口（仓库根目录）

```sh
probe=evidence/stage03a-cloud/reproduction/PM-01-oa-step-up-browser
node --check "$probe/browser.cjs"
node --test "$probe/browser.test.cjs"
python3 -B scripts/dev/stage03a-pm01-recovery-evidence.py --inputs-preview
python3 -B scripts/dev/stage03a-pm01-recovery-evidence.py --preview
```

这些入口不启动 OA、Keycloak、数据库、捕获器或浏览器。真实浏览器命令仅由获准操作者在门槛齐备、隔离实例已就绪后，按[复跑说明](../../evidence/stage03a-cloud/reproduction/PM-01-oa-step-up-browser/README.md#用法)另行执行；不运行历史启动脚本代替当前候选。
