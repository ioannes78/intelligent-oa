# PM‑01｜四组 Chrome 接手与开跑门禁

**本机可完成源码/离线检查；不是四组一键测试包。** 实际目标宿主沙箱、受信 TLS 与回环隔离须在接手端证明。自助恢复合成策略已确认，邮件专用 realm 和发信首段已通过离线接线；尚未对真实 Keycloak 或 Chrome 执行。本页不授予新宿主运行、安装、开放端口、推送或部署许可。

## Cloud 续测结果

派生候选 `a3c245c` 的第 3 组独立定向撤销已单独通过。隔离管理员仅删除目标合成 IdP 会话。真实 Chrome 验证原 OA Cookie 在到期前被拒、目标重新登录成功、独立对照原会话仍有效。

第 4 组在同一候选完成真实 Chrome 恢复与 OA 会话联测。Keycloak 与 OA/Chrome 运行在独立的仅回环网络命名空间，私有套接字只转发 OA 和 Chrome 到固定 Keycloak HTTPS；Keycloak 出站仍限于指定回环 SMTP。原生改密后，Chrome 的原 OA Cookie 在到期前读取会话与资料均返回 401，新密码和原 OTP 登录后资料返回 200。两个用例均为有限通过，正式验收仍为 0/22。

## 1. 先固定交接输入

- 从 `stage03/03-a-local` 的经授权交接提交检出，核对实际 SHA；本轮开发基点为 `dbc636ab0974491964b2408af91d150acc8faab6`，并非含本地增量的交接提交。同步前核对 Git 清单包含浏览器探针及批跑器、恢复组件及模拟测试、策略夹具、预检脚本和交接说明；源码白名单已核验。不要上传缓存、凭据、OTP 种子、证书私钥、原始日志或恢复链接。按 [交接入口](../project/HANDOVER.md#L23-L27)核交接、快照和冻结基线。
- 按 [环境恢复说明](../project/ENVIRONMENT.md#L10-L47)准备核验过的 Java 21/Maven、Keycloak 26.8.4、PostgreSQL 17.12、Node/npm、Chrome/Playwright 与 `certutil`。使用同一源码快照的 OA JAR 和 Vue；Vue 以目标精确 HTTPS issuer 重构，OA 同源托管临时静态产物。Git 不包含离线依赖缓存或历史私有构建。

## 2. 一条命令筛查离线资产，再检查目标 Chrome

从仓库根目录执行：

```sh
python3 -B scripts/dev/stage03a-pm01-chrome-preflight.py
# 仅在获准的隔离目标宿主执行，不需要 OA/IdP/数据库或测试凭据：
node evidence/stage03a-cloud/reproduction/PM-01-oa-step-up-browser/browser.cjs --host-check /absolute/path/to/chrome
```

已在本地执行：离线预检 8/8、批跑器单测 3/3、Chrome 探针离线测试 10/10、邮件与链接及恢复首段测试 30/30（运行接线为模拟，未启动 Keycloak）。恢复证据测试 13/13（含对已确认策略数值和文件摘要的核对）。前批 CLI 帮助文案遗漏显式选择提示的失败已保留，修复后复测通过。`PASS` 仅代表离线资产检查，不代表四组可执行。目标命令用独立临时 NSS/profile，只访问 Chrome 内部诊断页，证书校验不关，要求活跃沙箱和 Seccomp‑BPF、无禁用参数；`HOST-SANDBOX-PASS` 只表示该 Chrome 及其沙箱，不表示业务可达、系统级出站或 TLS 链验证完成。本机的普通用户命名空间受限，不以放宽宿主策略补齐。

## 3. 同一批次的执行顺序与差异

共用夹具：一次性合成 realm 和业务库；仅 IPv4 回环监听、批准的出站约束、非所有者运行角色；OA 与 IdP 用不同回环主机名及匹配 SAN，浏览器只向临时 NSS 导入测试 CA。配置精确回调、退出返回、签名和实时内省；升阶明确 ACR 1/ACR 2 和 OTP。开跑前核验组件版本、就绪、按批次清理；每组单独开干净浏览器会话和测试账号，恢复放最后，避免改密污染前组。第 1 组需要普通认证后允许读取／切换任职的夹具配置；第 2 组才要求普通认证 `403` 和升阶后 `200`。两组不得拿同一份强制资料 MFA 配置误跑；可用同一候选和隔离 Realm/DB，在独立 Boot 配置中分别运行。

| 顺序 | 入口 | 当前还需做什么 |
|---|---|---|
| 1 登录与选岗 | [新入口 `--login-selection`](../../evidence/stage03a-cloud/reproduction/PM-01-oa-step-up-browser/browser.cjs) | 共用夹具就绪后，以 `--login-selection /private/browser-settings.json` 运行；覆盖首次无会话、S256、合成选岗、独立读回和本地退出。目标 Chrome 未跑。 |
| 2 OA 发起升阶 | [当前升阶探针](../../evidence/stage03a-cloud/reproduction/PM-01-oa-step-up-browser/README.md#L5-L41) | 共用夹具就绪后可按说明显式运行。错/弃 OTP 不提权；正确后 Cookie/CSRF 换代，旧 Cookie 被拒，绝对期限不延长。 |
| 3 退出与撤销 | [新入口 `--provider-logout`](../../evidence/stage03a-cloud/reproduction/PM-01-oa-step-up-browser/browser.cjs) | 共享目标夹具与私有 settings，覆盖正常跨系统退出和原 Cookie 失效；`--late-oa-return` 独立验证真实 IdP 退出后延迟 OA 回跳，且新会话 Cookie、标记、CSRF 和期限不变；`--late-idp-confirmation` 验证原生迟到确认被拒，新的 OA 会话和 IdP SSO 不变；`--direct-idp-revocation` 已提供人工协作入口：由隔离管理员撤销单个目标合成 IdP 会话，探针验证原未到期 OA Cookie 被拒及重新登录；须独立保留 IdP 撤销及未受影响对照证据。 |
| 4 自助恢复 | [恢复计划与证据入口](03a-pm01-self-service-recovery-plan.md#L5-L24) | [邮件捕获和链接校验组件](../../evidence/stage03a-cloud/reproduction/PM-01-recovery/README.md)及首段验证共通过 30/30（不监听 TCP）。邮件专用 realm、原生「忘记密码」单次提交与 [首段驱动](../../evidence/stage03a-cloud/reproduction/PM-01-recovery/first_live_slice.py)已离线接通；须先批准并验证 Keycloak 的指定回环受信 TLS SMTP 出站和失败对照，再实发并校验链接，不访问邮件链接。服务端限频、定向撤销接线和 Chrome 仍须另验。 |

恢复策略已于 2027‑01‑02 在项目对话确认（仅合成试验）：链接 300 秒、每账号 60 秒最多 1 封，未知/停用统一响应、保留 MFA；仅定向撤销重置前的旧会话并核未到期 OA 旧会话被拒（`EXPLICIT-REVOKE-IDP-AND-OA`）。保留同账号新会话和其他账号会话作为对照。该确认不批准 SMTP 启动，不证明目标出站边界、运行角色或实际配置。`--recovery-seed` 输出已确认值及策略摘要，但仍留空捕获范围、独立网络边界、审计与清理三个记录；实测确认后手工补齐私有索引。`--recovery-inputs` 只读该私有脱敏索引；即使齐全也只给 `REVIEW-REQUIRED`。

目标宿主已获准且两套配置的服务已经启动时，可用[批跑器](../../evidence/stage03a-cloud/reproduction/PM-01-oa-step-up-browser/batch.py)按顺序跑已有的五个探针。`--base` 指向普通登录/选岗/退出配置，`--step-up` 指向资料 MFA 配置，均为不同的绝对路径 `0600` 私有 settings。首例失败即停止并保留未跑状态；批跑器不启动任何服务，独立撤销和自助恢复仍单列 `NOT-RUN`。

```sh
python3 -B evidence/stage03a-cloud/reproduction/PM-01-oa-step-up-browser/batch.py \
  --run-available --base /private/base.json --step-up /private/step-up.json
```

随后单独在私有终端运行 `node evidence/stage03a-cloud/reproduction/PM-01-oa-step-up-browser/browser.cjs --direct-idp-revocation /private/revocation.json`。使用专用合成账号，预先准备独立已登录对照及隔离管理工具；记录目标会话在 IdP 已撤销、对照仍有效，再在提示后仅输入 `REVOKED`。不要调用 OA 退出、改密码、撤销整账号或输入管理凭据。等待最多 60 秒，须在原 OA 和 IdP 期限前验证；探针不执行或独立证明管理动作。独立撤销不并入无人值守批跑。

**换端安排：** 将第 4 组邮件前置放在同一获准 Chrome 测试宿主，用独立一次性恢复 realm 与 SMTP 夹具；不要复用前 3 组的会话或放宽现有出站策略。核验 Keycloak 仅可连接指定 IPv4 回环 SMTP 后，先不启动 Chrome 跑真实发信、错 CA 与错证书名称三例，再做恢复策略和 Chrome 页面联测，最终作为批次最后一组。前 3 组不等 SMTP；当前批跑器并未接入第 4 组。

同一批次记录各组的实际版本和脱敏结果，未执行写 `NOT-RUN`。不导出截图/HAR/trace/令牌或恢复链接；失败和成功均销毁浏览器 profile、NSS、临时服务、realm、证书和凭据。既有 HTTP、历史浏览器与现版本 Chrome 不合并计为通过；整项验收仍 0/22。
