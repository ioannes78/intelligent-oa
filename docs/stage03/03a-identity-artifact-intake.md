# 03‑A 身份批制品接收

首次接收仅获授权将 OIDC 制品和浏览器从官方源下载到当前工作区；该批未安装、未执行浏览器、未启动服务、未部署或推送，未复制真实业务数据或凭据。本轮补齐私有依赖及沙箱检查见下文。Maven 依赖与浏览器归档留在 Git 外；原已签核缓存保持不动。下载不等于源码已经接入，也不代替完整供应链审计、浏览器运行验收或业务权限签核。

## OIDC 实测：依赖闭包已下载，离线编译通过

从 Maven Central 补齐 7 个 Maven 坐标（14 个 POM/JAR）；8 个文件与上游 SHA‑512 匹配，另 6 个没有该强校验旁文件，用上游 SHA‑1 作传输一致性核对。全量新增文件已记录本地 SHA‑256；SHA‑1 不作为抗篡改或独立来源认证。使用原缓存的隔离副本完成两次对照：未补件时因 starter 缺失退出 1；补件后在禁止 IPv4/IPv6 的进程树中 `test-compile` 退出 0、Java 21 生成探针测试类。未添加到 OA 主模块，未启动 IdP 或应用。Git 外增量清单 `oidc-download-01/repository-delta.json` 的 SHA‑256 为 `97dff41f7bde5bef759d521090aca79989606f5b0ef47bdb4a68b7ad88b5a57a`；复核全部 14 件的地址、长度、摘要、编译源输入一致。

## 浏览器下载

Chrome for Testing 官方 Stable `159.0.8154.112`、Linux x64、revision `1739869`，正式归档来自 [Google Cloud Storage](https://storage.googleapis.com/chrome-for-testing-public/159.0.8154.112/linux64/chrome-linux64.zip)，对象长度 `209036698` 字节。原始单连接超时，保留前缀后使用同一对象的标准 Range 续传；只接受校验一致且范围精确的响应。**已下载并完整核验**：上游对象代次 `1797461210035963`，Google Storage CRC32C `O/kYGg==` 与 MD5 `cEjC+KaOO/XJMmRaxC5TDg==` 均匹配；309 个 ZIP 成员 CRC 通过。下载归档本地 SHA‑256 `6b10f4a9d82f26bff4c2ad4884f3ff955245de7cd8c9ec0745eee485fdd2f4eb`，官方响应未提供独立发布签名或 SHA‑256。归档、取证 JSON 和日志存于 Git 外 `cft-download-01`，未解包、安装或执行。

## 浏览器运行准备：私有加载通过，沙箱仍阻断

宿主为 Linux x86‑64、UID 1000。`user.max_user_namespaces=0`。[静态 ELF 预检](../../scripts/dev/check_stage03a_chrome_archive.py) 已在最终归档上完成，不解包不执行；33 个直接 `DT_NEEDED` 中 5 个不在本机 x64 动态库缓存或归档同级目录：`libXcomposite.so.1`、`libXdamage.so.1`、`libatk-1.0.so.0`、`libatk-bridge-2.0.so.0`、`libatspi.so.0`。动态加载器路径存在；结果不证明传递依赖、动态加载或沙箱，也不承诺此宿主可以启动浏览器。之后由获准执行批核系统库、沙箱与显示/无头方式；不以 `--no-sandbox`、放宽宿主安全策略或系统安装作为默认解法。

### Debian 12 私有依赖补齐（本次）

按本轮授权，仅从 `https://deb.debian.org/debian` 下载缺项。以本机 Debian 归档 keyring 验证官方 Bookworm `InRelease`，其中 Bookworm 自动签名和稳定发行签名验证通过；复用与该签名清单大小/SHA‑256 一致的 amd64 `Packages` 索引。APT 只作模拟：六件新增，无升级或删除。下载件逐件对照索引校验大小、SHA‑256 及包名/版本/架构；仅执行 `dpkg-deb -x` 到工作区的 Git 外私有目录，无维护脚本或宿主安装。

| 组件 | 版本 | 提供项 |
|---|---|---|
| `libxcomposite1` | `1:0.4.5-1` | `libXcomposite.so.1` |
| `libxdamage1` | `1:1.1.6-1` | `libXdamage.so.1` |
| `libatk1.0-0` | `2.46.0-5` | `libatk-1.0.so.0` |
| `libatk-bridge2.0-0` | `2.46.0-5` | `libatk-bridge-2.0.so.0` |
| `libatspi2.0-0` | `2.46.0-5` | `libatspi.so.0` |
| `at-spi2-common` | `2.46.0-5` | 共用数据（`all`） |

- **链接 `PASS-LIMITED`**：Chrome ZIP 摘要复核一致。加载器以干净进程环境和显式 `--library-path` 对 Chrome 主 ELF 和归档内四个伴随 `.so` 分别执行 `--list`，5/5 成功；五个 SONAME 均解析到私有库目录。未调用浏览器主程序，不覆盖 `dlopen` 或渲染。包清单、验签元数据和链接日志留在 Git 外 `chrome-bookworm-libs.awdZJi/`，包清单 SHA‑256 为 `6ebc9c598e30a10dd119652718847a782fe6138a2b2dc272c3ab85b0058aad9d`。
- **浏览器运行 `NOT-RUN`**：宿主 `user.max_user_namespaces=0`；本机 `unshare --user /usr/bin/true` 实际返回 `Operation not permitted`，进程 `NoNewPrivs=1`。本环境未具备经验证可用的 Chrome 沙箱，不尝试禁用沙箱、setuid 改造或修改宿主策略。端到端需获准且支持 Chrome 正常沙箱的运行环境；工作区本地非浏览器联调不由该缺口一并阻断。

## 沙箱证据的离线预检

[Chrome 沙箱预检器](../../scripts/dev/stage03a-chrome-sandbox-preflight.py)只审脱敏观察，不读取当前宿主配置或执行程序。用 `--baseline` 查看以上已记录的 `BLOCKED`，不是一次新的宿主探测；`--template` 输出未填模板。换到获准并支持正常沙箱的目标后，可将该目标的脱敏 JSON 用 `--observations` 从 stdin 送入。字段一致且齐全也只表示可供人工复核，不替代实测、审批、浏览器就绪或产品验收。不要把旧宿主的观察混入新目标。退出码 `3`、`4`、`5` 分别是 `NOT-RUN`、`BLOCKED`、`INCOMPLETE`；`0` 只表示模板已输出或材料可供人审，请同时看输出状态。

## 验收先后

1. 官方来源与固定版本：Maven Central 的 Spring Boot 4.0.10 / Spring Security 7.0.9 当前依赖闭包；Chrome for Testing 官方稳定版元数据及精确 Linux x64 平台归档，只下完整测试浏览器，不下额外驱动或自动化工具。
2. 最小制品验收：Maven 按 POM 依赖关系核增量文件、核上游可用校验值、记录本地 SHA‑256；用私有缓存复跑 `-o test-compile`。浏览器核来源、长度、对象校验值与 ZIP 结构，并记录本地 SHA‑256；归档可读不代表已有可用沙箱或依赖。
3. 下一步核 [同源服务端接线](03a-oidc-browser-bridge.md)，遵循[身份批与运行许可](03a-final-acceptance.md)。浏览器解包和执行、真实登录、MFA、重置、注销/撤销，及 OA/IdP/PostgreSQL 启动不从下载授权推定。目录、治理、审计的正式授权签核仍独立；产品 22 项与 `C-OCI-01` 不变。
