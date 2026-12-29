# 智能OA系统 Stage 03 新窗口交接指令 V1.0

日期：2026-12-30（北京时间）

请接手智能OA系统项目，先重新核验事实与工程基线，随后编制 Stage 03 基础平台工程化及正式开发工作方案。除非项目负责人随后明确指示，不开始 Stage 03 正式编码。

## 1. GitHub 交接基线

- 私有仓库： https://github.com/ioannes78/intelligent-oa
- 工程基线分支： `stage02c-baseline`
- 分支地址： https://github.com/ioannes78/intelligent-oa/tree/stage02c-baseline
- 固定基线提交： `231b1ed524340dbe76ea2c6ba47f459bafca3ce3`
- Git Tree： `8088f0e290892e65f3f48829a74da821c2030b39`
- 原 main HEAD（未改动）： `fb578316fe2be8b54bc372aec07e06beb9cbc729`
- Git Tag 建议名称： `stage02c-v1.0`；尚未实际创建（现有连接器未提供创建标签功能，网页仅提供创建 Release 入口，不应擅自发布）。以固定提交 SHA 作为可重复定位的 V8 版本标识，勿将标签误记为已存在。
- 共 178 个远端文件（V8 原始 177 个文件加上原 main README 的完整保留副本 docs/stage02c/original-github-readme.md）。已逐一比对路径、Git Blob SHA、字节数和文件模式。原 main README 仍原样存在于 main。
- 导入 V8 工程根目录为 Monorepo 仓库根目录，无外层 intelligent-oa 包装目录。无新增 GitHub Actions 运行、PR、Release，不修改原有仓库设置。

先用 GitHub 连接器或已授权 Git 访问核验仓库仍为私有、main 与基线分支 HEAD、提交及 tree、关键文件、当前 Actions 状态。若发生变化，先报告，不自动覆盖、合并或强推。以固定提交为工程代码和已上传证据的事实依据，不从 main 开始开发。

## 2. 已批准的两级设计基线和阶段状态

- OA-DESIGN-BL-V1.0 总体设计基线；144 项需求、14 项核心验收、12 项 ADR、18 项 TDR、12 项原 PoC、21 项工作包。
- OA-DD-BL-V1.0 详细设计基线；DEL-01—15、CF-01—08、权限矩阵及验收追踪，保持原编号及已批准范围。
- Stage 00、Stage 01、Stage 02-A、Stage 02-B 方案设计已关闭。
- Stage 02-C 经项目负责人批准采用方案 A，有条件关闭（CLOSED-CONDITIONAL）；Stage 03 条件准入，尚未正式启动。
- 当前以公司内部自用为优先，商业发行专项审查暂不推进；保持原架构、安全红线、依赖风险与真实证据的管理。不得把内部用途简化授权理解为豁免安全或生产验收。
- 原设计文件完整正文并未全部收录于此次 V8 Git 同步。若新窗口无法找到原始设计，应从本项目既有资料核对，明确缺项，不凭编号补造或声称已经复核。

## 3. 实际技术验证与版本

优先读取仓库中的 docs/stage02c/conditional-closure.md、closeout.md、host-acceptance.md、results.txt、dependency-inventory.json，及 docs/architecture/stage02c-verified.json、dependencies.json（以实际路径为准）。

- Vue 3.5.48 + Vite 8.4.5 前端，Java 21（Amazon Corretto 21.0.13.1.2）+ Maven 3.10.3 + Spring Boot 4.0.10 模块化 OA 主应用，Flowable 8.0.0，Python FastAPI 0.141.1 独立 AI Agent 与 Worker。
- PostgreSQL 17.12 + pgvector 0.8.0，Keycloak 26.8.4 + Spring Security 7.0.9，RabbitMQ 4.4.2，SeaweedFS 4.59，Tesseract 5.5.0 + Poppler OCR。
- AG01—26 综合链路 26/26 通过（合成数据、确定性模拟模型）；工程骨架回归 18/18，文件存储回归 19/19。
- Java reactor 为 19 个工程（18 个模块，其中 17 个仍为占位）；不是完整 OA 产品，不得把技术 PoC 当成已实现 144 项需求。
- 真实模型质量、OCR 泛化能力、完整业务和安全验收仍待后续实现；正式依赖锁、SBOM、安全漏洞扫描仍按计划推进。
- 本次 GitHub 基线并不包含运行环境、工具安装包、依赖缓存、数据库实例或真实业务数据。新窗口应先盘点其环境；若变化，按必要性补做环境验收，不无谓重复历史已完成 PoC。

## 4. 独立遗留门禁 C-OCI-01

当前宿主 rootless runc 实际执行失败（no cgroup mount found in mountinfo），无 Docker/Podman CLI；OCI 实际验收 BLOCKED，完整容器镜像/Compose 联调 NOT-RUN，Compose 仅静态验证通过。

该事项不阻断原生工程开发，但仍阻断容器化部署验收及生产发布。在具备 cgroup 和合规 OCI 运行环境的授权宿主上按 host-acceptance.md 实际验证，留存证据并经项目负责人确认关闭。不得绕过隔离策略或把未运行标为 PASS。

## 5. 业务及安全基线

- 通用审批与独立通用 AI Agent 双核心；组织、人员、任职、RBAC+ABAC、默认拒绝、租户隔离、动态审批人、职责分离、表单和流程版本化。
- 用章类别/类型动态配置，盖章后扫描件归档；销售及采购合同分类与动态字段/审批用章一体化。
- 付款分研发、日常、项目类；项目类必须关联一个主销售合同，研发及日常类不强制关联。销售收款、开票申请与登记，采购付款、收票登记及综合合同台账，金额占用、并发、冲正。
- AI 自动辅助审核、人工决策；智能填单候选值人工确认、原文定位、岗位审核、多轮问答、知识权限、受控草稿写入。禁止 AI 自行审批、付款、签署、盖章等正式动作。
- 不访问/上传真实业务数据，不外发敏感信息，不暴露秘密，不启动公开服务，不触发付费 CI、付费模型或新增费用，不改变仓库可见性或宿主安全策略。

## 6. 新窗口第一项任务

1. 重新核验 GitHub 基线和当前环境；报告差异与缺失设计输入。
2. 结合冻结设计、实际技术证据、21 项工作包及 P0—P3 优先级，编制《Stage 03 基础平台工程化及正式开发工作方案 V1.0》，明确第一批工作包、交付物、验收、阻断、资源与开发分支策略。
3. 推荐后续独立开发分支 stage03-foundation（尚未创建；需从已核验 V8 固定提交建立，不从 main 开始），保留 V8 基线分支。
4. 提交方案给项目负责人确认，当前不开始正式编码、不创建新分支、PR 或 Release。
5. 新窗口若获得进一步授权，按用户授权实施，不擅自扩大范围。

## 7. 备份与证据

- 原 V8 ZIP：intelligent-oa-stage02c-conditional-close-v8.zip
- SHA-256：62cc5f7d08ca7913d5940538030e900947150d5c0625aba64628f3869301b05f
- V8 已保存文件：https://chatgpt.com/library?file_id=libfile_6874d33a78bc8191b6cba62f60b68a8c&account_id=personal
- 有条件关闭确认书：https://chatgpt.com/library?file_id=libfile_7b65084abc8c8191a4ea12ba278c2dcd&account_id=personal
- V7 技术验证综合评审报告：https://chatgpt.com/library?file_id=libfile_a48316e9dc24819191f9c28d7b69f45e&account_id=personal

本次同步已进行文件名及有限静态敏感信息筛查，未发现真实凭据；这不是全面安全扫描。固定基线提交已完成，正式 Git Tag 尚待具备相应授权能力的 Git 工具补建。
