# docs — 文档索引 / index

> 中文 | [English](./README.en.md)

[网站、游戏与服务账号保险库](./PASSWORD-VAULT.md)：加密保存、单条 Agent 授权和安全传输要求。

2026-10-26 [运行日志与便捷运维](./RUNTIME-LOGS.md) 已随 v0.5.0 单次上线：本批实现及验收 **6/6**；完整前端补验 73/73，后端/race/集成/Docker 通过。BuildWorld #11 / 1127 6/6 阶段、83.35 秒。真实登录、Web/原生 SSH、文件、监控、旧日志与业务数据保留通过，测试残留已清理。原 mini 清单保持 12/12。

[原生 SSH/SFTP 入口](./NATIVE-SSH.md)：2222、平台身份、主机搜索选择、中转终端与文件传输、共享授权/复核/审计已发布。v0.5.0 验收见[当前交付](./RUNTIME-LOGS.md)。

[mini 稳定版验收](./MINI-ACCEPTANCE.md)：12/12 已验收，列明源码、实际结果、报告和限制。下列企业条目保留历史设计记录，其中旧 42 组门禁已失效。

[当前产品范围](./PRODUCT-SCOPE.md)：中小公司单机 mini SSH 跳板机，少依赖、易用、安全高效。以 S01–S12 收尾；下列企业扩展条目是已有能力/历史研究，不再自动构成待办，旧 42 组门禁已被用户修正覆盖。

[项目 UI 技能与设计方向](./UI-DESIGN.md)：固定来源的项目级 oil-ui、紧凑运维导航与双语/窄屏用例。Web 改版及本批维护已验收，见[进度](./PROGRESS.md)。

已撤回本批尚未验收的 PDF/邮件报表、报表调度与长期统计仓库扩展；保留原有统计/CSV，不增加 mini 运行和维护负担。SSH 作业与执行计划的[加密历史](./EXECUTION-HISTORY.md)仍保留，并纳入单机升级预检和备份恢复。

[Windows/数据库账号 PAM](./ACCOUNT-PAM.md)：Windows 本机账号、四类原生数据库、纳管、批量/周期改密与恢复、中英 Web、CLI/SDK 和统一验证用例；E18 实现待验，尚未运行验证。

[AI 助手与对话审计](./AI-ASSISTANT.md)：组织模型配置/只写密钥、平台权限、原生 HTTPS、对话回执/修订、撤权取消、加密历史及归档、中英 Web、CLI/SDK 和用例已编写。E34 实现待验，仍须全部 42 组就绪后统一验证。

[交互 SSH 可信提交目录](./INTERACTIVE-DIRECTORIES.md)已编写原生私有帧、内核 cwd/输入队列证明、一次性租约、审批重测、共享控制者和加密审计，并与批量/模板/计划/Playbook 目录链路共同组成 E14。代码、Testify 与既有原生/中英浏览器入口已编写，未执行；该历史企业版扩展被明确要求后单独验证。

[全局组织汇总](./GLOBAL-ORGANIZATIONS.md)已编写独立全局只读权限、跨组织库存/缓存监控/活动计数、中英 Web、CLI/SDK、撤权/并发/重开及既有主备接管用例。E08 实现待验；仍等待全部 42 组编写完成后统一验证。

[登录短信 MFA](./SMS-MFA.md)已编写原生平台通道、首次/个人绑定、强制策略、一次性能力、限流/加密、TOTP/RADIUS/复核贯通、中英 Web、CLI/SDK 和用例。E06 实现待验；未运行测试、构建、浏览器或 Docker，历史 42 组门禁已由当前 mini 发布清单取代。

[原生云短信与企业机器人](./NATIVE-NOTIFICATIONS.md)已编写三类云短信、CMPP 2.0、四类群机器人、配置幂等/秘密隔离、中英 Web、CLI/SDK、协议/权限/重开及浏览器用例，E22 实现待验。复用既有 TLS/CONNECT 夹具与临时组织，仅保留必要截图并重复清理；未执行验证。E06 见独立短信 MFA 文档。

[企业扫码登录](./ENTERPRISE-LOGIN.md)：企微、钉钉、飞书/Lark 原生协议、企业/成员校验、MFA/复核/审计、中英管理与 CLI/SDK；代码和用例已编写，E05 实现待验，真实租户与手机扫码尚未验证。

[多身份源与目录同步](./IDENTITY-SOURCES.md)已编写具名 LDAP/OIDC/CAS/SAML、独立加密/回调/凭据撤销、LDAP 完整采集、组/组织映射、计划/重试/中止、中英 Web、CLI/SDK 与用例；E04 实现待验，未启动验证。

[录像外部存储](./REPLAY-STORAGE.md)：对象后端、生命周期/排空、归档/重试、鉴权回放、本地清理、缓存/备份、中英 Web、CLI/SDK 和用例已编写；E35 实现待验，未执行验证。

[交付进度与固定验收清单](./PROGRESS.md)：SSH 稳定版和完整功能基线分别计数，记录本次增量、未验证改动、剩余缺口及统一验收门禁。

[平台公告](./ANNOUNCEMENTS.md)：中英纯文本、草稿/定时发布、置顶、逐修订已读、系统管理权限、加密持久化及 Web/CLI/SDK；源码与用例已写，等待全量功能实现后的统一验证。

[组织标签](./LABELS.md)：统一目录、资产/节点继承、筛选、组织权限和审计、加密持久化及 Web/CLI/SDK；源码和用例已写，等待统一验证。

[SSH 用户证书](./SSH-CERTIFICATES.md)：内置 CA/OpenBao、短期证书、账号/网关认证、两步 CA 轮换、权限、审计、Web/CLI/SDK；源码及用例待统一验证。

[SSH 账号连接性检测](./ACCOUNT-CHECKS.md)：已保存密码/密钥的手动和独立周期认证、逐账号结果、显式重试、安全通知及备份保留。

[SSH 执行工作区](./SSH-WORKSPACES.md)：原生 Linux helper 的目录树文件限制与 Web/CLI 入口。新增[受控执行目录](./EXECUTION-DIRECTORIES.md)：单命令作业的真实起始目录、精确/子树/正则规则和审批绑定；交互原生证明见上方新增说明，尚未统一验证。

[软件更新与原生制品](./UPDATES.md)：正式稳定版检查、自动检查策略、平台权限/修订/回执、下载与归档校验及六平台 Release 打包。

[升级前排空](./SERVICE-MAINTENANCE.md)：单机 Web/CLI 控制、跨组织活动计数、新操作门禁、已获准工作完成、取消与进程实例绑定。

[单机受控安装](./INSTALLATION.md)：加密快照、离线预检、首次启动健康与业务门禁、放行前回滚和旧服务恢复；放行后保留新数据。新增[单机定时安装](./INSTALLATION-SCHEDULE.md)与受控停机；新增[自动准备与窗口安装](./AUTOMATIC-UPDATES.md)；历史版本迁移验收仍待完成。

[单机整站加密备份](./BACKUP.md)：原生 CLI、停机互斥、Vault key 封装、完整性预检、幂等导入、保留旧数据及中断恢复；已通过统一验证。

[SSH 稳定版范围](./SSH-FIRST.md)：单机少依赖、SSH 优先、更新保数、整站备份恢复、敏感命令审核和目录限制；区分现有实现与待验收缺口，复杂企业扩展后续按需补齐。

[资产发现与同步](./ASSET-DISCOVERY.md)：LAN、AWS 国际区/中国区、阿里云 ECS、腾讯云 CVM 清单、仅写云凭据、同步策略、SSH 指纹预览纳管、定时和组织权限。HA 基础模式及其他云平台边界见文档。

[品牌外观](./BRANDING.md)：中英标题、主题、LOGO/图标/登录图片、页脚、全局权限及审计、CLI 和 HA 持久化。

[SSH 监控历史](./MONITOR-HISTORY.md)：加密小时分段、七天分钟记录、当前绑定与授权、Web 曲线和原生 CLI。

[BuildWorld 内网 macOS 单机部署](./BUILDWORLD.md)：默认 `Jenkinsfile_mac_single`、同端口静态网页、launchd、健康检查和回滚。

平台本地密码策略、历史与有效期、受限改密、独立授权的密码/TOTP 恢复接入 Web/CLI/SDK，支持 v3 用户文档接管；见[密码安全](./PASSWORD-SECURITY.md)。企业版扩展属于历史范围，见[当前产品范围](./PRODUCT-SCOPE.md)。

平台身份编辑、到期、归档恢复、撤销凭证、原子批量变更和元数据审计接入 Web/CLI/SDK，见[用户生命周期](./USERS.md)。企业版扩展属于历史范围，见[当前产品范围](./PRODUCT-SCOPE.md)。

原生 PAP RADIUS 主登录、双向 TLS、多轮挑战和统一附加因子接入 Web/CLI/SDK，保留本地 MFA 与平台登录审批；见 [RADIUS 认证](./RADIUS.md)。企业版扩展属于历史范围，见[当前产品范围](./PRODUCT-SCOPE.md)。

Go 原生 Playbook 支持工作空间版本、组织发布、源码快照、顺序 SSH 模块、条件/循环/重试、持久化恢复和 Web/CLI/SDK；见[原生 Playbook](./PLAYBOOKS.md)。完整 Ansible 和企业版整体仍在进行。

SSH 命令计划支持五段 cron、显式时区、夏令时、错过触发策略、预览、版本编辑和变更审计，并提供完整 Ops CLI；见[日历调度](./SCHEDULING.md)。

库存、审计来源、UTC 日趋势、当前权限及带摘要回执的 CSV 见[运营报表](./REPORTS.md)。

全局认证、MFA、会话签发、原生复核、CSV 和独立平台通知见[平台登录审计](./LOGIN-AUDIT.md)。

真实 SSH 探测的阈值/离线/无数据规则、静默、确认、恢复和通知见[监控告警](./MONITOR-ALERTS.md)。

站内信、邮件、Webhook、自定义短信、联系方式验证和送达恢复见[通知中心](./NOTIFICATIONS.md)。

发布申请范围、1–5 级审批、调整重审、限时授权、撤销和 Web/CLI 见[访问授权工单](./ACCESS-TICKETS.md)。

多主机 SSH 密码/密钥轮换、每周计划、特权账号、逐项结果及恢复见[账号改密计划](./ROTATION-PLANS.md)。

[固定密码计划与幂等保存](./FIXED-PASSWORDS.md)：独立权限、只写输入、保存去重、运行快照和恢复。

[SSH 改密单项与批量重试](./ROTATION-RETRIES.md)：成功项不重做、别名合并、来源占用、当前版本确认和关联审计。

[SSH 生成密码策略](./SSH-PASSWORD-POLICY.md)：组织级长度/字符/排除规则、共享账号约束合并、Web/CLI、幂等回执与加密持久化。

SSH 弱密码、凭据复用、超期与使用风险、处置和周期检测见[账号风险](./ACCOUNT-RISKS.md)。

CSV/XLSX 多主机新增/更新、原子提交、幂等回执与 Web/CLI 见[账号凭据导入](./ACCOUNT-IMPORT.md)。

远端 Linux 普通账号的原生创建、停用、恢复、保留目录删除及显式恢复见 [远端账号生命周期](./REMOTE-ACCOUNTS.md)。

独立加密的具名 SSH 凭据、发现记录关联、授权和七天轮换见 [SSH 多账号托管](./MANAGED-ACCOUNTS.md)。

原生 Linux 账号收集、审批、确认状态、元数据保护与 CLI 见 [账号收集](./ACCOUNT-DISCOVERY.md)。

间隔计划、逐轮审批隔离、暂停取消、凭据轮换兼容及加密运行归档见[计划账号收集](./SCHEDULED-ACCOUNT-DISCOVERY.md)。

独立 RDP 实时只读监看、观看者审计、CLI 截图和权限边界见 [RDP 实时监看](./RDP-LIVE-MONITOR.md)。

指定平台用户的只读分享、输入接管、踢出和协作审计见 [终端会话协作](./SESSION-SHARING.md)。

终端与 RDP 的统一空闲/最大时长、水印、权限及持久化见 [交互会话安全](./SESSION-SECURITY.md)。

[Docker 纯净验证与并行调试](./DOCKER-QA.md) · [性能与打包基线](./PERFORMANCE.md)

活动 SSH / Telnet / Kubernetes 终端的只读监看、独立权限、审计与持续授权见 [在线终端监看](./LIVE-SESSIONS.md)。

SSH 远程工具检测、安装与 Agent 运维的范围和接入状态见 [远程工具](./HOST-PLUGINS.md)。

原生 Go 组件的构建、封禁持久恢复、内核健康和状态边界见 [原生主机恢复](./HOST-AGENT.md)。

RDP 新增 Go 原生桌面连接、Web 键鼠与 Unicode 文字、平台身份 CLI 截图、独立复核、通道策略、加密图形回放和显式文本剪贴板。实际 Windows NLA 与完整企业高清桌面仍待验收，见 [RDP](./RDP.md)。

Telnet 原生终端、登录提示、TLS/网关、授权复核及协议边界见 [Telnet](./TELNET.md)。

Kubernetes 资产、Pod/容器终端、平台身份 CLI、TLS/网关、授权复核和录像见 [Kubernetes](./KUBERNETES.md)。

Redis/MongoDB 的原生协议、JSON 命令、TLS、只读与审计边界见 [NoSQL](./NOSQL.md)。

ClickHouse HTTPS、类型参数、服务端只读、取消及不确定写入边界见 [ClickHouse](./CLICKHOUSE.md)。

SQL Server 的原生 TDS、参数绑定、多结果集、只读限制及服务端事务边界见 [SQL Server](./SQLSERVER.md)。

MySQL 与 MariaDB 原生访问、TLS、参数查询、自动提交及复核审计见 [MySQL/MariaDB](./MYSQL.md)。

PostgreSQL 原生数据库访问、参数查询、SQL 复核和审计已接入。 [PostgreSQL](./POSTGRESQL.md).

组织通过 `X-JMS-ORG`、浏览器切换和 Agent CLI 选择隔离资源、角色与运维审计，支持单机存储和 PostgreSQL 单活 HA。详见 [组织隔离](./ORGANIZATIONS.md)；企业版扩展属于历史范围，见[当前产品范围](./PRODUCT-SCOPE.md)。

平台登录审批与站内通知已接入：认证后等待、原来源一次性兑换、加密持久化及 PostgreSQL 单活 HA。详见 [平台登录复核](./PLATFORM-LOGIN-REVIEWS.md)；企业版扩展属于历史范围，见[当前产品范围](./PRODUCT-SCOPE.md)。

来源、每周时段及执行通道限制支持单机和单活 HA，详见 [访问策略](./ACCESS-POLICIES.md)；完整企业版对齐仍在推进。

SSH 密钥安装、验证后轮换、显式启用的七天计划及持久化阶段恢复见 [SSH 密钥轮换](./SSH-KEY-ROTATION.md)。

目标资产与网关现支持导入 SSH 私钥：输入只写、保管库加密、公钥指纹及验证后恢复历史版本。密码轮换仍按密码凭据调度，详见 [SSH 私钥](./SSHKEYS.md)。

操作者可登记个人公钥免密登录 2222 原生入口：探测与签名分离、进程内签发会话、需 MFA 的账号仍走密码加验证码，详见 [操作者 SSH 公钥登录](./SSH-LOGIN-KEYS.md)。

SSH 网关现支持最多三跳，监控、Web SSH、CLI、SFTP、任务和改密共用逐跳指纹校验连接。配置与加密凭据支持单机及 PostgreSQL 单活 HA，详见 [SSH 网关](./GATEWAYS.md)。完整企业版对齐仍在推进。

Passkey 注册、设备验证登录、本地 MFA、撤销与 HA 恢复见 [Passkey](./PASSKEY.md)。

SAML 签名断言、浏览器绑定、本地 MFA、SP 身份加密和配置审计见 [SAML](./SAML.md)；其余协议配置及生产 IdP 对接仍待完成。

## 中文

| 文档 | 说明 |
|---|---|
| [PLAN.md](./PLAN.md) | 总体规划：范围、竞品口径、技术栈、架构、阶段路线（范围争议以它为准） |
| [BASELINE.md](./BASELINE.md) | JumpServer 社区版功能基线调研快照（需求来源） |
| [WEBSSH.md](./WEBSSH.md) | Web SSH、Agent CLI 与会话录像当前能力和安全边界 |
| [JOBS.md](./JOBS.md) | SSH 作业、批量/模板/定时计划、Agent exec、命令复核与审计 |
| [EXECUTION-HISTORY.md](./EXECUTION-HISTORY.md) | 内置 SQLite / PostgreSQL 加密作业与 Playbook 历史、持久化重试去重 |
| [TESTING.md](./TESTING.md) | Testify、PostgreSQL/HA、race 与浏览器端到端统一验证 |
| [ACCESS-REVIEWS.md](./ACCESS-REVIEWS.md) | SSH 登录复核配置、一次性许可、API 与边界 |
| [COMMAND-FILTERS.md](./COMMAND-FILTERS.md) | SSH 命令过滤规则、优先级、PTY 执行和解析边界 |
| [SFTP.md](./SFTP.md) | SSH 文件管理器、传输接口、授权与审计边界 |
| [AUTH.md](./AUTH.md) | 本地用户认证、初始化与当前授权边界 |
| [RBAC.md](./RBAC.md) | 系统角色、权限委派、用户/组绑定及变更审计 |
| [OIDC.md](./OIDC.md) | OIDC 统一登录、受控建号、本地 MFA 与身份源停用 |
| [LDAP.md](./LDAP.md) | LDAP/AD 安全目录登录、受控建号、MFA 与身份源停用 |
| [CAS.md](./CAS.md) | CAS 2/3 服务票据、浏览器绑定、本地 MFA 和配置审计 |
| [SSHMONITOR.md](./SSHMONITOR.md) | SSH 主机监控指标、采集方式与权限边界 |
| [PASSWORD-ROTATION.md](./PASSWORD-ROTATION.md) | SSH 账号每 7 天密码轮换、凭据保护与单机验收边界 |
| [CLUSTER-HA.md](./CLUSTER-HA.md) | PostgreSQL 单活热备、共享存储配置、健康探针与验收边界 |

## English

| Doc | Purpose |
|---|---|
| [PLAN.en.md](./PLAN.en.md) | Master plan: scope, competitor statement, stack, architecture, roadmap (authoritative for scope) |
| [BASELINE.en.md](./BASELINE.en.md) | Research snapshot of the JumpServer Community feature baseline (requirement source) |
| [WEBSSH.en.md](./WEBSSH.en.md) | Current Web SSH, agent CLI, recording, and security boundaries |
| [JOBS.en.md](./JOBS.en.md) | SSH jobs, batches/templates/schedules, Agent exec, reviews, and audits |
| [EXECUTION-HISTORY.en.md](./EXECUTION-HISTORY.en.md) | Embedded SQLite / PostgreSQL encrypted job and Playbook history and durable deduplication |
| [TESTING.en.md](./TESTING.en.md) | Unified Testify, PostgreSQL/HA, race, and browser verification |
| [ACCESS-REVIEWS.en.md](./ACCESS-REVIEWS.en.md) | SSH login review policy, one-time permits, API, and limits |
| [COMMAND-FILTERS.en.md](./COMMAND-FILTERS.en.md) | SSH command-filter rules, priority, PTY enforcement, and parser limits |
| [SFTP.en.md](./SFTP.en.md) | SSH file manager, transfer API, grants, and audit boundaries |
| [AUTH.en.md](./AUTH.en.md) | Local user authentication, bootstrap, and current authorization boundary |
| [RBAC.en.md](./RBAC.en.md) | System roles, delegated permissions, user/group bindings, and change audit |
| [OIDC.en.md](./OIDC.en.md) | OIDC SSO, controlled provisioning, local MFA, and provider disablement |
| [LDAP.en.md](./LDAP.en.md) | LDAP/AD directory login, controlled provisioning, MFA, and disablement |
| [CAS.en.md](./CAS.en.md) | CAS 2/3 tickets, browser binding, local MFA, and audits |
| [SSHMONITOR.en.md](./SSHMONITOR.en.md) | SSH host metrics, collection, and access boundaries |
| [PASSWORD-ROTATION.en.md](./PASSWORD-ROTATION.en.md) | Seven-day SSH password rotation, credential protection, and standalone acceptance boundary |
| [CLUSTER-HA.en.md](./CLUSTER-HA.en.md) | PostgreSQL active/standby, shared storage, health probes, and acceptance boundary |

仓库根目录另有 `AGENTS.md` / `AGENTS.zh.md`（AI agent 工作约定）与 `README.md` / `README.en.md`（快速开始）。

[Agent 事件与集中审计](./AGENT-EVENTS.md)

[systemd 原生 Agent 守护](./AGENT-SYSTEMD.md)
