# 外部工具权限设计：GitHub、Cloudflare 与同类服务

状态：设计补充，尚未实现或配置平台授权。与 [目标主机加固](DESIGN.md) 共用身份分层，但两者是独立边界。本文不新增通用权限平台、审批服务或开户框架。

目标：agent 能自主完成日常任务；生产变更和权限管理保留明确授权；越权被拒绝，操作能追溯。

## 1. 授权按身份、资源、环境划分

复用实例现有可信组/受限组，不新建分层组。Unix 组不会自动成为 GitHub/Cloudflare 权限；由管理员维护一次“agent 身份 → 平台身份/凭据 → 指定资源 → 角色”的映射。远程连接以认证身份映射，不接受请求自报角色。

| 操作范围 | 可信 agent | 受限 agent | 管理员 |
|---|---|---|---|
| 指定项目的代码、Issue、CI 状态及已授权日志 | 可读 | 按任务可读 | 可读 |
| 指定 GitHub 仓库改代码、推送分支、创建及合并PR、普通测试 | 按仓库规则自主执行 | 按授予的项目角色执行 | 管理 |
| 已隔离的 Cloudflare 测试资源 | 可自主调试和更新 | 默认只读；需要交付时只给任务所需写权限 | 管理 |
| 生产发布、部署/回滚、生产 DNS 或数据变更 | 按明确的生产授权执行 | 默认不授权 | 授权/执行 |
| 凭据、成员、角色、保护规则、计费、删除项目或关键资源 | 不授权 | 不授权 | 专属 |

只读也可能泄露私有代码、日志和业务数据；只开放指定项目/资源，不授予“全账号只读”。普通任务复用项目角色，不为每个新命令增加规则。新增资源只登记资源归属；增加高风险能力才改授权。

## 2. GitHub

- **复用现有agent专用GitHub账号**，你的账号保留仓库所有权与管理权限。只邀请agent账号访问确实需要的仓库；Git提交作者名不代表认证身份，实际Git推送、CLI与插件都必须使用agent账号自己的凭据。
- 个人账号拥有的私有仓库，collaborator通常获得写权限，不能假设有“只读协作者”或“只能开PR”的角色。本设计保留agent的写入和合并能力，配合下述分支保护；只需读Git内容时可用单仓库只读deploy key。[个人仓库权限](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/repository-access-and-collaboration/permission-levels-for-a-personal-account-repository)
- `gh`使用agent自己的登录/token；Git使用agent自己的SSH key或HTTPS凭据。fine-grained PAT存在访问他人仓库的collaborator限制，不能承诺它能选择你的仓库。若实际需classic PAT，`repo`作用域覆盖该agent账号可访问的仓库，并非单仓库授权：因此严格限制账号加入的仓库、设置有效期，不附加管理权限。不能满足隔离要求时暂用补丁；确有单仓库API授权需求再考虑GitHub App，本次不建签发服务。[PAT限制](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens)
- **agent获授权仓库的常规写权限：改代码、推送工作分支、创建PR、满足仓库规则后合并PR。** 日常操作不逐次请求管理员批准。对main、release等关键分支启用必须PR、必要检查、禁止force-push/删除；agent不在绕过名单。是否要求独立审核沿用仓库规则，不额外强制每次由你审核。缺少平台强制保护时必须标明这个限制，不能声称token本身能限制分支。
- 账号权限与token作用域共同决定能力。不给仓库管理、成员管理、修改保护规则等权限；agent能合并代码不代表能改这些规则。若合并自动触发生产部署，要把该分支明确视为生产入口：在现有发布流程设置门禁，或将其纳入你明确授予的生产权限，不能把自动发布当成普通合并忽略。
- CI默认只读权限。agent可改的工作分支运行不带生产凭据的测试；生产工作流及其引用的脚本/Action同属保护对象。不能让可信工作流带着secret执行未经审核的PR代码，也不能靠可被agent改写的检查脚本证明它自己安全。
- 合并审批不自动等于部署审批。生产发布绑定已审核的commit和制品，由现有CI按明确生产授权执行；实际套餐不支持私有仓库审批门禁时，先采用管理员手动发布，不把聊天确认当成平台强制门禁。GitHub环境审核能力受仓库可见性与套餐影响。[部署审核与套餐限制](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/review-deployments)

## 3. Cloudflare

- 使用限定权限和资源的API token，不使用Global API Key，不复用管理员CLI OAuth或浏览器会话。按账号、Zone、产品及实际支持的单资源作用域授权；不同产品的权限粒度必须分别核对。[API权限目录](https://developers.cloudflare.com/fundamentals/api/reference/permissions/)
- Developer Platform目前提供Metadata Read-Only、Content Read-Only、Editor、Admin及平台/产品/资源作用域。诊断优先元数据只读；确需读取代码或数据再给内容只读；普通修改优先指定测试资源的Editor，创建/删除资源仍由管理员处理。最终以目标资源支持的权限为准。[角色与作用域](https://developers.cloudflare.com/workers/authorization/)
- 测试与生产隔离到实际资源和凭据：Worker、路由、KV、D1、R2、队列、Service Binding及第三方secret都要检查。名称叫preview/staging不代表隔离，测试代码不能连生产数据或携带生产secret。
- **能部署代码通常就能利用该程序的运行时凭据和绑定。** 即使API不能直接读取secret值，也不能据此授予任意生产代码部署权限。
- 生产Worker发布/回滚、路由与DNS变更、生产数据迁移统一走管理员批准的变更。若token只能限制到整个Zone/产品、无法限制所需记录或动作，不把该写token直接交给agent；由管理员或已受控的发布流程执行。首版不为此新建万能API代理。

## 4. 凭据与现有目标主机实现的衔接

CLI、MCP/插件、SDK、curl、Git HTTPS/SSH、浏览器均视为同一外部能力的不同入口。限制一个CLI并不能拦住持有同一凭据的其他入口；真正的边界必须是平台权限、凭据可达性和受保护执行环境。

| 入口 | 最小约束 |
|---|---|
| CLI token、OAuth登录、环境变量 | 检查实际账号及作用域；环境变量可能覆盖CLI保存的登录，禁止回退到你的个人token |
| Git HTTPS、credential helper | 使用agent身份；清除指向你个人账号的旧凭据，不能只改Git作者名 |
| Git SSH key、deploy key、转发agent | 只提供任务所需钥匙；SSH账号钥匙继承账号可达仓库，deploy key单独绑定仓库、单独撤销 |
| MCP/插件、浏览器登录 | 核对连接的真实账号与授权范围；不得通过你的现有登录绕过CLI限制 |
| Cloudflare CLI/API token | 专用低权限token、限定资源和环境；不借用管理员OAuth或Global API Key |
| CI token、secrets | 测试不带生产凭据；agent可修改的代码不能取得发布凭据 |

GitHub deploy key默认只读、无自动到期，并不随账号移除自动撤销；它不是通用CLI API凭据。[deploy key说明](https://docs.github.com/en/authentication/connecting-to-github-with-ssh/managing-deploy-keys)

- 日常低权限凭据按agent/项目/环境分开；配置目录独立，文件只对所属身份可读。高权限凭据留在agent不能读取、替换代码或借用会话的管理/发布环境。
- 当前目标主机三条工具仍按原要求以工具拥有者身份执行；**文件暂存隔离不代表远端账号隔离**。工具必须选用专门的低权限凭据/配置，不读取主账号默认HOME中的全权登录态。工具不支持独立配置且仍会借用主账号权限时，该外部能力不能宣称加固完成。
- 同一UID可读的环境变量、配置、进程、credential helper、浏览器profile和socket不能作为彼此的安全隔离。禁止把管理员凭据放到agent能借用的同UID环境，再靠提示词要求其“不使用”。
- 一级agent同样没有平台管理权。现有sudo、容器挂载、CI脚本、浏览器调试端口若能间接拿到管理员权限，必须先关闭这个入口。

## 5. 批准、审计与撤销

需要批准的操作先提交具体差异：平台、资源、环境、commit/制品摘要、操作与参数、当前版本/状态、回滚办法。管理员批准的是这个确定变更；代码、目标、参数或前置状态变化就重新批准。发起agent不能批准自己或代管理员放行；“Muse复核通过”也不自动提升其平台权限。

首版复用平台原生保护/审批和现有发布流程；缺少强制门禁的动作由管理员执行。无需新建审批服务。批量维护可以批准一个固定变更集合，不逐条询问普通命令，也不把一次批准扩成永久管理员token。

审计保留agent身份、任务/请求ID、平台主体、资源、动作、批准人（如有）、commit/版本、时间、结果和平台请求ID；不记录token、secret或完整业务内容。共享GitHub App只显示App主体时，必须另保留可信执行侧的agent关联记录，不能从平台记录猜测操作者。只记录不可被调用agent修改的服务/CI日志才构成证据；直接发给agent的token只能依赖平台提供的实际审计能力，无法可靠归属时需独立平台主体或受控执行。

凭据撤销、连续权限拒绝或受保护资源异常接入已有单一告警链；保留发送失败记录，不增加第二套巡检/告警平台。撤销必须停发新凭据、撤销仍有效的token/会话并处理已排队或运行的任务，不能只从本地组删人就称平台权限已回收。已经外泄的凭据按泄露事件轮换。

## 6. 最小落地与验收范围

第一批只选一个GitHub仓库和一组Cloudflare测试资源：配置角色与独立凭据，接入现有工具，验证以下四项；通过后复用同样的资源角色模式。

1. 日常允许操作成功；跨仓库/Zone/资源、管理操作、直接写生产被平台拒绝。分别用CLI和原始API验证，不能只测包装器。
2. agent无法拿到管理员凭据、利用生产绑定，或修改审批/发布执行器自我授权。
3. 批准的确切变更可以执行；替换commit、目标或参数不能沿用批准；日志能关联到发起agent。
4. 撤销后旧凭据和既有会话不可继续操作；失败告警实际收到。

推广到外部协作服务、云厂商和其他工具时复用“身份—指定资源—角色—生产门禁—审计”这五项，只补对应平台的权限映射，不继续增加一套通用框架。

交付边界：本次只补设计；未创建App/token、未修改GitHub/Cloudflare权限、未实现平台凭据签发或执行代理。主机代码已有的集成CI失败也不因本文补充而视为解决。
