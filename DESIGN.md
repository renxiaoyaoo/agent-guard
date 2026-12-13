# 实施设计：单一边界、单一告警、单一审计

## 范围与边界

复用实例现有可信组、受限组。主组和附加组都参与判断；新受限账号主组设为受限组即可继承 SSH 与 sudo 限制；开户基线同时指定固定登录 shell（下述原因），不改逐账号的权限规则。管理账号必须先退出受限组。双重组成员在 broker 中拒绝执行，避免权限归类不清。

原系统的 Unix 权限是第一边界：受限用户不得通过组、ACL、sudo、Docker socket、可写脚本/父目录、可执行服务配置、既有进程或网络控制接口获得额外权限。ForceCommand 只约束入站 SSH；不能撤销 cron、systemd、旧进程或已建立的连接。发现旁路先关闭系统入口，不向命令解析器无限堆例外。

文件权限修改限于批准对象；不递归 chmod/chown，不创建 chmod shim，不新增分层组。管理员仍拥有完整管理权，因此不是防管理员作恶的模型。

外部GitHub、Cloudflare及同类平台的凭据和资源权限见 [外部工具权限设计](EXTERNAL-TOOLS.md)。本机组、sudo及文件隔离不会自动限制远端账号权限；当前代码尚未实现该平台授权层。

## Docker：已接受的安全修正

`safe-docker` 默认拒绝所有请求（rootless实例开关默认关闭），组级 sudo 仅允许无参数调用该拒绝入口。移除可信 agent 的 Docker 组成员资格，并清除旧进程中的组资格。Docker 的 rootful API 可经容器执行、文件复制、volume driver、plugin、build/Compose 等获得主机能力；单纯拦 `--privileged` 和几个挂载路径不构成完整边界。

恢复普通开发 Docker 能力的建议方案：**每个需要 Docker 的 agent 使用其自身 UID 的专用 rootless daemon**，数据/运行目录为其独占的 0700 目录；不以管理账号或拥有敏感数据的共享 UID 启动。这样新操作不需要逐条增加 sudo 规则。rootless 的权限上限仍是宿主 UID 的文件和网络权限，不等于完整沙箱；受保护树必须对该 UID 不可写，敏感数据不可读。要阻止任意递归 chmod，该 UID 不能拥有受保护对象。

上线前验证 user namespaces、subuid/subgid 分配、rootlesskit、cgroup v2 与资源限制；固定安装来源/版本并复核依赖。只使用该 UID 的 socket，清除 DOCKER_HOST/CONTEXT 等混淆配置，不允许连接管理员 daemon、远程 daemon 或暴露 TCP socket。阻止通过宿主网络访问未认证控制端口；网络边界需要实例现场验证。共享生产容器仍由管理账号维护，不自动迁移现有卷、凭据或服务。代码已实现非 sudo 的 `safe-docker ARGS` rootless 路由：校验本 UID 的 0700 runtime、socket属主、daemon SecurityOptions=rootless，固定 endpoint并拒绝daemon覆盖选项。实例默认 `rootless.enabled=false`；rootless daemon尚未安装/运行验证，因此 Docker 业务能力恢复为独立上线门槛。

## SSH：固定入口

生成器输出全局 `PermitUserEnvironment no` 与以下尾部 Match；组名/入口路径均由实例配置替换。Match 放主配置末尾，避免开头 Include 中的 Match 状态污染后续全局配置。检查既有 Match 的优先级及最终 `sshd -T -C`，不能只看片段。

```text
Match Group restricted_agents
    AuthenticationMethods publickey
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    ForceCommand /usr/local/bin/guard-ssh
    PermitTTY no
    AllowTcpForwarding no
    AllowStreamLocalForwarding no
    X11Forwarding no
    PermitTunnel no
    PermitUserRC no
    AllowAgentForwarding yes
    MaxSessions 1
Match all
```

`AllowAgentForwarding yes` 保留出站身份认证；不使用会覆盖它的 `DisableForwarding yes`。MaxSessions=1 只减少复用，不能替代客户端 ControlMaster=no。关闭客户端 ControlMaster/ControlPersist，使用 ControlPath=none，终止旧控制连接与相关旧会话；保留独立管理员救援会话。

SSH 原命令经 shlex 分词后只路由四个入口：`feishu`、`lark`、`opencli`、`deliver`。无 shell/eval，忽略入站 stdin。shell、空命令、SFTP 子系统、入站 scp 的 `-t/-f`、rsync、任意 ssh 均拒绝。**同时把受限账号的 passwd shell 设为 root 拥有的 `/usr/local/bin/guard-shell`**：sshd通过登录shell启动ForceCommand，普通bash仍可能先读用户启动文件。guard-shell只接受sshd的固定 `-c /usr/local/bin/guard-ssh` 调用，不读任何用户启动文件，直接进入gateway；不加入 `/etc/shells`，阻止用户自行chsh解除限制。开户只在现有useradd命令固定 `-g restricted_agents -s /usr/local/bin/guard-shell`，不另建开户框架。应用阶段验证每个受限成员的shell，发现不符就停止。

工具启动环境只保留固定 HOME/USER/PATH/LANG，cwd 为私有作业目录；Python 启动使用 `-I`。PATH、脚本及其解释器/完整模块树须由管理员复核为不可被 agent 改写。

## 三条 sudo 与文件处理

三条均以实例工具拥有者身份运行；没有 root 执行工具：

```sudoers
%restricted_agents ALL=(toolowner) NOPASSWD: /usr/local/bin/guard-feishu ""
%restricted_agents ALL=(toolowner) NOPASSWD: /usr/local/bin/guard-lark ""
%restricted_agents ALL=(toolowner) NOPASSWD: /usr/local/bin/guard-opencli ""
```

sudo 的空字符串参数契约表示**不允许任何命令行参数**；受限 JSON 请求从 stdin 传入并再次校验。客户端不能绕过 ForceCommand 后直接 sudo 原 CLI。broker 校验 SUDO_USER/SUDO_UID、有效 UID、当前主/附加组，不信任请求中的用户身份。管理员仍须删除旧的按人宽规则，排除其他通配授权。

路径检查后再以工具拥有者身份打开，仍有替换竞态。本实现采用字节暂存：gateway 在原 agent UID 下用文件描述符读取常规文件，拒绝最终符号链接、FIFO/设备；将字节经 stdin 交给 broker。broker 从不打开调用者提供的输入路径，只将内容写入新建的 0700 私有目录，再替换全部文件参数。直接调用 sudo broker 也只能提交字节，不能要求它读取宿主文件。每请求最多 32 MiB 数据、64 个文件；跨主体共享 staging 被禁止。

下载/生图也写入全新暂存目录，再返回字节。gateway 回到 agent 权限写出，使用 O_EXCL，拒绝覆盖任何现有文件，包括符号链接/硬链接。外部 CLI 看到的 `--overwrite` 只作用于私有暂存文件。业务需要覆盖时应由文件拥有者明确移动旧文件后重试。工具结束/超时会结束同一进程组并回收临时目录；不保证能终止主动 setsid 脱离的恶意工具，因此 CLI 及其依赖本身仍是可信代码。磁盘/CPU 消耗需要实例配额与并发限制，当前代码不是抗资源耗尽沙箱。

feishu-upload 的现有 ALLOWED_ROOTS 必须覆盖实例 staging 路径，否则会拒绝上传；不修改它以扩大整个主机的读权限。提示词、token、工具响应不写自定义审计日志；只记录调用者、工具、PID、接受/拒绝/完成状态。sudo/audit 原生日志可能包含执行参数，按私有安全日志管理。

## 窄命令完整清单

下表是可执行配置的完整业务范围；参数是固定 schema、动态业务值，不是固定某一个订单。未知子命令/参数、重复参数、控制字符、选项式值、`--key=value` 均拒绝。

| 入口 | 允许形态 |
|---|---|
| feishu | `[--dry-run] TOKEN DIRECTORY`；仅 PNG，存在 NN_ 编号时只选编号文件 |
| lark | `drive +create-folder --name TEXT --folder-token TOKEN --as user` |
| lark | `drive files list --folder-token TOKEN --as user [--page-size 1..200]` |
| lark | `drive +search --query TEXT --as user` |
| lark | `drive +permission-get-setting --token TOKEN --type folder --as user` |
| lark | `drive +upload --file FILE (--folder-token TOKEN 或 --file-token TOKEN) --as user` |
| lark | `drive +download --file-token TOKEN --output FILE --overwrite --as user` |
| lark | `--help`、`--version` |
| opencli | `chatgpt status/whoami/history/read/new` |
| opencli | `chatgpt detail TOKEN` |
| opencli | `chatgpt ask TEXT [--timeout 1..240]` |
| opencli | `chatgpt ask-file TEXT --file FILE [--new true/false] [--timeout 1..240]` |
| opencli | `chatgpt image TEXT [--image FILE] --op DIRECTORY [--timeout 1..300]` |
| opencli | `chatgpt --help`、`--version` |
| deliver | `ORDER_ID`；映射到实例配置的源布局和固定远端根目录 |

TOKEN 为 `[A-Za-z0-9_-]{1,256}`，TEXT 最多 8192 字符。opencli 业务命令接受 `-f/--format table/plain/json/yaml/md/csv`、`--window foreground/background`、`--site-session ephemeral/persistent`、`--keep-tab true/false`、`--trace off`。输入文件当前只支持单个文件，不支持逗号列表。生图强制 `--op`，以免写默认 HOME/Pictures。仅 help 列出、未观察到业务使用的 login/model/send/project-file-add/project-list/deep-research-result 不开放；详细 schema 在实例 JSON，升级工具时重新核对。

`deliver` 不经 sudo：按固定布局读取 01..12 编号 PNG 加两张约定预览图，在 agent 身份快照后，执行固定远端 mkdir、出站 scp、14 次 md5。SSH 固定 `-F` 管理员配置与严格 known_hosts，关闭连接复用；允许 forwarded agent socket，但不读取私钥。远端目录和账号权限还需要目标主机独立限制；本工具不使远端完整账号变成沙箱。出站 scp 依赖 OpenSSH 9+ 的 SFTP 模式，拒绝 legacy 模式不等于禁止此出站传输。只有主流程布局已实现，其他历史 final/work_fix2 变体须由现有任务规范统一后回归，不能静默猜测。

## 审计与告警

只加载受保护目录/文件的 `perm=wa` 审计规则，涵盖写入、chmod/chown、ACL/xattr、重命名等相关事件；另记录 sudo/docker 可执行入口。按目标 ABI 配置 b64/b32，先验证存在的路径和架构。无全盘 execve，不添加 `-D` 清空既有规则，不先启用 immutable 模式。目录审计不会自动覆盖后来挂入的新文件系统；受保护树跨挂载点必须加独立规则。不按 auid 下限过滤，以免漏掉 daemon/容器事件。

保留 audit 的 auid、uid/euid、ses、pid/ppid、exe、success、路径和时间；SSH journald 保留密钥指纹（LogLevel VERBOSE）与账号。sudo 会话与 auid 可关联到独立账号；共享钥匙或共享账号仍无法区分人。Docker daemon 的 auid 通常无法直接证明 API 请求者，不能把容器写入自动归给某个 agent；当前拒绝 rootful agent 调用，不声称审计已解决这种归属。rootless 仍需独立 UID、daemon日志和受控事件联合验证。

看门狗只扫描配置的受保护树元数据：基线 owner/group/mode/type 漂移、窗口内去重的 ctime 变化/增删数量。默认 5 秒采样、60 秒窗口、25 个对象阈值，可配置。基线只显式创建，异常不会自动变正常；扫描失败也告警。重复异常限频，发送失败保留 root 私有状态并写 journal、后续重试。状态最多保留一条待发送事件，代表至少一次通知，不是完整事件数据库；追溯依靠 auditd。

轮询可能漏掉两个采样间已恢复的瞬时修改；auditd 承担事件证据。watchdog 被停止后不能自行通知停机；systemd 自动重启与现有服务健康检查需验收。不得把这个轻量看门狗描述成实时完整检测或全主机审计。

告警传输为一个固定 argv 接口，JSON stdin；本实例只接 Telegram。凭据文件 root:root 0600，不进入命令行/源码/日志。发送器仅向 Telegram HTTPS API 发出请求，拒绝重定向、不继承代理环境，检查 HTTP 和 `ok=true`；人工收信确认才算端到端成功。网络失败保留本地记录，不追加第二渠道。

## 来源与证据边界

机制依据：[Docker daemon security](https://docs.docker.com/engine/security/)、[rootless mode](https://docs.docker.com/engine/security/rootless/)、[sshd_config](https://man.openbsd.org/sshd_config.5)、[auditctl](https://man7.org/linux/man-pages/man8/auditctl.8.html)。工具业务语法依据任务提供的只读日志与帮助输出；不把帮助中所有功能自动授权。CLI 行为、真实交付、auditd加载和 Telegram收信仍需要运行验收。

## 设计演进：从四 broker 到沙箱 shell

> 状态：实例主人已于 2026-12-12 接受沙箱 shell 新模型；试点施工中。
> 本章记录原始设计、质疑、抽象过程与新模型，旧四 broker 模型在新模型验收前保留可回滚。
> 通用核心不写实例身份与路径；实例目录布局由实例配置承载。

## 原始设计：无 shell + 四 broker

受限 agent SSH 入站无 shell，sshd 以 ForceCommand 固定入口只路由四个动作：

- `feishu`：把一组编号图片上传到外部服务文件夹并回读校验（原实现写死编号图片集合）。
- `lark`：外部服务命令行窄白名单（建夹、列、搜、查分享、上传、下载）。
- `opencli`：浏览器登录态工具的文字类子命令白名单。
- `deliver`：按固定布局把成品文件传到目标主机并逐个校验。

三个工具类动作经 sudo 以工具拥有者身份执行，输入文件以字节暂存隔离，
参数按固定 schema 白名单逐项校验；deliver 不经 sudo，以调用者身份加转发钥匙出站传输。
该模型已在实例落地：监测（auditd + 看门狗 + Telegram 告警）与限制访问阶段均已上线验收。

## 实例主人的质疑（2026-12-12）

1. **业务数字写死进权限层**：上传动作写死「12 张编号图」。以后不是 12 张、或有其他文件类型，
   权限层不该跟着改。业务规则（传哪几张、不传总览图）属于任务规范，不属于权限模型。
2. **逐个动作给权限粒度错误**：任务规范每多一步就要新增一个 broker 动作；
   实测对照后，受限 agent 的任务流程在原模型下整体断链——写日志/提示词、存中间产物、
   跑处理脚本、量化验收、通知、改分享设置全没有入口。
3. **共用一个用户、多把钥匙能否区分**：只能区分登录入口（sshd 日志记钥匙指纹、可单删一把钥匙）；
   登录后 uid/auid、文件属主、进程全同名，审计归属失效，互相可 kill/读 /proc。
   结论：维持一人一用户，成本几乎为零；共用只省一个用户名，赔掉整套追溯。
4. **私有目录层多余**：每 agent 的 private 目录与家目录功能重叠，家目录本身即私人空间，
   抽象模型中删除该层，订单工作区直接落在各自目录树内。
5. **外部服务两个入口应合并**：两者是同一外部服务，两个入口重复维护。
6. **脚本只读不合理**：处理脚本不对时 agent 需要能编辑，脚本目录给读写，审计兜底。

## 抽象：三件原语

通读任务规范全流程后，受限与可信 agent 的操作集合几乎相同，差别只是范围大小。
拆到底只有三类需求：

1. **工作区目录树（读写）**：自己的订单目录读写、共享目录读写（含通知队列子目录与处理脚本，
   不再拆只读/只写）、目标主机上的任务目录树（由目标主机 ACL 限定，已通）。
   明确不给：管理员家目录、他人工作区、系统目录、凭据目录。
2. **工具脚本执行（读写代码 + 可执行）**：处理脚本集以调用者自己身份运行，
   读写只落在原语 1 的目录内；附带通用文件命令，范围由目录边界兜底，不逐条白名单参数。
3. **带凭据的外部服务（单入口、通用化）**：该外部服务是全流程唯一需要借工具拥有者登录态的地方，
   feishu + lark 合并为单一 `lark` 入口：建夹、任意数量/类型文件上传、原地替换、
   下载/列清单/查分享；回读校验为上传固定收尾，输出 VERIFY n/n，n 由实际文件数决定。

`opencli` 从本任务权限中移除：任务规范用不上，且其传图通道已实测失败、规范明令禁用；
broker 中预留的带文件形态一并删除，免得误用。文字能力如需，单独按能力授权，不混入本模型。

## 新模型：沙箱 shell

原语 1+2 的自然形态是给 agent 真 shell，但文件系统关进笼子：

- 登录即进沙箱（bubblewrap / systemd 挂载命名空间）：只绑定挂载自己的工作区（读写）、
  共享目录（读写）、系统只读基础；其余路径在沙箱内不存在，谈不上越权读。
- 网络局域网放行、外网禁止：局域网内目标主机传输走 SSH 转发钥匙的普通 scp，
  目标由对方 ACL 兜底；外网不直连，外部服务走原语 3 单入口，生图走目标主机浏览器通道（见下）。
- 审计：auditd exec + 会话日志全量记录，归属靠各自 uid（auid 修复见下）。
- 两级同一模型、笼子大小不同：可信级工作区+共享读写、管理员目录只读穿越（凭据三处不绑定）、
  rootless Docker；受限级仅自己工作区+共享。新 agent 选 tier 即继承，不逐个配置。
- 任务规范新增步骤只要落在已有目录/脚本内，权限层零改动；只有新增带凭据的外部服务才需新入口。

## 迁移步骤（每步可回滚，旧 broker 验收前保留）

1. 指南/任务规范收敛为唯一源头（目标主机模板与 SOP 目录），删除 shared 中的副本后再动权限。
2. 外部服务入口通用化：feishu+lark 合并单入口，upload 任意文件+回读校验；规范改调用方式。
3. 处理脚本拆出上传分支依赖：本地处理纯本地化，上传改调 lark 入口；两级跑法统一。
4. 沙箱 shell 试点：先给一个受限 agent 上沙箱，跑一单完整流程验收
   （写日志→处理→传目标主机→传外部服务→通知全通）。
5. 验收通过后其余受限 agent 切换，旧四 broker 下线；deliver 占位动作废弃（沙箱内普通 scp 替代）。
6. 开户脚本按新模型更新：受限级主组+沙箱 shell、可信级去 docker 组；删旧空用户/空组。
7. opencli 从受限权限移除，带文件形态删除。
8. 审计验收：auid 修复（sshd UsePAM + pam_loginuid，同时关密码登录）+ 沙箱会话日志，
   验证可追溯到具体 agent 与命令。

## 待拍板 / 未决项

- 一级 agent 在目标主机上现以管理员本人身份操作，是否收窄到 ACL 限定账号。
- rootless Docker 安装与验收（前置已验，差管理员三步：装 uidmap 等包、enable-linger、
  policy 打开 rootless 开关）。
- 危险容器挂载收紧（容器内挂管理员 .ssh、docker.sock、全量凭据 env 等），需管理员逐个改。
- 转发拒绝的受限真机复验（配置侧已确认，差一把测试钥匙）。
- deliver 真实布局在新模型下由沙箱 scp 替代，不再单独填占位符。

## 目录精简：家目录 + shared 两棵

实例原有共享工作区下分 `private/<每个 agent>` 与 `shared/` 两层。
质疑后确认 private 层与家目录功能重叠：家目录本身即私人空间（700、仅本人可进），
再套一层 private 只是多一个路径、多一份 ACL 与备份清单。

精简后只保留两棵树：

- **家目录**（每 agent 自己的）：私人工作区，订单工作目录直接落在这里，不再经 private 层。
- **shared**（一棵共享）：只放 agent 可读写的东西——处理脚本、通知队列子目录等，
  读写给全、审计兜底；指南副本、审计日志等非 agent 读写物不进 shared（见下节）。

沙箱绑定挂载随之简化为家目录 + shared 两处；开户脚本不再建 private 目录，
存量 private 内容迁入各自家目录后删除该层。结构越少，权限、备份、迁移越不容易漂移。

## 目录与通道决定（2026-12-12）

承上节：删 `private` 层，只留家目录 + `shared` 两棵。以下决定把两棵树里
放什么、不放什么，以及目标主机与外部通道的边界一次定死；清单表在节末，
施工与开户按表核对，不逐单临时加授权。

### shared 只放 agent 可读写的东西

准入判据只有一条：进 `shared` 的东西必须 agent 可读写（处理脚本、通知队列等）。
不能给 agent 读写的（审计日志、凭据、管理员独占物）一律放 `shared` 外；
只读物（处理 venv、指南源头）也不进 `shared`，免得同一棵树里读写与只读混排、
ACL 逐文件漂移。新增文件进 `shared` 前先过这条判据，过不了就另找位置，
不靠在 `shared` 里再套一层私有子目录解决。

### 审计日志放 shared 外，管理员独占

审计日志与看门狗状态放 `/var/lib/agent-guard`，在 `shared` 之外，
由主机管理员独占读写；agent 不可读、不可写、不可删，沙箱内不绑定该路径。
被审计者不能改自己的审计记录，这是审计成立的前提，不因方便把日志挪进
agent 够得着的目录。告警凭据同理只放管理员私有位置，不进 `shared`。

同目录共置的属主约束（2026-12-12 真机教训）：看门狗状态的父目录必须
root 所有且组/其他不可写，`watch.py` 启动时以 `trusted_path` 校验，
不过就退出、由 systemd 反复重启。会话审计子目录可以归管理员账号所有，
但安装脚本只许 chown 子目录，**不许顺带 chown 父目录**；管理员靠父目录的
`x` 穿越即可（如父目录 `root:root 0711`、子目录管理员所有 `0711`）。
运行中的看门狗不会察觉父目录属主被改，重启才暴露——所以凡改这棵树的
owner/mode/ACL，验收必须包含重启看门狗并确认 active，不能只看当前进程活着。

### 指南源头在目标主机，shared 不放副本

指南/任务规范的唯一源头在目标图形主机的模板与 SOP 目录，agent 到源头读取；
`shared` 不放指南副本。副本必然与源头漂移、且要额外维护同步与权限，
源头唯一则改一处即全员生效。指南源头对 agent 只读，不回写；
要改规范由规范维护者改源头，不经 agent 的工作区中转。

### 业务目录树整目录开放，切图 work 回家目录

目标图形主机上的业务目录树整目录对干活的 agent 开放读写，
不逐项目、逐子目录、逐文件授权；边界画在树根，树外不开放。
逐项目授权正是原模型断链的原因之一，整树开放后新项目零权限改动，
风险由审计追溯承担，不靠逐单收窄。

切图等处理中间产物（work）放 agent 自己家目录下的临时目录，
不放 `shared`、不在订单树里长期堆积；用完即删，成品才进订单树。
中间产物归属随家目录天然分开，多 agent 并行互不污染，
删干净也使家目录不无限膨胀。

### 浏览器生图通道按干活者切换，非逐项目授权

生图走目标图形主机的浏览器登录态通道。通道归属按当前干活的 agent 切换，
不是逐单授权：不每单重新申请、批准通道，切换一次、该 agent 连续干活。
同一浏览器账号同一时间只跑一组生成，串行使用，不并发抢同一登录态；
由协调者把浏览器扩展/通道切给正在干活的 agent，切走后前一 agent 不再使用。
通道切换不扩大文件与网络边界：产物仍只落目录清单内的位置，
外网仍禁止直连，生图只经这一通道。

### 目录清单表

| 位置 | 访问 | 说明 |
|---|---|---|
| 沙箱主机：agent 家目录 | 读写 | 私人工作区；切图 work 临时目录在此，用完删；他人家目录不绑定 |
| 沙箱主机：`shared` | 读写 | 只放 agent 可读写物：处理脚本、通知队列等；无 `private` 层 |
| 沙箱主机：处理 venv | 只读 + 执行 | 位于 `shared` 外、管理员维护；不可写、不可改包，变更由管理员做 |
| 沙箱主机：系统基础目录 | 只读 | 运行时必需的系统目录只读绑定 |
| 沙箱主机：网络 | 局域网放行、外网禁止 | 局域网内传输走 SSH 转发钥匙；外网不直连 |
| 目标图形主机：业务目录树 | 整目录读写 | 整棵开放，不逐项目/逐子目录授权；由目标主机 ACL 限定到该树 |
| 目标图形主机：模板与 SOP 目录 | 只读 | 指南/任务规范唯一源头；`shared` 不放副本，不回写 |
| 外部服务：`lark` 入口 | 单入口 | 原 feishu + lark 合并；任意数量/类型上传 + 回读校验 VERIFY n/n |
| 浏览器生图通道 | 按干活者切换 | 非逐项目授权；同账号一次一组，扩展切给正在干活的 agent |
| 不开放：管理员家目录、他人家目录/工作区、凭据与密钥目录、`/var/lib/agent-guard` 审计日志、系统可写目录、rootful Docker socket/daemon | 不绑定、不可达 | 沙箱内不存在或不可达，不靠逐条命令白名单拦截 |

清单外的新增目录或通道，先归入上表某一行（或明确新增一行并评审），
不临时开洞；任务规范新增步骤只要落在清单已有范围内，权限层零改动。

## 权限模型定版（2026-12-12）

原则：shared 只放 agent 可读写的；agent 不可读写的（会话审计日志、凭据、开户指南）放 shared 外面，管理员独占。目录权限 + 脚本权限抽象，不逐个动作给权限；业务规则（如传几张图）留在 SOP，不进权限层。

| 位置 | 一级 tier1 | 二级 tier2 |
|---|---|---|
| 自己家目录 | 读写（私人文件、临时 work 用完删） | 读写（同左） |
| shared/（脚本、通知队列） | 读写 | 读写 |
| 工具 venv | 只读执行 | 只读执行 |
| 系统基础 /usr /lib | 只读 | 沙箱内只读 |
| 管理员家目录 | 只读穿越，凭据三处（secrets/.ssh/密钥源）不开放 | 沙箱内不存在 |
| 他人目录、私人层 | 不开放（无 private 层，私人存家目录） | 不开放 |
| 会话审计日志 | shared 外，管理员独占，agent 不可见不可改 | 同左 |
| 订单资料树（桌面端） | 读写 | 整目录读写（ACL 递归，新文件夹靠每分钟修复任务补） |
| 外部带凭据服务 | 单入口通用文件服务（任意文件数/类型+回读校验） | 同左，沙箱外 wrapper 以管理员身份执行 |
| 网络 | 正常 | 只放局域网，禁外网（按 uid 防火墙）；沙箱内 DNS 指局域网解析器 |
| Docker | rootless 隔离实例，safe-docker 默认拒绝 | 无 |
| 浏览器生图 | 通道切换授权（同一账号同时一个 agent），非逐单审批，与目录权限两套 | 同左 |

身份：一人一用户一钥匙。共用用户两把钥匙只能区分登录入口，登录后文件属主/审计/进程同名，追溯失效，不采用。钥匙由 agent 自己生成，私钥不出本机，只登记公钥；撤销删公钥一行。

开户：provision 脚本幂等——重复跑不重建用户、不覆盖/不重复追加公钥（只追加新钥匙）、shell/组/目录/审计 ACL 校准到目标状态；tier 与现状冲突报错停，不擅自改级。二级开户同时建 shared 外审计目录（不存在则沙箱拒绝登录，fail-closed）并提醒配按 uid 网络规则。

危险挂载红线：容器不得挂管理员整目录 .ssh（只挂单把专用钥匙）、不得挂 docker.sock（等于 root）、env_file 不得读全量凭据文件（拆最小单变量 env 600）、服务 .env 600。功能必需的 TUN/模块挂载保留并确认 cap 最小。

## 沙箱登录健壮性与 scoped 转发（2026-12-12 真机教训）

实例真机暴露两处设计缺口，通用层一并修正：

1. **登录 shell 不得假设客户端环境/命令小。** 本地以目标用户直跑
   沙箱 shell 复测全过，真实 SSH 登录却在 exec 审计包装
   （`script -c <沙箱命令>`）时 `OSError: E2BIG Argument list too long`
   崩溃，登录整条断。差别只在 SSH 客户端带入的环境与命令大小。
   设计要求：沙箱 shell 在 exec 前把环境清洗成白名单（会话必需项、
   逐项限长），客户端塞多大都不带入；命令过长不进 `script -c`
   单参数，改直跑沙箱并留审计桩（只记长度/哈希）；审计包装 exec
   仍失败时降级直跑沙箱并留诊断桩（errno、环境变量名/长度，
   不记值），**绝不因审计包装崩掉登录本身**。审计目录不可用仍
   fail-closed 拒绝登录——那是审计本体，不是包装。
2. **转发默认关，但目标主机跳转要 scoped 放行。** 受限级
   `AllowTcpForwarding no` 时，经沙箱主机 ProxyJump 到局域网目标
   主机（如图形主机）被 `administratively prohibited` 拒，外部
   agent 到不了目标。沙箱内直连目标主机是一条路，ProxyJump 是
   另一条常用路，两条都应通。设计要求：已切沙箱的受限用户
   单独 `Match User` 段，`AllowTcpForwarding local` +
   `PermitOpen <目标主机>:22` 只放行到指定目标的 SSH 跳转；
   远程转发（`-R`）、Unix socket 转发、其他目标一律仍拒。
   未切沙箱的受限组段保持全关。实例把 `<目标主机>` 填为其
   局域网目标地址，通用层不写死。

3. **沙箱内直连目标主机靠 agent 转发，不靠沙箱主机上的私钥。**
   受限 agent 的私钥只在它自己机器上，沙箱主机上没有；沙箱内
   ssh/scp 到目标主机时若没带转发就会要密码（实例真机实测）。
   设计要求：登录沙箱主机用 `ssh -A`，sshd 受限段
   `AllowAgentForwarding yes`，沙箱把 `SSH_AUTH_SOCK` 绑进来，
   沙箱内出站认证自动用转发的钥匙；钥匙不落沙箱主机、会话结束
   即失效。要密码时不要输、不要把私钥拷到沙箱主机，退出带
   `-A` 重连。ProxyJump 路（第 2 点）不依赖转发，两条路互备。
4. **凭据入口读 agent 文件，允许根白名单不等于读得到。** 外部
   服务入口以工具属主身份执行、读 agent 家目录文件时，目录链
   每一级须对工具属主可穿过（`o+x` 或 ACL `--x`）、文件须可读
   （`o+r` 或 ACL `r--`），缺一入口报 `not a file`（实例真机
   实测）。设计要求：开户/出站准备只开出站目录链的 traverse
   与出站文件的读，不递归放开整个家目录；优先专用出站目录
   （工具属主仅 traverse 家目录、读出站目录），家目录其余部分
   保持不可列、不可读。

验收补充（写入 RUNBOOK）：沙箱切换验收必须含**真实 SSH 登录**
（经跳板、目标用户自己的钥匙），本地直跑复测不能替代；含大
环境变量模拟、ProxyJump 到放行目标通、到其他目标拒、沙箱内
带 `-A` 直连目标主机通（没带要密码属预期）、凭据入口真读
agent 家目录出站文件通。

## 凭证分级：受信一级直持、受限二级沙箱（2026-12-12 定版）

包装器层层代执行会让受信主力 agent 每件事都绕中间层，复杂易断。
定版分级：**一级（受信）直接持有工作凭证**（如自动化账号钥匙、
云服务令牌副本，600 存自己家目录），不经包装器代执行；**二级
（受限）完全不动**，关沙箱、外部服务只走单一凭据入口。边界靠
凭证本身的最小权限（如自动化账号只有选定仓库 Write、无 admin）、
文件权限、审计（auid/actor 标记）与规矩（不合主分支、破坏性
操作先批准）。总钥匙（如密钥库解密身份）不复制，只导出运行时
子集副本，轮换时重新导出。副本泄漏代价须明说：撤销轮换时各
副本一并换。逐仓 deploy key、铸币/发布/CF 多层包装器在单人
规模下不采用；规模变大再评估。

## 一级运维权限：可信运维全放行、审计兜底（2026-12-12 定）

一级主力 agent 承担主机运维（容器限额/日志/重启、服务重启、
目录属主修复等），若无 sudo，每件小事都要管理员跑 root 脚本，
运维链路断在人身上。定版：**tier1 组 `NOPASSWD: ALL`
sudo 全放行**，auditd/auid/看门狗审计兜底，撤销删 sudoers
文件一行。理由：容器运维权限（docker socket）本身等同 root，
逐命令白名单是假边界且维护成本高，与精简模型一致；与其假装
收窄，不如明说一级是可信运维、靠审计追溯。二级沙箱与凭据
入口完全不变。代价明说：一级账号被攻陷即主机 root。按组给
（管理员 2026-12-12 定）：原只给单个一级账号的 sudo、外部
工具入口、journal 读、rootless 前置全部改组级，新一级 agent
进 tier1 组即继承 sudo/工具/journal，rootless 前置由开户
脚本自动配；与组级文件权限同一口径，不逐人授，进组本身即
授予决定。直持凭证副本仍在各人家目录，组级 sudo 下本就
互通，不另挪位置。
