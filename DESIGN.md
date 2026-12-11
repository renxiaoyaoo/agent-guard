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
