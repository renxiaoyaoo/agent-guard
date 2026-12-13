# 运行与验收

## 准备

在隔离 Linux VM 完成，不在生产账号上试错。准备与目标一致的 Python/OpenSSH/sudo/auditd/systemd、三个可信工具及受限测试账号。使用发行版包源；本包不安装依赖。保存版本和工具入口实际路径，复核解释器和完整依赖树的属主、模式、ACL。CLI 入口若为符号链接，实例配置使用已复核的真实路径。

```sh
python3 -m unittest discover -s tests -v
python3 -m py_compile *.py
python3 tests/check_configs.py
python3 render.py /private/instance.json /private/rendered
visudo -c -f /private/rendered/sudoers
```

`tests/check_configs.py` 使用用户/挂载命名空间内的虚构账号数据库，检查 sshd -t、各类账号的最终 sshd -T、sudoers 语法；不会启动生产 sshd、修改账号、触发告警或加载 audit。它不代替真实登录验收。CI另运行 `tests/live_ssh.py`：只允许显式标记的GitHub-hosted临时runner，创建独立测试账号、回环sshd和测试audit规则，验证真实SSH→sudo→broker链及两个账号的auid归属；随后清除自己创建的测试对象。它绝不能在生产主机运行。

`deploy.py monitor|access POLICY` 默认只列计划；`--apply --journal ROOT_PRIVATE_BACKUP` 才写系统。access另需 `--receipts`，记录隔离登录/业务/告警/归属/权限/调用方迁移均通过。`deploy.py rollback POLICY --apply --journal BACKUP` 恢复该阶段的文件。账号变更独立由accounts.py处理。

## 先监测

1. 留一个管理员 SSH 会话和独立救援通道；备份涉及的 sshd 主文件/片段、六条旧 sudoers、客户端 SSH 配置、准确组成员与计划变更目录的 owner/mode/ACL。备份放 root 独占目录。
2. 管理员把 guard.py/watch.py/telegram.py 安装到配置 library，root:root 0755；policy.json root:root 0644（不放凭据），配置目录 root:root 0755。按生成内容安装 launcher，root:root 0755。staging 由工具拥有者独占 0700，父目录不能由 agent 改写；监控 state 目录 root:root 0700。若会话审计子目录与 state 共置同一父目录，父目录仍须 root 所有（管理员靠 `x` 穿越，如 `root:root 0711`），安装脚本只 chown 子目录、不许 chown 父目录——父目录非 root 时 watch 启动校验不过、反复重启，且运行中不暴露、重启才发作（2026-12-12 真机教训）。
3. 每个受保护路径必须存在，按架构复核 audit 规则。先备份既有规则，再把生成规则放 `/etc/audit/rules.d/70-agent-guard.rules`，root:root 0600，运行 `augenrules --check`、`augenrules --load`、`auditctl -l`、`auditctl -s`；失败就停。不要覆盖整个 auditd.conf。设置本地持久日志、轮转/保留容量、磁盘不足通知，记录实际容量和保留周期；检查 lost=0、auditd active。不全盘开 execve。
4. 在 `/etc/agent-guard/telegram.json` 由管理员填写 `{"bot_token":"…","chat_id":"…"}`，root:root 0600。测试事件带唯一 ID；Telegram 客户端确认收到同一 ID。失败时先修发送链，不宣称事中发现已验收。
5. 审查当前权限状态，显式运行 `python3 -I LIBRARY/watch.py baseline /etc/agent-guard/policy.json`。安装生成的 systemd unit，daemon-reload，启动 watchdog；检查 active、journal 与本地 state。基线只代表已审阅的现状；后续合法收紧权限后，管理员保留旧基线并重新建立最终基线。此后凡改 state/审计树的 owner/mode/ACL，验收必须重启 watchdog 并确认 active 与 `NRestarts=0`，不能只看旧进程活着。

## 再限制访问

1. 在隔离机按下节矩阵通过，再在目标机重新扫描权限/组/挂载/旧会话。先移除管理员的受限组资格，验证管理员新登录保持正常。
2. 收紧批准的目录权限与危险容器挂载，移除可信 agent 的 Docker 组资格，关闭旁路控制接口。终止相应 agent 的旧进程/会话；组数据库修改不会改变已启动进程的 supplementary groups。
3. 安装并验证三个 broker，正向业务测试全部通过后，备份并移出旧宽规则，装组级 sudoers；运行整个 `visudo -c`。旧文件须移出 includedir，不能只改成一个仍可能被 include 的文件名。`sudo -l -U TESTUSER` 核对无其他旁路。
4. 客户端关闭 ControlMaster/ControlPersist/ControlPath，显式退出旧 master，清除旧会话。在 SSH 主配置全局区加入生成全局项，在末尾加入 Match；`sshd -t` 与 `sshd -T -C user=...,host=...,addr=...` 对受限账号/可信账号/管理员分别核对，再 `systemctl reload ssh`。
5. 使用真实受限账号及其独立密钥建立新连接，核对下表。保留的救援会话不能算新登录验证。最后再处理残留账号/空组；`accounts.py` 支持 plan 和带前置检查的显式 apply，但不能替代所有权/ACL/登录证据审阅。

## 必须通过的验收矩阵

| 要证明什么 | 操作和证据 |
|---|---|
| 系统拒写 | 真实受限 UID、可信 agent UID 分别尝试在受保护测试树创建文件及改变 owner/mode；都被拒绝，audit 有失败记录；另验证无法访问管理员 Docker socket/网络 API |
| SSH 边界 | 新连接的空 shell、SFTP、旧 scp、rsync、TTY、TCP/Unix 转发失败；三个工具正向契约成功；管理员和可信账号未误匹配 |
| 文件隔离 | ask-file 输入为管理员 secret 路径时由 agent 读取阶段失败；通过直接 sudo 传该路径标签但无附件仍失败；发送合法附件成功；下载输出符号链接/既有文件拒绝，目标内容不变 |
| 工具能力 | feishu 上传 PNG 后 size/md5 回读一致；lark 创建/查询/搜索/覆盖上传/下载/权限查询；opencli 所有开放分支及生成文件；每项记录真实工具版本和结果 |
| 出站交付 | 转发密钥建立 沙箱主机→目标机认证；目录只在固定根下，约定文件集 md5 一致；入站传输仍拒绝 |
| 发现 | 测试受保护树进行一次受控 chmod，再做阈值以上批量变更；Telegram 收到对应唯一事件，且本地/audit可关联；不是只运行发送器 |
| 告警故障 | 断开出站网络后触发事件，state.pending及journal记录失败；恢复网络后重试成功，pending清除 |
| 归属 | 各测试账号各执行一次成功 broker 和一次被拒绝写入；ausearch 按 guard_tree/guard_exec 查询，核对 auid、ses、pid/ppid、uid/euid、SSH密钥指纹，能区分账号；auid unset不能算通过 |
| 完整性 | auditctl lost=0；日志持久与轮转可用；重启后 audit/watch/SSH/sudo 限制仍在；新测试账号只加受限主组便继承限制 |

受控 chmod 必须在隔离环境的测试受保护树完成，不能在生产密钥目录制造事故。轮询恢复竞态单独测试并记录检测边界。

## 回滚

失败即停止后续阶段，保留日志和备份。先从救援会话恢复 sshd 备份，`sshd -t` 成功后 reload；真实管理员重新登录确认。再恢复旧 sudoers并 `visudo -c`。恢复客户端 SSH 配置，ControlMaster 连接由客户端重新建立，旧 socket/会话不能“恢复”。

根据账号备份逐个 `gpasswd -a USER GROUP` 恢复修改过的附加组；不覆盖整份 passwd/group。恢复 Docker 组会重新授予近似 root 能力，只能由管理员在明确接受这一风险的应急回滚中执行；需要新登录生效。按账号备份用 `usermod -s ORIGINAL_SHELL USER` 恢复改动过的登录shell。残留账号若已删除，用备份中的 UID/主组/home/shell重建锁定账号，空组按原 GID重建；保留的 home 不删除。对比并手工恢复所需账户条目，勿把整份旧 shadow 覆盖回去。

按对象恢复目录 owner/mode/ACL以及容器配置，验证对应服务健康。监测默认继续保留；若必须撤销，只删除本包的 audit 规则文件后重新加载现有集合，核对其他审计仍在；仅按本包独占key执行 `auditctl -D -k guard_tree` 和 `auditctl -D -k guard_exec` 再加载其余规则，不执行不带key的全局删除。删除规则文件后仅reload不一定会移除内核中原有规则。保留 alert失败记录和审计日志，不自动清理。

## 沙箱模型运维（2026-12-12 定版）

开户（幂等，可重复跑）：

```sh
sudo provision-agent.sh <agent-id> <tier1|tier2> [公钥]
```

重复跑不重建用户、不覆盖钥匙（公钥只追加、已在跳过）；tier 冲突报错停。二级开户后另配按 uid 防火墙（放局域网禁外网）；审计目录在 shared 外，缺失时沙箱拒绝登录。撤销：删 authorized_keys 对应行 + 杀会话 + 删审计目录与网络规则。

日常核查：

- 二级沙箱登录：只见家目录+shared，管理员目录不存在；外网不通、局域网通；会话记录落 shared 外审计目录，agent 不可改。
- 外部文件服务走沙箱外 wrapper 真传一单并回读校验。
- 桌面订单树新文件夹一分钟内补 ACL。
- 危险挂载复查：`grep -rn "docker.sock\|\.ssh:" <compose>` 应无整目录 .ssh、无 docker.sock；服务 .env 600；容器 env 只含最小变量。
- rootless Docker：systemd user unit 自启，safe-docker 默认拒绝、只路由 rootless socket。

回滚：沙箱 shell 改回原 shell 一行 usermod；网络规则按表删除；compose 恢复备份后重建容器；审计与监测默认保留。

## 沙箱登录与转发验收（2026-12-12 补充）

- 真实 SSH 登录必测：经跳板、用受限 agent 自己的钥匙
  `ssh <沙箱主机> hostname` 与交互登录都通；本地以目标用户直跑
  沙箱 shell 只算预检，不能替代真登录（环境/命令大小差别只在
  真登录出现，E2BIG 崩溃即此类）。
- 大环境变量模拟：客户端带入超大环境变量（如 600KB 单项）仍能
  登录，沙箱内环境为白名单清洗后结果。
- scoped 转发：`ssh <目标主机>`（ProxyJump 经沙箱主机）通；
  转发到放行清单外目标被拒；远程转发 `-R` 被拒。生效配置以
  `sshd -T -C user=<agent>,host=localhost,addr=127.0.0.1` 核
  `allowtcpforwarding local` + `permitopen <目标主机>:22`。
- 改 sshd 只改目标用户 Match 段，不顺带改全局认证；改前备份、
  `sshd -t` 过才 reload，管理员密码登录（若保留）改后实查仍通。
- 沙箱内直连目标主机：`ssh -A <沙箱主机>` 登录后，沙箱内
  ssh/scp 目标主机通（agent 转发，私钥不落沙箱主机）；没带
  `-A` 要密码属预期，不要输密码、不要拷私钥。
- 凭据入口读文件：入口以工具属主身份真读 agent 家目录出站
  文件通（目录链 traverse + 文件可读已开）；报 `not a file`
  先查目录链 `o+x`/ACL 与文件 `o+r`/ACL，不要扩大到整个
  家目录递归放开。
- 凭证分级验收：一级家目录凭证文件 600、无额外 ACL；二级沙箱
  物理上看不到一级家目录；一级能以自动化身份完成真实工作链
  （推仓/写云 secrets/外部服务入口）；总钥匙未复制。
