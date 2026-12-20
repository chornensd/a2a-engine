# A2A Engine

面向多 agent 协作的任务状态机：**plan → execute → verify → deliver**。
状态落在 SQLite，CLI 是唯一事实来源，重启或上下文压缩后仍能续跑。

Python 3.11+，只用标准库，核心是单文件 `engine/a2a.py`。

## 解决什么问题

聊天上下文会丢、工具调用会断、重启后没人记得任务做到哪一步。这个引擎把任务状态、事件、信号和产物路径写进数据库，让协作过程可恢复、可审计、可门禁。

- 显式状态机：`new → ready → running → waiting → completed → delivered`，非法迁移直接拒绝。
- append-only 事件流，可回放；状态变更与事件在同一事务提交。
- 阶段产物门禁：`plan.md` / `result.md` / `verify.md`，只有 `verify PASS` 才能 `deliver`。
- 返工上限、deadline、心跳、抢占、恢复、幂等 inbox。
- 人工审批：`require-approval` 只挂起任务，不写 `signals`；只有编排者在用户确认后 `emit` 才算批准。
- 上下文隔离：`next` 输出 `context.mode/tag` 与 `[A2A-CTX ...]` 首行；`ctx check/list` 读取 OpenBot 投影库的 `context-reset` 标记，投影库必须显式指定，未指定或不存在时退出 2。
- 最小上下文文档设计：`docs/PROTOCOL.md` v2.4 为精简主档，`docs/security/<role>.md` 按角色拆分速查卡，降低无关上下文并强化角色边界。
- 仓库静态排雷：`repo_triage.py` 只读扫描本地仓库副本，输出 `CLEAN` / `INCONCLUSIVE` / `SUSPICIOUS`，不执行仓库代码。
- 安全配套：不可信文本清洗、GitHub 固定 commit SHA 读取、凭据暴露自检、本地仓库静态排雷。

## 仓库结构

```text
engine/
  a2a.py                  # 状态机 CLI
  repo_triage.py          # 本地仓库静态排雷
  github_safe_read.py     # GitHub 只读访问 / 硬化 clone
  sanitize_untrusted.py   # 外部文本清洗，输出数据信封
  security_preflight.py   # 凭据、git hooks、路径自检
  test_a2a.py             # 43 个用例
  test_repo_triage.py     # 14 个用例
  test_security.py        # 16 个用例
docs/
  PROTOCOL.md             # 协作协议精简主档 v2.4
  SECURITY.md             # 不可信内容与提示词注入防护 v1.1（含角色卡索引）
  security/               # 按角色分段安全速查卡（build/plan/executor/correct/doubter）
  engine.md               # 完整命令速查
  archive/                # 历史协议与安全基线版本
```

## 快速开始

在仓库根目录执行（若 `python` 不在 PATH，换成解释器绝对路径）：

```powershell
python -m unittest discover -s engine -v

python engine/a2a.py submit --id demo-1 --name demo `
  --goal "做一件事" --acceptance "测试通过"
python engine/a2a.py claim demo-1 --stage plan --agent plan
python engine/a2a.py next
python engine/a2a.py status demo-1 --json
```

默认数据库是仓库根下的 `state.db`；`tasks/`、`inbox/`、`BOARD.md` 也相对数据库所在目录生成，因此测试库天然隔离。

## 状态机

```mermaid
stateDiagram-v2
  [*] --> ready: submit
  ready --> running: claim
  running --> ready: done(plan/execute) / preempt / restart
  running --> waiting: block / deadline
  waiting --> ready: unblock / signal
  running --> completed: verify_pass
  completed --> delivered: deliver
  running --> failed: fail / verify_fail(超限)
  failed --> ready: retry
  ready --> waiting: deadline
  ready --> cancelled: cancel
  running --> cancelled: cancel
  waiting --> cancelled: cancel
  completed --> cancelled: cancel
  failed --> cancelled: cancel
  delivered --> [*]
  cancelled --> [*]
```

`stage` 只前进：`plan → execute → verify → deliver`；`verify FAIL` 回到 `execute`，默认最多返工 2 轮。

## 文档

- [`docs/PROTOCOL.md`](docs/PROTOCOL.md) — 协作协议精简主档 v2.4（保留全部硬门禁与核心流程）。
- [`docs/security/`](docs/security/) — 按角色拆分的安全速查卡（最小上下文，各角色只读自己那一张）。
- [`docs/SECURITY.md`](docs/SECURITY.md) — 威胁模型、信任分级、GitHub 规则、仓库静态排雷 repo_triage 用法（v1.1，含角色卡索引）。
- [`docs/engine.md`](docs/engine.md) — 全部命令、参数、退出码、inbox 格式。
- [`docs/archive/`](docs/archive/) — v1、v2.0、v2.1、v2.3 协议与 SECURITY v1.0 原文，只读保留。

## 配置

| 变量 / 参数 | 作用 | 默认 |
|---|---|---|
| `--db PATH` | SQLite 数据库位置 | 仓库根 `state.db` |
| `--openbot-db PATH` / `OPENBOT_DB` | `ctx check/list` 只读 OpenBot 投影库 | 无；未指定或文件不存在时退出 2 |
| `A2A_ALLOWED_ROOTS` | 允许写入的根目录，多个用系统路径分隔符（Windows `;`，POSIX `:`） | 仓库根 |
| `GITHUB_READ_TOKEN` | `github_safe_read.py` 的只读 token | 无（匿名，60 次/小时） |
| `GITHUB_TOKEN` | 上面的兜底变量 | 无 |

`--db` 与 `--artifact` 必须位于允许根目录下，否则退出码 2。

## 测试

```powershell
python -m unittest discover -s engine -v
```

73 个用例全部使用仓库内 `.test-tmp/` 的隔离目录，不会碰生产数据。

## 范围说明

本仓库从作者的本地 OpenBot 工作区整理而来。发布时移除了：

- `tasks/` 下的实际任务记录（含个人项目信息）；
- `state.db` 运行数据库与会话状态；
- 本机绝对路径和本机权限基线，改为 `A2A_ALLOWED_ROOTS` 与通用模板。

本次更新（v2.4）：将 `docs/PROTOCOL.md` 精简为主档并新增 `docs/security/` 角色速查卡（完整 v2.3 与 SECURITY v1.0 已归档至 `docs/archive/`）；保持路径可移植化（`A2A_ALLOWED_ROOTS`、相对默认库、无本机路径）。

## License

[MIT](LICENSE) © 2026 chornensd
