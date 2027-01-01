# neatfrp

[![npm version](https://img.shields.io/npm/v/neatfrp)](https://www.npmjs.com/package/neatfrp)
[![license](https://img.shields.io/npm/l/neatfrp)](https://github.com/q32757468/neatfrp)
[![repository](https://img.shields.io/badge/GitHub-q32757468%2Fneatfrp-blue)](https://github.com/q32757468/neatfrp)

轻量级、高性能、**零运行时依赖**的 Node.js TCP 内网端口穿透 CLI。

## 特性
- **开箱即用 `npx`**：源码 TypeScript，发布产物 `dist/` 无任何第三方运行时依赖（兼容 Node.js `>=20`）。
- **纯 TCP 高性能数据面**：单端口复用控制信道与 `workConn` 空闲连接池；数据面切换裸 TCP 流直接 `pipe` + `setNoDelay(true)`，复用内核拥塞控制与背压，无跨流队头阻塞，天然透传 HTTP / WebSocket / HTTPS / SSH / 数据库等任意 TCP 协议。
- **可选鉴权与安全配置**：默认无需配置 token 即可启动；一旦通过 `--token`、`NEATFRP_TOKEN`（或 `--token-env`）或配置文件提供密钥，即启用 HMAC-SHA256 挑战-应答鉴权（`timingSafeEqual`）。同时支持 TLS / mTLS 与 `--allow-ports` 范围限制。
- **CLI 契约**：无交互式提示、`--json` 严格分离 `stdout` 数据/事件与 `stderr` 错误/日志、`--detach` IPC 同步等待就绪并返回真实端口、`--ttl` 防僵尸进程、`--dry-run` 脱敏预览、`capabilities --json` 自描述 Schema 与统一语义化退出码。

## 快速使用

### 服务端（无需 token）
```bash
npx neatfrp server \
  --port 7000 \
  --allow-ports 10000-20000
```

如需启用鉴权，设置 `NEATFRP_TOKEN`（或 `--token`）：
```bash
NEATFRP_TOKEN=change-me npx neatfrp server \
  --port 7000 \
  --allow-ports 10000-20000
```

### 客户端（自动分配远程端口，后台启动并返回 JSON）
```bash
npx neatfrp client \
  -s 1.2.3.4:7000 \
  -p 3000 \
  --ttl 3600 \
  --detach \
  --json
```

### 客户端（指定远程端口 / 多条规则）
```bash
NEATFRP_TOKEN=change-me npx neatfrp client \
  -s 1.2.3.4:7000 \
  -p 5432:15432 \
  -p 127.0.0.1:8080:18080
```

### 生命周期管理
状态文件按 `<stateDir>/<role>-<name>.json` 存放。目录优先级：`--state-dir` > `config.stateDir`（仅 `server`/`client`）> `NEATFRP_STATE_DIR` > `XDG_RUNTIME_DIR/neatfrp` > `os.tmpdir()/neatfrp-<uid>`。`--name` 需匹配 `/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/`。

```bash
npx neatfrp status --role client --name default --json
npx neatfrp stop   --role client --name default --json
npx neatfrp capabilities --json
```

### 退出码
| Code | 含义 |
| --- | --- |
| `0` | 成功 |
| `1` | 内部错误 (`E_INTERNAL`) |
| `2` | 参数/配置/缺 token 错误 |
| `3` | 鉴权失败 (`E_AUTH_FAILED`) |
| `4` | 端口占用 / 越权 / 资源超限 |
| `5` | 网络连接失败 / 超时 / 断连 |
| `6` | 进程未运行或状态文件异常 |

## 本地开发与验证
```bash
cd neatfrp
npm install
npm test
npx . capabilities --json
```

> 说明：
> - TCP 代理采用全双工关闭模型（暂不透传 TCP half-close / `allowHalfOpen`）。
> - 若暴露在公网环境，建议设置 `NEATFRP_TOKEN` 并配合 TLS 与 `--allow-ports`。如需注入 `X-Forwarded-*` 或改写 `Host` 头，可在服务端前置 Nginx / Caddy 等反向代理（配合 `--proxy-bind 127.0.0.1`）。
