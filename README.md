# neatfrp

[![npm version](https://img.shields.io/npm/v/neatfrp)](https://www.npmjs.com/package/neatfrp)
[![license](https://img.shields.io/npm/l/neatfrp)](https://github.com/q32757468/neatfrp)
[![repository](https://img.shields.io/badge/GitHub-q32757468%2Fneatfrp-blue)](https://github.com/q32757468/neatfrp)

轻量级、高性能、**零运行时依赖**的 Node.js 内网端口穿透 CLI（支持 TCP 与 HTTP / WebSocket）。

## 特性
- **开箱即用 `npx`**：源码 TypeScript，发布产物 `dist/` 无任何第三方运行时依赖（兼容 Node.js `>=20`）。
- **轻量高性能数据面**：单端口复用控制信道与 `workConn` 空闲连接池；数据面切换裸 TCP 流直接 `pipe` + `setNoDelay(true)`，复用内核拥塞控制与背压，无跨流队头阻塞。
- **支持 TCP 与 HTTP 转发**：
  - `-p / --tcp`：纯 TCP 透明字节流转发（适合数据库、SSH、自定义协议、HTTP/HTTP2）。
  - `--http`：轻量 HTTP 反向代理（自动补充 `X-Forwarded-For` / `X-Forwarded-Proto` / `X-Forwarded-Host`，透传 WebSocket `Upgrade`，可选 `--rewrite-host`，在 `ready` JSON 中直接返回公网 `url`）。
- **基础安全默认开启**：HMAC-SHA256 挑战-应答鉴权（`timingSafeEqual`），优先从 `NEATFRP_TOKEN` 环境变量读取；支持 TLS / mTLS 与 `--allow-ports` 范围限制。
- **CLI 契约**：无交互式提示、`--json` 严格分离 `stdout` 数据/事件与 `stderr` 错误/日志、`--detach` IPC 同步等待就绪并返回真实端口与 URL、`--ttl` 防僵尸进程、`--dry-run` 脱敏预览、`capabilities --json` 自描述 Schema 与统一语义化退出码。

## 快速使用

### 服务端
```bash
NEATFRP_TOKEN=change-me npx neatfrp server \
  --port 7000 \
  --allow-ports 10000-20000 \
  --public-host 1.2.3.4
```

### 客户端（HTTP，自动分配远程端口，后台启动并返回 JSON）
```bash
NEATFRP_TOKEN=change-me npx neatfrp client \
  -s 1.2.3.4:7000 \
  --http 3000 \
  --rewrite-host \
  --ttl 3600 \
  --detach \
  --json
```

### 客户端（TCP + HTTP 多条规则）
```bash
NEATFRP_TOKEN=change-me npx neatfrp client \
  -s 1.2.3.4:7000 \
  -p 5432:15432 \
  --http 127.0.0.1:8080:18080
```

### 生命周期管理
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

> 仅允许无鉴权本地调试时可显式传入 `--insecure-no-auth`。
>
> 当前版本说明：
> - TCP 代理采用全双工关闭模型（暂不透传 TCP half-close / `allowHalfOpen`）。
> - HTTP 反向代理每次请求独占一条预热 `workConn`，向上游显式发送 `Connection: close` 以避免 FD 驻留。
