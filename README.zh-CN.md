<div align="center">

# HexVault

**一个私密的加密保险库，保存你的文件、笔记、密码和一次性验证码。**
所有数据都在你自己电脑上的一个文件夹里，用只有你知道的密码加密。

[![CI](https://github.com/hesamsarian11/hexvault/actions/workflows/ci.yml/badge.svg)](https://github.com/hesamsarian11/hexvault/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-6d7dff.svg)](LICENSE)
![Rust 1.89+](https://img.shields.io/badge/rust-1.89%2B-informational)
![Node 22+](https://img.shields.io/badge/node-22%2B-informational)

[English](README.md) · **简体中文** · [Español](README.es.md)

</div>

---

## 目录

- [为什么选择 HexVault](#为什么选择-hexvault)
- [功能](#功能)
- [安全概览](#安全概览)
- [快速开始](#快速开始)
- [两步验证](#两步验证)
- [为登录项生成验证码](#为登录项生成验证码)
- [命令行](#命令行)
- [架构](#架构)
- [项目结构](#项目结构)
- [开发](#开发)
- [常见问题](#常见问题)
- [许可证](#许可证)

## 为什么选择 HexVault

- **本地优先。** 没有账号、没有服务器、没有同步。你的数据就是一个普通文件夹，可以像其他文件一样备份。
- **小而可审计。** 所有密码学运算都由一个 Rust 核心完成，浏览器界面不做任何加密。
- **坦诚说明局限。** [SECURITY.md](SECURITY.md) 写明了它能防什么、不能防什么。

## 功能

| 方面 | 内容 |
| --- | --- |
| **保险库** | 任意大小的文件（以 1 MiB 加密分块流式处理）、笔记、密码和带标签的记录 |
| **登录** | Argon2id 口令拉伸；可选的**两步验证**（验证器应用和恢复码） |
| **登录项** | 密码生成器、强度提示、与每个登录项一起保存的**实时一次性验证码**、密码健康检查 |
| **整理** | 收藏、最近、文件夹、标签、搜索、排序 |
| **安全** | 带倒计时的自动锁定、标签页隐藏时锁定、剪贴板自动清除、完整性检查 |
| **迁移** | 受密码保护的 `.hvault` 包，用于导出和导入 |
| **界面** | 简洁的明暗主题、键盘快捷键、适配小屏幕 |

## 安全概览

| 能防御 | **不能**防御 |
| --- | --- |
| 复制了保险库文件夹但不知道密码的人 | 保险库解锁期间，以你的身份运行的恶意软件 |
| 数据被篡改、截断或调换（每个分块和目录都有认证） | 忘记密码。没有后门，也没有恢复密钥 |
| 恶意构造的文件中过弱或过于苛刻的密钥派生参数 | 偷看你输入密码的人，或被盗的已解锁会话 |
| 被截获的一次性验证码在网页登录中被重放 | 会改变加密本身的第二因素，见[下文](#两步验证) |

密码学：Argon2id（默认 64 MiB、3 轮；下限 19 MiB、2 轮）、HKDF-SHA256、XChaCha20-Poly1305。在把无法承受丢失的数据交给它之前，请先阅读 [SECURITY.md](SECURITY.md)。

## 快速开始

需要 Rust 1.89 或更高版本，以及 Node 22 或更高版本。

```sh
# 1. 构建命令行程序
cargo build --release -p hexvault-cli

# 2. 构建浏览器界面
cd web && npm install && npm run build && cd ..

# 3. 用同一个进程运行两者
./target/release/hexvault web --data-dir ~/HexVault --ui-dir web/dist
```

打开 <http://127.0.0.1:7878>，创建保险库，然后在侧边栏的某个**分类**（密码、笔记、记录或文件）中添加第一个条目。

带热重载的界面开发：

```sh
./target/release/hexvault web --data-dir ~/HexVault   # API 位于 127.0.0.1:7878
cd web && npm run dev                                 # 界面位于 127.0.0.1:5173
```

## 两步验证

打开 **Security → Two-step verification**，点击 *Set up*。

1. 把显示的密钥添加到验证器应用（Proton Authenticator、Aegis、2FAS、Google Authenticator）。
2. 输入 6 位验证码进行确认。HexVault 会**只显示一次八个恢复码**，请离线保存。
3. 此后在浏览器中解锁时，先输入密码，再输入验证码。

行为说明：

- 标准 TOTP（RFC 6238）。错误验证码以恒定时间比较被拒绝；已使用过的验证码不能再次使用；连续五次输错会终止会话。
- 每个恢复码只能使用一次，且只以哈希形式保存。
- 关闭两步验证需要当前验证码或恢复码。

> **适用范围，直说如下。** 第二步验证保护的是网页界面和本地 API，它**不是**第二把加密密钥。如果有人复制了保险库文件夹并得知密码，仍可用其他程序打开它。详见 [SECURITY.md](SECURITY.md)。

## 为登录项生成验证码

把网站提供的设置密钥（或 `otpauth://` 链接）粘贴到密码条目中，HexVault 就会在该条目以及 **Authenticator** 页面显示带倒计时的实时验证码。支持 SHA-1、SHA-256、SHA-512，位数为 6 到 8。密钥保存在条目的加密内容中，不会出现在可搜索的元数据里。

## 命令行

密码从不作为命令行参数传入。

```sh
hexvault vault create ~/Documents/personal.hvault --label Personal
hexvault file import ~/Documents/personal.hvault ~/Downloads/report.pdf --folder taxes
hexvault note add ~/Documents/personal.hvault --title Letter --body-file letter.txt
hexvault password generate
hexvault password add ~/Documents/personal.hvault --title Mail --username ada --generate
hexvault record add ~/Documents/personal.hvault --title Bank --field branch=north --secret pin=0000
hexvault doctor ~/Documents/personal.hvault --verify
hexvault package export ~/Documents/personal.hvault ~/Backups/personal.hvault
```

`hexvault web` 默认监听 `127.0.0.1:7878`。绑定到其他地址需要 `--allow-remote`，此时所有能访问该端口的客户端都会被信任。会话默认在空闲 15 分钟后过期（`--session-minutes`）。

## 架构

```text
 浏览器 (React)                  hexvault web (Rust, 仅本机回环)             磁盘
┌──────────────────┐  HTTP/JSON  ┌─────────────────────────────────┐   ┌─────────────────┐
│ 不做任何加密     │ ──────────▶ │ 会话 + 第二步验证 + API         │   │ 保险库文件夹    │
│ 只显示你打开的   │ ◀────────── │ core：笔记、登录项、TOTP        │ ─▶│ 加密分块        │
│ 已解密数据       │             │ storage：Argon2id、XChaCha20    │   │ 加密目录        │
└──────────────────┘             └─────────────────────────────────┘   └─────────────────┘
```

## 项目结构

| 路径 | 作用 |
| --- | --- |
| `crates/hexvault-crypto` | Argon2id、HKDF、XChaCha20-Poly1305、HMAC 一次性验证码。唯一调用密码学库的 crate |
| `crates/hexvault-storage` | 目录式保险库、流式分块、包、完整性检查 |
| `crates/hexvault-core` | 笔记、密码、记录、验证器密钥、搜索、第二步验证 |
| `crates/hexvault-web` | 本地 HTTP API 与界面的静态文件服务 |
| `crates/hexvault-cli` | `hexvault` 可执行文件 |
| `web/` | 浏览器界面（Vite、React、TypeScript） |
| `docs/` | [磁盘格式](docs/FORMAT.md)、[安装说明](docs/INSTALL.md)、决策记录 |

## 开发

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

cd web && npm test && npm run build
```

测试使用密钥派生的下限（19 MiB，t=2），仍是同一个 Argon2id，并非绕过。参见 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 常见问题

**忘记密码还能恢复保险库吗？** 不能，这正是设计目的。请把密码保存在安全的地方。

**浏览器能看到我的密钥吗？** 不能。密钥只存在于 Rust 进程中，页面只会收到你打开的数据。

**两步验证是第二把加密密钥吗？** 不是，它保护的是网页登录。见[两步验证](#两步验证)。

**能对照已知泄露库检查我的密码吗？** 不能。健康检查在本机内存中离线运行，无法得知是否发生过泄露。

**能在另一台电脑上使用吗？** 导出一个包，拷贝过去，再在那里导入。

## 许可证

[MIT](LICENSE) © 2026 HexVault contributors。
