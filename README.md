# EnvGuardCC

**开源、本地运行的 Claude 环境检测、防误连与封号复盘工作台。**

在一个界面中完成浏览器与客户端环境检测、主动负向探测、虚拟网卡（TUN）与底层防火墙加固、出口锚定与漂移硬熔断、Claude 账号只读自检，以及健康检测与封号复盘分析。

[English](README.en.md) · [下载安装](#下载安装) · [快速开始](#快速开始) · [App 界面与操作](#app-界面与操作) · [源码运行](#源码运行) · [交流与支持](#交流与支持) · [问题反馈](https://github.com/AACS111/EnvGuardCC/issues)

![EnvGuardCC 概览工作台](docs/images/image01.png)

![健康检测结论与 Claude 账号自检](docs/images/image02.png)

> 检测得分用于环境自查，不等于账号封禁概率，也不保证登录、订阅或账号状态。本项目不提供 Claude 账号、订阅或代理节点。

## 能做什么

| 能力 | 说明 |
| --- | --- |
| 环境检测与负向探测 | 检查 49 项浏览器与客户端环境信号（时区、语言、区域、WebRTC、DNS、出口等），并支持主动绕过代理探测 IPv6 直连、UDP/53 DNS、STUN 与常见本地代理端口暴露。 |
| 虚拟网卡优先与防误连 | 已就绪的虚拟网卡（TUN）优先级高于系统代理，TUN 未就绪时自动读取系统代理端口，无需手动配置；默认开启「退出后保持防误连锁定」，防止关闭软件后意外直连。 |
| 底层网络加固 | 支持 Windows 防火墙拦截受管进程 QUIC（UDP 443）、公网 IPv6 出站与 STUN/DNS 非 443 UDP 漏流，并同步适配受管浏览器与 Claude Code 语言环境。 |
| 出口锚定与漂移硬熔断 | 内置中国大陆 IPv4 网段离线兜底拦截；支持锁定国家/州省/城市/静态 IPv4，出口漂移时自动合闸阻断，并可联动关闭受管浏览器。 |
| 健康检测与封号复盘 | 汇总实时监测事件、本机账号指纹、近 14 天客户端日志与备份溯源，按「网络与防护 / 运行环境 / 账号与指纹 / 历史溯源」4 大类彩色分组呈现，一键导出 Markdown 复盘报告。 |
| 账号自检与隔离配置 | 通过受管浏览器只读查询 Claude 账号存活、套餐、KYC 与 `hold_notice` 风控状态（不读取或保存 Cookie/Token），支持多账号配置隔离与出口 IP 绑定核验。 |
| 元数据自动清洗 | 支持在本地网关与剪贴板后台自动清洗 PNG、JPEG、PDF 敏感元数据，降低文件附带环境特征泄露风险。 |
| 本地运行与开源审查 | 桌面端基于 Tauri 2，内置 Node.js；全部数据与检测保存在本地，无私有云端后台，源码可自行构建与审查。 |

## 下载安装

当前版本 **0.3.4**。请查看 [0.3.4 发布说明](docs/releases/v0.3.4.md) 或浏览 [全部版本](https://github.com/AACS111/EnvGuardCC/releases)。

| 平台 | 安装包 | 其他形式 |
| --- | --- | --- |
| Windows x64 | [EXE 安装器](https://github.com/AACS111/EnvGuardCC/releases/download/v0.3.4/EnvGuardCC-Setup-0.3.4.exe) | [便携 ZIP](https://github.com/AACS111/EnvGuardCC/releases/download/v0.3.4/EnvGuardCC-Windows-x64.zip) |
| macOS · Apple Silicon | [DMG 安装镜像](https://github.com/AACS111/EnvGuardCC/releases/download/v0.3.4/EnvGuardCC-0.3.4-arm64.dmg) | [应用 ZIP](https://github.com/AACS111/EnvGuardCC/releases/download/v0.3.4/EnvGuardCC-macOS-arm64.zip) |

[SHA-256 校验值](https://github.com/AACS111/EnvGuardCC/releases/download/v0.3.4/SHA256SUMS.txt)

- **Windows**：运行安装器，或完整解压便携包后运行 `EnvGuardCC.exe`，保留同目录文件。需要系统 WebView2；安装器会在缺失时联网安装，便携版需自行准备。安装包尚未进行代码签名。
- **macOS**：打开 DMG，将应用拖入 Applications，再从“应用程序”启动。当前采用 ad-hoc 签名，尚未进行 Developer ID 签名和公证；首次打开可能需要在“系统设置 → 隐私与安全性”中允许。
- 两个平台的桌面包均内置 Node.js，最终用户无需另装 Node.js。

## 快速开始

1. **启动代理客户端并开启虚拟网卡（TUN）**：在你的代理客户端（如 FlClash / Clash Verge）中开启虚拟网卡（TUN）和自动路由；若未使用 TUN，开启系统代理即可，EnvGuardCC 会自动读取，无需手动填写端口。
2. **启动 EnvGuardCC**：等待右上角显示“本机服务已连接”。
3. **检查出口与运行检测**：点击顶栏「检测」，查看浏览器与客户端得分、出口地区与主动负向探测结果。若代理客户端使用「规则模式」，可在「设置 → 网络与代理」复制 FlClash/Clash 防分裂覆写规则。
4. **开启环境防护**：确认虚拟网卡路由核验通过后，点击「启动环境防护」；通过「启动保护浏览器」或受管启动入口访问 Claude。macOS 首次安装或更新系统服务时授权一次，后续启停与恢复复用。
5. **实时监测与封号复盘**：在「保护对比」查看实时出口漂移、TUN 掉线、QUIC 规则与进程并发；随时点击「健康检测」查看按 4 大类分组的详细排查与历史溯源，或在左下角账号入口执行 Claude 账号只读自检。
6. **退出与锁定**：默认开启「退出后保持防误连锁定」，关闭软件后仍保持受保护站点断网防误连；如需退出后恢复直连，可在「设置 → 防护与自动化」中关闭该开关，再从托盘或应用菜单退出。

## App 界面与操作

以下截图取自当前版本的本地工作台界面，节点出口 IP 与个人账号信息均已打码处理。

### 顶栏与导航

| 入口 | 用途 |
| --- | --- |
| 本机服务状态 | 确认本机助手与后台是否连接；未连接时部分操作不可用。 |
| 检测 | 重新采样环境；按钮在运行时显示“检测中…”。 |
| 启动 / 关闭环境防护 | 应用可回滚的保护设置，或从备份恢复原始配置。 |
| 概览 / 测试项目 / 保护对比 | 切换三个核心工作页面。 |
| 设置 | 左侧纵向分组设置：「防护与自动化」「网络与代理」「桌面与关于」。 |
| 账号配置卡片（左下角） | 查看当前本机 Claude 账号与设备标识、执行只读账号自检、切换多账号隔离配置。 |
| 检查更新 | 查看当前版本、最新正式版本与更新说明；有匹配安装包时显示“可更新”，提供下载入口。 |

### 概览：先看状态，再看异常

概览集中展示环境防护状态、浏览器与客户端检测得分、当前出口与目标对齐环境、受管浏览器/客户端启动入口，以及按优先级排列的「需要关注」异常项（本文顶部截图展示了新版概览布局）。

### 测试项目与主动负向探测

支持“全部 / 异常 / 未判定 / 通过”筛选与关键词搜索，并内置**主动负向探测（Active Negative Probing）**，真实发起绕过代理的 IPv6、UDP/53 DNS、STUN 以及 `127.0.0.1` 常见代理端口暴露检测，如实区分已阻断、存在暴露与未检测。

![测试项目与主动负向探测](docs/images/envguardcc-checks.png)

### 保护对比与实时运行监测

页面提供「实时运行监测」与「前后基线对比」两个视图：实时追踪出口 IP 与漂移次数、TUN 路由与掉线记录、QUIC 防火墙规则、并发进程峰值、非受管桌面端告警及本机账号指纹，并可一键打开「健康检测」。

![保护对比与实时运行监测](docs/images/envguardcc-comparison.png)

### 健康检测与封号复盘报告

综合实时监测事件、账号自检、本机指纹以及近 14 天 Claude 客户端日志与备份溯源，将所有排查项统一归并并按 **4 大类彩色标签**（网络与防护 / 运行环境 / 账号与指纹 / 历史溯源）排序展示，支持展开查看原始证据并一键复制 Markdown 复盘报告。

![健康检测与封号复盘报告](docs/images/envguardcc-health-report.png)

### 设置：防护与自动化 / 网络与代理 / 桌面与关于

新版设置弹窗采用左侧纵向标签页，将配置清晰分为三类：

| 分组 | 配置内容 |
| --- | --- |
| 防护与自动化 | 退出后保持防误连锁定（默认开启）、公网 IPv6 出站阻断、STUN/DNS 非 443 UDP 漏流阻断、Claude Desktop 调试端口开关、受保护站点范围（Claude / Codex / Gemini）、图片与 PDF 元数据自动清洗、实时检测与间隔。 |
| 网络与代理 | 出口监测（自动优先虚拟网卡，TUN 未就绪时自动读取系统代理端口，无需手动配置）、出口锚定与漂移硬熔断、FlClash / Clash 防分裂覆写规则生成器（YAML / JS）。 |
| 桌面与关于 | 开机自启动、启动后自动开启保护、Claude 恢复初始化、运行提醒恢复、应用内使用文档与开源仓库入口。 |

![新版设置弹窗：防护与自动化](docs/images/envguardcc-settings.png)

## 平台与保护边界

桌面版自动优先使用已就绪的虚拟网卡（TUN）路由；TUN 未就绪时自动跟随系统代理或环境变量。应用负责网关、受管浏览器的连接、环境适配与恢复；全系统路由由用户现有的代理软件维护。

| 项目 | Windows x64 | macOS Apple Silicon |
| --- | --- | --- |
| Tauri 桌面包与本地工作台 | 提供 | 提供 |
| TUN 与环境防护准入 | 核验实际路由后放行 | 核验运行中的 utun 出口路由后放行 |
| 防火墙漏流阻断（QUIC / IPv6 / UDP） | 自动管理 Windows 防火墙规则 | 依赖代理客户端规则与系统路由 |
| 系统时区适配与恢复 | 依赖系统权限 | macOS 13+ 复用受限系统服务 |
| Claude 桌面端启动 | 支持受管安全模式启动与非受管检测 | 普通打开，不等同于受管浏览器保护 |

- **网络异常处置**：TUN 路由失效或触发出口漂移硬熔断时，会立即合闸本地防误连以防直连泄露；恢复路由或确认新锚点后即可继续使用。hosts 不能覆盖独立远端 DNS、加密 DNS 和已有连接等情况，不代表整机流量强制隔离。

## 常见问题

### 发布 GitHub 新版本后，应用会提示更新吗？

左下角“检查更新”会在本机服务连接后自动检查 GitHub 最新正式 Release，运行期间每 6 小时复查；点击按钮可手动检查。有更高版本且当前平台安装包已上传时显示“可更新”，点击后可查看版本说明、打开发布页并下载安装包。手动网络检查最短间隔为 1 分钟，自动检查结果在后台缓存 30 分钟。

更新检查只访问 GitHub 公开发布信息，不需要 GitHub Token 或项目私有服务，也不会自动安装或重启。下载后请先从托盘或应用菜单退出，等待原始配置恢复完成，再安装新版本。自行维护的分支可通过后台环境变量 `CHECKCC_UPDATE_REPOSITORY=owner/repository` 指定自己的公开 GitHub 发布仓库，沿用现有安装包命名。

### 关闭窗口后，为什么应用仍在运行？

关闭窗口会保留后台运行和当前保护。请通过托盘或应用菜单退出；若开启了「退出后保持防误连锁定」，退出后受保护站点将继续保持阻断直到再次打开本软件并启动防护。

### 为什么 Claude 账号自检会打开受管浏览器？

为避免无头脚本/Node.js 请求触发 Cloudflare 与浏览器指纹风控，同时不提取、不保存你的 `sessionKey` / Cookie，账号自检严格在真实有界面的受管浏览器同源上下文中只读执行。若受管浏览器本来就开着，会自动复用当前窗口。

### “Claude 恢复初始化”会清理什么？

此功能重置受支持的官方桌面客户端本地资料。先关闭环境防护并退出 Claude 和后台任务，再核对原生确认窗口列出的清理位置。登录状态、缓存、偏好、MCP 配置及本地 Cowork / 桌面会话资料会移至系统废纸篓或回收站，清空前可恢复；它保留 Claude 程序、浏览器、Claude Code、用户项目和云端数据。

### 数据是否会上传？

项目没有自建云端后台，配置、监测记录与检测结果均保存在本机。运行检测需要访问公开 IP／地区查询接口及目标站点。提交 Issue 或分享日志、截图前，请遮盖节点 IP、订阅 URL、API Key、账号 UUID 及其他个人数据。

## 源码运行

需要 **Node.js 20+、pnpm**。桌面开发另需 **Rust stable** 与平台构建工具：

- **Windows**：Visual Studio C++ Build Tools、Windows SDK、WebView2；桌面与系统设置操作另需 PowerShell 7。
- **macOS**：Xcode Command Line Tools；使用 Apple Silicon 环境进行当前桌面构建。

```bash
git clone https://github.com/AACS111/EnvGuardCC.git
cd EnvGuardCC
git switch develop
pnpm install --frozen-lockfile
```

启动桌面开发：

```bash
pnpm dev:tauri
```

或启动本地网页与配套服务：

```bash
pnpm dev
```

打开终端打印的本机地址。网页模式通常使用页面端口 `3000`、助手端口 `3001`、网关端口 `3010`；桌面模式默认使用页面端口 `3030`，后台端口由启动器管理。助手与网关仅监听回环地址；本项目面向本机使用，不应将控制接口开放到公网。

## 构建、验证与贡献

日常开发与外部 PR 以 `develop` 为集成目标，`main` 用于稳定版本。提交前请阅读[贡献指南](CONTRIBUTING.md)，按其中的完整验证流程执行，并注明测试平台和未验证范围。

常用验证命令：

```bash
pnpm lint
pnpm build
node --test --test-timeout=60000 scripts/check-*.mjs scripts/check-*.cjs tools/license-generator/check-license.mjs
pnpm test:tauri
# 先运行桌面开发或打包命令准备后台资源，再验证 Rust 宿主。
cargo test --manifest-path src-tauri/Cargo.toml --locked
```

构建当前平台桌面包：

```bash
pnpm desktop:package
pnpm desktop:installer
```

产物位于 `node_modules/.checkcc-dist`。Windows 生成 x64 便携 ZIP 与 EXE 安装器；macOS arm64 生成应用 ZIP 与 DMG。打包成功不能替代对应平台的安装、代理、时区授权和恢复验收；发布流程见[贡献指南](CONTRIBUTING.md#发布)。

## 更多文档

| 文档 | 内容 |
| --- | --- |
| [Tauri 桌面开发](docs/TAURI-DESKTOP.md) | 桌面架构、权限、构建、安装与验证。 |
| [网络兼容性](docs/NETWORK-COMPATIBILITY.md) | 网络场景与兼容性说明。 |
| [时区服务](docs/timezone-service.md) | macOS 时区辅助服务、授权及恢复。 |
| [环境操作](docs/environment-actions.md) | 环境检测与操作说明。 |
| [0.3.4 发布说明](docs/releases/v0.3.4.md) | 当前发布版本的变更记录。 |

## 交流与支持

<table>
  <tr>
    <th>微信交流</th>
  </tr>
  <tr>
    <td align="center">
      <a href="docs/images/wechat-contact.jpg"><img src="docs/images/wechat-contact.jpg" width="240" alt="作者微信好友二维码"></a><br>
      扫码添加作者微信，进群交流使用体验和建议。
    </td>
  </tr>
</table>

## ❤️ Sponsors

感谢以下朋友对 EnvGuardCC 开发与维护的支持：

| 打赏人 | 金额 |
| --- | --- |
| 森林系女孩～ | ¥100 |
| 韩金伯（3d传奇、热江开发） | ¥500 |
| 山水 | ¥88 |
| A文哥 | ¥88 |
| 倪老师 | ¥18 |

## Contributors

<a href="https://github.com/AACS111"><img src="https://avatars.githubusercontent.com/u/103710223?s=96&amp;v=4" width="48" height="48" alt="@AACS111"></a>
<a href="https://github.com/scoltzero"><img src="https://avatars.githubusercontent.com/u/27351714?s=96&amp;v=4" width="48" height="48" alt="@scoltzero"></a>

[查看完整贡献者列表](https://github.com/AACS111/EnvGuardCC/graphs/contributors)

## 技术栈与许可证

Next.js 16 · React 19 · TypeScript · Tailwind CSS 4 · Tauri 2 · Node.js

项目采用 [MIT 许可证](LICENSE)。随包分发的第三方组件保留各自许可证。
