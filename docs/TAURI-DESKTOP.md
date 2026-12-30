# Tauri 2 桌面开发与打包

客户端采用 Tauri 2 宿主与内置 Node 后台。Windows x64 使用系统 WebView2，macOS arm64 使用系统 WKWebView；不携带 Electron/Chromium。现有 React 页面与业务后台继续复用。

## 开发环境

- Node.js 20+、pnpm、Rust stable。
- Windows：Visual Studio C++ Build Tools、Windows SDK、PowerShell 7、WebView2。
- macOS：Xcode Command Line Tools；原生时区服务使用 Swift 编译。

```sh
pnpm install --frozen-lockfile
pnpm dev:tauri
pnpm test:tauri
```

`dev:tauri` 启动 Next 开发页面，再启动 Tauri。页面端口为 3030，开发助手与网关使用 3001/3010。退出开发启动器时先请求宿主正常退出，待配置恢复后才关闭 Next。恢复失败时保留应用供重试。

生产构建的页面端口默认也是 3030，但如果启动时探测到 3030 已被占用（最常见的是上一轮残留的 `desktop/backend.mjs` 后台进程），启动器会自动改用 3031–3049 中第一个空闲端口并把同一端口传给后台与窗口来源校验，因此不会因 `EADDRINUSE` 直接启动失败。需要固定端口时设置环境变量 `CHECKCC_DESKTOP_SITE_PORT`；开发版固定 3030，不受自动端口影响。

可选的仓库隔离 Rust 工具链位于 `node_modules/.tauri-tools/{cargo,rustup}`，构建脚本会在没有显式 CARGO_HOME/RUSTUP_HOME 时自动使用它；CI 使用正常安装的 Rust 工具链。

## 运行结构与权限

- Rust 负责窗口、托盘、单实例、自启动、原生确认与回收站，以及防休眠和唤醒/解锁通知。
- macOS 自启动沿用旧版 SMAppService.mainApp 注册，保留系统批准/禁用状态和 requires-approval 提示；登录启动标记通过系统 AppleEvent 读取。
- macOS 的 WKWebView 配置本地 HTTP 传输支持；窗口导航与原生能力继续由 Rust 的精确回环来源检查限制。
- `desktop/backend.mjs` 使用 Node 启动助手、网关和仅监听回环地址的页面服务。发行版后台端口动态分配，通过 `__CHECKCC_PORTS__` 注入页面。保留 HTTP 页面以支持受控 Chrome/Edge 打开相同页面。
- Rust/Node 通过 stdin/stdout 交换逐行 JSON：request/response 使用 id 关联；ready/failed/power 为后台事件。应用日志仅写 stderr。
- 页面可调用 `envGuardDesktop.getSettings/updateSettings/resetClaude`。权限动态绑定到 main 窗口的精确回环来源；不开放通用文件系统或进程启动方法。页面来源之外的 HTTP(S) 链接交给系统浏览器。
- `frontendDist` 配置的 HTTP 地址会被 Tauri 归为 Local：main 窗口需授予对应本地桌面命令权限；测试或开发中的其他端口仍按精确 Remote URL 授权。Rust 命令继续复核窗口标签和实际来源，不开放其他插件命令。
- Node 独立恢复原始配置，成功后才关闭网关和监听器。管道断开时尝试恢复，失败保留磁盘备份，下次启动继续恢复。

发行版沿用系统应用数据目录下的 `CheckCC/desktop-settings.json` 与 `CheckCC/state`，开发版使用 `check-cc`。Electron 浏览器缓存和页面 localStorage 不自动转换；后台设置和配置恢复备份保持兼容。

## 构建与交付

```sh
pnpm desktop:package
pnpm desktop:installer
```

打包先在隔离源目录导出 Next 页面并核验 CSS 与源码哈希，再构建 Tauri。完整前端只作为后台资源复制一次。后台携带官方 Node v22.23.2，版本与官方 SHASUMS256 校验值固定在 `scripts/node-runtime-manifest.json`；已缓存的压缩包每次仍须通过 SHA-256 校验，缓存存在时不再联网获取校验文件。更新 Node 版本时须从清单中的官方来源同步校验值。保留 TypeScript、运行时源码和对应平台的 classic-level 原生依赖，支持内置模拟测试。

产物位于 `node_modules/.checkcc-dist`：Windows 为 `EnvGuardCC-Windows-x64.zip`、`EnvGuardCC-Setup-<版本>.exe` 与 L1 核心热更包 `EnvGuardCC-core-<版本>-Windows-x64.tar.gz`；macOS 为 `EnvGuardCC-macOS-arm64.zip`、`EnvGuardCC-<版本>-arm64.dmg` 与 L1 核心热更包 `EnvGuardCC-core-<版本>-macOS-arm64.tar.gz`。

## 应用内双层自更新与开源自托管签名

桌面客户端内置双层自更新引擎（支持 Windows 安装版、Windows 便携 ZIP 版与 macOS App）：

- **L1 极速核心热更新**：构建期根据 Rust 宿主源码、Node 运行时清单、原生依赖与平台防误连/时区服务计算 32 位 `nativeFingerprint`。若新版本指纹与当前宿主一致，自动只下载约 2–3 MiB 的 `EnvGuardCC-core-*.tar.gz`（不含 `node`、Rust 宿主与原生依赖），校验后写入 `<user_data>/updates/core/releases/<version>` 槽位并重启切换；启动前两轮未就绪时宿主自动回滚至上一稳定版本。
- **L2 整包原生原子更新**：当底层宿主或运行时指纹变化时，自动按运行形态选择 NSIS 静默安装包、Windows 便携 ZIP 或 macOS App ZIP，由临时目录中的原生 Rust 接力进程等待旧 PID 完全退出后执行原地覆盖或原子目录替换（失败自动回滚）并重启。
- **安全交接默认流程**：更新包在后台复用已配置代理完成下载、Ed25519 验签与 SHA-256 校验（期间保持防护不断线）；就绪后依次执行：暂停当前防护 → 关闭本机 Claude 桌面进程与受管浏览器 → 恢复系统网络/代理/时区原始配置 → 应用更新并重启 → 若更新前开启了防护则重启后自动重新开启。
- **开源自托管与 Ed25519 签名**：运行 `node scripts/generate-update-key.mjs --write-public-key` 生成发布密钥对，将公钥写入 `scripts/update-public-key.json`（或构建期注入 `CHECKCC_UPDATE_PUBLIC_KEY`），私钥仅保存在 CI Secret `ENVGUARD_UPDATE_PRIVATE_KEY`。可选通过 `CHECKCC_UPDATE_ENDPOINT`（元数据中转）与 `CHECKCC_UPDATE_MIRROR`（下载加速镜像）自托管分发；所有镜像均强制受 Ed25519 签名与 SHA-256 约束。

Windows 安装器在系统缺少 WebView2 时联网安装。便携 ZIP 不携带 WebView2，需先在系统安装。安装器识别旧版 electron-builder NSIS 的注册记录，在旧目录替换客户端；发现旧版仍运行则停止，用户数据不随卸载删除。仅清理已识别旧安装中的 Electron 运行文件。

macOS APP 使用 ad-hoc 签名，不新增 Developer ID 或公证。签名外围应用时不重新签署时区 bridge；交付前核对 bridge cdhash 和 daemon 签名，发现变化拒绝交付。DMG 保留 Applications 入口和安装说明。

每次打包写入 `tauri-size-<平台>.json`，记录 ZIP 和安装体积；如果本机存在旧 Electron 产物，同时记录其版本与大小。只有 `referenceIsSameVersion` 为 true 才适合作同版本参考；不同源码版本仍需重建旧包才能严格比较。

## 验证

```sh
pnpm lint
pnpm build
node --test --test-timeout=60000 scripts/check-*.mjs scripts/check-*.cjs tools/license-generator/check-license.mjs
cargo test --manifest-path src-tauri/Cargo.toml --locked
```

Rust 检查前需有 `node_modules/.checkcc-tauri-backend` 目录，开发/打包命令会生成。两平台分别验证安装升级、单实例、托盘、自启动、原生回收站、保护恢复、时区授权和唤醒。Windows 还需覆盖缺少 WebView2 及无外部 Node 的环境。

设置 `CHECKCC_DESKTOP_SMOKE=1`、独立 `CHECKCC_DESKTOP_USER_DATA` 和 `CHECKCC_SMOKE_REPORT` 后启动发行版可执行文件，可检查真实 WebView、样式、助手、网关、原生设置桥及渲染进程隔离。必要时设置 `CHECKCC_DESKTOP_SMOKE_PORT` 使用隔离端口；权限仍精确绑定该端口。测试不会自动开启保护。

`pnpm test:desktop:smoke` 会自动准备上述隔离环境、从 PATH 移除外部 Node，并测试当前平台已打包的客户端。Windows 应用位于 `node_modules/.checkcc-dist/EnvGuardCC-tauri-win32-x64`，macOS 位于 `EnvGuardCC-tauri-darwin-arm64`，与旧 Electron 输出目录分开。

冒烟测试的防误连生命周期使用独立状态目录中的 `smoke-hosts` 文件，不修改系统 hosts、防火墙或安装特权服务。它覆盖真实宿主、WebView、后台连接与设置保存；系统防误连和授权仍需在对应平台单独验收。缺少独立的数据、状态或报告目录时，测试拒绝启动。

默认冒烟测试将隔离端口配置为测试实例的 frontendDist，覆盖与正式 3030 地址相同的 Local ACL 路径；`node scripts/smoke-desktop.mjs --remote-acl` 覆盖 Remote 路径。测试保留正式插件链，只隔离单实例标识、数据和端口，并断言使用正式 Tauri 配置、URL 分类符合预期、无关 autostart 插件命令被拒绝。此前仅随机端口测试覆盖 Remote，漏掉了正式地址的 Local 权限；现已修正并纳入 Windows CI。

macOS 的 CI 构建成功不能替代原生功能验收；尚未完成实际验证时应明确标记，不能声明已验证。

## 本次 Windows 验证（0.1.2）

使用相同前端导出资源，将 develop `cb18373` 的 Electron 宿主在隔离目录重新打包，和 Tauri 0.1.2 对比：

| 产物 | Electron | Tauri 2 | 减少 |
| --- | ---: | ---: | ---: |
| Windows x64 ZIP | 190.4 MiB | 43.8 MiB | 77.0% |
| 解压后应用 | 486.7 MiB | 130.4 MiB | 73.2% |

Tauri NSIS 安装器为 27.7 MiB。详细字节数保存在产物目录的 `tauri-size-Windows-x64.json`。

- ESLint、Next 静态生产构建、Rust 原生权限边界测试通过。
- 完整 Node 回归以 `--test-concurrency=2` 运行：226 通过、3 项平台相关测试跳过，无失败或取消。此前并行编译期间一个 Chromium 测试超过其 15 秒上限；单独重跑与降低并发后的完整回归均通过。
- 真实 WebView 冒烟测试通过：隔离数据、随机端口、PATH 移除外部 Node，验证样式、助手、网关、原生设置桥与渲染进程隔离。
- 桌面设置连接会在页面导航完成后重试桥接，避免首次 React 挂载早于接口就绪导致控件一直禁用；Tauri 字符串错误转换为 Error，保留可见错误信息。新增 3 项连接时序回归通过。
- 控件回归检查真实 DOM：启动保护开关可用、实际点击开启并保存、再关闭并保存；重置按钮解除禁用。测试仅修改隔离 profile 的启动选项，不重置真实 Claude 数据。
- Local/Remote 两组真实 WebView ACL 测试均通过：`tauriDevMode=false`，Local 组 `frontendMatchesPage=true`，Remote 组为 false；三个桌面控件均可用，开关保存与恢复通过，无关插件命令仍被拒绝。
- 直接用发行包内 Node 运行模拟自检：14 项通过；包内 classic-level 原生数据库读写通过。
- Windows 安装器编译通过；安装/卸载钩子位于 Tauri 默认强制结束进程检查之前，要求先正常退出应用。
- 安装保护直接使用 Windows Toolhelp 进程快照，按完整进程名匹配；不解析 tasklist 输出，也不依赖安装脚本的暂存寄存器。`pnpm test:installer` 用实际 NSIS 探针验证未运行放行、运行拦截且不结束进程、退出后放行三种场景，CI 在 Windows 打包后执行。

待实机验收：macOS arm64 构建与系统集成、Windows 旧版就地升级/卸载、系统缺少 WebView2 的联网安装，以及登录启动和系统睡眠/解锁。这些项目不计入已通过的验证。

## 外部代理与旧版本升级

打开「设置 → 本地代理」选择自动跟随系统网络，或扫描常见回环端口并选用本机代理。也可手动保存 `http://127.0.0.1:7890` 或 `socks5://127.0.0.1:1080`。选项保存在应用状态目录的 `external-proxy.json`。

自动模式依次读取 `CHECKCC_PROXY`、代理环境变量和系统静态代理；均无配置时使用系统路由。显式代理失败会返回错误。出口检测经当前选择请求公开 IP 情报服务，受管浏览器使用相同代理地址。

Windows 和 macOS 上，Claude 等受保护站点需要启用代理客户端的虚拟网卡和自动路由，并启动环境防护。后台核验实际 IPv4 出口路由，两处公网目标都必须经运行中的 TUN 接口。确认路由失效时暂停保护会话。TUN 恢复后，如果用户仍保持防护开启意愿，应用会重新核验并恢复会话。通过本机助手打开 Claude、启动受管浏览器或直接接入环境配置也执行路由准入检查。

Windows 在启动防护时，会先通过 Windows Filtering Platform 为已识别的 Claude 可执行文件提交 IPv4 和 IPv6 出站策略，再移除启动前的全量封锁。该策略允许本机回环和经已核验 TUN 接口的连接。TUN 消失时，物理网卡上的出站连接会匹配阻断规则。路由或策略提交失败时保留原封锁。此策略按可执行文件路径生效，受管启动 Claude 时会重新识别路径。

macOS 本地防误连沿用受管 hosts 区块，并与时区操作共用已签名的受限 XPC 系统服务。首次运行会请求一次管理员授权以安装或更新该服务；之后启动/关闭保护、退出恢复及重新打开应用均复用已安装服务，无需逐次输入密码。只有受信客户端签名或服务二进制发生变化、服务被删除或损坏时才需要重新授权；界面更新但服务未变化时也可继续复用。取消授权后后台不会反复弹窗，需显式重试。退出应用只恢复 EnvGuardCC 的 hosts 区块和原配置，不卸载服务；卸载服务前同样清除其受管区块。服务仅接受固定时区操作和经过校验的域名列表，固定写入 `/private/etc/hosts`，不接受任意文件路径、原始文件内容或 shell 命令。安装暂存文件保存在系统临时目录，不修改已签名应用包。

Claude Code 网关在启动期间默认阻断未走代理的公网转发。确认 TUN 掉线后，网关会中断该路由上的已有请求。Windows 的「退出后保持防误连锁定」会立即同步到已运行的提权守护进程。

macOS 普通启动的 Claude Desktop、非受管客户端及 Windows 出站规则尚未覆盖的程序，需要由系统级出站策略兜底。应在现有 TUN/VPN 客户端启用断线阻断，或使用系统防火墙限定这些程序的出站接口。策略应覆盖 IPv4 和 IPv6，并在隧道不可用时阻断物理网卡出站。系统代理与 hosts 只覆盖遵循这些配置的连接，无法替代出站策略。macOS 的普通打开入口仅核验当前 TUN 路由，不验证外部断线阻断策略是否生效。

概览的「一键开启虚拟网卡」默认尝试 `http://127.0.0.1:9090` 上的 Mihomo 控制接口。若客户端使用其他端口或配置了认证，可在启动 EnvGuardCC 前给当前进程设置 `CHECKCC_MIHOMO_CONTROLLER` 和 `CHECKCC_MIHOMO_SECRET`。控制地址仅支持本机 IP 回环。代理客户端需要有启动 TUN 的权限并已设置自动路由。控制接口不可用时，在代理客户端手动开启虚拟网卡即可。 [Mihomo 控制接口](https://wiki.metacubex.one/zh/config/general/)

FlClash 用户可先在基本配置中启用仅本地的外部控制接口，再点击 EnvGuardCC 的「一键开启虚拟网卡」。Windows 和 macOS 均复用该接口，EnvGuardCC 通过接口变更内核运行状态，随后以所在平台的实际路由复检为准。使用其他代理客户端或未开放控制接口时，请在客户端中手动启用 TUN 和自动路由。

旧版用户在覆盖安装前，应关闭旧版的严格模式和保护并正常退出，然后用旧版源码的 `pnpm kernel:host:uninstall` 卸载曾安装的宿主。若旧版异常退出后访问仍被阻断，请先按对应旧版本的网络恢复文档处理它写入的规则与 hosts 条目。新版只管理自身环境配置与受管连接。
## Windows 防误连系统服务

- 交互式安装包在首次安装或服务组件变更时请求一次管理员授权。便携包和静默安装可以在启动应用后，从概览页的「安装或修复防误连服务」完成授权。
- 服务由 Windows 启动并独立于应用运行。日常启动应用、启停保护及退出恢复通过本地命名管道操作。命名管道仅允许安装服务时绑定的 Windows 用户连接。换 Windows 用户使用同一台电脑时，需要在该用户会话下重新授权修复。
- 应用启动时如果服务不可用，会显示防误连未就绪。恢复服务需要在界面明确执行安装或修复，后台检查不会弹出授权窗口。
- 完全卸载应用时，安装包会请求移除系统服务并恢复其管理的规则。删除便携目录前，可先从该目录运行 `backend\runtime\EnvGuardCCGuardService.exe --remove`。迁移旧版前，先完全退出旧版并等待原配置恢复。

