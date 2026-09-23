# macOS arm64 逆向笔记（WeChat 4.1.10 / 运行时 13080712）

记录在 Apple Silicon 上让本工具可用所做的逆向侦察。结论：**当前发行版仅支持
Intel Mac (x86_64) + 特定版本**；在 arm64 上无法直接套用，需要针对 arm64 切片
重新定位 4 个偏移并改写 hook 逻辑。下面是已确认的事实与候选地址，供后续迭代复用。

## 环境与样本

- 主程序：微信 4.1.10 (CFBundleVersion 268880)，运行时 `MacWechat/3.8.7(0x13080712)`
- 进程架构：**ARM64**（`vmmap` 显示 `Code Type: ARM64`，16KB 页）
- 注入条件：SIP 已关闭、frida 17.15.3、node v22 可用 → 注入能力没问题
- 框架二进制（mini-program 运行时所在）：
  `/Applications/微信.app/Contents/MacOS/WeChatAppEx.app/Contents/Frameworks/WeChatAppEx Framework.framework/Versions/C/WeChatAppEx Framework`
- universal binary；arm64 切片抽薄后：`/tmp/waex_arm64`（172MB），x86_64 切片：`/tmp/waex_x64`（190MB）

## 为什么 x86_64 配置不能在 arm64 用

1. 架构不同：`scripts/hook.js` 的 `MenuItemDevToolsString` 补丁解码的是 **RIP 相对 LEA**
   （读 7 字节、`address + disp + 7`），这是 x86_64 独有寻址模式；`this.context.rdx/rsi/r8`
   也是 x86_64 寄存器。arm64 完全不同。
2. 二进制不同：把同一偏移 `0x2C86E2B` 分别在 x86_64/arm64 切片核对，x86_64 切片落在
   合法指令（`e9 7e fd ff ff` = JMP rel32 等），arm64 切片落在完全无关的 arm64 指令上。
3. 版本不同：用户 `13080712`，仓库内置 `13080811`/`13080812`（3.8.8），且这二者偏移完全一致
   （说明相邻构建布局相同；但 13080712 仍是不同构建）。

## arm64 切片布局（rabin2 -S，paddr == vaddr，故 offset == 配置偏移）

| section | vaddr | size |
|---|---|---|
| `__TEXT.__text` | 0x4000 | 0x89b9b94（代码） |
| `__TEXT.__cstring` | 0x925302c | 0x9696c0（C 字符串） |
| `__DATA_CONST.__const` | 0x9cc5400 | 0x622588 |
| `__DATA_CONST.__cfstring` | 0xa2e7a00 | 0x53a0（CFString 字面量） |

## 已定位的字符串锚点（`strings -a -t x`）

- `enable_vconsole` @ **0x93fda44**（在 `__TEXT.__cstring`）
- `global_enable_vconsole` @ **0x94139a2**
- HTML 资源路径候选：`AppletDiscover/app.html` @ 0x93dde4a、`ui/app.html.js` @ 0x9412c2e、
  `js/waiting_for_debug.html` @ 0x940b8a9 等（均为 CFString 包装，无 adrp+add 直引）

## adrp+add 交叉引用扫描结果（`/tmp/xref_scan.py`，lief 实现）

对 `enable_vconsole` 命中 3 处代码引用，**全部是 JSON 解析/配置访问器，不是 LaunchAppletBegin 入口**：

| adrp 地址 | 形态 | 角色（推断） |
|---|---|---|
| 0x4f35910 | `adrp+add x1,key; mov x0,obj; mov w2,#0xf; bl 0x181d528`；随后 `ldrb w8,[x0]; and w8,w8,#1` | 读取 enable_vconsole 布尔值（类型 6 分支） |
| 0x4f76d4c | 同上调用 0x181d528，类型比较 `cmp x9,#1` | 另一处布尔读取（类型 1） |
| 0x56e4298 | `add x0,sp,#0x150; add x3,sp,#0x1b0; mov w2,#0xf; bl 0x749128` | 4 参查找：在源串里找 key 写入 dst |

`global_enable_vconsole`（0x94139a2）2 处引用（0x50fa8f4、0x50fb99c）是
**配置 schema 构建器**（`cmp x9,x8; b.hi; add x9,#0x16`，步长 0x16=libc++ std::string SSO 24B，
在遍历 std::string 数组），非运行时 hook 点。

公共子程序：`0x181d528` = 字典/JSON key 查找（签名 `f(obj, key, keylen)`）。

## 为何 enable_vconsole 锚点找不到 LaunchAppletBegin

Windows 版 `LaunchAppletBegin` 的语义：函数入口 `args[2]` 指向启动参数结构体，
hook 在内存里**扫描**该结构体的 `"enable_vconsole":false` 子串改写。也就是说启动入口附近
**不引用** `enable_vconsole` 字面量（字面量在下游解析器里），所以 string-xref 找不到它。
要在 arm64 定位等价的启动入口，需要按“接收 appletId + 参数 blob”的函数签名去识别
（更深一层 RE，需找 `LaunchApplet`/`preload`/appid 处理路径）。

## x86_64 原版 4 偏移的真实语义（反汇编确认）

| 配置键 | x86_64 偏移 | 反汇编 | 含义 |
|---|---|---|---|
| LaunchAppletBegin | 0x2E1D9A8 | `ff ff 48 8b 0d ...`（非指令边界） | 启动参数处理点（hook 入口，args[2]=参数） |
| WechatAppHtml | 0x2C86E2B | `e9 7e fd ff ff` = JMP（跳转表 case） | “app 页”分发分支 |
| WechatWebHtml | 0x8023935 | `75 f5` = JNE（跳转表 case） | “web 调试页”分发分支 |
| MenuItemDevToolsString | 0x2E295AD | 7 字节 LEA（RIP 相对） | 菜单项字符串，被改写为 "DevTools" |

结论：WechatAppHtml/WebHtml 是**二进制特定的跳转表分支**，无法静态“翻译”到 arm64，
必须在 arm64 控制流里重新定位。

## 下一步（分阶段）

1. **vConsole-only（最有把握）**：在 0x4f35910 / 0x4f76d4c 两处解析点中，找到真正决定
   vConsole 是否显示的那一处，hook 强制返回 true。需要实机验证哪个生效。
2. **LaunchAppletBegin**：按 applet 启动 API 签名定位入口 + 还原 args[2] 结构体里 JSON 串的偏移。
3. **WechatAppHtml/WebHtml + MenuItemDevToolsString**：在 arm64 控制流里分别重新定位。
4. hook.js：重写为 arm64 调用约定（x0–x7）、`adrp+add` 取串、去掉 RIP 相对 LEA 解码。

## 复现命令

```bash
FW="/Applications/微信.app/Contents/MacOS/WeChatAppEx.app/Contents/Frameworks/WeChatAppEx Framework.framework/Versions/C/WeChatAppEx Framework"
lipo "$FW" -thin arm64 -output /tmp/waex_arm64
lipo "$FW" -thin x86_64 -output /tmp/waex_x64
python3 /tmp/xref_scan.py enable_vconsole=0x93fda44 global_enable_vconsole=0x94139a2
r2 -q -e scr.color=0 -c 'pd 30 @ 0x4f358f0' /tmp/waex_arm64
```

## 阶段 2/3：CDP 桥接 arm64 移植（已构建，待实机迭代）

vConsole 路线证伪后，确认 4.x “小程序 F12” 的真实机制是仓库自带的 WMPF CDP 桥接
（`vendor/wmpfdebugger`）：frida 注入 `frida/hook.js`，强制 `OnLoadStart` 调试 + 放行
CDPFilter type-6，再由 node 端把 chromeDevtools 消息代理给 Chrome DevTools 前端。
该桥接原本仅 Windows/x64；下列改动让它支持 arm64 Mac（基于静态逆向，偏移为初值，需实机迭代）。

### arm64 偏移（微信 4.1.10 / MacWechat 3.8.7 / 0x13080712）

| 键 | arm64 偏移 | 来源 |
|---|---|---|
| LoadStartHookOffset（`AppletIndexContainer::OnLoadStart` 入口） | `0x4f6cf04` | 由带完整签名的 demangled 串 `virtual void applet::AppletIndexContainer::OnLoadStart(bool, const std::string &)` 的 xref 定位（`mov x19,x0`/`mov x20,x1`）。**注意**：早先用普通串 "OnLoadStart" 的 xref 定到过 `0x4db6914`，但那是媒体/图片的 onloadstart（附近有 `imagePreview` 串），不是小程序加载入口，已废弃。 |
| CDPFilterHookOffset（`devtools_message_filter_applet_webview` 过滤器入口） | `0x8433e98` | `__FILE__` 串 14 处引用集簇的函数序言 |
| SceneBaseOffset / SceneOffsets | `64 / [1480,1416,456]` | 暂复用 Windows 新版值，**arm64 上可能要改** |

签名（来自 demangled 串）：`OnLoadStart(this /*x0*/, bool debug /*x1*/, const std::string& /*x2*/)`，
故 arm64 强制调试 = 在入口把 `x1` 设为 1（对照 x86_64 的 `dl`/`rdx`）。

### 已改动/新增的文件

- `vendor/wmpfdebugger/frida/hook.js` — 改为架构感知：`Process.platform==="darwin"` 时用
  `WeChatAppEx Framework` 模块、`x0`(this)/`x1`(debug) 寄存器；CDPFilter 与 scene 链逻辑架构无关。
- `vendor/wmpfdebugger/frida/config/addresses.13080712.json` — arm64 偏移配置（含 ModuleName）。
- `run_wmpf_bridge_mac.py` — Mac 启动器：探测主 WeChatAppEx pid+版本，以 `--pid/--version` 调起
  node bridge（绕过其 Windows 进程枚举），并自动为 darwin-arm64 重装 frida 绑定。

### 已知前置：frida node 绑定需重装

仓库 `vendor/wmpfdebugger/node_modules/frida` 内置的是 **Windows PE** 绑定，Mac 上无法 dlopen。
启动器会自动 `npm install frida@^17.3.2` 装darwin-arm64 版（需网络可达 github.com 下载预编译包）。
沙箱环境无法访问 GitHub，故未在本环境跑通；用户实机正常网络下应可一次成功。

### 待验证 / 迭代点

1. 启动器日志应出现 `[frida] script loaded`、`[interceptor] OnLoadStart onEnter`、`[hook] scene: NNN`。
2. 若 `[hook] scene chain: null/unmapped` → SceneOffsets 在 arm64 上不对，需按 `this` 指针链重新定位。
3. OnLoadStart 入口 `0x4db6914` 前有全局开关检查（`0xa48f000+0xe8c` 等），若早退可能需一并处理。
4. CDPFilter 偏移 `0x8433e98` 与 type-6 改写（`[ptr]+8`）需确认 arm64 下字段偏移一致。
5. DevTools 端：Chrome 打开 `devtools://devtools/bundled/inspector.html?ws=127.0.0.1:62000`。


## 2026-09-23 补充：热更新错位实证与自动化

- 实证：8 月 31 日微信热更新替换了 Framework 二进制（切片 md5 `282e2cc9…`），但运行时
  版本号仍是 `0x13080712` —— 7 月 17 日逆向的偏移（LoadStart=0x4F744C4 /
  SceneCheck=0x8444C04）静默失效，按版本找配置的机制无法发现。当前二进制：
  LoadStart=`0x571FFAC`、SceneCheck=`0x92F4D94`（w9）、连接函数=`0x92F4D60`、
  CDPFilter=`0x92F14DC`（未启用）。
- 上文全部手工方法（锚点 → adrp+add xref → 序言回溯 → BL 链闭合）已固化为
  `scripts/scan_wmpf_offsets_mac.py`（零依赖）；启动器按 md5 指纹 + 指令形态探针
  自动触发重扫。详见 README.mac-arm64.md 第 6.8 节。
- 踩坑记录：arm64 `adrp` 的 immlo 位于指令位 [30:29]（Rd 之前）；若误取最低 2 位
  （Rd 的低位），得到"差一个页"的假地址，可能恰好落进别的字符串造成假命中。
