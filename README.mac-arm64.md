# macOS arm64 适配说明（微信 4.x “小程序 F12”）

> **致谢与项目来源**
>
> 本 macOS arm64 适配是在 **[netz888/zhong-wechat-wmpf-debugger](https://github.com/netz888/zhong-wechat-wmpf-debugger)**
> 基础上的二次开发，特别感谢原作者 **[@netz888（钟少大王）](https://github.com/netz888)** 的开源工作。
> 原项目实现了 Windows 桌面端微信小程序的 F12 强开（Frida + WMPF 调试桥接）；
> 本仓库在其基础上新增了对 **Apple Silicon macOS / 微信 4.x arm64** 的支持，并整理了完整的逆向思路。

本文档说明如何在 **Apple Silicon (arm64) macOS** 上让本工具的“开启小程序 F12”可用。
原始仓库只支持 **Windows / x86_64**；这份适配把仓库自带的 WMPF CDP 桥接移植到了 arm64，
并记录了完整的改动清单、hook 方法与逆向思路，便于后续微信版本升级时自行维护。

> 适用版本：微信 4.1.10+（运行时 `MacWechat/3.8.7`，`0x13080712`）。
> 微信热更新会替换 Framework 二进制但**不一定改运行时版本号**；启动器现在会
> 按二进制指纹（arm64 切片 md5）+ 指令形态探针自动校验偏移，失效时用
> `scripts/scan_wmpf_offsets_mac.py` 自动重扫（见第 6.8 节），一般无需手工逆向。

---

## 1. 它是怎么工作的（原理）

微信 4.x 的小程序运行时**不是**用旧版 vConsole 那套（`enable_vconsole` 是 3.x 时代的开关，在 4.x 强制无效），
而是基于 **Chrome DevTools Protocol (CDP) 的远程调试**：

```
微信小程序运行时(arm64)  ──ws://localhost:9421──►  本工具 bridge(node)  ◄──ws://127.0.0.1:62000── Chrome DevTools
        │                                                │
   被注入的 frida hook                          代理 chromeDevtools 消息
```

- 运行时**主动连到** `ws://localhost:9421`（该 URL 硬编码在二进制里）；
- bridge 在 9421 收运行时、在 62000 收 Chrome DevTools，双向代理 CDP 消息；
- 但运行时**默认不进入调试场景**，所以不连。frida hook 的作用就是**强制它进入调试场景**，让它发起这个连接。

仓库里的 `vendor/wmpfdebugger` 就是这套桥接（原本只支持 Windows）。本次适配：
1. 把它的 frida hook 改成**架构感知**（darwin + arm64 寄存器/模块）；
2. 提供 arm64 的偏移配置；
3. 写了一个 Mac 启动器，自动处理 pid 探测与 node frida 绑定的平台修复。

---

## 2. 快速使用

### 前置条件
- **SIP 已关闭**（frida 需要 `task_for_pid`；`csrutil status` 应为 disabled）。
- **Node.js**（用于跑 bridge）。
- Python 3 + `frida` + `psutil`（`pip install frida psutil`，或见 `requirements.txt`）。
- 首次运行需要从 GitHub 下载 darwin-arm64 的 frida node 绑定，因此**网络需可达 github.com**；
  若不可达，可挂本地代理（见第 7 节）。

### 运行步骤
```bash
cd /path/to/Stevan-wechat-wmpf-debugger-v1.2.2
python3 run_wmpf_bridge_mac.py            # 加 --no-open 可禁用自动打开 DevTools
python3 run_wmpf_bridge_mac.py --scan-only  # 只做偏移校验/重扫，不启动 bridge
```
启动器会：
1. 找到主 `WeChatAppEx` 进程 pid 与运行时版本（如 13080712）；
2. **校验偏移配置与当前二进制是否匹配**（指纹一致 → 直接用；指纹变化/探针失败/缺配置
   → 自动运行 `scripts/scan_wmpf_offsets_mac.py` 重扫并写入配置，旧配置备份为 `.bak`）；
3. 首次运行时把仓库内置的 **Windows 版 frida 绑定**替换为 darwin-arm64 版（自动 `npm install frida`）；
4. 以 `--pid/--version` 调起 node bridge（绕过其 Windows 进程枚举）。

看到 `[server] debug server running` 后：
1. **在微信里打开一个小程序**；
2. 终端应陆续出现 `[hook] LOADED ...` → `[scene] devtools connect-check: ... -> forced 1101` → `[miniapp] miniapp client connected`；
3. 运行时连上后启动器会**自动用 Chrome/Edge 打开** DevTools；也可手动访问：
   ```
   devtools://devtools/bundled/inspector.html?ws=127.0.0.1:62000
   ```
   > 注意：**Chrome 地址栏直接输入 `devtools://` 会被浏览器吞掉不导航**——这是
   > “打不开 inspector.html”的最常见原因。请依赖自动打开，或把链接存为书签点击，
   > 不要在地址栏手输/粘贴。
即可看到该小程序的 DevTools。`Ctrl+C` 退出。

> 注意：**不要用 `frida -p ... -l ...` 交互式 CLI** 来调试——它的 REPL 会把终端切成 raw 模式，
> Ctrl+C 不能干净退出，会导致终端乱码（`^[[A`）。诊断时如需用 frida CLI，请用 `frida -q` 或单独开一个终端。

---

## 3. 改动清单

| 文件 | 类型 | 说明 |
|---|---|---|
| `scripts/scan_wmpf_offsets_mac.py` | 新增 | **偏移自动扫描器**（零依赖）：锚点串 → adrp+add xref → 序言回溯 → 场景判定 → 链路闭合校验，自动生成 `addresses.<version>.json`（含二进制指纹） |
| `vendor/wmpfdebugger/frida/hook.js` | 改 | 改为架构感知：darwin 下用 `WeChatAppEx Framework` 模块、`x0/x1` 寄存器；新增 `patchSceneCheck`（见第 4 节）；`SceneCheckRegister` 可配置（默认 w9） |
| `vendor/wmpfdebugger/frida/config/addresses.13080712.json` | 新增 | arm64 偏移配置（见第 5 节；由扫描器生成，含 `BinaryMd5` 指纹） |
| `run_wmpf_bridge_mac.py` | 新增 | Mac 启动器：探测 pid/版本、修复 frida 绑定平台、调起 bridge；**指纹+探针三层校验、失效自动重扫**；运行时连上后自动打开 DevTools；早退时输出诊断 |
| `utils/commons.py` | 改 | Mac 分支缺版本配置时，把误导性的“注入失败”改为准确的“缺少该版本地址配置”提示 |
| `docs/mac-arm64-re-notes.md` | 新增 | 逆向过程原始笔记（地址、布局、命令） |
| `scripts/check_scene.js` | 新增 | 诊断脚本：用 frida 验证 OnLoadStart/连接函数/CDPFilter 是否被调用 |
| `scripts/exp_vconsole_arm64*.js`、`run_exp_vconsole.py`、`scripts/probe_onloadstart.py` | 新增 | 过程中的实验/探针（vConsole 路线已证伪，保留作参考） |

---

## 4. hook 方法（arm64）

`vendor/wmpfdebugger/frida/hook.js` 做三件事，运行时附加后由 bridge 注入：

### (a) `patchOnLoadStart` —— 强制调试标志
`AppletIndexContainer::OnLoadStart(this, bool debug, const std::string&)`
- x86_64：`this=rcx`、`debug=rdx`（低字节 `dl`），强制 `dl=1`。
- **arm64：`this=x0`、`debug=x1`**，入口处置 `this.context.x1 = ptr(1)`。

### (b) `patchSceneCheck` —— 强制进入调试场景（关键）
运行时是否连 9421，由**连接函数**里的一行判定决定：
```
cmp w9, #0x44d        ; 0x44d == 1101，即“调试场景”
b.eq <连接分支>       ; 相等才构建 ws://localhost:9421 并连接
```
原来仓库是用一串 `SceneOffsets` 指针链去把场景值改写成 1101，但那是 **Windows 的结构体偏移**，在 arm64 上不对（会读到空指针而放弃）。

本适配**不再猜指针链**，而是直接 hook 这个 `cmp` 指令本身（偏移 `0x84376a4`），在它执行前把 `x9` 强制为 `0x44d`：
```js
Interceptor.attach(base.add(config.SceneCheckHookOffset), {
    onEnter(args) {
        this.context.x9 = ptr(0x44d);   // 让 cmp w9,#0x44d 恒为真
    },
});
```
于是判定恒真 → 走连接分支 → 运行时连到 bridge 的 9421。这比还原指针链更稳健，因为它用的是**二进制自己在这个函数里用的判定点**，不需要任何跨架构的结构体猜测。

### (c) `patchCDPFilter` —— 放行 DevTools 消息
`devtools_message_filter_applet_webview` 过滤器默认会拦掉 type=6 的 CDP 消息。
hook 它的 onLeave，把 `[ptr+8]` 处的类型字段从 6 改写成 0，让 DevTools 流量通过。
这段逻辑是**架构无关**的（用 `args[0]` 抽象），只需提供 arm64 的函数入口偏移。

> 模块名：`getMainModule` 在 `Process.platform === "darwin"` 时返回 `WeChatAppEx Framework`
> （Windows 上仍是 `flue.dll` / `WeChatAppEx.exe`）。

---

## 5. 关键偏移（arm64，随二进制自动定位）

三个 hook 点由 `scripts/scan_wmpf_offsets_mac.py` 自动定位（也可按第 6 节手工复核）。
以下为 2026-09-23 对当时二进制（arm64 切片 md5 `282e2cc92b4af3…`，运行时仍报 13080712）的扫描值：

| 配置键 | 偏移 | 含义 / 定位依据 |
|---|---|---|
| `LoadStartHookOffset` | `0x571FFAC` | `AppletIndexContainer::OnLoadStart` 入口（签名串 xref 回溯序言，序言/尾声 `sub/add sp,#0x180` 配对验证） |
| `SceneCheckHookOffset` | `0x92F4D94` | 连接函数（入口 `0x92F4D60`）内的 `cmp w9,#0x44d`（scene==1101 判定点） |
| `SceneCheckRegister` | `9` | 判定使用的寄存器编号（hook.js 按此写 `x9`，新版本若换寄存器自动适配） |
| `CDPFilterHookOffset` | `null`（找到 `0x92F14DC`） | arm64 上无需启用；如需启用：`scan_wmpf_offsets_mac.py --enable-cdpfilter` |
| `BinaryMd5` | — | arm64 切片指纹，启动器据此识别“版本号没变但二进制已换”的热更新 |
| `ModuleName` | `WeChatAppEx Framework` | macOS 上承载运行时的模块 |

> 历史对照：2026-07-17 对 7 月版二进制的值是 LoadStart=`0x4F744C4` / SceneCheck=`0x8444C04`；
> 8 月 31 日微信热更新后同名配置即静默失效——这正是引入指纹+自动重扫的原因。

---

## 6. 逆向思路（方法论）

这一节是核心：**当官方没有符号、r2 的 `izz/axt` 又不稳定时，怎么在 1.7 亿条指令里精确找到这几个点。**

### 6.1 先认清架构，别拿 x64 偏移硬套
- 运行进程是 **ARM64**（`vmmap` 显示 `Code Type: ARM64`，16KB 页）；
- 但仓库里的 `address_*_x64.json` 是 **x86_64 偏移**，且 `scripts/hook.js` 里 `MenuItemDevToolsString` 解码的是 **RIP 相对 LEA**（x86_64 独有寻址）。
- 结论：x64 偏移在 arm64 上**架构性不可用**，必须针对 arm64 切片重新定位。

抽薄片便于分析：
```bash
FW="/Applications/微信.app/Contents/MacOS/WeChatAppEx.app/Contents/Frameworks/WeChatAppEx Framework.framework/Versions/C/WeChatAppEx Framework"
lipo "$FW" -thin arm64 -output /tmp/waex_arm64
```
该 thin 二进制 `__TEXT` 段 `paddr == vaddr`，故**文件偏移 == 配置偏移 == Frida 的 `module.base + offset`**。

### 6.2 字符串锚点是最强线索
在 stripped binary 里，函数名虽然没了，但**字符串常量**还在。三类高价值锚点：
1. **demangled C++ 签名**：如 `virtual void applet::AppletIndexContainer::OnLoadStart(bool, const std::string &)`——它直接给出类名、方法名、参数顺序（→ 调用约定 `x0=this, x1=bool, x2=string&`）。
2. **Chromium 的 `__FILE__`**：如 `../../flue/browser/applet/devtools/devtools_message_filter_applet_webview.cc`——编译器把源文件路径写进 CHECK/日志，是定位函数的“带名字的路标”。
3. **硬编码 URL/常量**：如 `ws://localhost:9421`——直接指向“连接到调试服务器”的代码。

```bash
strings -a -t x /tmp/waex_arm64 | grep -E 'OnLoadStart|devtools_message_filter_applet_webview|ws://localhost'
```

### 6.3 自己写 adrp+add 交叉引用扫描器
arm64 引用字符串的标准模式是 `adrp Xn, <页>` + `add Xn, Xn, #低12位`。r2 的 `izz`/`axt` 在大体积 binary 上经常漏（本例里 `enable_vconsole` 明明存在却搜不到）。
用 `lief` 直接解析 `__TEXT.__text`，自己解码这两条指令、还原图引用的字符串地址，反而又快又准：
```python
# is_adrp: (inst & 0x9F000000) == 0x90000000
# is_add_imm(ADD,非SUBS): ((inst >> 24) & 0x7F) == 0x11
# 目标地址 = (pc & ~0xFFF) + sign_extend(immhi:immlo, 21) << 12 + imm12
```
（仓库 `scripts/probe_onloadstart.py` 同款思路；`docs/mac-arm64-re-notes.md` 里有完整可复现脚本。）

### 6.4 警惕“假锚点”
**这是本次最大的坑**：最初用普通串 `"OnLoadStart"` 的 xref 定位到 `0x4db6914`，但那附近是 `imagePreview` 相关——其实是**媒体/图片的 `onloadstart`**，不是小程序加载入口，hook 它毫无反应。
后来改用**带完整签名的 demangled 串**，才定位到真正的 `0x4f6cf04`。
教训：能用**完整签名/类名**就别用单词；多看一眼周围字符串（`imagePreview` 这种）排除假阳性。

### 6.5 当对方偏移“跨架构不可移植”时，找它自己的判定点直接强制
仓库的 `SceneOffsets` 指针链是 Windows 结构体偏移，arm64 上读出空指针。
但顺着 `ws://localhost:9421` 的 xref 找到**连接函数**后，发现它自己内部就有一行 `cmp w9,#0x44d`（scene==1101？）做最终判定。
于是放弃还原指针链，**直接 hook 这条 cmp、把寄存器强制成 1101**——用二进制自己的判定逻辑绕过所有结构体差异。这是最省力、最稳的做法。

### 6.6 找“谁调用谁”来确认链路
- `ws://localhost:9421` 的 xref → 连接函数 `0x8437670`；
- 扫描 `BL`（`(inst & 0xFC000000)==0x94000000`，目标 = `pc + sext(imm26<<2)`）找到它的唯一调用者 `0x4f6d1f4`；
- 而 `0x4f6d1f4` 正落在 `OnLoadStart(0x4f6cf04)` 体内（函数结尾）。
于是整条链闭合：**OnLoadStart → 连接函数 → scene==1101 判定 → 连 9421**。这给了“强制 scene=1101 就能连”的信心。

### 6.7 用 frida CLI 做“是否触发”的终局验证
静态分析再漂亮，也得确认函数**在打开小程序时真的会被调用**。bridge 的 frida 输出有缓冲、不一定回传，
用 `frida` CLI（`frida -p <pid> -l scripts/check_scene.js`）最稳：它把 `send()/console.log` 直接打到终端。
本例正是靠它确认了 `OnLoadStart`、`ConnectFunc_entry`、`ConnectFunc_cmpScene` 在小程序加载时都被命中，从而把问题收敛到“强制判定结果”这一点上。

### 6.8 自动化：scripts/scan_wmpf_offsets_mac.py
第 6.2–6.6 节的方法已固化成零依赖扫描器（仅 Python 标准库），对当前二进制一次跑完。
**逐步原理、指令位域、失效边界详见 [docs/auto-offset-scanner.md](docs/auto-offset-scanner.md)。**

```bash
python3 scripts/scan_wmpf_offsets_mac.py            # 自动定位微信并重扫
python3 scripts/scan_wmpf_offsets_mac.py --stdout   # 只看结果不写配置
```

它做的事：解析 fat Mach-O 取 arm64 切片 → 在 `__cstring` 找三类锚点串 → 全量解码
`adrp+add` 建引用表 → 从引用点回溯函数序言（并用尾部 `add sp, sp, #N` 配对验证）→
在 `ws://localhost:9421` 所在函数里找 `cmp wN,#0x44d` → 最后做**链路闭合校验**
（连接函数的唯一 BL 调用者必须落在 OnLoadStart 体内）。

启动器每次运行都会先做一次三层校验（指纹一致 / 指纹变化 / 探针），任何一层失败都自动
重扫并把旧配置备份为 `.bak`。扫描失败时才需要回到 6.2–6.7 手工逆向。

---

## 7. 故障排查

| 现象 | 原因 / 处理 |
|---|---|
| `devtools://...` 链接在 Chrome 打不开（地址栏回车没反应/被搜索） | **Chrome 会吞掉地址栏输入的 `devtools://` URL**，这是最常见原因。让启动器自动打开（默认行为），或把链接存成书签点击；Safari 不支持，需 Chrome/Edge/Chromium 系 |
| DevTools 页面显示 WebSocket disconnected / 空白 | 多为打开太早（运行时还没连上 9421）或小程序关闭后会话被重置。等终端出现 `[miniapp] miniapp client connected`（新启动器此时会自动开页）；会话被重置后在浏览器里 Cmd+R 刷新页面，再重开小程序 |
| `node-frida` 加载失败、`dlopen ... slice is not valid mach-o file` | 仓库内置的是 Windows PE 绑定。启动器会自动重装；若你网络不通 GitHub，挂代理后重跑，或手动：`cd vendor/wmpfdebugger && rm -rf node_modules/frida && HTTP_PROXY=http://127.0.0.1:7890 HTTPS_PROXY=http://127.0.0.1:7890 npm install frida@^17.3.2` |
| 启动时提示“检测到微信二进制已变化…自动重扫” | 正常兜底行为：微信热更新换了 Framework 但版本号没变。等重扫完成会自动续跑；无需手工处理 |
| `[sync] drop CDP message because no miniapp client is connected` 一直刷 | 运行时没连上 9421：确认小程序是**在 bridge 启动后**才打开的；确认 `[scene] ... -> forced 1101` 出现；若 `[scene]` 没出现，先 `python3 run_wmpf_bridge_mac.py --scan-only` 重扫，仍无效再用 `scripts/check_scene.js` 复核 |
| `未找到主 WeChatAppEx 进程` | 先启动微信并打开一次任意小程序，让运行时进程存在 |
| 终端出现 `^[[A` 之类乱码、Ctrl+C 退不干净 | 旧版启动器退出时未回收 node 子进程、未复位终端所致，新版启动器已内置进程组回收 + `stty sane` + ANSI 复位。若仍有残留乱码（多半是之前用过 `frida` CLI 交互 REPL 留下的 raw 模式），手动 `stty sane` + 回车、再 `reset` + 回车，或开新终端。**日常只用 bridge，不要用 frida CLI 交互** |
| 微信闪退 | 注入有风险，先保存会话；偏移若因版本不符而打错地方可能崩。重启微信即可恢复；再跑一次启动器会自动重扫出新偏移 |

---

## 8. 局限与维护

- **偏移随二进制漂移，但已自动化**：启动器每次运行都会校验 `BinaryMd5` 指纹 + 指令形态探针，
  失效时自动重扫（第 6.8 节）。只有扫描器也失败（锚点字符串被改名/判定逻辑被改写）时才需手工逆向。
- **scene 判定法依赖结构稳定**：若新版微信把 `cmp wN,#0x44d` 改写或挪寄存器，扫描器会把
  实际寄存器写入 `SceneCheckRegister`（hook.js 按配置写对应 `xN`）；但若“连接函数内用 1101
  做判定”这个设计本身变了，方法即失效，需回到第 6 节。
- 仅在 Apple Silicon + SIP 关闭 + 微信 4.1.x 上验证过；其它环境未测。
