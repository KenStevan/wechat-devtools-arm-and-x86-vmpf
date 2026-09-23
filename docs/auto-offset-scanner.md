# 自动定位脚本详解:scripts/scan_wmpf_offsets_mac.py

本文详细说明 arm64 偏移自动扫描器(下称"扫描器")的设计、原理、流水线与失效边界。
它解决的问题一句话概括:**微信每次更新(含不改版本号的热更新)都会让三个 hook 偏移失效,
扫描器直接对当前二进制现场重新推导这三个偏移,无需人工逆向。**

配套阅读:[README.mac-arm64.md](../README.mac-arm64.md)(使用与整体原理)、
[docs/mac-arm64-re-notes.md](mac-arm64-re-notes.md)(手工逆向的完整过程与踩坑记录)。

---

## 1. 背景:为什么偏移会失效,且按版本号管理不可靠

调试桥接(frida 注入)依赖 `WeChatAppEx Framework` 二进制里的三个**绝对代码偏移**:

| 配置键 | 语义 | hook 做什么 |
|---|---|---|
| `LoadStartHookOffset` | `AppletIndexContainer::OnLoadStart` 函数入口 | 入口处把调试参数寄存器(arm64 `x1`)强制为 1 |
| `SceneCheckHookOffset` | 连接函数内 `cmp wN,#0x44d`(scene==1101 判定点) | 判定前把寄存器强制为 1101,使运行时连上 `ws://localhost:9421` |
| `CDPFilterHookOffset` | `devtools_message_filter_applet_webview` 过滤器入口 | 把 type=6 的 CDP 消息改写放行(arm64 上默认不启用) |

微信每次重新编译,所有函数位置整体漂移,旧偏移指向无关代码。更隐蔽的是:

> **微信热更新会替换 Framework 二进制,但不一定改运行时版本号。**
> 实证:2026-08-31 热更后进程仍报 `0x13080712`,但 2026-07-17 逆向的偏移
> (LoadStart=`0x4F744C4`)已完全失效。按版本号存放/查找配置的机制
> (`addresses.<version>.json`)对此**无感知**——配置存在、版本匹配、内容错误。

因此扫描器的校验键不是版本号,而是 **arm64 切片的内容指纹(md5)**;启动器据此在
指纹变化时自动触发重扫(见第 6 节)。

## 2. 总体思路

二进制没有可用符号表(只有约 9800 个导出桥接函数,内部 C++ 方法全部 stripped),
但**字符串常量还在**。三个 hook 点各自有一个长期稳定的"锚点字符串",且都能通过
标准的 `adrp+add` 指令对被代码引用。于是流水线是:

```
fat Mach-O ──► arm64 切片 ──► 节表(__text / __cstring)
                                   │
        ┌──────────────────────────┤
        ▼                          ▼
  在 __cstring 找锚点串        全量解码 __text 的 adrp+add
        │                     建 {目标地址 → 引用点} 反查表
        └──────────┬──────────────────┘
                   ▼
      引用点向上回溯函数序言(用尾部 add sp 配对验证)
                   ▼
      ws://9421 所在函数内找 cmp wN,#0x44d(得寄存器号)
                   ▼
      BL 链闭合校验(连接函数的唯一调用者必须在 OnLoadStart 体内)
                   ▼
            生成 addresses.<version>.json(含 BinaryMd5)
```

整条链的每一步都有独立验证,任何一步失败都会**显式报错**而不是产出错误偏移。

## 3. 流水线逐步详解

### 3.1 fat Mach-O 解析与"文件偏移 == 虚拟地址"前提

Framework 是 universal binary(x86_64 + arm64)。扫描器解析 fat 头
(`0xCAFEBABE`/`0xCAFEBABF`,大端)取 `cputype == 0x0100000C` 的 arm64 切片;
thin 单架构文件直接使用。随后解析 `LC_SEGMENT_64` 得到节表。

关键前提:该切片 `__TEXT` 段 `vmaddr == 0` 且 `fileoff == 0`,因此
**文件偏移 == 虚拟地址 == frida 的 `module.base + offset`**。扫描器在节表上
做通用换算(`vaddr = sec.addr + (fileoff - sec.offset)`),不硬依赖这个前提,
但输出偏移的语义依赖它(frida 端 `getMainModule().base.add(offset)`)。

### 3.2 锚点选择:为什么是这三个字符串

| 锚点 | 内容 | 用于定位 |
|---|---|---|
| A | `applet::AppletIndexContainer::OnLoadStart(`(demangled 签名串的类名起) | OnLoadStart 入口 |
| B | `ws://localhost:9421`(找不到时回退 `ws://localhost`) | 连接函数 → SceneCheck |
| C | `../../flue/browser/applet/devtools_message_filter_applet_webview.cc`(Chromium `__FILE__`)+ `SendToClientFilter` | CDPFilter 入口 |

选择依据与教训(详见 re-notes):

1. **能用完整签名/类名就别用单词**。早期用裸串 `"OnLoadStart"` 定位到过媒体图片的
   `onloadstart`(附近有 `imagePreview` 串),是假锚点。带上 `applet::` 与参数括号后
   全库唯一。
2. Chromium 的 `__FILE__` 串来自 CHECK/日志宏,与函数强绑定;`SendToClientFilter` 是
   过滤器内的调用名。**双锚点要求落在同一个函数里**,单锚点只降级使用并降低置信度。
3. 代码引用的是**整个 C 字符串的起始地址**,而锚点搜索命中可能在串中间
   (如签名串带 `virtual void ` 前缀)。所以扫描器从命中位置**回退到前一个 NUL**确定
   串起始,再对串内所有偏移(0..len)做引用反查。

### 3.3 adrp+add 解码(核心,位域必须精确)

arm64 引用字符串的标准模式:

```
adrp  Xn, <目标页>          ; 把 (pc & ~0xFFF) + imm<<12 装入 Xn
add   Xn, Xn, #<低12位>     ; 补上页内偏移
```

ADRP 指令位域(32 位):

```
31    30-29   28-24   23-5      4-0
op=1  immlo   10000   immhi(19) Rd
```

解码:

```python
immlo = (inst >> 29) & 0x3          # ← 注意:是位 [30:29],在 Rd 之前
immhi = (inst >> 5)  & 0x7FFFF
imm   = sext21((immhi << 2) | immlo)
page  = (pc & ~0xFFF) + (imm << 12)
```

> **踩坑实录**:immlo 若误取最低 2 位(那是 `Rd` 的低位),得到的地址会"差一个页",
> 且可能恰好落进别的字符串造成假命中——2026-09 排查时用 r2 反汇编逐条比对才发现。
> 单元测试 `test_adrp_decode_real_instruction` 用真实指令字锁死了这个行为。

ADD(立即数,64 位,无移位)判定:`(inst & 0xFF000000) == 0x91000000` 且移位位
`(inst>>22)&3 == 0`;目标地址 = adrp 页 + imm12。

工程细节:

- **引用窗口**:adrp 与 add 允许间隔最多 32 条指令(其间可有其它指令);
- **寄存器失效**:ADD 的目的寄存器若不等于源寄存器,将其从 pending 表移除,
  压缩假阳性;窗口上限兜底剩余情况;
- **单遍扫描**整个 `__text`(约 1.5 亿字节)建 `{目标地址: [引用点...]}` 反查表,
  纯 Python 约 7 秒,结果缓存复用(三个锚点共用一遍)。

### 3.4 函数序言回溯(从引用点找到函数入口)

从锚点引用点向上最多回溯 0x4000 字节,寻找同时满足以下条件的 `sub sp, sp, #imm12`:

1. **序言形态**:其后 12 条指令内至少 2 条 STP 以 sp 为基址
   (`stp x20,x19,[sp,#..]` / `stp x29,x30,[..]` 等保存被调者寄存器的标准序言);
2. **边界证据**:其前一条指令是函数边界/填充——`ret`、无条件 `b`、`brk`、`hlt`、`nop`
   (编译器在函数间填 `brk #0`/`hlt #0` 对齐填充,是极可靠的边界标记);
3. **尾声配对验证**:在函数前 0x3000 字节内找到 `add sp, sp, #同一imm` 且附近有
   `ret`。配对成功 → 置信度 `high`,失败 → `medium`。

实测(2026-09-23 二进制):OnLoadStart 的序言 `sub sp,sp,#0x180` @ `0x571FFAC` 与
函数尾部 `add sp,sp,#0x180; ret` @ `0x572023C-40` 严格配对——这是最硬的验证。

### 3.5 场景判定点(cmp wN,#0x44d)与寄存器自适应

连接函数内是否连 9421,由一行判定决定:

```
cmp w9, #0x44d      ; 0x44d == 1101 == 调试场景
b.eq <连接分支>     ; 相等才构建 ws://localhost:9421 并连接
```

CMP Wn,#imm12 = SUBS WZR,Wn,#imm12,编码判定:

```
(inst >> 24) == 0x71 && ((inst >> 22) & 3) == 0
&& ((inst >> 10) & 0xFFF) == 0x44D && (inst & 0x1F) == 0x1F
```

全库扫描 `cmp wN,#0x44d` 会有数百个命中(0x44d 是常见数值),**不能全库找**;
扫描器只在"ws://9421 锚点所在函数"(经 3.4 回溯得到入口)的
`[入口, 引用点+0x400]` 窗口内查找。命中的寄存器编号 `N` 写入配置的
`SceneCheckRegister`(当前为 9);`hook.js` 据此写 `this.context["x"+N]`,
**不再硬编码 x9**——将来编译器换寄存器,扫描器自动适配。

### 3.6 BL 链闭合校验(最后一道保险)

解码全部 BL(`(inst & 0xFC000000)==0x94000000`,目标 = `pc + sext(imm26)<<2`),
要求:**连接函数的 BL 调用者落在 OnLoadStart 入口 + 0x4000 范围内**。

这在语义上还原了真实的调用链(README §6.6 的方法论):

```
OnLoadStart(0x571FFAC) ──BL 0x572022C──► 连接函数(0x92F4D60) ──► cmp w9,#0x44d @ 0x92F4D94
```

三个偏移不是三个孤立猜测,而是被同一条真实调用链串起来的整体。校验不过时扫描器
打印警告(不中断),提示偏移可疑。

### 3.7 CDPFilter:双锚点同函数

`__FILE__` 串在过滤器所在编译单元有约 14 处引用(簇状分布)。扫描器遍历簇中引用点
回溯所在函数,要求 **`SendToClientFilter` 串的引用落在同一函数 span 内**,找到即定位
(2026-09-23 二进制:`0x92F14DC`,入口 `sub sp,sp,#0x30` + STP 序言,前有 `brk/hlt`
填充边界,函数内还有 vtable 写入——形态吻合)。双锚点失败时降级为单锚点并注明低置信度;
彻底失败则置 `null` 不阻塞。

按 4.1.11 实测,arm64 上**不 hook CDPFilter 也能正常调试**,因此生成的配置默认
`CDPFilterHookOffset: null`,找到的地址记录在 `_note` 里;确需启用时加
`--enable-cdpfilter`。

## 4. 输出配置格式

```json
{
  "Version": 13080712,
  "Arch": "arm64",
  "Platform": "darwin",
  "ModuleName": "WeChatAppEx Framework",
  "LoadStartHookOffset": "0x571ffac",
  "SceneCheckHookOffset": "0x92f4d94",
  "SceneCheckRegister": 9,
  "ConnectFuncOffset": "0x92f4d60",
  "CDPFilterHookOffset": null,
  "SceneBaseOffset": 64,
  "SceneOffsets": [1480, 1416, 456],
  "BinaryMd5": "282e2cc92b4af3a3ac3c4ce610a50682",
  "_note": "由 scripts/scan_wmpf_offsets_mac.py 自动生成。..."
}
```

`Version`/`SceneBaseOffset`/`SceneOffsets` 仅为兼容 hook.js 的既有字段;真正生效的是
两个 HookOffset + `SceneCheckRegister`。`BinaryMd5` 是 arm64 切片指纹,供启动器
下次快速校验。`ConnectFuncOffset` 为诊断参考值(hook 不用它)。

## 5. 命令行用法

```bash
# 自动定位微信(运行中进程 > 默认安装路径),扫描并写入 vendor 配置
python3 scripts/scan_wmpf_offsets_mac.py

# 只打印结果,不写文件
python3 scripts/scan_wmpf_offsets_mac.py --stdout

# 指定二进制 / 版本号(仅影响输出文件名)
python3 scripts/scan_wmpf_offsets_mac.py --framework <Framework路径> --version 13080712

# 生成的配置启用 CDPFilter(默认 null)
python3 scripts/scan_wmpf_offsets_mac.py --enable-cdpfilter
```

退出码:0 成功;1 失败(stderr 有具体原因)。运行约 10 秒(193MB 切片)。

## 6. 与启动器的三层兜底联动

`run_wmpf_bridge_mac.py` 每次启动先走三层校验,失败自动重扫,不需要手动跑扫描器:

| 层 | 条件 | 行为 |
|---|---|---|
| 1. 指纹快速路径 | 配置 `BinaryMd5` == 当前 arm64 切片 md5 | 直接使用(约 0.6s) |
| 2. 指纹变化 | md5 不一致(热更新/升级) | 自动重扫;偏移未挪则仅刷新指纹,偏移挪了则更新并备份 `.bak` |
| 3. 指令形态探针 | 老配置无 `BinaryMd5` 字段 | 验证旧偏移处仍是 `cmp wN,#0x44d` / `sub sp`+STP 序言;失败则重扫 |

探针的意义:即使配置来自旧版本仓库、没有任何指纹信息,也能用极廉价的方式
(读两条指令判形态)识别"配置存在但内容错误"的状态——这正是 2026-08-31
热更新错位的实际形态。

相关启动器参数:`--scan-only`(只校验/重扫不启 bridge)、`--no-open`(不自动开 DevTools)。

## 7. 测试与验证

- **单元测试** `tests/test_scan_offsets_mac.py`(16 个,全过):
  - 指令解码断言值全部取自真实微信二进制的反汇编复核(如 `0x900259A1` @ `0x57149D4`
    → `adrp x1, 0xa248000`),防止位域回归;
  - **合成 Mach-O 端到端**:程序化构造 fat 包装的 arm64 二进制(三个函数、四个锚点串、
    真实编码的 adrp/add/sub/stp/cmp/bl/尾声),完整跑 `scan()` 断言全部输出;
  - 探针的正/反用例(合法偏移通过、陈旧偏移拒绝)。
- **真实案例回归**:2026-09-23 对实机二进制,扫描器独立复现手工逆向的三个偏移,
  链路闭合校验通过;`git log` 中的旧配置(7 月值)被探针正确拒绝并自动重扫。

## 8. 失效边界与人工恢复

扫描器依赖以下**设计不变量**,任一被微信改掉即失效(会显式报错,不会产出错误偏移):

| 不变量 | 失效表现 | 恢复路径 |
|---|---|---|
| 三个锚点字符串存在且被 adrp+add 引用 | `找不到锚点字符串...` | 换新锚点串(先 `strings -a -t x` 复查) |
| 函数序言仍是 `sub sp + STP` 形态 | `无法从签名串引用回溯到...` | 按 README §6 手工逆向,核对序言形态 |
| 连接函数内仍用 `cmp wN,#0x44d` 判定场景 | `...找不到 cmp wN,#0x44d 判定点` | 顺 ws 锚点重新找判定逻辑 |
| OnLoadStart 仍调用连接函数 | 警告 `BL 调用者不在 OnLoadStart 体内` | 核对调用链(README §6.6) |

人工兜底工具:`scripts/check_scene.js`(frida 动态验证函数是否被触发)、
README.mac-arm64.md 第 6 节(完整手工方法论)。扫描失败时启动器会把这两条路径
直接打印出来。

## 9. 已知限制

- 仅 macOS arm64(fat 解析只挑 arm64 切片);Windows x64 偏移仍走上游仓库的
  手工配置流程。
- 序言回溯是启发式:极端情况(如内联后锚点引用不在目标函数体内)可能定位到错误入口;
  BL 链闭合校验是最后一道保险,但它是"强证据"而非"证明"。
- 扫描结果是**静态**验证;注入后是否真的触发,仍以 bridge 日志里的
  `[scene] devtools connect-check: ... -> forced 1101` 为准。
