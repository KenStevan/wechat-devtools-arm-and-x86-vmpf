;
// 实验：arm64 强制开启小程序 vConsole（Stage 1）
// 目标二进制：微信 4.1.10 / 运行时 13080712 (MacWechat 3.8.7) 的 arm64 切片
// 原理：在 enable_vconsole 的布尔判定点（tbz）执行前把 x8 强制成 1，
//       使其落入“启用 vConsole”分支，从而开启小程序调试控制台。
// 注意：这是实验脚本，先用 scripts/run_exp_vconsole.py 单独跑，与 main.py 流程隔离。
//       偏移基于 /Applications/微信.app 当前版本的 WeChatAppEx Framework arm64 切片，
//       微信升级后偏移会失效，需重新定位（见 docs/mac-arm64-re-notes.md）。

function findFrameworkModule() {
    var mods = Process.enumerateModules().filter(function (m) {
        return /WeChatAppEx/i.test(m.name) && /Framework/i.test(m.name);
    });
    if (!mods.length) {
        mods = Process.enumerateModules().filter(function (m) { return /WeChatAppEx/i.test(m.name); });
    }
    return mods[0] || null;
}

var mod = findFrameworkModule();
if (!mod) {
    send("[-] FATAL: 未找到 WeChatAppEx Framework 模块，已列出全部模块名供排查：");
    Process.enumerateModules().slice(0, 40).forEach(function (m) { send("    " + m.name + "  base=" + m.base); });
} else {
    send("[+] module: " + mod.name + "  base=" + mod.base + "  size=0x" + mod.size.toString(16));
    var base = mod.base;

    // ---------- Site B：门控点（主） ----------
    // 0x4f76d7c  ldrb w8,[x0]            读 enable_vconsole 布尔
    // 0x4f76d80  tbz  w8,#0,0x4f78394    若为 0 则跳过启用分支
    // 0x4f76d84  mov  w8,#1
    // 0x4f76d88  and  w8,w8,#1
    // 0x4f76d8c  strb w8,[x19,0x15a]     写入启用标志
    (function () {
        var tbzB = base.add(0x4f76d80);
        try {
            Interceptor.attach(tbzB, {
                onEnter: function (args) {
                    var orig = this.context.x8.toUInt32() & 1;
                    this.context.x8 = ptr(1); // 强制 bit0=1 → 不跳过启用分支
                    send("[B][tbz] enable_vconsole original=" + orig + "  -> FORCED 1");
                }
            });
            send("[+] hooked site B (gate) tbz @ " + tbzB);
        } catch (e) {
            send("[-] site B hook failed: " + e);
        }
    })();

    // ---------- Site A：次要点（保险） ----------
    // 0x4f35940  ldrb w8,[x0]
    // 0x4f35944  and  w8,w8,#1
    // 0x4f35954  sturb w8,[x29,-0x33]    把布尔写入局部变量
    (function () {
        var sturbA = base.add(0x4f35954);
        try {
            Interceptor.attach(sturbA, {
                onEnter: function (args) {
                    var orig = this.context.x8.toUInt32() & 1;
                    this.context.x8 = ptr(1); // 强制局部变量=1
                    send("[A][sturb] enable_vconsole original=" + orig + "  -> FORCED 1");
                }
            });
            send("[+] hooked site A (secondary) sturb @ " + sturbA);
        } catch (e) {
            send("[-] site A hook failed: " + e);
        }
    })();

    send("[+] vConsole 强制 hook 已部署。请在微信里打开一个小程序，观察是否出现 vConsole 按钮，并关注本窗口日志。");
}
