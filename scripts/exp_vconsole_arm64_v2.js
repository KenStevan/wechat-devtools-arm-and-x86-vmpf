;
// 实验 v2：arm64 强制开启 vConsole —— 在“字典查找”公共子程序层面强制
// 脚本：scripts/exp_vconsole_arm64_v2.js   运行：python3 run_exp_vconsole.py exp_vconsole_arm64_v2.js
//
// v1 只强制了一个读取点（site B 的 tbz），无效；说明 enable_vconsole 有多个消费者，
// 单点强制不够。v2 直接 hook 公共子程序 0x181d528（签名 f(obj, key, keylen) -> value*），
// 每当被查的 key 含 vconsole/debug/devtools 时记录调用者与原值；并对 enable_vconsole /
// global_enable_vconsole 把返回值节点强制为 boolean true，覆盖该进程内所有消费者。
//
// 值节点布局（来自 site A/B 反汇编）：
//   [x0]      = 布尔字节（bit0 即真假）
//   [x0+0x18] = 类型 tag（8 字节；boolean==1）。注意代码用 64 位 cmp 校验，需整体写 1。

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
    send("[-] FATAL: 未找到 WeChatAppEx Framework 模块");
} else {
    var base = mod.base;
    send("[+] module: " + mod.name + "  base=" + base);

    var helper = base.add(0x181d528); // f(obj, key, keylen) -> value*
    var seen = {};                    // 去重：同一 caller+key 只打印一次
    try {
        Interceptor.attach(helper, {
            onEnter: function (args) {
                this.hit = false;
                try {
                    var len = this.context.x2.toUInt32(); // w2 = keylen
                    if (len < 4 || len > 64) return;
                    var key = this.context.x1.readUtf8String(len);
                    if (!key) return;
                    if (!/vconsole|debug|devtools|enable_/i.test(key)) return;
                    this.hit = true;
                    this.key = key;
                    this.callerOff = this.context.lr.sub(base);
                } catch (e) { }
            },
            onLeave: function (retval) {
                if (!this.hit) return;
                try {
                    var ret = retval;
                    var typeTag = -1, boolv = -1;
                    if (!ret.isNull()) {
                        typeTag = ret.add(0x18).readU64().toNumber();
                        boolv = ret.readU8();
                    }
                    var dedup = this.callerOff + "|" + this.key + "|" + typeTag + "|" + boolv;
                    if (!seen[dedup]) {
                        seen[dedup] = 1;
                        send("[helper] caller=+0x" + this.callerOff.toString(16) +
                             "  key=" + this.key +
                             "  type=" + typeTag + "  bool=" + boolv + "  ret=" + ret);
                    }
                    // 强制 enable_vconsole / global_enable_vconsole = boolean true
                    if (/enable_vconsole/i.test(this.key) && !ret.isNull()) {
                        ret.writeU8(1);            // bool byte
                        ret.add(0x18).writeU64(1); // type tag = boolean（整体 1）
                        var d2 = "force|" + this.callerOff + "|" + this.key;
                        if (!seen[d2]) { seen[d2] = 1; send("[helper] FORCED " + this.key + "=true @ caller +0x" + this.callerOff.toString(16)); }
                    }
                } catch (e) { send("[helper] err " + e); }
            }
        });
        send("[+] hooked dict-find helper @ " + helper);
        send("[+] 现在在微信里打开/切换一个小程序，关注 [helper] 日志。Ctrl+C 退出。");
    } catch (e) {
        send("[-] helper hook failed: " + e);
    }
}
