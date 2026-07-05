// 诊断脚本：用 frida CLI 直接挂到 WeChatAppEx，看打开小程序时哪些函数被调用。
// 用法： frida -p <主WeChatAppEx pid> -l scripts/check_scene.js
// 然后在微信里打开一个小程序，观察输出；Ctrl+C 退出。
var fw = Process.findModuleByName("WeChatAppEx Framework") || Process.findModuleByName("WeChatAppEx");
console.log("[probe] module=" + fw.name + " base=" + fw.base);

function hook(name, off) {
    try {
        Interceptor.attach(fw.base.add(off), {
            onEnter: function () {
                console.log("[probe] HIT " + name + " @+0x" + off.toString(16) +
                    "  x0=" + this.context.x0 + " x1=" + this.context.x1);
            }
        });
        console.log("[probe] attached " + name + " @+0x" + off.toString(16));
    } catch (e) { console.log("[probe] FAIL " + name + ": " + e); }
}

hook("OnLoadStart",          0x4f6cf04);  // AppletIndexContainer::OnLoadStart 入口
hook("ConnectFunc_entry",    0x8437670);  // 连接函数入口（构建 ws://localhost:9421）
hook("ConnectFunc_cmpScene", 0x84376a4);  // cmp w9,#0x44d (scene==1101?)
hook("CDPFilter_entry",      0x8433e98);  // devtools 消息过滤器入口

console.log("[probe] READY —— 现在在微信里打开一个小程序，看上面哪些 HIT 出现");
