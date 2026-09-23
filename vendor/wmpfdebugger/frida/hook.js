const isArm64Darwin = () => Process.platform === "darwin";

const getMainModule = (version) => {
    if (isArm64Darwin()) {
        // macOS：小程序运行时位于 WeChatAppEx Framework（源码树 flue）
        return Process.findModuleByName("WeChatAppEx Framework") ||
            Process.findModuleByName("WeChatAppEx");
    }
    if (version >= 13331) {
        return Process.findModuleByName("flue.dll");
    }
    return Process.findModuleByName("WeChatAppEx.exe");
};

const patchCDPFilter = (base, config) => {
    // xref: SendToClientFilter OR devtools_message_filter_applet_webview.cc
    const offset = config.CDPFilterHookOffset;
    Interceptor.attach(base.add(offset), {
        onEnter(args) {
            this.inputValue = args[0];
        },
        onLeave(retval) {
            const inputValue = this.inputValue.readPointer();
            if (inputValue.isNull() || inputValue.add(8).isNull()) {
                // there's a chance the value could be null
                // return here to avoid crash
                return;
            }

            if (inputValue.add(8).readU32() == 6) {
                inputValue.add(8).writeU32(0x0);
            }
        },
    });
};

const safeReadPointer = (ptr) => {
    if (!ptr || ptr.isNull()) return null;
    try {
        const range = Process.findRangeByAddress(ptr);
        if (!range || !range.protection.includes('r')) return null;
        const result = ptr.readPointer();
        return result.isNull() ? null : result;
    } catch(e) {
        return null;
    }
};

const hookOnLoadScene = (a1, config) => {
    const sceneOffsets = config.SceneOffsets;
    const baseOffset = typeof config.SceneBaseOffset === "number" ? config.SceneBaseOffset : 56;

    const ptr1 = safeReadPointer(a1.add(baseOffset));
    if (!ptr1) { send(`[hook] scene chain: null at this+${baseOffset}`); return; }

    const ptr2 = safeReadPointer(ptr1.add(sceneOffsets[0]));
    if (!ptr2) { send(`[hook] scene chain: null at ptr1+${sceneOffsets[0]}`); return; }

    const ptr3 = safeReadPointer(ptr2.add(8));
    if (!ptr3) { send(`[hook] scene chain: null at ptr2+8`); return; }

    const ptr4 = safeReadPointer(ptr3.add(sceneOffsets[1]));
    if (!ptr4) { send(`[hook] scene chain: null at ptr3+${sceneOffsets[1]}`); return; }

    const ptr5 = safeReadPointer(ptr4.add(16));
    if (!ptr5) { send(`[hook] scene chain: null at ptr4+16`); return; }

    const miniappScenePtr = ptr5.add(sceneOffsets[2]);
    const range = Process.findRangeByAddress(miniappScenePtr);
    if (!range || !range.protection.includes('r')) {
        send(`[hook] scene chain: unmapped at ptr5+${sceneOffsets[2]}`);
        return;
    }

    const sceneValue = miniappScenePtr.readInt();
    send(`[hook] scene: ${sceneValue}`);

    // 1000: from issue #83 <-- will crash the process
    // 1007: from issue #80
    // 1008: from issue #53
    // 1027: from issue #78
    // 1035: from issue #78
    // 1053: from issue #25
    // 1074: from issue #32
    // 1145: from search
    // 1178: from phone (issue #117)
    // 1256: from recent
    // 1260: from frequently used
    // 1302: from services
    // 1308: minigame?
    const sceneNumberArray = [
        1005, 1007, 1008, 1027, 1035, 1053, 1074, 1145, 1178, 1256, 1260, 1302,
        1308,
    ];
    if (!sceneNumberArray.includes(sceneValue)) {
        return;
    }
    send("[hook] hook scene condition -> 1101");
    miniappScenePtr.writeInt(1101);

    // TODO: customize debugging endpoint
    // const websocketServerStringPtr = passArgs.add(8).readPointer().add(520);
    // VERBOSE && console.log("[hook] hook websocket server, original: ", websocketServerStringPtr.readUtf8String());
    // websocketServerStringPtr.writeUtf8String("ws://127.0.0.1:8189/");
};

const patchOnLoadStart = (base, config) => {
    // xref: AppletIndexContainer::OnLoadStart
    // 签名: OnLoadStart(this, bool debug, const std::string&)
    //   x86_64: this=rcx, debug=rdx(low byte dl)
    //   arm64:  this=x0,  debug=x1
    const arm64 = isArm64Darwin();
    Interceptor.attach(base.add(config.LoadStartHookOffset), {
        onEnter(args) {
            const thisPtr = arm64 ? this.context.x0 : this.context.rcx;
            send(
                `[inteceptor] AppletIndexContainer::OnLoadStart onEnter, ` +
                    `indexContainer.this: ${thisPtr}`,
            );
            if (arm64) {
                // debug bool 在 x1，强制为 1
                this.context.x1 = ptr(1);
            } else {
                // write dl to 0x1
                if ((this.context.rdx & 0xff) !== 1) {
                    this.context.rdx = (this.context.rdx & ~0xff) | 0x1;
                }
            }
            // handle onLoad scene（x86_64 走指针链；arm64 改由 patchSceneCheck 在连接函数判定点强制 1101）
            if (!arm64) {
                hookOnLoadScene(thisPtr, config);
            }
        },
        onLeave(retval) {
            // do nothing
        },
    });
};

const patchSceneCheck = (base, config) => {
    // arm64：连接函数(由 OnLoadStart 调用)内的场景判定：
    //   cmp w9, #0x44d   (0x44d = 1101 调试场景)
    //   b.eq <连接分支>  (该分支构建 ws://localhost:9421 并连接)
    // 在 cmp 执行前把寄存器强制为 0x44d，使判定恒真 → 运行时连到桥接 9421。
    // 不再依赖 Windows 的 SceneOffsets 指针链（在 arm64 上不对）。
    // 寄存器编号由扫描器写入 SceneCheckRegister（旧配置缺省为 w9）。
    const sceneReg = typeof config.SceneCheckRegister === "number" ? config.SceneCheckRegister : 9;
    Interceptor.attach(base.add(config.SceneCheckHookOffset), {
        onEnter(args) {
            const orig = this.context["x" + sceneReg].toUInt32();
            this.context["x" + sceneReg] = ptr(0x44d);
            send("[scene] devtools connect-check: orig scene=" + orig + " -> forced 1101");
        },
    });
};

const parseConfig = () => {
    const rawConfig = `@@CONFIG@@`;
    if (rawConfig.includes("@@")) {
        // test addresses
        return {
            Version: 18955,
            LoadStartHookOffset: "0x25B52C0",
            CDPFilterHookOffset: "0x30248B0",
            SceneOffsets: [1408, 1344, 488],
        };
    }
    return JSON.parse(rawConfig);
};

const main = () => {
    const config = parseConfig();
    const mainModule = getMainModule(config.Version);
    send("[hook] LOADED arch=" + (isArm64Darwin() ? "arm64-darwin" : "x64") +
         " version=" + config.Version + " module=" + (mainModule && mainModule.name) +
         " base=" + (mainModule && mainModule.base));
    patchOnLoadStart(mainModule.base, config);
    if (isArm64Darwin() && config.SceneCheckHookOffset) {
        patchSceneCheck(mainModule.base, config);
    }
    if (config.CDPFilterHookOffset) {
        patchCDPFilter(mainModule.base, config);
    } else {
        send("[hook] CDPFilter skipped (CDPFilterHookOffset 未配置) —— 用于排查闪退/定位偏移");
    }
    send("[hook] all patches attached");
};

main();
