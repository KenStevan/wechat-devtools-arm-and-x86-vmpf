#!/usr/bin/env python3
"""
实验运行器：附加到微信主进程 WeChatAppEx，加载 scripts/exp_vconsole_arm64.js，
强制开启小程序 vConsole（Stage 1，arm64）。

与 main.py 流程隔离，单独运行；按 Ctrl+C 退出并 detach。
"""
import os
import sys
import time

import frida
import psutil

DEFAULT_SCRIPT = "exp_vconsole_arm64.js"
SCRIPT_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "scripts", sys.argv[1] if len(sys.argv) > 1 else DEFAULT_SCRIPT)


def find_main_wechat_appex():
    """返回主 WeChatAppEx 进程 pid（排除 --type= 的 helper/renderer）。"""
    for p in psutil.process_iter(["pid", "name", "cmdline"]):
        try:
            name = p.info.get("name") or ""
            if "WeChatAppEx" not in name:
                continue
            cmdline = p.info.get("cmdline") or []
            joined = " ".join(cmdline)
            if "--type=" in joined:  # helper/renderer/utility
                continue
            if "--client_version" not in joined:
                continue
            return p.info["pid"]
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return None


def on_message(message, data):
    if message["type"] == "send":
        print("[js] " + str(message["payload"]))
    elif message["type"] == "error":
        print("[js-error] " + (message.get("stack") or str(message)))


def main():
    pid = find_main_wechat_appex()
    if not pid:
        print("[-] 未找到主 WeChatAppEx 进程，请先启动微信并打开一次小程序运行时。")
        return 1

    print(f"[+] 附加到主 WeChatAppEx pid={pid}")
    try:
        session = frida.attach(pid)
    except Exception as exc:
        print(f"[-] frida.attach 失败：{exc}")
        print("    若提示权限不足，请用 sudo 重试，或确认 SIP 已关闭。")
        return 1

    with open(SCRIPT_PATH, "r", encoding="utf-8") as fh:
        script_src = fh.read()

    script = session.create_script(script_src)
    script.on("message", on_message)
    script.load()

    print("[+] 脚本已加载，开始监听。在微信里打开/切换小程序，观察下方日志。Ctrl+C 退出。")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[!] 收到退出信号，detach。")
    finally:
        try:
            session.detach()
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
