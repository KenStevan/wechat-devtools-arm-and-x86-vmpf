#!/usr/bin/env python3
"""
Mac 启动器：把仓库自带的 WMPF CDP 桥接（vendor/wmpfdebugger）跑到微信 4.x (arm64) 上，
实现“小程序 F12”。流程：
  1. 找到主 WeChatAppEx 进程 pid 与运行时版本
  2. 以 --pid/--version 调起 node bridge（绕过其 Windows 进程枚举）
  3. bridge 用 frida 注入 arm64 版 hook.js（强制 OnLoadStart 调试 + 放行 CDPFilter type-6）
  4. 在 Chrome 打开 DevTools 链接查看小程序

用法：python3 run_wmpf_bridge_mac.py
注意：注入有闪退风险，先保存微信会话。Ctrl+C 退出。
"""
import os
import re
import socket
import subprocess
import sys
import time

import psutil

ROOT = os.path.dirname(os.path.abspath(__file__))
VENDOR = os.path.join(ROOT, "vendor", "wmpfdebugger")
DEBUG_PORT = 9421
CDP_PORT = 62000
DEFAULT_VERSION = 13080712  # MacWechat 3.8.7；若解析失败用此值


def find_main_wechat_appex():
    for p in psutil.process_iter(["pid", "name", "cmdline"]):
        try:
            name = p.info.get("name") or ""
            if "WeChatAppEx" not in name:
                continue
            cmdline = p.info.get("cmdline") or []
            joined = " ".join(cmdline)
            if "--type=" in joined or "--client_version" not in joined:
                continue
            return p.info["pid"], joined
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return None, None


def parse_runtime_version(cmdline):
    # 形如 ... MacWechat/3.8.7(0x13080712) ...；0x 后数字按十进制读取（与 configs 命名一致）
    m = re.search(r"MacWechat/[\d.]+\((0x?)([0-9A-Fa-f]+)\)", cmdline or "")
    if m:
        try:
            return int(m.group(2))  # 十进制：13080712
        except ValueError:
            pass
    return DEFAULT_VERSION


def port_in_use(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.2)
        return s.connect_ex(("127.0.0.1", int(port))) == 0


def node_frida_loads():
    r = subprocess.run(["node", "-e", "require('frida')"], cwd=VENDOR,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return r.returncode == 0


def ensure_deps():
    # 1. 基础依赖
    required = ("protobufjs", "ws")
    missing = [m for m in required if not os.path.isdir(os.path.join(VENDOR, "node_modules", m))]
    if missing:
        print(f"[-] 缺少 node 依赖 {missing}，执行 npm install ...")
        subprocess.run(["npm", "install", "--no-fund", "--no-audit"], cwd=VENDOR, check=False)

    # 2. frida 原生绑定必须与本机平台匹配。仓库内置的是 Windows PE 绑定，需重装为 darwin-arm64。
    if not node_frida_loads():
        print("[!] frida 原生绑定缺失或平台不符（仓库内置为 Windows 版），为 darwin-arm64 重装...")
        subprocess.run(["rm", "-rf", os.path.join("node_modules", "frida")], cwd=VENDOR, check=False)
        r = subprocess.run(["npm", "install", "frida@^17.3.2", "--no-fund", "--no-audit"],
                           cwd=VENDOR, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if r.returncode != 0:
            print(r.stdout)
        if not node_frida_loads():
            print("[-] frida 绑定仍未就绪。常见原因：网络无法访问 github.com\n"
                  "    （prebuild-install 需从 GitHub 下载 darwin-arm64 预编译包）。\n"
                  "    请在网络可达 GitHub 的环境手动执行：\n"
                  "        cd vendor/wmpfdebugger && rm -rf node_modules/frida && npm install frida@^17.3.2\n"
                  "    完成后重跑本启动器。")
            return False
    return True


def main():
    pid, cmdline = find_main_wechat_appex()
    if not pid:
        print("[-] 未找到主 WeChatAppEx 进程，请先启动微信并打开一次小程序运行时。")
        return 1
    version = parse_runtime_version(cmdline)
    print(f"[+] 主 WeChatAppEx pid={pid}  运行时版本={version}")

    cfg = os.path.join(VENDOR, "frida", "config", f"addresses.{version}.json")
    if not os.path.isfile(cfg):
        print(f"[-] 缺少 arm64 配置 {cfg}。当前仅内置 13080712；其它版本需重新逆向。")
        return 1

    if shutil_which("node") is None:
        print("[-] 未找到 node，请先安装 Node.js。")
        return 1
    if not ensure_deps():
        return 1

    for p in (DEBUG_PORT, CDP_PORT):
        if port_in_use(p):
            print(f"[-] 端口 {p} 已被占用，请释放后重试。")
            return 1

    cmd = [
        "node", "src/index.js",
        "--debug-port", str(DEBUG_PORT),
        "--cdp-port", str(CDP_PORT),
        "--pid", str(pid),
        "--version", str(version),
        "--debug-main", "--debug-frida",
    ]
    print(f"[+] 启动 bridge: {' '.join(cmd)}\n    cwd={VENDOR}")
    print(f"[+] 启动后请在微信里打开一个小程序；然后用 Chrome 打开：")
    print(f"    devtools://devtools/bundled/inspector.html?ws=127.0.0.1:{CDP_PORT}\n")
    proc = subprocess.Popen(cmd, cwd=VENDOR, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
    try:
        for line in iter(proc.stdout.readline, ""):
            if not line:
                break
            print(line.rstrip())
            if proc.poll() is not None:
                break
    except KeyboardInterrupt:
        print("\n[!] 退出，停止 bridge。")
        proc.terminate()
    return 0


def shutil_which(name):
    for d in os.environ.get("PATH", "").split(os.pathsep):
        p = os.path.join(d, name)
        if os.path.isfile(p):
            return p
    return None


if __name__ == "__main__":
    sys.exit(main())
