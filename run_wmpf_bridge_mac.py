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

零三方依赖：仅用 Python 标准库 + macOS 自带的 ps/node（无需 pip install psutil）。
"""
import atexit
import os
import re
import signal
import socket
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
VENDOR = os.path.join(ROOT, "vendor", "wmpfdebugger")
DEBUG_PORT = 9421
CDP_PORT = 62000
DEFAULT_VERSION = 13080712  # MacWechat 3.8.7；若解析失败用此值

# node 子进程句柄与清理幂等标记（atexit / signal / finally 三条退出路径共享同一份状态）。
_proc = None
_cleaned = False


def find_main_wechat_appex():
    """用系统自带 ps 找主 WeChatAppEx 进程。

    主进程命令行特征：含 WeChatAppEx + --client_version，且不含 --type=
    （--type= utility / gpu-process / renderer 是子进程，需排除）。
    多匹配时取 pid 最小者（主进程是子进程的祖先）。
    返回 (pid, cmdline) 或 (None, None)。
    """
    try:
        out = subprocess.run(
            ["ps", "-axo", "pid=,args="],
            capture_output=True, text=True, check=False,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return None, None

    candidates = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) < 2:
            continue
        pid_s, args = parts[0], parts[1]
        if "WeChatAppEx" not in args:
            continue
        if "--type=" in args or "--client_version" not in args:
            continue
        try:
            candidates.append((int(pid_s), args))
        except ValueError:
            continue

    if not candidates:
        return None, None
    candidates.sort(key=lambda item: item[0])
    return candidates[0]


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


def shutil_which(name):
    for d in os.environ.get("PATH", "").split(os.pathsep):
        p = os.path.join(d, name)
        if os.path.isfile(p):
            return p
    return None


def cleanup(signum=None, frame=None):
    """停止 node bridge 及其子进程并复位终端。幂等：三条退出路径（atexit / signal / finally）共用。"""
    global _cleaned
    if _cleaned or _proc is None:
        return
    _cleaned = True

    try:
        if _proc.poll() is None:
            # node 以 start_new_session=True 启动，PID == PGID == SID，可按进程组整体发信号。
            try:
                pgid = os.getpgid(_proc.pid)
            except ProcessLookupError:
                pgid = None

            # 阶段一：SIGTERM 整组。node bridge 无优雅退出钩子，默认处置即终止；给一点余量。
            if pgid is not None:
                try:
                    os.killpg(pgid, signal.SIGTERM)
                except (ProcessLookupError, PermissionError):
                    pass
            try:
                _proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                # 阶段二：仍未死，SIGKILL 整组 + kill 主进程双保险。
                if pgid is not None:
                    try:
                        os.killpg(pgid, signal.SIGKILL)
                    except (ProcessLookupError, PermissionError):
                        pass
                try:
                    _proc.kill()
                except ProcessLookupError:
                    pass
                try:
                    _proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    print("[-] bridge 进程未在预期内退出，可能需手动清理 node / 端口。")

        # 关闭管道，避免 fd 泄漏。
        try:
            if _proc.stdout:
                _proc.stdout.close()
        except Exception:
            pass
    finally:
        # 终端复位：清除残留 ANSI 属性、恢复可能被隐藏的光标；stdin 是 tty 时再 stty sane。
        # （不主动 pkill frida-helper：它是 launchd 常驻服务，session detach 时端口自释放。）
        try:
            sys.stdout.write("\033[0m\033[?25h")
            sys.stdout.flush()
        except Exception:
            pass
        if sys.stdin.isatty():
            subprocess.run(["stty", "sane"], check=False)
        print("[+] bridge 已停止。")


def install_signal_handlers():
    """注册信号处理，确保被 kill / 关终端等场景也走 cleanup。"""
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGQUIT, signal.SIGHUP):
        try:
            signal.signal(sig, cleanup)
        except (ValueError, OSError):
            # 非主线程或信号不可用（SIGKILL/SIGSTOP 不可捕获，未列入）。
            pass


def run_bridge():
    """逐行转发 node 输出，直到 node 退出或用户 Ctrl+C。"""
    try:
        for line in iter(_proc.stdout.readline, ""):
            if not line:
                break
            sys.stdout.write(line)  # 保留原始字节（含 \n），不 rstrip，避免截断进度/回车行
            sys.stdout.flush()       # 每行 flush，杜绝缓冲造成的“Ctrl+C 后还在打日志”错觉
            if _proc.poll() is not None:
                # node 已退出，把残余日志（往往含崩溃原因）排干。
                for rest in iter(_proc.stdout.readline, ""):
                    sys.stdout.write(rest)
                break
    except KeyboardInterrupt:
        sys.stdout.write("\n[!] 收到 Ctrl+C，正在停止 bridge ...\n")
        sys.stdout.flush()
    finally:
        cleanup()


def main():
    global _proc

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

    # node 独立成新 session（PID==PGID==SID）：Ctrl+C 的 SIGINT 只发给 Python 前台进程组，
    # 不再同时打断 node，由 cleanup() 统一回收整个进程组。stdin 显式切断，杜绝子库误读终端。
    _proc = subprocess.Popen(
        cmd, cwd=VENDOR,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL,
        text=True,
        bufsize=1,
        start_new_session=True,
    )
    install_signal_handlers()
    atexit.register(cleanup)
    run_bridge()
    return 0


if __name__ == "__main__":
    sys.exit(main())
