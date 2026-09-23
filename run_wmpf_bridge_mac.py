#!/usr/bin/env python3
"""
Mac 启动器：把仓库自带的 WMPF CDP 桥接（vendor/wmpfdebugger）跑到微信 4.x (arm64) 上，
实现“小程序 F12”。流程：
  1. 找到主 WeChatAppEx 进程 pid 与运行时版本
  2. 校验/生成偏移配置（缺失、二进制指纹不匹配或探针失败时自动重扫——scripts/scan_wmpf_offsets_mac.py）
  3. 以 --pid/--version 调起 node bridge（绕过其 Windows 进程枚举）
  4. bridge 用 frida 注入 arm64 版 hook.js（强制 OnLoadStart 调试 + 放行 CDPFilter type-6）
  5. 运行时连上后自动用 Chrome 打开 DevTools 链接（也可 --no-open 手动开）

用法：python3 run_wmpf_bridge_mac.py [--scan-only] [--no-open]
注意：注入有闪退风险，先保存微信会话。Ctrl+C 退出。

零三方依赖：仅用 Python 标准库 + macOS 自带的 ps/node（无需 pip install psutil）。
"""
import argparse
import atexit
import hashlib
import json
import os
import re
import signal
import socket
import struct
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
VENDOR = os.path.join(ROOT, "vendor", "wmpfdebugger")
DEBUG_PORT = 9421
CDP_PORT = 62000
DEFAULT_VERSION = 13080712  # MacWechat 3.8.7；若解析失败用此值

sys.path.insert(0, os.path.join(ROOT, "scripts"))
import scan_wmpf_offsets_mac as scanner  # noqa: E402 零三方依赖的静态扫描器

# node 子进程句柄与清理幂等标记（atexit / signal / finally 三条退出路径共享同一份状态）。
_proc = None
_cleaned = False
_devtools_opened = False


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


def framework_path_from_cmdline(cmdline):
    """从主进程命令行推断 WeChatAppEx Framework 二进制路径。"""
    m = re.search(r"^(.*?WeChatAppEx\.app)/Contents/MacOS/", cmdline or "")
    if not m:
        return None
    fw = (f"{m.group(1)}/Contents/Frameworks/WeChatAppEx Framework.framework/"
          f"Versions/C/WeChatAppEx Framework")
    return fw if os.path.isfile(fw) else None


def binary_md5(framework_path):
    """arm64 切片的 md5——微信热更新二进制但版本号不变时，靠它发现配置失效。"""
    with open(framework_path, "rb") as fh:
        data = fh.read()
    sl, _ = scanner.parse_arm64_slice(data)
    return hashlib.md5(sl).hexdigest()


def probe_config_offsets(framework_path, cfg):
    """探针：校验配置偏移在当前二进制上是否仍解码为预期指令形态。

    SceneCheckHookOffset 处必须是 cmp wN,#0x44d；LoadStartHookOffset 附近
    必须有 sub sp/stp 序言。能解码不代表语义正确，但热更新错位几乎必然失败。
    返回 (ok, 原因)。
    """
    try:
        with open(framework_path, "rb") as fh:
            data = fh.read()
        sl, _ = scanner.parse_arm64_slice(data)
        sections = scanner.parse_sections(sl)
        text = scanner.section(sections, "__TEXT", "__text")
        code = sl[text[4]:text[4] + text[3]]
        tbase = text[2]

        def inst_at(v):
            off = int(v, 16) if isinstance(v, str) else v
            off -= tbase
            if not (0 <= off < len(code) - 4):
                return None
            return struct.unpack_from("<I", code, off)[0]

        scene_inst = inst_at(cfg.get("SceneCheckHookOffset", 0))
        if scene_inst is None or scanner.is_cmp_w_imm(scene_inst, 0x44D) is None:
            return False, "SceneCheckHookOffset 处不是 cmp wN,#0x44d"

        load = int(cfg.get("LoadStartHookOffset", "0"), 16)
        prologue_ok = False
        for k in range(0, 8):
            inst = inst_at(load + 4 * k)
            if inst is None:
                break
            if scanner.decode_sub_sp_imm(inst) is not None or scanner.is_stp_sp_based(inst):
                prologue_ok = True
                break
        if not prologue_ok:
            return False, "LoadStartHookOffset 附近无 sub sp/stp 序言"
        return True, ""
    except (OSError, RuntimeError, ValueError, struct.error) as exc:
        return False, f"探针读取失败: {exc}"


def ensure_address_config(version, framework_path):
    """三层兜底，确保 addresses.<version>.json 对当前二进制有效。

    1) 配置存在且 BinaryMd5 与当前 arm64 切片一致 → 直接用（最快路径）。
    2) 配置存在但 md5 缺失/不匹配 → 探针校验旧偏移；失败则重扫。
    3) 配置缺失 → 自动扫描生成。
    返回配置路径；失败返回 None。
    """
    cfg_path = os.path.join(VENDOR, "frida", "config", f"addresses.{version}.json")
    cfg = None
    if os.path.isfile(cfg_path):
        try:
            with open(cfg_path, encoding="utf-8") as fh:
                cfg = json.load(fh)
        except (OSError, ValueError):
            cfg = None

    if cfg is not None and framework_path and os.path.isfile(framework_path):
        recorded = cfg.get("BinaryMd5")
        if recorded:
            try:
                current = binary_md5(framework_path)
            except (OSError, RuntimeError) as exc:
                print(f"[!] 无法读取二进制指纹：{exc}")
                current = None
            if current and recorded == current:
                print(f"[+] 偏移配置与当前二进制指纹一致（md5 {current[:12]}…）")
                return cfg_path
            if current:
                print(f"[!] 检测到微信二进制已变化（配置指纹 {str(recorded)[:12]}… ≠ "
                      f"当前 {current[:12]}…），版本号未变但偏移大概率失效，自动重扫。")
                return _rescan(version, framework_path, cfg_path, cfg)
        # 老配置无指纹：探针校验
        ok, reason = probe_config_offsets(framework_path, cfg)
        if ok:
            print("[+] 旧配置探针通过（偏移在当前二进制上仍为预期指令形态）")
            return cfg_path
        print(f"[!] 旧配置探针失败：{reason}，自动重扫。")
        return _rescan(version, framework_path, cfg_path, cfg)

    if cfg is not None and not framework_path:
        # 找不到二进制就无法校验，退回直接使用
        print("[!] 未定位到 Framework 二进制，跳过校验直接使用现有配置。")
        return cfg_path

    print(f"[-] 缺少 arm64 配置 {cfg_path}，自动扫描定位偏移…")
    return _rescan(version, framework_path, cfg_path, None)


def _rescan(version, framework_path, cfg_path, old_cfg):
    fw = framework_path or scanner.find_framework_from_running_process() \
        or next((p for p in scanner.DEFAULT_FRAMEWORKS if os.path.isfile(p)), None)
    if not fw:
        print("[-] 找不到 WeChatAppEx Framework 二进制，无法自动重扫。\n"
              "    请手动执行：python3 scripts/scan_wmpf_offsets_mac.py --framework <路径>")
        return None
    try:
        new_cfg = scanner.scan(fw, version)
    except RuntimeError as exc:
        print(f"[-] 自动扫描失败：{exc}\n"
              f"    请按 README.mac-arm64.md 第 6 节手工逆向，或\n"
              f"    先跑 scripts/check_scene.js 复核现有偏移。")
        return None
    if old_cfg is not None:
        changed = [k for k in ("LoadStartHookOffset", "SceneCheckHookOffset",
                               "CDPFilterHookOffset", "BinaryMd5")
                   if old_cfg.get(k) != new_cfg.get(k)]
        offset_keys = [k for k in changed if k != "BinaryMd5"]
        if not offset_keys:
            if "BinaryMd5" in changed:
                # 二进制变了但偏移没挪：更新指纹，下次走快速路径。
                print("[+] 重扫结果偏移不变，仅刷新二进制指纹。")
            else:
                print("[+] 重扫结果与旧配置完全一致，无需更新。")
                return cfg_path
        else:
            print(f"[+] 偏移已更新：{', '.join(offset_keys)}")
        bak = cfg_path + ".bak"
        try:
            os.replace(cfg_path, bak)
            print(f"    旧配置备份到 {bak}")
        except OSError:
            pass
    with open(cfg_path, "w", encoding="utf-8") as fh:
        json.dump(new_cfg, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    print(f"[+] 新配置已写入 {cfg_path}")
    return cfg_path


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


def find_chromium_browser():
    """优先 Chrome，其次常见 Chromium 系浏览器；返回传给 `open -a` 的应用名。"""
    for app in ("Google Chrome", "Microsoft Edge", "Chromium", "Brave Browser"):
        if os.path.isdir(f"/Applications/{app}.app"):
            return app
    return None


def open_devtools(url):
    """用 Chromium 系浏览器打开 devtools:// 链接。

    Chrome 地址栏手输 devtools:// 会被直接吞掉（不导航），这是“打不开
    inspector.html”最常见的原因；经系统 `open` 传入则可以正常打开。
    """
    app = find_chromium_browser()
    try:
        if app:
            subprocess.run(["open", "-a", app, url], check=False)
            print(f"[+] 已用 {app} 打开 DevTools：{url}")
        else:
            subprocess.run(["open", url], check=False)
            print(f"[!] 未找到 Chrome/Edge/Chromium，已交给默认浏览器（Safari 不支持\n"
                  f"    devtools://，请安装任一 Chromium 系浏览器后重试）。链接：\n    {url}")
    except OSError:
        print(f"[-] 自动打开失败，请手动访问：{url}")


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


def run_bridge(auto_open):
    """逐行转发 node 输出，直到 node 退出或用户 Ctrl+C。

    同时做三件轻量增强：
    - 运行时首次连上 9421 时自动打开 DevTools（此时打开页面才有内容，过早打开是空白页）；
    - 识别常见的“需要用户动作”日志，给出下一步提示；
    - bridge 早退时按已见日志给出诊断（注入失败/偏移失效/运行时未连）。
    """
    global _devtools_opened
    devtools_url = f"devtools://devtools/bundled/inspector.html?ws=127.0.0.1:{CDP_PORT}"
    saw_script_loaded = False
    saw_scene = False
    saw_miniapp = False
    interrupted = False
    try:
        for line in iter(_proc.stdout.readline, ""):
            if not line:
                break
            sys.stdout.write(line)  # 保留原始字节（含 \n），不 rstrip，避免截断进度/回车行
            sys.stdout.flush()       # 每行 flush，杜绝缓冲造成的“Ctrl+C 后还在打日志”错觉
            stripped = line.strip()
            if "script loaded" in stripped:
                saw_script_loaded = True
            elif "devtools connect-check" in stripped:
                saw_scene = True
            elif "miniapp client connected" in stripped:
                saw_miniapp = True
                if auto_open and not _devtools_opened:
                    _devtools_opened = True
                    open_devtools(devtools_url)
            elif "reset stale DevTools session" in stripped:
                print("[提示] 运行时断开过久，DevTools 会话已被重置——请在浏览器里刷新\n"
                      "       DevTools 页面（Cmd+R），再重新打开小程序即可继续调试。")
            if _proc.poll() is not None:
                # node 已退出，把残余日志（往往含崩溃原因）排干。
                for rest in iter(_proc.stdout.readline, ""):
                    sys.stdout.write(rest)
                break
    except KeyboardInterrupt:
        interrupted = True
        sys.stdout.write("\n[!] 收到 Ctrl+C，正在停止 bridge ...\n")
        sys.stdout.flush()
    finally:
        cleanup()
        if not interrupted:
            _diagnose_early_exit(saw_script_loaded, saw_scene, saw_miniapp, devtools_url)
        else:
            print(f"[提示] DevTools 链接（下次自动打开）：\n"
                  f"       devtools://devtools/bundled/inspector.html?ws=127.0.0.1:{CDP_PORT}")


def _diagnose_early_exit(saw_script_loaded, saw_scene, saw_miniapp, devtools_url):
    """bridge 非正常结束时按已见日志收敛原因，只给与现状相关的提示。"""
    if not saw_script_loaded:
        print("\n[诊断] frida 脚本未加载成功，常见原因：\n"
              "       1) SIP 未关闭（csrutil status 应为 disabled，frida 需要 task_for_pid）；\n"
              "       2) 微信刚更新/重启过，pid 已变——重跑本启动器即可；\n"
              "       3) 偏移与当前二进制不符——用 --scan-only 重新校验/扫描。")
    elif not saw_scene:
        print("\n[诊断] hook 已注入但打开小程序时未见 [scene] 判定命中，偏移可能失效：\n"
              "       python3 run_wmpf_bridge_mac.py --scan-only   # 重扫偏移\n"
              "       或用 frida -q -p <pid> -l scripts/check_scene.js 手工复核。")
    elif not saw_miniapp:
        print("\n[诊断] 场景已强制 1101 但运行时未连上 9421。请确认是在 bridge 启动后\n"
              "       才打开的小程序，且 9421 端口未被占用；然后重开一次小程序。")
    else:
        print("\n[提示] DevTools 链接（如未自动打开）：")
        print(f"       {devtools_url}")


def main():
    global _proc

    ap = argparse.ArgumentParser(description="微信 4.x macOS arm64 小程序 F12 启动器")
    ap.add_argument("--scan-only", action="store_true",
                    help="只做偏移扫描/校验，不启动 bridge")
    ap.add_argument("--no-open", action="store_true",
                    help="运行时连上后不自动打开浏览器 DevTools")
    args = ap.parse_args()

    pid, cmdline = find_main_wechat_appex()
    if not pid:
        print("[-] 未找到主 WeChatAppEx 进程，请先启动微信并打开一次小程序运行时。")
        return 1
    version = parse_runtime_version(cmdline)
    print(f"[+] 主 WeChatAppEx pid={pid}  运行时版本={version}")
    framework = framework_path_from_cmdline(cmdline)

    if not ensure_address_config(version, framework):
        return 1
    if args.scan_only:
        return 0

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
    devtools_url = f"devtools://devtools/bundled/inspector.html?ws=127.0.0.1:{CDP_PORT}"
    print(f"[+] 启动 bridge: {' '.join(cmd)}\n    cwd={VENDOR}")
    print(f"[+] 启动后请在微信里打开一个小程序；运行时连上后会自动打开 DevTools，")
    print(f"    或手动用 Chrome 访问（注意：地址栏直接粘贴 devtools:// 会被 Chrome 吞掉，")
    print(f"    建议收藏本链接或依赖自动打开）：\n    {devtools_url}\n")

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
    run_bridge(auto_open=not args.no_open)
    return 0


if __name__ == "__main__":
    sys.exit(main())
