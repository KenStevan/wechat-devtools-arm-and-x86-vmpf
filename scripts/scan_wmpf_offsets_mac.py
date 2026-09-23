#!/usr/bin/env python3
"""
scan_wmpf_offsets_mac.py —— macOS arm64 WMPF hook 偏移自动定位器(兜底扫描器)

微信热更新会替换 WeChatAppEx Framework 二进制但不一定改运行时版本号,
导致按版本存放的 addresses.<version>.json 静默失效(hook 打到无关代码,
表现为"打不开小程序 F12"或微信闪退)。本脚本不依赖版本号,直接对当前
二进制做静态扫描,重新推导三个 hook 偏移并生成配置:

  LoadStartHookOffset   AppletIndexContainer::OnLoadStart 函数入口
                        锚点:demangled 签名串 "applet::AppletIndexContainer::OnLoadStart("
  SceneCheckHookOffset  连接函数内 cmp wN, #0x44d(scene==1101 判定点)
                        锚点:字符串 "ws://localhost:9421"(或其前缀)
  CDPFilterHookOffset   devtools_message_filter_applet_webview 过滤器入口
                        锚点:__FILE__ 串 + "SendToClientFilter" 双引用同函数

方法(与 docs/mac-arm64-re-notes.md / README.mac-arm64.md 第 6 节一致):
  1. 解析 fat Mach-O,取 arm64 切片与 __TEXT/__cstring 节
  2. 在 __cstring 找锚点字符串,回退到所属 C 字符串起始
  3. 全量解码 __text 的 adrp+add 对,建 目标地址 -> 引用点 反查表
  4. 从引用点向上回溯函数序言(sub sp,sp,#N + STP 簇,且前一条为
     ret/brk/hlt/b/nop 填充等边界),用尾部 add sp,sp,#N 配对验证
  5. 链路闭合校验:连接函数的唯一 BL 调用者必须落在 OnLoadStart 体内

零第三方依赖(仅 Python 标准库)。用法:

  python3 scripts/scan_wmpf_offsets_mac.py                    # 自动定位微信并扫描
  python3 scripts/scan_wmpf_offsets_mac.py --framework <path> # 指定 Framework 二进制
  python3 scripts/scan_wmpf_offsets_mac.py --version 13080712 # 指定运行时版本号
  python3 scripts/scan_wmpf_offsets_mac.py --stdout           # 只打印不写文件
  python3 scripts/scan_wmpf_offsets_mac.py --enable-cdpfilter # 生成时启用 CDPFilter 偏移

退出码:0=成功;1=失败(诊断信息打到 stderr)。
"""
import argparse
import hashlib
import json
import os
import re
import struct
import subprocess
import sys

DEFAULT_FRAMEWORKS = [
    "/Applications/微信.app/Contents/MacOS/WeChatAppEx.app/Contents/Frameworks/"
    "WeChatAppEx Framework.framework/Versions/C/WeChatAppEx Framework",
    "/Applications/WeChat.app/Contents/MacOS/WeChatAppEx.app/Contents/Frameworks/"
    "WeChatAppEx Framework.framework/Versions/C/WeChatAppEx Framework",
]

CPU_TYPE_ARM64 = 0x0100000C
SCENE_VALUE = 0x44D  # 1101:调试场景
MAX_PROLOGUE_BACKSCAN = 0x4000  # 从引用点向上找序言的最大距离
MAX_ADRP_ADD_DISTANCE = 32 * 4  # adrp 与 add 允许的最大间距(字节)

ANCHOR_ONLOADSTART = b"applet::AppletIndexContainer::OnLoadStart("
ANCHOR_CDPFILTER_FILE = b"devtools_message_filter_applet_webview.cc"
ANCHOR_SENDTOCLIENTFILTER = b"SendToClientFilter"
ANCHOR_WS_FALLBACK = b"ws://localhost"


def log(msg):
    print(f"[scan] {msg}")


# ---------------------------------------------------------------- Mach-O 解析

def parse_arm64_slice(data):
    """返回 (切片 bytes, 切片在 fat 文件内的偏移)。thin Mach-O 直接返回。"""
    (magic,) = struct.unpack_from("<I", data, 0)
    if magic == 0xFEEDFACF:
        return data, 0
    (fat_magic,) = struct.unpack_from(">I", data, 0)
    if fat_magic in (0xCAFEBABE, 0xCAFEBABF):
        (nfat,) = struct.unpack_from(">I", data, 4)
        fat_entry_size = 20 if fat_magic == 0xCAFEBABE else 32
        for i in range(nfat):
            off = 8 + i * fat_entry_size
            cpu, _sub, foff = struct.unpack_from(">3I", data, off)
            if cpu == CPU_TYPE_ARM64:
                return data[foff:], foff
        raise RuntimeError("fat 二进制中没有 arm64 切片")
    raise RuntimeError(f"无法识别的 Mach-O magic: {magic:#x}")


def parse_sections(sl):
    """解析 arm64 切片的 LC_SEGMENT_64,返回节列表 [(seg, sect, addr, size, offset)]。"""
    (magic64, _cputype, _cpusub, _filetype, ncmds) = struct.unpack_from("<5I", sl, 0)
    if magic64 != 0xFEEDFACF:
        raise RuntimeError(f"arm64 切片 magic 异常: {magic64:#x}")
    sections = []
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<2I", sl, off)
        if cmd == 0x19:  # LC_SEGMENT_64
            nsects = struct.unpack_from("<I", sl, off + 64)[0]
            so = off + 72
            for _s in range(nsects):
                sect = sl[so:so + 80]
                sectname = sect[0:16].rstrip(b"\0").decode()
                segname = sect[16:32].rstrip(b"\0").decode()
                addr, size = struct.unpack_from("<2Q", sect, 32)
                soff = struct.unpack_from("<I", sect, 48)[0]
                sections.append((segname, sectname, addr, size, soff))
                so += 80
        off += cmdsize
    return sections


def section(sections, seg, name):
    for s in sections:
        if s[0] == seg and s[1] == name:
            return s
    raise RuntimeError(f"缺少节 {seg}.{name}")


# ---------------------------------------------------------------- 指令解码

def sext(value, bits):
    return value - (1 << bits) if value & (1 << (bits - 1)) else value


def decode_adrp(inst, pc):
    """返回 (Rd, 目标页基址);非 ADRP 返回 None。"""
    if (inst & 0x9F000000) != 0x90000000:
        return None
    immlo = (inst >> 29) & 0x3
    immhi = (inst >> 5) & 0x7FFFF
    imm = sext((immhi << 2) | immlo, 21)
    return inst & 0x1F, (pc & ~0xFFF) + (imm << 12)


def is_add_imm_unshifted(inst):
    return (inst & 0xFF000000) == 0x91000000 and ((inst >> 22) & 0x3) == 0


def decode_sub_sp_imm(inst):
    """SUB SP, SP, #imm12(无移位)。返回 imm 或 None。"""
    if (inst & 0xFF8003FF) == 0xD10003FF and ((inst >> 22) & 0x3) == 0:
        return (inst >> 10) & 0xFFF
    return None


def is_stp_sp_based(inst):
    return (inst & 0xFFC00000) in (0xA9000000, 0xA9800000)


def is_cmp_w_imm(inst, imm12):
    """CMP Wn, #imm12(SUBS WZR, Wn, #imm)。返回 n 或 None。"""
    if (inst >> 24) == 0x71 and ((inst >> 22) & 0x3) == 0 \
            and ((inst >> 10) & 0xFFF) == imm12 and (inst & 0x1F) == 0x1F:
        return (inst >> 5) & 0x1F
    return None


def decode_bl_target(inst, pc):
    if (inst & 0xFC000000) == 0x94000000:
        return pc + (sext(inst & 0x3FFFFFF, 26) << 2)
    return None


def is_function_boundary_prev(inst):
    """函数填充/边界指令:ret / 无条件 b / brk / hlt / nop。"""
    if (inst & 0xFFFFFC1F) == 0xD65F0000:  # ret / retaa / retab
        return True
    if (inst & 0xFC000000) in (0x14000000, 0x94000000):  # b / bl
        return True
    if (inst & 0xFFE0001E) == 0xD4200000:  # brk
        return True
    if (inst & 0xFFE0001E) == 0xD4400000:  # hlt
        return True
    if inst == 0xD503201F:  # nop
        return True
    return False


# ---------------------------------------------------------------- 扫描引擎

class Binary:
    def __init__(self, framework_path):
        self.path = framework_path
        with open(framework_path, "rb") as fh:
            self.fat_data = fh.read()
        self.slice, self.slice_off = parse_arm64_slice(self.fat_data)
        self.sections = parse_sections(self.slice)
        text = section(self.sections, "__TEXT", "__text")
        self.text_addr, self.text_size, self.text_off = text[2], text[3], text[4]
        self.code = self.slice[self.text_off:self.text_off + self.text_size]
        if self.text_size % 4:
            raise RuntimeError("__text 大小不是 4 的倍数")
        self.text_vm_file_delta = self.text_addr - self.text_off
        self._xref_cache = None

    # -- 基础读取 ---------------------------------------------------------
    def inst_at(self, vaddr):
        """读 __text 内一条指令;越界返回 None(调用方自行处理边界)。"""
        off = vaddr - self.text_addr
        if not (0 <= off <= self.text_size - 4):
            return None
        return struct.unpack_from("<I", self.code, off)[0]

    def find_cstring(self, pattern):
        """找 pattern 在切片里的位置,返回所属 C 字符串的起始 vaddr(可能找不到返回 [])。"""
        starts = []
        pos = 0
        while True:
            i = self.slice.find(pattern, pos)
            if i < 0:
                break
            pos = i + 1
            st = i
            while st > 0 and self.slice[st - 1] != 0:
                st -= 1
            # 要求确实落在某个映射节里(排除 __LINKEDIT 里的符号名表等)
            vaddr = self.file_to_vaddr(st)
            if vaddr is not None and self.slice.find(b"\0", st) > 0:
                starts.append((st, vaddr))
        return starts

    def file_to_vaddr(self, foff):
        for _seg, _name, addr, size, soff in self.sections:
            if soff <= foff < soff + size and addr >= self.text_vm_file_delta:
                return addr + (foff - soff)
        return None

    # -- xref 引擎 --------------------------------------------------------
    def adrp_add_xrefs(self):
        """单遍扫描 __text,返回 {目标vaddr: [add 指令 vaddr, ...]}。"""
        if self._xref_cache is not None:
            return self._xref_cache
        target_map = {}
        pending = {}  # reg -> (adrp_pc, page)
        code = self.code
        tbase = self.text_addr
        n = self.text_size // 4
        for idx in range(n):
            inst = struct.unpack_from("<I", code, idx * 4)[0]
            if (inst & 0x9F000000) == 0x90000000:
                dec = decode_adrp(inst, tbase + idx * 4)
                pending[dec[0]] = (tbase + idx * 4, dec[1])
            elif is_add_imm_unshifted(inst):
                imm12 = (inst >> 10) & 0xFFF
                rn = (inst >> 5) & 0x1F
                rd = inst & 0x1F
                hit = pending.get(rn)
                pc = tbase + idx * 4
                if hit is not None and pc - hit[0] <= MAX_ADRP_ADD_DISTANCE:
                    target_map.setdefault(hit[1] + imm12, []).append(pc)
                if rd != rn:
                    pending.pop(rd, None)
            else:
                # 其它指令也可能改写寄存器;粗粒度失效处理——只对明确形式失效,
                # 宁可保留少量假阳性(距离上限已兜底),保证不漏。
                pass
        self._xref_cache = target_map
        return target_map

    def xrefs_to_string(self, str_start, str_len):
        """引用该字符串任意偏移的代码地址列表 [(pc, off_in_str)]。"""
        target_map = self.adrp_add_xrefs()
        refs = []
        for off in range(0, str_len + 1):
            for pc in target_map.get(str_start + off, []):
                refs.append((pc, off))
        refs.sort()
        return refs

    def bl_callers(self, target):
        """所有 BL target 的调用点。"""
        res = []
        tbase = self.text_addr
        for idx in range(self.text_size // 4):
            inst = struct.unpack_from("<I", self.code, idx * 4)[0]
            pc = tbase + idx * 4
            t = decode_bl_target(inst, pc)
            if t == target:
                res.append(pc)
        return res

    # -- 函数边界 ---------------------------------------------------------
    def find_function_start(self, site):
        """从 site 向上回溯函数序言,返回 (entry, stack_imm, confidence) 或 None。"""
        va = site - 4
        floor = max(self.text_addr, site - MAX_PROLOGUE_BACKSCAN)
        while va >= floor:
            inst = self.inst_at(va)
            if inst is not None:
                imm = decode_sub_sp_imm(inst)
                if imm is not None and imm <= 0x800:
                    stps = 0
                    for k in range(1, 13):
                        nxt = self.inst_at(va + 4 * k)
                        if nxt is not None and is_stp_sp_based(nxt):
                            stps += 1
                    prev = self.inst_at(va - 4)
                    prev_boundary = prev is not None and is_function_boundary_prev(prev)
                    if stps >= 2 and prev_boundary:
                        conf = "high" if self._epilogue_matches(va, imm) else "medium"
                        return va, imm, conf
            va -= 4
        return None

    def _epilogue_matches(self, entry, imm):
        """在函数前 0x3000 内找 add sp, sp, #imm 且附近有 ret 的收尾。"""
        add_sp = 0x910003FF | (imm << 10)
        for va in range(entry + 4, entry + 0x3000, 4):
            if self.inst_at(va) == add_sp:
                for k in range(0, 6):
                    nxt = self.inst_at(va + 4 * k)
                    if nxt is None:
                        break
                    if (nxt & 0xFFFFFC1F) == 0xD65F0000:
                        return True
        return False


# ---------------------------------------------------------------- 定位逻辑

def pick_anchor_string(binary, patterns, what):
    """依次尝试多个 pattern,返回 (file_off, vaddr, len)。"""
    for pat in patterns:
        hits = binary.find_cstring(pat)
        if hits:
            foff, vaddr = hits[0]
            end = binary.slice.find(b"\0", foff)
            log(f"锚点[{what}]: {pat.decode(errors='replace')!r} @ {vaddr:#x} "
                f"(共 {len(hits)} 处)")
            return vaddr, end - foff
    raise RuntimeError(f"找不到锚点字符串 {what}: {[p.decode() for p in patterns]}")


def scan(framework_path, runtime_version, enable_cdpfilter=False):
    binary = Binary(framework_path)
    md5 = hashlib.md5(binary.slice).hexdigest()
    log(f"二进制: {framework_path}")
    log(f"arm64 切片 {len(binary.slice)} 字节, md5={md5}")
    log(f"__text: {binary.text_addr:#x} +{binary.text_size:#x}")

    notes = []
    confidence = []

    # --- 1) OnLoadStart ---------------------------------------------------
    sig_va, sig_len = pick_anchor_string(
        binary, [ANCHOR_ONLOADSTART], "OnLoadStart 签名串")
    sig_refs = binary.xrefs_to_string(sig_va, sig_len)
    if not sig_refs:
        raise RuntimeError("OnLoadStart 签名串没有任何 adrp+add 代码引用")
    load_start = None
    for pc, _off in sig_refs:
        fs = binary.find_function_start(pc)
        if fs:
            load_start = fs
            notes.append(f"OnLoadStart: 签名串引用 {pc:#x} 回溯到序言 "
                         f"{fs[0]:#x} (sub sp,#0x{fs[1]:x}, 置信度 {fs[2]})")
            break
    if not load_start:
        raise RuntimeError("无法从签名串引用回溯到 OnLoadStart 函数序言")

    # --- 2) SceneCheck(连接函数内 cmp wN,#0x44d)--------------------------
    ws_va, ws_len = pick_anchor_string(
        binary, [b"ws://localhost:9421", ANCHOR_WS_FALLBACK], "ws://localhost")
    ws_refs = binary.xrefs_to_string(ws_va, ws_len)
    scene_check = None
    connect_entry = None
    for pc, _off in ws_refs:
        fs = binary.find_function_start(pc)
        if not fs:
            continue
        entry = fs[0]
        # 在 [entry, ws 引用点+0x400] 窗口里找 cmp wN,#0x44d
        window_end = max(pc, entry + 0x100) + 0x400
        va = entry
        while va < window_end:
            inst = binary.inst_at(va)
            reg = is_cmp_w_imm(inst, SCENE_VALUE) if inst is not None else None
            if reg is not None:
                scene_check = (va, reg)
                connect_entry = entry
                break
            va += 4
        if scene_check:
            break
    if not scene_check:
        raise RuntimeError("ws://localhost 引用函数内找不到 cmp wN,#0x44d 判定点")
    scene_off, scene_reg = scene_check
    notes.append(f"SceneCheck: 连接函数 {connect_entry:#x} 内 cmp w{scene_reg},#0x44d"
                 f" @ {scene_off:#x}")

    # --- 3) 链路闭合校验 --------------------------------------------------
    callers = binary.bl_callers(connect_entry)
    in_onload = [c for c in callers if load_start[0] <= c <= load_start[0] + 0x4000]
    if in_onload:
        confidence.append("chain-closed: OnLoadStart 体内 BL 调用连接函数 "
                          f"@ {in_onload[0]:#x}")
    else:
        log("[!] 警告: 连接函数的 BL 调用者不在 OnLoadStart 体内,偏移可能有误")

    # --- 4) CDPFilter -----------------------------------------------------
    cdp_off = None
    try:
        file_va, file_len = pick_anchor_string(
            binary, [ANCHOR_CDPFILTER_FILE], "CDPFilter __FILE__ 串")
        stcf_va, stcf_len = pick_anchor_string(
            binary, [ANCHOR_SENDTOCLIENTFILTER], "SendToClientFilter 串")
        file_refs = {pc for pc, _ in binary.xrefs_to_string(file_va, file_len)}
        stcf_refs = {pc for pc, _ in binary.xrefs_to_string(stcf_va, stcf_len)}
        # 取 __FILE__ 簇中最早引用,向上找序言;确认 SendToClientFilter 引用同函数
        for pc in sorted(file_refs):
            fs = binary.find_function_start(pc)
            if not fs:
                continue
            entry = fs[0]
            span_end = entry + 0x6000
            if any(entry <= r < span_end for r in stcf_refs):
                cdp_off = entry
                notes.append(f"CDPFilter: 双锚点同函数 {entry:#x} "
                             f"(sub sp,#0x{fs[1]:x})")
                break
        if cdp_off is None and file_refs:
            fs = binary.find_function_start(min(file_refs))
            if fs:
                cdp_off = fs[0]
                notes.append(f"CDPFilter: 仅 __FILE__ 锚点定位 {cdp_off:#x}(单锚点,置信度较低)")
    except RuntimeError as exc:
        notes.append(f"CDPFilter: 定位失败({exc}),置 null")

    for line in notes + confidence:
        log(line)

    config = {
        "Version": runtime_version,
        "Arch": "arm64",
        "Platform": "darwin",
        "ModuleName": "WeChatAppEx Framework",
        "LoadStartHookOffset": hex(load_start[0]),
        "SceneCheckHookOffset": hex(scene_off),
        "SceneCheckRegister": scene_reg,
        "ConnectFuncOffset": hex(connect_entry),
        "CDPFilterHookOffset": hex(cdp_off) if (cdp_off and enable_cdpfilter) else None,
        "SceneBaseOffset": 64,
        "SceneOffsets": [1480, 1416, 456],
        "BinaryMd5": md5,
        "_note": "由 scripts/scan_wmpf_offsets_mac.py 自动生成。"
                 "LoadStart 由签名串 xref 回溯序言;SceneCheck 为连接函数内 "
                 f"cmp w{scene_reg},#0x44d;CDPFilter 找到 {hex(cdp_off) if cdp_off else 'N/A'} "
                 "但默认不启用(历史上 arm64 上不需要,启用需 --enable-cdpfilter)。"
                 "若 hook 无效请先跑 scripts/check_scene.js 复核。",
    }
    return config


# ---------------------------------------------------------------- 入口

def find_framework_from_running_process():
    """从运行中的 WeChatAppEx 主进程命令行推断 Framework 路径。"""
    try:
        out = subprocess.run(
            ["ps", "-axo", "args="], capture_output=True, text=True, check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    for line in out.splitlines():
        line = line.strip()
        if "WeChatAppEx" not in line or "--type=" in line or "--client_version" not in line:
            continue
        m = re.search(r"^(.*?WeChatAppEx\.app)/Contents/MacOS/", line)
        if m:
            app = m.group(1)
            fw = (f"{app}/Contents/Frameworks/WeChatAppEx Framework.framework/"
                  f"Versions/C/WeChatAppEx Framework")
            if os.path.isfile(fw):
                return fw
    return None


def default_config_path(runtime_version):
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(root, "vendor", "wmpfdebugger", "frida", "config",
                        f"addresses.{runtime_version}.json")


def main(argv=None):
    ap = argparse.ArgumentParser(description="WMPF arm64 hook 偏移自动扫描器")
    ap.add_argument("--framework", help="WeChatAppEx Framework 二进制路径(默认自动探测)")
    ap.add_argument("--version", type=int, default=0, help="运行时版本号(默认从进程解析)")
    ap.add_argument("--out", help="输出配置路径(默认 vendor config 目录)")
    ap.add_argument("--stdout", action="store_true", help="只打印配置,不写文件")
    ap.add_argument("--enable-cdpfilter", action="store_true",
                    help="在生成的配置里启用 CDPFilterHookOffset(默认 null)")
    args = ap.parse_args(argv)

    framework = args.framework
    if not framework:
        framework = find_framework_from_running_process()
    if not framework:
        for cand in DEFAULT_FRAMEWORKS:
            if os.path.isfile(cand):
                framework = cand
                break
    if not framework:
        print("[scan] 找不到 WeChatAppEx Framework;请用 --framework 指定,"
              "或先启动微信并打开一次小程序。", file=sys.stderr)
        return 1

    version = args.version
    if not version:
        version = 13080712
        log(f"未指定 --version,使用默认 {version}(仅影响输出文件名)")

    config = scan(framework, version, enable_cdpfilter=args.enable_cdpfilter)
    text = json.dumps(config, indent=2, ensure_ascii=False)
    if args.stdout:
        print(text)
    else:
        out = args.out or default_config_path(version)
        with open(out, "w") as fh:
            fh.write(text + "\n")
        log(f"已写入 {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
