"""scan_wmpf_offsets_mac 单元测试。

解码器的断言值全部来自对真实微信 WeChatAppEx Framework arm64 切片的
反汇编复核(r2),不是凭空构造;端到端用例用合成 Mach-O 覆盖 scan() 的
完整管线(锚点定位 → xref → 序言回溯 → 场景判定 → 链路闭合)。
"""
import os
import struct
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
sys.path.insert(0, ROOT)

import scan_wmpf_offsets_mac as scanner  # noqa: E402


def sub_sp_encode(imm12):
    return 0xD10003FF | (imm12 << 10)


def add_sp_encode(imm12):
    return 0x910003FF | (imm12 << 10)


def stp_x20_x19():
    return 0xA9014FF4  # stp x20, x19, [sp, #0x10]


def stp_x29_x30():
    return 0xA9027BFD  # stp x29, x30, [sp, #0x20]


class InstructionDecodeTests(unittest.TestCase):
    """指令字均为真实二进制反汇编复核过的编码。"""

    def test_adrp_decode_real_instruction(self):
        # 0x57149d4: adrp x1, 0xa248000(随后 add x1,x1,#0x248 → 0xa248248)
        self.assertEqual(scanner.decode_adrp(0x900259A1, 0x57149D4), (1, 0xA248000))

    def test_adrp_rejects_non_adrp(self):
        self.assertIsNone(scanner.decode_adrp(0x91092021, 0x1000))  # add
        self.assertIsNone(scanner.decode_adrp(0xD65F03C0, 0x1000))  # ret

    def test_add_imm_unshifted(self):
        self.assertTrue(scanner.is_add_imm_unshifted(0x91092021))  # add x1,x1,#0x248
        self.assertFalse(scanner.is_add_imm_unshifted(0x91492021))  # 移位变体

    def test_cmp_w_imm_detects_w9_0x44d(self):
        self.assertEqual(scanner.is_cmp_w_imm(0x7111353F, 0x44D), 9)  # 0x92f4d94
        self.assertEqual(scanner.is_cmp_w_imm(0x7111351F, 0x44D), 8)  # cmp w8 变体
        self.assertIsNone(scanner.is_cmp_w_imm(0x7111353F, 0x44E))   # imm 不同
        self.assertIsNone(scanner.is_cmp_w_imm(0x7111353F, 0x44D + 0x1000))  # 超出 imm12

    def test_sub_sp_imm(self):
        self.assertEqual(scanner.decode_sub_sp_imm(0xD100C3FF), 0x30)   # 0x92f14dc
        self.assertEqual(scanner.decode_sub_sp_imm(sub_sp_encode(0x180)), 0x180)
        self.assertIsNone(scanner.decode_sub_sp_imm(0xD100C3FD))        # rd 是 x29
        self.assertIsNone(scanner.decode_sub_sp_imm(add_sp_encode(0x30)))  # add 不是 sub

    def test_function_boundary_prev(self):
        self.assertTrue(scanner.is_function_boundary_prev(0xD65F03C0))   # ret
        self.assertTrue(scanner.is_function_boundary_prev(0xD503201F))   # nop
        self.assertTrue(scanner.is_function_boundary_prev(0xD4200000))   # brk #0
        self.assertTrue(scanner.is_function_boundary_prev(0x17FFFFB6))   # b .-xx
        self.assertFalse(scanner.is_function_boundary_prev(0x91092021))  # add

    def test_bl_target_real_instruction(self):
        self.assertEqual(scanner.decode_bl_target(0x94EF52CD, 0x572022C), 0x92F4D60)
        self.assertIsNone(scanner.decode_bl_target(0xD65F03C0, 0x1000))


# ------------------------------------------------------------ 合成 Mach-O

NOP = 0xD503201F
RET = 0xD65F03C0
TEXT_BASE = 0x4000
CSTR_BASE = 0x8000


def adrp_encode(pc, target, rd):
    imm = ((target & ~0xFFF) - (pc & ~0xFFF)) >> 12
    return 0x90000000 | ((imm & 0x3) << 29) | (((imm >> 2) & 0x7FFFF) << 5) | rd


def add_imm_encode(imm12, rn, rd):
    return 0x91000000 | (imm12 << 10) | (rn << 5) | rd


class CodeBuilder:
    def __init__(self):
        self.words = []

    def emit(self, *words):
        start = TEXT_BASE + len(self.words) * 4
        self.words.extend(words)
        return start

    def emit_adrp_ref(self, str_va):
        pc = TEXT_BASE + len(self.words) * 4
        return self.emit(adrp_encode(pc, str_va, 1), add_imm_encode(str_va & 0xFFF, 1, 1))

    def blob(self):
        return b"".join(struct.pack("<I", w) for w in self.words)


def build_synthetic():
    """构造含三个函数与四个锚点串的 arm64 Mach-O(fat 包装)。返回 (bytes, 关键地址)。"""
    cb = CodeBuilder()
    sig_va, ws_va = CSTR_BASE, CSTR_BASE + 0x60
    cc_va, stcf_va = CSTR_BASE + 0x80, CSTR_BASE + 0xD0

    cb.emit(RET, NOP, NOP)
    # FUNC A: OnLoadStart
    a_entry = cb.emit(sub_sp_encode(0x60))
    cb.emit(stp_x20_x19(), stp_x29_x30())
    cb.emit_adrp_ref(sig_va)
    a_bl = cb.emit(NOP)  # 占位,下面回填为 bl 连接函数
    cb.emit(0xA9427BFD, 0xA9414FF4, add_sp_encode(0x60), RET)  # ldp/ldp/add/ret 尾声
    while len(cb.words) % 8:
        cb.emit(NOP)
    # FUNC C: 连接函数(内含 cmp w9,#0x44d 与 ws://localhost 引用)
    c_entry = cb.emit(sub_sp_encode(0x40))
    cb.emit(stp_x20_x19(), stp_x29_x30())
    cmp_pc = cb.emit(0x7111353F, 0x54000040)  # cmp w9,#0x44d; b.eq +8
    cb.emit_adrp_ref(ws_va)
    cb.emit(0xA9427BFD, 0xA9414FF4, add_sp_encode(0x40), RET)
    while len(cb.words) % 8:
        cb.emit(NOP)
    # FUNC D: CDPFilter(双锚点同函数)
    d_entry = cb.emit(sub_sp_encode(0x30))
    cb.emit(stp_x20_x19(), stp_x29_x30())
    cb.emit_adrp_ref(cc_va)
    cb.emit_adrp_ref(stcf_va)
    cb.emit(0xA9427BFD, 0xA9414FF4, add_sp_encode(0x30), RET)

    # BL: target = pc + imm26 * 4
    cb.words[(a_bl - TEXT_BASE) // 4] = 0x94000000 | (((c_entry - a_bl) // 4) & 0x3FFFFFF)

    sig = b"virtual void applet::AppletIndexContainer::OnLoadStart(bool, const std::string &)\x00"
    ws = b"ws://localhost:9421\x00"
    cc = b"../../flue/browser/applet/devtools/devtools_message_filter_applet_webview.cc\x00"
    stcf = b"SendToClientFilter\x00"
    cstr = sig + b"\x00" * (0x60 - len(sig)) + ws + b"\x00" * (0x20 - len(ws)) \
        + cc + b"\x00" * (0xD0 - 0x80 - len(cc)) + stcf

    text_blob, cstr_blob = cb.blob(), cstr
    nsects = 2
    seg_cmd_size = 72 + 80 * nsects

    def sect(name, addr, size, off):
        return name.ljust(16, b"\x00") + b"__TEXT".ljust(16, b"\x00") + \
            struct.pack("<2QII", addr, size, off, 0) + b"\x00" * 24

    seg_cmd = struct.pack("<II", 0x19, seg_cmd_size) + b"__TEXT".ljust(16, b"\x00") + \
        struct.pack("<4Q4I", 0, CSTR_BASE + len(cstr), 0, CSTR_BASE + len(cstr), 7, 5, nsects, 0)
    seg_cmd += sect(b"__text", 0x4000, len(text_blob), 0x4000)
    seg_cmd += sect(b"__cstring", 0x8000, len(cstr_blob), 0x8000)

    header = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 6, 1, seg_cmd_size, 0x00200085, 0)
    file_size = CSTR_BASE + len(cstr_blob)
    thin = bytearray(b"\x00" * file_size)
    thin[0:len(header)] = header
    thin[len(header):len(header) + len(seg_cmd)] = seg_cmd
    thin[0x4000:0x4000 + len(text_blob)] = text_blob
    thin[CSTR_BASE:CSTR_BASE + len(cstr_blob)] = cstr_blob

    fat = struct.pack(">II", 0xCAFEBABE, 1) + \
        struct.pack(">5I", 0x0100000C, 0, 0x1000, len(thin), 0xE)
    fat += b"\x00" * (0x1000 - len(fat)) + bytes(thin)

    addrs = {"a_entry": a_entry, "c_entry": c_entry, "d_entry": d_entry,
             "cmp_pc": cmp_pc, "a_bl": a_bl}
    return fat, addrs


class SyntheticScanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fat, cls.addrs = build_synthetic()
        cls.fd, cls.path = tempfile.mkstemp(suffix=".macho")
        with os.fdopen(cls.fd, "wb") as fh:
            fh.write(cls.fat)
        cls.binary = scanner.Binary(cls.path)

    @classmethod
    def tearDownClass(cls):
        os.unlink(cls.path)

    def test_fat_parse_arm64_slice(self):
        self.assertEqual(self.binary.slice[:4], b"\xcf\xfa\xed\xfe")

    def test_find_cstring_locates_anchor_and_string_start(self):
        hits = self.binary.find_cstring(b"applet::AppletIndexContainer::OnLoadStart(")
        self.assertEqual(hits[0][1], CSTR_BASE)  # 回退到字符串起始(去掉 virtual void 前缀)

    def test_xref_to_string(self):
        refs = self.binary.xrefs_to_string(CSTR_BASE, 70)
        self.assertTrue(refs)
        self.assertTrue(all(TEXT_BASE <= pc < TEXT_BASE + 0x200 for pc, _ in refs))

    def test_function_start_backwalk_with_epilogue_confidence(self):
        refs = self.binary.xrefs_to_string(CSTR_BASE, 70)
        fs = self.binary.find_function_start(refs[0][0])
        self.assertIsNotNone(fs)
        self.assertEqual(fs[0], self.addrs["a_entry"])
        self.assertEqual(fs[2], "high")  # 序言/尾声 imm 配对成功

    def test_bl_callers_of_connect_func(self):
        self.assertEqual(self.binary.bl_callers(self.addrs["c_entry"]), [self.addrs["a_bl"]])

    def test_scan_end_to_end(self):
        cfg = scanner.scan(self.path, 9999999)
        self.assertEqual(int(cfg["LoadStartHookOffset"], 16), self.addrs["a_entry"])
        self.assertEqual(int(cfg["SceneCheckHookOffset"], 16), self.addrs["cmp_pc"])
        self.assertEqual(cfg["SceneCheckRegister"], 9)
        self.assertEqual(int(cfg["ConnectFuncOffset"], 16), self.addrs["c_entry"])
        self.assertIsNone(cfg["CDPFilterHookOffset"])  # 默认不启用
        self.assertEqual(cfg["Version"], 9999999)
        self.assertTrue(cfg["BinaryMd5"])

    def test_scan_enable_cdpfilter(self):
        cfg = scanner.scan(self.path, 9999999, enable_cdpfilter=True)
        self.assertEqual(int(cfg["CDPFilterHookOffset"], 16), self.addrs["d_entry"])


class ProbeConfigTests(unittest.TestCase):
    """run_wmpf_bridge_mac.probe_config_offsets 对合成二进制的校验。"""

    @classmethod
    def setUpClass(cls):
        import run_wmpf_bridge_mac as launcher
        cls.launcher = launcher

    def test_probe_passes_on_valid_offsets(self):
        fat, addrs = build_synthetic()
        fd, path = tempfile.mkstemp(suffix=".macho")
        with os.fdopen(fd, "wb") as fh:
            fh.write(fat)
        try:
            cfg = {"LoadStartHookOffset": hex(addrs["a_entry"]),
                   "SceneCheckHookOffset": hex(addrs["cmp_pc"])}
            ok, reason = self.launcher.probe_config_offsets(path, cfg)
            self.assertTrue(ok, reason)
        finally:
            os.unlink(path)

    def test_probe_fails_on_stale_offsets(self):
        fat, _ = build_synthetic()
        fd, path = tempfile.mkstemp(suffix=".macho")
        with os.fdopen(fd, "wb") as fh:
            fh.write(fat)
        try:
            cfg = {"LoadStartHookOffset": hex(0x1234), "SceneCheckHookOffset": hex(0x2345)}
            ok, reason = self.launcher.probe_config_offsets(path, cfg)
            self.assertFalse(ok)
            self.assertIn("cmp", reason)
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
