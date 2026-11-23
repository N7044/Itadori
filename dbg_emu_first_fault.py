"""Throwaway diagnostic: catch the FIRST invalid memory access in an
emulated Win11 binary (before the exception-dispatch ping-pong swallows it).
Usage: uv run --all-extras python dbg_emu_first_fault.py [target.exe]
Env: DBG_STACK=0x400000 (default), DBG_TIMEOUT=15
"""
import logging
import os
import shutil
import struct
import sys
import time
from collections import deque
from pathlib import Path

REPO = Path(r"D:\Downloads\security_challenger_mvp_starter\security_challenger_mvp")
sys.path.insert(0, str(REPO / "src"))

logging.disable(logging.CRITICAL)

from challenger.emuscan import (  # noqa: E402
    detect_format, ensure_windows_rootfs, _fixup_unresolved_imports)

from qiling import Qiling  # noqa: E402
from qiling.const import QL_ARCH, QL_OS  # noqa: E402
from qiling.os.path import QlOsPath  # noqa: E402
from unicorn import UC_HOOK_MEM_INVALID, UcError  # noqa: E402


def _safe_host_casefold(self, hostpath):
    if os.path.exists(hostpath):
        return hostpath
    dirname, basename = os.path.split(hostpath)
    try:
        folded = basename.casefold()
        for entry in os.listdir(dirname):
            if entry.casefold() == folded:
                return os.path.join(dirname, entry)
    except OSError:
        pass
    return None


QlOsPath.host_casefold_path = _safe_host_casefold

target = Path(sys.argv[1] if len(sys.argv) > 1 else r"C:\Windows\System32\hostname.exe")
info = detect_format(target)
bits = info["bits"]
stack = os.environ.get("DBG_STACK", "0x400000")
timeout_us = int(float(os.environ.get("DBG_TIMEOUT", "15")) * 1_000_000)
print(f"target: {target} ({bits}-bit), stack={stack}")

rootfs = ensure_windows_rootfs(REPO / "data" / "emu-rootfs", arch32=(bits == 32)).resolve()
staged = rootfs / ("__dbg_" + target.name)
shutil.copy2(target, staged)
os.chdir(str(rootfs.parent))
ql = Qiling([str(staged)], rootfs.name, verbose=0,
            ostype=QL_OS.WINDOWS,
            archtype=QL_ARCH.X86 if bits == 32 else QL_ARCH.X8664,
            libcache=True,
            profile={"OS64": {"stack_size": stack},
                     "OS32": {"stack_address": "0xf000000", "stack_size": stack}})
fix = _fixup_unresolved_imports(ql, rootfs / "Windows" / "System32")
print(f"fixup: fixed={fix['fixed']} unresolved={fix['unresolved'][:12]}")

ring = deque(maxlen=48)


def on_code(_ql, address, size):
    ring.append(address)


ql.hook_code(on_code)

ACCESS = {17: "READ_UNMAPPED", 18: "WRITE_UNMAPPED", 19: "FETCH_UNMAPPED",
          20: "READ_PROT", 21: "WRITE_PROT", 22: "FETCH_PROT"}


def nearest(addr):
    best = None
    for img in ql.loader.images:
        if img.base <= addr and (best is None or img.base > best.base):
            best = img
    if best is not None:
        return f"{os.path.basename(best.path)}+{addr - best.base:#x} (base {best.base:#x})"
    return "outside all images"


def _regs():
    if bits == 64:
        return ql.arch.regs.rip, ql.arch.regs.rsp, "rip", "rsp"
    return ql.arch.regs.eip, ql.arch.regs.esp, "eip", "esp"


def _dump_context(tag):
    pc, sp, pcn, spn = _regs()
    print(f"[{tag}] {pcn}={pc:#x} -> {nearest(pc)}  {spn}={sp:#x}")
    print("last code:", " ".join(f"{a:#x}" for a in list(ring)[-18:]))
    try:
        from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64
        md = Cs(CS_ARCH_X86, CS_MODE_64 if bits == 64 else CS_MODE_32)
        blob = bytes(ql.mem.read(pc - 0x10, 0x30))
        for insn in md.disasm(blob, pc - 0x10):
            mark = ">>" if insn.address == pc else "  "
            print(f"{mark} {insn.address:#x}: {insn.mnemonic} {insn.op_str}")
    except Exception as exc:
        print(f"disasm failed: {exc}")


def on_invalid(uc, access, address, size, value, _user):
    print(f"\n=== FIRST-FAULT: {ACCESS.get(access, access)} "
          f"addr={address:#x} size={size} ===")
    print(f"fault-addr -> {nearest(address)}")
    _dump_context("fault")
    ql.emu_stop()
    return False


ql.uc.hook_add(UC_HOOK_MEM_INVALID, on_invalid)

t0 = time.time()
try:
    ql.run(timeout=timeout_us)
    dur = time.time() - t0
    print(f"\nno fault — ended in {dur:.2f}s")
    _dump_context("end")
except UcError as exc:
    print(f"\nUcError escaped: {exc}")
    _dump_context("uc-error")
