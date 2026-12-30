#!/usr/bin/env python3
"""Userspace trampoline + optional kernel uprobe fallback tests."""

import ctypes
import fcntl
import mmap
import os
import struct
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUNTIME = os.path.dirname(os.path.dirname(ROOT))
BUILD = os.path.join(RUNTIME, "build", "hook", "user")
RT_KO = os.path.join(RUNTIME, "build", "core", "aegean_rt.ko")
HOOK_KO = os.path.join(BUILD, "aegean_hook_user.ko")
KPOL_KO = os.path.join(BUILD, "user_kpolicy.ko")
TARGET = os.path.join(BUILD, "user_hook_target")
LIB = os.path.join(BUILD, "libaegean_hook_user.so")
POLICY = os.path.join(BUILD, "libuser_hook_policy.so")
DEV_PATH = "/dev/aegean_rt"
N = 1000

_IOC_NRBITS, _IOC_TYPEBITS, _IOC_SIZEBITS, _IOC_DIRBITS = 8, 8, 14, 2
_IOC_NRSHIFT = 0
_IOC_TYPESHIFT = _IOC_NRSHIFT + _IOC_NRBITS
_IOC_SIZESHIFT = _IOC_TYPESHIFT + _IOC_TYPEBITS
_IOC_DIRSHIFT = _IOC_SIZESHIFT + _IOC_SIZEBITS


def _IOC(d, t, nr, size):
    return (d << _IOC_DIRSHIFT) | (ord(t) << _IOC_TYPESHIFT) | (nr << _IOC_NRSHIFT) | (size << _IOC_SIZESHIFT)


class OpenMemReq(ctypes.Structure):
    _fields_ = [
        ("name", ctypes.c_char * 64),
        ("size", ctypes.c_uint64),
        ("layout_ver", ctypes.c_uint32),
        ("fd", ctypes.c_int32),
    ]


IOCTL_OPEN_MEM = _IOC(3, "A", 3, ctypes.sizeof(OpenMemReq))


def run(cmd, env=None, check=True):
    return subprocess.run(cmd, capture_output=True, text=True, env=env, check=check)


def loaded():
    out = run(["lsmod"]).stdout
    return {line.split()[0] for line in out.splitlines()[1:] if line.strip()}


def test_userspace_trampoline():
    print("[USER] in-process trampoline uprobe/uretprobe...")
    env = os.environ.copy()
    env["LD_PRELOAD"] = LIB
    env["AEGEAN_USER_POLICY"] = POLICY
    r = run([TARGET, str(N)], env=env)
    assert r.returncode == 0, r.stderr
    assert f"entry_hits={N} exit_hits={N}" in r.stdout, r.stdout
    # original function still returns a+b+1
    assert "acc=" in r.stdout
    print("  PASS:", r.stdout.strip().replace("\n", " | "))


def test_kernel_uprobe_fallback():
    if os.geteuid() != 0:
        print("[USER] skip kernel uprobe fallback (need root)")
        return
    print("[USER] kernel uprobe_register fallback...")
    for m in ("user_kpolicy", "aegean_hook_user", "aegean_rt"):
        if m in loaded():
            run(["rmmod", m], check=False)

    run(["insmod", RT_KO])
    run(["insmod", HOOK_KO])
    run(["insmod", KPOL_KO, f"target_path={TARGET}"])
    try:
        r = run([TARGET, str(N)])
        assert r.returncode == 0, r.stderr

        ctl = os.open(DEV_PATH, os.O_RDWR)
        try:
            req = OpenMemReq(name=b"user_hook_hits")
            fcntl.ioctl(ctl, IOCTL_OPEN_MEM, req)
            mm = mmap.mmap(req.fd, req.size, mmap.MAP_SHARED,
                           mmap.PROT_READ | mmap.PROT_WRITE)
            try:
                entry, ret = struct.unpack("<qq", mm[:16])
                assert entry >= N, f"entry_hits={entry}"
                assert ret >= N, f"ret_hits={ret}"
                print(f"  PASS: kernel uprobe entry_hits={entry} ret_hits={ret}")
            finally:
                mm.close()
                os.close(req.fd)
        finally:
            os.close(ctl)
    finally:
        run(["rmmod", "user_kpolicy"], check=False)
        run(["rmmod", "aegean_hook_user"], check=False)
        run(["rmmod", "aegean_rt"], check=False)

    leftover = {"user_kpolicy", "aegean_hook_user", "aegean_rt"} & loaded()
    assert not leftover, leftover
    print("  PASS: kernel modules unloaded cleanly")


def main():
    test_userspace_trampoline()
    test_kernel_uprobe_fallback()
    print("USER HOOK TESTS PASSED")


if __name__ == "__main__":
    main()
