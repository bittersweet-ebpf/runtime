#!/usr/bin/env python3
"""kprobe / kretprobe / tracepoint attach tests for the trace domain."""

import ctypes
import fcntl
import mmap
import os
import struct
import subprocess

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUNTIME = os.path.dirname(os.path.dirname(ROOT))
BUILD = os.path.join(RUNTIME, "build", "hook", "trace")
RT_KO = os.path.join(RUNTIME, "build", "core", "aegean_rt.ko")
HOOK_KO = os.path.join(BUILD, "aegean_hook_trace.ko")
KPOL_KO = os.path.join(BUILD, "trace_kpolicy.ko")
TARGET = os.path.join(BUILD, "trace_hook_target")
DEV_PATH = "/dev/aegean_rt"

_IOC_NRBITS, _IOC_TYPEBITS, _IOC_SIZEBITS, _IOC_DIRBITS = 8, 8, 14, 2
_IOC_NRSHIFT = 0
_IOC_TYPESHIFT = _IOC_NRSHIFT + _IOC_NRBITS
_IOC_SIZESHIFT = _IOC_TYPESHIFT + _IOC_TYPEBITS
_IOC_DIRSHIFT = _IOC_SIZESHIFT + _IOC_SIZEBITS


def _IOC(d, t, nr, size):
    return (
        (d << _IOC_DIRSHIFT)
        | (ord(t) << _IOC_TYPESHIFT)
        | (nr << _IOC_NRSHIFT)
        | (size << _IOC_SIZESHIFT)
    )


class OpenMemReq(ctypes.Structure):
    _fields_ = [
        ("name", ctypes.c_char * 64),
        ("size", ctypes.c_uint64),
        ("layout_ver", ctypes.c_uint32),
        ("fd", ctypes.c_int32),
    ]


IOCTL_OPEN_MEM = _IOC(3, "A", 3, ctypes.sizeof(OpenMemReq))


def run(cmd, check=True):
    return subprocess.run(cmd, capture_output=True, text=True, check=check)


def loaded():
    out = run(["lsmod"]).stdout
    return {line.split()[0] for line in out.splitlines()[1:] if line.strip()}


def main():
    if os.geteuid() != 0:
        raise SystemExit("trace tests need root")

    for m in ("trace_kpolicy", "aegean_hook_trace", "aegean_rt"):
        if m in loaded():
            run(["rmmod", m], check=False)

    run(["insmod", RT_KO])
    run(["insmod", HOOK_KO])
    run(["insmod", KPOL_KO])
    try:
        r = run([TARGET])
        assert r.returncode == 0, r.stderr

        ctl = os.open(DEV_PATH, os.O_RDWR)
        try:
            req = OpenMemReq(name=b"trace_hook_hits")
            fcntl.ioctl(ctl, IOCTL_OPEN_MEM, req)
            mm = mmap.mmap(
                req.fd, req.size, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE
            )
            try:
                kp, krp, tp = struct.unpack("<qqq", mm[:24])
                assert kp >= 1, f"kp_hits={kp}"
                assert krp >= 1, f"krp_hits={krp}"
                assert tp >= 1, f"tp_hits={tp}"
                print(f"  PASS: kp={kp} krp={krp} tp={tp}")
            finally:
                mm.close()
                os.close(req.fd)
        finally:
            os.close(ctl)
    finally:
        run(["rmmod", "trace_kpolicy"], check=False)
        run(["rmmod", "aegean_hook_trace"], check=False)
        run(["rmmod", "aegean_rt"], check=False)

    leftover = {"trace_kpolicy", "aegean_hook_trace", "aegean_rt"} & loaded()
    assert not leftover, leftover
    print("TRACE HOOK TESTS PASSED")


if __name__ == "__main__":
    main()
