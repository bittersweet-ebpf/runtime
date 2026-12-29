#!/usr/bin/env python3
"""End-to-end tests for Minimal Aegean Runtime (core + user + hook + policies)."""

import ctypes
import fcntl
import mmap
import os
import signal
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILD = os.path.join(ROOT, "build")
RT_KO = os.path.join(BUILD, "core", "aegean_rt.ko")
HOOK_KO = os.path.join(BUILD, "tests", "test_hook_demo.ko")
POL_V1_KO = os.path.join(BUILD, "tests", "test_policy_v1.ko")
POL_V2_KO = os.path.join(BUILD, "tests", "test_policy_v2.ko")
USER_BIN = os.path.join(BUILD, "user", "aegean_user")
DEV_PATH = "/dev/aegean_rt"

# Linux ioctl encoding helpers
_IOC_NRBITS = 8
_IOC_TYPEBITS = 8
_IOC_SIZEBITS = 14
_IOC_DIRBITS = 2
_IOC_NRSHIFT = 0
_IOC_TYPESHIFT = _IOC_NRSHIFT + _IOC_NRBITS
_IOC_SIZESHIFT = _IOC_TYPESHIFT + _IOC_TYPEBITS
_IOC_DIRSHIFT = _IOC_SIZESHIFT + _IOC_SIZEBITS
_IOC_NONE = 0
_IOC_WRITE = 1
_IOC_READ = 2


def _IOC(d, t, nr, size):
    return (d << _IOC_DIRSHIFT) | (ord(t) << _IOC_TYPESHIFT) | (nr << _IOC_NRSHIFT) | (size << _IOC_SIZESHIFT)


def _IO(t, nr):
    return _IOC(_IOC_NONE, t, nr, 0)


def _IOR(t, nr, size):
    return _IOC(_IOC_READ, t, nr, size)


def _IOW(t, nr, size):
    return _IOC(_IOC_WRITE, t, nr, size)


def _IOWR(t, nr, size):
    return _IOC(_IOC_READ | _IOC_WRITE, t, nr, size)


class PointInfo(ctypes.Structure):
    _fields_ = [
        ("name", ctypes.c_char * 64),
        ("backend_name", ctypes.c_char * 64),
        ("type", ctypes.c_uint32),
        ("active", ctypes.c_uint32),
        ("invocations", ctypes.c_uint64),
        ("replacements", ctypes.c_uint64),
    ]


class BackendInfo(ctypes.Structure):
    _fields_ = [
        ("name", ctypes.c_char * 64),
        ("type", ctypes.c_uint32),
        ("active_points", ctypes.c_uint32),
    ]


class RtStats(ctypes.Structure):
    _fields_ = [
        ("backend_count", ctypes.c_uint32),
        ("point_count", ctypes.c_uint32),
        ("mem_count", ctypes.c_uint32),
        ("obj_storage_count", ctypes.c_uint32),
        ("slab_count", ctypes.c_uint32),
        ("ringbuf_count", ctypes.c_uint32),
        ("active_timers", ctypes.c_uint32),
        ("active_works", ctypes.c_uint32),
        ("active_fd_links", ctypes.c_uint32),
        ("reserved", ctypes.c_uint32),
        ("total_invocations", ctypes.c_uint64),
        ("total_replacements", ctypes.c_uint64),
        ("total_auto_detaches", ctypes.c_uint64),
        ("backends", BackendInfo * 32),
        ("points", PointInfo * 64),
    ]


class BindLinkReq(ctypes.Structure):
    _fields_ = [
        ("name", ctypes.c_char * 64),
        ("fd", ctypes.c_int32),
    ]


class OpenMemReq(ctypes.Structure):
    _fields_ = [
        ("name", ctypes.c_char * 64),
        ("size", ctypes.c_uint64),
        ("layout_ver", ctypes.c_uint32),
        ("fd", ctypes.c_int32),
    ]


class OpenRbReq(ctypes.Structure):
    _fields_ = [
        ("name", ctypes.c_char * 64),
        ("map_size", ctypes.c_uint64),
        ("data_size", ctypes.c_uint32),
        ("direction", ctypes.c_uint32),
        ("fd", ctypes.c_int32),
    ]


class SharedState(ctypes.Structure):
    _fields_ = [
        ("active_version", ctypes.c_uint32),
        ("reused_on_v2", ctypes.c_uint32),
        ("v1_calls", ctypes.c_int64),
        ("v2_calls", ctypes.c_int64),
        ("softirq_timer_fires", ctypes.c_int64),
        ("sleep_timer_fires", ctypes.c_int64),
        ("work_runs", ctypes.c_int64),
        ("slab_ops", ctypes.c_int64),
        ("obj_dtor_calls", ctypes.c_int64),
        ("u2k_cmds_received", ctypes.c_int64),
        ("last_u2k_magic", ctypes.c_uint64),
    ]


IOCTL_GET_STATS = _IOR("A", 1, ctypes.sizeof(RtStats))
IOCTL_BIND_LINK = _IOWR("A", 2, ctypes.sizeof(BindLinkReq))
IOCTL_OPEN_MEM = _IOWR("A", 3, ctypes.sizeof(OpenMemReq))
IOCTL_OPEN_RB = _IOWR("A", 4, ctypes.sizeof(OpenRbReq))
IOCTL_DETACH_ALL = _IO("A", 6)


def run_cmd(cmd, check=True):
    return subprocess.run(cmd, capture_output=True, text=True, check=check)


def loaded_mods():
    out = run_cmd(["lsmod"]).stdout
    return {line.split()[0] for line in out.splitlines()[1:] if line.strip()}


def cleanup_all():
    for m in ("test_policy_v2", "test_policy_v1", "test_hook_demo", "aegean_rt"):
        if m in loaded_mods():
            run_cmd(["rmmod", m], check=False)


def get_stats(ctl_fd):
    st = RtStats()
    fcntl.ioctl(ctl_fd, IOCTL_GET_STATS, st)
    return st


def trigger_opens(n=100):
    for _ in range(n):
        fd = os.open("/dev/null", os.O_RDONLY)
        os.close(fd)


def dmesg_lines():
    return run_cmd(["dmesg"]).stdout.splitlines()


def test_core_pillars_and_live_swap():
    print("[TEST 1-4] Backend pinning, State/IPC, Bound Async, and Zero-Stall Live Swap...")
    run_cmd(["insmod", RT_KO])
    run_cmd(["insmod", HOOK_KO])
    run_cmd(["insmod", POL_V1_KO])

    # Test 1: Backend cannot be unloaded while policy is active
    r = run_cmd(["rmmod", "test_hook_demo"], check=False)
    assert r.returncode != 0, "Expected rmmod test_hook_demo to fail with -EBUSY while active!"
    print("  PASS: active backend module pinned against premature rmmod")

    ctl_fd = os.open(DEV_PATH, os.O_RDWR)
    try:
        # Open persistent memory via mmap
        mreq = OpenMemReq(name=b"demo_shared_mem")
        fcntl.ioctl(ctl_fd, IOCTL_OPEN_MEM, mreq)
        assert mreq.fd >= 0 and mreq.layout_ver == 1
        mm_mem = mmap.mmap(mreq.fd, mreq.size, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)

        # Open K2U and U2K ringbufs
        k2u_req = OpenRbReq(name=b"demo_events_k2u")
        fcntl.ioctl(ctl_fd, IOCTL_OPEN_RB, k2u_req)
        mm_k2u = mmap.mmap(k2u_req.fd, k2u_req.map_size, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)

        u2k_req = OpenRbReq(name=b"demo_cmds_u2k")
        fcntl.ioctl(ctl_fd, IOCTL_OPEN_RB, u2k_req)
        mm_u2k = mmap.mmap(u2k_req.fd, u2k_req.map_size, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)

        try:
            # Spawn short-lived processes so sched_process_free triggers obj_storage dtor
            for _ in range(10):
                subprocess.run(["/bin/true"], check=True)
            trigger_opens(200)
            time.sleep(0.15)

            # Write a U2K command record into demo_cmds_u2k
            page_sz = os.sysconf("SC_PAGE_SIZE")
            magic = 0xDEADBEEFCAFEBABE
            rec = struct.pack("<IIQ", 8, 0, magic)  # len=8, flags=0, payload=magic
            mm_u2k[page_sz : page_sz + len(rec)] = rec
            # Update prod_pos at offset 64
            mm_u2k[64:72] = struct.pack("<Q", len(rec))
            time.sleep(0.12)

            state = SharedState.from_buffer_copy(mm_mem[: ctypes.sizeof(SharedState)])
            assert state.active_version == 1
            assert state.v1_calls >= 200, f"v1_calls too low: {state.v1_calls}"
            assert state.slab_ops >= 200, f"slab_ops too low: {state.slab_ops}"
            assert state.softirq_timer_fires >= 2, f"softirq_timer_fires={state.softirq_timer_fires}"
            assert state.sleep_timer_fires >= 2, f"sleep_timer_fires={state.sleep_timer_fires}"
            assert state.work_runs >= 2, f"work_runs={state.work_runs}"
            assert state.obj_dtor_calls >= 1, f"obj_dtor_calls={state.obj_dtor_calls}"
            assert state.u2k_cmds_received >= 1 and state.last_u2k_magic == magic, (
                f"U2K failed: cnt={state.u2k_cmds_received} magic={hex(state.last_u2k_magic)}"
            )
            print(
                f"  PASS: mem/slab/obj_dtor({state.obj_dtor_calls})/timers({state.softirq_timer_fires},"
                f"{state.sleep_timer_fires})/work({state.work_runs})/U2K verified"
            )

            # Verify K2U events arrived
            k2u_prod = struct.unpack("<Q", mm_k2u[64:72])[0]
            assert k2u_prod > 0, "Expected K2U ringbuf events!"
            ev_len, ev_flags = struct.unpack("<II", mm_k2u[page_sz : page_sz + 8])
            assert ev_flags == 0 and ev_len == 16
            ev_ver, ev_pid, ev_seq = struct.unpack("<IIQ", mm_k2u[page_sz + 8 : page_sz + 24])
            assert ev_ver == 1 and ev_seq >= 1
            print(f"  PASS: K2U zero-copy ringbuf verified (prod={k2u_prod}, first_ver={ev_ver}, seq={ev_seq})")

            # Test 4: Concurrent traffic during live swap v1 -> v2
            stop_flag = threading.Event()

            def worker():
                while not stop_flag.is_set():
                    trigger_opens(20)

            threads = [threading.Thread(target=worker) for _ in range(4)]
            for t in threads:
                t.start()

            time.sleep(0.05)
            run_cmd(["insmod", POL_V2_KO])
            time.sleep(0.08)
            # Safely unload v1 while v2 serves live traffic (verifies async + ref drain)
            run_cmd(["rmmod", "test_policy_v1"])
            time.sleep(0.08)

            stop_flag.set()
            for t in threads:
                t.join()

            state2 = SharedState.from_buffer_copy(mm_mem[: ctypes.sizeof(SharedState)])
            st = get_stats(ctl_fd)
            assert state2.active_version == 2
            assert state2.reused_on_v2 == 1, "Expected v2 to reuse warm persistent memory!"
            assert state2.v2_calls > 0, f"Expected v2_calls > 0, got {state2.v2_calls}"
            assert st.total_replacements >= 1, f"Expected swaps >= 1, got {st.total_replacements}"
            print(
                f"  PASS: zero-stall live swap verified (v1_calls={state2.v1_calls}, "
                f"v2_calls={state2.v2_calls}, mem_reused={state2.reused_on_v2}, swaps={st.total_replacements})"
            )
        finally:
            mm_u2k.close()
            mm_k2u.close()
            mm_mem.close()
            os.close(u2k_req.fd)
            os.close(k2u_req.fd)
            os.close(mreq.fd)
    finally:
        os.close(ctl_fd)

    cleanup_all()
    assert not ({"aegean_rt", "test_hook_demo", "test_policy_v1", "test_policy_v2"} & loaded_mods())
    print("  PASS: all modules unloaded cleanly")


def test_fd_link_sigkill():
    print("[TEST 5] FD-Bound Auto-Detach on SIGKILL...")
    run_cmd(["insmod", RT_KO])
    run_cmd(["insmod", HOOK_KO])
    run_cmd(["insmod", POL_V1_KO])

    helper = f"""
import ctypes, fcntl, os, sys, time
class BindLinkReq(ctypes.Structure):
    _fields_ = [("name", ctypes.c_char * 64), ("fd", ctypes.c_int32)]
ctl = os.open("{DEV_PATH}", os.O_RDWR)
req = BindLinkReq(name=b"demo_open")
fcntl.ioctl(ctl, {IOCTL_BIND_LINK}, req)
assert req.fd >= 0
print("BOUND", flush=True)
time.sleep(60)
"""
    proc = subprocess.Popen(
        [sys.executable, "-c", helper],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    line = proc.stdout.readline().strip()
    assert line == "BOUND", f"Child failed to bind FD link: {line} / {proc.stderr.read()}"

    # Hard kill child with SIGKILL
    os.kill(proc.pid, signal.SIGKILL)
    proc.wait(timeout=5)
    time.sleep(0.1)

    ctl_fd = os.open(DEV_PATH, os.O_RDWR)
    try:
        st = get_stats(ctl_fd)
        assert st.point_count == 0, f"Expected point_count=0 after SIGKILL, got {st.point_count}"
        assert st.total_auto_detaches >= 1, f"Expected auto_detaches>=1, got {st.total_auto_detaches}"
        assert st.active_fd_links == 0
    finally:
        os.close(ctl_fd)

    # Ensure rmmod policy_v1 after auto-detach has no double-free or hang
    run_cmd(["rmmod", "test_policy_v1"])
    run_cmd(["rmmod", "test_hook_demo"])
    run_cmd(["rmmod", "aegean_rt"])
    print("  PASS: SIGKILL triggered auto-detach and clean subsequent rmmod")


def test_user_loader_and_ctrl_c():
    print("[TEST 6] user/aegean_user load, live logs/stats, and Ctrl+C (SIGINT) unload...")
    proc = subprocess.Popen(
        [
            USER_BIN,
            "--runtime", RT_KO,
            "--hook", HOOK_KO,
            "--policy", POL_V1_KO,
            "--interval", "300",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    time.sleep(0.5)
    trigger_opens(100)
    time.sleep(0.6)

    # Send SIGINT (equivalent to Ctrl+C)
    proc.send_signal(signal.SIGINT)
    stdout, stderr = proc.communicate(timeout=15)

    assert proc.returncode == 0, f"aegean_user failed (rc={proc.returncode}):\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
    assert "=== Aegean Runtime Stats ===" in stdout, f"Missing stats output:\n{stdout}"
    assert "[log " in stdout, f"Missing kernel log stream output:\n{stdout}"
    assert "unloaded module 'test_policy_v1'" in stdout
    assert "unloaded module 'test_hook_demo'" in stdout
    assert "unloaded module 'aegean_rt'" in stdout

    leftover = {"aegean_rt", "test_hook_demo", "test_policy_v1", "test_policy_v2"} & loaded_mods()
    assert not leftover, f"Leftover kernel modules after Ctrl+C: {leftover}"
    print("  PASS: aegean_user printed logs & stats and cleanly unloaded all modules on Ctrl+C")


def main():
    if os.geteuid() != 0:
        print("ERROR: tests must run as root (use sudo)", file=sys.stderr)
        sys.exit(1)

    cleanup_all()
    before_dmesg = len(dmesg_lines())

    try:
        test_core_pillars_and_live_swap()
        test_fd_link_sigkill()
        test_user_loader_and_ctrl_c()
    finally:
        cleanup_all()

    new_lines = dmesg_lines()[before_dmesg:]
    bad_markers = ("BUG:", "WARNING:", "Call Trace:", "KASAN:", "UBSAN:", "general protection fault")
    bad = [l for l in new_lines if any(m in l for m in bad_markers)]
    assert not bad, "Kernel errors detected in dmesg:\n" + "\n".join(bad)

    print("\nALL TESTS PASSED (dmesg clean: 0 BUG/WARNING/Call Trace/KASAN)")


if __name__ == "__main__":
    main()
