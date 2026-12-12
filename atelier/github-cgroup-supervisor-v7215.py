#!/usr/bin/python3
"""Fixed Linux launcher; kernel limits applied before exec, wait4 outside worker."""
import ctypes
import json
import os
import resource
import signal
import sys

CPU_SECONDS = 10
AS_BYTES = 16 * 1024 * 1024 * 1024
PR_SET_PDEATHSIG = 1

def apply_limits(cpu_seconds=CPU_SECONDS):
    if not isinstance(cpu_seconds, int) or not 1 <= cpu_seconds <= CPU_SECONDS:
        raise ValueError("Invalid CPU profile")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds))
    resource.setrlimit(resource.RLIMIT_AS, (AS_BYTES, AS_BYTES))
    if resource.getrlimit(resource.RLIMIT_CPU) != (cpu_seconds, cpu_seconds):
        raise RuntimeError("CPU profile mismatch")
    if resource.getrlimit(resource.RLIMIT_AS) != (AS_BYTES, AS_BYTES):
        raise RuntimeError("Address-space profile mismatch")

def parent_death(parent):
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "prctl failed")
    if os.getppid() != parent:
        os._exit(125)

def main():
    if sys.platform != "linux" or len(sys.argv) != 3:
        raise ValueError("Linux fixed worker profile required")
    node = sys.argv[1]
    group = sys.argv[2]
    if not group.startswith('/sys/fs/cgroup/') or os.path.realpath(group) != group:
        raise ValueError('Invalid cgroup path')
    if not os.path.isabs(node) or not os.path.isfile(node):
        raise ValueError("Absolute Node executable required")
    worker = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          "github-isolated-runtime-worker-v7213.cjs")
    parent = os.getpid()
    pid = os.fork()
    if pid == 0:
        try:
            parent_death(parent)
            apply_limits()
            with open(os.path.join(group, 'cgroup.procs'), 'w', encoding='ascii') as f:
                f.write(str(os.getpid()))
            with open(os.path.join(group, 'cgroup.procs'), encoding='ascii') as f:
                if f.read().split() != [str(os.getpid())]:
                    raise RuntimeError('Cgroup membership mismatch')
            for k, v in {'memory.max': str(512*1024*1024), 'memory.swap.max': '0', 'memory.oom.group': '1', 'pids.max': '64', 'cpu.max': '100000 100000'}.items():
                with open(os.path.join(group, k), encoding='ascii') as f:
                    if f.read().strip() != v:
                        raise RuntimeError('Cgroup control mismatch')
            os.execve(node, [node, "--max-old-space-size=256",
                             "--max-semi-space-size=16", worker],
                      {"LANG": "C", "LC_ALL": "C"})
        except BaseException:
            os._exit(125)
    _, status, usage = os.wait4(pid, 0)
    if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
        return 1
    metrics = {
        "schema": "palaco.citadel.linux-wait4/1",
        "cpu_soft_s": CPU_SECONDS, "cpu_hard_s": CPU_SECONDS,
        "address_space_soft_bytes": AS_BYTES, "address_space_hard_bytes": AS_BYTES,
        "user_cpu_us": round(usage.ru_utime * 1000000),
        "system_cpu_us": round(usage.ru_stime * 1000000),
        "max_rss_kib": usage.ru_maxrss, "exit_code": 0
    }
    os.write(2, (json.dumps(metrics, separators=(",", ":")) + "\n").encode("ascii"))
    return 0

if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        sys.exit(1)
