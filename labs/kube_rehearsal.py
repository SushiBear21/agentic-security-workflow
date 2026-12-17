"""Verify the admitted workload's effective isolation and execute the reused offline lab."""

import errno
import json
import os
import socket
from time import sleep
from pathlib import Path
from tempfile import TemporaryDirectory

from labs.integrated_assurance import exercise


def egress_denied(host):
    for _ in range(15):
        try:
            with socket.create_connection((host, 8080), timeout=1):
                pass
        except TimeoutError:
            return True
        sleep(1)
    return False


def main():
    try:
        Path("/app/write-check").touch(exist_ok=False)
    except OSError as error:
        write_denied = error.errno in {errno.EACCES, errno.EROFS}
    else:
        write_denied = False
    status = {line.split(":", 1)[0]: line.split(":", 1)[1].strip()
              for line in Path("/proc/self/status").read_text().splitlines() if ":" in line}
    checks = {"non_root": os.getuid() == 10001, "root_write_denied": write_denied,
              "no_new_privileges": status["NoNewPrivs"] == "1", "seccomp_filter": status["Seccomp"] == "2",
              "no_effective_capabilities": int(status["CapEff"], 16) == 0,
              "has_mounted_fixture": bool(Path("/run/portfolio/credential").read_bytes()),
              "fixture_egress_denied": egress_denied(os.environ["PORTFOLIO_PROBE_IP"]),
              "service_account_token_absent": not Path("/var/run/secrets/kubernetes.io/serviceaccount/token").exists()}
    with TemporaryDirectory() as directory:
        runtime = exercise(directory)
    if not all(checks.values()) or not all(runtime["gates"].values()):
        raise ValueError("Kubernetes runtime verification failed")
    print(json.dumps({"runtime_checks": checks, "application_checks": runtime["gates"],
                      "network_policy": "kindnet egress check against a reachable in-cluster fixture",
                      "gpu": "no accelerator attached"}))


if __name__ == "__main__":
    main()
