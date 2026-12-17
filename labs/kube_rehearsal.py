"""Verify the admitted workload's effective isolation and execute the reused offline lab."""

import errno
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

from labs.integrated_assurance import exercise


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
              "no_new_privileges": status["NoNewPrivs"] == "1",
              "no_effective_capabilities": int(status["CapEff"], 16) == 0,
              "has_mounted_fixture": bool(Path("/run/portfolio/credential").read_bytes()),
              "service_account_token_absent": not Path("/var/run/secrets/kubernetes.io/serviceaccount/token").exists()}
    with TemporaryDirectory() as directory:
        runtime = exercise(directory)
    if not all(checks.values()) or not all(runtime["gates"].values()):
        raise ValueError("Kubernetes runtime verification failed")
    print(json.dumps({"runtime_checks": checks, "application_checks": runtime["gates"],
                      "network_policy": "admitted; verify enforcement with the selected production CNI",
                      "gpu": "no accelerator attached"}))


if __name__ == "__main__":
    main()
