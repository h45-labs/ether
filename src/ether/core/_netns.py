"""Bootstrap a fresh Linux network namespace before starting an isolated child.

Executed with Python -I -S. Keep this file independent of the application import path.
"""

import os
import subprocess
import sys


def main() -> None:
    parent_net, ip, nft, setpriv, rules, *command = sys.argv[1:]
    if os.readlink("/proc/self/ns/net") == parent_net:
        raise PermissionError("Network namespace creation failed")
    # Only the isolated loopback exists. No host links, routes or DNS forwarding.
    subprocess.run([nft, "-f", "-"], input=rules, text=True, check=True, env={})
    subprocess.run([ip, "link", "set", "lo", "up"], check=True, env={})
    os.execv(
        setpriv,
        [
            setpriv,
            "--no-new-privs",
            "--bounding-set=-all",
            "--inh-caps=-all",
            "--ambient-caps=-all",
            "--",
            *command,
        ],
    )


if __name__ == "__main__":
    main()
