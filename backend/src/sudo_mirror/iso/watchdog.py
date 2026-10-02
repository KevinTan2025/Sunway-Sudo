"""Own the transfer process group before starting any transfer subprocess."""

import os
import select
import signal
import subprocess
import sys


def main() -> None:
    descriptor = int(sys.argv[1])
    try:
        # This session leader keeps the inherited lease locks until all transfer
        # descendants have been killed, including when its caller disappears.
        process = subprocess.Popen(sys.argv[2:], stdin=subprocess.DEVNULL)
        while process.poll() is None:
            ready, _, _ = select.select([descriptor], [], [], 0.2)
            if ready and not os.read(descriptor, 1):
                break
    finally:
        os.killpg(os.getpgrp(), signal.SIGKILL)


if __name__ == "__main__":
    main()
