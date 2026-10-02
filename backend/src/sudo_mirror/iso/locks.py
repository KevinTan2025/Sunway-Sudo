from contextlib import contextmanager
import os
from pathlib import Path


class LockBusy(RuntimeError):
    pass


@contextmanager
def exclusive_lock(path: Path):
    if os.name != "posix":
        raise RuntimeError("ISO transfer and publication require Linux filesystem locking")
    import fcntl

    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise LockBusy("Another process owns the ISO execution lock") from None
        yield descriptor
    finally:
        os.close(descriptor)
