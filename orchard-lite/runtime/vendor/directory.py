"""Capture a caller-owned input beneath an opened workspace without following links."""

from contextlib import contextmanager
from io import BytesIO
import os
from pathlib import PurePosixPath
import stat
import time
from zipfile import ZipFile, ZipInfo


class InputHold(ValueError):
    def __init__(self, code, excluded=0):
        super().__init__(code)
        self.code = code
        self.excluded = excluded


READ = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
MAX_DEPTH = 32
CAPTURE_SECONDS = 15


@contextmanager
def opened(name, parent=None, directory=False):
    fd = os.open(name, READ | (os.O_DIRECTORY if directory else 0), dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


def identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def regular_bytes(fd, before, maximum):
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
        raise InputHold("LINK_OR_SPECIAL_FILE", 1)
    if before.st_size > maximum:
        raise InputHold("INPUT_BYTE_LIMIT", 1)
    with os.fdopen(os.dup(fd), "rb") as file:
        data = file.read(before.st_size + 1)
    if len(data) != before.st_size or identity(os.fstat(fd)) != identity(before):
        raise InputHold("INPUT_CHANGED", 1)
    return data


def directory_zip(root_fd, limits):
    """Bound enumeration before sorting or reading. Only regular files contribute bodies."""
    stream = BytesIO()
    entries = file_count = total = 0
    deadline = time.monotonic() + CAPTURE_SECONDS

    def check_time():
        if time.monotonic() >= deadline:
            raise InputHold("DIRECTORY_DEADLINE")

    def visit(fd, prefix, depth):
        nonlocal entries, file_count, total
        before = os.fstat(fd)
        if depth > MAX_DEPTH:
            raise InputHold("DIRECTORY_DEPTH_LIMIT")
        names = []
        with os.scandir(fd) as items:
            for item in items:
                check_time()
                entries += 1
                if entries > limits["entries"]:
                    raise InputHold("DIRECTORY_ENTRY_LIMIT")
                names.append(item.name)
        for name in sorted(names):
            check_time()
            member = prefix + name
            if name.casefold() == ".git":
                raise InputHold("REPOSITORY_METADATA")
            if len(os.fsencode(member)) > limits["path_bytes"]:
                raise InputHold("DIRECTORY_PATH_LIMIT")
            initial = os.stat(name, dir_fd=fd, follow_symlinks=False)
            is_dir = stat.S_ISDIR(initial.st_mode)
            if not is_dir:
                file_count += 1
            if not is_dir and not stat.S_ISREG(initial.st_mode):
                raise InputHold("LINK_OR_SPECIAL_FILE", 1)
            with opened(name, fd, is_dir) as child:
                info = os.fstat(child)
                if identity(initial) != identity(info) or info.st_dev != root_device:
                    raise InputHold("INPUT_CHANGED")
                entry = ZipInfo(member + "/" if is_dir else member)
                entry.create_system = 3
                entry.external_attr = info.st_mode << 16
                if is_dir:
                    archive.writestr(entry, b"")
                    visit(child, member + "/", depth + 1)
                else:
                    total += info.st_size
                    if total > limits["total_member_bytes"]:
                        raise InputHold("DIRECTORY_TOTAL_BYTE_LIMIT")
                    archive.writestr(entry, regular_bytes(child, info, limits["member_bytes"]))
        if identity(os.fstat(fd)) != identity(before):
            raise InputHold("INPUT_CHANGED")

    root_device = os.fstat(root_fd).st_dev
    try:
        with ZipFile(stream, "w") as archive:
            visit(root_fd, "", 0)
    except InputHold as error:
        error.excluded = max(file_count, error.excluded)
        raise
    return stream.getvalue()


def snapshot(workspace, requested, limits):
    path = PurePosixPath(requested)
    if (not requested or path.is_absolute() or "://" in requested or ".." in path.parts
            or any(part.casefold() == ".git" for part in path.parts)):
        raise InputHold("INPUT_PATH")
    if len(path.parts) > MAX_DEPTH or len(os.fsencode(requested)) > limits["path_bytes"]:
        raise InputHold("DIRECTORY_PATH_LIMIT")

    def descend(fd, parts):
        if not parts:
            return directory_zip(fd, limits)
        name, *rest = parts
        initial = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if not (stat.S_ISDIR(initial.st_mode) or stat.S_ISREG(initial.st_mode)):
            raise InputHold("LINK_OR_SPECIAL_FILE", 1)
        with opened(name, fd, directory=bool(rest) or stat.S_ISDIR(initial.st_mode)) as child:
            info = os.fstat(child)
            if identity(info) != identity(initial):
                raise InputHold("INPUT_CHANGED")
            if rest or stat.S_ISDIR(info.st_mode):
                return descend(child, rest)
            return regular_bytes(child, info, limits["archive_bytes"])

    with opened(workspace, directory=True) as root:
        return descend(root, path.parts)
