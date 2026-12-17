"""Optional Linux change notifications for a live job's filesystem checks.

A watch must be installed *before* reading an object. Every validation boundary
checks directory identities, mount topology and the kernel queue. Loss of any
of these observations invalidates the whole journal and requires a fresh walk.
"""

from __future__ import annotations

import os
import stat
import struct
import sys
import weakref
from pathlib import Path
from typing import Any

# linux/inotify.h. Membership and output identity depend on names, link
# targets, types and owners. File contents have separate digest checks.
_ATTRIB = 0x00000004
_MOVED_FROM = 0x00000040
_MOVED_TO = 0x00000080
_CREATE = 0x00000100
_DELETE = 0x00000200
_DELETE_SELF = 0x00000400
_MOVE_SELF = 0x00000800
_UNMOUNT = 0x00002000
_Q_OVERFLOW = 0x00004000
_IGNORED = 0x00008000
_ONLYDIR = 0x01000000
_DONT_FOLLOW = 0x02000000
_INVALID = _UNMOUNT | _Q_OVERFLOW | _IGNORED | _DELETE_SELF | _MOVE_SELF
_FILE = _ATTRIB | _DELETE_SELF | _MOVE_SELF | _DONT_FOLLOW
_DIRECTORY = _FILE | _ONLYDIR | _CREATE | _DELETE | _MOVED_FROM | _MOVED_TO
_EVENT = struct.Struct("=iIII")
_MOUNTS = Path("/proc/self/mountinfo")
_LOCAL = {b"ext4", b"xfs", b"btrfs", b"tmpfs"}
_MAX_WATCHES = 32_768


class DirectoryJournal:
    """One nonblocking descriptor. The owning job serializes access."""

    @classmethod
    def open(cls) -> DirectoryJournal | None:
        if sys.platform != "linux":
            return None
        try:
            import ctypes

            mounts = _MOUNTS.read_bytes()
            local = set()
            for line in mounts.splitlines():
                fields, fs = line.split(b" - ", 1)
                if fs.split()[0] in _LOCAL:
                    major, minor = fields.split()[2].split(b":")
                    local.add(os.makedev(int(major), int(minor)))
            libc = ctypes.CDLL(None, use_errno=True)
            add_watch = libc.inotify_add_watch
            add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
            fd = libc.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
            return cls(fd, add_watch, mounts, local) if fd >= 0 else None
        except (AttributeError, ImportError, IndexError, OSError, ValueError, OverflowError):
            return None

    def __init__(self, fd: int, add_watch: Any, mounts: bytes, local: set[int]) -> None:
        self._fd = fd
        self._close = weakref.finalize(self, os.close, fd)
        self._add_watch = add_watch
        self._mounts = mounts
        self._local = local
        self._pid = os.getpid()
        self._paths: dict[int, str] = {}
        self.directories: dict[str, os.stat_result] = {}
        self._files: dict[str, tuple[int, int]] = {}

    @property
    def active(self) -> bool:
        return self._close.alive

    def close(self) -> None:
        self._close()

    def _watch(self, path: str, mask: int) -> bool:
        if not self.active:
            return False
        if len(self._paths) < _MAX_WATCHES:
            wd = self._add_watch(self._fd, os.fsencode(path), mask)
            if wd >= 0 and wd not in self._paths:
                self._paths[wd] = path
                return True
        # Includes watch quota exhaustion and multiple names for one inode.
        self.close()
        return False

    def watch_directory(self, path: str) -> None:
        if not self.active or path in self.directories:
            return
        try:
            before = os.lstat(path)
            if stat.S_ISDIR(before.st_mode) and before.st_dev in self._local:
                if self._watch(path, _DIRECTORY):
                    self.directories[path] = before
                    return
        except OSError:
            pass
        self.close()

    def watch_file(self, path: str) -> None:
        # An attribute change through a different hard link need not generate
        # an event on this file's parent directory. Watch the inode as well.
        if not self.active:
            return
        try:
            observed = os.lstat(path)
        except FileNotFoundError:
            if path in self._files:
                self.close()
            return  # Creation will be observed through the parent.
        except OSError:
            self.close()
            return
        identity = (observed.st_dev, observed.st_ino)
        if path in self._files:
            if self._files[path] != identity:
                self.close()
        elif (
            not stat.S_ISREG(observed.st_mode)
            or observed.st_dev not in self._local
            or os.path.dirname(path) not in self.directories
        ):
            self.close()
        elif self._watch(path, _FILE):
            self._files[path] = identity

    def changes(self) -> set[str] | None:
        """Return changed absolute names, or None if a full read is required."""
        if not self.active:
            return None
        try:
            if os.getpid() == self._pid and self._mounts == _MOUNTS.read_bytes():
                result = self._changes()
                if result is not None:
                    return result
        except (OSError, struct.error):
            pass
        self.close()
        return None

    def _changes(self) -> set[str] | None:
        changed: set[str] = set()
        needs_event: set[str] = set()
        for path, previous in self.directories.items():
            current = os.lstat(path)
            if (
                current.st_dev != previous.st_dev
                or current.st_ino != previous.st_ino
                or current.st_mode != previous.st_mode
                or current.st_uid != previous.st_uid
                or current.st_gid != previous.st_gid
            ):
                return None
            if (previous.st_ctime_ns, previous.st_mtime_ns) != (
                current.st_ctime_ns,
                current.st_mtime_ns,
            ):
                needs_event.add(path)
                self.directories[path] = current
        # A continuous stream of events must not starve a publication.
        for _ in range(256):
            try:
                data = os.read(self._fd, 64 * 1024)
            except BlockingIOError:
                return None if needs_event else changed
            if not data:
                return None
            offset = 0
            while offset < len(data):
                wd, mask, _, size = _EVENT.unpack_from(data, offset)
                offset += _EVENT.size
                watched = self._paths.get(wd)
                if mask & _INVALID or watched is None or offset + size > len(data):
                    return None
                if size:
                    name = os.fsdecode(data[offset : offset + size].rstrip(b"\0"))
                    if not name or "/" in name or watched not in self.directories:
                        return None
                    needs_event.discard(watched)
                    changed.add(os.path.join(watched, name))
                elif watched in self.directories:
                    return None  # Directory metadata or access permissions changed.
                else:
                    changed.add(watched)
                offset += size
        return None
