import errno
import os
import stat
import tempfile

_STREAM_CHUNK_BYTES = 4 * 1024 * 1024
_CHMOD_IGNORED_ERRNOS = frozenset(
    e
    for e in (
        getattr(errno, "ENOSYS", None),
        getattr(errno, "ENOTSUP", None),
        getattr(errno, "EOPNOTSUPP", None),
    )
    if e is not None
)


def fsync_dir(dirpath):
    """Flush directory metadata on POSIX filesystems (best-effort on mounts without dir fsync)."""
    if os.name == "nt" or not dirpath:
        return

    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY

    fd = None
    try:
        fd = os.open(dirpath, flags)
        os.fsync(fd)
    except OSError:
        # WSL drvfs/9p, FUSE, NFS, SMB, and some virtual mounts reject fsync on directory fds
        pass
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def _check_regular_target(path):
    """Verifies via lstat that path exists, is NOT a symlink, and is a regular file."""
    try:
        lst = os.lstat(path)
    except OSError as e:
        if os.path.islink(path):
            raise ValueError("Refusing to patch symlink") from e
        raise ValueError("Target is not a regular file") from e

    if stat.S_ISLNK(lst.st_mode):
        raise ValueError("Refusing to patch symlink")
    if not stat.S_ISREG(lst.st_mode):
        raise ValueError("Target is not a regular file")
    return lst


def _apply_fd_metadata(fd, st):
    try:
        os.fchown(fd, st.st_uid, st.st_gid)
    except OSError:
        pass
    try:
        os.fchmod(fd, stat.S_IMODE(st.st_mode))
    except OSError as e:
        if e.errno not in _CHMOD_IGNORED_ERRNOS:
            raise


def _normalize_and_check_overlaps(file_len, patches):
    """Validates bounds/lengths, deduplicates identical (offset, fix) pairs, and rejects conflicting overlaps."""
    seen = {}
    ordered = []
    for off, g in patches:
        if off < 0:
            raise ValueError(f"Negative offset: {off}")
        fix = g.fix
        if hasattr(g, "orig"):
            orig = g.orig
            if len(fix) != len(orig):
                raise ValueError(f"Patch changes file size: orig={len(orig)}, fix={len(fix)}")
            span = len(orig)
        else:
            span = len(fix)

        if off + span > file_len:
            raise ValueError(
                f"Patch offset out of bounds: offset={off}, patch_size={span}, file_size={file_len}"
            )

        fix_bytes = bytes(fix)
        if off in seen:
            if seen[off] != fix_bytes:
                raise ValueError(f"Conflicting patches at offset {off}")
            continue
        seen[off] = fix_bytes
        ordered.append((off, span, g))

    if len(ordered) > 1:
        by_off = sorted(ordered, key=lambda item: item[0])
        for i in range(1, len(by_off)):
            prev_off, prev_span, _ = by_off[i - 1]
            cur_off, _, _ = by_off[i]
            if cur_off < prev_off + prev_span:
                raise ValueError(
                    f"Overlapping patches: [0x{prev_off:x}..0x{prev_off + prev_span:x}) and 0x{cur_off:x}"
                )

    return [(off, g) for off, _span, g in ordered]


def atomic_replace_posix(path, data, meta_source=None):
    """Atomically replace a regular file on POSIX, preserving ownership and permissions."""
    path = os.path.abspath(path)
    _check_regular_target(path)

    if meta_source is None:
        meta_source = path

    st = os.stat(meta_source)
    directory = os.path.dirname(path)

    fd, tmp_path = tempfile.mkstemp(
        prefix=f".{os.path.basename(path)}.",
        suffix=".tmp",
        dir=directory,
    )
    try:
        with os.fdopen(fd, "wb") as f:
            fd = None
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
            _apply_fd_metadata(f.fileno(), st)

        os.replace(tmp_path, path)
        tmp_path = None
        fsync_dir(directory)
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def atomic_copy_file_posix(src_path, dst_path, meta_source=None):
    """Потоково и атомарно заменяет регулярный файл dst_path содержимым src_path (пик RAM ~4 МБ)."""
    src_path = os.path.abspath(src_path)
    dst_path = os.path.abspath(dst_path)
    _check_regular_target(dst_path)
    try:
        _check_regular_target(src_path)
    except ValueError as e:
        raise ValueError(f"Backup source invalid: {e}") from e

    if meta_source is None:
        meta_source = src_path

    st = os.stat(meta_source)
    directory = os.path.dirname(dst_path)

    fd, tmp_path = tempfile.mkstemp(
        prefix=f".{os.path.basename(dst_path)}.",
        suffix=".tmp",
        dir=directory,
    )
    try:
        buf = bytearray(_STREAM_CHUNK_BYTES)
        mv = memoryview(buf)
        with os.fdopen(fd, "wb") as dst:
            fd = None
            with open(src_path, "rb") as src:
                while True:
                    n = src.readinto(buf)
                    if not n:
                        break
                    dst.write(mv[:n])
            dst.flush()
            os.fsync(dst.fileno())
            _apply_fd_metadata(dst.fileno(), st)

        os.replace(tmp_path, dst_path)
        tmp_path = None
        fsync_dir(directory)
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def atomic_patch_file_posix(path, patches, meta_source=None):
    """Потоково копирует файл во временный и точечно накладывает бинарные патчи (пик RAM ~4 МБ вместо 2x файла)."""
    path = os.path.abspath(path)
    lst = _check_regular_target(path)

    if meta_source is None:
        meta_source = path

    st = os.stat(meta_source)
    file_len = lst.st_size
    dedup_patches = _normalize_and_check_overlaps(file_len, patches)

    directory = os.path.dirname(path)
    fd, tmp_path = tempfile.mkstemp(
        prefix=f".{os.path.basename(path)}.",
        suffix=".tmp",
        dir=directory,
    )
    try:
        buf = bytearray(_STREAM_CHUNK_BYTES)
        mv = memoryview(buf)
        with os.fdopen(fd, "w+b") as dst:
            fd = None
            open_flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
            src_fd = os.open(path, open_flags)
            copied = 0
            with os.fdopen(src_fd, "rb") as src:
                fst = os.fstat(src.fileno())
                if not stat.S_ISREG(fst.st_mode):
                    raise ValueError("Target is not a regular file")
                while True:
                    n = src.readinto(buf)
                    if not n:
                        break
                    dst.write(mv[:n])
                    copied += n

            if copied != file_len:
                raise ValueError(
                    f"Target file size changed concurrently during patch ({file_len} -> {copied})"
                )

            dst.flush()
            for off, g in dedup_patches:
                if hasattr(g, "orig"):
                    dst.seek(off)
                    cur = dst.read(len(g.orig))
                    if cur != g.orig:
                        raise ValueError(f"Original bytes mismatch at offset {off}")
                elif callable(getattr(g, "verify_at_offset", None)):
                    if g.verify_at_offset(dst, off) is None:
                        raise ValueError(f"Gate signature changed before write at offset 0x{off:x}")
                dst.seek(off)
                dst.write(g.fix)

            dst.flush()
            os.fsync(dst.fileno())
            _apply_fd_metadata(dst.fileno(), st)

        os.replace(tmp_path, path)
        tmp_path = None
        fsync_dir(directory)
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def validate_patch_params(bdata, patches):
    """Validate patch offsets, sizes, overlaps, and optional original byte expectations."""
    dedup_patches = _normalize_and_check_overlaps(len(bdata), patches)
    for off, g in dedup_patches:
        if hasattr(g, "orig"):
            orig = g.orig
            if bdata[off : off + len(orig)] != orig:
                raise ValueError(f"Original bytes mismatch at offset {off}")
    return dedup_patches


def apply_patches_to_data(bdata, patches):
    """Validate and apply all (offset, gate) patches to a mutable bytearray in memory."""
    dedup_patches = validate_patch_params(bdata, patches)
    for off, g in dedup_patches:
        if hasattr(g, "orig"):
            bdata[off : off + len(g.orig)] = g.fix
        else:
            bdata[off : off + len(g.fix)] = g.fix
    return bdata
