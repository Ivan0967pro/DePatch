import os
import stat
import tempfile


def fsync_dir(dirpath):
    """Flush directory metadata on POSIX filesystems."""
    if os.name == "nt":
        return

    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY

    fd = os.open(dirpath, flags)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_replace_posix(path, data, meta_source=None):
    """Atomically replace a regular file on POSIX, preserving ownership and permissions."""
    path = os.path.abspath(path)

    if os.path.islink(path):
        raise ValueError("Refusing to patch symlink")

    if not os.path.isfile(path):
        raise ValueError("Target is not a regular file")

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

            try:
                os.fchown(f.fileno(), st.st_uid, st.st_gid)
            except OSError:
                pass

            os.fchmod(f.fileno(), stat.S_IMODE(st.st_mode))

        os.replace(tmp_path, path)
        fsync_dir(directory)
        tmp_path = None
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

    if os.path.islink(path):
        raise ValueError("Refusing to patch symlink")

    if not os.path.isfile(path):
        raise ValueError("Target is not a regular file")

    if meta_source is None:
        meta_source = path

    st = os.stat(meta_source)
    file_len = os.path.getsize(path)
    for off, g in patches:
        if off < 0:
            raise ValueError(f"Negative offset: {off}")
        fix = g.fix
        if hasattr(g, "orig"):
            orig = g.orig
            if len(fix) != len(orig):
                raise ValueError(f"Patch changes file size: orig={len(orig)}, fix={len(fix)}")
            if off + len(orig) > file_len:
                raise ValueError(f"Patch offset out of bounds: offset={off}, file_size={file_len}")
        elif off + len(fix) > file_len:
            raise ValueError(f"Patch offset out of bounds: offset={off}, file_size={file_len}")

    directory = os.path.dirname(path)
    fd, tmp_path = tempfile.mkstemp(
        prefix=f".{os.path.basename(path)}.",
        suffix=".tmp",
        dir=directory,
    )
    try:
        with os.fdopen(fd, "w+b") as dst:
            fd = None
            with open(path, "rb") as src:
                while True:
                    chunk = src.read(4 * 1024 * 1024)
                    if not chunk:
                        break
                    dst.write(chunk)

            for off, g in patches:
                if hasattr(g, "orig"):
                    dst.seek(off)
                    cur = dst.read(len(g.orig))
                    if cur != g.orig:
                        raise ValueError(f"Original bytes mismatch at offset {off}")
                dst.seek(off)
                dst.write(g.fix)

            dst.flush()
            os.fsync(dst.fileno())

            try:
                os.fchown(dst.fileno(), st.st_uid, st.st_gid)
            except OSError:
                pass
            os.fchmod(dst.fileno(), stat.S_IMODE(st.st_mode))

        os.replace(tmp_path, path)
        fsync_dir(directory)
        tmp_path = None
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
    """Validate patch offsets, sizes, and optional original byte expectations."""
    for off, g in patches:
        if off < 0:
            raise ValueError(f"Negative offset: {off}")

        fix = g.fix
        if hasattr(g, "orig"):
            orig = g.orig
            if len(fix) != len(orig):
                raise ValueError(f"Patch changes file size: orig={len(orig)}, fix={len(fix)}")
            if off + len(orig) > len(bdata):
                raise ValueError(
                    f"Patch offset out of bounds: offset={off}, patch_size={len(orig)}, file_size={len(bdata)}"
                )
            if bdata[off:off + len(orig)] != orig:
                raise ValueError(f"Original bytes mismatch at offset {off}")
        else:
            if off + len(fix) > len(bdata):
                raise ValueError(
                    f"Patch offset out of bounds: offset={off}, patch_size={len(fix)}, file_size={len(bdata)}"
                )


def apply_patches_to_data(bdata, patches):
    """Validate and apply all (offset, gate) patches to a mutable bytearray in memory."""
    validate_patch_params(bdata, patches)
    for off, g in patches:
        if hasattr(g, "orig"):
            bdata[off:off + len(g.orig)] = g.fix
        else:
            bdata[off:off + len(g.fix)] = g.fix
    return bdata
