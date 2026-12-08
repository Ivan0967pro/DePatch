import hashlib
import json
import os
import stat
import struct
import sys
import tempfile
import time


_HEADER_STRUCT = struct.Struct("<IIII")
_DEFAULT_INTEGRITY_BLOCK_SIZE = 4 * 1024 * 1024
_MAX_ASAR_HEADER_BYTES = 64 * 1024 * 1024


def _norm_asar_rel(rel_path):
    return "/".join(p for p in str(rel_path or "").replace("\\", "/").split("/") if p)


def _read_asar_header(fp):
    file_size = os.fstat(fp.fileno()).st_size
    raw_hdr = fp.read(_HEADER_STRUCT.size)
    if len(raw_hdr) != _HEADER_STRUCT.size:
        raise ValueError("Invalid ASAR header: file truncated")
    size_u32, hdr_obj_size, json_pickle_size, json_str_len = _HEADER_STRUCT.unpack(raw_hdr)
    if size_u32 != 4 or json_str_len <= 0 or json_str_len > _MAX_ASAR_HEADER_BYTES:
        raise ValueError("Invalid ASAR pickle header sizes")
    if json_pickle_size < json_str_len + 4 or hdr_obj_size < json_pickle_size + 4:
        raise ValueError("Invalid ASAR pickle hierarchy sizes")
    data_offset = 8 + hdr_obj_size
    if data_offset > file_size:
        raise ValueError("Invalid ASAR header: exceeds file size")
    json_bytes = fp.read(json_str_len)
    if len(json_bytes) != json_str_len:
        raise ValueError("Invalid ASAR header: truncated JSON")
    tree = json.loads(json_bytes.decode("utf-8"))
    if not isinstance(tree, dict) or not isinstance(tree.get("files"), dict):
        raise ValueError("Invalid ASAR directory tree")
    return tree, data_offset, file_size, json_bytes


def _find_node(tree, rel_path):
    parts = [p for p in _norm_asar_rel(rel_path).split("/") if p]
    node = tree
    for part in parts:
        files = node.get("files") if isinstance(node, dict) else None
        if not isinstance(files, dict) or part not in files:
            return None
        node = files[part]
    return node if isinstance(node, dict) else None


def _iter_packed_nodes(node, prefix=""):
    files = node.get("files")
    if not isinstance(files, dict):
        return
    for name, child in files.items():
        if not isinstance(child, dict):
            continue
        rel = f"{prefix}/{name}" if prefix else name
        if "files" in child:
            yield from _iter_packed_nodes(child, rel)
        elif not child.get("unpacked") and "link" not in child and "offset" in child and "size" in child:
            yield rel, child


def _compute_integrity(data, block_size=_DEFAULT_INTEGRITY_BLOCK_SIZE):
    bs = int(block_size) if block_size and int(block_size) > 0 else _DEFAULT_INTEGRITY_BLOCK_SIZE
    blocks = []
    if not data:
        blocks.append(hashlib.sha256(b"").hexdigest())
    else:
        for i in range(0, len(data), bs):
            blocks.append(hashlib.sha256(data[i:i + bs]).hexdigest())
    return {
        "algorithm": "SHA256",
        "hash": hashlib.sha256(data).hexdigest(),
        "blockSize": bs,
        "blocks": blocks,
    }


def _replace_with_retry(src, dst, retries=6, delay=0.06):
    last_err = None
    for i in range(retries):
        try:
            os.replace(src, dst)
            return
        except PermissionError as e:
            last_err = e
            if os.name != "nt" or i == retries - 1:
                raise
            time.sleep(delay * (i + 1))
    if last_err:
        raise last_err


def _fsync_parent_dir(path):
    if os.name != "posix":
        return
    parent = os.path.dirname(os.path.abspath(path))
    try:
        dfd = os.open(parent, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass


def compute_asar_header_sha256(asar_path):
    """Returns the SHA-256 hex digest of the raw ASAR JSON header (matches ElectronAsarIntegrity)."""
    with open(asar_path, "rb") as fp:
        _tree, _off, _fsz, json_bytes = _read_asar_header(fp)
    return hashlib.sha256(json_bytes).hexdigest()


def read_asar_files(asar_path, rel_paths):
    """Reads packed entries from an Electron ASAR archive with full bounds validation."""
    results = {}
    with open(asar_path, "rb") as fp:
        tree, data_offset, file_size, _jb = _read_asar_header(fp)
        for rel in rel_paths:
            node = _find_node(tree, rel)
            if not node or node.get("unpacked") or "link" in node or "offset" not in node or "size" not in node:
                continue
            raw_off = int(node["offset"])
            sz = int(node["size"])
            if raw_off < 0 or sz < 0 or data_offset + raw_off + sz > file_size:
                raise ValueError(f"Out-of-bounds ASAR entry for {rel}")
            fp.seek(data_offset + raw_off)
            raw = fp.read(sz)
            if len(raw) != sz:
                raise ValueError(f"Truncated ASAR entry for {rel}")
            results[rel] = raw
    return results


def patch_asar_files(asar_path, replacements):
    """Rewrites an Electron ASAR archive atomically, preserving metadata and integrity hashes.

    Returns the new raw header SHA-256 hex digest when patched, or False when replacements is empty.
    """
    norm_repl = {_norm_asar_rel(k): v for k, v in (replacements or {}).items() if _norm_asar_rel(k)}
    if not norm_repl:
        return False

    if os.path.islink(asar_path):
        raise ValueError("Refusing to patch symlinked ASAR archive")

    if sys.platform == "darwin":
        from patcher.utils.file import ensure_macos_writable
        ensure_macos_writable(asar_path)

    orig_st = os.lstat(asar_path)
    if not stat.S_ISREG(orig_st.st_mode):
        raise ValueError("ASAR target is not a regular file")

    parent_dir = os.path.dirname(os.path.abspath(asar_path))
    base_name = os.path.basename(asar_path)
    fd, tmp_path = tempfile.mkstemp(prefix=f".{base_name}.depatch_tmp.", dir=parent_dir)
    os.close(fd)

    try:
        with open(asar_path, "rb") as src:
            tree, src_data_offset, file_size, _jb = _read_asar_header(src)
            entries = list(_iter_packed_nodes(tree))
            entries.sort(key=lambda item: int(item[1]["offset"]))

            plan = []
            cur_out_offset = 0
            found_targets = set()
            for rel, node in entries:
                old_off = int(node["offset"])
                old_size = int(node["size"])
                if old_off < 0 or old_size < 0 or src_data_offset + old_off + old_size > file_size:
                    raise ValueError(f"Out-of-bounds ASAR entry during repack: {rel}")
                if rel in norm_repl:
                    found_targets.add(rel)
                    new_bytes = norm_repl[rel]
                    new_size = len(new_bytes)
                    node["offset"] = str(cur_out_offset)
                    node["size"] = new_size
                    if isinstance(node.get("integrity"), dict):
                        bs = node["integrity"].get("blockSize", _DEFAULT_INTEGRITY_BLOCK_SIZE)
                        node["integrity"] = _compute_integrity(new_bytes, bs)
                    plan.append(("mem", new_bytes, 0))
                    cur_out_offset += new_size
                else:
                    node["offset"] = str(cur_out_offset)
                    plan.append(("copy", src_data_offset + old_off, old_size))
                    cur_out_offset += old_size

            missing = set(norm_repl.keys()) - found_targets
            if missing:
                raise KeyError(f"ASAR entries not found: {', '.join(sorted(missing))}")

            json_bytes = json.dumps(tree, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            new_header_hash = hashlib.sha256(json_bytes).hexdigest()
            pad_len = (4 - (len(json_bytes) % 4)) % 4
            aligned_len = len(json_bytes) + pad_len
            hdr_bytes = _HEADER_STRUCT.pack(4, aligned_len + 8, aligned_len + 4, len(json_bytes))

            with open(tmp_path, "wb") as dst:
                dst.write(hdr_bytes)
                dst.write(json_bytes)
                if pad_len:
                    dst.write(b"\x00" * pad_len)

                buf_size = 256 * 1024
                for kind, arg1, arg2 in plan:
                    if kind == "mem":
                        dst.write(arg1)
                    else:
                        src.seek(arg1)
                        rem = arg2
                        while rem > 0:
                            chunk = src.read(min(buf_size, rem))
                            if not chunk:
                                raise ValueError("Unexpected EOF while copying ASAR payload")
                            dst.write(chunk)
                            rem -= len(chunk)
                dst.flush()
                if os.name == "posix":
                    try:
                        os.fchmod(dst.fileno(), stat.S_IMODE(orig_st.st_mode))
                    except OSError:
                        pass
                    if hasattr(os, "fchown"):
                        try:
                            os.fchown(dst.fileno(), orig_st.st_uid, orig_st.st_gid)
                        except OSError:
                            pass
                try:
                    os.fsync(dst.fileno())
                except OSError:
                    pass

        _replace_with_retry(tmp_path, asar_path)
        _fsync_parent_dir(asar_path)
        if os.name == "posix":
            from patcher.utils.file import fix_posix_permissions
            fix_posix_permissions(asar_path)
        return new_header_hash
    finally:
        if os.path.isfile(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
