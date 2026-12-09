"""Quarantine vault: a root-only directory; payloads stored as <qid>.bin with mode 0000, never executable."""
from __future__ import annotations

import hashlib
import json
import os
import time

from kavix.scanner import safe_open


def _ensure_vault(vault: str):
    os.makedirs(vault, mode=0o700, exist_ok=True)
    os.chmod(vault, 0o700)


def quarantine(path: str, vault: str, detections: list | None = None, actor_uid: int | None = None) -> dict:
    """Copy into the vault (fsync), then unlink the original. Works across filesystems; rolls back on error."""
    _ensure_vault(vault)
    fd, size = safe_open(path)
    st = os.fstat(fd)
    h = hashlib.sha256()
    tmp = None
    try:
        qid = None
        data_off = 0
        # first pass: hash (so the qid is content-addressed)
        while True:
            buf = os.pread(fd, 1 << 20, data_off)
            if not buf:
                break
            h.update(buf)
            data_off += len(buf)
        digest = h.hexdigest()
        qid = digest[:12]
        n = 1
        while os.path.exists(os.path.join(vault, qid + ".bin")):
            n += 1
            qid = f"{digest[:12]}-{n}"
        tmp = os.path.join(vault, f".{qid}.tmp")
        out = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
        try:
            off = 0
            while True:
                buf = os.pread(fd, 1 << 20, off)
                if not buf:
                    break
                os.write(out, buf)
                off += len(buf)
            os.fsync(out)
        finally:
            os.close(out)
        payload = os.path.join(vault, qid + ".bin")
        os.rename(tmp, payload)
        tmp = None
        os.chmod(payload, 0o000)
        meta = {"qid": qid, "sha256": digest, "original_path": os.path.abspath(path), "uid": st.st_uid,
                "gid": st.st_gid, "mode": st.st_mode & 0o7777, "size": size, "detections": detections or [],
                "quarantined_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "actor_uid": actor_uid}
        mfd = os.open(os.path.join(vault, qid + ".json"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(mfd, "w") as fh:
            json.dump(meta, fh, indent=2)
        os.unlink(path)
        return meta
    except BaseException:
        if tmp and os.path.exists(tmp):
            os.unlink(tmp)
        raise
    finally:
        os.close(fd)


def list_vault(vault: str) -> list[dict]:
    out = []
    try:
        names = sorted(os.listdir(vault))
    except OSError:
        return out
    for n in names:
        if n.endswith(".json"):
            try:
                with open(os.path.join(vault, n)) as fh:
                    out.append(json.load(fh))
            except (OSError, ValueError):
                continue
    return out


def restore(qid: str, vault: str, to: str | None = None) -> str:
    meta_path = os.path.join(vault, qid + ".json")
    payload = os.path.join(vault, qid + ".bin")
    with open(meta_path) as fh:
        meta = json.load(fh)
    dest = to or meta["original_path"]
    if os.path.lexists(dest):
        raise FileExistsError(dest)
    os.chmod(payload, 0o400)
    with open(payload, "rb") as src, open(dest, "xb") as dst:
        while chunk := src.read(1 << 20):
            dst.write(chunk)
    os.chmod(dest, meta["mode"] & 0o777)          # setuid / setgid / sticky stripped
    try:
        os.chown(dest, meta["uid"], meta["gid"])
    except PermissionError:
        pass
    os.unlink(payload)
    os.unlink(meta_path)
    return dest
