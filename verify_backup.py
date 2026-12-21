"""Check a local LuCI export without extracting files. Print only public metadata."""
import base64
import gzip
import hashlib
import io
from pathlib import Path
import sys
import tarfile


def check(path):
    with gzip.open(path, "rb") as stream:
        data = stream.read(32 * 1024 * 1024 + 1)
    if len(data) > 32 * 1024 * 1024:
        raise ValueError("size")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        entries = {}
        for member in archive:
            name = member.name.removeprefix("./")
            if name.startswith("/") or ".." in name.split("/") or name in entries:
                raise ValueError("path")
            entries[name] = member

        def read(name):
            entry = entries[name]
            if not entry.isfile() or not 0 < entry.size <= 1024 * 1024:
                raise ValueError("entry")
            return archive.extractfile(entry).read()

        for name in ("network", "wireless", "dhcp", "firewall", "system", "dropbear"):
            if b"config " not in read("etc/config/" + name):
                raise ValueError("config")
        # Dropbear RSA begins with the SSH public fields (type, e, n).
        key = read("etc/dropbear/dropbear_rsa_host_key")
        end = 0
        for i in range(3):
            size = int.from_bytes(key[end:end+4], "big")
            if not 0 < size <= 1025 or end + 4 + size >= len(key):
                raise ValueError("field")
            end += 4 + size
            if i == 0 and key[4:end] != b"ssh-rsa":
                raise ValueError("format")
        fingerprint = base64.b64encode(hashlib.sha256(key[:end]).digest()).decode().rstrip("=")
        return "SHA256:" + fingerprint


if __name__ == "__main__":
    try:
        print(check(Path(sys.argv[1])))
    except Exception:
        sys.exit("Archive ou format non valide. Aucun contenu affiche.")
