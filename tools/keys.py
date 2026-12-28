"""Local Ed25519 key storage. Private keys are created with mode 0600."""
import os
import stat
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519


def _exists(path: Path) -> bool:
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False


def read_regular(path: Path, private: bool = False) -> bytes:
    path = Path(path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    if path.is_symlink():
        raise ValueError(f"key file must not be a symbolic link: {path}")
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"key file is not a regular file: {path}")
        if os.name == "posix":
            mode = stat.S_IMODE(st.st_mode)
            if private:
                if mode != 0o600:
                    raise ValueError(f"private key permissions must be 0600: {path} (found {mode:04o})")
                if st.st_uid != os.geteuid():
                    raise ValueError(f"private key is owned by another user: {path}")
                if st.st_nlink != 1:
                    raise ValueError(f"private key must not have additional hard links: {path}")
            elif mode & 0o022:
                raise ValueError(f"public key must not be writable by group or others: {path}")
        return f.read()


def _write_new(path: Path, data: bytes, mode: int) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, mode)
    try:
        with os.fdopen(fd, "wb") as f:
            if os.name == "posix":
                os.fchmod(f.fileno(), mode)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
    except BaseException:
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        raise


def public_bytes(private_key) -> bytes:
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def load_private(priv_path: Path):
    return ed25519.Ed25519PrivateKey.from_private_bytes(read_regular(Path(priv_path), private=True))


def load_pair(priv_path: Path, pub_path: Path):
    private_key = load_private(priv_path)
    public_key = ed25519.Ed25519PublicKey.from_public_bytes(read_regular(Path(pub_path)))
    stored = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if stored != public_bytes(private_key):
        raise ValueError("public key does not match private key")
    return private_key, public_key


def create_pair(priv_path: Path, pub_path: Path):
    priv_path, pub_path = Path(priv_path), Path(pub_path)
    if _exists(priv_path) or _exists(pub_path):
        raise FileExistsError("refusing to overwrite existing key files")
    private_key = ed25519.Ed25519PrivateKey.generate()
    priv_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    _write_new(priv_path, priv_bytes, 0o600)
    try:
        _write_new(pub_path, public_bytes(private_key), 0o644)
    except BaseException:
        priv_path.unlink(missing_ok=True)
        raise
    return private_key, private_key.public_key()


def load_or_create(priv_path: Path, pub_path: Path):
    priv_path, pub_path = Path(priv_path), Path(pub_path)
    if _exists(priv_path):
        return load_pair(priv_path, pub_path)
    return create_pair(priv_path, pub_path)


def load_or_create_in_dir(key_dir: Path):
    key_dir = Path(key_dir)
    if key_dir.is_symlink():
        raise ValueError(f"key directory must not be a symbolic link: {key_dir}")
    key_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    return load_or_create(key_dir / "device-local.priv", key_dir / "device-local.pub")
