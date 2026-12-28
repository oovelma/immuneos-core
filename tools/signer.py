"""Minimal KeySigner interface for future hardware-backed keys."""
from abc import ABC, abstractmethod
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from keys import load_or_create_in_dir, public_bytes


class KeySigner(ABC):
    @abstractmethod
    def sign(self, digest: bytes) -> bytes:
        ...

    @abstractmethod
    def public_key_bytes(self) -> bytes:
        ...

    @abstractmethod
    def key_id(self) -> str:
        ...


class LocalFileSigner(KeySigner):
    def __init__(self, key_dir: Path):
        self.key_dir = Path(key_dir)
        self.priv_path = self.key_dir / "device-local.priv"
        self.pub_path = self.key_dir / "device-local.pub"
        self._load_or_generate()

    def _load_or_generate(self):
        self.private_key, _ = load_or_create_in_dir(self.key_dir)

    def sign(self, digest: bytes) -> bytes:
        return self.private_key.sign(digest)

    def public_key_bytes(self) -> bytes:
        return public_bytes(self.private_key)

    def key_id(self) -> str:
        return "device-local-001"
