"""Minimal KeySigner interface for future hardware-backed keys."""
from abc import ABC, abstractmethod
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization
import os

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
        self.key_dir = key_dir
        self.key_dir.mkdir(parents=True, exist_ok=True)
        self.priv_path = key_dir / "device-local.priv"
        self.pub_path = key_dir / "device-local.pub"
        self._load_or_generate()

    def _load_or_generate(self):
        if self.priv_path.exists():
            self.private_key = ed25519.Ed25519PrivateKey.from_private_bytes(self.priv_path.read_bytes())
        else:
            self.private_key = ed25519.Ed25519PrivateKey.generate()
            priv_bytes = self.private_key.private_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PrivateFormat.Raw,
                encryption_algorithm=serialization.NoEncryption()
            )
            self.priv_path.write_bytes(priv_bytes)
            os.chmod(self.priv_path, 0o600)
            pub_bytes = self.private_key.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw
            )
            self.pub_path.write_bytes(pub_bytes)

    def sign(self, digest: bytes) -> bytes:
        return self.private_key.sign(digest)

    def public_key_bytes(self) -> bytes:
        return self.private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw
        )

    def key_id(self) -> str:
        return "device-local-001"
