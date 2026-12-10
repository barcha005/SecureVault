"""RSA-3072 key generation and RSA-OAEP-SHA256 key wrapping."""

from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

AES_KEY_SIZE = 32
RSA_MIN_KEY_SIZE = 3072


class KeyWrapError(ValueError):
    """Raised when an AES key cannot be safely wrapped or recovered."""


def generate_user_keypair() -> tuple[bytes, bytes]:
    """Return (public PEM, unencrypted PKCS8 private DER) for wrapping immediately."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=RSA_MIN_KEY_SIZE)
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    private_der = private_key.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return public_pem, private_der


def load_private_key(private_der: bytes):
    """Load a DER private key for trusted backend operations only."""
    key = serialization.load_der_private_key(private_der, password=None)
    if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < RSA_MIN_KEY_SIZE:
        raise KeyWrapError("RSA private key must be at least 3072 bits.")
    return key


def load_public_key(public_pem: bytes):
    """Load a public key from its stored SubjectPublicKeyInfo PEM form."""
    key = serialization.load_pem_public_key(public_pem)
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < RSA_MIN_KEY_SIZE:
        raise KeyWrapError("RSA public key must be at least 3072 bits.")
    return key


def _oaep_padding() -> padding.OAEP:
    return padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def wrap_aes_key(aes_key: bytes, public_key_pem: bytes) -> bytes:
    """Encrypt exactly one 32-byte AES key using RSA-OAEP with SHA-256."""
    if not isinstance(aes_key, bytes) or len(aes_key) != AES_KEY_SIZE:
        raise ValueError("RSA-OAEP wrapping accepts exactly one 32-byte AES key.")
    try:
        public_key = load_public_key(public_key_pem)
        return public_key.encrypt(aes_key, _oaep_padding())
    except (ValueError, TypeError, InvalidKey):
        raise KeyWrapError("AES key wrapping failed.") from None


def unwrap_aes_key(wrapped_key: bytes, private_key) -> bytes:
    """Recover a 32-byte AES key using the user's loaded RSA private key."""
    if not isinstance(private_key, rsa.RSAPrivateKey) or private_key.key_size < RSA_MIN_KEY_SIZE:
        raise KeyWrapError("RSA private key must be at least 3072 bits.")
    if not isinstance(wrapped_key, bytes) or len(wrapped_key) != (private_key.key_size + 7) // 8:
        raise KeyWrapError("Wrapped AES key is invalid.")
    try:
        aes_key = private_key.decrypt(wrapped_key, _oaep_padding())
    except (ValueError, TypeError, InvalidKey):
        raise KeyWrapError("AES key recovery failed.") from None
    if len(aes_key) != AES_KEY_SIZE:
        raise KeyWrapError("Recovered AES key has an invalid length.")
    return aes_key
