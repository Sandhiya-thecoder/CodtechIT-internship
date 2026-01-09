import os
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def derive_key(password: str, salt: bytes) -> bytes:
    """
    Derive a 256-bit key from the password using PBKDF2.

    Args:
        password (str): The user's password.
        salt (bytes): Random salt.

    Returns:
        bytes: The derived key.
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,  # 256 bits for AES-256
        salt=salt,
        iterations=100000,
    )
    return kdf.derive(password.encode())

def encrypt_file(file_path: str, password: str) -> str:
    """
    Encrypt a file using AES-256-GCM.

    Args:
        file_path (str): Path to the file to encrypt.
        password (str): Password for key derivation.

    Returns:
        str: Path to the encrypted file.

    Raises:
        FileNotFoundError: If the input file does not exist.
        Exception: For other encryption errors.
    """
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"File '{file_path}' not found.")

    # Generate random salt and nonce
    salt = os.urandom(16)
    nonce = os.urandom(12)  # 96 bits for GCM

    # Derive key
    key = derive_key(password, salt)

    # Read file data
    with open(file_path, 'rb') as f:
        data = f.read()

    # Encrypt
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, data, None)  # No additional data

    # Create encrypted file path
    encrypted_path = file_path + '.enc'

    # Write salt, nonce, and ciphertext to file
    with open(encrypted_path, 'wb') as f:
        f.write(salt)
        f.write(nonce)
        f.write(ciphertext)

    return encrypted_path
