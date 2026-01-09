import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from encryption import derive_key

def decrypt_file(encrypted_file_path: str, password: str) -> str:
    """
    Decrypt a file encrypted with AES-256-GCM.

    Args:
        encrypted_file_path (str): Path to the encrypted file.
        password (str): Password for key derivation.

    Returns:
        str: Path to the decrypted file.

    Raises:
        FileNotFoundError: If the encrypted file does not exist.
        ValueError: If the password is incorrect or file is corrupted.
        Exception: For other decryption errors.
    """
    if not os.path.exists(encrypted_file_path):
        raise FileNotFoundError(f"Encrypted file '{encrypted_file_path}' not found.")

    # Read the encrypted file
    with open(encrypted_file_path, 'rb') as f:
        data = f.read()

    if len(data) < 28:  # salt (16) + nonce (12) + at least 1 byte ciphertext
        raise ValueError("Invalid encrypted file format.")

    # Extract salt, nonce, and ciphertext
    salt = data[:16]
    nonce = data[16:28]
    ciphertext = data[28:]

    # Derive key
    key = derive_key(password, salt)

    # Decrypt
    aesgcm = AESGCM(key)
    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    except InvalidTag:
        raise ValueError("Incorrect password or corrupted file.")

    # Create decrypted file path (remove .enc extension if present)
    if encrypted_file_path.endswith('.enc'):
        decrypted_path = encrypted_file_path[:-4]
    else:
        decrypted_path = encrypted_file_path + '.dec'

    # Write decrypted data
    with open(decrypted_path, 'wb') as f:
        f.write(plaintext)

    return decrypted_path
