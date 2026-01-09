# File Encryption and Decryption Tool

A robust tool for encrypting and decrypting files using AES-256 encryption with GCM mode.

## Features

- AES-256 encryption in GCM mode for authenticated encryption
- Secure key derivation using PBKDF2 with salt
- Random nonce generation for each encryption
- Support for all file types (text, images, PDFs, etc.)
- Command-line interface with menu options
- Error handling and user-friendly messages

## Requirements

- Python 3.6+
- cryptography library (install via pip)

## Installation

1. Clone or download this repository.
2. Navigate to the `file_encryption_tool` directory.
3. Install dependencies:

   ```
   pip install -r requirements.txt
   ```

## Usage

Navigate to the `file_encryption_tool` directory and run the tool:

```
cd file_encryption_tool
python main.py
```

Alternatively, run from the parent directory:

```
python -m file_encryption_tool.main
```

### Menu Options

1. **Encrypt a file**: Select a file, enter a password, and encrypt it.
2. **Decrypt a file**: Select an encrypted file, enter the password, and decrypt it.
3. **Exit**: Quit the application.

### Example

1. Place a file (e.g., `example.txt`) in the same directory as `main.py`.
2. Run `python main.py`.
3. Choose option 1 (Encrypt).
4. Enter the path: `example.txt`
5. Enter a strong password.
6. The encrypted file `example.txt.enc` will be created.
7. To decrypt, choose option 2, enter `example.txt.enc`, and the same password.

## Security Notes

- Use strong, unique passwords.
- Encrypted files include salt and nonce; do not modify them.
- Files are encrypted in-place; originals are not deleted (for safety).
- GCM mode provides integrity verification; incorrect passwords or corrupted files will be detected.

## Modules

- `encryption.py`: Handles file encryption.
- `decryption.py`: Handles file decryption.
- `main.py`: CLI interface.

## License

This project is open-source. Use at your own risk.
