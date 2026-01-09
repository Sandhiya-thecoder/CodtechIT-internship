import os
import getpass
from encryption import encrypt_file
from decryption import decrypt_file

def get_file_path(prompt: str) -> str:
    """
    Prompt user for a file path and validate it.

    Args:
        prompt (str): The prompt message.

    Returns:
        str: Valid file path.
    """
    while True:
        file_path = input(prompt).strip()
        if os.path.exists(file_path):
            return file_path
        else:
            print(f"Error: File '{file_path}' does not exist. Please try again.")

def get_password(prompt: str) -> str:
    """
    Prompt user for a password securely.

    Args:
        prompt (str): The prompt message.

    Returns:
        str: The entered password.
    """
    return getpass.getpass(prompt)

def main():
    """
    Main CLI interface for the File Encryption and Decryption Tool.
    """
    print("File Encryption and Decryption Tool")
    print("====================================")

    while True:
        print("\nMenu:")
        print("1. Encrypt a file")
        print("2. Decrypt a file")
        print("3. Exit")

        choice = input("Enter your choice (1-3): ").strip()

        if choice == '1':
            # Encrypt
            file_path = get_file_path("Enter the path of the file to encrypt: ")
            password = get_password("Enter a password for encryption: ")
            confirm_password = get_password("Confirm password: ")
            if password != confirm_password:
                print("Error: Passwords do not match.")
                continue
            try:
                encrypted_path = encrypt_file(file_path, password)
                print(f"Success: File encrypted successfully. Encrypted file: {encrypted_path}")
            except Exception as e:
                print(f"Error: {e}")

        elif choice == '2':
            # Decrypt
            file_path = get_file_path("Enter the path of the file to decrypt: ")
            password = get_password("Enter the password for decryption: ")
            try:
                decrypted_path = decrypt_file(file_path, password)
                print(f"Success: File decrypted successfully. Decrypted file: {decrypted_path}")
            except Exception as e:
                print(f"Error: {e}")

        elif choice == '3':
            # Exit
            print("Exiting the tool. Goodbye!")
            break

        else:
            print("Invalid choice. Please enter 1, 2, or 3.")

if __name__ == "__main__":
    main()
