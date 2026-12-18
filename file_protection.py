
import os
import argparse
import hashlib
import base64
import getpass

from pathlib import Path
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


# Encryption settings
SALT_SIZE = 16
ITERATIONS = 600000


def generate_key(password, salt):
    """Generate an encryption key from the password."""

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERATIONS,
    )

    key = base64.urlsafe_b64encode(
        kdf.derive(password.encode())
    )

    return key


def encrypt_file(input_file, output_file):
    """Encrypt a file using a password."""

    if Path(output_file).exists():
        print("Error: Output file already exists.")
        return

    password = getpass.getpass("Enter encryption password: ")

    if not password:
        print("Error: Password cannot be empty.")
        return

    salt = os.urandom(SALT_SIZE)

    key = generate_key(password, salt)
    fernet = Fernet(key)

    with open(input_file, "rb") as file:
        original_data = file.read()

    encrypted_data = fernet.encrypt(original_data)

    # Store salt at the beginning of the encrypted file
    with open(output_file, "xb") as file:
        file.write(salt + encrypted_data)

    print("File encrypted successfully!")
    print("Encrypted file:", output_file)


def decrypt_file(input_file, output_file):
    """Decrypt a file using the correct password."""

    if Path(output_file).exists():
        print("Error: Output file already exists.")
        return

    password = getpass.getpass("Enter decryption password: ")

    if not password:
        print("Error: Password cannot be empty.")
        return

    try:
        with open(input_file, "rb") as file:
            encrypted_data = file.read()

        if len(encrypted_data) <= SALT_SIZE:
            print("Error: Invalid encrypted file.")
            return

        salt = encrypted_data[:SALT_SIZE]
        token = encrypted_data[SALT_SIZE:]

        key = generate_key(password, salt)
        fernet = Fernet(key)

        decrypted_data = fernet.decrypt(token)

        # Create output only after successful decryption
        with open(output_file, "xb") as file:
            file.write(decrypted_data)

        print("File decrypted successfully!")
        print("Restored file:", output_file)

    except InvalidToken:
        print("Error: Wrong password or corrupted encrypted file.")
        print("No output file was created.")

    except FileNotFoundError:
        print("Error: Input file not found.")


def calculate_hash(file_path):
    """Calculate SHA-256 hash of a file."""

    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(4096), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def main():
    parser = argparse.ArgumentParser(
        description="Password-based File Protection Utility"
    )

    parser.add_argument(
        "command",
        choices=["encrypt", "decrypt", "hash"]
    )

    parser.add_argument("input")
    parser.add_argument("output", nargs="?")

    args = parser.parse_args()

    if args.command == "encrypt":
        if not args.output:
            parser.error("Encrypt requires an output file.")
        encrypt_file(args.input, args.output)

    elif args.command == "decrypt":
        if not args.output:
            parser.error("Decrypt requires an output file.")
        decrypt_file(args.input, args.output)

    elif args.command == "hash":
        print("SHA-256:", calculate_hash(args.input))


if __name__ == "__main__":
    main()
