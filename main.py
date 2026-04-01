"""
Cryptography Toolkit - CLI

UX flow (as requested):
1. Start: Display Main Menu (1. Symmetric / 2. Asymmetric / 3. Hash / 4. Exit).
2. Select Algorithm: If user picks 1, ask (DES, 3DES, AES).
3. Input Data: Prompt user for text to process.
4. Key Management: Prompt for manual key or generate auto-key (Skip for hashing).
5. Execute & Output: Perform calculation, print result. Loop back to "Try Again" or return to Main Menu.
"""

from __future__ import annotations

from typing import Literal, Tuple, Union

import asymmetric
import hashing
import symmetric
from utils import CryptoToolkitError, encode_bytes


MenuChoice = Literal["1", "2", "3", "4"]


def _prompt_choice(prompt: str, choices: Tuple[str, ...]) -> str:
    while True:
        raw = input(prompt).strip()
        if raw in choices:
            return raw
        print(f"Invalid choice. Expected one of: {', '.join(choices)}")


def _prompt_nonempty(prompt: str) -> str:
    while True:
        raw = input(prompt)
        if raw is None:
            print("Input cannot be empty.")
            continue
        raw = raw.strip()
        if raw == "":
            print("Input cannot be empty.")
            continue
        return raw


def _prompt_multiline_pem(prompt: str) -> str:
    """
    Read a PEM block from stdin (multiple lines).

    User should finish input by entering a blank line.
    """
    print(prompt)
    print("Finish by entering a blank line.")
    lines = []
    while True:
        try:
            line = input()
        except EOFError:
            break
        if line is None:
            break
        if line.strip() == "":
            break
        lines.append(line)

    pem = "\n".join(lines).strip()
    if pem == "":
        raise CryptoToolkitError("PEM key input cannot be empty.")
    return pem


def _try_again_menu() -> bool:
    """
    Return True to "Try Again" in the same feature, else False to go to Main Menu.
    """
    choice = _prompt_choice("Try again? (1=Yes, 2=Main Menu): ", ("1", "2"))
    return choice == "1"


def _handle_hash() -> None:
    while True:
        algo_choice = _prompt_choice(
            "Select Hash Algorithm (1=MD5, 2=SHA-256): ",
            ("1", "2"),
        )
        text = _prompt_nonempty("Enter text to hash: ")

        try:
            if algo_choice == "1":
                digest = hashing.md5_hex(text)
            else:
                digest = hashing.sha256_hex(text)
            print(f"Hash (hex): {digest}")
        except Exception as e:
            print(f"Error: {e}")
            return

        if not _try_again_menu():
            return


def _select_symmetric_algorithm() -> symmetric.Algorithm:
    algo_choice = _prompt_choice(
        "Select Symmetric Algorithm (1=DES, 2=3DES, 3=AES): ",
        ("1", "2", "3"),
    )
    if algo_choice == "1":
        return "DES"
    if algo_choice == "2":
        return "3DES"
    return "AES"


def _select_mode() -> symmetric.Mode:
    mode_choice = _prompt_choice("Select Mode (1=ECB, 2=CBC, default=CBC): ", ("1", "2"))
    if mode_choice == "1":
        return "ECB"
    return "CBC"


def _handle_symmetric() -> None:
    while True:
        algorithm = _select_symmetric_algorithm()
        op_choice = _prompt_choice("Operation (1=Encrypt, 2=Decrypt): ", ("1", "2"))
        operation = "encrypt" if op_choice == "1" else "decrypt"
        mode = _select_mode()

        if operation == "encrypt":
            text = _prompt_nonempty("Enter plaintext: ")
        else:
            text = _prompt_nonempty("Enter ciphertext (Base64 or Hex): ")

        key_choice = _prompt_choice(
            "Key Management (1=Manual Key, 2=Generate Random Key): ",
            ("1", "2"),
        )

        key_input: Union[str, bytes]
        generated = False
        if key_choice == "1":
            key_input = input("Enter secret key text: ").strip()
            if key_input == "":
                print("Key cannot be empty.")
                continue
        else:
            key_input = symmetric.generate_random_key(algorithm)
            generated = True
            print(f"Generated key (hex): {encode_bytes(key_input, 'hex')}")

        try:
            if operation == "encrypt":
                ciphertext = symmetric.encrypt_text(
                    algorithm=algorithm,
                    plaintext=text,
                    key=key_input,
                    mode=mode,
                    output_encoding="base64",
                )
                print(f"Ciphertext (Base64): {ciphertext}")
            else:
                plaintext = symmetric.decrypt_text(
                    algorithm=algorithm,
                    ciphertext=text,
                    key=key_input,
                    mode=mode,
                )
                print(f"Plaintext: {plaintext}")
        except CryptoToolkitError as e:
            print(f"Error: {e}")
        except Exception as e:
            print(f"Unexpected error: {e}")

        if not _try_again_menu():
            return


def _handle_asymmetric() -> None:
    while True:
        op_choice = _prompt_choice("RSA Operation (1=Encrypt, 2=Decrypt): ", ("1", "2"))
        operation = "encrypt" if op_choice == "1" else "decrypt"

        if operation == "encrypt":
            text = _prompt_nonempty("Enter plaintext to encrypt: ")
        else:
            text = _prompt_nonempty("Enter ciphertext (Base64 or Hex): ")

        key_choice = _prompt_choice(
            "Key Management (1=Manual Key, 2=Generate Key Pair): ",
            ("1", "2"),
        )

        try:
            if key_choice == "2":
                public_pem, private_pem = asymmetric.generate_rsa_keypair()
                if operation == "encrypt":
                    print("Generated RSA Public Key (PEM):")
                    print(public_pem)
                    print("Generated RSA Private Key (PEM):")
                    print(private_pem)
                    key_pem = public_pem
                else:
                    print("Generated RSA Public Key (PEM):")
                    print(public_pem)
                    print("Generated RSA Private Key (PEM):")
                    print(private_pem)
                    key_pem = private_pem
            else:
                if operation == "encrypt":
                    key_pem = _prompt_multiline_pem("Paste RSA Public Key (PEM):")
                else:
                    key_pem = _prompt_multiline_pem("Paste RSA Private Key (PEM):")

            if operation == "encrypt":
                ciphertext = asymmetric.encrypt_text(
                    plaintext=text,
                    public_key_pem=key_pem,  # type: ignore[arg-type]
                    output_encoding="base64",
                )
                print(f"Ciphertext (Base64): {ciphertext}")
            else:
                plaintext = asymmetric.decrypt_text(
                    ciphertext=text,
                    private_key_pem=key_pem,  # type: ignore[arg-type]
                )
                print(f"Plaintext: {plaintext}")
        except CryptoToolkitError as e:
            print(f"Error: {e}")
        except Exception as e:
            print(f"Unexpected error: {e}")

        if not _try_again_menu():
            return


def main() -> None:
    while True:
        print("\n=== Cryptography Toolkit ===")
        choice = _prompt_choice(
            "Main Menu (1=Symmetric, 2=Asymmetric, 3=Hash, 4=Exit): ",
            ("1", "2", "3", "4"),
        )
        try:
            if choice == "1":
                _handle_symmetric()
            elif choice == "2":
                _handle_asymmetric()
            elif choice == "3":
                _handle_hash()
            elif choice == "4":
                print("Exiting.")
                return
        except KeyboardInterrupt:
            print("\nInterrupted. Exiting.")
            return
        except Exception as e:
            print(f"Unexpected error in main: {e}")
            return


if __name__ == "__main__":
    main()

