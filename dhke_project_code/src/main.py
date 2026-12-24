from diffie_hellman import DiffieHellman
from device import Device
from attacker import Attacker
from encryption import encrypt, decrypt, encrypt_file, decrypt_file
from ecdh import ECDH


def normal_exchange():
    print("\n=== NORMAL DIFFIE-HELLMAN EXCHANGE ===\n")

    dh = DiffieHellman()

    alice = Device("Alice", dh)
    bob = Device("Bob", dh)

    print(f"Alice public key: {alice.public_key}")
    print(f"Bob public key: {bob.public_key}")

    alice_secret = alice.compute_shared_secret(bob.public_key)
    bob_secret = bob.compute_shared_secret(alice.public_key)

    print(f"\nAlice secret: {alice_secret}")
    print(f"Bob secret: {bob_secret}")

    if alice_secret == bob_secret:
        print("\nSUCCESS: Shared secrets match.")

    message = "Hello Bob, this is Alice."

    encrypted_message = encrypt(message, alice_secret)
    decrypted_message = decrypt(encrypted_message, bob_secret)

    print("\nSecure Communication")
    print("--------------------")
    print(f"Original message: {message}")
    print(f"Encrypted message: {encrypted_message.hex()}")
    print(f"Bob decrypts: {decrypted_message}")


def mitm_exchange():
    print("\n=== MAN-IN-THE-MIDDLE ATTACK ===\n")

    dh = DiffieHellman()

    alice = Device("Alice", dh)
    bob = Device("Bob", dh)
    eve = Attacker("Eve", dh)

    print(f"Alice public key: {alice.public_key}")
    print(f"Bob public key: {bob.public_key}")
    print(f"Eve public key: {eve.public_key}")

    fake_alice_key = eve.replace_public_key(alice.public_key)
    fake_bob_key = eve.replace_public_key(bob.public_key)

    alice_secret = alice.compute_shared_secret(fake_bob_key)
    bob_secret = bob.compute_shared_secret(fake_alice_key)

    eve_secret_with_alice = eve.compute_secret_with_alice(alice.public_key)
    eve_secret_with_bob = eve.compute_secret_with_bob(bob.public_key)

    print("\nComputed Secrets")
    print("--------------------")
    print(f"Alice secret: {alice_secret}")
    print(f"Bob secret: {bob_secret}")
    print(f"Eve <-> Alice secret: {eve_secret_with_alice}")
    print(f"Eve <-> Bob secret: {eve_secret_with_bob}")

    message = "Hello Bob, this is Alice."

    encrypted_for_eve = encrypt(message, alice_secret)
    decrypted_by_eve = decrypt(encrypted_for_eve, eve_secret_with_alice)
    re_encrypted_for_bob = encrypt(decrypted_by_eve, eve_secret_with_bob)
    decrypted_by_bob = decrypt(re_encrypted_for_bob, bob_secret)

    print("\nMessage Interception")
    print("--------------------")
    print(f"Original message from Alice: {message}")
    print(f"Encrypted message: {encrypted_for_eve.hex()}")
    print(f"Eve decrypts message: {decrypted_by_eve}")
    print(f"Eve re-encrypts for Bob: {re_encrypted_for_bob.hex()}")
    print(f"Bob receives message: {decrypted_by_bob}")

    if alice_secret != bob_secret:
        print(
            "\nATTACK SUCCESSFUL: "
            "Alice and Bob no longer share the same secret."
        )


def file_encryption_demo():
    print("\n=== FILE ENCRYPTION DEMO ===\n")

    dh = DiffieHellman()

    alice = Device("Alice", dh)
    bob = Device("Bob", dh)

    alice_secret = alice.compute_shared_secret(bob.public_key)
    bob_secret = bob.compute_shared_secret(alice.public_key)

    with open("secret.txt", "w") as f:
        f.write("This is a secret message from Alice to Bob.")

    print("Original file content: This is a secret message from Alice to Bob.")

    encrypt_file("secret.txt", "secret.enc", alice_secret)
    decrypt_file("secret.enc", "decrypted.txt", bob_secret)

    with open("decrypted.txt", "r") as f:
        content = f.read()

    print(f"Decrypted file content: {content}")


def ecdh_demo():
    print("\n=== ELLIPTIC CURVE DIFFIE-HELLMAN (ECDH) ===\n")

    alice = ECDH()
    bob = ECDH()

    print(f"Alice public key: {alice.public_key.public_bytes_raw().hex()}")
    print(f"Bob public key: {bob.public_key.public_bytes_raw().hex()}")

    alice_secret = alice.compute_shared_secret(bob.public_key)
    bob_secret = bob.compute_shared_secret(alice.public_key)

    print(f"\nAlice shared secret: {alice_secret.hex()}")
    print(f"Bob shared secret:   {bob_secret.hex()}")

    if alice_secret == bob_secret:
        print("\nSUCCESS: ECDH shared secrets match.")

    message = "Hello Bob, this is Alice via ECDH."
    aesgcm_key = alice_secret

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    import os

    aesgcm = AESGCM(aesgcm_key)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, message.encode(), None)
    decrypted = aesgcm.decrypt(nonce, ciphertext, None)

    print("\nSecure Communication via ECDH")
    print("--------------------")
    print(f"Original message: {message}")
    print(f"Encrypted message: {(nonce + ciphertext).hex()}")
    print(f"Bob decrypts: {decrypted.decode()}")

    print("\n--- Classical DH vs ECDH Comparison ---")
    print(f"Classical DH key size:  2048 bits")
    print(f"ECDH key size:          255 bits (X25519)")
    print(f"Classical DH public key length: 617 digits")
    print(f"ECDH public key length: {len(alice.public_key.public_bytes_raw())} bytes (32 bytes = 256 bits)")
    print(f"Security level: both provide ~128-bit security")
    print(f"ECDH is faster and produces smaller keys for equivalent security")


if __name__ == "__main__":
    normal_exchange()
    mitm_exchange()
    file_encryption_demo()
    ecdh_demo()