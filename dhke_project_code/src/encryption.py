import os
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def derive_key(shared_secret: int) -> bytes:
    secret_bytes = shared_secret.to_bytes(
        (shared_secret.bit_length() + 7) // 8, byteorder='big'
    )
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b'dhke-lab'
    ).derive(secret_bytes)


def encrypt(message: str, shared_secret: int) -> bytes:
    key = derive_key(shared_secret)
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, message.encode(), None)
    return nonce + ciphertext


def decrypt(ciphertext: bytes, shared_secret: int) -> str:
    key = derive_key(shared_secret)
    aesgcm = AESGCM(key)
    nonce = ciphertext[:12]
    return aesgcm.decrypt(nonce, ciphertext[12:], None).decode()


def encrypt_file(input_path: str, output_path: str, shared_secret: int):
    key = derive_key(shared_secret)
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)

    with open(input_path, 'rb') as f:
        plaintext = f.read()

    ciphertext = aesgcm.encrypt(nonce, plaintext, None)

    with open(output_path, 'wb') as f:
        f.write(nonce + ciphertext)

    print(f"File encrypted: {input_path} → {output_path}")


def decrypt_file(input_path: str, output_path: str, shared_secret: int):
    key = derive_key(shared_secret)
    aesgcm = AESGCM(key)

    with open(input_path, 'rb') as f:
        data = f.read()

    nonce = data[:12]
    ciphertext = data[12:]
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)

    with open(output_path, 'wb') as f:
        f.write(plaintext)

    print(f"File decrypted: {input_path} → {output_path}")