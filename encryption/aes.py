from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

import hashlib


def encrypt(content: bytes, key: str, nonce: str) -> bytes:
    key = hashlib.sha256(key.encode()).digest()
    nonce = str.encode(nonce)
    cipher = AES.new(key, AES.MODE_CBC,
                     iv=nonce)  # maakt een AES cipher object met de key gebruik makend van de CBC methode
    # CBC methode = Cipher Block Chaining mode (AES == Block ciphers)

    # CBC vereist dat we de gegevens opvullen om er zeker van te zijn dat het laatste block is opgevult met gegevens
    ciphertext = cipher.encrypt(pad(content, AES.block_size))
    return ciphertext


def decrypt(content: bytes, key: str, nonce: str) -> bytes:

    key = hashlib.sha256(key.encode()).digest()
    nonce = str.encode(nonce)
    cipher = AES.new(key, AES.MODE_CBC, iv=nonce)
    plaintext = None
    try:
        plaintext = unpad(cipher.decrypt(content), AES.block_size)
    finally:
        return plaintext
