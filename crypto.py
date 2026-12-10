import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes


# Гибридное шифрование данных
def encrypt_data(data, public_key, aad=None):

    # Генерируем случайный AES-256 ключ
    aes_key = AESGCM.generate_key(bit_length=256)

    # Создаём случайный nonce (12 байт)
    nonce = os.urandom(12)

    # Шифруем данные с помощью AES-256-GCM
    aes = AESGCM(aes_key)
    encrypted_data = aes.encrypt(nonce, data, aad)

    # Шифруем AES-ключ с помощью RSA-OAEP
    encrypted_key = public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return encrypted_data, encrypted_key, nonce


# Расшифрование данных
def decrypt_data(encrypted_data, encrypted_key, nonce, private_key, aad=None):

    # Расшифровываем AES-ключ с помощью RSA
    aes_key = private_key.decrypt(
        encrypted_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    # Расшифровываем данные с помощью AES-256-GCM
    aes = AESGCM(aes_key)
    decrypted_data = aes.decrypt(nonce, encrypted_data, aad)
    return decrypted_data
