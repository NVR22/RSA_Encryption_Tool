from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend


# Генерация RSA-2048 ключей
def generate_keys(password):
    # Создаём закрытый ключ
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )

    # Получаем открытый ключ
    public_key = private_key.public_key()

    # Сохраняем закрытый ключ с парольной защитой
    encrypted_private_key = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(
            password.encode()
        )
    )

    # Сохраняем открытый ключ
    public_key_data = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    with open("private_key.pem", "wb") as file:
        file.write(encrypted_private_key)
    with open("public_key.pem", "wb") as file:
        file.write(public_key_data)

    print("[+] RSA-2048 ключи успешно созданы!")


# Загрузка открытого ключа
def load_public_key():
    with open("public_key.pem", "rb") as file:
        public_key = serialization.load_pem_public_key(
            file.read(),
            backend=default_backend()
        )
    return public_key


# Загрузка закрытого ключа
def load_private_key(password):
    with open("private_key.pem", "rb") as file:
        private_key = serialization.load_pem_private_key(
            file.read(),
            password=password.encode(),
            backend=default_backend()
        )
    return private_key
