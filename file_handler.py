import os
import json
import base64

from crypto import encrypt_data, decrypt_data


# Формирование данных для проверки целостности метаданных
def create_aad(version, filename):
    metadata = {
        "version": version,
        "original_filename": filename
    }
    return json.dumps(
        metadata,
        sort_keys=True,
        separators=(",", ":")
    ).encode("utf-8")


# Шифрование файла
def encrypt_file(file_path, public_key):

    # Проверяем существование файла
    if not os.path.isfile(file_path):
        raise FileNotFoundError("Исходный файл не найден!")

    # Получаем имя файла без пути
    filename = os.path.basename(file_path)

    # Читаем содержимое файла
    with open(file_path, "rb") as file:
        data = file.read()

    print("[+] Файл прочитан")

    # Создаём дополнительные аутентифицируемые данные
    version = 1
    aad = create_aad(version, filename)

    # Выполняем гибридное шифрование
    encrypted_data, encrypted_key, nonce = encrypt_data(
        data,
        public_key,
        aad
    )

    print("[+] Данные зашифрованы")

    # Формируем контейнер
    container = {
        "version": version,
        "original_filename": filename,
        "encrypted_key": base64.b64encode(encrypted_key).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(encrypted_data).decode("ascii")
    }

    # Сохраняем контейнер в JSON
    output_path = file_path + ".rsa"

    with open(output_path, "w", encoding="utf-8") as file:
        json.dump(container, file, indent=4)

    print(f"[+] Зашифрованный файл сохранён: {output_path}")

    return output_path


# Расшифрование файла
def decrypt_file(file_path, private_key, output_dir=None):

    # Проверяем существование контейнера
    if not os.path.isfile(file_path):
        raise FileNotFoundError("Зашифрованный файл не найден!")

    # Читаем контейнер
    with open(file_path, "r", encoding="utf-8") as file:
        container = json.load(file)

    # Проверяем версию формата
    if container.get("version") != 1:
        raise ValueError("Неподдерживаемая версия контейнера!")

    # Получаем имя исходного файла
    filename = container["original_filename"]

    # Не допускаем использование путей из контейнера
    if (
        not isinstance(filename, str)
        or not filename
        or filename in (".", "..")
        or "/" in filename
        or "\\" in filename
    ):
        raise ValueError("Некорректное имя файла в контейнере!")

    # Декодируем Base64
    encrypted_key = base64.b64decode(
        container["encrypted_key"],
        validate=True
    )
    nonce = base64.b64decode(
        container["nonce"],
        validate=True
    )
    encrypted_data = base64.b64decode(
        container["ciphertext"],
        validate=True
    )

    # Проверяем длину nonce для AES-GCM
    if len(nonce) != 12:
        raise ValueError("Некорректный nonce!")

    # Восстанавливаем AAD
    aad = create_aad(
        container["version"],
        filename
    )

    # Расшифровываем данные
    decrypted_data = decrypt_data(
        encrypted_data,
        encrypted_key,
        nonce,
        private_key,
        aad
    )

    print("[+] Данные успешно расшифрованы")

    # Выбираем папку для сохранения
    if output_dir is None:
        output_dir = os.path.dirname(os.path.abspath(file_path))

    os.makedirs(output_dir, exist_ok=True)

    # Создаём имя выходного файла
    output_path = os.path.join(
        output_dir,
        "decrypted_" + filename
    )

    # Сохраняем восстановленный файл
    with open(output_path, "wb") as file:
        file.write(decrypted_data)

    print(f"[+] Исходный файл восстановлен: {output_path}")

    return output_path
