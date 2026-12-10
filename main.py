import os

from cryptography.exceptions import InvalidTag
from cryptography.exceptions import InvalidKey
from keys import generate_keys, load_public_key, load_private_key
from file_handler import encrypt_file, decrypt_file


def show_menu():
    print("\n" + "=" * 50)
    print("              RSA ENCRYPTION TOOL")
    print("=" * 50)
    print()
    print("  [1] Генерация RSA-2048 ключей")
    print("  [2] Шифрование файла")
    print("  [3] Расшифрование файла")
    print("  [4] Проверка наличия ключей")
    print("  [5] Выход")
    print()
    print("=" * 50)


def generate_keys_menu():
    print("\n========== ГЕНЕРАЦИЯ КЛЮЧЕЙ ==========")

    if os.path.exists("private_key.pem") or os.path.exists("public_key.pem"):
        answer = input(
            "Ключи уже существуют. Перезаписать их? (y/n): "
        ).strip().lower()

        if answer != "y":
            print("Генерация отменена")
            return

    password = input("Придумайте пароль для закрытого ключа: ")
    confirm_password = input("Повторите пароль: ")

    if not password:
        print("Пароль не может быть пустым")
        return

    if password != confirm_password:
        print("Пароли не совпадают")
        return

    print("Начинаем генерацию RSA-2048...")
    generate_keys(password)
    print("Генерация завершена!")


def encrypt_file_menu():
    print("\n========== ШИФРОВАНИЕ ФАЙЛА ==========")

    file_path = input("Введите путь к файлу: ").strip().strip('"')

    try:
        public_key = load_public_key()

        encrypted_path = encrypt_file(
            file_path,
            public_key
        )
        print("\nШифрование завершено!")
        print("Результат:", encrypted_path)

    except FileNotFoundError as error:
        print("[ERROR]", error)
    except Exception as error:
        print("Не удалось зашифровать файл:", error)


def decrypt_file_menu():
    print("\n========== РАСШИФРОВАНИЕ ФАЙЛА ==========")

    file_path = input("Введите путь к файлу .rsa: ").strip().strip('"')

    try:
        password = input("Введите пароль закрытого ключа: ")

        print("Загружаем закрытый ключ...")
        private_key = load_private_key(password)
        print("Закрытый ключ успешно загружен!")

        decrypted_path = decrypt_file(
            file_path,
            private_key
        )
        print("\nРасшифрование завершено!")
        print("Результат:", decrypted_path)

    except FileNotFoundError as error:
        print("[ERROR]", error)
    except (ValueError, InvalidKey):
        print("Неверный пароль или повреждённый ключ.")
    except InvalidTag:
        print("Проверка целостности не пройдена!")
        print("Контейнер повреждён или данные изменены.")
    except Exception as error:
        print("Не удалось расшифровать файл:", error)


def check_keys():
    print("\n========== ПРОВЕРКА КЛЮЧЕЙ ==========")

    private_exists = os.path.isfile("private_key.pem")
    public_exists = os.path.isfile("public_key.pem")

    if public_exists:
        print("Открытый ключ найден.")
    else:
        print("Открытый ключ отсутствует.")

    if private_exists:
        print("Закрытый ключ найден.")
    else:
        print("Закрытый ключ отсутствует.")

    if private_exists and public_exists:
        print("\nПара файлов ключей присутствует.")
    else:
        print("\nДля работы программы необходимы оба ключа.")


def main():

    while True:
        show_menu()
        choice = input("Выберите действие: ").strip()

        if choice == "1":
            generate_keys_menu()
        elif choice == "2":
            encrypt_file_menu()
        elif choice == "3":
            decrypt_file_menu()
        elif choice == "4":
            check_keys()
        elif choice == "5":
            print("\nПрограмма завершена.")
            break
        else:
            print("\nНеверный пункт меню!")

if __name__ == "__main__":
    main()
