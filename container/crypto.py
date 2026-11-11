import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag


def check_not_none(value):
    if value is None:
        return False
    if isinstance(value, str):
        return value != ''
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return True
    if isinstance(value, bytes):
        return value != b''
    return False


def check_password(password):
    if not check_not_none(password):
        raise ValueError('Пароль отстуствует')
    if not isinstance(password, str):
        raise TypeError('Пароль не строка')
    num_lets = 0
    num_nums = 0
    has_upper = False
    has_spec = False
    for i in password:
        if i.isdigit():
            num_nums += 1
        if i.isupper():
            has_upper = True
        if i.isalpha():
            num_lets += 1
        if not i.isdigit() and not i.isalpha():
            has_spec = True
    if len(password) < 8:
        raise ValueError('Минимальная длина пароля должна быть 8 символов')
    if not has_spec:
        raise ValueError('Добавте спецсимволы')
    if not has_upper:
        raise ValueError('Добавте хотя бы 1 заглавную букву')
    if num_lets < 4:
        raise ValueError('Должно быть минимум 4 буквы')
    if num_nums < 3:
        raise ValueError('Должно быть минимум 3 цифы')
    return password


def make_key(password, salt, iterations):
    if not check_not_none(password):
        raise ValueError('некорректный пароль')
    if not check_not_none(salt):
        raise ValueError('соль отстутсвует')
    if not isinstance(password, str):
        raise TypeError('Ошибка формата пароля')
    if not isinstance(salt, bytes):
        raise TypeError('Ошибка формата Соль')
    if not isinstance(iterations, int):
        raise TypeError('Ошибка формата итераций')
    if len(salt) != 16:
        raise ValueError('неверная длина соли')
    if iterations < 100000:
        raise ValueError('Слишком маленькое число итераций')
    password_bytes = password.encode('utf-8')
    # Начало заимствования
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(),
                     length=32,
                     salt=salt,
                     iterations=iterations)
    key = kdf.derive(password_bytes)
    # Конец заимствования
    return key


def crypt_data(data, password):
    if not check_not_none(data):
        raise ValueError('Отсутствие исходных данных')
    if not isinstance(data, bytes):
        raise TypeError('Ошибка входных данных - не байты')
    strong_password = check_password(password)
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = make_key(strong_password, salt, iterations=100000)
    # Начало заимствования
    aesgcm = AESGCM(key)
    encrypted_bytes = aesgcm.encrypt(nonce, data, None)
    # Конец заимствования
    return {'crypted': encrypted_bytes, 'salt': salt, 'nonce': nonce}


def decrypt_data(encrypted_data, password, salt, nonce):
    try:
        if not check_not_none(encrypted_data):
            raise ValueError('Отсутствие исходных данных')
        if not check_not_none(nonce):
            raise ValueError('Нонс отсутсвует')
        if not isinstance(encrypted_data, bytes):
            raise TypeError('Ошибка входных данных - не байты')
        if not isinstance(nonce, bytes):
            raise TypeError('Ошибка Нонс - не байты')
        if len(nonce) != 12:
            raise ValueError('Ошибка Нонс')
        if len(encrypted_data) < 16:
            raise ValueError('Ошибка длинны исходных данных')
        key = make_key(password, salt, iterations=100000)
        # Начало заимствования
        aesgcm = AESGCM(key)
        decrypted_bytes = aesgcm.decrypt(nonce, encrypted_data, None)
        # Конец заимствования
        return decrypted_bytes
    except InvalidTag:
        raise ValueError('Неверный пароль или пароль отсутствует')

#def который вместо raise Errors
#def pudding(2 функции)
#def pack/unpack - словарь в строку байтов? Возможно это к Кириллу
