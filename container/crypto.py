import os

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


#Все комментарии сугубо для меня и булут удалены по завершению работы и отправки
#Тех часть - вспомогательные функции
def max_data_size(data):
    #max_data_size <= 2**31 - 1024 bytes
    pass


def check_not_none(value):
    if value is None:
        return False
    if isinstance(value, str) and len(value) == 0:
        return False
    if isinstance(value, bytes) and len(value) == 0:
        return False
    return True


def check_bytes(value, exact_len=None, min_len=None):
    if not check_not_none(value):
        raise ValueError('Параметр отстуствует')
    if not isinstance(value, bytes):
        raise TypeError('Ошибка формата параметра')
    if exact_len is not None and len(value) != exact_len:
        raise ValueError('Параметр имеет некорректную длинну')
    if min_len is not None and len(value) < min_len:
        raise ValueError('Параметр меньше необходимой длинны')
    return True


def check_int(value, min_val=None):
    if not check_not_none(value):
        raise ValueError('Параметр отстуствует')
    if not isinstance(value, int):
        raise TypeError('Параметр не число')
    if min_val is not None and value < min_val:
        raise ValueError('Параметр меньше необходимого значения')
    return True


#Сия хуйня для параноида должна усложнится(например в 2 раза)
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
    return True


#Начало шифрования
#make_key
def fast_make_key(password, salt, iterations):
    if not check_not_none(password):
        raise ValueError('Пароль отстустрвует')
    if not isinstance(password, str):
        raise TypeError('Ошибка формата пароля')
    check_bytes(salt, exact_len=16)
    check_int(iterations, min_val=300000)
    password_bytes = password.encode('utf-8')
    # Начало заимтсования - cryptography.io
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(),
                     length=32,
                     salt=salt,
                     iterations=iterations)
    key = kdf.derive(password_bytes)
    # Конец заимствования
    return key


# Раньше алгоритм был другой, поэтому возможно остались косяки, я не до конца кончил с argon2id
def normal_make_key(password, salt):
    if not check_not_none(password):
        raise ValueError('Пароль отстустрвует')
    if not isinstance(password, str):
        raise TypeError('Ошибка формата пароля')
    check_bytes(salt, exact_len=16)
    password_bytes = password.encode('utf-8')
    # Начало заимтсования - cryptography.io
    kdf = Argon2id(
        salt=salt,
        length=32,
        iterations=1,
        lanes=4,
        memory_cost=64 * 1024,
        ad=None,
        secret=None,
    )
    # Конец заимствования
    key = kdf.derive(password_bytes)
    return key


#Сия херня работает криво - она имеет уязвимость. Возможно пофикшу потом другой библиотекой
#Короч пока я тут оставил secret как раз для keyfile,возможно это ошибочная идея и придется переделывать
#На данный момент байты keyfile пойдут как secret для этого kdf, возможно потом переделаю и пойдет иначе
def paranoid_make_key(password, salt, secret):
    if not check_not_none(password):
        raise ValueError('Пароль отстустрвует')
    if not isinstance(password, str):
        raise TypeError('Ошибка формата пароля')
    check_bytes(salt, exact_len=16)
    password_bytes = password.encode('utf-8')
    # Начало заимтсования - cryptography.io
    kdf = Argon2id(
        salt=salt,
        length=32,
        iterations=5,
        lanes=4,
        memory_cost=512 * 1024,
        ad=None,
        secret=secret,
    )
    # Конец заимствования
    key = kdf.derive(password_bytes)
    return key


#шифрование
def fast_crypt_data(data, password):
    check_bytes(data, min_len=1)
    check_password(password)
    salt = os.urandom(16)
    key = fast_make_key(password, salt, iterations=300000)
    chacha = ChaCha20Poly1305(key)
    nonce = os.urandom(12)
    encrypted_bytes = chacha.encrypt(nonce, data, None)
    return {'crypted': encrypted_bytes, 'salt': salt, 'nonce': nonce}


def normal_crypt_data(data, password):
    check_bytes(data, min_len=1)
    check_password(password)
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = normal_make_key(password, salt=salt)
    aesgcm = AESGCM(key)
    encrypted_bytes = aesgcm.encrypt(nonce, data, None)
    return {'crypted': encrypted_bytes, 'salt': salt, 'nonce': nonce}


def paranoid_crypt_data(data, password, secret):
    check_bytes(data, min_len=1)
    check_password(password)
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = paranoid_make_key(password, salt=salt, secret=secret)
    aesgcm = AESGCM(key)
    encrypted_bytes = aesgcm.encrypt(nonce, data, None)
    return {'crypted': encrypted_bytes, 'salt': salt, 'nonce': nonce}


#дешифрование
def fast_decrypt_data(encrypted_data, password, salt, nonce):
    try:
        check_bytes(encrypted_data, min_len=17)
        check_bytes(nonce, exact_len=12)
        key = fast_make_key(password, salt, iterations=300000)
        chacha = ChaCha20Poly1305(key)
        decrypted_bytes = chacha.decrypt(nonce, encrypted_data, None)
        return decrypted_bytes
    except InvalidTag:
        raise ValueError('Некорректные данные или данные повреждены')


def normal_decrypt_data(encrypted_data, password, salt, nonce):
    try:
        check_bytes(encrypted_data, min_len=17)
        check_bytes(nonce, exact_len=12)
        key = normal_make_key(password, salt)
        aesgcm = AESGCM(key)
        decrypted_bytes = aesgcm.decrypt(nonce, encrypted_data, None)
        return decrypted_bytes
    except InvalidTag:
        raise ValueError('Некорректные данные или данные повреждены')


def paranoid_decrypt_data(encrypted_data, password, salt, nonce, secret, ):
    try:
        check_bytes(encrypted_data, min_len=17)
        check_bytes(nonce, exact_len=12)
        key = paranoid_make_key(password, salt, secret)
        aesgcm = AESGCM(key)
        decrypted_bytes = aesgcm.decrypt(nonce, encrypted_data, None)
        return decrypted_bytes
    except InvalidTag:
        raise ValueError('Некорректные данные или данные повреждены')


#(рас)скрытие размера данных, level_paranoid
def hide_len(data):
    check_bytes(data, min_len=1)
    trash_len = int.from_bytes(os.urandom(1), 'big')
    trash = os.urandom(trash_len)
    len_data_bytes = len(data).to_bytes(4, byteorder='big')
    return len_data_bytes + data + trash


def de_hide_len(hid_len_data):
    check_bytes(hid_len_data, min_len=5)
    len_data = int.from_bytes(hid_len_data[:4], byteorder='big')
    if len_data < 1 or len_data > len(hid_len_data) - 4:
        raise ValueError('Неверная длинна байтов - данные повреждены')
    return hid_len_data[4:4 + len_data]