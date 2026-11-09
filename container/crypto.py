#Соль - 12, Нонс - 16, Ключ - 32, итерации - 100000, мин_парль - 8(+условия)
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def check_password(password):
    if password is not None and password != '':
        len_pass = 0
        num_lets = 0
        num_nums = 0
        has_upper = False
        has_spec = False
        for i in password:
            len_pass += 1
            if i in '0123456789':
                num_nums += 1
            if i.isupper():
                has_upper = True
            if i.lower() in 'abcdefghijkmlnopqrstuvwxyz':
                num_lets += 1
            if i not in '0123456789' and i.lower() not in 'abcdefghijkmlnopqrstuvwxyz':
                has_spec = True
        if has_spec and has_upper and len_pass >= 8 and num_lets >= 4 and num_nums >= 3:
            return password
        if not has_spec:
            raise ValueError('Добавте спецсимволы')
        if not has_upper:
            raise ValueError('Добавте хотя бы 1 заглавную букву')
        if len_pass < 8:
            raise ValueError('Минимальная длина пароля должна быть 8 символов')
        if num_lets < 4:
            raise ValueError('Должно быть минимум 4 буквы')
        if num_nums < 3:
            raise ValueError('Должно быть минимум 4 цифы')
    else:
        raise ValueError('Пароль отстуствует')

def make_key(password, salt, iterations):
    if password != '' and password is not None and salt is not None and len(salt) == 16 and iterations >= 100000:
        password_bytes = password.encode('utf-8')
        #Начало заимстования
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(),
                         length=32,
                         salt=salt,
                         iterations=iterations)
        key = kdf.derive(password_bytes)
        #Конец заимствования
        return key
    if password == '' or password is None:
        raise ValueError('некорректный пароль')
    if salt is None:
        raise ValueError('соль отстутсвует')
    if len(salt) != 16:
        raise ValueError('неверная длина соли')
    if iterations < 100000:
        raise ValueError('Слишком маленькое число итераций')

def crypt_data(data, password):
    strong_password = check_password(password)
    if data is not None and data != b'' and type(data) is bytes and strong_password:
        salt = os.urandom(16)
        nonce = os.urandom(12)
        key = make_key(password, salt, iterations=100000)
        # Начало заимствования
        aesgcm = AESGCM(key)
        encrypted_bytes = aesgcm.encrypt(nonce, data, None)
        # Конец заимствования
        return {'crypted': encrypted_bytes, 'salt': salt, 'nonce': nonce}
    if data is None or data == b'':
        raise ValueError('Отсутствие исходных данных')
    if type(data) is not bytes:
        raise ValueError('Ошибка входных данных - не биты')
    if not strong_password:
        raise ValueError('Слабый пароль или пароль отстутсвтует')
