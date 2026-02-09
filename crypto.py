
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
import hashlib

def derive_key(key):
    return hashlib.sha256(key.encode()).digest()

def encrypt_file(input_path, key, output_path):
    cipher = AES.new(derive_key(key), AES.MODE_CBC)
    with open(input_path, "rb") as f:
        data = f.read()
    encrypted = cipher.iv + cipher.encrypt(pad(data, AES.block_size))
    with open(output_path, "wb") as f:
        f.write(encrypted)

def decrypt_file(input_path, key, output_path):
    with open(input_path, "rb") as f:
        iv = f.read(16)
        encrypted_data = f.read()
    cipher = AES.new(derive_key(key), AES.MODE_CBC, iv)
    decrypted = unpad(cipher.decrypt(encrypted_data), AES.block_size)
    with open(output_path, "wb") as f:
        f.write(decrypted)

