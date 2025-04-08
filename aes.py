from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
import hashlib

def format_key(key):
    """Ensure the key is 32 bytes using SHA256."""
    return hashlib.sha256(key.encode()).digest()

def encrypt(input_bytes, key):
    key = format_key(key)
    cipher = AES.new(key, AES.MODE_CBC)
    ciphertext = cipher.iv + cipher.encrypt(pad(input_bytes, AES.block_size))
    return ciphertext

def decrypt(ciphertext, key):
    key = format_key(key)
    iv = ciphertext[:AES.block_size]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    plaintext = unpad(cipher.decrypt(ciphertext[AES.block_size:]), AES.block_size)
    return plaintext
