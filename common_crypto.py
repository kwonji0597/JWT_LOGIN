"""
공통 암호화 모듈
────────────────────────────────────────
AES-256-GCM 방식으로 데이터를 안전하게 암호화/복호화하기 위한 유틸리티입니다.
GIVC → chatGIVC PRO 구간에서 JWT 토큰을 암호화하는 데 사용됩니다.
"""

import os, base64
from dotenv import load_dotenv

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
load_dotenv() 


# ✅ 데모용 AES256 키 (운영에서는 환경변수나 Secret Vault 사용)
AES256_KEY = os.environ["AES256_KEY"].encode()

def aes_gcm_encrypt(plaintext: bytes) -> dict:
    """
    AES-256-GCM 암호화 수행
    - 입력: 평문(bytes)
    - 출력: {iv, ciphertext, tag} (모두 Base64 인코딩)
    """
    if len(AES256_KEY) != 32:
        raise ValueError("AES256_KEY must be 32 bytes (256bit)")

    # GCM 모드에서는 12바이트 nonce(iv)를 사용하는 것이 표준
    iv = get_random_bytes(12)
    cipher = AES.new(AES256_KEY, AES.MODE_GCM, nonce=iv)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)

    return {
        "iv": base64.b64encode(iv).decode(),
        "ciphertext": base64.b64encode(ciphertext).decode(),
        "tag": base64.b64encode(tag).decode(),
    }

def aes_gcm_decrypt(iv_b64: str, ciphertext_b64: str, tag_b64: str) -> bytes:
    """
    AES-256-GCM 복호화 수행
    - 입력: Base64 인코딩된 iv, ciphertext, tag
    - 출력: 평문(bytes)
    """
    iv = base64.b64decode(iv_b64)
    ciphertext = base64.b64decode(ciphertext_b64)
    tag = base64.b64decode(tag_b64)
    cipher = AES.new(AES256_KEY, AES.MODE_GCM, nonce=iv)
    plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    return plaintext
