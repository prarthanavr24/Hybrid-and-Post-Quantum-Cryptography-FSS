import os
import pickle

from cryptography.fernet import Fernet, MultiFernet
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import (
    AESCCM, AESGCM, ChaCha20Poly1305)

import tools
import pqc_module


def readPlainText(filename) -> bytes:
    source_filename = 'files/' + filename
    file = open(source_filename, 'rb')
    raw = b""
    for line in file:
        raw = raw + line
    file.close()
    return raw


def writeEncryptedText(filename, encryptedData: bytes):
    target_filename = 'encrypted/' + filename
    target_file = open(target_filename, 'wb')
    target_file.write(encryptedData)
    target_file.close()


def writeEncryptedKeys(encryptedKeys: bytes):
    target_file = open("raw_data/store_in_me.enc", "wb")
    target_file.write(encryptedKeys)
    target_file.close()


def writePQCEncryptedPackage(package):
    """Write PQC encrypted package to file"""
    with open("raw_data/pqc_store.enc", "wb") as f:
        pickle.dump(package, f)


def rsaKeyPairGeneration():
    private_key = rsa.generate_private_key(
        public_exponent=65537, key_size=2048, backend=default_backend())
    public_key = private_key.public_key()
    return {"private": private_key, "public": public_key}


def RSAAlgo(data: bytes, my_private_key, your_public_key):
    encryptedKeys = my_private_key.encrypt(data)
    encryptedKeys = your_public_key.encrypt(encryptedKeys)
    # All keys stored in store_in_me.enc encrypted with my_private_key as well as your_public_key
    writeEncryptedKeys(encryptedKeys)


# AES in CBC mode with a 128-bit key for encryption; using PKCS7 padding.
def AESAlgo(data: bytes, key: bytes):
    f = Fernet(key)
    secret_data = f.encrypt(data)
    # All keys stored in store_in_me.enc encrypted with key_1
    writeEncryptedKeys(secret_data)


def AESAlgoRotated(filename, key1: bytes, key2: bytes):
    f = MultiFernet([Fernet(key1), Fernet(key2)])
    raw = readPlainText(filename)
    encryptedData = f.encrypt(raw)
    writeEncryptedText(filename, encryptedData)


def ChaChaAlgo(filename, key: bytes, nonce: bytes):
    aad = b"authenticated but unencrypted data"
    chacha = ChaCha20Poly1305(key)

    raw = readPlainText(filename)
    encryptedData = chacha.encrypt(nonce, raw, aad)
    writeEncryptedText(filename, encryptedData)


def AESGCMAlgo(filename, key: bytes, nonce: bytes):
    aad = b"authenticated but unencrypted data"
    aesgcm = AESGCM(key)
    raw = readPlainText(filename)
    encryptedData = aesgcm.encrypt(nonce, raw, aad)
    writeEncryptedText(filename, encryptedData)


def AESCCMAlgo(filename, key: bytes, nonce: bytes):
    aad = b"authenticated but unencrypted data"
    aesccm = AESCCM(key)

    raw = readPlainText(filename)
    encryptedData = aesccm.encrypt(nonce, raw, aad)
    writeEncryptedText(filename, encryptedData)


def PQCHybridAlgo(filename, pqc_keys):
    """Encrypt file using Post-Quantum Cryptography"""
    pqc = pqc_module.PQCHybridCrypto()
    
    raw = readPlainText(filename)
    encrypted_package = pqc.hybrid_encrypt(raw, pqc_keys['pqc_kem_public'])
    
    # Store the encrypted package in a file
    encrypted_filename = 'encrypted/' + filename + '.pqc'
    with open(encrypted_filename, 'wb') as f:
        pickle.dump(encrypted_package, f)


def encrypter():
    tools.empty_folder('key')
    tools.empty_folder('encrypted')
    
    # Generate classical keys
    key_1 = Fernet.generate_key()
    key_1_1 = Fernet.generate_key()
    key_1_2 = Fernet.generate_key()
    key_2 = ChaCha20Poly1305.generate_key()
    key_3 = AESGCM.generate_key(bit_length=128)
    key_4 = AESCCM.generate_key(bit_length=128)
    nonce13 = os.urandom(13)
    nonce12 = os.urandom(12)
    
    # Generate PQC keys
    pqc_keys = pqc_module.generate_pqc_keys()
    
    files = sorted(tools.list_dir('files'))
    for index in range(0, len(files)):
        # Now we have 5 algorithms in rotation (4 classical + 1 PQC)
        if index % 5 == 0:
            AESAlgoRotated(files[index], key_1_1, key_1_2)
        elif index % 5 == 1:
            ChaChaAlgo(files[index], key_2, nonce12)
        elif index % 5 == 2:
            AESGCMAlgo(files[index], key_3, nonce12)
        elif index % 5 == 3:
            AESCCMAlgo(files[index], key_4, nonce13)
        else:  # index % 5 == 4
            PQCHybridAlgo(files[index], pqc_keys)
    
    # Store classical keys
    secret_information = (key_1_1)+b":::::"+(key_1_2)+b":::::"+(key_2) + \
        b":::::"+(key_3)+b":::::"+(key_4)+b":::::" + \
        (nonce12)+b":::::"+(nonce13)  # All the classical keys

    # Encrypting all the classical keys with algo1 using key_1
    AESAlgo(secret_information, key_1)
    
    # Store PQC keys separately
    with open("raw_data/pqc_keys.enc", "wb") as f:
        pickle.dump(pqc_keys, f)
    
    # Create the main key file with both classical and PQC indicators
    main_key_data = {
        'classical_key': key_1,
        'has_pqc': True,
        'version': '2.0'  # Version 2.0 indicates PQC support
    }
    
    with open("./key/Main_Key.pem", "wb") as f:
        pickle.dump(main_key_data, f)
    
    tools.empty_folder('files')
