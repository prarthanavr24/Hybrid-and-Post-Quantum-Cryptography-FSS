from cryptography.fernet import Fernet, MultiFernet
from cryptography.hazmat.primitives.ciphers.aead import (AESCCM, AESGCM,
                                                         ChaCha20Poly1305)
import pickle

import tools
import pqc_module


def readEncryptedKeys():
    target_file = open("raw_data/store_in_me.enc", "rb")
    encryptedKeys = b""
    for line in target_file:
        encryptedKeys = encryptedKeys + line
    target_file.close()
    return encryptedKeys


def readEncryptedText(filename):
    source_filename = 'encrypted/' + filename
    file = open(source_filename, 'rb')
    encryptedText = b""
    for line in file:
        encryptedText = encryptedText + line
    file.close()
    return encryptedText


def writePlainText(filename, plainText):
    target_filename = 'files/' + filename
    target_file = open(target_filename, 'wb')
    target_file.write(plainText)
    target_file.close()


def AESAlgo(key):
    f = Fernet(key)
    encryptedKeys = readEncryptedKeys()
    secret_data = f.decrypt(encryptedKeys)
    return secret_data


def AESAlgoRotated(filename, key1, key2):
    f = MultiFernet([Fernet(key1), Fernet(key2)])
    encryptedText = readEncryptedText(filename)
    plainText = f.decrypt(encryptedText)
    writePlainText(filename, plainText)


def ChaChaAlgo(filename, key, nonce):
    aad = b"authenticated but unencrypted data"
    chacha = ChaCha20Poly1305(key)
    encryptedText = readEncryptedText(filename)
    plainText = chacha.decrypt(nonce, encryptedText, aad)
    writePlainText(filename, plainText)


def AESGCMAlgo(filename, key, nonce):
    aad = b"authenticated but unencrypted data"
    aesgcm = AESGCM(key)
    encryptedText = readEncryptedText(filename)
    plainText = aesgcm.decrypt(nonce, encryptedText, aad)
    writePlainText(filename, plainText)


def AESCCMAlgo(filename, key, nonce):
    aad = b"authenticated but unencrypted data"
    aesccm = AESCCM(key)
    encryptedText = readEncryptedText(filename)
    plainText = aesccm.decrypt(nonce, encryptedText, aad)
    writePlainText(filename, plainText)


def PQCHybridAlgo(filename, pqc_keys):
    """Decrypt file using Post-Quantum Cryptography"""
    pqc = pqc_module.PQCHybridCrypto()
    
    # Read the encrypted package
    encrypted_filename = 'encrypted/' + filename + '.pqc'
    with open(encrypted_filename, 'rb') as f:
        encrypted_package = pickle.load(f)
    
    # Decrypt using hybrid approach
    plainText = pqc.hybrid_decrypt(encrypted_package, pqc_keys['pqc_kem_private'])
    writePlainText(filename, plainText)


def decrypter():
    tools.empty_folder('files')
    
    # Read the main key file
    list_directory = tools.list_dir('key')
    filename = './key/' + list_directory[0]
    
    with open(filename, "rb") as f:
        try:
            # Try to load as new format (with PQC support)
            main_key_data = pickle.load(f)
            if isinstance(main_key_data, dict) and 'version' in main_key_data:
                # New format with PQC support
                key_1 = main_key_data['classical_key']
                has_pqc = main_key_data.get('has_pqc', False)
            else:
                # Fallback to old format
                key_1 = main_key_data
                has_pqc = False
        except (pickle.UnpicklingError, EOFError):
            # Old format - read as bytes
            f.seek(0)
            key_1 = f.read()
            has_pqc = False
    
    # Decrypt classical keys
    secret_information = AESAlgo(key_1)
    list_information = secret_information.split(b':::::')  
    key_1_1 = list_information[0]
    key_1_2 = list_information[1]
    key_2 = list_information[2]
    key_3 = list_information[3]
    key_4 = list_information[4]
    nonce12 = list_information[5]
    nonce13 = list_information[6]
    
    # Load PQC keys if available
    pqc_keys = None
    if has_pqc:
        try:
            with open("raw_data/pqc_keys.enc", "rb") as f:
                pqc_keys = pickle.load(f)
        except FileNotFoundError:
            print("Warning: PQC keys not found, skipping PQC encrypted files")
            has_pqc = False
    
    files = sorted(tools.list_dir('encrypted'))
    
    # Separate PQC files from classical files
    pqc_files = [f for f in files if f.endswith('.pqc')]
    classical_files = [f for f in files if not f.endswith('.pqc')]
    
    # Decrypt classical files
    for index, file in enumerate(classical_files):
        if index % 4 == 0:
            AESAlgoRotated(file, key_1_1, key_1_2)
        elif index % 4 == 1:
            ChaChaAlgo(file, key_2, nonce12)
        elif index % 4 == 2:
            AESGCMAlgo(file, key_3, nonce12)
        else:
            AESCCMAlgo(file, key_4, nonce13)
    
    # Decrypt PQC files
    if has_pqc and pqc_keys:
        for pqc_file in pqc_files:
            # Remove .pqc extension to get original filename
            original_filename = pqc_file[:-4]
            PQCHybridAlgo(original_filename, pqc_keys)
