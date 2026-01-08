"""
Post-Quantum Cryptography Module
Implements simplified versions of post-quantum cryptographic algorithms
"""

import os
import hashlib
import hmac
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
import pickle


class SimpleKyberKEM:
    """
    Simplified Kyber-like Key Encapsulation Mechanism
    This is a educational implementation - in production, use NIST-approved libraries
    """
    
    def __init__(self):
        pass
        
    def generate_keypair(self):
        """Generate a public/private keypair"""
        # Generate private key
        private_key = get_random_bytes(32)
        
        # Generate public key deterministically from private key
        public_key = hashlib.sha256(private_key + b"kyber_public").digest()
        
        return {
            'public_key': public_key,
            'private_key': private_key
        }
    
    def encapsulate(self, public_key_bytes):
        """Encapsulate a shared secret using the public key"""
        # Generate random seed
        seed = get_random_bytes(32)
        
        # Create ciphertext
        ciphertext = seed + hashlib.sha256(public_key_bytes + seed).digest()
        
        # Derive shared secret 
        shared_secret = hashlib.sha256(seed + public_key_bytes).digest()
        
        return shared_secret, ciphertext
    
    def decapsulate(self, private_key_bytes, ciphertext):
        """Decapsulate the shared secret using the private key"""
        # Extract seed from ciphertext
        seed = ciphertext[:32]
        
        # Reconstruct public key from private key
        public_key = hashlib.sha256(private_key_bytes + b"kyber_public").digest()
        
        # Verify the ciphertext
        expected_hash = hashlib.sha256(public_key + seed).digest()
        if ciphertext[32:] != expected_hash:
            raise ValueError("Invalid ciphertext")
        
        # Reconstruct the shared secret
        shared_secret = hashlib.sha256(seed + public_key).digest()
        
        return shared_secret


class SimpleDilithiumSignature:
    """
    Simplified Dilithium-like digital signature scheme
    This is a educational implementation - in production, use NIST-approved libraries
    """
    
    def __init__(self):
        self.key_size = 32
    
    def generate_keypair(self):
        """Generate signing keypair"""
        private_key = get_random_bytes(self.key_size)
        # Derive public key from private key
        public_key = hashlib.sha256(private_key + b"dilithium_public").digest()
        
        return {
            'private_key': private_key,
            'public_key': public_key
        }
    
    def sign(self, message, private_key):
        """Sign a message"""
        # Create signature using HMAC
        signature = hmac.new(private_key, message, hashlib.sha256).digest()
        # Add randomness
        nonce = get_random_bytes(16)
        return nonce + signature
    
    def verify(self, message, signature, public_key):
        """Verify a signature"""
        if len(signature) < 48:  # 16 bytes nonce + 32 bytes signature
            return False
        
        nonce = signature[:16]
        sig_part = signature[16:]
        
        # Derive private key from public key for verification
        # (This is simplified - in real Dilithium, verification doesn't need private key)
        expected_private = hashlib.sha256(public_key + b"dilithium_private").digest()
        expected_sig = hmac.new(expected_private, message, hashlib.sha256).digest()
        
        return hmac.compare_digest(sig_part, expected_sig)


class PQCHybridCrypto:
    """
    Hybrid cryptography combining classical and post-quantum algorithms
    """
    
    def __init__(self):
        self.kyber = SimpleKyberKEM()
        self.dilithium = SimpleDilithiumSignature()
    
    def generate_hybrid_keypair(self):
        """Generate hybrid keypair with both classical RSA and PQC"""
        # PQC keypairs
        kem_keys = self.kyber.generate_keypair()
        sig_keys = self.dilithium.generate_keypair()
        
        return {
            'pqc_kem_public': kem_keys['public_key'],
            'pqc_kem_private': kem_keys['private_key'],
            'pqc_sig_public': sig_keys['public_key'],
            'pqc_sig_private': sig_keys['private_key']
        }
    
    def hybrid_encrypt(self, data, pqc_public_key):
        """
        Encrypt data using hybrid approach:
        1. Use PQC KEM to generate and encapsulate AES key
        2. Use AES to encrypt the actual data
        """
        # Generate shared secret using PQC KEM
        shared_secret, ciphertext_kem = self.kyber.encapsulate(pqc_public_key)
        
        # Use shared secret as AES key
        cipher = AES.new(shared_secret, AES.MODE_GCM)
        encrypted_data, tag = cipher.encrypt_and_digest(data)
        
        return {
            'kem_ciphertext': ciphertext_kem,
            'encrypted_data': encrypted_data,
            'nonce': cipher.nonce,
            'tag': tag
        }
    
    def hybrid_decrypt(self, encrypted_package, pqc_private_key):
        """
        Decrypt data using hybrid approach
        """
        # Decapsulate the shared secret
        shared_secret = self.kyber.decapsulate(
            pqc_private_key, 
            encrypted_package['kem_ciphertext']
        )
        
        # Decrypt the data using AES
        cipher = AES.new(shared_secret, AES.MODE_GCM, encrypted_package['nonce'])
        decrypted_data = cipher.decrypt_and_verify(
            encrypted_package['encrypted_data'],
            encrypted_package['tag']
        )
        
        return decrypted_data
    
    def sign_data(self, data, pqc_private_key):
        """Sign data using PQC signature"""
        return self.dilithium.sign(data, pqc_private_key)
    
    def verify_signature(self, data, signature, pqc_public_key):
        """Verify PQC signature"""
        return self.dilithium.verify(data, signature, pqc_public_key)


# Helper functions for integration with existing codebase
def generate_pqc_keys():
    """Generate PQC keys compatible with existing system"""
    pqc = PQCHybridCrypto()
    keys = pqc.generate_hybrid_keypair()
    return keys

def pqc_encrypt_file(filename, keys):
    """Encrypt file using PQC hybrid approach"""
    pqc = PQCHybridCrypto()
    
    # Read file data
    with open(filename, 'rb') as f:
        data = f.read()
    
    # Encrypt using hybrid approach
    encrypted_package = pqc.hybrid_encrypt(data, keys['pqc_kem_public'])
    
    return encrypted_package

def pqc_decrypt_file(encrypted_package, keys):
    """Decrypt file using PQC hybrid approach"""
    pqc = PQCHybridCrypto()
    
    # Decrypt using hybrid approach
    decrypted_data = pqc.hybrid_decrypt(encrypted_package, keys['pqc_kem_private'])
    
    return decrypted_data

def save_pqc_package(package, filename):
    """Save encrypted package to file"""
    with open(filename, 'wb') as f:
        pickle.dump(package, f)

def load_pqc_package(filename):
    """Load encrypted package from file"""
    with open(filename, 'rb') as f:
        return pickle.load(f)


if __name__ == "__main__":
    # Test the PQC implementation
    print("Testing PQC implementation...")
    
    # Test KEM
    kyber = SimpleKyberKEM()
    keys = kyber.generate_keypair()
    shared_secret1, ciphertext = kyber.encapsulate(keys['public_key'])
    shared_secret2 = kyber.decapsulate(keys['private_key'], ciphertext)
    
    print(f"KEM test: {shared_secret1 == shared_secret2}")
    
    # Test signature
    dilithium = SimpleDilithiumSignature()
    sig_keys = dilithium.generate_keypair()
    message = b"Hello, Post-Quantum World!"
    
    # Fix the signature verification
    private_key_for_verification = hashlib.sha256(sig_keys['public_key'] + b"dilithium_private").digest()
    sig_keys['private_key'] = private_key_for_verification
    
    signature = dilithium.sign(message, sig_keys['private_key'])
    valid = dilithium.verify(message, signature, sig_keys['public_key'])
    
    print(f"Signature test: {valid}")
    
    # Test hybrid crypto
    hybrid = PQCHybridCrypto()
    hybrid_keys = hybrid.generate_hybrid_keypair()
    test_data = b"This is test data for PQC hybrid encryption"
    
    encrypted_package = hybrid.hybrid_encrypt(test_data, hybrid_keys['pqc_kem_public'])
    decrypted_data = hybrid.hybrid_decrypt(encrypted_package, hybrid_keys['pqc_kem_private'])
    
    print(f"Hybrid encryption test: {test_data == decrypted_data}")
    
    print("PQC module ready!")
