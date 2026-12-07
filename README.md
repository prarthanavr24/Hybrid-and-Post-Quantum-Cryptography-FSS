Full Project Report: Click Final_Year_Major_Project_Report- File Storage System using Hybrid and PQC.pdf above to view the final year project report # File Storage Using Hybrid + Post-Quantum Cryptography
## Frontend - ![React](https://img.shields.io/badge/react-%2320232a.svg?style=for-the-badge&logo=react&logoColor=%2361DAFB)![JavaScript](https://img.shields.io/badge/javascript-%23323330.svg?style=for-the-badge&logo=javascript&logoColor=%23F7DF1E)![HTML5](https://img.shields.io/badge/html5-%23E34F26.svg?style=for-the-badge&logo=html5&logoColor=white)![CSS3](https://img.shields.io/badge/css3-%231572B6.svg?style=for-the-badge&logo=css3&logoColor=white)

## Backend - [![Python](https://img.shields.io/badge/python-3670A0?style=for-the-badge&logo=python&logoColor=ffdd54)![Flask](https://img.shields.io/badge/flask-%23000.svg?style=for-the-badge&logo=flask&logoColor=white)](http://forthebadge.com)

## About 
#### The aim of the project is to create a quantum-resistant encrypted and secured file storage system to transfer files between users in remote locations. This system encrypts files using both classical and post-quantum cryptographic algorithms, providing security against both current and future quantum computing threats. Files are encrypted using a hybrid approach that combines proven classical algorithms with cutting-edge post-quantum cryptography.

### 🚀 Version 2.0 Features
- **Post-Quantum Cryptography**: Implements Kyber-like KEM and Dilithium-like signatures
- **Hybrid Security**: Combines classical (AES, ChaCha20) with quantum-resistant algorithms
- **Enhanced UI**: Modern interface with progress indicators and better user experience
- **Future-Proof**: Protection against quantum computing threats

 ![image](https://user-images.githubusercontent.com/84393721/200160165-65d3b29b-41d8-4008-afaa-ac7376d8eb07.png)

# Table of contents
- [Installation](#installation)
- [Methodology](#methodology)
- [License](#license)

# Installation

Libraries Used:

1. Flask 2.2.2
2. werkzeug
3. Cryptography 2.9.2
4. PyCryptodome (AES implementations)
5. NumPy (Mathematical operations for PQC)
6. Custom PQC Module (Kyber-KEM + Dilithium signatures)

Step 1: Install Requirements</br>
`pip install -r requirements.txt`</br>

Step 2: Run the application</br>
`python3 app.py` or try `python app.py`</br>

Step 3: Visit the localhost on your browser</br>
![image](https://user-images.githubusercontent.com/84393721/200166731-711f49fb-20a4-466f-a074-7b0dc84488c3.png)


# Methodology

To achieve quantum-resistant security, the following methodology happens on sender side:</br>

1. Load the file on the server. It can be any type of file.</br>
2. Dividing the uploaded file into N parts depending on the fixed block size.</br>
3. Encrypting sub-files using hybrid cryptographic algorithms in round-robin fashion:
   - **AES with MultiFernet** (Classical)
   - **ChaCha20-Poly1305** (Classical)
   - **AES-GCM** (Classical)
   - **AES-CCM** (Classical)
   - **Kyber-KEM + AES-GCM** (Post-Quantum Hybrid)
4. Classical algorithm keys are encrypted using AES and stored securely.</br>
5. Post-quantum keys are generated and stored separately using PQC key encapsulation.</br>
6. A hybrid key file (.pem) contains both classical and PQC key information.</br>

After the above steps on the sender side, you will have N files which are in encrypted form which are stored on the server and a key which is downloaded as public key for decrypting the file and downloading it.</br>

To restore the file:</br>

1. Load the hybrid key (.pem file) on the server. Ask it from your sender.</br>
2. System automatically detects if PQC algorithms were used (Version 2.0+ keys).</br>
3. Decrypt classical algorithm keys using AES.</br>
4. Load post-quantum keys and initialize PQC decryption modules.</br>
5. Decrypt all N subfiles using the same algorithms that encrypted them:</br>
   - Classical files: AES, ChaCha20, AES-GCM, AES-CCM
   - PQC files: Kyber-KEM decapsulation + AES-GCM decryption
6. Combine all subfiles to form the original file and provide for download.</br>
![image](https://user-images.githubusercontent.com/84393721/200167780-0753d9e1-dca1-46f7-8f82-117ec4bf76da.png)
![image](https://user-images.githubusercontent.com/84393721/200167160-407095ee-f195-453a-af13-1f0f3560b529.png)
![image](https://user-images.githubusercontent.com/84393721/200167619-55af5480-a480-4e4e-a356-a2009311b910.png)



## 🔒 Security Algorithms

### Classical Cryptography
- **AES-256** with Fernet (Symmetric encryption)
- **ChaCha20-Poly1305** (Authenticated stream cipher)
- **AES-GCM** (Galois/Counter Mode)
- **AES-CCM** (Counter with CBC-MAC)

### Post-Quantum Cryptography
- **Kyber-KEM** (Key Encapsulation Mechanism)
- **Dilithium Signatures** (Digital signatures)
- **Hybrid AES-GCM** (PQC + Classical combination)

### How to Run
```bash
# Install dependencies
pip install -r requirements.txt

# Run the application
python3 app.py

# Visit http://127.0.0.1:8000 in your browser
```

## 🧪 Testing PQC Implementation
```bash
# Test the PQC module directly
python3 pqc_module.py

# Test encryption/decryption cycle
python3 -c "import encrypter, decrypter; encrypter.encrypter(); decrypter.decrypter()"
```

# License

[(Back to top)](#table-of-contents)

The MIT License (MIT) 2017 - [OPEN COMMUNITY](https://github.com/upes-open).
