# Secure File Handling System

A backend-focused system for secure file upload, encryption, sharing, malware detection, and blockchain-based encryption key management. This system emphasizes file safety, user-level access control, and decentralized key protection.

---

## Core Features

### 1. File Encryption & Decryption
- Uses AES-256 in CBC mode.
- Encryption key is derived using SHA-256 hash of the user-provided password.
- A random Initialization Vector (IV) is generated and prepended to the encrypted data.
- PKCS#7 padding is applied before encryption to maintain block alignment.

### 2. Static Malware Detection
- Integrates a pre-trained machine learning model for static analysis of binary files.
- Supports malware scanning of `.exe`, `.bin`, and `.dll` file types.
- Predicts whether a file is "Malware" or "Legitmate" before allowing upload.

### 3. Blockchain-Based Key Storage
- Keys are stored on-chain using Ethereum smart contracts.
- Each file ID is hashed using keccak256 before being sent to the smart contract.
- Smart contract exposes two core functions: one for storing keys and another for retrieving them.
- Web3.py is used to interact with the Ethereum blockchain via an Infura endpoint.
- Private key signing is used to authorize transactions.

### 4. Cloud File Storage
- Encrypted files are uploaded to Cloudinary using raw resource storage.
- Uploaded files are only accessible via secure URLs.
- Original filenames and metadata are preserved in a local database.

### 5. Access Control
- Each file is linked to its uploader’s user ID.
- Files can be explicitly shared with other users by username.
- Download access is restricted to the uploader or explicitly authorized users.
- Decryption is only possible if the correct encryption key is provided and validated via the blockchain.

---

## Technical Stack

- **Encryption**: AES-256 CBC (via PyCryptodome)
- **Machine Learning**: Pre-trained static malware classifier (joblib)
- **Blockchain**: Ethereum smart contract (via Web3.py + Infura)
- **File Storage**: Cloudinary (raw files)
- **Database**: SQLite (via SQLAlchemy ORM)
- **Session Management**: Secure login sessions for upload and sharing permissions

---

## Required Environment Variables

Stored in a `.env` file:

- `INFURA_URL`: Ethereum JSON-RPC endpoint via Infura
- `CONTRACT_ADDRESS`: Deployed smart contract address
- `ACCOUNT_ADDRESS`: Ethereum wallet address used for signing transactions
- `PRIVATE_KEY`: Private key for the above wallet

---

## System Workflow

![Image](https://github.com/user-attachments/assets/5f44e69e-7f2b-4e43-85f0-9820c1c8604a)
1. **User uploads a file**.
2. File is scanned for malware using a machine learning model.
3. If safe, the file is encrypted using AES with a user-supplied key.
4. Encrypted file is uploaded to Cloudinary.
5. The key is stored on-chain, linked to a hashed version of the file ID.
6. File and transaction details are stored in a local database.
7. Users can share files with others by username.
8. To download, the receiver must provide the correct decryption key, which is verified via the blockchain.

---

##  Setup Summary

- Clone the repository
- Install dependencies listed in `requirements.txt`
- Configure `.env` with Web3 details
- Run database migrations
- Start the backend application

---

## License

This project is released under the MIT License.
