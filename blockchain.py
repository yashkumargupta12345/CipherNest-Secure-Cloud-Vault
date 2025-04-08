import os
import time
from web3 import Web3
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

# Web3 connection
infura_url = os.getenv("INFURA_URL")
web3 = Web3(Web3.HTTPProvider(infura_url))

# Contract details
contract_address = os.getenv("CONTRACT_ADDRESS")
contract_abi = [
    {
        "inputs": [
            {"internalType": "string", "name": "fileId", "type": "string"},
            {"internalType": "string", "name": "encryptedKey", "type": "string"}
        ],
        "name": "storeKey",
        "outputs": [],
        "stateMutability": "nonpayable",
        "type": "function"
    },
    {
        "inputs": [{"internalType": "string", "name": "fileId", "type": "string"}],
        "name": "getKey",
        "outputs": [{"internalType": "string", "name": "", "type": "string"}],
        "stateMutability": "view",
        "type": "function"
    }
]

# Load contract
contract = web3.eth.contract(address=contract_address, abi=contract_abi)

# Account details
account_address = os.getenv("ACCOUNT_ADDRESS")
private_key = os.getenv("PRIVATE_KEY")


if not all([infura_url, contract_address, account_address, private_key]):
    raise EnvironmentError("Missing required environment variables")


def hash_file_id(file_id):
    return Web3.keccak(text=file_id).hex()

# Get correct nonce
def get_nonce():
    return web3.eth.get_transaction_count(account_address, 'latest')

# Check account balance
# Check account balance
# def check_balance():
#     balance = web3.eth.get_balance(account_address)
#     balance_ether = web3.fromWei(balance, 'ether')  # Correct method for Web3 instance
#     print(f"Account Balance: {balance_ether} ETH")
#     return balance_ether


def store_key(file_id, encryption_key):
    try:
        # balance = check_balance()
        # if balance < 0.01:
        #     raise Exception("Insufficient funds. Please add more ETH to your account.")

        file_id_hashed = hash_file_id(file_id)
        nonce = get_nonce()
        gas_price = int(web3.eth.gas_price * 1.2)  
        gas_limit = 150000 
        
        print(f"Storing hashed file_id: {file_id_hashed}, Nonce: {nonce}")
        
        tx_data = contract.functions.storeKey(file_id_hashed, encryption_key).build_transaction({
            'from': account_address,
            'nonce': nonce,
            'gas': gas_limit,
            'gasPrice': gas_price
        })
        
        signed_tx = web3.eth.account.sign_transaction(tx_data, private_key)
        tx_hash = web3.eth.send_raw_transaction(signed_tx.raw_transaction)
        
        print(f"Transaction sent: {tx_hash.hex()}")
        
        tx_receipt = web3.eth.wait_for_transaction_receipt(tx_hash)
        print(f"Transaction confirmed in block {tx_receipt.blockNumber}")
        return tx_receipt.transactionHash.hex()
    except Exception as e:
        print(f"Error storing key: {e}")
        return None


def get_key(file_id):
    try:
        file_id_hashed = hash_file_id(file_id)
        print(f"Retrieving key for hashed file_id: {file_id_hashed}")
        
        key = contract.functions.getKey(file_id_hashed).call({'from': account_address})
        
        print(f"Retrieved Key: {key}")
        return key
    except Exception as e:
        print(f"Error retrieving key: {e}")
        return None
