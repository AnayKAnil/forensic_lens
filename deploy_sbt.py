import json
import os
from pathlib import Path
from dotenv import load_dotenv
from solcx import compile_standard, install_solc
from web3 import Web3
from eth_account import Account

BASE = Path(__file__).resolve().parent
load_dotenv(BASE / ".env")

RPC_URL = os.getenv("RPC_URL", os.getenv("INFURA_URL", "http://127.0.0.1:8545"))
PRIVATE_KEY = os.getenv("ADMIN_PRIVATE_KEY", os.getenv("PRIVATE_KEY", "")).strip()
CONTRACT_PATH = BASE / "contracts" / "Cert.sol"

if not PRIVATE_KEY:
    raise SystemExit("Missing ADMIN_PRIVATE_KEY in .env")
if not CONTRACT_PATH.exists():
    raise SystemExit(f"Missing {CONTRACT_PATH}")

install_solc("0.8.24")
source = CONTRACT_PATH.read_text(encoding="utf-8")

compiled = compile_standard(
    {
        "language": "Solidity",
        "sources": {"Cert.sol": {"content": source}},
        "settings": {
            "evmVersion": "cancun",
            "remappings": [
                f"@openzeppelin/={(BASE / 'node_modules' / '@openzeppelin').as_posix()}/"
            ],
            "outputSelection": {
                "*": {"*": ["abi", "evm.bytecode.object"]}
            },
        },
    },
    solc_version="0.8.24",
)

contract_data = compiled["contracts"]["Cert.sol"]["AnimusSoulboundCert"]
abi = contract_data["abi"]
bytecode = contract_data["evm"]["bytecode"]["object"]

w3 = Web3(Web3.HTTPProvider(RPC_URL))
if not w3.is_connected():
    raise SystemExit(f"Could not connect to RPC at {RPC_URL}")

acct = Account.from_key(PRIVATE_KEY)
factory = w3.eth.contract(abi=abi, bytecode=bytecode)

tx = factory.constructor().build_transaction(
    {
        "from": acct.address,
        "nonce": w3.eth.get_transaction_count(acct.address),
        "gas": 3000000,
        "gasPrice": w3.eth.gas_price,
    }
)
signed = w3.eth.account.sign_transaction(tx, private_key=PRIVATE_KEY)
tx_hash = w3.eth.send_raw_transaction(signed.raw_transaction)
receipt = w3.eth.wait_for_transaction_receipt(tx_hash)

raw_address = receipt["contractAddress"]
if not raw_address:
    raise SystemExit("Deployment receipt did not contain a contractAddress")
address = Web3.to_checksum_address(raw_address)

(BASE / "contract_abi.json").write_text(json.dumps(abi, indent=2), encoding="utf-8")

deploy_dir = BASE / "deploy"
deploy_dir.mkdir(exist_ok=True)
(deploy_dir / "deployed_contract.json").write_text(
    json.dumps({"address": address, "abi": abi, "rpc_url": RPC_URL}, indent=2),
    encoding="utf-8",
)

print("AnimusSoulboundCert deployed to:", address)
print("Owner address:", acct.address)