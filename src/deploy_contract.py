"""
deploy_contract.py
==================
Compiles and deploys PDFDocumentValidator.sol to a local Ganache instance.
If py-solc-x / Ganache is not available, skips silently and returns a
placeholder address so the rest of the pipeline still runs in local mode.

Usage:
    python deploy_contract.py
"""

import os
import json
import sys

CONTRACT_PATH = os.path.join(
    os.path.dirname(os.path.dirname(__file__)),
    "contracts", "PDFDocumentValidator.sol"
)
ABI_OUT  = os.path.join(os.path.dirname(os.path.dirname(__file__)), "results", "abi.json")
ADDR_OUT = os.path.join(os.path.dirname(os.path.dirname(__file__)), "results", "contract_address.txt")


def compile_and_deploy(ganache_url: str = "http://127.0.0.1:7545") -> str:
    """
    Compile the Solidity contract and deploy it.
    Returns the contract address string.
    """
    try:
        from solcx import compile_source, install_solc, set_solc_version
        from web3 import Web3
    except ImportError:
        print("[Deploy] py-solc-x or web3 not installed. Skipping on-chain deployment.")
        print("         Install with: pip install py-solc-x web3")
        return ""

    # Install solc 0.8.19
    try:
        install_solc("0.8.19", show_progress=False)
        set_solc_version("0.8.19")
    except Exception as e:
        print(f"[Deploy] solc install failed: {e}")
        return ""

    # Read Solidity source
    with open(CONTRACT_PATH, "r") as f:
        source = f.read()

    # Compile
    print("[Deploy] Compiling PDFDocumentValidator.sol ...")
    try:
        compiled = compile_source(
            source,
            output_values=["abi", "bin"],
            solc_version="0.8.19",
            optimize=True,
            optimize_runs=200,
        )
    except Exception as e:
        print(f"[Deploy] Compilation failed: {e}")
        return ""

    key = [k for k in compiled if "PDFDocumentValidator" in k][0]
    abi     = compiled[key]["abi"]
    bytecode = compiled[key]["bin"]

    # Connect to Ganache
    w3 = Web3(Web3.HTTPProvider(ganache_url))
    if not w3.is_connected():
        print("[Deploy] Cannot connect to Ganache.")
        return ""

    deployer = w3.eth.accounts[0]
    print(f"[Deploy] Deploying from {deployer} ...")

    Contract = w3.eth.contract(abi=abi, bytecode=bytecode)
    tx_hash  = Contract.constructor().transact({
        "from": deployer,
        "gas": 3_000_000,
    })
    receipt  = w3.eth.wait_for_transaction_receipt(tx_hash)
    address  = receipt.contractAddress

    print(f"[Deploy] Contract deployed at: {address}")
    print(f"[Deploy] Gas used: {receipt.gasUsed:,}")

    # Save ABI and address
    os.makedirs(os.path.dirname(ABI_OUT), exist_ok=True)
    with open(ABI_OUT,  "w") as f:
        json.dump(abi, f, indent=2)
    with open(ADDR_OUT, "w") as f:
        f.write(address)

    return address


if __name__ == "__main__":
    addr = compile_and_deploy()
    if addr:
        print(f"\nContract address: {addr}")
    else:
        print("\nRunning in local-simulation mode (no on-chain deployment).")
