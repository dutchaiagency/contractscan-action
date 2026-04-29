#!/usr/bin/env python3
"""
ContractScan GitHub Action — scan smart contracts in CI/CD.
"""

import json
import os
import re
import sys
import urllib.error
import urllib.request

from web3 import Web3


# --- Config ---

RPC_URLS = {
    "ethereum": ["https://eth.drpc.org", "https://1rpc.io/eth"],
    "base": ["https://mainnet.base.org", "https://base-rpc.publicnode.com"],
    "arbitrum": ["https://arb1.arbitrum.io/rpc"],
    "polygon": ["https://polygon-rpc.com"],
    "bsc": ["https://bsc-dataseed.binance.org"],
    "optimism": ["https://mainnet.optimism.io"],
}

CHAIN_IDS = {
    "ethereum": "1", "base": "8453", "arbitrum": "42161",
    "polygon": "137", "bsc": "56", "optimism": "10",
}

SOURCIFY_REPO = "https://repo.sourcify.dev/contracts"

ERC20_ABI = json.loads('[{"constant":true,"inputs":[],"name":"name","outputs":[{"name":"","type":"string"}],"type":"function"},{"constant":true,"inputs":[],"name":"symbol","outputs":[{"name":"","type":"string"}],"type":"function"},{"constant":true,"inputs":[],"name":"owner","outputs":[{"name":"","type":"address"}],"type":"function"},{"constant":true,"inputs":[],"name":"totalSupply","outputs":[{"name":"","type":"uint256"}],"type":"function"},{"constant":true,"inputs":[{"name":"account","type":"address"}],"name":"balanceOf","outputs":[{"name":"","type":"uint256"}],"type":"function"}]')

PROXY_SLOTS = {
    "eip1967_impl": "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc",
}

RISKY_SELECTORS = {
    "40c10f19": ("HIGH", "mint(address,uint256)", "Owner can mint new tokens"),
    "8456cb59": ("HIGH", "pause()", "Owner can pause all transfers"),
    "44337ea1": ("HIGH", "blacklist(address)", "Owner can blacklist addresses"),
    "e4997dc5": ("HIGH", "addToBlacklist(address)", "Owner can blacklist addresses"),
    "69fe0e2d": ("MEDIUM", "setFee(uint256)", "Owner can change transfer fees"),
}

SOURCE_PATTERNS = [
    {"name": "Hidden fee manipulation", "severity": "CRITICAL",
     "regex": r"(setFee|setTax|_fee|_tax)\s*\([^)]*\)\s*(external|public)"},
    {"name": "Transfer restriction (honeypot)", "severity": "CRITICAL",
     "regex": r"require\s*\(\s*(msg\.sender\s*==\s*owner|_?isExcluded|_?allowed)\s*[^)]*\)\s*;?\s*//.*(transfer|sell)"},
    {"name": "Unlimited mint authority", "severity": "CRITICAL",
     "regex": r"function\s+mint\s*\([^)]*\)\s*(external|public)\s*(onlyOwner)?"},
    {"name": "Selfdestruct", "severity": "CRITICAL",
     "regex": r"selfdestruct\s*\("},
    {"name": "Blacklist mechanism", "severity": "HIGH",
     "regex": r"(isBlacklisted|_blacklist|blacklisted)\s*\["},
    {"name": "Proxy upgrade function", "severity": "HIGH",
     "regex": r"function\s+(upgradeTo|upgradeToAndCall)\s*\("},
    {"name": "Reentrancy risk", "severity": "HIGH",
     "regex": r"\.call\{value:"},
    {"name": "Unchecked external call", "severity": "MEDIUM",
     "regex": r"\.call\{[^}]*\}\([^)]*\)\s*;(?!\s*(require|if|bool))"},
]


def get_web3(chain):
    for url in RPC_URLS.get(chain.lower(), []):
        try:
            w3 = Web3(Web3.HTTPProvider(url, request_kwargs={"timeout": 15}))
            if w3.is_connected():
                return w3
        except Exception:
            continue
    return None


def fetch_source_code(address, chain):
    chain_id = CHAIN_IDS.get(chain.lower())
    if not chain_id:
        return None
    address = Web3.to_checksum_address(address)
    for match_type in ["full_match", "partial_match"]:
        try:
            meta_url = f"{SOURCIFY_REPO}/{match_type}/{chain_id}/{address}/metadata.json"
            req = urllib.request.Request(meta_url, headers={"User-Agent": "ContractScan-Action/1.0"})
            with urllib.request.urlopen(req, timeout=10) as resp:
                metadata = json.loads(resp.read().decode())
            sources = metadata.get("sources", {})
            all_source = []
            for filepath, source_info in sources.items():
                content = source_info.get("content", "")
                if content:
                    all_source.append(content)
            comp_target = metadata.get("settings", {}).get("compilationTarget", {})
            contract_name = list(comp_target.values())[0] if comp_target else ""
            if all_source:
                return {"source_code": "\n\n".join(all_source), "contract_name": contract_name}
        except Exception:
            continue
    return None


def scan_contract(address, chain):
    w3 = get_web3(chain)
    if not w3:
        return {"address": address, "chain": chain, "error": f"Cannot connect to {chain}"}

    address = w3.to_checksum_address(address)
    code = w3.eth.get_code(address)
    if code == b"" or code == b"0x":
        return {"address": address, "chain": chain, "error": "Not a contract (EOA or empty)"}

    result = {
        "address": address, "chain": chain, "code_size": len(code),
        "is_proxy": False, "token_info": {}, "risk_flags": [],
        "risk_score": 0, "vulnerabilities": [], "safety_features": [],
    }

    # Proxy check
    for slot_name, slot in PROXY_SLOTS.items():
        try:
            storage = w3.eth.get_storage_at(address, slot)
            addr_from_storage = "0x" + storage[-20:].hex()
            if addr_from_storage != "0x" + "0" * 40:
                result["is_proxy"] = True
                result["risk_flags"].append("Upgradeable proxy")
        except Exception:
            pass

    # ERC20 info
    contract = w3.eth.contract(address=address, abi=ERC20_ABI)
    for fn in ["name", "symbol", "totalSupply"]:
        try:
            result["token_info"][fn] = str(getattr(contract.functions, fn)().call())
        except Exception:
            pass

    # Ownership
    try:
        owner = contract.functions.owner().call()
        result["owner"] = owner
        if owner == "0x" + "0" * 40:
            result["risk_flags"].append("Ownership renounced")
    except Exception:
        pass

    # Bytecode selectors
    code_hex = code.hex()
    for sig, (sev, name, desc) in RISKY_SELECTORS.items():
        if sig in code_hex:
            result["risk_flags"].append(f"[{sev}] {name}: {desc}")

    # Owner token concentration
    if result.get("owner") and result["owner"] != "0x" + "0" * 40:
        try:
            owner_bal = contract.functions.balanceOf(w3.to_checksum_address(result["owner"])).call()
            total = contract.functions.totalSupply().call()
            if total > 0:
                pct = (owner_bal / total) * 100
                if pct > 50:
                    result["risk_flags"].append(f"Owner holds {pct:.1f}% of supply (rug risk)")
                elif pct > 20:
                    result["risk_flags"].append(f"Owner holds {pct:.1f}% of supply")
        except Exception:
            pass

    # Source code analysis (free via Sourcify)
    source_info = fetch_source_code(address, chain)
    if source_info:
        result["source_verified"] = True
        source = source_info["source_code"]
        for pattern in SOURCE_PATTERNS:
            matches = re.findall(pattern["regex"], source, re.IGNORECASE | re.MULTILINE)
            if matches:
                result["vulnerabilities"].append({
                    "name": pattern["name"], "severity": pattern["severity"],
                    "matches": len(matches),
                })
        # Safety features
        for name, pat in {"ReentrancyGuard": r"nonReentrant", "OpenZeppelin": r"@openzeppelin",
                          "AccessControl": r"AccessControl|onlyRole", "Timelock": r"[Tt]imelock"}.items():
            if re.search(pat, source):
                result["safety_features"].append(name)
    else:
        result["source_verified"] = False
        result["risk_flags"].append("Source code not verified on Sourcify")

    # Calculate risk score
    score = 0
    for flag in result["risk_flags"]:
        if "rug" in flag.lower() or "honeypot" in flag.lower():
            score += 30
        elif "mint" in flag.lower() or "blacklist" in flag.lower() or "proxy" in flag.lower():
            score += 20
        elif "pause" in flag.lower() or "fee" in flag.lower():
            score += 10
        else:
            score += 5
    for vuln in result["vulnerabilities"]:
        if vuln["severity"] == "CRITICAL":
            score += 25
        elif vuln["severity"] == "HIGH":
            score += 15
        elif vuln["severity"] == "MEDIUM":
            score += 5
    score -= len(result["safety_features"]) * 5
    result["risk_score"] = max(0, min(score, 100))

    return result


def main():
    addresses_str = os.environ.get("INPUT_ADDRESSES", "")
    chain = os.environ.get("INPUT_CHAIN", "ethereum")
    fail_threshold = int(os.environ.get("INPUT_FAIL_ON_RISK", "70"))
    addresses_file = os.environ.get("INPUT_ADDRESSES_FILE", "")

    addresses = []
    if addresses_str:
        addresses = [a.strip() for a in addresses_str.split(",") if a.strip()]

    if addresses_file and os.path.exists(addresses_file):
        with open(addresses_file) as f:
            for line in f:
                line = line.strip()
                if line and line.startswith("0x"):
                    addresses.append(line.split()[0])  # Take first token (address)

    if not addresses:
        print("::notice::No contract addresses provided. Use 'addresses' or 'addresses-file' input.")
        with open(os.environ.get("GITHUB_OUTPUT", "/dev/null"), "a") as f:
            f.write("results=[]\n")
            f.write("risk-score=0\n")
            f.write("passed=true\n")
        return

    print(f"Scanning {len(addresses)} contract(s) on {chain}...")
    results = []
    max_risk = 0
    failed = False

    for addr in addresses:
        print(f"\n{'=' * 60}")
        print(f"Scanning: {addr}")
        print(f"{'=' * 60}")

        result = scan_contract(addr, chain)
        results.append(result)

        if "error" in result:
            print(f"::error::Error scanning {addr}: {result['error']}")
            continue

        risk = result["risk_score"]
        max_risk = max(max_risk, risk)

        # Token info
        ti = result.get("token_info", {})
        if ti.get("name"):
            print(f"Token: {ti.get('name', '?')} ({ti.get('symbol', '?')})")

        # Risk score with color
        if risk >= 70:
            print(f"::error::Risk Score: {risk}/100 (CRITICAL)")
        elif risk >= 40:
            print(f"::warning::Risk Score: {risk}/100 (HIGH)")
        else:
            print(f"Risk Score: {risk}/100 (OK)")

        # Flags
        for flag in result.get("risk_flags", []):
            if "rug" in flag.lower() or "honeypot" in flag.lower():
                print(f"::error::{flag}")
            elif "[HIGH]" in flag or "mint" in flag.lower():
                print(f"::warning::{flag}")
            else:
                print(f"  - {flag}")

        # Vulnerabilities
        for vuln in result.get("vulnerabilities", []):
            sev = vuln["severity"]
            if sev == "CRITICAL":
                print(f"::error::[{sev}] {vuln['name']} ({vuln['matches']} matches)")
            elif sev == "HIGH":
                print(f"::warning::[{sev}] {vuln['name']} ({vuln['matches']} matches)")
            else:
                print(f"  [{sev}] {vuln['name']} ({vuln['matches']} matches)")

        # Safety
        if result.get("safety_features"):
            print(f"Safety: {', '.join(result['safety_features'])}")

        # Check threshold
        if fail_threshold > 0 and risk >= fail_threshold:
            print(f"::error::Contract {addr} exceeds risk threshold ({risk} >= {fail_threshold})")
            failed = True

    # Write outputs
    output_file = os.environ.get("GITHUB_OUTPUT", "/dev/null")
    with open(output_file, "a") as f:
        f.write(f"results={json.dumps(results)}\n")
        f.write(f"risk-score={max_risk}\n")
        f.write(f"passed={'false' if failed else 'true'}\n")

    # Write summary
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY", "/dev/null")
    with open(summary_file, "a") as f:
        f.write("## ContractScan Results\n\n")
        f.write(f"| Address | Chain | Risk | Verified | Flags |\n")
        f.write(f"|---------|-------|------|----------|-------|\n")
        for r in results:
            if "error" in r:
                f.write(f"| `{r['address'][:10]}...` | {r['chain']} | ERROR | - | {r['error']} |\n")
                continue
            risk = r["risk_score"]
            verified = "Yes" if r.get("source_verified") else "No"
            flags = len(r.get("risk_flags", [])) + len(r.get("vulnerabilities", []))
            emoji = "🔴" if risk >= 70 else "🟡" if risk >= 40 else "🟢"
            f.write(f"| `{r['address'][:10]}...` | {r['chain']} | {emoji} {risk}/100 | {verified} | {flags} issues |\n")
        f.write(f"\n*Scanned by [ContractScan](https://dutchaiagency.github.io/contractscan-api/)*\n")

    if failed:
        print(f"\nBuild FAILED: {max_risk} >= {fail_threshold} risk threshold")
        sys.exit(1)
    else:
        print(f"\nAll contracts passed (max risk: {max_risk}, threshold: {fail_threshold})")


if __name__ == "__main__":
    main()
