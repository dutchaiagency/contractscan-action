# ContractScan Action

Scan smart contracts for rug pulls, honeypots, and security vulnerabilities in your CI/CD pipeline.

## Features

- On-chain bytecode analysis (proxy detection, risky selectors, owner concentration)
- Source code vulnerability scanning via Sourcify (11 vulnerability patterns)
- Safety feature detection (ReentrancyGuard, OpenZeppelin, AccessControl, Timelock)
- Multi-chain support: Ethereum, Base, Arbitrum, Polygon, BSC, Optimism
- Configurable risk threshold to fail builds
- GitHub Actions annotations (errors/warnings inline)
- Job summary with results table

## Usage

```yaml
name: Security Scan
on: [push, pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Scan contracts
        uses: dutchaiagency/contractscan-action@v1
        with:
          addresses: '0xdAC17F958D2ee523a2206206994597C13D831ec7'
          chain: 'ethereum'
          fail-on-risk: '70'
```

### Scan multiple contracts

```yaml
      - name: Scan contracts
        uses: dutchaiagency/contractscan-action@v1
        with:
          addresses: '0xdAC17F958D2ee523a2206206994597C13D831ec7,0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48'
          chain: 'ethereum'
```

### Scan from addresses file

```yaml
      - name: Scan deployed contracts
        uses: dutchaiagency/contractscan-action@v1
        with:
          addresses-file: 'deployments/addresses.txt'
          chain: 'base'
          fail-on-risk: '50'
```

The addresses file should contain one address per line:
```
0xdAC17F958D2ee523a2206206994597C13D831ec7
0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48
```

## Inputs

| Input | Description | Default |
|-------|-------------|---------|
| `addresses` | Comma-separated contract addresses | `''` |
| `chain` | Blockchain (ethereum, base, arbitrum, polygon, bsc, optimism) | `ethereum` |
| `fail-on-risk` | Risk score threshold to fail build (0 = never fail) | `70` |
| `addresses-file` | Path to file with addresses (one per line) | `''` |

## Outputs

| Output | Description |
|--------|-------------|
| `results` | JSON array of scan results |
| `risk-score` | Highest risk score found |
| `passed` | Whether all contracts passed threshold |

## What it detects

### On-chain analysis (bytecode)
- Proxy contracts (EIP-1967)
- Mint functions (unlimited token minting)
- Pause functions (can freeze transfers)
- Blacklist functions (can block addresses)
- Fee manipulation functions
- Owner token concentration

### Source code analysis (via Sourcify)
- Hidden fee manipulation (CRITICAL)
- Transfer restrictions / honeypot patterns (CRITICAL)
- Unlimited mint authority (CRITICAL)
- Selfdestruct (CRITICAL)
- Blacklist mechanisms (HIGH)
- Proxy upgrade functions (HIGH)
- Reentrancy risks (HIGH)
- Unchecked external calls (MEDIUM)

### Safety features detected
- ReentrancyGuard
- OpenZeppelin contracts
- AccessControl / role-based access
- Timelock mechanisms

## License

MIT

## Links

- [Live Scanner (browser-based)](https://dutchaiagency.github.io/contractscan-api/)
- [API Repository](https://github.com/dutchaiagency/contractscan-api)
