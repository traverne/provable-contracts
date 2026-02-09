# Provable

**On-chain Smart Contract Security Verification Registry**

Provable is a decentralized smart contract system for publishing and verifying security audit reports on the BNB Smart Chain. It uses EIP-712 cryptographic signatures and codehash-based indexing to create an immutable, trustless record of contract security assessments.

Built for the **Good Vibes Only: OpenClaw Edition Hackathon**.

---

## Overview

Provable enables authorized verifiers to publish security reports for smart contracts on-chain. Reports are indexed by contract bytecode hash (codehash) and include:

- Security rating (0-100)
- IPFS CID pointing to full analysis
- Cryptographic signature proving authenticity
- Timestamp of verification

This creates a permanent, queryable registry where anyone can check if a contract has been audited and view its security assessment.

---

## Smart Contract Architecture

### System Design

```mermaid
graph TD
    A[User/DApp] -->|Check Verification| B[Provable Contract]
    C[Backend Verifier] -->|Submit Report + Signature| B
    B -->|Verify EIP-712| D[Signature Verification]
    D -->|Valid?| E{Authorized Signer?}
    E -->|Yes| F[Store Report by Codehash]
    E -->|No| G[Revert]
    F -->|Emit Event| H[ReportSubmitted]
    B -->|Query| I[Get Report]
    B -->|Query| J[Check isVerified]
```

### Component Architecture

```mermaid
graph LR
    A[Provable Contract] --> B[Verifier Module]
    A --> C[Report Storage]
    A --> D[EIP-712 Verification]
    
    B --> B1[addSigner]
    B --> B2[rmSigner]
    B --> B3[isSigner]
    
    C --> C1[submitReport]
    C --> C2[getReport]
    C --> C3[isVerified]
    
    D --> D1[_verifySignature]
    D --> D2[_hashReport]
    D --> D3[DOMAIN_SEPARATOR]
```

---

## Core Components

### 1. Verifier (Access Control)

**Purpose:** Manages authorized signers who can submit security reports.

**Inheritance:** `Verifier.sol` (abstract) ← `Owned` (Solmate)

#### Storage
```solidity
mapping(address => bool) public signers;
```

#### API

**`addSigner(address _signer)`**
- **Visibility:** `external`
- **Auth:** `onlyOwner`
- **Description:** Authorize an address to sign and submit reports
- **Reverts:** If caller is not owner
- **Emits:** `SignerAdded(address indexed signer)`

**`rmSigner(address _signer)`**
- **Visibility:** `external`
- **Auth:** `onlyOwner`
- **Description:** Revoke signer authorization
- **Reverts:** If caller is not owner
- **Emits:** `SignerRemoved(address indexed signer)`

**`isSigner(address _signer) → bool`**
- **Visibility:** `public view`
- **Description:** Check if an address is an authorized signer
- **Returns:** `true` if authorized, `false` otherwise

---

### 2. Report Storage

**Data Structure:**
```solidity
struct Report {
    bytes32 codehash;        // Contract bytecode hash (PRIMARY KEY)
    address verifier;        // Address that signed the report
    uint64 timestamp;        // Unix timestamp of verification
    uint8 securityRating;    // Score 0-100
    string ipfsCid;          // IPFS hash of full report JSON
}
```

**Storage:**
```solidity
mapping(bytes32 codehash => Report) private reports;
```

#### Codehash Indexing Flow

```mermaid
flowchart LR
    A[Contract Address] -->|Get Bytecode| B[Contract Bytecode]
    B -->|keccak256| C[Codehash bytes32]
    C -->|Primary Key| D[Reports Mapping]
    
    E[Contract A 0x1234] --> B1[Same Bytecode]
    F[Contract B 0x5678] --> B1
    B1 --> C1[Same Codehash 0xabc]
    C1 --> D1[Shared Audit Report]
```

**Why Codehash?**
- **Deduplication**: Identical bytecode = shared audit
- **Proxy-agnostic**: Works with proxies and implementations
- **Immutability proof**: Hash proves code hasn't changed
- **Gas efficiency**: 32-byte key vs storing full bytecode

---

### 3. EIP-712 Signature Verification

```mermaid
sequenceDiagram
    participant Backend
    participant User
    participant Contract
    
    Backend->>Backend: Generate Report
    Backend->>Backend: Sign with EIP-712
    Backend->>User: Return Report + Signature
    User->>Contract: submitReport(report, sig)
    Contract->>Contract: _hashReport(report)
    Contract->>Contract: _verifySignature(report, sig)
    Contract->>Contract: Recover signer from signature
    Contract->>Contract: Check if signer is authorized
    alt Authorized Signer
        Contract->>Contract: Store report
        Contract->>User: ReportSubmitted event
    else Unauthorized
        Contract->>User: Revert "Invalid signature"
    end
```

**Domain Separator:**
- **Purpose:** Prevents cross-chain and cross-contract replay attacks
- **Includes:** Contract name, version, chainId, contract address
- **Storage:** Immutable (calculated once in constructor)

**Type Hash:**
```solidity
bytes32 REPORT_TYPEHASH = keccak256(
    "Report(bytes32 codehash,address verifier,uint64 timestamp,uint8 securityRating,string ipfsCid)"
);
```

#### API

**`_verifySignature(Report calldata report, bytes calldata signature) → bool`**
- **Visibility:** `internal view`
- **Description:** Verifies EIP-712 signature against authorized signers
- **Gas Optimization:** Uses assembly for digest construction (~500-1000 gas savings)
- **Returns:** `true` if signature is valid and signer is authorized

**`_hashReport(Report calldata report) → bytes32`**
- **Visibility:** `internal pure`
- **Description:** Creates EIP-712 struct hash for report
- **Returns:** Keccak256 hash of encoded report data

---

### 4. Public Interface

#### Write Functions

**`submitReport(Report calldata report, bytes calldata signature)`**
- **Visibility:** `external`
- **Description:** Submit a signed security report for a contract
- **Params:**
  - `report`: Report struct containing all audit data
  - `signature`: EIP-712 signature from authorized verifier
- **Reverts:**
  - `"Provable: Already verified"` if codehash already has a report
  - `"Provable: Invalid signature"` if signature verification fails
- **Emits:** `ReportSubmitted(bytes32 indexed codehash, uint64 timestamp)`
- **Gas:** ~150,000

#### Read Functions

**`isVerified(bytes32 codehash) → bool`**
- **Visibility:** `public view`
- **Description:** Check if a codehash has been audited
- **Returns:** `true` if report exists
- **Gas:** ~500

**`isVerified(address target) → bool`**
- **Visibility:** `external view`
- **Description:** Check if a contract address has been audited
- **Returns:** `true` if report exists for `target.code.hash`
- **Gas:** ~800

**`getReport(bytes32 codehash) → Report memory`**
- **Visibility:** `external view`
- **Description:** Retrieve full security report by codehash
- **Reverts:** `"Provable: Report not found"` if no report exists
- **Returns:** Complete Report struct
- **Gas:** ~2,000

**`getReport(address target) → Report memory`**
- **Visibility:** `external view`
- **Description:** Retrieve full security report by contract address
- **Reverts:** `"Provable: Report not found"` if no report exists
- **Returns:** Complete Report struct for `target.code.hash`
- **Gas:** ~2,300

---

## Gas Optimizations

**Storage Layout (3 slots per report):**
```
Slot 0: codehash (bytes32) ───────────────────────── 32 bytes
Slot 1: verifier (address)  ── 20 bytes ┐
        timestamp (uint64)  ──  8 bytes │ Packed!
        securityRating (u8) ──  1 byte ┘
Slot 2: ipfsCid (string) ─────────────────────────── Dynamic
```

**Optimization Techniques:**
1. **Immutable DOMAIN_SEPARATOR** - Calculated once, cheaper reads
2. **Assembly for EIP-712** - Manual digest saves ~500-1000 gas
3. **Packed Storage** - 3 values in slot 1 (saves 2 SSTORE operations)
4. **Calldata Parameters** - External functions use calldata vs memory
5. **`!= 0` vs `> 0`** - Cheaper opcode for existence checks
6. **Short-circuit Logic** - Expensive checks done last

---

## Security Features

```mermaid
graph TB
    A[Security Layers] --> B[Access Control]
    A --> C[Immutability]
    A --> D[Replay Protection]
    A --> E[Signature Validation]
    
    B --> B1[Owner manages signers]
    B --> B2[Only authorized signers]
    B --> B3[Solmate Owned pattern]
    
    C --> C1[Reports cannot update]
    C --> C2[Codehash proves bytecode]
    C --> C3[No upgrade mechanism]
    
    D --> D1[Chain ID in domain]
    D --> D2[Contract address in domain]
    D --> D3[Prevents cross-chain replay]
    
    E --> E1[ECDSA recovery]
    E --> E2[Signer must be authorized]
    E --> E3[Invalid sigs revert]
```

### Attack Vectors & Mitigations

| Attack | Mitigation |
|--------|------------|
| Unauthorized submission | EIP-712 signature verification |
| Cross-chain replay | Chain ID in domain separator |
| Cross-contract replay | Contract address in domain separator |
| Report tampering | `require(!isVerified())` prevents overwrites |
| Malicious signer | Owner can `rmSigner()` to revoke |
| Owner compromise | Deploy with multisig as owner |
| Duplicate audits | Codehash indexing prevents duplicates |

---

## Integration Examples

### For DApps (Frontend)

**Check if Contract is Verified:**
```javascript
const { data: isVerified } = useReadContract({
    address: PROVABLE_ADDRESS,
    abi: PROVABLE_ABI,
    functionName: 'isVerified',
    args: [contractAddress]
});
```

**Get Full Report:**
```javascript
const { data: report } = useReadContract({
    address: PROVABLE_ADDRESS,
    abi: PROVABLE_ABI,
    functionName: 'getReport',
    args: [contractAddress]
});

// report.securityRating → 0-100
// report.ipfsCid → "Qm..."
// report.timestamp → Unix timestamp
```

### For Smart Contracts

```solidity
interface IProvable {
    function isVerified(address target) external view returns (bool);
    function getReport(address target) external view returns (Report memory);
}

contract MyDApp {
    IProvable provable = IProvable(0x...);
    
    function onlyVerifiedContracts(address token) public {
        require(provable.isVerified(token), "Token not audited");
        
        Report memory report = provable.getReport(token);
        require(report.securityRating >= 80, "Security rating too low");
        
        // Proceed with token interaction
    }
}
```

---

## Deployment

**Network:** BSC Testnet (Chain ID: 97)

**Constructor:**
```solidity
constructor(
    address owner,           // Multisig recommended
    string memory name,      // "Provable"
    string memory version    // "1"
)
```

**Post-Deployment:**
1. Owner calls `addSigner(verifierAddress)` for each backend verifier
2. Backend generates and signs reports
3. Users submit via `submitReport()`

---

## Events

**`SignerAdded(address indexed signer)`**
- Emitted when owner authorizes a new signer

**`SignerRemoved(address indexed signer)`**
- Emitted when owner revokes signer authorization

**`ReportSubmitted(bytes32 indexed codehash, uint64 timestamp)`**
- Emitted when a new security report is published

---

## Testing

**Coverage:** 32 tests, 85%+ line coverage

**Categories:**
- Deployment & Initialization
- Signer Management
- Report Submission (valid, invalid, duplicate)
- EIP-712 Signature Verification
- Query Functions
- Fuzz Testing (256 runs)

**Run Tests:**
```bash
forge test -vvv
forge coverage
```

**Gas Benchmarks:**
| Function | Gas Cost |
|----------|----------|
| `submitReport` | ~150,000 |
| `isVerified` | ~500 |
| `getReport` | ~2,000 |

---

## Future Enhancements

- Multi-signature submissions (N-of-M verifiers)
- Verifier reputation tracking
- Dispute resolution mechanism
- Support for contract upgrade versioning
- Cross-chain deployment (Ethereum, Polygon, etc.)

---

## License

MIT

---
