## Summary

This PR introduces the identity-registry smart contract implementing a comprehensive self-sovereign identity management system with encrypted claims, verifiable attestations, and selective disclosure capabilities for privacy-preserving identity verification.

## Changes

### Contract: identity-registry.clar

A comprehensive 414-line Clarity smart contract implementing:

**Core Functionality:**
- Self-sovereign identity registration with DID (Decentralized Identifier) support
- Encrypted identity claim storage with expiration and revocation
- Attestation request and issuance workflow
- Verifiable presentation creation for selective disclosure
- Verifier authorization and management

**Data Structures:**
- Identity records with DID, activity status, and claim tracking
- Claims with encrypted data, hashes, and lifecycle management
- Attestations linking verifiers to claims with signatures
- Authorized verifiers with attestation statistics
- Presentations enabling selective information sharing

**Key Features:**
- Multiple claim types: personal, education, employment, credentials, custom
- Attestation workflow: pending → verified/rejected → revoked
- Time-bound claims and presentations with expiration
- Privacy-preserving selective disclosure mechanism
- Verifier trust management by contract owner

**Public Functions:**
- `register-identity`: Create a new decentralized identity with DID
- `add-claim`: Store encrypted identity claim with expiration
- `request-attestation`: Submit claim for third-party verification
- `issue-attestation`: Verifiers attest to claim validity with signature
- `create-presentation`: Generate selective disclosure proof for specific verifier
- `verify-presentation`: Validate and consume presentation
- `revoke-claim`: Invalidate compromised or outdated claim
- `add-verifier`: Owner adds authorized attestation verifiers
- `remove-verifier`: Owner revokes verifier authorization
- `deactivate-identity`: User deactivates their identity

**Read-Only Functions:**
- `get-identity`: Retrieve identity record
- `get-claim`: View claim details
- `get-attestation`: Check attestation status
- `get-verifier`: View verifier information
- `get-presentation`: Retrieve presentation details
- `is-verifier`: Check if address is authorized verifier
- `is-claim-valid`: Validate claim status and expiration
- `get-identity-claim`: Lookup claim by identity and index
- `get-claim-attestation`: Retrieve attestation by claim and index

## Technical Details

**Claim Types:**
- Personal (type 1): Personal information claims
- Education (type 2): Academic credentials and diplomas
- Employment (type 3): Work history and professional credentials
- Credential (type 4): Licenses and certifications
- Custom (type 5): User-defined claim types

**Attestation States:**
- Pending: Awaiting verifier review
- Verified: Approved by verifier with signature
- Rejected: Denied by verifier
- Revoked: Previously verified but invalidated

**Privacy Features:**
- On-chain encrypted data storage (off-chain encryption expected)
- Hash-based claim integrity verification
- Selective disclosure through presentations
- Time-limited presentations to prevent replay
- User-controlled claim revocation

**Security Measures:**
- Owner-only verifier management
- Verifier-specific attestation authorization
- Claim ownership verification for all operations
- Expiration enforcement for claims and presentations
- Single-use presentation enforcement

## Testing

Contract passes `clarinet check` validation with 7 warnings related to unchecked data (expected for user inputs).

## Impact

This contract enables:
- Privacy-preserving identity verification
- Decentralized credential issuance and verification
- User-controlled personal data sharing
- Trustless attestation from authorized verifiers
- Interoperable identity system for web3 applications
