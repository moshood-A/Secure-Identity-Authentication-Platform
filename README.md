# Secure Identity Authentication Platform

A robust, decentralized smart contract for multi-factor identity verification with advanced security controls, device management, and comprehensive audit logging.

## Overview

This smart contract provides a secure platform for identity authentication using cryptographic signatures, device whitelisting, and configurable trust thresholds. Built on the Stacks blockchain using Clarity, it offers enterprise-grade security features including rate limiting, account suspension, and detailed audit trails.

## Key Features

### 🔐 Multi-Factor Authentication
- Encrypted identity credential storage with configurable trust levels
- Device-based authentication with hardware fingerprinting
- Configurable confidence thresholds (50-100% range)

### 🛡️ Advanced Security Controls
- Automatic account suspension after failed attempts
- Configurable rate limiting to prevent brute force attacks
- Identity credential expiration management
- Comprehensive input validation and sanitization

### 📊 Audit & Compliance
- Complete authentication event logging
- Immutable security audit trail
- Real-time monitoring of account status and activity
- Privacy-preserving request source tracking

### ⚙️ Administrative Controls
- Platform-wide operational status management
- Dynamic security parameter adjustment
- Granular permission management
- System configuration monitoring

## Core Components

### Account Management
- **Account Registration**: Users can create new authentication profiles
- **Account Status Control**: Accounts can be activated/deactivated
- **Suspension Management**: Automatic lockouts based on failed attempts

### Identity Credentials
- **Credential Enrollment**: Register new identity signatures with confidence levels
- **Credential Revocation**: Disable compromised or outdated credentials
- **Expiration Handling**: Automatic invalidation of stale credentials

### Device Authorization
- **Hardware Whitelisting**: Register trusted devices with unique fingerprints
- **Device Management**: Track and control authorized authentication devices
- **Activity Monitoring**: Log device usage patterns and interactions

## Security Parameters

| Parameter | Default Value | Description |
|-----------|---------------|-------------|
| Minimum Trust Score | 50% | Lowest acceptable confidence level |
| Standard Verification Threshold | 85% | Default authentication requirement |
| Max Failed Attempts | 5 | Attempts before account suspension |
| Suspension Duration | 3600 blocks | Default account lockout period |
| Identity Lifespan | 7,776,000 blocks | Credential validity period |
| Rate Limit Window | 60 blocks | Throttling window duration |
| Max Actions per Window | 10 | Request limit per throttling window |

## Function Reference

### Administrative Functions
- `set-platform-status(bool)` - Enable/disable platform operations
- `adjust-trust-requirement(uint)` - Set minimum trust threshold
- `set-failure-tolerance(uint)` - Configure max failed attempts
- `configure-suspension-period(uint)` - Set account lockout duration

### Account Management
- `create-new-account()` - Initialize user authentication profile
- `deactivate-account(principal)` - Suspend user account

### Credential Management
- `enroll-identity-credential(string, buff, string, uint)` - Register new identity
- `revoke-identity-credential(principal, string)` - Disable credential
- `authorize-hardware-device(string, buff)` - Register trusted device

### Authentication
- `perform-identity-verification(principal, string, string, buff, uint, buff)` - Main authentication function

### Data Retrieval
- `get-account-info(principal)` - Retrieve account status and metrics
- `get-credential-details(principal, string)` - Get credential metadata
- `get-security-log(uint)` - Access audit trail entries
- `get-platform-settings()` - View current system configuration

## Error Codes

| Code | Error | Description |
|------|-------|-------------|
| u100 | ACCESS-DENIED | Insufficient permissions for operation |
| u101 | PRIVILEGE-INSUFFICIENT | User lacks required privileges |
| u102 | ACCOUNT-MISSING | Target account not found |
| u103 | IDENTITY-DATA-EXISTS | Credential already registered |
| u104 | IDENTITY-DATA-MISSING | Requested credential not found |
| u105 | DATA-FORMAT-INVALID | Invalid input data format |
| u106 | VERIFICATION-REJECTED | Authentication failed |
| u107 | HARDWARE-NOT-AUTHORIZED | Device not in whitelist |
| u108 | ACTION-LIMIT-EXCEEDED | Rate limit exceeded |
| u109 | IDENTITY-DATA-STALE | Credential expired |
| u110 | TRUST-LEVEL-INVALID | Invalid confidence threshold |
| u111 | ATTEMPT-LIMIT-REACHED | Account suspended |

## Usage Examples

### Basic Account Setup
```clarity
;; 1. Create new account
(contract-call? .auth-platform create-new-account)

;; 2. Enroll identity credential
(contract-call? .auth-platform enroll-identity-credential 
  "fingerprint-001" 
  0x1234567890abcdef... 
  "fingerprint" 
  u95)

;; 3. Authorize device
(contract-call? .auth-platform authorize-hardware-device 
  "device-001" 
  0xfedcba0987654321...)
```

### Authentication Flow
```clarity
;; Perform identity verification
(contract-call? .auth-platform perform-identity-verification
  'SP1234...USER 
  "fingerprint-001" 
  "device-001" 
  0x1234567890abcdef... 
  u92 
  0xabcdef1234567890...)
```

## Security Considerations

1. **Input Validation**: All inputs are validated for size, format, and content
2. **Rate Limiting**: Prevents brute force attacks through configurable throttling
3. **Account Suspension**: Automatic lockouts protect against repeated failures
4. **Data Expiration**: Credentials automatically expire to maintain freshness
5. **Audit Trail**: Complete logging ensures accountability and compliance
6. **Device Control**: Hardware whitelisting adds additional security layer

## Deployment Requirements

- **Platform**: Stacks Blockchain
- **Language**: Clarity Smart Contract Language
- **Dependencies**: None (self-contained)
- **Gas Optimization**: Efficient data structures and minimal external calls
