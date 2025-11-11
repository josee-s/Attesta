# Attesta

## Overview

**Attesta** is a **minimal verifiable credential system** designed for decentralized identity management. It enables **issuers, holders, and verifiers** to interact in a **trustless and W3C-compatible** manner. The contract supports **credential issuance, verification, schema creation, and revocation**, allowing organizations to build tamper-proof credential ecosystems on the Stacks blockchain.

## Key Features

* **Issuer Registration**: Allows authorized entities to register as credential issuers.
* **Schema Definition**: Enables issuers to define credential structures and data fields.
* **Credential Issuance**: Securely issues verifiable credentials to registered subjects.
* **Verification Recording**: Logs every credential verification attempt for auditability.
* **Credential Revocation**: Provides mechanisms for issuers to revoke previously issued credentials.
* **Expiration Handling**: Supports time-bound credentials that automatically expire after a set block height.
* **Status Checking**: Tracks credential states such as active, revoked, or expired.

## Contract Components

### Error Constants

Defines precise error codes for validation and authorization control, including `ERR-NOT-FOUND`, `ERR-UNAUTHORIZED`, `ERR-INVALID-PARAMS`, `ERR-ALREADY-EXISTS`, `ERR-EXPIRED`, `ERR-REVOKED`, and `ERR-INACTIVE`.

### Data Maps

* **`credential-issuers`**: Stores information about registered issuers, including their name, address, and activation status.
* **`credential-schemas`**: Defines credential structures, linking schema definitions to issuers.
* **`issued-credentials`**: Tracks issued credentials, including their holder, schema reference, content hash, and validity.
* **`credential-holders`**: Keeps records of subjects (credential holders) and their credential counts.
* **`verification-records`**: Logs verification results and proof details for issued credentials.

### Data Variables

* **`record-counter`**: Maintains a unique count for verification records.

## Core Functions

### Issuer and Schema Management

* **`register-issuer`**: Registers a new issuer with a unique identifier and metadata.
* **`deactivate-issuer`**: Allows issuers to deactivate their profile, preventing new credentials from being issued.
* **`create-schema`**: Enables issuers to define a new credential schema with field names and structure.

### Subject and Credential Management

* **`register-subject`**: Registers a new credential holder for receiving verifiable credentials.
* **`issue-credential`**: Issues a new credential to a registered subject under a specified schema and issuer.
* **`revoke-credential`**: Marks a credential as revoked, rendering it invalid for future verifications.

### Verification and Status Tracking

* **`verify-credential`**: Records verification proofs, checks credential validity, and logs the result on-chain.
* **`check-credential-status`**: Returns the current state of a credential (active, revoked, or expired).
* **`credential-belongs-to-subject`**: Confirms if a specific credential belongs to a given holder.

## Read-Only Queries

Includes multiple read-only endpoints for fetching contract data, such as:

* `get-issuer`, `get-schema`, `get-credential`, `get-subject`, and `get-verification` for record lookups.
* `is-issuer-active` for issuer status.
* `get-subject-credential-count` for tracking holder activity.
* `get-verification-counter` for verification audit trail size.
* `get-contract-info` for retrieving metadata such as version and name.

## Summary

**Attesta** provides a **lightweight and modular framework for decentralized verifiable credentials**. Its structure enables **secure credential lifecycle management** from issuance to revocation, supporting **trustless verification** between parties. Built with clarity and compliance in mind, Attesta serves as a foundational layer for identity and trust applications within decentralized ecosystems.
