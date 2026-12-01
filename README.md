# DNSSEC Security Assessment Tool

## Overview

A Python-based cybersecurity tool designed to assess the DNSSEC configuration of a domain and identify potential security misconfigurations.

Unlike a basic DNSSEC checker that only examines the Authenticated Data (AD) flag, this tool analyses the underlying cryptographic records and generates a consolidated security assessment report.

## Features

- DNSKEY record detection
- Key Signing Key (KSK) and Zone Signing Key (ZSK) identification
- Cryptographic algorithm identification and assessment
- DS record retrieval and analysis
- Cryptographic digest calculation and comparison
- RRSIG record detection
- Signature expiration and validity period assessment
- Signing key identification
- DNSSEC authentication using the AD flag
- Automated security findings and recommendations
- DNS exception handling

## Technologies Used

- Python 3.12
- dnspython
- DNSSEC
- RSA and ECDSA
- Cryptographic hashing
- Cloudflare DNS Resolver (1.1.1.1)

## How It Works

1. Retrieves DNSKEY records from the target zone.
2. Identifies public keys and cryptographic algorithms.
3. Retrieves DS records published in the parent zone.
4. Calculates DNSKEY digests and compares them with published DS digests.
5. Retrieves RRSIG records and assesses signature validity periods.
6. Identifies corresponding signing keys.
7. Checks resolver-reported DNSSEC authentication through the AD flag.
8. Generates a security assessment report.

## Installation

Install the required dependency:

`pip install -r requirements.txt`

## Usage

Run the application:

`python dnssec_checker_final.py`

Enter a domain name when prompted:

`Enter a domain name: cloudflare.com`

## Testing Results

Manual functional testing was conducted on 28 November 2026 using the Cloudflare DNS resolver.

| Domain | Result |
|---|---|
| akamai.com | Authenticated with unmatched DS warning |
| cloudflare.com | Successfully authenticated |
| google.com | DNSSEC not detected |
| amazon.com | DNSSEC not detected |
| dnssec-failed.org | DNS resolution failure |
| testing.invalid | Domain does not exist |

All six manual test cases produced the expected results.

DNS configurations may change over time.

## Security Concepts Demonstrated

- DNS security and DNSSEC architecture
- Asymmetric cryptography
- Cryptographic hashing
- Digital signatures
- Chain of trust
- Cryptographic key management
- Security configuration assessment
- Security automation and reporting

## Limitations

- Full DNSSEC authentication is delegated to a validating recursive resolver.
- The application does not independently verify the complete chain of trust or digital signatures.
- Algorithm recommendations are maintained through a hardcoded policy.
- Detailed DNSKEY and DS assessments are primarily designed for DNS zone apexes.
- DNS communication uses ordinary DNS rather than authenticated encrypted transport.
- DNS resolution failures do not conclusively establish DNSSEC validation failures.

## Future Enhancements

- Independent cryptographic signature verification
- DNS over HTTPS support
- Bulk domain assessment
- JSON and CSV report export
- Automated unit testing
- Command-line argument support

## Disclaimer

This project was developed for educational purposes and cybersecurity configuration assessment using publicly available DNS records.