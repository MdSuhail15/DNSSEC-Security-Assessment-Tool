# DNSSEC Security Assessment Tool – Test Results

## 1. Testing Objective

The objective of testing is to verify that the application correctly identifies DNSSEC configurations, detects potential inconsistencies, handles DNS resolution errors and generates meaningful security assessment reports.

## 2. Testing Environment

| Component | Details |
|---|---|
| Operating System | Windows 11 |
| Programming Language | Python 3.12 |
| Library | dnspython |
| DNS Resolver | Cloudflare (1.1.1.1) |
| Testing Method | Manual functional testing |
| Testing Date | 28 November 2026 |

## 3. Test Summary

| Test ID | Domain | Expected Result | Actual Result | Status |
|---|---|---|---|---|
| TC01 | akamai.com | Authentication with DS warning | Authentication successful with one unmatched DS record | PASS |
| TC02 | cloudflare.com | Successful authentication | DNSSEC authenticated | PASS |
| TC03 | google.com | DNSSEC not detected | DNSSEC not detected | PASS |
| TC04 | amazon.com | DNSSEC not detected | DNSSEC not detected | PASS |
| TC05 | dnssec-failed.org | DNS resolution failure | DNS resolution failed | PASS |
| TC06 | testing.invalid | Domain does not exist | Domain does not exist | PASS |

## 4. Detailed Test Cases

### TC01 – DNSSEC Authentication with Configuration Warning

**Domain:** akamai.com

**Observed Results:**

- DNSKEY records: 3
- DS records: 2
- Matched DS records: 1
- Unmatched DS records: 1
- Algorithm: RSASHA256
- RRSIG detected: Yes
- Signature time status: Valid
- Signing key match: Yes
- AD flag: Set

**Final Verdict:** DNSSEC authenticated by resolver.

**Security Finding:** One published DS record did not match any retrieved DNSKEY. Possible explanations include key rotation, caching differences or an outdated DS record.

**Test Status:** PASS

### TC02 – Successful DNSSEC Authentication

**Domain:** cloudflare.com

**Observed Results:**

- DNSKEY records: 2
- DS records: 1
- Matched DS records: 1
- Unmatched DS records: 0
- Algorithm: ECDSAP256SHA256
- RRSIG detected: Yes
- Signature time status: Valid
- Signing key match: Yes
- AD flag: Set

**Final Verdict:** DNSSEC authenticated by resolver.

**Test Status:** PASS

### TC03 – DNSSEC Not Detected

**Domain:** google.com

**Observed Results:**

- DNSKEY records: 0
- DS records: 0
- RRSIG detected: No
- AD flag: Not set

**Final Verdict:** DNSSEC not detected.

**Test Status:** PASS

### TC04 – DNSSEC Not Detected

**Domain:** amazon.com

**Observed Results:**

- DNSKEY records: 0
- DS records: 0
- RRSIG detected: No
- AD flag: Not set

**Final Verdict:** DNSSEC not detected.

**Test Status:** PASS

### TC05 – DNS Resolution Failure

**Domain:** dnssec-failed.org

**Observed Results:**

- DNS resolution failed.
- The application handled the error without crashing.
- An appropriate error message was displayed.

**Test Status:** PASS

### TC06 – Nonexistent Domain

**Domain:** testing.invalid

**Observed Results:**

- The application handled the NXDOMAIN exception.
- An appropriate error message was displayed.
- The application terminated without crashing.

**Test Status:** PASS

## 5. Overall Test Results

| Metric | Result |
|---|---|
| Total Test Cases | 6 |
| Passed | 6 |
| Failed | 0 |
| Pass Rate | 100% |

## 6. Testing Limitations

- Testing was performed manually.
- DNS records and cryptographic keys may change over time.
- Results represent the DNS configurations observed at the time of testing.
- Full cryptographic DNSSEC authentication relies on the recursive resolver.
- DNS resolution failure alone does not conclusively establish a DNSSEC validation failure.
- Automated unit testing and broader edge-case testing have not yet been implemented.

## 7. Conclusion

All six manual functional test cases produced the expected results. The application successfully distinguished between authenticated DNS responses, potential configuration inconsistencies, domains where DNSSEC was not detected, DNS resolution failures and nonexistent domains.