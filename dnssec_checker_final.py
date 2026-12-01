import dns.resolver
import dns.dnssec
import dns.flags
import dns.rdatatype

algorithm_security = {
    1: "Must not use",
    3: "Must not use",
    5: "Must not use",
    6: "Must not use",
    7: "Must not use",
    8: "Recommended",
    10: "Not recommended",
    12: "Must not use",
    13: "Recommended",
    14: "Permitted",
    15: "Recommended",
    16: "Permitted"
}



from datetime import datetime, timezone

resolver = dns.resolver.Resolver()
resolver.nameservers = ["1.1.1.1"]
resolver.use_edns(edns=0, ednsflags=dns.flags.DO) #DNSSEC OK


def check_dnskey(domain):

    try:
        result = resolver.resolve(domain, "DNSKEY")

        return result

    except dns.resolver.NoAnswer:
        print("No DNSKEY records found.")
        return None


def main():

    domain = input("Enter a domain name: ").strip()

    try:
        dnskeys = check_dnskey(domain)
        analyse_dnskey(dnskeys)

        ds_records = check_ds(domain)
        analyse_ds(ds_records)

        matched_count, unmatched_count = validate_ds(
            dnskeys, ds_records
        )

        rrsig_result = check_rrsig(domain)
        analyse_rrsig(rrsig_result, dnskeys)

        dnssec_status = validate_dnssec(rrsig_result)

        generate_report(
            domain,
            dnskeys,
            ds_records,
            matched_count,
            unmatched_count,
            rrsig_result,
            dnssec_status
        )

    except dns.resolver.NXDOMAIN:
        print("Domain does not exist.")

    except dns.resolver.LifetimeTimeout:
        print("DNS query timed out.")

    except dns.resolver.NoNameservers:
        print("DNS resolution failed.")
        print("Possible DNSSEC failure or server error.")

    except Exception as e:
        print("Unexpected error:", e)


def analyse_dnskey(dnskeys):

    print("\n===== DNSKEY ASSESSMENT =====")

    if dnskeys is None:
        print("No DNSKEY records available for assessment.")
        return

    print("Total DNSKEY records:", len(dnskeys))

    for key in dnskeys:

        print("\nKey Tag:", dns.dnssec.key_id(key))

        print("Flags:", key.flags)
        print("Protocol:", key.protocol)

        print("Algorithm ID:", key.algorithm)

        print("Algorithm Name:",
              dns.dnssec.algorithm_to_text(key.algorithm))

        print("Algorithm Status:",
              algorithm_security.get(key.algorithm, "Not assessed"))

        if key.flags == 256:
            print("Key Type: Zone Signing Key (ZSK)")

        elif key.flags == 257:
            print("Key Type: Key Signing Key (KSK)")

        else:
            print("Key Type: Other")

        print("-------------------------")

def check_ds(domain):

    try:
        result = resolver.resolve(domain, "DS")
        return result

    except dns.resolver.NoAnswer:
        return None

def analyse_ds(ds_records):

    print("\n===== DS RECORD ASSESSMENT =====")

    if ds_records is None:
        print("No DS records found.")
        return

    print("Total DS records:", len(ds_records))

    digest_types = {
        1: "SHA-1",
        2: "SHA-256",
        3: "GOST",
        4: "SHA-384"
    }

    for ds in ds_records:

        print("\nKey Tag:", ds.key_tag)

        print("Algorithm ID:", ds.algorithm)

        print("Algorithm Name:",
              dns.dnssec.algorithm_to_text(ds.algorithm))

        print("Digest Type:", ds.digest_type)

        print("Digest Algorithm:",
              digest_types.get(ds.digest_type, "Unknown"))

        print("Digest:", ds.digest.hex())

        print("-------------------------")

def validate_ds(dnskeys, ds_records):

    print("\n===== DS-DNSKEY VALIDATION =====")

    if dnskeys is None or ds_records is None:
        print("Insufficient records for validation.")
        return None, None

    matched_count = 0
    unmatched_count = 0

    for ds in ds_records:

        print("\nDS Key Tag:", ds.key_tag)

        matched = False

        for key in dnskeys:

            if dns.dnssec.key_id(key) == ds.key_tag:

                calculated_ds = dns.dnssec.make_ds(
                    dnskeys.rrset.name,
                    key,
                    ds.digest_type,
                    validating=True
                )

                if calculated_ds == ds:

                    print("Key Tag Match: Yes")
                    print("Digest Match: Yes")

                    matched = True
                    break

        if matched:
            matched_count += 1

        else:
            print("Warning: No matching DNSKEY found.")
            unmatched_count += 1

    print("\nTotal DS Records:", len(ds_records))
    print("Matched DS Records:", matched_count)
    print("Unmatched DS Records:", unmatched_count)

    if matched_count > 0:
        print("DS-DNSKEY Status: Matching trust path candidate found")

    else:
        print("DS-DNSKEY Status: No matching trust path found")

    return matched_count, unmatched_count

def check_rrsig(domain):

    try:
        result = resolver.resolve(domain, "A")
        return result

    except dns.resolver.NoAnswer:
        return None

def analyse_rrsig(result, dnskeys):

    print("\n===== RRSIG ASSESSMENT =====")

    if result is None:
        print("No DNS response available.")
        return

    found = False

    for rrset in result.response.answer:

        if rrset.rdtype == dns.rdatatype.RRSIG:

            found = True

            for record in rrset:

                print("\nType Covered:",
                      dns.rdatatype.to_text(record.type_covered))

                print("Algorithm:",
                      dns.dnssec.algorithm_to_text(record.algorithm))

                print("Key Tag:", record.key_tag)
                print("Signer Name:", record.signer)

                inception = datetime.fromtimestamp(
                    record.inception, timezone.utc
                )

                expiration = datetime.fromtimestamp(
                    record.expiration, timezone.utc
                )

                print("Inception:", inception)
                print("Expiration:", expiration)

                now = datetime.now(timezone.utc)

                if inception <= now <= expiration:
                    print("Signature Time Status: Valid")

                elif now < inception:
                    print("Signature Time Status: Not yet valid")

                else:
                    print("Signature Time Status: Expired")

                matched = False

                if dnskeys is not None:

                    for key in dnskeys:

                        if (
                            dns.dnssec.key_id(key) == record.key_tag
                            and key.algorithm == record.algorithm
                            and dnskeys.rrset.name == record.signer
                        ):
                            matched = True
                            break

                if matched:
                    print("Signing Key Match: Yes")

                else:
                    print("Signing Key Match: Not found")

                print("-------------------------")

    if not found:
        print("No RRSIG records returned.")

def validate_dnssec(result):

    print("\n===== DNSSEC AUTHENTICATION =====")

    if result is None:
        print("No DNS response available.")
        return None

    if result.response.flags & dns.flags.AD:

        print("Authenticated Data Flag: Set")
        print("DNSSEC Validation: Successful")

        return True

    else:

        print("Authenticated Data Flag: Not set")
        print("DNSSEC Validation: Not confirmed")

        return False
    
def generate_report(domain, dnskeys, ds_records,
                    matched_count, unmatched_count,
                    rrsig_result, dnssec_status):

    print("\n========================================")
    print("       DNSSEC SECURITY ASSESSMENT")
    print("========================================")

    print("Domain:", domain)
    print("DNS Resolver:", resolver.nameservers[0])

    print("Assessment Time:",
          datetime.now(timezone.utc))

    print("\n----- SUMMARY -----")

    print("DNSKEY Records:",
          len(dnskeys) if dnskeys is not None else 0)

    print("DS Records:",
          len(ds_records) if ds_records is not None else 0)

    print("Matched DS Records:",
          matched_count if matched_count is not None
          else "Not assessed")

    print("Unmatched DS Records:",
          unmatched_count if unmatched_count is not None
          else "Not assessed")

    rrsig_found = False

    if rrsig_result is not None:

        for rrset in rrsig_result.response.answer:

            if rrset.rdtype == dns.rdatatype.RRSIG:
                rrsig_found = True
                break

    print("RRSIG Detected:",
          "Yes" if rrsig_found else "No")

    print("\n----- FINAL VERDICT -----")

    if dnssec_status is True:
        print("DNSSEC: AUTHENTICATED BY RESOLVER")

    elif dnssec_status is None:
        print("DNSSEC: UNABLE TO ASSESS")

    elif dnskeys is None and ds_records is None and not rrsig_found:
        print("DNSSEC: NOT DETECTED")

    else:
        print("DNSSEC: AUTHENTICATION NOT CONFIRMED")

    print("\n----- RECOMMENDATIONS -----")

    if dnskeys is None and ds_records is None and dnssec_status is False and not rrsig_found:

        print("[WARNING] DNSSEC protection not detected.")
        print("Consider enabling DNSSEC if you manage this domain.")

    if unmatched_count is not None and unmatched_count > 0:

        print("[WARNING] Unmatched DS records detected.")
        print("Investigate key rotation or outdated DS records.")

    if dnskeys is not None:

        unique_algorithms = {key.algorithm for key in dnskeys}

        for algorithm in unique_algorithms:

            status = algorithm_security.get(
                algorithm, "Not assessed"
            )

            if status == "Recommended":
                print("[PASS] Recommended algorithm:",
                    dns.dnssec.algorithm_to_text(algorithm))

            elif status == "Permitted":
                print("[INFO] Permitted algorithm:",
                    dns.dnssec.algorithm_to_text(algorithm))

            else:
                print("[WARNING] Review algorithm:",
                    dns.dnssec.algorithm_to_text(algorithm),
                    "-", status)


if __name__ == "__main__":
    main()