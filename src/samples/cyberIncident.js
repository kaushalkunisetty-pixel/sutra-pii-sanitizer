/**
 * Realistic synthetic cybersecurity incident sample containing all 6 supported PII types.
 * Formatted with multiple duplicate occurrences to demonstrate deterministic pseudonymization.
 *
 * NOTE: All test identifiers are mathematically checksummed (Luhn for cards, Verhoeff for Aadhaar)
 * using synthetic sample vectors.
 */
export const SYNTHETIC_INCIDENT_SAMPLE = `[CONFIDENTIAL // SEC-OPS INCIDENT REPORT #IR-2026-8841]
SEVERITY: CRITICAL | CLASSIFICATION: PRIVACY BREACH INVESTIGATION
REPORTED BY: SOC Tier 3 Lead (soc-lead@cyber-defense.io)
LOCATION: Mumbai Datacenter Node-4 (192.168.1.105)

--- INCIDENT SUMMARY ---
At 03:14 UTC, unauthorized exfiltration was flagged from perimeter host 10.0.4.15.
An automated diagnostic payload dumped cached customer payment profiles and KYC records into debug logs.
Network trace captured peer address fe80::1 and egress probe to gateway 172.16.0.1.

--- EXFILTRATED KYC & IDENTITY RECORDS ---
1. Primary Subject:
   - Name: Rajesh Sharma (Customer ID: CUST-88190)
   - Email: r.sharma@cyber-defense.io
   - Mobile: +91 98765 43210
   - Primary PAN: ABCPD1234F
   - Aadhaar Number: 9000 1234 5675
   - Corporate Card: 4532-0151-1283-0366

2. Secondary Account Holder:
   - Email: contact.priya@fintech-partners.in
   - Mobile: 022-28475900
   - Secondary PAN: AAACR5432K
   - KYC Aadhaar: 3675-9832-4012
   - Personal Card: 5425 2334 3010 9903

--- REPEATED ENTITY AUDIT TRAIL ---
Notification dispatcher re-sent authentication OTP to +91 98765 43210.
Card processor verified recurring authorization on card 4532-0151-1283-0366 at terminal 192.168.1.105.
Secondary verification email re-routed back to r.sharma@cyber-defense.io.
Tax filing entity status verified for PAN ABCPD1234F under Section 139A.

--- END INCIDENT DUMP ---`;

export const SYNTHETIC_CSV_SAMPLE = `Record_ID,Customer_Name,Email_Address,Contact_Phone,PAN_Number,Aadhaar_ID,Billing_IP,Credit_Card
REC-001,Rajesh Sharma,r.sharma@cyber-defense.io,+91 98765 43210,ABCPD1234F,9000 1234 5675,192.168.1.105,4532-0151-1283-0366
REC-002,Priya Nair,contact.priya@fintech-partners.in,022-28475900,AAACR5432K,3675-9832-4012,10.0.4.15,5425 2334 3010 9903
REC-003,Rajesh Sharma (Repeat),r.sharma@cyber-defense.io,+91 98765 43210,ABCPD1234F,9000 1234 5675,192.168.1.105,4532-0151-1283-0366`;
