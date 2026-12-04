# 26 — ACS credential threat: what shared CPE-side TR-069 credentials could allow

**External web research, dated 2026-12-04.** Nothing here was tested against Odido or Axiros systems. The credentials are deliberately not reproduced.
Labels: **[Doc]** = stated by the cited source; **[Inf]** = our inference.

## 1. Axiros AXESS / ACS vulnerabilities

- **CVE-2024-33898** (published 2024-06-24): an authorization bypass in AXESS 4.x and 5.0.0 that leads to **unauthenticated RCE**. Fixed in 4.3.2 and 5.0.3. The component is AXUserManager. The vendor fix restarts the *northbound* processes, so this is the operator/API side, not the CWMP listener. NSIDE says a successful attacker could reboot or reflash every managed router. Dates conflict: the vendor says the bug was detected 2024-03-18, while NSIDE says 2024-04-18. **[Doc]** https://cveawg.mitre.org/api/cve/CVE-2024-33898 · https://www.nsideattacklogic.de/advisories/NSIDE-SA-2024-002 · https://www.axiros.com/2024/03/vulnerability-in-axusermanager
- **CVE-2024-56316** (disclosed 2025-01-20, Y-Security): crafted **INFORM** requests on the TR-069 ports (9675 and 7547) cause a **permanent DoS** that needs no authentication and survives a restart. Affects 3.11.0, 4.0.0 and 5.0.0 to 5.2.0. Axiros shipped 5.2.1 silently on 2024-12-10, and Y-Security could not confirm that the bug is fully fixed. **[Doc]** https://www.y-security.de/news-en/axess-auto-configuration-server-denial-of-service-cve-2024-56316/
- No public conference talk dedicated to Axiros was found. Axiros appears in the vendor list in the Tal 2014 slides. **[Doc]** https://archive.hack.lu/2014/I-hunt-TR-069-admins-shahar-tal-hacklu.pdf
- **[Inf]** CVE-2024-56316 shows that the AXESS Inform parser has been reachable before authentication. We do not know Odido's AXESS version, or whether port 7548 is served by the same code path.

## 2. Attacking ACSs from the CPE side

- Check Point (Tal, DEF CON 22 / Hack.lu 2014) found these bugs:
  - OpenACS RCE through reflection and file upload (CVE-2014-2840).
  - GenieACS RCE through a non-global regex (CVE-2014-4956), running as root.
  - An undisclosed vendor "with a massive install base" that had an internal API auth bypass, two SQL injections, a DoS, and an arbitrary file write that led to RCE.

  **[Doc]** https://archive.hack.lu/2014/I-hunt-TR-069-admins-shahar-tal-hacklu.pdf
- The same work reports that 81% of the ACS deployments it observed used plain HTTP, and that shared secrets could be stolen by pointing a router at a rogue ACS. **[Doc]** same source.
- Hils & Böhme (arXiv, January 2020) tested ACSs with a honeyclient (a fake CPE):
  - GenieACS had no CWMP HTTP authentication at all.
  - GenieACS returned another customer's configuration, including VoIP credentials, when sent a spoofed serial number in the Inform.
  - GenieACS had an XXE flaw.
  - GenieACS accepted several Informs in one session, which confused per-device state.
  - OpenACS accepted replayed digest nonces.

  Valid CPE credentials were often unnecessary, and where they were needed, the shared ones were enough. **[Doc]** https://arxiv.org/abs/2001.02564
- GenieACS has also had later issues: CVE-2021-46704 (unauthenticated command injection) and CVE-2025-56015 (unauthenticated NBI access). Both are on the northbound side. **[Doc]** https://nvd.nist.gov/vuln/detail/CVE-2021-46704 · https://nvd.nist.gov/vuln/detail/CVE-2025-56015

## 3. Standard and guidance

- TR-069 Amendment 6 Corrigendum 1 (June 2020), §3.4.4:
  - The username SHOULD be `OUI-[ProductClass-]Serial` and MUST match the Inform DeviceId.
  - The password SHOULD be unique per CPE.
  - Without TLS, the ACS MUST use digest authentication.

  **[Doc]** https://www.broadband-forum.org/pdfs/tr-069-1-6-1.pdf
- §3.2: client certificates are OPTIONAL. A "generic" certificate shared across devices is allowed, but then the ACS SHOULD additionally authenticate each CPE with HTTP authentication. **[Doc]** same source.
- Connection Requests (ACS to CPE) MUST use HTTP digest authentication against ConnectionRequestUsername/Password, with a randomised URL path. **[Doc]** same source.
- "CheckCertificate" does not appear in the TR-069 text. **[Inf]** It is probably a vendor or Zyxel data-model parameter.
- With shared credentials, the ACS must identify devices by IP, serial number or MAC, all of which can be spoofed. Hils & Böhme found hardcoded credentials at 38 of 60 providers. They note this is harmless only if the ACS provisions no secrets, or if it replaces the shared credentials with unique ones after first contact. **[Doc]** https://arxiv.org/abs/2001.02564

## 4. Previous ISP cases

- **o2/Telefónica Germany** (RedTeam RT-SA-2015-005, published 2016-01-08):
  - The ACS URL and the initial credentials were hardcoded in the firmware, and the ACS identified devices by the WAN IP reported in the Inform.
  - Spoofed Informs returned **other customers' SIP credentials**, which allowed call fraud.
  - o2 blocked IP spoofing as a workaround. RedTeam recommended real per-CPE authentication instead.
  - Disclosure took about 16 months, and the BNetzA, BfDI and BSI were notified.

  **[Doc]** https://www.redteam-pentesting.de/en/advisories/rt-sa-2015-005/
- SEC Consult (2018) describes the same pattern: impersonating a CPE during zero-touch bootstrap to obtain SIP or PPPoE credentials. **[Doc]** https://sec-consult.com/blog/detail/tr-069-iot-before-it-was-cool/
- No Dutch or UK case of a leak of shared ACS credentials was found. The 2015 Radboud finding concerned default Wi-Fi keys, not TR-069. **[Doc]** https://nos.nl/nieuwsuur/artikel/2051330-radboud-universiteit-kraakt-wachtwoorden-internetrouters

## 5. Do ACSs push secrets at BOOTSTRAP?

- Yes, commonly. Zero-touch provisioning delivers VoIP credentials (Hils & Böhme), SIP and PPPoE credentials, firewall ACLs and per-device Connection Request credentials (SEC Consult). Tal lists SSID, VoIP, the full configuration including passwords, DNS, Wi-Fi and PPP as data an ACS controls. **[Doc]** https://arxiv.org/abs/2001.02564 · https://sec-consult.com/blog/detail/tr-069-iot-before-it-was-cool/ · https://archive.hack.lu/2014/I-hunt-TR-069-admins-shahar-tal-hacklu.pdf

## Assessment **[Inf]**

Someone holding the shared credentials can probably do the following:

1. Pass HTTP authentication as any NR5307.
2. Claim any serial number or IMEI in an Inform. Unless Odido binds identity to something else, such as the SIM or IMSI, the source IP, or a per-device secret set after bootstrap, this could hand over another subscriber's provisioning. On a 5G FWA product that mostly means Wi-Fi keys, the Connection Request password and the ACS-managed admin password, plus VoIP if Odido offers it.
3. Write false Inform or parameter data into that device's ACS record.
4. Reach the AXESS CWMP parser, the code path where CVE-2024-56316 lived.

Server-side RCE has only been published for the northbound interface (CVE-2024-33898). Whether impersonation actually works depends on how Odido identifies devices, and that can only be confirmed through coordinated disclosure, not testing.
