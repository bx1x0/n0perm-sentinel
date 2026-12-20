# Tool catalogue

222 tools: 50 built-in (pure Python, zero install) + 172 external adapters (capability-detected).

External adapters are proven by contract/fixture + fake-binary tests; per-tool verification status (Implemented / Fixture-tested / Real-binary-verified, safe localhost probes only) is recorded by `sentinel verify-tools` in [VERIFICATION-MATRIX.md](VERIFICATION-MATRIX.md) — absent binaries cap at Fixture-tested. Intrusive tools require a per-action approval at the central policy gate, and every tool's authorization subject must be declared in the engagement scope (see [AUTHORIZATION-SUBJECTS.md](AUTHORIZATION-SUBJECTS.md)).


## active-directory

- `bloodhound-python` (external, bloodhound-python) — Authorised AD assessment: collect BloodHound attack-path graph data (users, computers, sessions, ACLs) from a DC.
- `certipy` (external, certipy) — Authorised AD assessment: enumerate AD CS certificate authorities/templates and flag ESC misconfigurations (find mode only; no enrolment or exploitation).
- `impacket-getnpusers` (external, impacket-GetNPUsers) — Authorised AD assessment: list accounts with Kerberos pre-authentication disabled (AS-REP roastable); optionally request AS-REP hashes (hash material never stored).
- `impacket-getuserspns` (external, impacket-GetUserSPNs) — Authorised AD assessment: list accounts with SPNs (Kerberoastable); optionally request TGS hashes (hash material never stored).
- `impacket-psexec` (external, impacket-psexec) — Authorised AD assessment: run one command via SMB service creation (psexec) with supplied credentials.
- `impacket-secretsdump` (external, impacket-secretsdump) — Authorised AD assessment: DCSync/SAM credential dump check. Findings report counts/types only; no hash, key or password material is ever stored in findings.
- `impacket-smbexec` (external, impacket-smbexec) — Authorised AD assessment: run one command via SMB service execution (smbexec) with supplied credentials.
- `impacket-wmiexec` (external, impacket-wmiexec) — Authorised AD assessment: run one command over WMI (wmiexec) with supplied credentials.
- `kerbrute` (external, kerbrute) — Authorised AD assessment: Kerberos username enumeration or single-user password brute-force from a file (threads capped, --safe lockout guard on by default). Password-spray mode is deliberately not offered.
- `ldapsearch` (external, ldapsearch) — Authorised AD assessment: LDAP directory query against a DC (anonymous or bind with a password file; raw passwords are never placed on argv).
- `onesixtyone` (external, onesixtyone) — Authorised assessment: test SNMP community strings from a file against one host (credential guessing; communities never placed on argv).
- `smbclient` (external, smbclient) — Authorised assessment: list SMB shares or list one share's contents (anonymous, or auth file; raw passwords are never placed on argv).
- `snmpwalk` (external, snmpwalk) — Authorised assessment: SNMP v1/v2c walk of a bounded OID subtree (community via -c, redacted in metadata; v3 passphrases are not offered as base cannot redact them).

## api

- `clairvoyance` (external, clairvoyance) — Recover a GraphQL schema from field suggestions on an in-scope endpoint (writes schema JSON to output path).
- `graphql-cop` (external, graphql-cop) — Audit an in-scope GraphQL endpoint for common misconfigurations (introspection, batching, suggestions).
- `jwt_tool` (external, jwt_tool) — Decode and audit a JWT locally (weak-secret dictionary check when a wordlist is given). No network mode.
- `kiterunner` (external, kr) — Discover API routes on an in-scope URL with kiterunner wordlists (concurrency capped).
- `newman` (external, newman) — Run a local Postman collection against an in-scope base URL (injected as the baseUrl env variable).
- `zap` (external, zaproxy) — OWASP ZAP quick scan (spider + passive/active checks) of an in-scope URL, headless command mode.

## binary

- `binwalk` (external, binwalk) — Identify embedded files and signatures inside a binary/firmware image.
- `checksec` (external, checksec) — Report binary hardening: RELRO, canary, NX, PIE, FORTIFY.
- `exiftool` (external, exiftool) — Read file metadata (EXIF and friends); flags GPS and author data.
- `foremost` (external, foremost) — Carve embedded files from a disk/binary image by header.
- `gdb` (external, gdb) — Inspect a binary in batch mode (preset read-only commands).
- `objdump` (external, objdump) — Disassemble / inspect an object file; flags dangerous libc calls.
- `radare2` (external, r2) — Analyse a binary with radare2 (preset read-only commands).
- `steghide` (external, steghide) — Inspect a JPEG/WAV file for steghide-embedded data.
- `strings` (external, strings) — Extract printable strings; surfaces URLs, emails and paths.
- `volatility3` (external, vol) — Analyse a memory image with a Volatility 3 plugin.
- `yara` (external, yara) — Match a local file against a YARA rules file.

## cloud

- `aws` (external, aws) — Read-only AWS CLI queries against the operator's own account (service/operation allowlist; every mutating operation is rejected).
- `az` (external, az) — Read-only Azure CLI list/show queries against the operator's own subscription (command allowlist; mutating commands are rejected).
- `checkov` (external, checkov) — Scan local infrastructure-as-code for policy violations (JSON).
- `cloudsploit` (external, cloudsploit) — Scan the operator's cloud account for misconfigurations with CloudSploit (read-only checks).
- `cosign` (external, cosign) — Verify a container image signature (key-based or keyless identity/issuer). Verification only.
- `dive` (external, dive) — Analyze a container image's layers for wasted space (CI mode, non-interactive).
- `docker-bench-security` (external, docker-bench-security) — Check the local Docker host against the CIS Docker Benchmark.
- `falco` (external, falco) — Validate a local Falco rules file (check mode only; never starts the runtime sensor).
- `gcloud` (external, gcloud) — Read-only gcloud list queries against the operator's own GCP account (command allowlist; mutating commands are rejected).
- `grype` (external, grype) — Scan a local path or container image for known vulnerabilities (JSON).
- `hadolint` (external, hadolint) — Lint a local Dockerfile for best-practice and shell issues (JSON).
- `kube-bench` (external, kube-bench) — Check the local Kubernetes node against the CIS Kubernetes Benchmark.
- `kube-hunter` (external, kube-hunter) — Probe a Kubernetes host remotely for exposed services and known weaknesses.
- `kubeaudit` (external, kubeaudit) — Audit local Kubernetes manifests for insecure settings (privileged containers, root users, missing limits).
- `kubectl` (external, kubectl) — Read-only Kubernetes inspection of the operator's configured cluster (get/describe/version/auth can-i only; mutating verbs are rejected).
- `kubescape` (external, kubescape) — Scan local Kubernetes manifests against NSA/MITRE hardening frameworks (JSON).
- `pacu` (external, pacu) — Run a read-only Pacu enumeration module against the operator's AWS account (enum modules only; privesc, exfiltration and persistence modules are rejected).
- `polaris` (external, polaris) — Audit local Kubernetes manifests against Polaris best-practice checks (JSON).
- `prowler` (external, prowler) — Audit a cloud account (AWS/Azure/GCP) against security best-practice checks using the operator's own credentials.
- `scoutsuite` (external, scout) — Audit a cloud account (AWS/Azure/GCP) with ScoutSuite using the operator's own credentials.
- `syft` (external, syft) — Generate an SBOM (package inventory) for a local path or container image (JSON).
- `terrascan` (external, terrascan) — Scan local infrastructure-as-code for compliance violations (JSON).
- `tfsec` (external, tfsec) — Scan local Terraform code for security misconfigurations (JSON).
- `trivy` (external, trivy) — Scan a local filesystem path or container image for vulnerabilities, secrets and misconfigurations (JSON).

## compliance

- `aide` (external, aide) — AIDE file-integrity check against the existing database (read-only).
- `clair` (external, clairctl) — Container image vulnerability report via a local Clair server.
- `dockle` (external, dockle) — Container image CIS-Docker-benchmark checks with Dockle (JSON).
- `hashdeep` (external, hashdeep) — Recursive hashing / hashdeep audit against a known-hash file.
- `inspec` (external, inspec) — Chef InSpec compliance profile run against the local host (JSON).
- `lynis` (external, lynis) — Host security audit with Lynis (quick, read-only).
- `openscap` (external, oscap) — SCAP/XCCDF compliance evaluation with oscap (no remediation).
- `tripwire` (external, tripwire) — Tripwire integrity check against the existing database (read-only).

## crypto

- `hash_identifier` (builtin) — Identify a hash/digest format offline (MD5/SHA family, bcrypt, argon2, scrypt, crypt formats, NTLM, MySQL...) and flag weak/fast password hashing. No cracking.
- `jwt_analyzer` (builtin) — Decode and audit a JWT offline: alg=none, expiry, dangerous header params (kid/jku/x5u), sensitive claims; optionally verify an HS* signature with a supplied secret.
- `password_strength` (builtin) — Estimate password strength offline: entropy, common/dictionary/keyboard/sequence patterns, crack-time estimates. The password is never echoed back.

## database

- `mongosh` (external, mongosh) — Read-only MongoDB checks on an in-scope host (fixed eval allowlist; caller JavaScript is never accepted).
- `mysql` (external, mysql) — Read-only MySQL/MariaDB queries on an in-scope host (fixed query allowlist; caller SQL is never accepted).
- `nosqlmap` (external, nosqlmap) — Test an in-scope web app / MongoDB endpoint for NoSQL injection (fixed attack modes only).
- `odat` (external, odat) — Probe an in-scope Oracle TNS listener (SID guessing / tnscmd ping only; no credential or file modules).
- `psql` (external, psql) — Read-only PostgreSQL queries on an in-scope host (fixed query allowlist; credentials via ~/.pgpass, never argv).
- `redis-cli` (external, redis-cli) — Read-only Redis checks on an in-scope host (PING / INFO / CONFIG GET of allowlisted keys only).

## dns

- `caa_check` (builtin) — Check Certification Authority Authorization (CAA) records: which CAs may issue certificates for the domain, wildcard policy, and iodef incident reporting.
- `dns_records` (builtin) — Enumerate A/AAAA/MX/TXT/NS/CNAME/SOA records for a domain using the system resolver plus a DNS wire-format client.
- `dns_zone_transfer_check` (builtin) — Attempt an AXFR zone transfer against the domain's nameservers; a successful transfer leaks the full zone. Scope-gated.
- `dnssec_check` (builtin) — Check DNSSEC signing: DS records at the parent, DNSKEY records in the zone, algorithm strength, and whether the resolver sets the AD (authenticated data) flag. Flags unsigned zones and broken chains of trust.
- `reverse_dns` (builtin) — Reverse-DNS (PTR) lookup for an IP address or hostname, with forward-confirmation of the returned name.
- `subdomain_enum` (builtin) — Discover subdomains by resolving a wordlist of common labels (with wildcard-DNS detection); optionally merge certificate-transparency names from crt.sh.

## email

- `bimi_check` (builtin) — Check Brand Indicators for Message Identification (BIMI): the <selector>._bimi TXT record, logo URL (l=) and Verified Mark Certificate URL (a=). BIMI only displays with DMARC enforcement, which this tool notes but does not re-check.
- `email_auth_check` (builtin) — Check SPF, DKIM and DMARC records for a domain and flag missing or weak email-authentication policy (spoofing risk).
- `email_header_analyzer` (builtin) — Analyse raw email headers offline: SPF/DKIM/DMARC Authentication-Results, From/Return-Path/Reply-To alignment, Received chain, Message-ID domain.
- `mta_sts_check` (builtin) — Check MTA-STS: the _mta-sts TXT record plus the HTTPS policy file (mode enforce/testing/none, max_age, mx patterns). Without enforce mode, SMTP TLS can be downgraded by a network attacker.
- `tls_rpt_check` (builtin) — Check SMTP TLS Reporting (TLS-RPT): the _smtp._tls TXT record and its rua reporting destinations, which surface TLS downgrade/failure reports from senders.

## forensics

- `autopsy` (external, autopsy) — Probe the local Autopsy installation (version/listing only; does not start the web UI).
- `bulk-extractor` (external, bulk_extractor) — Scan a disk image for emails, URLs, card numbers and other features (values redacted where sensitive).
- `chainsaw` (external, chainsaw) — Hunt through Windows EVTX logs with Sigma-style rules.
- `ddrescue` (external, ddrescue) — Copy data from a damaged image/device with a mapfile.
- `fls` (external, fls) — List file and directory names in a disk image (Sleuth Kit).
- `hayabusa` (external, hayabusa) — Build a detection timeline from Windows EVTX logs.
- `icat` (external, icat) — Extract one file by inode from a disk image (Sleuth Kit); output is summarised, not dumped.
- `log2timeline` (external, log2timeline) — Build a Plaso supertimeline from a disk image/file.
- `mmls` (external, mmls) — Display the partition table of a disk image (Sleuth Kit).
- `photorec` (external, photorec) — Carve deleted files from a disk image by signature (batch mode).
- `regripper` (external, rip.pl) — Parse a Windows registry hive with RegRipper plugins.
- `scalpel` (external, scalpel) — Carve files from a disk image using header/footer rules.
- `testdisk` (external, testdisk) — Analyse a disk image partition table (batch analyse, no writes).
- `velociraptor` (external, velociraptor) — List Velociraptor artifacts or show its version (preset read-only commands, no arbitrary VQL).

## mobile

- `adb` (external, adb) — Inspect a locally attached Android device/emulator with adb (preset read-only modes).
- `apkleaks` (external, apkleaks) — Scan an APK for leaked URIs, endpoints and secrets (values redacted).
- `apktool` (external, apktool) — Decode an APK's resources and smali with apktool.
- `frida` (external, frida-ps) — List processes/applications on a local or USB device with frida-ps.
- `jadx` (external, jadx) — Decompile an APK/DEX to Java sources with jadx.
- `mobsfscan` (external, mobsfscan) — Static security scan of mobile source/APK with mobsfscan.
- `objection` (external, objection) — Run a preset objection command against an app on a locally attached device (no arbitrary commands).

## network

- `amass` (external, amass) — Attack-surface / subdomain enumeration (passive by default).
- `banner_grabber` (builtin) — Connect to a TCP port and capture the service banner; identify the service and flag version disclosure. Scope-gated.
- `bettercap` (external, bettercap) — Authorised assessment: bounded LAN host discovery (net.probe + net.show) on a local interface. No spoofing/MITM modules are exposed. Intrusive.
- `dnsenum` (external, dnsenum) — DNS enumeration: records, zone transfer check, subdomain brute force.
- `enum4linux-ng` (external, enum4linux-ng) — SMB/NetBIOS enumeration: shares, users, groups, OS and signing info.
- `fierce` (external, fierce) — DNS reconnaissance: zone transfer attempt and subdomain brute force.
- `grpc_reflection_probe` (builtin) — Detect gRPC-style HTTP/2 endpoints: send the HTTP/2 prior-knowledge client preface (h2c) plus an empty SETTINGS frame and parse the server's frames. Flags cleartext h2c; reflection itself is not enumerated (that needs full HPACK/protobuf), so a detected endpoint is reported for follow-up with a real gRPC client. Optional TLS+ALPN mode.
- `hping3` (external, hping3) — Authorised assessment: crafted-packet probe of one in-scope host (SYN/ICMP/UDP, count capped at 10; no flood modes). Intrusive; root required.
- `httpx` (external, httpx) — Probe an HTTP(S) service: status, title, server and technologies.
- `ike-scan` (external, ike-scan) — Authorised assessment: IKE/IPsec VPN discovery and transform enumeration against one in-scope host (main mode by default; aggressive mode is intrusive and hash material is never stored).
- `ip_intel_offline` (builtin) — Classify an IP address offline: private/public, loopback, reserved, CGNAT, documentation ranges, multicast, IPv4-mapped IPv6, reverse-DNS name form.
- `ldap_anonymous_bind_check` (builtin) — Send an LDAP anonymous bind (empty DN, empty password) and report whether the directory accepts it. Anonymous bind often allows unauthenticated enumeration of users/groups.
- `masscan` (external, masscan) — Fast asynchronous port scan (rate capped; usually needs privileges).
- `netcat` (external, nc) — TCP connect/banner check with netcat (-z, no data sent).
- `netexec` (external, nxc) — Network service enumeration/auth check (nxc); no module execution.
- `nmap` (external, nmap) — Port scan with service/version detection and optional safe NSE scripts.
- `ntp_check` (builtin) — Check the NTP service (version/stratum) and send a single mode-7 monlist detection request: a monlist response means the server can be abused for UDP amplification DDoS. Detection only, one packet.
- `rpcclient` (external, rpcclient) — Run a single read-only MS-RPC enumeration command (null session by default).
- `rustscan` (external, rustscan) — Fast port discovery handing open ports to nmap service detection.
- `smb_signing_check` (builtin) — Send an SMB negotiate request and parse the SecurityMode: flag SMB1, and signing enabled-but-not-required / disabled, which enables NTLM relay attacks.
- `smbmap` (external, smbmap) — Enumerate SMB shares and read/write permissions.
- `snmp_community_check` (builtin) — Send SNMPv1 GET sysDescr.0 with well-known community strings (default: public; at most 5, operator-supplied) and flag any that answer. Default communities disclose full device inventory; migrate to SNMPv3 authPriv.
- `ssh-audit` (external, ssh-audit) — SSH server algorithm/configuration audit (JSON output).
- `subfinder` (external, subfinder) — Passive subdomain enumeration from public sources.
- `tcp_port_scan` (builtin) — TCP connect scan of selected ports (ranges allowed, capped), flagging risky exposed services. Scope-gated.
- `tcpdump` (external, tcpdump) — Bounded packet capture summary on a local interface (packet count capped, numeric output, optional BPF filter). Passive; capture privileges required.
- `tshark` (external, tshark) — Bounded packet capture summary on a local interface (packet count and duration capped; optional display filter). Passive; capture privileges required.
- `upnp_discovery` (builtin) — Unicast an SSDP M-SEARCH to the in-scope target (never multicast) and parse UPnP responses: SERVER/LOCATION disclosure, and the amplification/SSRF surface of an exposed UPnP stack.
- `zgrab2` (external, zgrab2) — Authorised assessment: application-layer banner grab (HTTP/SSH/SMTP/FTP/TLS) for targets listed in a file. Operator must ensure every listed target is in scope (file contents cannot be scope-checked).
- `zmap` (external, zmap) — Authorised assessment: fast single-port scan of an in-scope CIDR/host (bandwidth and result count capped). Intrusive; root required.

## osint

- `censys` (external, censys) — Look up an in-scope IP/host in Censys (host view only; uses the operator's configured API credentials).
- `dig` (external, dig) — Query DNS records for a domain.
- `h8mail` (external, h8mail) — Check an email address against breach data sources configured for h8mail.
- `holehe` (external, holehe) — Check whether an email address is registered on websites.
- `maigret` (external, maigret) — Check whether a username exists across many sites (maigret, found-only output).
- `ping` (external, ping) — Check host reachability and round-trip time (count capped).
- `recon-ng` (external, recon-ng) — Run an allowlisted recon-ng module against an in-scope domain (non-interactive, single command string built only from validated values).
- `sherlock` (external, sherlock) — Check whether a username exists across social networks.
- `shodan` (external, shodan) — Look up an in-scope IP/host in Shodan (host view only; uses the operator's configured API key).
- `socialscan` (external, socialscan) — Check username/email availability across social platforms (taken accounts are reported).
- `spiderfoot` (external, sf.py) — Run allowlisted SpiderFoot OSINT modules against an in-scope domain/IP (JSON output).
- `theharvester` (external, theHarvester) — Gather emails, hosts and IPs for a domain from public sources.
- `traceroute` (external, traceroute) — Trace the network path to a host in scope.
- `whois` (external, whois) — Look up domain/IP registration details.

## password

- `crowbar` (external, crowbar) — Test credentials against an in-scope RDP/VNC/OpenVPN service with Crowbar (threads capped).
- `cupp` (external, cupp) — Improve a local wordlist with CUPP (leet/number mutations); writes <wordlist>.cupp.txt locally.
- `evil-winrm` (external, evil-winrm) — Run a single command over WinRM on a host in scope with supplied credentials (also confirms shell access).
- `hash-identifier` (external, hash-identifier) — Identify the likely type of a hash string.
- `hashcat` (external, hashcat) — Crack hashes in a local file with hashcat (mode + attack type).
- `hydra` (external, hydra) — Test credentials against a network service in scope (threads capped, stops on first valid login by default).
- `john` (external, john) — Crack password hashes in a local file with John the Ripper, or show previously cracked results.
- `medusa` (external, medusa) — Test credentials against a network service in scope (threads capped).
- `mentalist` (external, mentalist) — Open a saved Mentalist wordlist-generation config (GUI tool; headless runs may exit immediately after loading the config).
- `ncrack` (external, ncrack) — Test credentials against an in-scope network service with Ncrack (timing capped).
- `patator` (external, patator) — Test credentials against an in-scope service with Patator (fixed login modules, threads capped).

## sast

- `bandit` (external, bandit) — Python security linting with Bandit (JSON output).
- `gitleaks` (external, gitleaks) — Secret scanning of a git repo / directory (redacted JSON).
- `osv-scanner` (external, osv-scanner) — Known-vulnerability scan of dependency manifests/lockfiles (OSV).
- `semgrep` (external, semgrep) — Static analysis with Semgrep rules (JSON output).

## stego

- `ciphey` (external, ciphey) — Automatically decode/decrypt an encoded file with Ciphey.
- `featherduster` (external, featherduster) — Analyse ciphertext for ECB/block-cipher weaknesses with featherduster.
- `jpeginfo` (external, jpeginfo) — Check JPEG integrity and dimensions; flags warnings, comments and appended data.
- `outguess` (external, outguess) — Extract data hidden in a JPEG with outguess.
- `pngcheck` (external, pngcheck) — Verify PNG structure and list chunks; flags text chunks and CRC errors.
- `snow` (external, snow) — Extract a SNOW whitespace-steganography message from a text file.
- `stegseek` (external, stegseek) — Crack a steghide passphrase with a wordlist (recovered passphrase is redacted).
- `zsteg` (external, zsteg) — Detect LSB steganography in PNG/BMP files (all checks).

## web

- `api_endpoint_discovery` (builtin) — Probe common API roots and schema/documentation paths (/api/v1, /openapi.json, /swagger-ui, /graphql...) with soft-404 baseline detection; flag openly accessible schemas, docs and data collections.
- `arjun` (external, arjun) — Hidden HTTP parameter discovery.
- `burp` (builtin) — List issues from a local Burp Suite REST API (read-only).
- `cache_poisoning_probe` (builtin) — Benign web-cache-poisoning probe: send unkeyed-header candidates (X-Forwarded-Host/-Proto/-For, X-Host, X-Original-URL) with a marker value and check whether the marker is reflected into the body/redirect while the response is publicly cacheable. Reflection + cacheable = poisonable; nothing is stored by us.
- `clickjacking_check` (builtin) — Check X-Frame-Options and CSP frame-ancestors; flag pages any site can frame (clickjacking / UI redress).
- `cookie_audit` (builtin) — Audit Set-Cookie flags (Secure, HttpOnly, SameSite, __Host-/__Secure- prefix rules, lifetime).
- `cors_check` (builtin) — Test CORS policy with a foreign Origin and Origin: null; flags reflected origins, especially with credentials.
- `csp_evaluator` (builtin) — Evaluate the Content-Security-Policy header in depth: unsafe-inline/unsafe-eval, wildcards, data:/http: sources, and missing default-src/object-src/base-uri/frame-ancestors. Report-only and <meta> policies are called out as weaker.
- `dalfox` (external, dalfox) — XSS scanner (worker count capped, POC output).
- `directory_discovery` (builtin) — Probe a small built-in list of sensitive/interesting paths (.env, .git, admin, backups, actuator...) with soft-404 baseline detection.
- `directory_listing_check` (builtin) — Fetch common directory paths and detect autoindex directory listings, which disclose file names and often backups/source that were never linked.
- `dirsearch` (external, dirsearch) — Web path scanner (extensions and threads capped).
- `exposed_files_check` (builtin) — Probe for publicly exposed sensitive files (.git, .env, backups, DB dumps, private keys, cloud credentials) and confirm hits by content signature with soft-404 filtering. Secret values are never copied into findings.
- `feroxbuster` (external, feroxbuster) — Recursive content discovery (depth/threads/rate capped, JSON lines).
- `ffuf` (external, ffuf) — Fast web fuzzer for content discovery (rate capped, JSON output).
- `gau` (external, gau) — Fetch known URLs from web archives (getallurls).
- `gobuster` (external, gobuster) — Directory/file brute forcing with a wordlist (threads capped).
- `graphql_introspection_check` (builtin) — POST a GraphQL introspection query to the endpoint and flag enabled introspection / exposed GraphiQL IDE, which hand attackers the full API schema.
- `hsts_check` (builtin) — Evaluate Strict-Transport-Security against preload criteria (max-age >= 31536000, includeSubDomains, preload directive) and flag missing/short/HTTP-served policies.
- `http_method_tampering_check` (builtin) — Probe verb tampering safely: PUT/DELETE/PATCH and X-HTTP-Method-Override are sent only to a random sentinel path that cannot hold real data, so a 2xx means the server honours write methods / overrides without the expected 405/501 rejection.
- `http_methods_check` (builtin) — Send OPTIONS and flag dangerous allowed methods (TRACE/PUT/DELETE/CONNECT); optionally verify TRACE.
- `http_probe` (builtin) — Probe an HTTP(S) target: status, redirect chain, title, server header and technology fingerprint from headers/body.
- `jwt_weakness_check` (builtin) — Offline JWT weakness check on a supplied token: alg=none, missing/far-future expiry, dangerous header params (kid/jku/x5u), and HS* signatures verifiable with a small built-in list of notorious weak secrets.
- `katana` (external, katana) — Web crawler for endpoint discovery (depth/rate capped, JSONL).
- `mixed_content_check` (builtin) — Parse the page for http:// subresources (script, iframe, form, img, media...). On an HTTPS page these are mixed content: active content is blocked/unsafe, passive content leaks. Use assume_https to assess an HTTP lab page as it would behave under HTTPS.
- `nikto` (external, nikto) — Web server scanner (DOS tuning excluded, time capped).
- `nuclei` (external, nuclei) — Template-based vulnerability scanning (severity/tag filtered, rate capped).
- `open_redirect_check` (builtin) — Test common redirect parameters for open-redirect behaviour using an external test URL (no redirect is followed).
- `rate_limit_probe` (builtin) — Send a bounded burst (hard cap 20 requests, stops at the first 429) and report whether rate limiting engages, including Retry-After / RateLimit headers. Absence within 20 requests is reported as 'not observed', not proof there is none.
- `robots_sitemap` (builtin) — Fetch and analyse robots.txt (disallowed/interesting paths) and sitemap.xml (URL inventory).
- `security_headers_audit` (builtin) — Audit HTTP security headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy).
- `session_cookie_entropy` (builtin) — Fetch the target and estimate the entropy of session-like cookie values (length, charset, Shannon bits, numeric/sequential shapes); flag guessable session IDs. Cookie values are never echoed in evidence.
- `sqlmap` (external, sqlmap) — SQL injection detection only (level/risk capped, no dumping).
- `sri_check` (builtin) — Check cross-origin <script> and stylesheet <link> tags for Subresource Integrity (integrity=) hashes; a compromised CDN otherwise gets script execution on your origin.
- `sslscan` (external, sslscan) — TLS/SSL cipher and protocol scan with sslscan.
- `sslyze` (external, sslyze) — TLS/SSL configuration scan: protocols, ciphers, certificate, known flaws.
- `subdomain_takeover_check` (builtin) — Fetch the target and match the body against dangling-service fingerprints (GitHub Pages, Heroku, S3, Azure, Shopify...), combined with an operator-supplied CNAME target. Fingerprint + matching CNAME = likely takeover; this tool never claims the resource.
- `testssl` (external, testssl.sh) — TLS/SSL configuration check with testssl.sh.
- `tls_inspect` (builtin) — Inspect a TLS endpoint: certificate validity/expiry, issuer, SAN coverage, protocol and cipher strength.
- `url_analyzer` (builtin) — Offline URL risk analysis: scheme, embedded credentials, punycode/homograph hosts, IP hosts, suspicious query parameters, shorteners. No network traffic.
- `wafw00f` (external, wafw00f) — Detect and fingerprint a web application firewall.
- `wapiti` (external, wapiti) — Web vulnerability scanner (injection/XSS/etc., JSON report).
- `waybackurls` (external, waybackurls) — Fetch URLs known to the Wayback Machine for a domain.
- `websocket_probe` (builtin) — Attempt an RFC 6455 WebSocket upgrade handshake; on success verify Sec-WebSocket-Accept and re-probe with a foreign Origin to detect missing Origin validation (cross-site WebSocket hijacking risk).
- `wpscan` (external, wpscan) — WordPress scanner: version, plugins/themes and known vulnerabilities.

## wireless

- `aircrack-ng` (external, aircrack-ng) — Offline dictionary attack against a captured WPA/WEP handshake file from an authorised assessment. Recovered key is never stored in findings.
- `aireplay-ng` (external, aireplay-ng) — Lab/authorised assessment ONLY: send a small, capped number of deauthentication frames (or injection test) against your own AP/client. Intrusive.
- `airodump-ng` (external, airodump-ng) — Lab/authorised wireless survey: passive 802.11 capture listing nearby APs/clients (CSV output). Bounded by executor timeout; monitor mode + root required.
- `hcxdumptool` (external, hcxdumptool) — Lab/authorised assessment: capture PMKID/handshake material to a pcapng file for offline analysis. Intrusive: actively probes APs. Root + monitor mode.
- `kismet` (external, kismet) — Lab/authorised wireless survey: passive 802.11 detection/IDS with Kismet (no ncurses UI). Root + monitor-mode interface required.
- `reaver` (external, reaver) — Lab/authorised assessment ONLY: WPS PIN attack against a single specified AP. Intrusive; root + monitor mode. Recovered PIN/PSK are never stored in findings.
- `wifite` (external, wifite) — Lab/authorised assessment ONLY: automated wireless attack against a single specified AP (WPA/WPS). Intrusive; root + monitor mode required.
