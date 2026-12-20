# Authorization subjects

Every SENTINEL tool declares the authorization subject(s) it acts on. The policy gate extracts the concrete subject value from the call parameters and checks it against the engagement scope before execution; a missing or undeclared subject is denied. There is no unscoped external execution and no silent fallback to another subject type or field.

- Tools registered: 222
- Tools without a subject definition: 0

## Engagement scope fields

| Subject type | Scope field | Matching |
|---|---|---|
| domain | `domains` | exact or `*.apex` wildcard |
| ip | `ips` / `cidrs` | exact IP, or inside a declared CIDR |
| cidr | `cidrs` | range must fit inside a declared CIDR |
| url | `urls` (+ `domains`) | host in scope, or under a declared URL prefix |
| api_endpoint | `api_endpoints` / `urls` (+ `domains`) | host in scope, or under a declared endpoint prefix |
| cloud_account | `cloud_accounts` | exact account/subscription id or credential profile name |
| cloud_project | `cloud_projects` | exact project id or kubectl context name |
| organization | `organizations` | exact organization name/id |
| username | `usernames` | exact username |
| email | `emails` (+ `domains`) | exact email, or its domain is in scope |
| repository | `repositories` | exact repo/image reference; a declared entry ending in `/` is a prefix |
| interface | `interfaces` | exact interface/device name |
| local_artifact | `local_artifacts` | exact artifact id, or a path equal to / inside a declared path (resolved, so `..` and symlinks cannot escape) |

Legacy scope files with only `domains`/`ips`/`cidrs` keep working for host-subject tools. `sentinel assess <domain>` also declares `urls`/`api_endpoints` for the target and the current directory as a `local_artifacts` entry (for source-code/local scans during the assessment). Cloud, OSINT, interface and local-artifact subjects must be declared explicitly, e.g.:

```json
{
  "engagement": "Acme Q3",
  "domains": ["example.com", "*.example.com"],
  "cloud_accounts": ["123456789012"],
  "cloud_projects": ["acme-prod"],
  "usernames": ["acme_official"],
  "emails": ["security@example.com"],
  "repositories": ["ghcr.io/acme/"],
  "interfaces": ["wlan0mon"],
  "local_artifacts": ["/srv/acme-evidence"]
}
```

Tools whose subject parameter is not a declared tool parameter (e.g. `cloud_account` for prowler, `local_artifact` for kube-bench) accept it as a subject-only parameter: `--param cloud_account=123456789012`. It is preserved for the policy gate and shown in the tool input schema.

`inline` subjects are operator-supplied artifact values analyzed offline (hash/JWT/password/header analyzers): the value itself is the artifact, no engagement declaration is required, and the value is redacted from audit output. Inline is never valid on a network tool.

## Tools by subject type

| Subject type | Tools |
|---|---:|
| api_endpoint | 48 |
| cidr | 114 |
| cloud_account | 6 |
| cloud_project | 2 |
| domain | 117 |
| email | 4 |
| interface | 10 |
| ip | 117 |
| local_artifact | 78 |
| organization | 18 |
| repository | 7 |
| url | 115 |
| username | 4 |

## Per-tool subjects

| Tool | Kind | Network | Subject parameter(s) | Subject type(s) | Inline |
|---|---|---|---|---|---|
| adb | external | no | local_artifact | local_artifact | no |
| aide | external | no | config | local_artifact | no |
| aircrack-ng | external | no | capture_file | local_artifact | no |
| aireplay-ng | external | no | interface | interface | no |
| airodump-ng | external | no | interface | interface | no |
| amass | external | yes | target | domain/ip/cidr/url | no |
| api_endpoint_discovery | builtin | yes | target | url/api_endpoint/domain/ip/cidr | no |
| apkleaks | external | no | file | local_artifact | no |
| apktool | external | no | file | local_artifact | no |
| arjun | external | yes | target | url/api_endpoint/domain/ip/cidr | no |
| autopsy | external | no | local_artifact | local_artifact | no |
| aws | external | yes | cloud_account or profile | cloud_account | no |
| az | external | yes | subscription or cloud_account | cloud_account/organization | no |
| bandit | external | no | path | local_artifact | no |
| banner_grabber | builtin | yes | target | domain/ip/cidr/url | no |
| bettercap | external | no | interface | interface | no |
| bimi_check | builtin | yes | target | domain/ip/cidr/url | no |
| binwalk | external | no | file | local_artifact | no |
| bloodhound-python | external | yes | target; domain | domain/ip/cidr/url; domain/organization | no |
| bulk-extractor | external | no | file | local_artifact | no |
| burp | builtin | yes | api_base | api_endpoint/url/ip | no |
| caa_check | builtin | yes | target | domain/ip/cidr/url | no |
| cache_poisoning_probe | builtin | yes | target | url/api_endpoint/domain/ip/cidr | no |
| censys | external | yes | target | ip/domain/cidr | no |
| certipy | external | yes | target; domain | domain/ip/cidr/url; domain/organization | no |
| chainsaw | external | no | file | local_artifact | no |
| checkov | external | no | path | local_artifact | no |
| checksec | external | no | file | local_artifact | no |
| ciphey | external | no | file | local_artifact | no |
| clair | external | no | image | repository | no |
| clairvoyance | external | yes | target | url/api_endpoint/domain/ip/cidr | no |
| clickjacking_check | builtin | yes | target | url/api_endpoint/domain/ip/cidr | no |
| cloudsploit | external | yes | cloud_account or profile | cloud_account/organization | no |
| cookie_audit | builtin | yes | target | url/api_endpoint/domain/ip/cidr | no |
| cors_check | builtin | yes | target | url/api_endpoint/domain/ip/cidr | no |
| cosign | external | no | image | repository | no |
| crowbar | external | yes | target | domain/ip/cidr/url | no |
| csp_evaluator | builtin | yes | target | url/api_endpoint/domain/ip/cidr | no |
| cupp | external | no | wordlist | local_artifact | no |
| dalfox | external | yes | target | url/api_endpoint/domain/ip/cidr | no |
| ddrescue | external | no | file | local_artifact | no |
| dig | external | yes | target | domain/ip/cidr/url | no |
| directory_discovery | builtin | yes | target | url/api_endpoint/domain/ip/cidr | no |
| directory_listing_check | builtin | yes | target | url/api_endpoint/domain/ip/cidr | no |
| dirsearch | external | yes | target | url/api_endpoint/domain/ip/cidr | no |
| dive | external | no | image | repository | no |
| dns_records | builtin | yes | target | domain/ip/cidr/url | no |
| dns_zone_transfer_check | builtin | yes | target | domain/ip/cidr/url | no |
| dnsenum | external | yes | target | domain/ip/cidr/url | no |
| dnssec_check | builtin | yes | target | domain/ip/cidr/url | no |
| docker-bench-security | external | no | local_artifact | local_artifact | no |
| dockle | external | no | image | repository | no |
| email_auth_check | builtin | yes | target | domain/ip/cidr/url | no |
| email_header_analyzer | builtin | no | headers | local_artifact | yes |
| enum4linux-ng | external | yes | target | domain/ip/cidr/url | no |
| evil-winrm | external | yes | target | domain/ip/cidr/url | no |
| exiftool | external | no | file | local_artifact | no |
| exposed_files_check | builtin | yes | target | url/api_endpoint/domain/ip/cidr | no |
| falco | external | no | path | local_artifact | no |
| featherduster | external | no | file | local_artifact | no |
| feroxbuster | external | yes | target | url/api_endpoint/domain/ip/cidr | no |
| ffuf | external | yes | target | url/api_endpoint/domain/ip/cidr | no |
| fierce | external | yes | target | domain/ip/cidr/url | no |
| fls | external | no | file | local_artifact | no |
| foremost | external | no | file | local_artifact | no |
| frida | external | no | device | interface | no |
| gau | external | yes | target | url/api_endpoint/domain/ip/cidr | no |
| gcloud | external | yes | project or cloud_project | cloud_project/organization | no |
| gdb | external | no | file | local_artifact | no |
| gitleaks | external | no | path | local_artifact | no |
| gobuster | external | yes | target | url/api_endpoint/domain/ip/cidr | no |
| graphql-cop | external | yes | target | url/api_endpoint/domain/ip/cidr | no |
| graphql_introspection_check | builtin | yes | target | url/api_endpoint/domain/ip/cidr | no |
| grpc_reflection_probe | builtin | yes | target | domain/ip/cidr/url | no |
| grype | external | no | source | local_artifact/repository | no |
| h8mail | external | yes | email | email | no |
| hadolint | external | no | path | local_artifact | no |
| hash-identifier | external | no | hash | local_artifact | yes |
| hash_identifier | builtin | no | hash | local_artifact | yes |
| hashcat | external | no | file | local_artifact | no |
| hashdeep | external | no | path | local_artifact | no |
| hayabusa | external | no | file | local_artifact | no |
| hcxdumptool | external | no | interface | interface | no |
| holehe | external | yes | email | email | no |
| hping3 | external | yes | target | domain/ip/cidr/url | no |
| hsts_check | builtin | yes | target | url/api_endpoint/domain/ip/cidr | no |
| http_method_tampering_check | builtin | yes | target | url/api_endpoint/domain/ip/cidr | no |
| http_methods_check | builtin | yes | target | url/api_endpoint/domain/ip/cidr | no |
| http_probe | builtin | yes | target | url/api_endpoint/domain/ip/cidr | no |
| httpx | external | yes | target | domain/ip/cidr/url | no |
| hydra | external | yes | target | domain/ip/cidr/url | no |
| icat | external | no | file | local_artifact | no |
| ike-scan | external | yes | target | domain/ip/cidr/url | no |
| impacket-getnpusers | external | yes | target; domain | domain/ip/cidr/url; domain/organization | no |
| impacket-getuserspns | external | yes | target; domain | domain/ip/cidr/url; domain/organization | no |
| impacket-psexec | external | yes | target; domain | domain/ip/cidr/url; domain/organization | no |
| impacket-secretsdump | external | yes | target; domain | domain/ip/cidr/url; domain/organization | no |
| impacket-smbexec | external | yes | target; domain | domain/ip/cidr/url; domain/organization | no |
| impacket-wmiexec | external | yes | target; domain | domain/ip/cidr/url; domain/organization | no |
| inspec | external | no | path | local_artifact | no |
| ip_intel_offline | builtin | no | ip | local_artifact | yes |
| jadx | external | no | file | local_artifact | no |
| john | external | no | file | local_artifact | no |
| jpeginfo | external | no | file | local_artifact | no |
| jwt_analyzer | builtin | no | token | local_artifact | yes |
| jwt_tool | external | no | token | local_artifact | yes |
| jwt_weakness_check | builtin | no | token | local_artifact | yes |
| katana | external | yes | target | url/api_endpoint/domain/ip/cidr | no |
| kerbrute | external | yes | target; domain | domain/ip/cidr/url; domain/organization | no |
| kismet | external | no | interface | interface | no |
| kiterunner | external | yes | target | url/api_endpoint/domain/ip/cidr | no |
| kube-bench | external | no | local_artifact | local_artifact | no |
| kube-hunter | external | yes | target | domain/ip/cidr/url | no |
| kubeaudit | external | no | path | local_artifact | no |
| kubectl | external | yes | context or cloud_project | cloud_project/organization | no |
| kubescape | external | no | path | local_artifact | no |
| ldap_anonymous_bind_check | builtin | yes | target | domain/ip/cidr/url | no |
| ldapsearch | external | yes | target | domain/ip/cidr/url | no |
| log2timeline | external | no | file | local_artifact | no |
| lynis | external | no | local_artifact | local_artifact | no |
| maigret | external | yes | username | username | no |
| masscan | external | yes | target | domain/ip/cidr/url | no |
| medusa | external | yes | target | domain/ip/cidr/url | no |
| mentalist | external | no | config | local_artifact | no |
| mixed_content_check | builtin | yes | target | url/api_endpoint/domain/ip/cidr | no |
| mmls | external | no | file | local_artifact | no |
| mobsfscan | external | no | file | local_artifact | no |
| mongosh | external | yes | target | domain/ip/cidr/url | no |
| mta_sts_check | builtin | yes | target | domain/ip/cidr/url | no |
| mysql | external | yes | target | domain/ip/cidr/url | no |
| ncrack | external | yes | target | domain/ip/cidr/url | no |
| netcat | external | yes | target | domain/ip/cidr/url | no |
| netexec | external | yes | target | domain/ip/cidr/url | no |
| newman | external | yes | target; collection | url/api_endpoint/domain/ip/cidr; local_artifact | no |
| nikto | external | yes | target | url/api_endpoint/domain/ip/cidr | no |
| nmap | external | yes | target | domain/ip/cidr/url | no |
| nosqlmap | external | yes | target | domain/ip/cidr/url | no |
| ntp_check | builtin | yes | target | domain/ip/cidr/url | no |
| nuclei | external | yes | target | url/api_endpoint/domain/ip/cidr | no |
| objdump | external | no | file | local_artifact | no |
| objection | external | no | package | local_artifact | no |
| odat | external | yes | target | domain/ip/cidr/url | no |
| onesixtyone | external | yes | target | domain/ip/cidr/url | no |
| open_redirect_check | builtin | yes | target | url/api_endpoint/domain/ip/cidr | no |
| openscap | external | no | path | local_artifact | no |
| osv-scanner | external | no | path | local_artifact | no |
| outguess | external | no | file | local_artifact | no |
| pacu | external | yes | cloud_account or profile | cloud_account | no |
| password_strength | builtin | no | password | local_artifact | yes |
| patator | external | yes | target | domain/ip/cidr/url | no |
| photorec | external | no | file | local_artifact | no |
| ping | external | yes | target | domain/ip/cidr/url | no |
| pngcheck | external | no | file | local_artifact | no |
| polaris | external | no | path | local_artifact | no |
| prowler | external | yes | cloud_account or profile | cloud_account/organization | no |
| psql | external | yes | target | domain/ip/cidr/url | no |
| radare2 | external | no | file | local_artifact | no |
| rate_limit_probe | builtin | yes | target | url/api_endpoint/domain/ip/cidr | no |
| reaver | external | no | interface | interface | no |
| recon-ng | external | yes | target | domain/ip/url/organization | no |
| redis-cli | external | yes | target | domain/ip/cidr/url | no |
| regripper | external | no | file | local_artifact | no |
| reverse_dns | builtin | yes | target | domain/ip/cidr/url | no |
| robots_sitemap | builtin | yes | target | url/api_endpoint/domain/ip/cidr | no |
| rpcclient | external | yes | target | domain/ip/cidr/url | no |
| rustscan | external | yes | target | domain/ip/cidr/url | no |
| scalpel | external | no | file | local_artifact | no |
| scoutsuite | external | yes | cloud_account or profile | cloud_account/organization | no |
| security_headers_audit | builtin | yes | target | url/api_endpoint/domain/ip/cidr | no |
| semgrep | external | no | path | local_artifact | no |
| session_cookie_entropy | builtin | yes | target | url/api_endpoint/domain/ip/cidr | no |
| sherlock | external | yes | username | username | no |
| shodan | external | yes | target | ip/domain/cidr | no |
| smb_signing_check | builtin | yes | target | domain/ip/cidr/url | no |
| smbclient | external | yes | target | domain/ip/cidr/url | no |
| smbmap | external | yes | target | domain/ip/cidr/url | no |
| snmp_community_check | builtin | yes | target | domain/ip/cidr/url | no |
| snmpwalk | external | yes | target | domain/ip/cidr/url | no |
| snow | external | no | file | local_artifact | no |
| socialscan | external | yes | target | username/email | no |
| spiderfoot | external | yes | target | domain/ip/url/organization/email/username | no |
| sqlmap | external | yes | target | url/api_endpoint/domain/ip/cidr | no |
| sri_check | builtin | yes | target | url/api_endpoint/domain/ip/cidr | no |
| ssh-audit | external | yes | target | domain/ip/cidr/url | no |
| sslscan | external | yes | target | url/api_endpoint/domain/ip/cidr | no |
| sslyze | external | yes | target | url/api_endpoint/domain/ip/cidr | no |
| steghide | external | no | file | local_artifact | no |
| stegseek | external | no | file | local_artifact | no |
| strings | external | no | file | local_artifact | no |
| subdomain_enum | builtin | yes | target | domain/ip/cidr/url | no |
| subdomain_takeover_check | builtin | yes | target | url/api_endpoint/domain/ip/cidr | no |
| subfinder | external | yes | target | domain/ip/cidr/url | no |
| syft | external | no | source | local_artifact/repository | no |
| tcp_port_scan | builtin | yes | target | domain/ip/cidr/url | no |
| tcpdump | external | no | interface | interface | no |
| terrascan | external | no | path | local_artifact | no |
| testdisk | external | no | file | local_artifact | no |
| testssl | external | yes | target | url/api_endpoint/domain/ip/cidr | no |
| tfsec | external | no | path | local_artifact | no |
| theharvester | external | yes | domain | domain/organization | no |
| tls_inspect | builtin | yes | target | url/api_endpoint/domain/ip/cidr | no |
| tls_rpt_check | builtin | yes | target | domain/ip/cidr/url | no |
| traceroute | external | yes | target | domain/ip/cidr/url | no |
| tripwire | external | no | config | local_artifact | no |
| trivy | external | no | path | local_artifact/repository | no |
| tshark | external | no | interface | interface | no |
| upnp_discovery | builtin | yes | target | domain/ip/cidr/url | no |
| url_analyzer | builtin | no | url | local_artifact | yes |
| velociraptor | external | no | local_artifact | local_artifact | no |
| volatility3 | external | no | file | local_artifact | no |
| wafw00f | external | yes | target | url/api_endpoint/domain/ip/cidr | no |
| wapiti | external | yes | target | url/api_endpoint/domain/ip/cidr | no |
| waybackurls | external | yes | target | url/api_endpoint/domain/ip/cidr | no |
| websocket_probe | builtin | yes | target | url/api_endpoint/domain/ip/cidr | no |
| whois | external | yes | target | domain/ip/cidr/url | no |
| wifite | external | no | interface | interface | no |
| wpscan | external | yes | target | url/api_endpoint/domain/ip/cidr | no |
| yara | external | no | file | local_artifact | no |
| zap | external | yes | target | url/api_endpoint/domain/ip/cidr | no |
| zgrab2 | external | no | target_file | local_artifact | no |
| zmap | external | yes | target | domain/ip/cidr/url | no |
| zsteg | external | no | file | local_artifact | no |

