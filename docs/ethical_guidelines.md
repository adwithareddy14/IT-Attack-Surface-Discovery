# Ethical Guidelines



## 1. Authorised Scope



The project is restricted to passive research using publicly accessible information and permitted OSINT sources. It does not attempt to access, test or interfere with company systems.



## 2. Permitted Activities



The following activities are within the research scope:



- Reviewing publicly available Certificate Transparency records through Cert Spotter and CTLogs.dev.

- Retrieving DNS records (A, AAAA and CNAME) using public DNS resolution.

- Collecting publicly available IP network, ASN and routing information through RIPEstat.

- Accessing publicly indexed information through Shodan InternetDB.

- Consulting the National Vulnerability Database (NVD) for CVE descriptions, severity and configuration information.

- Analysing, correlating and organising collected public information.

- Performing offline data validation, statistical analysis and comparative assessment.



All collection must follow the relevant source terms, usage policies and rate limits.



## 3. Prohibited Activities



The project does not perform:



- Active port scanning or network scanning.

- Network probing or service enumeration against company infrastructure.

- Vulnerability scanning against third-party systems.

- Brute-force attacks or password guessing.

- Exploitation of vulnerabilities.

- Login attempts or authentication bypass.

- Accessing private or restricted systems.

- Denial-of-service testing or service disruption.

- Unauthorised access or intrusive verification.

- Collection of unnecessary personal information.



## 4. Data Handling



- Preserve original source observations where permitted.

- Maintain separate raw and processed datasets.

- Record collection timestamps, source names and source references.

- Do not publish API keys, credentials or other secrets.

- Do not expose unnecessary personal information.

- Follow applicable source terms, API limits and usage policies.

- Maintain backups before making significant changes to research data.



## 5. Attribution and Confidence



- Do not claim that an IP address or service belongs to a company without supporting evidence.

- Distinguish company-domain associations from verified infrastructure ownership.

- Treat ASN and routing information as network registration and routing evidence, not definitive proof of ownership.

- Account for shared hosting, cloud and CDN infrastructure.

- Do not automatically attribute observations under a parent-company domain to a subsidiary.

- Distinguish observed data, inferred associations, configuration-match candidates and manually reviewed findings.

- Do not treat a CVE match as proof of an exploitable vulnerability.

- Do not interpret CPE or version matches as proof that a component is installed, enabled or affected.



## 6. Responsible Reporting



Findings will be presented for academic research and comparative security analysis.



The report will describe evidence, collection limitations and attribution uncertainty. It will not make unsupported claims about the security posture of any organisation.



Any activity beyond passive public-source research requires appropriate written authorisation and must be outside this project's current scope.



## 7. Research Integrity



- Do not fabricate observations, records or results.

- Do not replace missing data with assumed values.

- Report collection failures, rate limits and source limitations.

- Maintain reproducible collection and analysis methods.

- Validate processed datasets against their original observations.

- Preserve distinctions between unique IP addresses and company-IP associations.

- Do not interpret missing observations as zero exposure or absence of risk.



## 8. Passive Collection and Evidence Quality



- Use only publicly accessible sources and permitted lookup methods.

- DNS resolution represents information returned by public resolvers during collection; it does not establish permanent asset availability.

- Certificate Transparency records may contain historical or stale names and do not prove that a subdomain is currently active.

- RIPEstat information describes network registration and routing relationships, not definitive company ownership.

- Shodan InternetDB information represents publicly indexed observations and may be incomplete or outdated.

- A Shodan `no_data` response does not establish the absence of exposed services.

- NVD configuration and version information must be evaluated carefully; uncertain cases require manual review.

- Record source information, observation timestamps and supporting evidence.

- Clearly distinguish verified observations, inferred associations and potential risks.

- Report unavailable sources, collection failures, incomplete coverage and data limitations.
