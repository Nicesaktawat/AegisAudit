# Privacy Policy — AegisAudit

Last updated: December 22, 2026

AegisAudit (`aegis-audit`) is an Atlassian Forge app developed by Saktawat Pairachsaranon for security compliance posture scoring, remediation tracking, and executive reporting across Jira and Confluence.

## Data Processing
- **Atlassian platform data:** Issue keys, summaries, statuses, labels, descriptions, and related Jira/Confluence metadata are processed within the Atlassian Forge runtime strictly to compute compliance posture scores, suggest remediation sub-tasks, identify a security reviewer via Atlassian APIs, and publish reports to Confluence.
- **External lookups:** Public vulnerability identifiers (e.g., CVE IDs) and technical keywords may be queried against the public NVD API for metadata enrichment. No personal data is sent to external databases.
- **Personal data storage:** AegisAudit does not collect, sell, or store personal user data outside Atlassian Cloud.

## Data Retention & Removal
Uninstalling AegisAudit from an Atlassian site revokes its access to that site's data immediately. Generated Jira issues and Confluence pages remain inside the customer's Atlassian instance under their own retention controls.

## Contact
For questions or support, please open an issue at https://github.com/Nicesaktawat/AegisAudit/issues.
