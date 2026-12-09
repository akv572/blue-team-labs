# Blue Team Labs

A monthly series of small, working security tools I build as I grow toward a
SOC analyst career. Every project runs end to end, ships with a README that
states its honest scope, and is verified before it lands here.

## Projects

| Shipped | Project | What it does |
|---|---|---|
| 2026-12 | [AWS Security Automation](projects/2026-12-aws-security-automation/) | Lambda guardrails via EventBridge and CloudTrail: quarantine public S3 buckets, alert on IAM privilege escalation |
| 2026-11 | [mini-siem](projects/2026-11-mini-siem/) | Ingests Linux auth, Windows Security and web access logs into one SQLite schema, runs five YAML detection rules and writes a Markdown alert report |
| 2026-10 | [Phishing Header Analyzer](projects/2026-10-phishing-header-analyzer/) | Parses `.eml` files and scores phishing indicators: auth failures, display name spoofing, lookalike domains, Reply-To mismatches |

More drops land around the 15th of each month.
