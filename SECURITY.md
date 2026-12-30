# Security Policy

## Project status

HNG Anomaly Detection Engine is an early-stage prototype. Do not assume it is production-ready or rely on it as your only DDoS or intrusion protection.

## Reporting a vulnerability

Please do not publish exploitable vulnerabilities, secrets, personal data or live server details in a public issue.

Until a private security-advisory process is configured for this repository, contact the maintainer through the contact details on the maintainer's GitHub profile. Include:
- A concise description of the issue.
- The affected file, component or version.
- Reproduction steps in an isolated test environment.
- The potential impact.

Do not test against systems you do not own or have explicit permission to assess.

## Deployment precautions

- Run the detector only on infrastructure you control.
- Keep the dashboard private and place it behind authentication.
- Restrict firewall privileges and review host firewall policy.
- Never commit webhook URLs, credentials, access tokens or production infrastructure details.
- Test automatic blocking and unblocking in a disposable VM before using a real server.
