# Code Scanning Reports

Place screenshots and scan results from your security tools here.

## Expected Files

| File | Source |
|------|--------|
| `codeql-results.png` | Screenshot of the GitHub Security tab → Code scanning alerts page |
| `snyk-report.png` | Screenshot of `snyk test` output or Snyk dashboard |
| `npm-audit.txt` | Output of `npm audit` saved as text |

## How to Generate Each Report

### 1. GitHub CodeQL (free for public repos)
1. Push the repo to GitHub.
2. Go to **Settings → Code security and analysis → Code scanning → Set up CodeQL analysis**.
3. After the scan finishes, screenshot the **Security → Code scanning alerts** page.

### 2. Snyk
```bash
npm install -g snyk
snyk auth                # opens browser to authenticate
snyk test                # scans dependencies
snyk test > snyk-report.txt
snyk monitor             # continuous monitoring
```

### 3. npm audit
```bash
npm audit > scans/npm-audit.txt
npm audit fix            # auto-fix where possible
```

### 4. Bandit (only if Python is used)
Not applicable to this Node.js project.

### 5. SonarQube (optional)
- Run a local SonarQube instance with Docker:
  ```bash
  docker run -d -p 9000:9000 sonarqube:latest
  ```
- Run `sonar-scanner` from the project root.
- Screenshot the dashboard.

## Remediation Notes

Document any vulnerabilities found and how they were addressed:

| ID | Severity | Description | Action Taken |
|----|----------|-------------|--------------|
| _e.g. CVE-2023-XXXX_ | High | Vulnerable transitive dep | Updated parent package |
| _CodeQL js/sql-injection_ | High | False positive — query uses prepared statement | Suppressed with comment |
