# CDS Quantum Readiness Toolkit (qready)

qready finds where an organisation uses cryptography, rates each use against
quantum and present-day attacks, and turns the result into a client-ready
report with a migration roadmap.

It produces four files per assessment:

| File | What it is |
|---|---|
| `quantum-readiness-report.html` | Client report: readiness score, key messages, risk charts, priority actions, roadmap, endpoint and certificate tables, full findings list. One self-contained file; opens in any browser and prints to PDF. |
| `cbom.cdx.json` | Cryptography Bill of Materials in CycloneDX 1.6 format. The industry-standard inventory clients can load into their own tools. |
| `findings.csv` | Every finding with priority, risk score, location, evidence and the recommended replacement. |
| `scan-results.json` | Raw results for dashboards or tracking over time. |
| `quantum-readiness-report.pdf` | Optional (`--pdf`, or the checkbox in the web app). Landscape A4 with page numbers and a footer naming the client and scan date. |

## What it scans

**Source code and configuration**: 100+ rules for Java/Kotlin/Scala, Python, Go,
C#/.NET, JavaScript/TypeScript, C/C++ (OpenSSL, mbedTLS, liboqs), PHP, Ruby and
Rust, plus nginx, Apache, OpenSSH, OpenSSL config, YAML/JSON/properties and
Terraform. It finds RSA, ECC, DH, DSA, MD5, SHA-1, DES/3DES, RC4, ECB mode, weak
TLS versions, JWT algorithms, small key sizes, and post-quantum algorithms
already in use.

**Certificates and keys**: PEM/DER certificates, CSRs, public and private keys,
PKCS#12 bundles, OpenSSH keys and `authorized_keys`, PuTTY keys. Records the key
type and size, signature algorithm, expiry, and whether the certificate is a CA.
Private key material is never recorded, and encrypted keys are never opened.

**Network endpoints (TLS)**: TLS versions accepted (1.0 to 1.3), negotiated
cipher, server certificate, RSA key transport, and support for each
post-quantum key-exchange group (X25519MLKEM768, SecP256r1MLKEM768,
SecP384r1MLKEM1024, MLKEM768/1024 and the old Kyber draft). Post-quantum support
is detected with a hand-built TLS 1.3 ClientHello per group, so no post-quantum
library is needed on the scanning machine.

## Install

```bash
pip install "qready[ui] @ git+https://github.com/saravcds/CDSQToolkit.git"
```

Or from a local checkout:

```bash
pip install .            # command line
pip install ".[ui]"      # plus the web front end
```

Needs Python 3.10+.

## Use

Command line:

```bash
qready scan --client "Demo Bank" \
  --code ./repos --certs ./cert-store \
  --tls portal.example.com --tls api.example.com:8443 \
  --shelf-life 10 --threat-year 2030 \
  --out ./demo-bank-report
```

`--pdf` also writes a PDF of the report. `--tls-file hosts.txt` takes one host per line. `--include-deps` also scans
`node_modules`, `vendor` and virtual environments. For CI pipelines,
`--fail-on high` exits with code 2 when a high or critical finding exists. See
`docs/examples/client-ci-scan.yml` for a GitHub Actions example to give clients.

Web front end:

```bash
streamlit run app.py
```

Upload a zip of code/config/certificates, list the hosts, set the client's data
retention period, and download the report.

Try it on the bundled sample estate:

```bash
python samples/make_sample_certs.py samples/demo-bank/certs
qready scan --client "Demo Bank (sample data)" --code samples/demo-bank --out out/demo
```

## Deploy to Streamlit Community Cloud (password protected)

1. Go to https://share.streamlit.io, sign in with the GitHub account that owns
   this repo, and click **Create app** > **Deploy a public app from GitHub**.
2. Repository `saravcds/CDSQToolkit`, branch `main`, main file `app.py`.
   Pick a custom subdomain, e.g. `cds-qready`.
3. Open **Advanced settings** > **Secrets** and paste:
   ```toml
   app_password = "a-long-password-you-choose"
   ```
   Then click **Deploy**. `requirements.txt` and `packages.txt` (Chromium, for
   PDF export) are picked up automatically. The first build takes a few minutes.
4. Optional, to stop the app sleeping after 12 hours without visitors: in GitHub
   go to **Settings > Secrets and variables > Actions > Variables** and add
   `APP_URL` = your app's address. The `Keep app awake` workflow then opens it
   every 6 hours.

When `app_password` is set, the app shows a sign-in screen and hides the
"folder path on this machine" option, since on a server that would read the
server's own disk. To change the password, edit the secret in the app's
settings; the app restarts with the new one.

**Client data:** files uploaded to a hosted app are processed on Streamlit's
servers (deleted when the scan finishes). Use the hosted app for demos and for
scanning public endpoints. For real client source code, run qready on a CDS or
client machine.

## PDF export

PDF export drives a headless browser through Playwright. It uses Playwright's
own Chromium if installed, otherwise Google Chrome, otherwise Microsoft Edge
(built into Windows 10/11), so on most machines nothing else is needed after:

```bash
python -m pip install playwright      # included in the [ui] install
```

If no browser is found, run `python -m playwright install chromium`. When PDF
export is not possible, the HTML, CBOM, CSV and JSON files are still written.

The HTML report also has a **Save as PDF** button that opens the browser's print
dialog; choose "Save as PDF" as the printer. The print layout is the same.

## How risk is scored

Each finding gets a 0-100 risk score:

| Starting point | Score |
|---|---|
| Broken today (MD5, SHA-1, 3DES, RC4, ECB, TLS 1.0/1.1) | 80 |
| Quantum-vulnerable key exchange or encryption (RSA, ECDH, DH) | 70 |
| Quantum-vulnerable, use not clear | 65 |
| Quantum-vulnerable signature (RSA, ECDSA, EdDSA, DSA) | 55 |
| Quantum-weakened (AES-128, TLS 1.2 only) | 30 |
| Needs review | 25 |
| Quantum-safe or post-quantum | 0 |

Points are then added:

| Condition | Points |
|---|---|
| "Harvest now, decrypt later": data shelf life + migration years reach past the threat year (Mosca test) | +15 |
| RSA, DSA or DH key below 2048 bits | +15 |
| Signature key on a CA, or a certificate valid past the threat year | +15 |
| Seen on a live network endpoint | +10 |
| Private key stored unencrypted | +10 |

Medium-confidence findings are multiplied by 0.85, low-confidence ones (for
example inside comments) by 0.6.

Priority bands: Critical 85+, High 70+, Medium 40+, Low 1+, Info 0.

**Readiness score** (0-100): the share of cryptographic uses already in a good
state. Safe or post-quantum counts 1.0, weakened 0.6, needs review 0.5,
quantum-vulnerable 0.2, broken 0. Low-confidence findings are left out.

## Limits

- Static rules see direct API calls. Cryptography inside binaries, HSMs,
  databases, SaaS platforms or third-party libraries is not seen unless those
  libraries' source is scanned (`--include-deps`).
- Some findings need an engineer's judgement, for example whether an RSA key
  encrypts or signs, or the real AES key size.
- Network tests cover TLS only. SSH, IPsec VPN and STARTTLS (mail) probes are on
  the roadmap.
- The threat year is a planning assumption, not a prediction.
- Only scan systems the client has authorised in writing.

## Roadmap for the toolkit

1. AI-assisted code review for languages without rules (COBOL, ABAP, PL/SQL) and
   to confirm the context of each finding.
2. SSH and STARTTLS network probes; Java keystore parsing.
3. Cloud key inventory (AWS KMS, Azure Key Vault, GCP KMS) and load balancer
   TLS policies.
4. Trend tracking across quarterly scans.

## Development

```bash
pip install ".[dev]"
python -m pytest
```

The test suite starts local TLS servers (one post-quantum, one classical, one
legacy) to check the network scanner end to end. The post-quantum server test
needs Python linked to OpenSSL 3.5 or later and is skipped otherwise.
