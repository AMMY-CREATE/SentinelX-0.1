# SentinelX

SentinelX is an open-source tool for **static malware analysis**. It provides a browser-based dashboard and a command-line interface (CLI) for inspecting suspicious files, extracting indicators, and producing a heuristic risk assessment. It is intended for security researchers, incident responders, students, and defensive analysis.

> **License:** SentinelX is licensed under the [MIT License](LICENSE). Check the licenses of third-party dependencies separately.

## What it analyzes

| Format | Examples | Analysis |
| --- | --- | --- |
| PE | `.exe`, `.dll`, `.sys` | Sections, imports, executable-section entropy, and capabilities |
| ELF | Linux executables | Sections, symbols/libraries where available, capabilities, and executable-section entropy |
| Office | Word, Excel, PowerPoint, and RTF documents | Document metadata and VBA macro indicators |
| Images | PNG, JPEG, BMP, GIF, WebP, TIFF, ICO | Image metadata, dimensions, printable strings, and decoded-pixel entropy |
| APK | Android packages | Package and permission analysis |

The web upload flow accepts these supported formats. Other file types are rejected by the web interface.

## How it works

1. **Ingest and identify:** The web dashboard accepts a file upload; the CLI accepts a local file path. SentinelX detects the format using file extensions and file signatures.
2. **Extract static indicators:** It calculates MD5, SHA-1, and SHA-256 hashes; extracts printable strings and network indicators (domains, IP addresses, and URLs); and runs format-specific inspection.
3. **Measure relevant entropy:** Whole-file byte entropy is retained as information. PE and ELF risk scoring uses executable-section entropy; images report decoded-pixel entropy; compressed Office and APK containers are not treated as high-entropy executables.
4. **Assess risk:** Heuristics combine findings such as suspicious macros, Android permissions, packer indicators, applicable high entropy, capabilities, and MITRE ATT&CK mappings. The CLI can also scan against a YARA rules file supplied by the analyst.
5. **Report:** The web app renders a report and stores JSON by SHA-256. The CLI writes JSON and, by default, HTML reports.

The risk score is a **heuristic triage aid, not a definitive malware verdict**. A low score does not prove a file is safe, and a high score is not proof that it is malicious. The web upload flow does not automatically receive a YARA rules file; use the CLI `--yara` option to provide custom rules.

### Risk score guide

The score is capped at 100. Current verdict thresholds are:

| Score | Verdict |
| --- | --- |
| 0-29 | Likely safe |
| 30-59 | Suspicious |
| 60-100 | Malicious |

The heuristic adds points for findings such as high-risk APK permissions, suspicious VBA macros, packers, applicable entropy above 7 bits per byte, YARA matches, selected capabilities, and MITRE ATT&CK mappings. These values are rules of thumb, not calibrated probabilities. Entropy from images, Office containers, and APK containers is not used as executable-packing evidence.

## Requirements

- Python 3.12 recommended (the Docker image uses Python 3.12).
- Docker Engine and the Docker Compose plugin for container deployment.
- Windows, Linux, or macOS for local Python use. Some native dependencies may require platform-specific build tools.

## Run locally

From the repository root, create and activate a virtual environment, install dependencies, and start the web server:

### Windows PowerShell

```powershell
Set-Location .\backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
waitress-serve --listen=127.0.0.1:5000 --threads=4 malware_analyzer.app:app
```

### Linux or macOS

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
waitress-serve --listen=127.0.0.1:5000 --threads=4 malware_analyzer.app:app
```

Open **http://127.0.0.1:5000**. The dashboard and backend are served by the same Flask application; a separate frontend development server is not required. Check backend readiness at **http://127.0.0.1:5000/healthz**.

To stop the local server, press `Ctrl+C` in its terminal. For the interactive launcher, run `python run.py` from the `backend` directory and choose the web or CLI option.

By default, local web uploads are limited to 500 MB, stored temporarily under the operating system's temporary directory, and removed after analysis. Web JSON reports are saved under `backend/reports`. Set `MAX_UPLOAD_SIZE_MB`, `UPLOAD_FOLDER`, or `REPORTS_FOLDER` in the environment to override these defaults.

### CLI analysis

Run these commands from `backend` with the virtual environment activated:

```powershell
python -m malware_analyzer.cli "C:\path\to\suspicious-file.exe"
```

On Linux or macOS:

```bash
python -m malware_analyzer.cli /path/to/suspicious-file
```

By default, the CLI writes JSON and HTML reports to `backend/reports`. Useful options:

```text
--outdir PATH     Choose the report output directory
--no-html         Write JSON only
--strings N       Set how many strings to include in the HTML report
--yara PATH       Scan with a YARA rules file
```

## Deploy with Docker Compose

From the repository root:

```powershell
docker compose up --build -d
docker compose ps
```

Open **http://127.0.0.1:5000**. To follow logs or stop the service:

```powershell
docker compose logs -f sentinelx
docker compose down
```

Reports are stored in the named `sentinelx-reports` volume. `docker compose down` keeps the volume; **`docker compose down -v` deletes it**.

Configuration:

- `SENTINELX_PORT` changes the host port (default `5000`), for example in PowerShell: `$env:SENTINELX_PORT = "5001"`.
- `MAX_UPLOAD_SIZE_MB` sets the upload limit (default `100` in Compose).
- Compose mounts a 250 MB temporary filesystem at `/tmp` for upload processing. If you raise the upload limit, raise the `/tmp` size in `compose.yaml` as well to allow room for upload buffering and analysis.
- `UPLOAD_FOLDER` and `REPORTS_FOLDER` are configured by Compose. Reports persist in the named volume; uploaded samples are stored temporarily.

The Compose port is bound to `127.0.0.1`, and the container runs as a non-root user with a read-only root filesystem and dropped Linux capabilities. The application does **not** provide user authentication. Do not expose it directly to the Internet; remote deployment needs a properly configured TLS reverse proxy, authentication, and suitable resource limits.

## Project layout

```text
.
├── compose.yaml
├── README.md
└── backend/
    ├── Dockerfile
    ├── requirements.txt
    ├── run.py
    ├── malware_analyzer/
    │   ├── app.py                 # Flask dashboard and upload/report routes
    │   ├── analyze.py             # Analysis pipeline and heuristic risk score
    │   ├── capabilities.py        # Format detection and format-specific inspection
    │   ├── entropy.py             # Entropy calculations
    │   ├── hashes.py              # File hashes
    │   ├── strings_extractor.py   # Printable strings
    │   ├── network_iocs.py        # Network indicator extraction
    │   ├── mitre_mapping.py       # Capability-to-MITRE ATT&CK mapping
    │   ├── yara_scanner.py        # Optional YARA scanning
    │   ├── templates/             # Dashboard and report pages
    │   └── static/                # Frontend assets
    ├── reports/                   # Generated local reports
    └── tests/                     # Automated tests
```

## Development and tests

From `backend` with dependencies installed:

```powershell
python -m pytest tests -q
```

The web application has a JSON health endpoint at `/healthz`. The upload form submits to `/analyze`; generated web reports can be reopened by their SHA-256 hash.

## Safe handling and limitations

- Analysis is static: SentinelX does not execute the uploaded sample as part of its analysis. Static parsers can still have vulnerabilities, so handle untrusted files in an isolated, patched environment.
- Use an isolated virtual machine or analysis host for suspicious samples. Do not analyze files you are not authorized to inspect.
- Reports may contain extracted strings, document metadata, hashes, and network indicators. Protect reports as potentially sensitive data.
- Risk results are heuristic and should be reviewed alongside other evidence and trusted security tools.
- Before redistribution or commercial use, check third-party dependency licenses as well as the project license.
