# SentinelX Malware Analyzer

![SentinelX Background](screenshots/background.png)

**SentinelX** is a comprehensive, open-source malware analysis platform designed to statically analyze potentially malicious files, extract intelligence, map to MITRE ATT&CK techniques, and calculate risk scores using a combination of heuristics and pattern matching. It features both a modern web-based dashboard and an interactive Command Line Interface (CLI).

---

## 🚀 Key Features

- **Static File Analysis:** Supports PE (Windows executables), ELF (Linux binaries), Office documents, images, and APK (Android) files.
- **Hashes & Indicators:** Automatically computes MD5, SHA-1, SHA-256, and PE Imphash.
- **Risk Calculation Heuristics:** Calculates a threat score out of 100 based on entropy, packers, YARA rules, and dangerous capabilities.
- **Format-Aware Entropy:** Uses executable-section entropy for PE/ELF, decoded pixel entropy for images, and excludes compressed containers from entropy-based risk scoring. Raw file-byte entropy remains informational.
- **YARA Scanning:** Scans files against a set of predefined YARA rules.
- **Capabilities Extraction:** Identifies functionalities like anti-debugging, keylogging, and dangerous Android permissions.
- **Format-Specific Analysis:** Inspects executable imports and sections, ELF symbols and libraries, Office document indicators and VBA macros, and image dimensions and EXIF metadata.
- **MITRE ATT&CK Mapping:** Maps identified capabilities to specific MITRE ATT&CK tactics and techniques.
- **Network IOC Extraction:** Extracts domains, IP addresses, and URLs from the target binary.
- **Disassembly Engine:** Provides localized assembly-level inspection for executable code.

---

## 🏗 Architecture & Logic Diagram

The system operates by receiving a file via the Flask web interface or CLI, passing it through a pipeline of analysis modules, computing a final risk score, and storing/displaying the report.

```mermaid
graph TD
    A[User/Analyst] -->|Uploads File via Web GUI| B(Flask App - app.py)
    A -->|Provides File Path| C(Interactive CLI - cli.py)
    B --> D{Analysis Pipeline - analyze.py}
    C --> D
    
    D --> E[Hashing Engine]
    D --> F[Entropy Calculator]
    D --> G[Capabilities & File Type Analyzer]
    D --> H[Strings & Network IOC Extractor]
    D --> I[YARA Scanner]
    D --> J[Disassembler / Mitre Mapping]

    G -->|PE Files| K[pefile Analysis]
    G -->|APK Files| L[Androguard Analysis]
    
    E & F & H & I & J & K & L --> M(Risk Calculation Engine)
    
    M --> N[Generate JSON Report]
    N --> O[(Reports Directory)]
    N --> P[Web Report Visualization]
```

---

## ⚙️ How It Works

1. **Ingestion:** A file is submitted via the Web Dashboard or CLI.
2. **Identification:** The file type is detected (e.g., PE, APK, PDF) to route it to the appropriate specialized analyzer (like `pefile` for Windows executables).
3. **Information Extraction:** 
   - **Hashes:** Calculated immediately for threat intel lookup.
   - **Strings:** Extracted to find embedded IPs, URLs, or registry keys.
   - **YARA:** Scanned to match known malware signatures.
   - **Entropy:** Shannon entropy is calculated to detect packing/encryption.
4. **Risk Scoring:** The extracted data is passed to the risk engine. High entropy, matched YARA rules, and dangerous capabilities add weight to the risk score, producing a verdict (`SAFE`, `SUSPICIOUS`, `MALICIOUS`).
5. **Reporting:** The final data dictionary is exported as a JSON file based on its SHA-256 hash and visualized in the web interface.

---

## 💻 Installation & Setup

### Prerequisites
- Python 3.8+
- Windows/Linux OS

### 1. Clone the repository
```bash
# Navigate to the project directory
cd SentinelX/backend
```

### 2. Install Dependencies
It is recommended to use a virtual environment.
```bash
pip install -r requirements.txt
```

### 3. Run the Application
You can use the central launcher script to start the web server or CLI:
```bash
python run.py
```

## 🐳 Docker Deployment

Docker runs SentinelX with Waitress (not Flask's development server). Docker Engine and the Docker Compose plugin are required.

From the repository root:

```bash
docker compose up --build -d
docker compose ps
```

Open `http://127.0.0.1:5000`. The container exposes the app on the host loopback interface only. Use a TLS-enabled reverse proxy with authentication before making it available remotely.

Compose limits uploads to 100 MB by default and uses a 250 MB temporary filesystem to accommodate Werkzeug's temporary upload spool and the analyzer's saved copy. If you change the upload limit, adjust the `/tmp` `size` in `compose.yaml` accordingly.

Analysis reports persist in the `sentinelx-reports` Docker volume. `docker compose down` preserves reports; `docker compose down -v` removes them. The container runs as an unprivileged user, with a read-only root filesystem and dropped Linux capabilities. Malware samples are untrusted input: keep the host isolated and avoid running the service publicly without authentication.

Useful commands:

```bash
docker compose logs -f sentinelx
docker compose down
```


---


## 🗂 Directory Structure
- `app.py`: Main Flask application.
- `run.py`: Launcher script for Web or CLI modes.
- `analyze.py`: Core logic combining all modules and risk calculation.
- `yara_scanner.py`: Wrapper for YARA engine scanning.
- `capabilities.py`: Detects file type and extracts Android/PE capabilities.
- `mitre_mapping.py`: Connects findings to MITRE ATT&CK framework.
- `templates/`: HTML templates for the web interface.
- `reports/`: Stores analyzed samples' JSON reports.

---

## 🛡 Disclaimer
This tool is built for educational and defensive purposes only. Do not use this tool on systems or networks you do not own or do not have explicit permission to test. Always handle live malware in an isolated, virtualized environment.
