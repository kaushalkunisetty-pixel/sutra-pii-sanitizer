
# 🛡️ SUTRA
### Secure Utility for Text Redaction & Anonymization

**Privacy-first. Browser-local. Built for secure data sharing.**

SUTRA is a browser-based Personally Identifiable Information (PII) detection and sanitization application. It helps individuals and organizations identify sensitive information in text documents and CSV files, classify detected entities, and produce sanitized versions without sending document contents to external servers or AI APIs.

🌐 **Live Application:** https://sutra-pii-sanitizer.vercel.app  
💻 **GitHub Repository:** https://github.com/kaushalkunisetty-pixel/sutra-pii-sanitizer

---

## 1. 🎯 Problem Statement Alignment

Organizations and individuals regularly share text logs, resumes, support tickets, and clinical notes containing sensitive Personally Identifiable Information (PII).

Accidentally exposing this information creates privacy, security, and compliance risks.

**SUTRA directly addresses the hackathon problem statement:**

Design and build a browser-based data sanitization tool that accepts pasted text or `.txt` / `.csv` files, automatically detects, classifies, and redacts sensitive PII entirely on the client side without sending document data to an external server.

| Hackathon Requirement | SUTRA Implementation |
|---|---|
| Browser-based sanitization | Entire detection and redaction workflow executes in the browser |
| Paste raw text | Integrated document input workspace |
| Upload TXT and CSV | Local browser-based file handling |
| Detect email addresses | Pattern-based email detection |
| Detect phone numbers | Indian and international phone detection |
| Detect IP addresses | IPv4 and IPv6 detection |
| Detect Indian PAN | PAN format detection and structural checks |
| Detect Aadhaar | 12-digit format and Verhoeff checksum validation |
| Detect credit cards | Candidate detection with mandatory Luhn validation |
| Full Mask | Replaces sensitive entities with redacted placeholders |
| Partial Mask | Preserves limited context while concealing sensitive characters |
| Consistent Pseudonymization | Repeated identifiers map to the same synthetic placeholder |
| Audit and comparison | Original and sanitized side-by-side comparison with entity counts |
| Download sanitized output | One-click sanitized document download |

**SUTRA is designed around the central requirement of the problem statement: sensitive document processing stays client-side.**

---

## 2. 🚀 Key Features

### 🔍 Multi-Category PII Detection

SUTRA identifies and classifies six categories of sensitive information:

- **Email Addresses** — Email patterns with domain and boundary checks.
- **Phone Numbers** — Indian and international phone formats.
- **IP Addresses** — IPv4 and IPv6 address patterns with validation.
- **Indian PAN** — Ten-character PAN format and structural checks.
- **Aadhaar Numbers** — Twelve-digit format with Verhoeff checksum validation.
- **Credit Card Numbers** — Candidate detection with Luhn Mod-10 validation.

### 🔐 Three Sanitization Modes

**1. Full Mask**

Completely conceals detected sensitive information using category-labelled redaction placeholders.

Example: `person@example.com` → `[REDACTED: EMAIL]`

**2. Partial Mask**

Preserves limited information for verification while hiding sensitive characters.

Examples:
- Email: `p***n@example.com`
- Phone: `XXXXXX3210`
- Aadhaar: `XXXX-XXXX-1234`
- Credit card: `XXXX-XXXX-XXXX-1234`

**3. Consistent Pseudonymization**

Replaces sensitive identifiers with deterministic, category-specific synthetic placeholders.

Examples:
- `EMAIL_01`
- `PHONE_01`
- `PAN_01`
- `AADHAAR_01`
- `CARD_01`
- `IP_01`

Repeated occurrences of the same original identifier receive the same placeholder throughout the document.

### 📊 Security Operations Dashboard

The application provides:

- Live entity detection counts.
- Category-wise detection statistics.
- Highlighted sensitive entities in the original document.
- Sanitized output preview.
- Synchronized side-by-side document views.
- Redaction mode selection.
- Synthetic incident and CSV sample loaders.

### 📁 TXT and CSV Processing

- Paste text directly into the workspace.
- Upload `.txt` and `.csv` files.
- Process content locally in the browser.
- Preserve CSV rows, columns, and quoted values.
- Handle escaped quotes and multiline CSV fields.
- Download sanitized output.

---

## 3. 🔒 Privacy and Security Architecture

Privacy is a core design decision, not an additional feature.

SUTRA uses a browser-local processing architecture.

**Document contents are not intentionally transmitted to:**
- External application servers.
- Third-party PII detection services.
- External AI or language-model APIs.

### Security Principles

- Client-side PII detection and sanitization.
- No cloud-based document analysis.
- No application-level upload of document contents.
- No intentional persistence of document contents in browser storage.
- No logging of sensitive document contents.
- Safe rendering of user-provided text.
- Local Blob-based file downloads.
- Restrictive Content Security Policy in the container deployment configuration.

The hosting platform serves the application itself; it is not intended to process uploaded documents.

---

## 4. ⚙️ How SUTRA Works

```mermaid
flowchart TD
    A["User Input: Paste Text / Upload TXT or CSV"] --> B["Browser Input Handler"]
    B --> C["PII Detection Engine"]
    C --> D["Entity Classification"]
    D --> E["Validation Layer"]
    E --> F["Sanitization Engine"]
    F --> G["Original and Sanitized Comparison"]
    G --> H["Entity Statistics"]
    G --> I["Download Sanitized Output"]
```

### Processing Pipeline

1. **Input:** User pastes text or uploads a supported file.
2. **Detection:** The engine identifies candidate sensitive entities.
3. **Validation:** Applicable validation rules reduce false positives.
4. **Classification:** Detected entities are assigned categories.
5. **Sanitization:** The selected redaction mode replaces sensitive values.
6. **Comparison:** Original and sanitized content are displayed side by side.
7. **Export:** The sanitized result can be downloaded.

---

## 5. 🧰 Technology Stack

| Technology | Purpose |
|---|---|
| HTML5 | Application structure |
| CSS3 | Responsive cybersecurity interface |
| JavaScript ES Modules | Detection and sanitization logic |
| Vite | Development server and production bundling |
| Vitest | Automated testing |
| Nginx | Static application serving in the container configuration |
| Docker | Container build configuration |
| Vercel | Live application hosting |

The project uses a lightweight JavaScript architecture without requiring a large frontend framework.

---

## 6. 🗂️ Project Structure

```text
sutra-pii-sanitizer/
│
├── index.html
├── package.json
├── package-lock.json
├── vite.config.js
├── vitest.config.js
├── Dockerfile
├── nginx.conf
├── .dockerignore
├── .gitignore
├── PROMPT_LOG.md
│
├── src/
│   ├── main.js
│   │
│   ├── styles/
│   │   └── main.css
│   │
│   ├── engine/
│   │   ├── constants.js
│   │   ├── pipeline.js
│   │   │
│   │   ├── detectors/
│   │   │   ├── aadhaar.js
│   │   │   ├── creditCard.js
│   │   │   ├── email.js
│   │   │   ├── ipAddress.js
│   │   │   ├── pan.js
│   │   │   ├── phone.js
│   │   │   └── index.js
│   │   │
│   │   ├── sanitizers/
│   │   │   ├── fullMask.js
│   │   │   ├── partialMask.js
│   │   │   └── pseudonymizer.js
│   │   │
│   │   └── parsers/
│   │       └── csvParser.js
│   │
│   └── samples/
│       └── cyberIncident.js
│
└── tests/
```

---

## 7. 💻 Run SUTRA Locally

### Prerequisites

- Node.js (LTS recommended)
- npm
- Git

### Clone the Repository

```bash
git clone https://github.com/kaushalkunisetty-pixel/sutra-pii-sanitizer.git
cd sutra-pii-sanitizer
```

### Install Dependencies

```bash
npm install
```

### Start Development Server

```bash
npm run dev
```

Open the local URL displayed by Vite in your browser.

### Run Automated Tests

```bash
npm test
```

### Generate Production Build

```bash
npm run build
```

The optimized production application is generated in the `dist/` directory.

---

## 8. 🧪 Testing and Reliability

Automated tests cover the application's core security and processing behaviour.

Testing areas include:

- Luhn checksum validation.
- Aadhaar Verhoeff checksum validation.
- PAN structural detection.
- Email, phone, IPv4 and IPv6 detection.
- Full and partial masking.
- Consistent pseudonymization.
- CSV parsing and serialization.
- Multi-entity sanitization pipelines.
- Repeated identifiers.
- Formatting variations and edge cases.
- Regression tests for previously identified bugs.

Run the test suite with `npm test`.

---

## 9. ♿ Accessibility and Usability

SUTRA is designed to make privacy protection understandable and usable.

- Clear visual hierarchy.
- Readable typography and contrast.
- Responsive dashboard layout.
- Accessible controls and focus states.
- Distinct highlighting for detected categories.
- Clear original-versus-sanitized comparison.
- Simple redaction mode selection.

---

## 10. 🏆 Alignment with Evaluation Criteria

| Evaluation Criterion | Evidence in SUTRA |
|---|---|
| Code Quality | Modular JavaScript architecture and separate detection/sanitization modules |
| Security | Browser-local processing, validation algorithms and restrictive deployment headers |
| Efficiency | Lightweight Vite application and client-side processing |
| Testing | Unit, pipeline, CSV, edge-case and regression tests |
| Accessibility | Responsive interface, readable controls and keyboard usability considerations |
| Problem Statement Alignment | Six required PII categories, three redaction modes, TXT/CSV support, comparison and downloads |

SUTRA is built to address the stated problem rather than merely demonstrate a cybersecurity-themed interface.

---

## 11. ⚠️ Detection Limitations

SUTRA uses pattern detection and structural validation. It does not verify the real-world identity, ownership, issuance, or active status of detected identifiers.

- A valid Luhn checksum does not establish that a payment card is issued or active.
- Verhoeff validation checks Aadhaar format and checksum, not UIDAI identity.
- PAN structural checks do not verify a PAN with the Income Tax Department.
- Pattern-based detection can produce false positives or false negatives.

Always review the sanitized document before sharing it externally.

---

## 12. 📌 Project Information

**Project:** SUTRA  
**Full Name:** Secure Utility for Text Redaction & Anonymization  
**Domain:** Cybersecurity and Data Privacy  
**Platform:** Browser-based Web Application  
**Architecture:** Client-side document processing  
**Build Tool:** Vite  
**Testing:** Vitest  

**Live Demo:** https://sutra-pii-sanitizer.vercel.app

**Source Code:** https://github.com/kaushalkunisetty-pixel/sutra-pii-sanitizer

---

### Built with a privacy-first mindset. 🛡️

**SUTRA — Secure data sharing starts with sanitization.**

