# SUTRA - Prompt & Architectural Log

## Project: SUTRA - Client-Side Cybersecurity PII Sanitizer

---

### Phase 1: Engine Foundation & Core Algorithms
- **Date**: 2026-11-27
- **Scope**:
  - Modular detector architecture for 6 entity types:
    1. Credit Cards (with strict Luhn mod-10 algorithm check; prioritised over brand detection)
    2. Indian Aadhaar (12-digit UIDAI format + Verhoeff mathematical checksum algorithm; explicitly non-identity claiming)
    3. Indian PAN (10-character `[A-Z]{5}[0-9]{4}[A-Z]` with 4th character status verification)
    4. Emails (RFC-compliant matching, subdomains, plus-tags, sentence boundary handling)
    5. Phones (International E.164, Indian mobile/landlines, rejection of dates like `YYYY-MM-DD`)
    6. IP Addresses (IPv4 with strict 0-255 octet bounds; IPv6 standard and loopback)
  - Three Sanitization Modes:
    1. **Full Mask**: Standard entity tokens (e.g. `[REDACTED: EMAIL]`, `[REDACTED: CREDIT_CARD]`).
    2. **Partial Mask**: Context-preserving redactions (e.g. `a***r@domain.com`, `****-****-****-1234`, `XXXX-XXXX-1234`, `AB****34F`, `+91-XXXXX-43210`, `192.168.***.***`).
    3. **Consistent Pseudonymization**: Deterministic, session-scoped synthetic replacement where repeated identifiers receive the exact same placeholder.
  - In-browser CSV Parser & Serializer (RFC 4180 compliant) preserving headers and tabular layout.
  - Test Suite: 32 tests across 8 test files using synthetic benchmark vectors in Vitest.
  - Privacy Architecture: Pure browser-local processing with zero network transmission. No external AI API or server receives document contents.

---

### Phase 2: Frontend Cyber-Ops HUD Interface & Build Resolution
- **Date**: 2026-11-27
- **Scope**:
  - Created root `index.html` loading `/src/main.js` with strict Content Security Policy (`connect-src 'none'`).
  - Implemented `src/styles/main.css` providing:
    - Midnight navy (`#060913`, `#0A0F1D`, `#0D1527`), electric cyan (`#06B6D4`, `#22D3EE`), and emerald green (`#10B981`) cybersecurity visual palette.
    - Glassmorphic panels, subtle glowing borders, status badges (`LOCAL IN-BROWSER PROCESSING`, `0 BYTES EXFILTRATED`).
    - Color-coded entity badges for live in-pane highlighting.
  - Implemented `src/main.js` application controller:
    - Real-time text & CSV sanitization dispatch.
    - Synchronized dual-pane scrolling between ingestion stream and redacted output.
    - One-click synthetic cyber incident sample loader & synthetic CSV loader (`src/samples/cyberIncident.js`).
    - Drag-and-drop file ingestion and local file uploader (`.txt`, `.csv`).
    - File export and clipboard copy with toast notifications.
    - Real telemetry HUD counters (no fabricated latency or scores).
  - Production Build: `npm run build` generates production-optimized bundles into `dist/` in 56ms with zero errors. All 32 unit tests pass.

---

### Phase 3: Layout & Typography Fixes (Overlapping Text Resolution)
- **Date**: 2026-11-27
- **Root Cause & Fixes**:
  - **Ghosting / Double-Text Overlap**: The underlying highlight overlay had non-transparent text colors (`color: #fda4af`, etc.) and padding/border on `<mark>` tags, which caused text to shift by 5px and render on top of the textarea's characters.
    - *Fix*: Applied `color: transparent !important; -webkit-text-fill-color: transparent !important; padding: 0 !important; border: none !important;` to `.highlight-overlay mark.pii-tag`, and switched to pure `box-shadow` glows so layout geometry does not shift.
    - *View Switcher*: Added a dedicated **Entity Inspector** toggle (`viewEditorBtn` / `viewInspectorBtn`) allowing users to switch cleanly between raw editing and an interactive entity inspection view.
  - **Shared Typography Synchronization**: Extracted `.editor-shared` ensuring identical `font-family`, `font-size: 13px`, `line-height: 20px`, `padding: 16px 20px`, and `overflow-wrap: break-word` across textarea and overlay.
  - **Flexbox & Grid Collisions**:
    - Added `white-space: nowrap` to mode buttons, filter chips, and action buttons.
    - Added `min-width: 0` on flex items and `overflow: hidden; text-overflow: ellipsis;` on telemetry HUD cards.
    - Made `.app-header` and `.control-bar` wrap responsively on narrower screens.
  - **Horizontal Scroll Prevention**: Added `max-width: 100vw; overflow-x: hidden;` to `html, body`.
  - **Verification**: All 32 Vitest unit tests pass. `npm run build` completed successfully.

---

### Phase 4: Detection Bug Fix (Incident ID Boundary & Aadhaar Verhoeff Validation)
- **Date**: 2026-11-27
- **Issues Addressed**:
  1. Incident reference `#IR-2026-8841` was misdetected as a phone number due to regex boundary lookbehind not checking for preceding hyphenated alphanumeric tokens (`IR-`, `#`).
  2. The synthetic sample Aadhaar candidate `9000 1234 5678` had an invalid Verhoeff check digit (valid check digit is `5`: `9000 1234 5675`). When rejected by Verhoeff, it fell back to matching the overly permissive phone detector.
- **Fixes Applied**:
  1. Enhanced `validatePhone`:
     - Checks surrounding token boundaries for alphanumeric prefixes (`IR-`, `INC-`, `REF-`, `CASE-`, `BUILD-`, `CUST-`), hashtags (`#`), and suffixes (`-PROD`, `-DEV`).
     - Explicitly rejects 12-digit numbers formatted 4-4-4 or 12 continuous digits without a `+` country code (reserved for Aadhaar structure).
     - Explicitly rejects 13–19 digit sequences without a `+` (reserved for Credit Card structure).
  2. Updated `src/samples/cyberIncident.js`:
     - Replaced `9000 1234 5678` with mathematically verified Verhoeff test vector `9000 1234 5675`.
     - Replaced `3675-9832-4011` with mathematically verified Verhoeff test vector `3675-9832-4012`.
  3. Added Regression Test Suite (`tests/regressionBugs.test.js`):
     - Confirms incident IDs like `#IR-2026-8841`, `TICKET-1234-5678`, `CASE_9876-5432` are NOT detected as phones.
     - Confirms `9000 1234 5675` is detected strictly as Aadhaar and never as phone.
     - Confirms invalid Aadhaar candidate `9000 1234 5678` is rejected by Aadhaar and never misclassified as phone.
     - Confirms entire synthetic incident report yields exact entity breakdown (4 Emails, 5 IPs, 3 PANs, 3 Cards, 2 Aadhaar, 3 Phones = 20 total) with `#IR-2026-8841` preserved intact.
  4. Verification: 36 of 36 Vitest unit tests pass across 9 test suites; production build succeeded.

---

### Phase 5: CSV Highlighting Offset Mapping & Safe Synthetic Pseudonym Placeholders
- **Date**: 2026-11-27
- **Issues Addressed**:
  1. Column headers (e.g. `Email_Address`, `PAN_Number`, `Contact_Phone`) were being highlighted because detection offsets returned from cell-level sanitization were relative to the individual cell rather than the raw CSV string, causing offsets to align with row 0 (the header row).
  2. Synthetic pseudonyms previously resembled realistic valid formats (e.g. valid Luhn card numbers, valid Verhoeff Aadhaar).
- **Fixes Applied**:
  1. **CSV Offset Mapping & Header Exclusion**:
     - Added `parseCSVWithPositions` in `csvParser.js` to record exact `rawStart`, `rawEnd`, `contentStart`, and `contentEnd` coordinates for each cell within the raw CSV string.
     - In `sanitizeCSV`, row 0 is strictly skipped for PII detection when `hasHeader: true`.
     - For rows >= 1, cell detection offsets (`d.start`, `d.end`) are mapped to absolute indices in the raw `csvContent` string (accounting for any escaped quotes `""`).
     - Raw CSV string highlights now align 100% with the detected PII inside data cells and never highlight header words.
     - Preserves all commas, quotes, rows, columns, and structural CSV validity.
  2. **Safe Category-Specific Synthetic Placeholders**:
     - Updated `Pseudonymizer` to output:
       - `EMAIL_01`, `EMAIL_02`, ...
       - `PHONE_01`, `PHONE_02`, ...
       - `PAN_01`, `PAN_02`, ...
       - `AADHAAR_01`, `AADHAAR_02`, ...
       - `CARD_01`, `CARD_02`, ...
       - `IP_01`, `IP_02`, ...
     - Identical original values across documents and CSV rows receive the exact same placeholder.
     - Verified that these placeholders do not trigger any of the 6 PII detectors (0 false positives).
  3. **Regression Tests Added (`tests/csvAndPseudonym.test.js`)**:
     - 5 new tests verifying header non-highlighting, offset accuracy on quoted cells with commas, repeated identifier consistency across CSV rows, and zero PII detector collisions on placeholders.
  4. **Verification**: 41 of 41 tests pass across 10 test files; production build succeeded.

---

### Phase 6: Cloud Run Container Deployment Preparation & Nginx Structural Validation
- **Date**: 2026-11-27
- **Scope**:
  - `Dockerfile`: Production image based on `nginx:alpine` listening on port 8080.
  - `nginx.conf`: Clean, single-server Nginx configuration with exactly 3 top-level location blocks (`location /`, `location ~* \.(?:css|js...)$`, `location = /healthz`) and zero nested blocks.
    - All 4 opening/closing braces are verified balanced.
    - Explicitly sets security headers in all 3 blocks to prevent Nginx header drop on static assets.
    - Removed `script-src 'unsafe-inline'` (strictly `script-src 'self'`).
    - Added `frame-ancestors 'none'` to block iframe framing at the HTTP level.
    - Preserved `connect-src 'none'` ensuring complete network exfiltration prevention.
    - Preserved `img-src 'self' data: blob:` for local downloads without opening outbound channels.
    - Exact match health check `location = /healthz` returning `200 OK` with `text/plain`.
  - `.dockerignore`: Configured to preserve `dist/` while ignoring `node_modules`, `.git`, tests, and dev files.
