<div align="center">

# 🎓 E-Certificate Verification System Based on Blockchain Technology

**Course Certificate Management & Verification System Powered by Blockchain**

*Graduation Thesis — Faculty of Information Technology, Robotics & Artificial Intelligence, Binh Duong University (06/2024)*

[![Python](https://img.shields.io/badge/Python-3.x-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Django](https://img.shields.io/badge/Django-4.0.5-092E20?style=for-the-badge&logo=django&logoColor=white)](https://www.djangoproject.com/)
[![DRF](https://img.shields.io/badge/DRF-3.15.1-ff1709?style=for-the-badge&logo=django&logoColor=white)](https://www.django-rest-framework.org/)
[![Blockchain](https://img.shields.io/badge/Blockchain-Custom_P2P_PoW-F7931A?style=for-the-badge&logo=bitcoin&logoColor=white)](https://github.com/phamvanminh7531/educhain)
[![Azure](https://img.shields.io/badge/Deploy-Microsoft_Azure-0078D4?style=for-the-badge&logo=microsoftazure&logoColor=white)](https://azure.microsoft.com/)
[![YouTube](https://img.shields.io/badge/Demo-YouTube_Playlist-FF0000?style=for-the-badge&logo=youtube&logoColor=white)](https://www.youtube.com/playlist?list=PLUi2pKT-Pmgjt-DX94MTgwbrpVOYUtVYd)

<p>
  <strong>🌐 Language / Ngôn ngữ:</strong>
  <a href="./README.md">Tiếng Việt</a> | <strong>English</strong>
</p>

</div>

---

## 📌 Thesis Information

| Field | Details |
| --- | --- |
| **Title** | Building a Course Certificate Verification System Using Blockchain Technology |
| **Institution** | Faculty of IT, Robotics & Artificial Intelligence — Binh Duong University (BDU) |
| **Supervisor** | MSc. Huynh Quang Duc |
| **Author** | Pham Van Minh (`Student ID: 19050026`) |
| **Duration** | March 2024 – June 2024 |
| **Attached Documents** | [`Tl_DATN_PhamVanMinh_19050026.docx`](./Tl_DATN_PhamVanMinh_19050026.docx) · [`Slide_PhamVanMinh_19050026.pptx`](./Slide_PhamVanMinh_19050026.pptx) *(Vietnamese)* |

---

## 🔗 Project Ecosystem (3 Repositories)

The complete system is split into **3 coordinated repositories**:

| Repository | Role | Tech Stack |
| --- | --- | --- |
| **[`e-cert-management-system`](https://github.com/phamvanminh7531/e-cert-management-system)** *(this repo)* | Web portal for certificate management, role-based access (Admin / Teacher / Student), QR code & Merkle Proof verification, Blockchain Explorer, and REST API for mobile signing | Django, DRF, SimpleJWT, PyCryptodome, QRCode, pandas/openpyxl |
| **[`educhain`](https://github.com/phamvanminh7531/educhain)** | Peer-to-peer (P2P) Blockchain Data Node storing the JSON ledger, validating transactions/blocks, computing Merkle Trees, and mining via Proof of Work (PoW) | Python, Django REST Framework, PyCryptodome, Apache2/WSGI |
| **[`teacher-app`](https://github.com/phamvanminh7531/teacher-app)** | Mobile app allowing teachers to store their RSA `private_key` locally and scan batch QR codes to digitally sign certificates | React Native, Expo, AsyncStorage, Expo Barcode Scanner, Axios |

---

## 🎬 Video Demos & Deployment Guides

> 📺 **Full Playlist:** [E-Certificate Verification System Based on Blockchain Technology](https://www.youtube.com/playlist?list=PLUi2pKT-Pmgjt-DX94MTgwbrpVOYUtVYd)

| Full System Demo (8:54) | Local Deployment (17:18) | Azure Cloud Deployment (55:40) |
| :---: | :---: | :---: |
| [![System Demo](https://img.youtube.com/vi/EFrTvl-E9Jk/hqdefault.jpg)](https://www.youtube.com/watch?v=EFrTvl-E9Jk) | [![Local Deployment](https://img.youtube.com/vi/_leUcaSIrGs/hqdefault.jpg)](https://www.youtube.com/watch?v=_leUcaSIrGs) | [![Azure Deployment](https://img.youtube.com/vi/mwonSpaGzF8/hqdefault.jpg)](https://www.youtube.com/watch?v=mwonSpaGzF8) |
| [Watch on YouTube →](https://www.youtube.com/watch?v=EFrTvl-E9Jk) | [Watch on YouTube →](https://www.youtube.com/watch?v=_leUcaSIrGs) | [Watch on YouTube →](https://www.youtube.com/watch?v=mwonSpaGzF8) |

---

## 📖 Overview & Objectives

### Problem Statement
Traditional course certificate and transcript verification workflows suffer from several limitations:
- Susceptibility to forgery or unauthorized grade tampering.
- Slow, manual verification processes for employers and external parties.
- Reliance on a single centralized database with limited transparency.

### Proposed Solution
This project integrates a **Web Management Portal**, a **Mobile Digital Signing App**, and a **P2P Blockchain Network**:
- **Hashing & Data Integrity:** Each certificate transaction is hashed with `SHA-256` (`txid`) and aggregated into a **Merkle Tree** inside each block.
- **RSA Digital Signatures:** User accounts are automatically issued a 1024-bit RSA key pair (`public_key`, `private_key`). Teachers download their private key to the mobile app to sign certificates (`PKCS#1 v1.5` + `SHA-256`) and can delete the server-side copy afterwards for better security.
- **Proof of Work (PoW) Consensus:** Peer nodes validate digital signatures, hashes, and mined blocks before synchronizing across the network.
- **Instant QR Code & Merkle Proof Verification:** Students share certificates with embedded QR codes; employers scan the code to verify data integrity directly against the Blockchain ledger without logging in.

### High-Level System Model

<div align="center">
  <img src="docs/images/overall-model.png" alt="High-level system model" width="85%" />
  <p><em>Figure 1: High-level workflow of the certificate verification system (from the thesis)</em></p>
</div>

---

## 🏗️ Architecture & System Design

### Overall Architecture

<div align="center">
  <img src="docs/images/system-architecture.png" alt="System architecture" width="85%" />
  <p><em>Figure 2: Integration between the Certificate Management System and the Blockchain Data Node network</em></p>
</div>

The system consists of two loosely coupled subsystems communicating over HTTP/REST APIs:
1. **Blockchain Data Node (`educhain`):** *Memory Pool* (JSON storage), *Encrypt Module* (`SHA-256`, `Merkle Tree`), *Validation Module*, *Mining Module* (`PoW`), and the P2P *API* layer.
2. **Certificate Management System (`e-cert-management-system`):** *Validation Module* (Merkle Proof verification on lookup), *Blockchain Connect Module*, and *User Interface*.

### Context & Use Case Diagrams

| Context Diagram | Overall Use Case Diagram |
| :---: | :---: |
| <img src="docs/images/context-diagram.png" alt="Context diagram" /> | <img src="docs/images/use-case-diagram.png" alt="Use case diagram" /> |

### Actors & Permissions

| Actor | Role & Main Capabilities |
| --- | --- |
| **Admin (Academic Affairs)** | Sign in/out; create student and teacher accounts; create course certificate categories (`CertHeader`); add student records manually or via bulk Excel (`.xlsx`) import. |
| **Teacher** | View assigned course certificate batches (unsigned / signed); use [`teacher-app`](https://github.com/phamvanminh7531/teacher-app) to scan QR codes and batch-sign certificates with their RSA private key before submitting transactions to the Blockchain. |
| **Student** | Sign in to view signed course certificates and retrieve shareable verification links / QR codes. |
| **External Verifier (Employer)** | Scan the certificate QR code or open `/cert-verify/<txid>` to inspect certificate details and Merkle Proof verification status (no login required). |

---

## ✨ Key Screens & Features

| Login Page | Admin Dashboard (Academic Affairs) |
| :---: | :---: |
| <img src="docs/images/ui-login.png" alt="Login page" /> | <img src="docs/images/ui-admin-home.png" alt="Admin dashboard" /> |

| Teacher Dashboard | Teacher Certificate Batch Signing View |
| :---: | :---: |
| <img src="docs/images/ui-teacher-home.png" alt="Teacher dashboard" /> | <img src="docs/images/ui-teacher-sign.png" alt="Teacher batch signing view" /> |

| Student Certificate Portal | Public QR Verification Page |
| :---: | :---: |
| <img src="docs/images/ui-student-home.png" alt="Student portal" /> | <img src="docs/images/ui-cert-verify.png" alt="Public verification page with QR code" /> |

---

## 🧪 Experimental Results & Azure Deployment

### 1. Mobile Verification & Tamper-Detection Tests
- **Valid certificate:** The system retrieves the transaction from the Blockchain node, verifies the Merkle Proof, and renders the certificate with its QR code.
- **Tampered transaction attack:** When an attacker modifies a grade/payload and posts it to the node, signature and `txid` validation immediately **rejects** the request with HTTP `406 Not Acceptable` (`"Digital signature validate failed, data of transaction may be changed"`).

| Valid Mobile Verification | Tampered Transaction Rejected |
| :---: | :---: |
| <img src="docs/images/demo-verify-mobile.png" alt="Valid verification on mobile" height="420" /> | <img src="docs/images/demo-reject-tampered-tx.png" alt="Rejected tampered transaction" height="420" /> |

### 2. Microsoft Azure Infrastructure
- **Blockchain Network (`educhain`):** **3 peer data nodes** (`node-0`, `node-1`, `node-2`) deployed on Linux Azure Virtual Machines running Apache2 + `mod_wsgi`.
- **Web Application (`e-cert-management-system`):** Deployed on **Azure App Service** with GitHub Actions CI/CD pipelines (`.github/workflows/`).

<div align="center">
  <img src="docs/images/azure-nodes-infra.png" alt="3-node Azure infrastructure" width="75%" />
  <p><em>Figure 3: Three-node Blockchain infrastructure on Microsoft Azure</em></p>
</div>

---

## 🔌 Routes & API Reference

### Web Routes (`cert/`, `account/`, `blockchain/`)
| Route | Description |
| --- | --- |
| `/` | Role-based home dashboard (Admin / Teacher / Student) |
| `/account/login/`, `/account/logout/` | Authentication |
| `/add-student/`, `/add-teacher/` | Create student / teacher accounts (auto-generates 1024-bit RSA key pair) |
| `/add-cert-header/` | Create a new course certificate batch |
| `/cert-detail/<pk>` | Inspect certificate records in a batch |
| `/add-cert/<pk>` | Add a student certificate manually |
| `/add-cert-by-file/<pk>` | Bulk-import certificates from Excel (`.xlsx` with columns `student_code`, `mark`) |
| `/teacher-cert-detail/<pk>` | Teacher batch detail view displaying the QR code for mobile signing |
| `/teacher-sign-cert-header/<pk>` | Sign certificate batch |
| `/cert-verify/<txid>` | Public verification endpoint using `txid` & Merkle Proof |
| `/explorer/` | Blockchain Explorer displaying blocks and transactions |
| `/blockchain/get-data-node/` | Retrieve the currently connected Data Node configuration |

### Mobile REST API (`api/` — JWT Authenticated)
| Method | Endpoint | Auth | Description |
| :-: | --- | :-: | --- |
| `POST` | `/api/token/` | Public | Authenticate with `user_code` & `password`; returns JWT token pair |
| `POST` | `/api/token/refresh/` | Public | Refresh access token |
| `GET` | `/api/get-public-key/<user_code>` | Public | Fetch a user's `public_key` |
| `GET` | `/api/get-private-key/` | Bearer JWT | Download `private_key.pem` to [`teacher-app`](https://github.com/phamvanminh7531/teacher-app) |
| `DELETE` | `/api/delete-private-key/` | Bearer JWT | Delete the server-side copy of `private_key` after mobile download |
| `POST` | `/api/sign-cert/<pk>` | Bearer JWT | Sign all unsigned certificates in batch `pk` using RSA (`PKCS#1 v1.5` + `SHA-256`) and broadcast to `educhain` |

---

## 🛠️ Tech Stack

- **Backend & Web:** Python, Django `4.0.5`, Django REST Framework `3.15.1`, SimpleJWT `5.3.1`
- **Cryptography:** `pycryptodome 3.14.1` (RSA 1024-bit, PKCS#1 v1.5, SHA-256)
- **Utilities:** `qrcode 7.4.2`, `pillow 10.3.0`, `pandas`, `openpyxl`, `requests 2.28.1`
- **Database:** SQLite (`db.sqlite3`)
- **Cloud & CI/CD:** Microsoft Azure App Service, Azure Virtual Machines, GitHub Actions

---

## 📁 Project Structure

```text
e-cert-management-system/
├── account/                     # Custom User model & RSA key-pair generation
├── api/                         # JWT REST API consumed by teacher-app
├── blockchain/                  # P2P Blockchain client & verification helpers
├── cert/                        # Certificate management, Excel import, QR verification
├── e_cert_management_system/    # Django project configuration (settings, urls, wsgi/asgi)
├── templates/                   # HTML templates (Admin, Teacher, Student, Explorer, Verify)
├── static/ & media/             # Static assets & uploaded course logos
├── docs/images/                 # Diagrams & UI screenshots extracted from the thesis
├── .github/workflows/           # Azure App Service deployment workflows
├── requirements.txt
├── manage.py
├── Tl_DATN_PhamVanMinh_19050026.docx
└── Slide_PhamVanMinh_19050026.pptx
```

---

## 🚀 Local Setup

### 1. Prerequisites
- Python 3.9+ (virtual environment recommended).
- A running [`educhain`](https://github.com/phamvanminh7531/educhain) node (e.g. `http://127.0.0.1:8001`).

### 2. Installation

```bash
git clone https://github.com/phamvanminh7531/e-cert-management-system.git
cd e-cert-management-system

python -m venv venv
# Windows: venv\Scripts\activate
# macOS / Linux: source venv/bin/activate

pip install -r requirements.txt
```

### 3. Configure the Blockchain Node
Update `BLOCKCHAIN_NETWORK` in `e_cert_management_system/settings.py`:

```python
BLOCKCHAIN_NETWORK = {
    "FIRST_KNOW_NODE_HOSTNAME": "127.0.0.1:8001",
    "CURRENT_CONNECT_NODE": "127.0.0.1:8001",
    "MY_HOSTNAME": "127.0.0.1:8000",
}
```

### 4. Migrate & Run

```bash
python manage.py migrate
python manage.py createsuperuser
python manage.py runserver 0.0.0.0:8000
```

Open `http://127.0.0.1:8000/` in your browser.

> **Excel Import Format (`/add-cert-by-file/<pk>`):** Provide an `.xlsx` file with columns `student_code` (matching an existing student account) and `mark` (numeric grade; leave blank for `"no-mark"` certificates).

---

## 🔭 Limitations & Future Work

- **Current limitations:**
  - Minimal certificate presentation UI.
  - Not yet integrated with a real university academic information system API.
  - Uses 1024-bit RSA keys and SQLite for academic prototyping; production deployments should upgrade to ≥2048-bit keys and proper environment-based secret management.
- **Future improvements:**
  - Integrate with university registrar APIs for automatic synchronization of courses and grades.
  - Harden [`teacher-app`](https://github.com/phamvanminh7531/teacher-app) with hardware-backed secure storage (`expo-secure-store`), biometrics, and client-side signing.
  - Enhance consensus parameters and the Blockchain Explorer UI.

> ⚠️ **Security Note:** Before deploying to production, remove or replace test artifacts (`account.txt`, `db.sqlite3`), set `DEBUG = False`, restrict `ALLOWED_HOSTS`, and load `SECRET_KEY` from environment variables.

---

<div align="center">
  Made with ❤️ by <strong>Pham Van Minh</strong> — Binh Duong University (2024)
</div>
