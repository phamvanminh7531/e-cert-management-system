<div align="center">

# 🎓 E-Certificate Verification System Based on Blockchain Technology

**Hệ thống Quản lý & Xác thực Chứng chỉ Môn học bằng Công nghệ Blockchain**

*Đồ án tốt nghiệp — Khoa Công nghệ Thông tin, Robot và Trí tuệ Nhân tạo, Trường Đại học Bình Dương (06/2024)*

[![Python](https://img.shields.io/badge/Python-3.x-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Django](https://img.shields.io/badge/Django-4.0.5-092E20?style=for-the-badge&logo=django&logoColor=white)](https://www.djangoproject.com/)
[![DRF](https://img.shields.io/badge/DRF-3.15.1-ff1709?style=for-the-badge&logo=django&logoColor=white)](https://www.django-rest-framework.org/)
[![Blockchain](https://img.shields.io/badge/Blockchain-Custom_P2P_PoW-F7931A?style=for-the-badge&logo=bitcoin&logoColor=white)](https://github.com/phamvanminh7531/educhain)
[![Azure](https://img.shields.io/badge/Deploy-Microsoft_Azure-0078D4?style=for-the-badge&logo=microsoftazure&logoColor=white)](https://azure.microsoft.com/)
[![YouTube](https://img.shields.io/badge/Demo-YouTube_Playlist-FF0000?style=for-the-badge&logo=youtube&logoColor=white)](https://www.youtube.com/playlist?list=PLUi2pKT-Pmgjt-DX94MTgwbrpVOYUtVYd)

<p>
  <strong>🌐 Ngôn ngữ / Language:</strong>
  <strong>Tiếng Việt</strong> | <a href="./README.en.md">English</a>
</p>

</div>

---

## 📌 Thông tin đề tài

| Hạng mục | Chi tiết |
| --- | --- |
| **Tên đề tài** | Xây dựng hệ thống xác thực chứng chỉ môn học bằng công nghệ Blockchain |
| **Đơn vị** | Khoa CNTT, Robot & Trí tuệ Nhân tạo — Trường Đại học Bình Dương (BDU) |
| **Giảng viên hướng dẫn** | ThS. Huỳnh Quang Đức |
| **Sinh viên thực hiện** | Phạm Văn Minh (`MSSV: 19050026`) |
| **Thời gian thực hiện** | 03/2024 – 06/2024 |
| **Tài liệu đính kèm** | [`Tl_DATN_PhamVanMinh_19050026.docx`](./Tl_DATN_PhamVanMinh_19050026.docx) · [`Slide_PhamVanMinh_19050026.pptx`](./Slide_PhamVanMinh_19050026.pptx) |

---

## 🔗 Hệ sinh thái dự án (3 Repositories)

Hệ thống được tách thành **3 repository** phối hợp chặt chẽ với nhau:

| Repository | Vai trò | Công nghệ chính |
| --- | --- | --- |
| **[`e-cert-management-system`](https://github.com/phamvanminh7531/e-cert-management-system)** *(repo hiện tại)* | Hệ thống Web quản lý chứng chỉ, phân quyền Admin/Giảng viên/Sinh viên, xác minh bằng QR Code & Merkle Proof, Blockchain Explorer và REST API ký số | Django, DRF, SimpleJWT, PyCryptodome, QRCode, pandas/openpyxl |
| **[`educhain`](https://github.com/phamvanminh7531/educhain)** | Blockchain Data Node chạy trong mạng ngang hàng (P2P), lưu trữ sổ cái JSON, xác thực giao dịch/block, băm Merkle Tree & khai thác Proof of Work (PoW) | Python, Django REST Framework, PyCryptodome, Apache2/WSGI |
| **[`teacher-app`](https://github.com/phamvanminh7531/teacher-app)** | Ứng dụng di động dành cho giảng viên để lưu trữ khóa riêng RSA (`private_key`) trên thiết bị cá nhân và quét mã QR ký duyệt chứng chỉ | React Native, Expo, AsyncStorage, Expo Barcode Scanner, Axios |

---

## 🎬 Video Demo & Hướng dẫn triển khai

> 📺 **Playlist tổng hợp:** [E-Certificate Verification System Based on Blockchain Technology](https://www.youtube.com/playlist?list=PLUi2pKT-Pmgjt-DX94MTgwbrpVOYUtVYd)

| Demo hệ thống hoàn chỉnh (8:54) | Triển khai tại Local (17:18) | Triển khai trên Cloud Azure (55:40) |
| :---: | :---: | :---: |
| [![Demo hệ thống](https://img.youtube.com/vi/EFrTvl-E9Jk/hqdefault.jpg)](https://www.youtube.com/watch?v=EFrTvl-E9Jk) | [![Triển khai Local](https://img.youtube.com/vi/_leUcaSIrGs/hqdefault.jpg)](https://www.youtube.com/watch?v=_leUcaSIrGs) | [![Triển khai Azure](https://img.youtube.com/vi/mwonSpaGzF8/hqdefault.jpg)](https://www.youtube.com/watch?v=mwonSpaGzF8) |
| [Xem trên YouTube →](https://www.youtube.com/watch?v=EFrTvl-E9Jk) | [Xem trên YouTube →](https://www.youtube.com/watch?v=_leUcaSIrGs) | [Xem trên YouTube →](https://www.youtube.com/watch?v=mwonSpaGzF8) |

---

## 📖 Tổng quan & Mục tiêu

### Đặt vấn đề
Các phương thức quản lý và xác thực chứng chỉ/bảng điểm truyền thống thường gặp hạn chế:
- Dễ bị làm giả hoặc chỉnh sửa dữ liệu điểm số.
- Tốn nhiều thời gian xác minh cho nhà tuyển dụng và đơn vị bên ngoài.
- Phụ thuộc vào một cơ sở dữ liệu tập trung duy nhất, thiếu tính minh bạch.

### Giải pháp đề xuất
Xây dựng hệ thống xác thực chứng chỉ môn học kết hợp giữa **cổng quản lý Web**, **ứng dụng di động ký số** và **mạng Blockchain P2P**:
- **Mã hóa & toàn vẹn dữ liệu:** Mỗi giao dịch chứng chỉ (`transaction`) được băm bằng `SHA-256` tạo `txid` và gom nhóm vào cây **Merkle Tree** trong mỗi block.
- **Chữ ký số RSA:** Mỗi tài khoản được tự động cấp cặp khóa RSA 1024-bit (`public_key`, `private_key`). Giảng viên tải khóa riêng về ứng dụng di động để ký số (`PKCS#1 v1.5` + `SHA-256`) và có thể xóa bản lưu trên máy chủ để tăng tính bảo mật.
- **Cơ chế đồng thuận Proof of Work (PoW):** Các node ngang hàng xác thực chữ ký, mã băm và khai thác block trước khi đồng bộ trên toàn mạng.
- **Xác minh nhanh bằng QR Code & Merkle Proof:** Sinh viên chia sẻ chứng chỉ kèm mã QR; nhà tuyển dụng quét mã để xác minh tức thì tính toàn vẹn của dữ liệu trực tiếp từ sổ cái Blockchain.

### Mô hình tổng quát đề tài

<div align="center">
  <img src="docs/images/overall-model.png" alt="Mô hình tổng quát đề tài" width="85%" />
  <p><em>Hình 1: Mô hình tổng quát đề tài (trích từ tiểu luận tốt nghiệp)</em></p>
</div>

---

## 🏗️ Kiến trúc & Phân tích hệ thống

### Kiến trúc tổng thể

<div align="center">
  <img src="docs/images/system-architecture.png" alt="Mô hình kiến trúc hệ thống" width="85%" />
  <p><em>Hình 2: Kiến trúc kết nối giữa Hệ thống quản lý chứng chỉ và mạng Blockchain Data Node</em></p>
</div>

Hệ thống gồm 2 khối giao tiếp qua HTTP/REST API:
1. **Khối Blockchain Data Node (`educhain`):** Gồm *Memory Pool* (lưu trữ JSON), *Encrypt Module* (`SHA-256`, `Merkle Tree`), *Validation Module*, *Mining Module* (`PoW`) và tầng *API* giao tiếp P2P.
2. **Khối Hệ thống quản lý thông tin chứng chỉ (`e-cert-management-system`):** Gồm *Validation Module* (kiểm tra Merkle Proof khi tra cứu chứng chỉ), *Blockchain Connect Module* và *User Interface*.

### Sơ đồ ngữ cảnh & Use Case

| Sơ đồ ngữ cảnh | Sơ đồ Use Case tổng quát |
| :---: | :---: |
| <img src="docs/images/context-diagram.png" alt="Sơ đồ ngữ cảnh" /> | <img src="docs/images/use-case-diagram.png" alt="Sơ đồ Use Case tổng quát" /> |

### Phân quyền tác nhân (Actors)

| Tác nhân | Vai trò & Chức năng chính |
| --- | --- |
| **Quản trị viên (Admin / Phòng Đào tạo)** | Đăng nhập/đăng xuất; cấp tài khoản cho sinh viên và giảng viên; tạo danh mục chứng chỉ môn học (`CertHeader`); thêm sinh viên & điểm số thủ công hoặc import hàng loạt từ file Excel (`.xlsx`). |
| **Giảng viên (Teacher)** | Xem danh sách chứng chỉ môn học phụ trách (chưa ký / đã ký); dùng ứng dụng [`teacher-app`](https://github.com/phamvanminh7531/teacher-app) quét QR ký số hàng loạt chứng chỉ bằng RSA Private Key để gửi giao dịch vào Blockchain. |
| **Sinh viên (Student)** | Đăng nhập xem danh sách chứng chỉ môn học đã được giảng viên ký duyệt và lấy liên kết/mã QR xác minh. |
| **Người dùng bên ngoài (Nhà tuyển dụng)** | Quét mã QR hoặc truy cập đường dẫn `/cert-verify/<txid>` để xem thông tin chứng chỉ và kết quả xác thực Merkle Proof từ Blockchain (không cần đăng nhập). |

---

## ✨ Giao diện & Tính năng nổi bật

| Giao diện đăng nhập | Trang quản trị Phòng Đào tạo |
| :---: | :---: |
| <img src="docs/images/ui-login.png" alt="Giao diện đăng nhập" /> | <img src="docs/images/ui-admin-home.png" alt="Trang quản trị Phòng Đào tạo" /> |

| Trang quản lý của Giảng viên | Giảng viên ký duyệt danh sách chứng chỉ |
| :---: | :---: |
| <img src="docs/images/ui-teacher-home.png" alt="Trang quản lý của giảng viên" /> | <img src="docs/images/ui-teacher-sign.png" alt="Giảng viên ký duyệt chứng chỉ" /> |

| Trang quản lý của Sinh viên | Trang xác minh chứng chỉ kèm mã QR |
| :---: | :---: |
| <img src="docs/images/ui-student-home.png" alt="Trang quản lý của sinh viên" /> | <img src="docs/images/ui-cert-verify.png" alt="Trang xác minh chứng chỉ kèm mã QR" /> |

---

## 🧪 Kết quả thực nghiệm & Triển khai Azure

### 1. Kịch bản xác minh hợp lệ trên thiết bị di động & Ngăn chặn dữ liệu giả mạo
- **Chứng chỉ hợp lệ:** Hệ thống trích xuất transaction từ Blockchain node, kiểm tra Merkle Proof và hiển thị thông tin chứng chỉ kèm mã QR xác minh.
- **Tấn công chỉnh sửa dữ liệu:** Khi gửi giao dịch đã bị sửa điểm/nội dung lên node, Blockchain node kiểm tra chữ ký số RSA & mã băm `txid` và **từ chối ngay** với HTTP `406 Not Acceptable` (`"Digital signature validate failed, data of transaction may be changed"`).

| Xác minh hợp lệ trên di động | Ngăn chặn transaction giả mạo |
| :---: | :---: |
| <img src="docs/images/demo-verify-mobile.png" alt="Kết quả xác minh chứng chỉ trên di động" height="420" /> | <img src="docs/images/demo-reject-tampered-tx.png" alt="Ngăn chặn dữ liệu giả mạo" height="420" /> |

### 2. Hạ tầng triển khai trên Microsoft Azure
- **Mạng Blockchain (`educhain`):** Triển khai **3 data node** (`node-0`, `node-1`, `node-2`) trên các máy ảo Linux (Azure Virtual Machine) chạy Apache2 + `mod_wsgi` kết nối trong cùng mạng VNet/Public IP.
- **Hệ thống Web (`e-cert-management-system`):** Triển khai bằng **Azure App Service** với GitHub Actions CI/CD (`.github/workflows/`).

<div align="center">
  <img src="docs/images/azure-nodes-infra.png" alt="Hạ tầng 3 data node trên Azure" width="75%" />
  <p><em>Hình 3: Sơ đồ hạ tầng 3 Blockchain data node trên Microsoft Azure</em></p>
</div>

---

## 🔌 Các tuyến đường & API chính

### Giao diện Web (`cert/`, `account/`, `blockchain/`)
| Đường dẫn | Chức năng |
| --- | --- |
| `/` | Trang chủ điều hướng theo quyền (Admin / Giảng viên / Sinh viên) |
| `/account/login/`, `/account/logout/` | Đăng nhập / Đăng xuất |
| `/add-student/`, `/add-teacher/` | Tạo tài khoản sinh viên / giảng viên (tự sinh cặp khóa RSA 1024-bit) |
| `/add-cert-header/` | Tạo danh mục chứng chỉ môn học mới |
| `/cert-detail/<pk>` | Chi tiết danh sách chứng chỉ của môn học |
| `/add-cert/<pk>` | Thêm chứng chỉ sinh viên thủ công |
| `/add-cert-by-file/<pk>` | Import danh sách chứng chỉ từ file Excel (`.xlsx` với cột `student_code`, `mark`) |
| `/teacher-cert-detail/<pk>` | Giao diện giảng viên xem chi tiết & hiển thị mã QR để ký duyệt |
| `/teacher-sign-cert-header/<pk>` | Ký duyệt danh sách chứng chỉ |
| `/cert-verify/<txid>` | Trang xác minh công khai chứng chỉ bằng `txid` & Merkle Proof |
| `/explorer/` | Blockchain Explorer xem các block và giao dịch trong sổ cái |
| `/blockchain/get-data-node/` | Lấy thông tin cấu hình Data Node đang kết nối |

### REST API cho Mobile App (`api/` — xác thực JWT)
| Phương thức | Endpoint | Auth | Mô tả |
| :-: | --- | :-: | --- |
| `POST` | `/api/token/` | Public | Đăng nhập bằng `user_code` & `password`, trả về cặp JWT token |
| `POST` | `/api/token/refresh/` | Public | Làm mới Access Token |
| `GET` | `/api/get-public-key/<user_code>` | Public | Lấy khóa công khai (`public_key`) của người dùng |
| `GET` | `/api/get-private-key/` | Bearer JWT | Tải khóa riêng (`private_key.pem`) về ứng dụng [`teacher-app`](https://github.com/phamvanminh7531/teacher-app) |
| `DELETE` | `/api/delete-private-key/` | Bearer JWT | Xóa bản lưu `private_key` trên server sau khi giảng viên đã tải về máy |
| `POST` | `/api/sign-cert/<pk>` | Bearer JWT | Ký số RSA (`PKCS#1 v1.5` + `SHA-256`) toàn bộ chứng chỉ chưa ký thuộc `CertHeader` và gửi giao dịch sang `educhain` |

---

## 🛠️ Công nghệ & Thư viện chính

- **Backend & Web:** Python, Django `4.0.5`, Django REST Framework `3.15.1`, SimpleJWT `5.3.1`
- **Bảo mật & Mã hóa:** `pycryptodome 3.14.1` (RSA 1024-bit, PKCS#1 v1.5, SHA-256)
- **Tiện ích:** `qrcode 7.4.2`, `pillow 10.3.0`, `pandas`, `openpyxl`, `requests 2.28.1`
- **Cơ sở dữ liệu:** SQLite (`db.sqlite3`)
- **Cloud & CI/CD:** Microsoft Azure App Service, Azure Virtual Machines, GitHub Actions

---

## 📁 Cấu trúc thư mục

```text
e-cert-management-system/
├── account/                     # Quản lý tài khoản tùy biến (User, sinh cặp khóa RSA)
├── api/                         # REST API tích hợp với teacher-app (JWT, ký số)
├── blockchain/                  # Module kết nối mạng Blockchain P2P & xác thực dữ liệu
├── cert/                        # Nghiệp vụ quản lý chứng chỉ, import Excel, xác minh QR
├── e_cert_management_system/    # Cấu hình dự án Django (settings, urls, wsgi/asgi)
├── templates/                   # Giao diện HTML (Admin, Giảng viên, Sinh viên, Explorer, Verify)
├── static/ & media/             # Tài nguyên tĩnh & file tải lên (logo môn học)
├── docs/images/                 # Sơ đồ & ảnh chụp màn hình từ tiểu luận tốt nghiệp
├── .github/workflows/           # Pipeline deploy Azure App Service
├── requirements.txt
├── manage.py
├── Tl_DATN_PhamVanMinh_19050026.docx
└── Slide_PhamVanMinh_19050026.pptx
```

---

## 🚀 Hướng dẫn cài đặt & chạy Local

### 1. Yêu cầu
- Python 3.9+ (khuyến nghị tạo virtual environment).
- Một node [`educhain`](https://github.com/phamvanminh7531/educhain) đang chạy (mặc định ví dụ `http://127.0.0.1:8001`).

### 2. Cài đặt

```bash
git clone https://github.com/phamvanminh7531/e-cert-management-system.git
cd e-cert-management-system

python -m venv venv
# Windows: venv\Scripts\activate
# macOS / Linux: source venv/bin/activate

pip install -r requirements.txt
```

### 3. Cấu hình kết nối Blockchain Node
Chỉnh lại địa chỉ node trong `e_cert_management_system/settings.py`:

```python
BLOCKCHAIN_NETWORK = {
    "FIRST_KNOW_NODE_HOSTNAME": "127.0.0.1:8001",
    "CURRENT_CONNECT_NODE": "127.0.0.1:8001",
    "MY_HOSTNAME": "127.0.0.1:8000",
}
```

### 4. Khởi tạo database & chạy server

```bash
python manage.py migrate
python manage.py createsuperuser   # Tạo tài khoản quản trị mới
python manage.py runserver 0.0.0.0:8000
```

Truy cập `http://127.0.0.1:8000/`.

> **Định dạng file Excel import chứng chỉ (`/add-cert-by-file/<pk>`):** File `.xlsx` gồm hai cột `student_code` (mã sinh viên đã có tài khoản) và `mark` (điểm số; để trống nếu là chứng chỉ dạng `"no-mark"`).

---

## 🔭 Hạn chế & Hướng phát triển

- **Hạn chế hiện tại:**
  - Giao diện hiển thị chứng chỉ còn đơn giản.
  - Chưa kết nối trực tiếp với API hệ thống quản lý đào tạo của nhà trường.
  - Khóa RSA đang dùng độ dài 1024-bit ở mức thử nghiệm học thuật; nên nâng lên tối thiểu 2048-bit và bổ sung quản lý biến môi trường (`.env`) trong môi trường thực tế.
- **Hướng phát triển:**
  - Tích hợp API phòng đào tạo để đồng bộ tự động dữ liệu môn học và điểm số.
  - Hoàn thiện & nâng cấp bảo mật ứng dụng di động [`teacher-app`](https://github.com/phamvanminh7531/teacher-app) (như dùng Secure Store/Keychain cho private key và xác thực sinh trắc học).
  - Nâng cấp độ khó, cơ chế đồng thuận và giao diện Blockchain Explorer trực quan hơn.

> ⚠️ **Lưu ý bảo mật:** Khi triển khai thực tế, hãy xóa hoặc thay thế các tệp chứa dữ liệu/tài khoản thử nghiệm (`account.txt`, `db.sqlite3`), đặt `DEBUG = False`, giới hạn `ALLOWED_HOSTS` và đưa `SECRET_KEY` vào biến môi trường.

---

<div align="center">
  Made with ❤️ by <strong>Phạm Văn Minh</strong> — Trường Đại học Bình Dương (2024)
</div>
