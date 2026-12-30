# Lecture 10 – Secure Group Multicast & ABAC Policy Simulator

## Thông tin chung

| Mục | Thông tin |
| :--- | :--- |
| **Trường / Khoa** | Khoa Công nghệ Thông tin 2, Học viện Công nghệ Bưu chính Viễn thông – Phân viện Thành phố Hồ Chí Minh (PTITHCM) |
| **Môn học phần** | `INT1405` – Hệ thống Phân tán (Distributed Systems) |
| **Sinh viên thực hiện** | Võ Nguyễn Bảo Hưng |
| **Mã sinh viên (MSSV)** | `N23DCCN092` |
| **Email sinh viên** | `n23dccn092@student.ptithcm.edu.vn` |

---

## Mô tả bài tập

- **Chương / Bài giảng:** Chương 10 (Lecture 10 – Security Mechanisms, Management, and Practice)
- **Nhóm bài tập:** Group 2 – Midterm Exam Labs
- **Tên bài tập:** Secure Group Multicast & ABAC Policy Simulator
- **Ngôn ngữ / Stack:** Python 3 (TCP Sockets + `cryptography`: AES-256-GCM)
- **Yêu cầu kỹ thuật cốt lõi:** Key Controller managing LKH binary tree across 8 multicast clients (`O(log N)` Join/Leave), AES-256-GCM, and ABAC engine.
- **Sản phẩm bàn giao (Deliverables):** Key Server & client code, forward/backward secrecy verification trace, design report.
- **Tiêu chí đánh giá (Rubric – 10 điểm):**
  - **LKH Binary Tree & Rekeying Logic (35%):** Implements `O(log N)` Join (Forward Secrecy) and Leave (Backward Secrecy) rekeying.
  - **AES Multicast Encryption & Decryption (30%):** Encrypts multicast payloads using AES-256-GCM with active root group key.
  - **ABAC Policy Engine Evaluation (25%):** Enforces Subject, Action, and Time attributes before dispatching messages.
  - **Code Structure & Design Report (10%):** Clean socket/tree implementation and verification checklist report.

---

## Hướng dẫn cài đặt và thực thi

1. **Cài đặt thư viện:**
   ```bash
   pip install cryptography
   ```
2. **Khởi chạy Key Server và các Client trên các terminal riêng:**
   ```bash
   # Terminal 1: Key Server
   python lect10/lkh_multicast.py server

   # Terminal 2: Publisher
   python lect10/lkh_multicast.py client CLIENT_1 --role Publisher

   # Terminal 3: Subscriber
   python lect10/lkh_multicast.py client CLIENT_2 --role Subscriber
   ```
   Các lệnh trong client: `send <message>`, `send_at <HH:MM> <message>`, `keys`, `leave`, `quit`.

---

## Ảnh chụp màn hình kết quả chạy chương trình

**Key Server (`server` – LKH Rekey 3/5 blocks, AES-256-GCM & ABAC Engine):**

![Key Server Lecture 10](screenshots/server.png)

**Publisher (`CLIENT_1`):**

![Publisher CLIENT_1 Lecture 10](screenshots/client1.png)

**Subscriber (`CLIENT_2` – bị chặn ABAC Role & rời nhóm kích hoạt Backward Secrecy):**

![Subscriber CLIENT_2 Lecture 10](screenshots/client2.png)

---

## Báo cáo kỹ thuật & Kết quả thực nghiệm chi tiết

**Môn học:** INT1405 – Distributed Systems (Lecture 10: Security Mechanisms, Management, and Practice)  
**Mã nguồn:** [lkh_multicast.py](lkh_multicast.py)  
**Môi trường:** Python 3, thư viện chuẩn (`socket`, `socketserver`, `threading`, `secrets`, `datetime`) kết hợp `cryptography` (`AESGCM` – AES-256-GCM), giao tiếp TCP/JSON hai chiều trên `127.0.0.1`.

---

## 1. Mục tiêu

Xây dựng hệ thống mô phỏng truyền tin nhóm bảo mật (**Secure Group Multicast**) kết hợp quản lý khóa động theo cây **LKH (Logical Key Hierarchy)** và bộ đánh giá chính sách truy cập theo thuộc tính (**ABAC Policy Engine**), đáp ứng bốn yêu cầu cốt lõi:

- **LKH Binary Key Tree ($d = 2, N = 8, h = 3$):** Quản lý khóa nhóm động với chi phí lưu trữ $O(\log N)$ khóa mỗi thành viên và chi phí đổi khóa (rekeying) $O(\log N)$ thông điệp khi thành viên gia nhập hoặc rời nhóm.
- **Forward Secrecy & Backward Secrecy:** Thành viên mới gia nhập không giải mã được bản tin đã gửi trước đó; thành viên rời nhóm không giải mã được các bản tin gửi về sau.
- **AES-256-GCM Multicast & Rekey Encryption:** Mã hóa xác thực (AEAD) toàn bộ khối rekey KEK và payload multicast bằng khóa gốc $K_0$, bảo đảm đồng thời tính bí mật và tính toàn vẹn.
- **ABAC Policy Engine:** Kiểm tra động thuộc tính chủ thể (`Role`), hành động (`Action`) và ngữ cảnh thời gian (`Time`) trước khi cho phép phát multicast.

---

## 2. Kiến trúc hệ thống

### 2.1. Sơ đồ tiến trình và cây khóa LKH nhị phân

```text
                       [ Node 0: Root Key K_0 ]            (Level 0 - Group Key)
                       /                      \
             [ Node 1: K_1 ]              [ Node 2: K_2 ]  (Level 1 - KEK)
              /          \                  /          \
        [ Node 3 ]    [ Node 4 ]      [ Node 5 ]    [ Node 6 ]  (Level 2 - KEK)
         /     \       /     \         /     \       /     \
       [7]     [8]   [9]    [10]    [11]    [12]  [13]    [14]  (Level 3 - N=8 Leaves)
     CLIENT_1 CLIENT_2 ...
```

```text
         +-------------------+  TCP (Persistent JSON Stream)  +-------------------+
         |  CLIENT_1         |<------------------------------>|                   |
         |  Role: Publisher  |   JOIN / MULTICAST / LEAVE     |    KEY_SERVER     |
         |  Keys: [0,1,3,7]  |   <-- Push REKEY / MULTICAST   |  127.0.0.1:9101   |
         +-------------------+                                |                   |
                                                              |  - LKHTree (N=8)  |
         +-------------------+  TCP (Persistent JSON Stream)  |  - ABAC Engine    |
         |  CLIENT_2         |<------------------------------>|  - AES-256-GCM    |
         |  Role: Subscriber |   JOIN / MULTICAST / LEAVE     +-------------------+
         |  Keys: [0,1,3,8]  |   <-- Push REKEY / MULTICAST
         +-------------------+
```

Hệ thống vận hành theo mô hình **Key Server trung tâm** (`ThreadingTCPServer` trên `127.0.0.1:9101`) và nhiều **Group Client** kết nối TCP dài hạn (persistent socket). Kết nối dài hạn cho phép server chủ động đẩy (push) các gói `REKEY` và `MULTICAST_MSG` theo thời gian thực tới toàn bộ thành viên đang trực tuyến. Trên server, `threading.Lock` bảo vệ trạng thái cây `LKHTree` và bảng kết nối `conns`; mỗi kết nối giữ riêng một `wlock` để tránh xen lẫn frame JSON khi vừa trả response vừa broadcast.

### 2.2. Các thành phần chính trong `lkh_multicast.py`

| Thành phần | Chức năng |
| --- | --- |
| `aes_seal(key, plaintext, aad)` | Mã hóa AES-256-GCM với nonce ngẫu nhiên 12 byte (`secrets.token_bytes(12)`) và AAD gắn ngữ cảnh. |
| `aes_open(key, box, aad)` | Kiểm tra định dạng phong bì, độ dài nonce (12 byte) và giải mã + xác thực tag GCM (ném `InvalidTag` nếu sai khóa/sửa dữ liệu). |
| `evaluate_abac(role, action, time_str)` | Đánh giá chính sách ABAC theo bộ ba `(Role, Action, Time)` trong khung `[08:00, 18:00]`. |
| `LKHTree` | Cài đặt cây nhị phân đầy đủ đánh chỉ số từ 0 (`0` là root $K_0$, `N-1..2N-2` là lá), hỗ trợ `path_to_root()`, `join()` và `leave()`. |
| `KeyServerState` | Quản lý đối tượng `LKHTree`, khóa đồng bộ và danh sách socket client để thực hiện `broadcast()`. |
| `run_server(port, capacity)` | Xử lý các yêu cầu `JOIN`, `LEAVE`, `MULTICAST` và tự thu hồi khóa nếu client ngắt kết nối đột ngột. |
| `GroupClient` | Quản lý mảng khóa cục bộ `keys`, chạy luồng nền `_read_loop()` nhận `REKEY`/`MULTICAST_MSG` và cập nhật đường khóa động. |
| `run_interactive_client(...)` | Cung cấp giao diện dòng lệnh cho từng thành viên (`send`, `send_at`, `keys`, `leave`, `quit`). |
| `run_demo(port)` | Khởi chạy `server` trong tiến trình con, nối nhiều `GroupClient` TCP thật và kiểm chứng tự động toàn bộ kịch bản bằng `assert`. |

---

## 3. Cấu trúc thông điệp và phong bì mật mã

### 3.1. Phong bì AES-256-GCM (`box`)

Cả khối rekey KEK và bản tin multicast đều dùng chung cấu trúc JSON:

```json
{
  "nonce": "<base64 của 12 byte GCM nonce ngẫu nhiên>",
  "ct": "<base64 của ciphertext + 16 byte authentication tag>"
}
```

### 3.2. Các thông điệp giao thức qua TCP (newline-delimited JSON)

| Loại thông điệp | Chiều | Nội dung chính | AAD sử dụng |
| --- | --- | --- | --- |
| `JOIN` | Client → Server | `{"type": "JOIN", "member_id": "CLIENT_1", "role": "Publisher"}` | — |
| `JOIN_OK` | Server → Client | `{"type": "JOIN_OK", "ok": true, "leaf": 7, "epoch": 1, "keys": {"0": ..., "1": ..., "3": ..., "7": ...}}` | — |
| `REKEY` | Server → Nhóm | `{"type": "REKEY", "reason": "JOIN"\|"LEAVE", "actor": ..., "epoch": k, "blocks": [{"node_id": u, "enc_by": c, "box": ...}]}` | `rekey:{node_id}:{enc_by}` |
| `MULTICAST` | Client → Server | `{"type": "MULTICAST", "message": "Bonjour group!", "time": "10:30"}` | — |
| `MULTICAST_MSG` | Server → Nhóm | `{"type": "MULTICAST_MSG", "epoch": 2, "box": <AES-GCM({"sender": ..., "text": ...})>}` | `group:epoch:{epoch}` |
| `LEAVE` / `LEAVE_OK` | Hai chiều | `{"type": "LEAVE"}` → `{"type": "LEAVE_OK", "ok": true, "rekey_blocks": 5, "epoch": 3}` | — |

Gắn `aad` theo `node_id:enc_by` (cho rekey) và `group:epoch:{epoch}` (cho multicast) bảo đảm bản mã không thể bị tráo giữa các nút cây hoặc giữa các kỳ khóa (`epoch`) khác nhau.

---

## 4. Thuật toán LKH Rekeying và Độ phức tạp $O(\log N)$

Với cây nhị phân $d = 2$, sức chứa $N = 8$ lá, chiều cao cây là $h = \log_2 8 = 3$:

- **Khóa mỗi thành viên lưu trữ:** Gồm 1 khóa lá riêng và $h = 3$ khóa KEK dọc đường đi lên gốc → tổng cộng $h + 1 = 4$ khóa (ví dụ `CLIENT_1` ở lá `7` giữ các nút `[0, 1, 3, 7]`).
- **Member Join (Forward Secrecy):**
  1. Server gán cho thành viên mới một lá trống và sinh khóa lá riêng.
  2. Server thay mới toàn bộ $h = 3$ KEK trên đường đi từ cha của lá đó lên tới gốc `0`.
  3. Với thành viên đang có mặt trong nhóm, mỗi KEK mới `new_kek[u]` được mã hóa bằng chính KEK cũ `old_kek[u]` (`enc_by = u`), tạo ra đúng $h = 3$ khối mã hóa (`3 Encrypted Blocks`) gửi broadcast.
  4. Thành viên mới nhận trực tiếp bộ $h + 1 = 4$ khóa mới trong `JOIN_OK` và **không bao giờ biết** khóa $K_0$ của các epoch trước → bảo đảm **Forward Secrecy**.
- **Member Leave (Backward Secrecy):**
  1. Server thu hồi lá `L` của thành viên rời nhóm (thay khóa lá bằng giá trị ngẫu nhiên mới).
  2. Server duyệt các nút tổ tiên dọc đường đi từ cha của `L` lên tới gốc `0` theo thứ tự **từ dưới lên trên (bottom-up)**.
  3. Tại mỗi nút tổ tiên `u`, server sinh `new_kek[u]` và mã hóa `new_kek[u]` bằng khóa của từng nút con trực tiếp `c ∈ {2u+1, 2u+2}`, **bỏ qua** lá rời nhóm `L`.
  4. Tổng số khối mã hóa phát ra cho cây nhị phân chiều cao $h = 3$ là:
     - Mức 2 (cha trực tiếp của lá rời): 1 khối (chỉ gửi cho lá anh em còn lại).
     - Mức 1: 2 khối (con trái, con phải).
     - Mức 0 (root `K_0`): 2 khối (con trái, con phải).
     - Tổng cộng: $2h - 1 = 5$ khối ($\le d \cdot h = 2 \times 3 = 6$), đạt $O(\log N)$ thay vì $O(N)$ như mô hình khóa nhóm phẳng.
  5. Do danh sách `blocks` được gửi theo thứ tự từ dưới lên trên, mỗi thành viên còn lại giải mã dần từ nút thấp nhất mà mình sở hữu khóa con để lấy KEK cha mới, rồi dùng ngay KEK cha mới đó giải mã tiếp lên tới `K_0` mới. Thành viên vừa rời nhóm không giữ khóa của lá anh em nên không giải mã được bất kỳ KEK mới nào → bảo đảm **Backward Secrecy**.

---

## 5. Bộ đánh giá chính sách ABAC và Mã hóa Multicast

Trước khi mã hóa và phát bản tin, `Key Server` gọi `evaluate_abac(role, "Multicast", req.get("time"))` với luật truy cập theo Slide 38:

```text
ALLOW IF Client.Role == 'Publisher'
     AND Action == 'Multicast'
     AND 08:00 <= Time <= 18:00
```

- Nếu **PASS:** Server mã hóa `{"sender": member_id, "text": message}` bằng **AES-256-GCM** dưới khóa gốc hiện hành `K_0` (cùng `aad = f"group:epoch:{epoch}"`), ghi log `[ABAC_ENGINE] Policy Evaluation PASSED -> Multicast Delivered.` và broadcast tới toàn bộ thành viên hiện tại.
- Nếu **DENY:** Server chặn ngay yêu cầu, ghi rõ lý do (`Role 'Subscriber' is not Publisher` hoặc `Time HH:MM outside allowed window [08:00, 18:00]`), trả `{"ok": False, "error": "ABAC_DENIED: ..."}` và không gửi bất kỳ gói multicast nào lên mạng.

---

## 6. Quy trình kiểm thử

### 6.1. Kiểm thử thủ công trên 3 terminal độc lập

Mở 3 terminal tại thư mục gốc repository:

```powershell
# Terminal 1: Key Server
python lect10/lkh_multicast.py server

# Terminal 2: Publisher
python lect10/lkh_multicast.py client CLIENT_1 --role Publisher

# Terminal 3: Subscriber
python lect10/lkh_multicast.py client CLIENT_2 --role Subscriber
```

Trình tự thao tác trên 2 terminal client:
1. Ở `CLIENT_1`: gửi `send_at 10:30 Bonjour group!` (hợp lệ) rồi gửi `send Bonjour at night` (thực hiện lúc `23:19`, ngoài khung giờ ABAC).
2. Ở `CLIENT_2`: thử gửi `send_at 10:30 Test` (sai vai trò ABAC) rồi gõ `leave` để kích hoạt Backward Secrecy Rekey.

### 6.2. Kiểm thử tự động 5 kịch bản trong chế độ `demo`

```powershell
python lect10/lkh_multicast.py demo --port 9110
```

`run_demo()` tự khởi chạy `server` ở tiến trình con và kiểm chứng bằng `assert`:
1. Gia nhập ban đầu (`CLIENT_1`, `CLIENT_2`, `CLIENT_7`), xác nhận mỗi client giữ đúng `h + 1 = 4` khóa và giải mã được Multicast #1.
2. **Forward Secrecy:** `CLIENT_3` gia nhập (`3 Encrypted Blocks`), gọi `c3.try_decrypt(pkt1)` trên gói cũ → bắt buộc ném `InvalidTag`; nhưng giải mã thành công Multicast #2 sau khi gia nhập.
3. **Backward Secrecy:** `CLIENT_7` rời nhóm (`5 Rekey Blocks <= 6`), các thành viên còn lại cập nhật lên `epoch=5` và giải mã được Multicast #3; `c7.try_decrypt(pkt3)` → bắt buộc ném `InvalidTag`.
4. **ABAC Role Deny:** `CLIENT_2` (`Subscriber`) gửi lúc `10:30` → bị chặn `ABAC_DENIED`.
5. **ABAC Time Deny:** `CLIENT_1` (`Publisher`) gửi lúc `22:30` → bị chặn `ABAC_DENIED`.

---

## 7. Kết quả thực nghiệm và phân tích

### 7.1. Kết quả kiểm thử thủ công (3 terminal độc lập)

**Terminal 1 – Key Server:**
```text
$ python lect10/lkh_multicast.py server
[KEY_SERVER] LKH Binary Tree Initialized (N=8 Members, Height h=3).
[KEY_SERVER] Listening on 127.0.0.1:9101
[CLIENT_1] Joining Group... LKH Rekey Sent: 3 Encrypted Blocks.
[CLIENT_2] Joining Group... LKH Rekey Sent: 3 Encrypted Blocks.
[KEY_SERVER] Multicast Dispatch: AES-256 Payload Encrypted under Root Key K_0 (epoch=2).
[ABAC_ENGINE] Policy Evaluation PASSED -> Multicast Delivered.
[ABAC_ENGINE] Policy Evaluation DENIED (Time 23:19 outside allowed window [08:00, 18:00]) -> Multicast Blocked.
[ABAC_ENGINE] Policy Evaluation DENIED (Role 'Subscriber' is not Publisher) -> Multicast Blocked.
[CLIENT_2] Leaving Group... Executing Backward Secrecy Rekey.
[KEY_SERVER] Generated 5 Rekey Blocks (<= d*h = 2*3). Revoked CLIENT_2.
```

**Terminal 2 – `CLIENT_1` (Publisher):**
```text
$ python lect10/lkh_multicast.py client CLIENT_1 --role Publisher
[CLIENT_1] Joined as Publisher | Holding 4 LKH keys (epoch=1).
Commands: send <message> | send_at <HH:MM> <message> | keys | leave | quit
[CLIENT_1] Received Rekey Msg -> Updated Path Keys to Root Key K_0 (epoch=2).
send_at 10:30 Bonjour group!
[CLIENT_1] Decrypted Multicast (epoch=2) from CLIENT_1: Bonjour group!
send Bonjour at night
[CLIENT_1] BLOCKED: ABAC_DENIED: Time 23:19 outside allowed window [08:00, 18:00]
[CLIENT_1] Received Rekey Msg -> Updated Path Keys to Root Key K_0 (epoch=3).
```

**Terminal 3 – `CLIENT_2` (Subscriber):**
```text
$ python lect10/lkh_multicast.py client CLIENT_2 --role Subscriber
[CLIENT_2] Joined as Subscriber | Holding 4 LKH keys (epoch=2).
Commands: send <message> | send_at <HH:MM> <message> | keys | leave | quit
[CLIENT_2] Decrypted Multicast (epoch=2) from CLIENT_1: Bonjour group!
send_at 10:30 Test
[CLIENT_2] BLOCKED: ABAC_DENIED: Role 'Subscriber' is not Publisher
leave
{'type': 'LEAVE_OK', 'ok': True, 'rekey_blocks': 5, 'epoch': 3}
```

**Phân tích từ log thủ công:**
- Khi `CLIENT_2` gia nhập ở `epoch=2`, `CLIENT_1` tự động nhận gói `REKEY` (3 khối) và nâng khóa lên `epoch=2` trước khi phát `Bonjour group!`.
- Bản tin `Bonjour group!` (lúc `10:30`, `Publisher`) vượt qua ABAC và được cả `CLIENT_1` lẫn `CLIENT_2` giải mã thành công dưới `K_0 (epoch=2)`.
- Lệnh `send Bonjour at night` lấy giờ hệ thống thực tế (`23:19`) bị chặn ngay bởi ABAC; lệnh `send_at 10:30 Test` từ `CLIENT_2` bị chặn vì sai vai trò `Subscriber`.
- Khi `CLIENT_2` gọi `leave`, server sinh 5 khối rekey (`<= d*h = 2*3`) và `CLIENT_1` tự cập nhật lên `K_0 (epoch=3)`.

### 7.2. Kết quả kiểm thử tự động (`demo`)

```text
[KEY_SERVER] LKH Binary Tree Initialized (N=8 Members, Height h=3).
[KEY_SERVER] Listening on 127.0.0.1:9110
[CLIENT_1] Joining Group... LKH Rekey Sent: 3 Encrypted Blocks.
[CLIENT_2] Joining Group... LKH Rekey Sent: 3 Encrypted Blocks.
[CLIENT_1] Received Rekey Msg -> Updated Path Keys to Root Key K_0 (epoch=2).
[CLIENT_7] Joining Group... LKH Rekey Sent: 3 Encrypted Blocks.
[CLIENT_1] Received Rekey Msg -> Updated Path Keys to Root Key K_0 (epoch=3).
[CLIENT_2] Received Rekey Msg -> Updated Path Keys to Root Key K_0 (epoch=3).
[KEY_SERVER] Multicast Dispatch: AES-256 Payload Encrypted under Root Key K_0 (epoch=3).
[ABAC_ENGINE] Policy Evaluation PASSED -> Multicast Delivered.
[CLIENT_1] Decrypted Multicast (epoch=3) from CLIENT_1: Secret before CLIENT_3 joined
[CLIENT_2] Decrypted Multicast (epoch=3) from CLIENT_1: Secret before CLIENT_3 joined
[CLIENT_7] Decrypted Multicast (epoch=3) from CLIENT_1: Secret before CLIENT_3 joined
[CLIENT_3] Joining Group... LKH Rekey Sent: 3 Encrypted Blocks.
[CLIENT_1] Received Rekey Msg -> Updated Path Keys to Root Key K_0 (epoch=4).
[CLIENT_7] Received Rekey Msg -> Updated Path Keys to Root Key K_0 (epoch=4).
[CLIENT_2] Received Rekey Msg -> Updated Path Keys to Root Key K_0 (epoch=4).
[KEY_SERVER] Multicast Dispatch: AES-256 Payload Encrypted under Root Key K_0 (epoch=4).
[ABAC_ENGINE] Policy Evaluation PASSED -> Multicast Delivered.
[CLIENT_2] Decrypted Multicast (epoch=4) from CLIENT_1: Welcome CLIENT_3
[CLIENT_7] Decrypted Multicast (epoch=4) from CLIENT_1: Welcome CLIENT_3
[CLIENT_3] Decrypted Multicast (epoch=4) from CLIENT_1: Welcome CLIENT_3
[CLIENT_1] Decrypted Multicast (epoch=4) from CLIENT_1: Welcome CLIENT_3
[CLIENT_7] Leaving Group... Executing Backward Secrecy Rekey.
[KEY_SERVER] Generated 5 Rekey Blocks (<= d*h = 2*3). Revoked CLIENT_7.
[CLIENT_2] Received Rekey Msg -> Updated Path Keys to Root Key K_0 (epoch=5).
[CLIENT_1] Received Rekey Msg -> Updated Path Keys to Root Key K_0 (epoch=5).
[CLIENT_3] Received Rekey Msg -> Updated Path Keys to Root Key K_0 (epoch=5).
[KEY_SERVER] Multicast Dispatch: AES-256 Payload Encrypted under Root Key K_0 (epoch=5).
[ABAC_ENGINE] Policy Evaluation PASSED -> Multicast Delivered.
[CLIENT_1] Decrypted Multicast (epoch=5) from CLIENT_1: Top secret after CLIENT_7 left
[CLIENT_3] Decrypted Multicast (epoch=5) from CLIENT_1: Top secret after CLIENT_7 left
[CLIENT_2] Decrypted Multicast (epoch=5) from CLIENT_1: Top secret after CLIENT_7 left
[ABAC_ENGINE] Policy Evaluation DENIED (Role 'Subscriber' is not Publisher) -> Multicast Blocked.
[ABAC_ENGINE] Policy Evaluation DENIED (Time 22:30 outside allowed window [08:00, 18:00]) -> Multicast Blocked.
[DEMO] ALL CHECKS PASSED: LKH O(log N) Rekey, AES-256-GCM, Forward Secrecy, Backward Secrecy, ABAC Pass/Deny.
```

### 7.3. Tổng hợp đối chiếu tiêu chí đánh giá (Rubric – Slide 40)

| Tiêu chí | Trọng số | Kiểm chứng thực tế | Kết quả |
| --- | --- | --- | --- |
| LKH Binary Tree & Rekeying Logic | 35% | Cây nhị phân $N=8, h=3$; mỗi client giữ 4 khóa; Join gửi 3 khối, Leave gửi 5 khối ($\le 2 \times 3$); Forward & Backward Secrecy đều pass `InvalidTag` | Đạt |
| AES Multicast Encryption & Decryption | 30% | Mã hóa và giải mã AES-256-GCM (nonce 12 byte + AAD theo `epoch`) trên cả luồng chạy tay và `demo` | Đạt |
| ABAC Policy Engine Evaluation | 25% | Cho phép `Publisher` trong `[08:00, 18:00]`; chặn `Subscriber` và chặn `Publisher` ngoài giờ (`23:19` thực tế & `22:30` trong `demo`) | Đạt |
| Code Structure & Design Report | 10% | Kiến trúc server/client TCP rõ ràng, xử lý đồng bộ luồng, báo cáo và log đầy đủ | Đạt |

---

## 8. Phân tích giới hạn và phạm vi kiểm chứng

### 8.1. Giới hạn thiết kế trong phạm vi mô phỏng

- **Cây LKH cố định sức chứa trong RAM:** `LKHTree` khởi tạo sẵn $N = 8$ lá trong bộ nhớ; chưa hỗ trợ tự động mở rộng cây khi vượt quá $N$ thành viên hoặc phân tầng nhóm con như Iolus. Khi khởi động lại server, toàn bộ khóa và danh sách thành viên bị mất.
- **Thuộc tính ABAC do client khai báo:** Tham số `--role` và cờ `time_str` (cho lệnh `send_at`) do client gửi lên nhằm phục vụ kiểm thử tất định. Trong môi trường thực tế, `Role` phải trích từ chứng chỉ/token đã ký (X.509/JWT) và `Time` phải lấy hoàn toàn từ đồng hồ tin cậy phía server.
- **Kênh gia nhập `JOIN_OK` chưa bọc TLS:** Bộ khóa ban đầu gửi cho thành viên mới trong `JOIN_OK` đang truyền dạng JSON qua TCP localhost; triển khai thực tế cần bọc phiên đăng ký bằng TLS hoặc mã hóa bằng khóa chủ riêng chia sẻ trước giữa server và từng thành viên.
- **Chưa xác thực nguồn gửi (Source Authentication):** Vì mọi thành viên hiện tại đều dùng chung $K_0$, cơ chế AES-GCM nhóm bảo vệ trước người ngoài nhưng chưa chống thành viên nội bộ giả mạo `sender` (như bài toán mà TESLA hoặc chữ ký số giải quyết ở Slide 15).

### 8.2. Phạm vi đã và chưa kiểm chứng

Phiên thực nghiệm đã xác nhận đầy đủ: Join Rekey ($h = 3$), Leave Rekey ($5 \le d \cdot h = 6$), Forward Secrecy (`CLIENT_3` không giải mã được gói cũ), Backward Secrecy (`CLIENT_7` không giải mã được gói mới), AES-256-GCM multicast và ABAC (PASS, DENY theo Role, DENY theo Time).

Báo cáo **chưa** kiểm chứng thực tế:
- Trường hợp nhóm đạt quá sức chứa tối đa $N = 8$ thành viên (`Group capacity full`).
- Trường hợp sửa đổi trực tiếp ciphertext của gói `REKEY` hoặc `MULTICAST_MSG` trên đường truyền (được bảo vệ bởi tag GCM trong `aes_open`, nhưng chưa tách thành test case riêng trong `demo`).
- Hiệu năng đo thời gian thực khi mở rộng $N$ lên hàng trăm/nghìn thành viên (mới xác minh công thức $O(\log N)$ trên $N = 8$).

---

## 9. Kết luận

Hệ thống đã hoàn thành mô phỏng **Secure Group Multicast** sử dụng cây khóa nhị phân **LKH**, mã hóa xác thực **AES-256-GCM** và bộ đánh giá chính sách **ABAC** trên kiến trúc socket TCP nhiều tiến trình. Kết quả chạy tay trên 3 terminal độc lập cùng chuỗi kiểm thử tự động `demo` xác nhận chi phí đổi khóa giảm xuống $O(\log N)$, bảo đảm đồng thời **Forward Secrecy** khi gia nhập, **Backward Secrecy** khi rời nhóm và kiểm soát quyền phát tin linh hoạt theo vai trò lẫn khung giờ.
