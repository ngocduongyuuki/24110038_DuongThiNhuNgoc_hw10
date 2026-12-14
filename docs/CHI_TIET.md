# Tài liệu chi tiết kỹ thuật & bảo mật — JWT_springboot3

Tài liệu này bổ sung cho [`README.md`](../README.md), trình bày sơ đồ luồng hoạt động, cơ chế tạo/xác thực JWT bằng Nimbus JOSE + JWT, thiết kế Refresh Token / thu hồi token và hướng dẫn kiểm tra cổng SQL Server 2022.

---

## 1. Sơ đồ luồng Login / Refresh / Logout

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser (mainjs.js)
    participant F as JwtAuthenticationFilter
    participant C as AuthenticationController
    participant S as RefreshTokenService / JwtService
    participant DB as Database (users, refresh_tokens, revoked_access_tokens)

    Note over B,DB: 1. Luồng đăng nhập (Login)
    B->>C: POST /auth/login {email, password}
    C->>S: authenticate & issueNewSession(user)
    S->>DB: Lưu SHA-256 hash refresh token + family_id + access_jti
    C-->>B: 200 {token, expiresIn} + Set-Cookie: refresh_token (HttpOnly, SameSite=Strict, Path=/auth)
    B->>B: Lưu access token vào localStorage

    Note over B,DB: 2. Gọi API được bảo vệ & tự động Refresh khi gặp 401
    B->>F: GET /users/me (Authorization: Bearer <accessToken>)
    F->>S: Validate HS256, chữ ký, exp, iss, jti & kiểm tra blacklist
    F-->>B: 401 Unauthorized (access token hết hạn)
    B->>C: POST /auth/refresh (Cookie: refresh_token) [Filter bỏ qua /auth/refresh]
    C->>S: rotateRefreshToken (PESSIMISTIC_WRITE + revokeIfActive)
    alt Refresh token hợp lệ
        S->>DB: Thu hồi refresh cũ, thêm access_jti cũ vào revoked_access_tokens, lưu refresh mới cùng family_id
        C-->>B: 200 {token mới, expiresIn} + Set-Cookie: refresh_token mới
        B->>F: Thử lại GET /users/me với token mới -> 200 OK
    else Dùng lại refresh token đã bị thu hồi (Reuse Detection)
        S->>DB: Thu hồi TOÀN BỘ family_id & blacklist access_jti (COMMIT nhờ noRollbackFor)
        C-->>B: 401 Unauthorized -> Xóa localStorage & chuyển về /login
    end

    Note over B,DB: 3. Luồng đăng xuất (Logout / Logout-All)
    B->>C: POST /auth/logout (Cookie + Bearer) hoặc POST /auth/logout-all (Bearer bắt buộc)
    C->>S: Thu hồi refresh token (1 phiên hoặc tất cả phiên) & blacklist access_jti
    S->>DB: Cập nhật revoked_at & chèn revoked_access_tokens
    C-->>B: 200 OK + Set-Cookie: refresh_token=""; Max-Age=0
    B->>B: Xóa localStorage & chuyển về /login
```

---

## 2. Cơ chế tạo và xác thực JWT (Nimbus JOSE + JWT 10.11.1)

### 2.1. Tạo Access Token (`vn.iotstar.services.JwtService`)
- **Header (`JWSHeader`):** Thuật toán `JWSAlgorithm.HS256`, `typ = JWT`.
- **Payload (`JWTClaimsSet`):**
  - `sub`: email người dùng (`userDetails.getUsername()`).
  - `iss`: giá trị cấu hình `security.jwt.issuer` (`jwt-springboot3`).
  - `iat`: thời điểm phát hành.
  - `exp`: `iat + security.jwt.expiration-time` (mặc định 1 giờ = `3600000 ms`).
  - `jti`: `UUID.randomUUID().toString()` để định danh duy nhất phục vụ thu hồi.
- **Ký (`SignedJWT` + `MACSigner`):** Dùng khóa bí mật Base64 đọc từ biến môi trường `JWT_SECRET` (kiểm tra độ dài sau giải mã ≥ 32 byte khi khởi động).

### 2.2. Xác thực Access Token theo đúng thứ tự
1. Parse chuỗi bằng `SignedJWT.parse(token)`.
2. Bắt buộc header `alg` đúng bằng `JWSAlgorithm.HS256` (chống tấn công downgrade/đổi thuật toán như `none` hoặc `HS384`).
3. Xác thực chữ ký bằng `signedJWT.verify(new MACVerifier(secretKeyBytes))`.
4. Kiểm tra thủ công `exp` tồn tại và còn hạn (`exp.after(now)`), vì `SignedJWT.verify()` chỉ xác thực chữ ký, **không** kiểm tra hạn dùng.
5. Kiểm tra `iss` khớp `security.jwt.issuer`, đồng thời `sub` và `jti` không rỗng.
6. Trong `JwtAuthenticationFilter`, kiểm tra `jti` không tồn tại trong bảng `revoked_access_tokens`.
- Mọi lỗi (`ParseException`, `JOSEException`, sai thuật toán, sai chữ ký, hết hạn, sai `iss`, bị thu hồi) đều chuyển sang `JwtAuthenticationException` và trả về HTTP **401**.

---

## 3. Thiết kế Refresh Token & Thu hồi token

### 3.1. Bảng cơ sở dữ liệu
- **`refresh_tokens`:** `id`, `token_hash` (SHA-256 hex 64 ký tự, unique), `user_id` (FK -> `users.id`), `family_id`, `access_jti`, `access_expires_at`, `expires_at`, `created_at`, `revoked_at`, `replaced_by_id`.
- **`revoked_access_tokens`:** `id`, `jti` (unique), `expires_at`.

### 3.2. Các cơ chế bảo vệ bắt buộc
- **Sinh token & lưu trữ:** Refresh token là chuỗi ngẫu nhiên 256-bit sinh bởi `SecureRandom` (Base64URL), hạn 7 ngày; database chỉ lưu hash SHA-256. Trình duyệt nhận qua cookie `HttpOnly`, `SameSite=Strict`, `Path=/auth`, `Secure=${JWT_COOKIE_SECURE:false}` (không nằm trong JSON response hay `localStorage`).
- **Chống race condition khi refresh đồng thời:** Sử dụng khóa dòng `@Lock(LockModeType.PESSIMISTIC_WRITE)` kết hợp câu update có điều kiện `UPDATE refresh_tokens SET revoked_at = :revokedAt WHERE id = :id AND revoked_at IS NULL` để đảm bảo hai request đồng thời với cùng refresh token chỉ có tối đa 1 request thành công.
- **Phát hiện dùng lại refresh token (Reuse Detection):** Khi một refresh token đã có `revoked_at != null` bị gửi lại, hệ thống thu hồi toàn bộ các token cùng `family_id` và đưa toàn bộ `access_jti` chưa hết hạn của family đó vào `revoked_access_tokens`, sau đó ném `JwtAuthenticationException` (401). Nhờ `@Transactional(noRollbackFor = JwtAuthenticationException.class)`, giao dịch thu hồi luôn được **commit** thay vì rollback.
- **Quy tắc filter & bảo mật:**
  - `JwtAuthenticationFilter.shouldNotFilter` bỏ qua `/auth/signup`, `/auth/login`, `/auth/refresh`, `/auth/logout` để access token hết hạn không chặn việc refresh/logout.
  - `SecurityConfiguration` đặt `.requestMatchers("/auth/logout-all").authenticated()` **trước** `.requestMatchers("/auth/**").permitAll()`.
- **Dọn bản ghi hết hạn:** `TokenCleanupScheduler` (`@Scheduled`) định kỳ xóa các dòng quá hạn ở cả 2 bảng.

---

## 4. Phân tích rủi ro XSS với `localStorage` (Slide 14)

- **Rủi ro (Slide 14):** Lưu Access Token trong `localStorage` khiến token có thể bị đọc nếu trang web dính lỗ hổng **Cross-Site Scripting (XSS)**.
- **Lý do giữ `localStorage` cho Access Token trong bài này:** Giữ tương thích với mô hình demo AJAX gửi header `Authorization: Bearer <token>` trong bài giảng.
- **Biện pháp giảm thiểu đi kèm:**
  1. **Refresh Token không lưu trong `localStorage`** mà nằm trong cookie `HttpOnly; SameSite=Strict; Path=/auth` — JavaScript không thể đọc được.
  2. Access Token có thời hạn ngắn (cấu hình qua `security.jwt.expiration-time`) và hỗ trợ thu hồi tức thì qua bảng `revoked_access_tokens` (`jti`).
  3. Toàn bộ dữ liệu người dùng và thông báo lỗi trên giao diện được render bằng `.text()`, tuyệt đối không dùng `.html()`.
  4. Bật `JWT_COOKIE_SECURE=true` và HTTPS khi triển khai thực tế.

---

## 5. Cách xem và cố định cổng SQL Server 2022 (`SQL2022`)

- **Cách 1 (SQL Server Configuration Manager):**
  1. Mở *SQL Server Configuration Manager* -> *SQL Server Network Configuration* -> *Protocols for SQL2022*.
  2. Nhấp đúp **TCP/IP** -> tab **IP Addresses** -> kéo xuống mục **IPAll**.
  3. Xem `TCP Port` (cổng tĩnh) và `TCP Dynamic Ports` (cổng động). Để cố định cổng, xóa trống `TCP Dynamic Ports`, điền cổng cố định vào `TCP Port` rồi khởi động lại service `SQL Server (SQL2022)`.
- **Cách 2 (PowerShell):**
  ```powershell
  $inst = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL").SQL2022
  Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\$inst\MSSQLServer\SuperSocketNetLib\Tcp\IPAll" | Select-Object TcpPort, TcpDynamicPorts
  ```
