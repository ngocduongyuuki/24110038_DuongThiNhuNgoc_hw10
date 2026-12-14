# JWT_springboot3 — Bài tập JWT (Lập trình Web - WEBPR330479)

Ứng dụng demo xác thực và quản lý phiên người dùng bằng **JSON Web Token (JWT)** trên **Spring Boot 3.5.16** và **Spring Security 6**, được tổ chức thành 3 giai đoạn tương ứng với 3 nhánh và 3 tag:

| Nhánh | Tag tương ứng | Nội dung | Cơ sở dữ liệu runtime |
| --- | --- | --- | --- |
| `phan1-jjwt` | `v1-jjwt` | Giai đoạn 1: Demo theo bài giảng dùng `jjwt 0.12.6` và sửa 9 lỗi trong slide | MySQL (`mysql-connector-j`) |
| `phan2-nimbus` | `v2-nimbus` | Giai đoạn 2: Thay `jjwt` bằng **Nimbus JOSE + JWT 10.11.1** | MySQL (`mysql-connector-j`) |
| `phan3-token` | `v3-token-management` | Giai đoạn 3: Bổ sung Refresh Token (cookie `HttpOnly`, rotation, reuse detection), Blacklist `jti`, Logout/Logout-All và `@Scheduled` cleanup | MySQL (`mysql-connector-j`) |
| `main` | *(bản mới nhất)* | Đầy đủ tính năng Giai đoạn 3, chuyển datasource runtime sang SQL Server 2022 (`DB_URL`) và chuyển `/user/profile` về `/login` khi gặp `403` | SQL Server 2022 (`mssql-jdbc`) |

> **Lưu ý:** 3 nhánh `phan1-jjwt`, `phan2-nimbus`, `phan3-token` giữ nguyên cấu hình **MySQL** theo đúng yêu cầu bài giảng, còn nhánh `main` sử dụng **SQL Server 2022** để chạy trực tiếp trên máy cục bộ. Bộ integration test trên tất cả các nhánh đều chạy bằng H2 (`mvn clean test`).

---

## 1. Công nghệ sử dụng

- **Ngôn ngữ & Build:** Java 17+, Apache Maven
- **Framework:** Spring Boot `3.5.16`, Spring Security 6, Spring Web, Spring Data JPA, Thymeleaf
- **Thư viện JWT:** `com.nimbusds:nimbus-jose-jwt` `10.11.1` (Giai đoạn 1 dùng `io.jsonwebtoken:jjwt-*` `0.12.6`)
- **Cơ sở dữ liệu:** SQL Server 2022 (`MSSQL$SQL2022`, `mssql-jdbc`, database `jwt_springboot3`) cho môi trường chạy thật; H2 in-memory cho integration test
- **Giao diện:** Thymeleaf, Bootstrap 5.2.3, jQuery 3.7.1
- **Kiểm thử:** JUnit 5, MockMvc, `spring-security-test`, H2

---

## 2. Biến môi trường

Không hard-code mật khẩu DB hoặc `JWT_SECRET` trong mã nguồn. Xem mẫu tại [`.env.example`](.env.example).

| Biến môi trường | Bắt buộc | Mặc định | Mô tả |
| --- | :---: | --- | --- |
| `DB_URL` | Có | — | JDBC URL kết nối SQL Server (ví dụ `jdbc:sqlserver://localhost:56562;databaseName=jwt_springboot3;encrypt=true;trustServerCertificate=true`) |
| `DB_USERNAME` | Có | — | Tên đăng nhập SQL Server (ví dụ `sa`) |
| `DB_PASSWORD` | Có | — | Mật khẩu SQL Server |
| `JWT_SECRET` | Có | — | Chuỗi Base64 ngẫu nhiên tối thiểu 32 byte (256 bit) dùng để ký HS256 |
| `JWT_COOKIE_SECURE` | Không | `false` | Đặt `false` khi chạy `http://localhost:8005`, đặt `true` khi chạy HTTPS production |

Tạo `JWT_SECRET` an toàn bằng OpenSSL:
```bash
openssl rand -base64 48
```

---

## 3. Hướng dẫn cài đặt và chạy

### 3.1. Chuẩn bị SQL Server 2022 & xem cổng kết nối
Bật TCP/IP và SQL Server Authentication, sau đó tạo database `jwt_springboot3`:
```sql
IF DB_ID('jwt_springboot3') IS NULL
    CREATE DATABASE [jwt_springboot3];
```

**Cách xem lại cổng TCP của instance `SQL2022`:**
- **Cách 1 (SQL Server Configuration Manager):** Mở *SQL Server Configuration Manager* -> *SQL Server Network Configuration* -> *Protocols for SQL2022* -> nhấp đúp *TCP/IP* -> tab *IP Addresses* -> kéo xuống mục **IPAll**: xem `TCP Port` (cổng tĩnh) và `TCP Dynamic Ports` (cổng động). Nếu muốn cố định cổng, xóa giá trị ở `TCP Dynamic Ports`, nhập cổng cố định vào `TCP Port` rồi khởi động lại service `SQL Server (SQL2022)`.
- **Cách 2 (PowerShell):**
```powershell
$inst = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL").SQL2022
Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\$inst\MSSQLServer\SuperSocketNetLib\Tcp\IPAll" | Select-Object TcpPort, TcpDynamicPorts
```

### 3.2. Thiết lập biến môi trường & chạy ứng dụng (cổng `8005`)
Trên **Windows PowerShell**:
```powershell
$env:DB_URL="jdbc:sqlserver://localhost:56562;databaseName=jwt_springboot3;encrypt=true;trustServerCertificate=true"
$env:DB_USERNAME="sa"
$env:DB_PASSWORD="your_sqlserver_password"
$env:JWT_SECRET="<chuoi_base64_tu_openssl_rand>"
$env:JWT_COOKIE_SECURE="false"
mvn spring-boot:run
```

Trên **Linux / macOS**:
```bash
export DB_URL="jdbc:sqlserver://localhost:56562;databaseName=jwt_springboot3;encrypt=true;trustServerCertificate=true"
export DB_USERNAME=sa
export DB_PASSWORD=your_sqlserver_password
export JWT_SECRET="$(openssl rand -base64 48)"
export JWT_COOKIE_SECURE=false
mvn spring-boot:run
```

Truy cập giao diện:
- Đăng nhập: `http://localhost:8005/login`
- Trang cá nhân: `http://localhost:8005/user/profile`

### 3.3. Chạy kiểm thử tự động (MockMvc + H2)
```bash
mvn clean test
```

---

## 4. Bảng API & Trang giao diện

### REST API

| Phương thức | Đường dẫn | Xác thực | Mô tả | Mã phản hồi chính |
| --- | --- | --- | --- | --- |
| `POST` | `/auth/signup` | Public | Đăng ký tài khoản mới (gán avatar mặc định, không trả `password`) | `200`, `409` (trùng email) |
| `POST` | `/auth/login` | Public | Đăng nhập, trả Access Token JSON và đặt cookie `refresh_token` (`HttpOnly`, `SameSite=Strict`, `Path=/auth`) | `200`, `401` |
| `POST` | `/auth/refresh` | Cookie `refresh_token` | Xoay vòng refresh token, đưa access token cũ vào blacklist, cấp cặp token mới cùng `family_id`. Dùng lại token đã thu hồi sẽ thu hồi toàn bộ family | `200`, `401` |
| `POST` | `/auth/logout` | Cookie / Bearer (tùy chọn) | Thu hồi refresh token hiện tại và access token đi kèm, xóa cookie (`Max-Age=0`) | `200` |
| `POST` | `/auth/logout-all` | **Bearer JWT** | Thu hồi toàn bộ phiên đang hoạt động của người dùng hiện tại và xóa cookie | `200`, `401`, `403` |
| `GET` | `/users/me` | **Bearer JWT** | Lấy thông tin người dùng đang đăng nhập | `200`, `401`, `403` |
| `GET` | `/users` và `/users/` | **Bearer JWT** | Lấy danh sách toàn bộ người dùng | `200`, `401`, `403` |

### Trang Thymeleaf

| Phương thức | Đường dẫn | Mô tả |
| --- | --- | --- |
| `GET` | `/login` | Trang đăng nhập gọi AJAX tới `/auth/login` |
| `GET` | `/user/profile` | Trang hồ sơ gọi AJAX tới `/users/me`, tự động gọi `/auth/refresh` một lần khi gặp `401`, hỗ trợ `Logout` và `Logout All` |

---

## 5. Sơ đồ luồng Login / Refresh / Logout

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser (mainjs.js)
    participant F as JwtAuthenticationFilter
    participant C as AuthenticationController
    participant S as RefreshTokenService / JwtService
    participant DB as SQL Server (users, refresh_tokens, revoked_access_tokens)

    Note over B,DB: 1. Luồng đăng nhập (Login)
    B->>C: POST /auth/login {email, password}
    C->>S: authenticate & issueNewSession(user)
    S->>DB: Lưu hash SHA-256 refresh token + family_id + access_jti
    C-->>B: 200 {token, expiresIn} + Set-Cookie: refresh_token (HttpOnly, SameSite=Strict, Path=/auth)
    B->>B: Lưu access token vào localStorage

    Note over B,DB: 2. Gọi API được bảo vệ & tự động Refresh khi gặp 401
    B->>F: GET /users/me (Authorization: Bearer <accessToken>)
    F->>S: Validate chữ ký HS256, exp, iss & kiểm tra jti trong blacklist
    F-->>B: 401 Unauthorized (token hết hạn)
    B->>C: POST /auth/refresh (Cookie: refresh_token) [Filter bỏ qua /auth/refresh]
    C->>S: rotateRefreshToken (PESSIMISTIC_WRITE + revokeIfActive)
    alt Refresh token hợp lệ
        S->>DB: Thu hồi refresh cũ, thêm access_jti cũ vào revoked_access_tokens, lưu refresh mới cùng family_id
        C-->>B: 200 {token mới, expiresIn} + Set-Cookie: refresh_token mới
        B->>F: Thử lại GET /users/me với token mới -> 200 OK
    else Dùng lại refresh token đã bị thu hồi (Reuse Detection)
        S->>DB: Thu hồi TOÀN BỘ family_id & blacklist access_jti (COMMIT với noRollbackFor)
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

## 6. Cơ chế tạo, xác thực JWT và phân tích bảo mật

### 6.1. Cách tạo và xác thực JWT (Nimbus JOSE + JWT 10.11.1)
- **Tạo Access Token (`JwtService`):**
  - Header: `JWSHeader` với thuật toán `JWSAlgorithm.HS256` và `typ = JWT`.
  - Payload (`JWTClaimsSet`): gồm `sub` (email), `iss` (`jwt-springboot3`), `iat` (thời điểm phát hành), `exp` (`iat + 3600000 ms`), và `jti` (`UUID.randomUUID()`).
  - Ký bằng `SignedJWT` + `MACSigner` sử dụng khóa bí mật Base64 (tối thiểu 32 byte) từ biến môi trường `JWT_SECRET`.
- **Xác thực Access Token theo đúng thứ tự:**
  1. Parse chuỗi JWT bằng `SignedJWT.parse(token)`.
  2. Bắt buộc header `alg` đúng bằng `HS256` (chống tấn công downgrade/đổi thuật toán như `none` hay `HS384`).
  3. Kiểm tra chữ ký HMAC bằng `signedJWT.verify(new MACVerifier(secretKeyBytes))`.
  4. Kiểm tra thủ công `exp` tồn tại và còn hạn (`exp.after(now)`), vì `SignedJWT.verify()` chỉ xác thực chữ ký, **không** kiểm tra hạn dùng.
  5. Kiểm tra `iss` khớp `security.jwt.issuer` và `sub` không rỗng.
  6. Trong `JwtAuthenticationFilter`, kiểm tra thêm `jti` không nằm trong bảng `revoked_access_tokens`.
  - Mọi lỗi (`ParseException`, `JOSEException`, sai thuật toán, sai chữ ký, hết hạn, sai `iss`, bị thu hồi) đều chuyển thành `JwtAuthenticationException` và trả về HTTP **401**.

### 6.2. Quản lý Refresh Token & Thu hồi
- **Refresh Token:** Chuỗi ngẫu nhiên 256-bit sinh bằng `SecureRandom` (không cần là JWT), hạn 7 ngày; database chỉ lưu giá trị băm **SHA-256** (`token_hash`).
- **Cookie an toàn:** Trả về qua `Set-Cookie` với `HttpOnly`, `SameSite=Strict`, `Path=/auth`, và `Secure` cấu hình qua `JWT_COOKIE_SECURE` (không trả trong body JSON hay `localStorage`).
- **Chống race condition & phát hiện dùng lại:** Sử dụng khóa dòng `PESSIMISTIC_WRITE` kết hợp câu lệnh update có điều kiện `WHERE id = :id AND revoked_at IS NULL` nên hai request refresh đồng thời chỉ có đúng 1 request thành công. Khi phát hiện dùng lại refresh token đã bị thu hồi, toàn bộ `family_id` bị thu hồi và **commit** nhờ `@Transactional(noRollbackFor = JwtAuthenticationException.class)`.
- **Dọn dẹp tự động:** `TokenCleanupScheduler` (`@Scheduled`) định kỳ xóa các bản ghi đã hết hạn trong `refresh_tokens` và `revoked_access_tokens`.

### 6.3. Rủi ro XSS với `localStorage` (Slide 14) và lý do thiết kế
- Theo **Slide 14**, lưu JWT trong `localStorage` có rủi ro **Cross-Site Scripting (XSS)**: nếu trang web bị chèn mã JavaScript độc hại, kẻ tấn công có thể đọc `localStorage.token` và giả mạo người dùng trong thời gian access token còn hạn.
- Trong bài này, Access Token vẫn được lưu tại `localStorage` để giữ đúng luồng demo AJAX của bài giảng (`Authorization: Bearer ...`), đồng thời giảm thiểu rủi ro bằng các biện pháp:
  1. **Refresh Token không lưu trong `localStorage`** mà đặt trong cookie `HttpOnly` + `SameSite=Strict` + `Path=/auth`, khiến JavaScript không thể đọc được.
  2. **Giới hạn thời hạn Access Token** (1 giờ, có thể cấu hình ngắn hơn như 5–15 phút trong production) và hỗ trợ thu hồi tức thì qua bảng `revoked_access_tokens` (`jti`).
  3. Giao diện dùng `.text(...)` thay vì `.html(...)` khi hiển thị dữ liệu người dùng và lỗi để tránh tự tạo lỗ hổng XSS phía client.
  4. Luôn khuyến nghị triển khai HTTPS (`JWT_COOKIE_SECURE=true`) ở môi trường thật.

---

## 7. Điểm khác so với slide

So với mã nguồn trong slide bài giảng (slide 15–34), dự án đã sửa các lỗi và bổ sung như sau:

1. **`User.images` bị `null` khi đăng ký:** Entity định nghĩa `nullable = false` nhưng `AuthenticationService.signup` không gán giá trị -> đã gán mặc định `/images/default-avatar.png` và kèm file ảnh thật trong `src/main/resources/static/images/default-avatar.png`.
2. **Hard-code thời hạn JWT 30 giờ:** `JwtService` trong slide dùng `1000 * 60 * 60 * 30` không khớp `security.jwt.expiration-time=3600000` -> đã sửa dùng đúng tham số `expiration` (`3600000 ms` = 1 giờ) để khớp `expiresIn`.
3. **Lộ mật khẩu đã băm trong JSON response:** `POST /auth/signup`, `GET /users/me`, `GET /users` trả cả trường `password` -> đã thêm `@JsonIgnore` cho trường `password` và getter `getPassword()`.
4. **Lỗi 404 với `GET /users` (không có dấu `/` cuối) trên Spring Boot 3:** Slide chỉ map `@GetMapping("/")` -> đã sửa thành `@GetMapping({"", "/"})` trong `UserController`.
5. **Sai đường dẫn `/user/me` trên ảnh test slide 29:** Đường dẫn API chuẩn là `/users/me` theo `@RequestMapping("/users")`.
6. **Mã trạng thái HTTP trong `GlobalExceptionHandler` sai so với bảng slide 30:** Slide trả `403` cho `SignatureException`/`ExpiredJwtException` và `500` cho token sai định dạng -> đã sửa trả đúng `401` cho mọi lỗi JWT (sai chữ ký, sai định dạng, hết hạn, bị thu hồi), `401` khi sai mật khẩu, `403` khi khóa tài khoản / không đủ quyền / không gửi token.
7. **Lỗi trong `mainjs.js` và `profile.html`:**
   - Chỉ gọi `GET /users/me` khi đang ở trang `/user/profile` (tránh gọi lỗi ở `/login`).
   - Sửa `error: function(e)` (slide thiếu tham số `e`), thêm phần tử `#feedback` vào trang.
   - Khớp `id="logout"` giữa `profile.html` (slide ghi `id="Logout"`) và `mainjs.js` (`$('#logout')`), sửa cách gán `src` cho ảnh và dùng `.text()` thay `.html()`.
8. **`AntPathRequestMatcher` bị deprecated trên Spring Security 6.5:** Đã thay bằng string matcher `"/images/**"`, `"/js/**"` trong `SecurityConfiguration`, giữ nguyên quyền truy cập.
9. **Đăng ký trùng email trả lỗi `500`:** Đã kiểm tra trùng email trong `AuthenticationService.signup` và xử lý `DuplicateEmailException` / `DataIntegrityViolationException` trả về `409 Conflict`.
10. **Bảo mật cấu hình & nâng cấp Giai đoạn 2–3:** Không commit mật khẩu DB hay `JWT_SECRET` (dùng biến môi trường), không in stack trace / token / mật khẩu ra log, thay `jjwt` bằng `nimbus-jose-jwt 10.11.1`, và bổ sung đầy đủ Refresh Token rotation + thu hồi token trong database.
11. **Đổi hệ quản trị cơ sở dữ liệu từ MySQL sang SQL Server 2022 (`MSSQL$SQL2022`):** Do môi trường máy cài sẵn SQL Server 2022 (không có MySQL), dự án thay driver `mysql-connector-j` sang `com.microsoft.sqlserver:mssql-jdbc` và đọc JDBC URL từ biến môi trường `${DB_URL}`. Các cột `nvarchar(50)` / `nvarchar(500)` trong entity `User` tương thích trực tiếp với SQL Server; toàn bộ logic JWT và bộ integration test H2 giữ nguyên.

---

## 8. Postman Collection

Import file [`postman/JWT_springboot3.postman_collection.json`](postman/JWT_springboot3.postman_collection.json) vào Postman. Collection bao gồm đầy đủ request:
1. `Signup` (`POST /auth/signup`)
2. `Login` (`POST /auth/login` — tự động lưu `accessToken` và nhận cookie `refresh_token`)
3. `Get Current User (/users/me)`
4. `Get All Users (/users)`
5. `Refresh Token` (`POST /auth/refresh` — xoay vòng token và tự động cập nhật `accessToken`)
6. `Logout` (`POST /auth/logout`)
7. `Logout All` (`POST /auth/logout-all`)

---

## 9. Ảnh chụp kết quả kiểm thử

Sau khi chạy ứng dụng với SQL Server 2022 trên `http://localhost:8005`, chụp và đính kèm các ảnh minh chứng sau (lưu vào thư mục `docs/screenshots/`):

1. `docs/screenshots/01-mvn-test.png` — Kết quả chạy `mvn clean test` (7/7 integration tests pass).
2. `docs/screenshots/02-postman-signup-login.png` — Postman gọi `POST /auth/signup` (200, không lộ password) và `POST /auth/login` (200, kèm cookie `refresh_token` HttpOnly).
3. `docs/screenshots/03-postman-users-me.png` — Postman gọi `GET /users/me` không token (`403`), token hợp lệ (`200`), và token sai/hết hạn (`401`).
4. `docs/screenshots/04-postman-refresh-reuse.png` — Postman gọi `POST /auth/refresh` thành công (`200`), access token cũ bị từ chối (`401`), và dùng lại refresh token cũ trả `401`.
5. `docs/screenshots/05-postman-logout.png` — Postman gọi `POST /auth/logout` / `POST /auth/logout-all` và kiểm tra token cũ trả `401`.
6. `docs/screenshots/06-ui-login-profile.png` — Giao diện trình duyệt tại `http://localhost:8005/login` và `http://localhost:8005/user/profile` (hiển thị tên người dùng, ảnh đại diện mặc định và nút Logout).
