# JWT_springboot3 — Bài tập JWT (Lập trình Web - WEBPR330479)

Ứng dụng demo xác thực **JSON Web Token (JWT)** trên **Spring Boot 3.5.16** và **Spring Security 6** (Java 17+, Maven, Thymeleaf, Bootstrap 5).

Xem chi tiết kiến trúc, sơ đồ luồng Mermaid, cơ chế tạo/xác thực JWT và phân tích bảo mật (rủi ro XSS slide 14) tại **[docs/CHI_TIET.md](docs/CHI_TIET.md)**.

---

## 1. Cấu trúc 3 phần (Nhánh & Tag)

| Phần | Nhánh | Tag | Nội dung chính | CSDL runtime |
| --- | --- | --- | --- | --- |
| Phần 1 | [`phan1-jjwt`](https://github.com/ngocduongyuuki/24110038_DuongThiNhuNgoc_hw10/tree/phan1-jjwt) | [`v1-jjwt`](https://github.com/ngocduongyuuki/24110038_DuongThiNhuNgoc_hw10/tree/v1-jjwt) | Demo theo bài giảng dùng `jjwt 0.12.6`, sửa 9 lỗi trong slide | MySQL |
| Phần 2 | [`phan2-nimbus`](https://github.com/ngocduongyuuki/24110038_DuongThiNhuNgoc_hw10/tree/phan2-nimbus) | [`v2-nimbus`](https://github.com/ngocduongyuuki/24110038_DuongThiNhuNgoc_hw10/tree/v2-nimbus) | Thay `jjwt` bằng **Nimbus JOSE + JWT 10.11.1** | MySQL |
| Phần 3 | [`phan3-token`](https://github.com/ngocduongyuuki/24110038_DuongThiNhuNgoc_hw10/tree/phan3-token) | [`v3-token-management`](https://github.com/ngocduongyuuki/24110038_DuongThiNhuNgoc_hw10/tree/v3-token-management) | Refresh token (`HttpOnly` cookie, rotation, reuse detection), blacklist `jti`, logout/logout-all, `@Scheduled` cleanup | MySQL |
| Bản chạy máy cục bộ | [`main`](https://github.com/ngocduongyuuki/24110038_DuongThiNhuNgoc_hw10/tree/main) | *(mới nhất)* | Đầy đủ Phần 3 + đổi runtime sang **SQL Server 2022** (`mssql-jdbc`, `DB_URL`) + hoàn thiện giao diện Bootstrap 5 | SQL Server 2022 |

> **Lưu ý:** 3 tag (`v1-jjwt`, `v2-nimbus`, `v3-token-management`) và 3 nhánh tương ứng dùng **MySQL**; nhánh **`main`** dùng **SQL Server 2022**. Bộ integration test trên mọi nhánh chạy bằng **H2** (`mvn clean test`).

---

## 2. Cách cài đặt và chạy (`main` — SQL Server 2022)

1. **Tạo database:** Chạy script [`database/init.sql`](database/init.sql) trên SQL Server 2022 để tạo database `jwt_springboot3` (Hibernate sẽ tự tạo 3 bảng `users`, `refresh_tokens`, `revoked_access_tokens`).
2. **Cấu hình biến môi trường:** Sao chép [`.env.example`](.env.example) thành `.env` (không commit `.env`) và điền:
   - `DB_URL`: `jdbc:sqlserver://localhost:<PORT>;databaseName=jwt_springboot3;encrypt=true;trustServerCertificate=true` (xem cách kiểm tra cổng tại [docs/CHI_TIET.md](docs/CHI_TIET.md))
   - `DB_USERNAME`: `sa`
   - `DB_PASSWORD`: mật khẩu SQL Server của bạn
   - `JWT_SECRET`: chuỗi Base64 ngẫu nhiên ≥ 32 byte (`openssl rand -base64 48`)
   - `JWT_COOKIE_SECURE`: `false` khi chạy HTTP localhost (`true` khi chạy HTTPS)
3. **Chạy ứng dụng (cổng `8005`):**
   ```powershell
   mvn spring-boot:run
   ```
   Truy cập `http://localhost:8005/login` và `http://localhost:8005/user/profile`.
4. **Chạy kiểm thử tự động (MockMvc + H2):**
   ```powershell
   mvn clean test
   ```
5. **Postman Collection:** Import [`postman/JWT_springboot3.postman_collection.json`](postman/JWT_springboot3.postman_collection.json).

---

## 3. Bảng API & Trang giao diện

| Phương thức | Đường dẫn | Xác thực | Mô tả | Mã phản hồi |
| --- | --- | --- | --- | --- |
| `POST` | `/auth/signup` | Public | Đăng ký tài khoản (gán avatar mặc định, không lộ `password`) | `200`, `409` |
| `POST` | `/auth/login` | Public | Đăng nhập, trả Access Token JSON + cookie `refresh_token` (`HttpOnly`, `SameSite=Strict`, `Path=/auth`) | `200`, `401` |
| `POST` | `/auth/refresh` | Cookie `refresh_token` | Xoay vòng refresh token, blacklist access token cũ; dùng lại token cũ thu hồi cả `family_id` | `200`, `401` |
| `POST` | `/auth/logout` | Cookie / Bearer | Thu hồi phiên hiện tại, blacklist access token đi kèm, xóa cookie | `200` |
| `POST` | `/auth/logout-all` | **Bearer JWT** | Thu hồi toàn bộ phiên đang hoạt động của user và xóa cookie | `200`, `401`, `403` |
| `GET` | `/users/me` | **Bearer JWT** | Lấy thông tin người dùng hiện tại | `200`, `401`, `403` |
| `GET` | `/users`, `/users/` | **Bearer JWT** | Lấy danh sách toàn bộ người dùng | `200`, `401`, `403` |
| `GET` | `/login`, `/user/profile` | Public (View) | Giao diện Thymeleaf + Bootstrap 5 gọi AJAX qua `mainjs.js` | `200` |

---

## 4. Ảnh chụp kết quả kiểm thử (`docs/screenshots/`)

Hiện thư mục `docs/screenshots/` chưa có file ảnh nào trong repository. Khi chụp xong, lưu ảnh vào `docs/screenshots/` và chèn vào mục này:
- `01-mvn-test.png` — Kết quả chạy `mvn clean test` (7/7 pass)
- `02-postman-signup-login.png` — Postman `POST /auth/signup` và `POST /auth/login` (kèm cookie `refresh_token` HttpOnly)
- `03-postman-users-me.png` — Postman `GET /users/me` (403 khi không token, 200 khi đúng token, 401 khi sai/hết hạn)
- `04-postman-refresh-reuse.png` — Postman `POST /auth/refresh` xoay vòng và phát hiện dùng lại refresh token cũ (401)
- `05-postman-logout.png` — Postman `POST /auth/logout` / `POST /auth/logout-all` và kiểm tra token bị từ chối (401)
- `06-ui-login-profile.png` — Giao diện trình duyệt `/login` và `/user/profile` trên `http://localhost:8005`

---

## 5. Điểm khác so với slide

1. **`User.images` bị `null` khi signup:** Gán mặc định `/images/default-avatar.png` và bổ sung file ảnh thật trong `static/images/`.
2. **Hard-code hạn JWT 30 giờ:** Dùng `security.jwt.expiration-time` (`3600000 ms` = 1 giờ) khớp với `expiresIn`.
3. **Lộ password hash trong JSON:** Thêm `@JsonIgnore` cho `password` và `getPassword()`.
4. **Lỗi 404 với `GET /users` (không có `/` cuối):** Map `@GetMapping({"", "/"})` trong `UserController`.
5. **Đường dẫn chuẩn là `/users/me`:** Sửa lỗi ghi nhầm `/user/me` trên ảnh test slide 29.
6. **Mã lỗi HTTP trong `GlobalExceptionHandler`:** Trả đúng `401` cho sai mật khẩu và mọi lỗi JWT (sai chữ ký, sai định dạng, hết hạn, bị thu hồi); `403` cho khóa tài khoản / không đủ quyền / thiếu token; không gọi `printStackTrace()`.
7. **Sửa lỗi `mainjs.js` & giao diện:** Chỉ gọi `/users/me` ở trang profile; sửa `error: function(e)`; thêm `#feedback`; khớp `id="logout"`; dùng `.text()` tránh XSS; tự gọi `/auth/refresh` khi gặp `401` và chuyển về `/login` khi gặp `403`.
8. **Bỏ `AntPathRequestMatcher` deprecated:** Dùng string matcher `"/images/**"`, `"/css/**"`, `"/js/**"` trong `SecurityConfiguration`.
9. **Trùng email khi đăng ký trả `409 Conflict`:** Không để văng `500`.
10. **Bảo mật & nâng cấp Phần 2–3:** Đọc cấu hình từ biến môi trường (không commit secret/mật khẩu), chuyển sang `nimbus-jose-jwt 10.11.1`, bổ sung Refresh Token + thu hồi token trong database.
11. **Đổi CSDL runtime trên `main` sang SQL Server 2022 (`mssql-jdbc`):** Do máy cục bộ cài sẵn SQL Server 2022 (không có MySQL); 3 tag/nhánh giai đoạn vẫn giữ MySQL.
