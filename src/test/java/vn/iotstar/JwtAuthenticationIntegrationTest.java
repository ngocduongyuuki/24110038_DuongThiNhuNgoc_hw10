package vn.iotstar;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import vn.iotstar.entity.RefreshToken;
import vn.iotstar.entity.RevokedAccessToken;
import vn.iotstar.entity.User;
import vn.iotstar.models.LoginUserModel;
import vn.iotstar.models.RegisterUserModel;
import vn.iotstar.repository.RefreshTokenRepository;
import vn.iotstar.repository.RevokedAccessTokenRepository;
import vn.iotstar.repository.UserRepository;
import vn.iotstar.services.RefreshTokenService;
import vn.iotstar.services.TokenCleanupScheduler;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class JwtAuthenticationIntegrationTest {

    private static final String TEST_SECRET_BASE64 = generateRandomBase64Secret();

    private static String generateRandomBase64Secret() {
        byte[] bytes = new byte[48];
        new SecureRandom().nextBytes(bytes);
        return Base64.getEncoder().encodeToString(bytes);
    }

    @DynamicPropertySource
    static void jwtProperties(DynamicPropertyRegistry registry) {
        registry.add("security.jwt.secret-key", () -> TEST_SECRET_BASE64);
    }

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private RefreshTokenRepository refreshTokenRepository;

    @Autowired
    private RevokedAccessTokenRepository revokedAccessTokenRepository;

    @Autowired
    private TokenCleanupScheduler tokenCleanupScheduler;

    @BeforeEach
    void setUp() {
        refreshTokenRepository.deleteAll();
        revokedAccessTokenRepository.deleteAll();
        userRepository.deleteAll();
    }

    private record LoginTokens(String accessToken, Cookie refreshCookie, String setCookieHeader) {
    }

    private void signupUser(String email, String password, String fullName) throws Exception {
        RegisterUserModel register = new RegisterUserModel(email, password, fullName);
        mockMvc.perform(post("/auth/signup")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(register)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value(email))
                .andExpect(jsonPath("$.images").value(User.DEFAULT_AVATAR))
                .andExpect(jsonPath("$.password").doesNotExist());
    }

    private LoginTokens loginUser(String email, String password) throws Exception {
        LoginUserModel login = new LoginUserModel(email, password);
        MvcResult result = mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(login)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token").isNotEmpty())
                .andExpect(jsonPath("$.expiresIn").value(3600000))
                .andExpect(jsonPath("$.refreshToken").doesNotExist())
                .andReturn();

        JsonNode json = objectMapper.readTree(result.getResponse().getContentAsString());
        String accessToken = json.get("token").asText();
        String setCookie = result.getResponse().getHeader(HttpHeaders.SET_COOKIE);
        Cookie cookie = extractRefreshCookie(setCookie);
        return new LoginTokens(accessToken, cookie, setCookie);
    }

    private Cookie extractRefreshCookie(String setCookieHeader) {
        assertThat(setCookieHeader).isNotNull();
        String firstPart = setCookieHeader.split(";")[0];
        String[] kv = firstPart.split("=", 2);
        assertThat(kv[0].trim()).isEqualTo(RefreshTokenService.REFRESH_COOKIE_NAME);
        return new Cookie(kv[0].trim(), kv[1].trim());
    }

    @Test
    void test1And2_signupLoginAndProtectedEndpointsValidation() throws Exception {
        signupUser("student@hcmute.edu.vn", "Pass123456", "Nguyen Van A");

        // Duplicate email -> 409
        RegisterUserModel duplicate = new RegisterUserModel("student@hcmute.edu.vn", "Pass123456", "Duplicate");
        mockMvc.perform(post("/auth/signup")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(duplicate)))
                .andExpect(status().isConflict());

        // Wrong password -> 401
        LoginUserModel wrongLogin = new LoginUserModel("student@hcmute.edu.vn", "WrongPass");
        mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(wrongLogin)))
                .andExpect(status().isUnauthorized());

        // Valid login -> 200 + HttpOnly SameSite=Strict Path=/auth refresh cookie
        LoginTokens tokens = loginUser("student@hcmute.edu.vn", "Pass123456");
        assertThat(tokens.setCookieHeader())
                .contains("HttpOnly")
                .contains("SameSite=Strict")
                .contains("Path=/auth");

        // Verify token claims via Nimbus
        SignedJWT parsed = SignedJWT.parse(tokens.accessToken());
        assertThat(parsed.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.HS256);
        assertThat(parsed.getHeader().getType()).isEqualTo(JOSEObjectType.JWT);
        assertThat(parsed.getJWTClaimsSet().getSubject()).isEqualTo("student@hcmute.edu.vn");
        assertThat(parsed.getJWTClaimsSet().getIssuer()).isEqualTo("jwt-springboot3");
        assertThat(parsed.getJWTClaimsSet().getJWTID()).isNotBlank();

        // /users/me without token -> 403
        mockMvc.perform(get("/users/me"))
                .andExpect(status().isForbidden());

        // /users/me with valid token -> 200
        mockMvc.perform(get("/users/me")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + tokens.accessToken()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("student@hcmute.edu.vn"))
                .andExpect(jsonPath("$.password").doesNotExist());

        // /users and /users/ -> 200
        mockMvc.perform(get("/users")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + tokens.accessToken()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].email").value("student@hcmute.edu.vn"));
        mockMvc.perform(get("/users/")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + tokens.accessToken()))
                .andExpect(status().isOk());

        // Garbage token -> 401
        mockMvc.perform(get("/users/me")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer garbage-token"))
                .andExpect(status().isUnauthorized());

        // Tampered token -> 401
        String tampered = tokens.accessToken().substring(0, tokens.accessToken().length() - 2)
                + (tokens.accessToken().endsWith("AA") ? "BB" : "AA");
        mockMvc.perform(get("/users/me")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + tampered))
                .andExpect(status().isUnauthorized());

        // Expired token -> 401
        byte[] keyBytes = Base64.getDecoder().decode(TEST_SECRET_BASE64);
        SignedJWT expiredJwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.HS256).type(JOSEObjectType.JWT).build(),
                new JWTClaimsSet.Builder()
                        .subject("student@hcmute.edu.vn")
                        .issuer("jwt-springboot3")
                        .issueTime(new Date(System.currentTimeMillis() - 7200_000L))
                        .expirationTime(new Date(System.currentTimeMillis() - 3600_000L))
                        .jwtID(UUID.randomUUID().toString())
                        .build()
        );
        expiredJwt.sign(new MACSigner(keyBytes));
        mockMvc.perform(get("/users/me")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + expiredJwt.serialize()))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void test3_refreshRotatesTokensAndBlacklistsOldAccessToken() throws Exception {
        signupUser("refresh@hcmute.edu.vn", "Pass123456", "Refresh User");
        LoginTokens initial = loginUser("refresh@hcmute.edu.vn", "Pass123456");

        // Build an expired access token to verify JwtAuthenticationFilter skips /auth/refresh
        byte[] keyBytes = Base64.getDecoder().decode(TEST_SECRET_BASE64);
        SignedJWT expiredJwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.HS256).type(JOSEObjectType.JWT).build(),
                new JWTClaimsSet.Builder()
                        .subject("refresh@hcmute.edu.vn")
                        .issuer("jwt-springboot3")
                        .issueTime(new Date(System.currentTimeMillis() - 7200_000L))
                        .expirationTime(new Date(System.currentTimeMillis() - 3600_000L))
                        .jwtID(UUID.randomUUID().toString())
                        .build()
        );
        expiredJwt.sign(new MACSigner(keyBytes));

        MvcResult refreshResult = mockMvc.perform(post("/auth/refresh")
                        .cookie(initial.refreshCookie())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + expiredJwt.serialize()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token").isNotEmpty())
                .andReturn();

        String newAccessToken = objectMapper.readTree(refreshResult.getResponse().getContentAsString())
                .get("token").asText();
        assertThat(newAccessToken).isNotEqualTo(initial.accessToken());

        // Old access token must be rejected (blacklisted jti) -> 401
        mockMvc.perform(get("/users/me")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + initial.accessToken()))
                .andExpect(status().isUnauthorized());

        // New access token works -> 200
        mockMvc.perform(get("/users/me")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + newAccessToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("refresh@hcmute.edu.vn"));
    }

    @Test
    void test4_reusingRevokedRefreshTokenRevokesEntireFamilyAndCommits() throws Exception {
        signupUser("reuse@hcmute.edu.vn", "Pass123456", "Reuse User");
        LoginTokens initial = loginUser("reuse@hcmute.edu.vn", "Pass123456");

        // First legitimate refresh
        MvcResult refreshResult = mockMvc.perform(post("/auth/refresh")
                        .cookie(initial.refreshCookie()))
                .andExpect(status().isOk())
                .andReturn();

        String newAccessToken = objectMapper.readTree(refreshResult.getResponse().getContentAsString())
                .get("token").asText();
        Cookie newRefreshCookie = extractRefreshCookie(refreshResult.getResponse().getHeader(HttpHeaders.SET_COOKIE));

        // Reuse the OLD refresh token -> must return 401 AND revoke entire family (committed!)
        mockMvc.perform(post("/auth/refresh")
                        .cookie(initial.refreshCookie()))
                .andExpect(status().isUnauthorized());

        // Verify the NEW refresh token in the same family is ALSO revoked -> 401
        mockMvc.perform(post("/auth/refresh")
                        .cookie(newRefreshCookie))
                .andExpect(status().isUnauthorized());

        // Verify the NEW access token in the same family is ALSO revoked -> 401
        mockMvc.perform(get("/users/me")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + newAccessToken))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void testConcurrentRefresh_onlyOneRequestSucceeds() throws Exception {
        signupUser("concurrent@hcmute.edu.vn", "Pass123456", "Concurrent User");
        LoginTokens initial = loginUser("concurrent@hcmute.edu.vn", "Pass123456");

        CountDownLatch ready = new CountDownLatch(2);
        CountDownLatch start = new CountDownLatch(1);
        ExecutorService executor = Executors.newFixedThreadPool(2);

        try {
            var task = (java.util.concurrent.Callable<Integer>) () -> {
                ready.countDown();
                start.await();
                return mockMvc.perform(post("/auth/refresh")
                                .cookie(initial.refreshCookie()))
                        .andReturn()
                        .getResponse()
                        .getStatus();
            };

            Future<Integer> f1 = executor.submit(task);
            Future<Integer> f2 = executor.submit(task);
            ready.await();
            start.countDown();

            List<Integer> statuses = List.of(f1.get(), f2.get());
            assertThat(statuses).containsExactlyInAnyOrder(200, 401);
        } finally {
            executor.shutdownNow();
        }
    }

    @Test
    void test5_logoutAndLogoutAllInvalidateTokens() throws Exception {
        signupUser("logout@hcmute.edu.vn", "Pass123456", "Logout User");

        // --- Single session logout ---
        LoginTokens session1 = loginUser("logout@hcmute.edu.vn", "Pass123456");
        MvcResult logoutRes = mockMvc.perform(post("/auth/logout")
                        .cookie(session1.refreshCookie())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + session1.accessToken()))
                .andExpect(status().isOk())
                .andReturn();
        assertThat(logoutRes.getResponse().getHeader(HttpHeaders.SET_COOKIE)).contains("Max-Age=0");

        // After logout, access token -> 401 and refresh token -> 401
        mockMvc.perform(get("/users/me")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + session1.accessToken()))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(post("/auth/refresh")
                        .cookie(session1.refreshCookie()))
                .andExpect(status().isUnauthorized());

        // --- Logout-all requires authentication ---
        mockMvc.perform(post("/auth/logout-all"))
                .andExpect(status().isForbidden());

        // Login from two separate sessions
        LoginTokens sessionA = loginUser("logout@hcmute.edu.vn", "Pass123456");
        LoginTokens sessionB = loginUser("logout@hcmute.edu.vn", "Pass123456");

        // Call /auth/logout-all using session A
        mockMvc.perform(post("/auth/logout-all")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + sessionA.accessToken()))
                .andExpect(status().isOk());

        // Both session A and session B tokens must be rejected
        mockMvc.perform(get("/users/me")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + sessionA.accessToken()))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(get("/users/me")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + sessionB.accessToken()))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(post("/auth/refresh")
                        .cookie(sessionA.refreshCookie()))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(post("/auth/refresh")
                        .cookie(sessionB.refreshCookie()))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void cleanupScheduler_purgesOnlyExpiredRecords() throws Exception {
        signupUser("cleanup@hcmute.edu.vn", "Pass123456", "Cleanup User");
        User user = userRepository.findByEmail("cleanup@hcmute.edu.vn").orElseThrow();

        Instant now = Instant.now();
        refreshTokenRepository.save(RefreshToken.builder()
                .tokenHash(RefreshTokenService.sha256Hex("expired-refresh"))
                .user(user)
                .familyId(UUID.randomUUID().toString())
                .accessJti(UUID.randomUUID().toString())
                .accessExpiresAt(now.minusSeconds(60))
                .createdAt(now.minusSeconds(120))
                .expiresAt(now.minusSeconds(10))
                .build());
        refreshTokenRepository.save(RefreshToken.builder()
                .tokenHash(RefreshTokenService.sha256Hex("active-refresh"))
                .user(user)
                .familyId(UUID.randomUUID().toString())
                .accessJti(UUID.randomUUID().toString())
                .accessExpiresAt(now.plusSeconds(3600))
                .createdAt(now)
                .expiresAt(now.plusSeconds(3600))
                .build());

        revokedAccessTokenRepository.save(RevokedAccessToken.builder()
                .jti(UUID.randomUUID().toString())
                .expiresAt(now.minusSeconds(10))
                .build());
        revokedAccessTokenRepository.save(RevokedAccessToken.builder()
                .jti(UUID.randomUUID().toString())
                .expiresAt(now.plusSeconds(3600))
                .build());

        tokenCleanupScheduler.purgeExpiredTokens();

        assertThat(refreshTokenRepository.count()).isEqualTo(1);
        assertThat(revokedAccessTokenRepository.count()).isEqualTo(1);
    }

    @Test
    void publicViewsAndStaticAssets_areAccessibleWithoutAuth() throws Exception {
        mockMvc.perform(get("/login")).andExpect(status().isOk());
        mockMvc.perform(get("/user/profile")).andExpect(status().isOk());
        mockMvc.perform(get("/images/default-avatar.png")).andExpect(status().isOk());
        mockMvc.perform(get("/css/style.css")).andExpect(status().isOk());
        mockMvc.perform(get("/js/mainjs.js")).andExpect(status().isOk());
    }
}
