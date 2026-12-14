package vn.iotstar;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import vn.iotstar.entity.User;
import vn.iotstar.models.LoginUserModel;
import vn.iotstar.models.RegisterUserModel;
import vn.iotstar.repository.UserRepository;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.Date;
import java.util.UUID;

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

    @BeforeEach
    void setUp() {
        userRepository.deleteAll();
    }

    @Test
    void signupLoginAndNimbusJwtValidation_workAsExpected() throws Exception {
        RegisterUserModel register = new RegisterUserModel("student@hcmute.edu.vn", "Pass123456", "Nguyen Van A");

        // 1. Signup succeeds, sets default avatar, does not leak password
        mockMvc.perform(post("/auth/signup")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(register)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("student@hcmute.edu.vn"))
                .andExpect(jsonPath("$.images").value(User.DEFAULT_AVATAR))
                .andExpect(jsonPath("$.password").doesNotExist());

        // 2. Duplicate email returns 409 Conflict
        mockMvc.perform(post("/auth/signup")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(register)))
                .andExpect(status().isConflict());

        // 3. Wrong password returns 401
        LoginUserModel wrongLogin = new LoginUserModel("student@hcmute.edu.vn", "WrongPass");
        mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(wrongLogin)))
                .andExpect(status().isUnauthorized());

        // 4. Correct login returns token and expiresIn = 3600000
        LoginUserModel validLogin = new LoginUserModel("student@hcmute.edu.vn", "Pass123456");
        MvcResult loginResult = mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(validLogin)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token").isNotEmpty())
                .andExpect(jsonPath("$.expiresIn").value(3600000))
                .andReturn();

        JsonNode loginJson = objectMapper.readTree(loginResult.getResponse().getContentAsString());
        String token = loginJson.get("token").asText();

        // Verify Nimbus token header & claims
        SignedJWT parsed = SignedJWT.parse(token);
        assertThat(parsed.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.HS256);
        assertThat(parsed.getHeader().getType()).isEqualTo(JOSEObjectType.JWT);
        JWTClaimsSet claims = parsed.getJWTClaimsSet();
        assertThat(claims.getSubject()).isEqualTo("student@hcmute.edu.vn");
        assertThat(claims.getIssuer()).isEqualTo("jwt-springboot3");
        assertThat(claims.getJWTID()).isNotBlank();
        assertThat(claims.getExpirationTime().getTime() - claims.getIssueTime().getTime()).isEqualTo(3600000L);

        // 5. /users/me without token -> 403
        mockMvc.perform(get("/users/me"))
                .andExpect(status().isForbidden());

        // 6. /users/me with valid token -> 200
        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("student@hcmute.edu.vn"))
                .andExpect(jsonPath("$.password").doesNotExist());

        // 7. /users and /users/ -> 200
        mockMvc.perform(get("/users")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].email").value("student@hcmute.edu.vn"));

        mockMvc.perform(get("/users/")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk());

        // 8. Garbage token -> 401
        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer not-a-valid-jwt"))
                .andExpect(status().isUnauthorized());

        // 9. Tampered signature token -> 401
        String tampered = token.substring(0, token.length() - 2) + (token.endsWith("AA") ? "BB" : "AA");
        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + tampered))
                .andExpect(status().isUnauthorized());

        byte[] keyBytes = Base64.getDecoder().decode(TEST_SECRET_BASE64);

        // 10. Expired token -> 401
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
                        .header("Authorization", "Bearer " + expiredJwt.serialize()))
                .andExpect(status().isUnauthorized());

        // 11. Wrong algorithm (HS384 instead of HS256) -> 401
        SignedJWT hs384Jwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.HS384).type(JOSEObjectType.JWT).build(),
                new JWTClaimsSet.Builder()
                        .subject("student@hcmute.edu.vn")
                        .issuer("jwt-springboot3")
                        .issueTime(new Date())
                        .expirationTime(new Date(System.currentTimeMillis() + 3600_000L))
                        .jwtID(UUID.randomUUID().toString())
                        .build()
        );
        hs384Jwt.sign(new MACSigner(keyBytes));
        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + hs384Jwt.serialize()))
                .andExpect(status().isUnauthorized());

        // 12. Wrong issuer -> 401
        SignedJWT wrongIssuerJwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.HS256).type(JOSEObjectType.JWT).build(),
                new JWTClaimsSet.Builder()
                        .subject("student@hcmute.edu.vn")
                        .issuer("evil-issuer")
                        .issueTime(new Date())
                        .expirationTime(new Date(System.currentTimeMillis() + 3600_000L))
                        .jwtID(UUID.randomUUID().toString())
                        .build()
        );
        wrongIssuerJwt.sign(new MACSigner(keyBytes));
        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + wrongIssuerJwt.serialize()))
                .andExpect(status().isUnauthorized());

        // 13. Missing expiration -> 401
        SignedJWT noExpJwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.HS256).type(JOSEObjectType.JWT).build(),
                new JWTClaimsSet.Builder()
                        .subject("student@hcmute.edu.vn")
                        .issuer("jwt-springboot3")
                        .issueTime(new Date())
                        .jwtID(UUID.randomUUID().toString())
                        .build()
        );
        noExpJwt.sign(new MACSigner(keyBytes));
        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + noExpJwt.serialize()))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void publicViewsAndStaticAssets_areAccessibleWithoutAuth() throws Exception {
        mockMvc.perform(get("/login")).andExpect(status().isOk());
        mockMvc.perform(get("/user/profile")).andExpect(status().isOk());
        mockMvc.perform(get("/images/default-avatar.png")).andExpect(status().isOk());
        mockMvc.perform(get("/js/mainjs.js")).andExpect(status().isOk());
    }
}
