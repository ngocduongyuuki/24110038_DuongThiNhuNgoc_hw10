package vn.iotstar.services;

import com.nimbusds.jwt.JWTClaimsSet;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import vn.iotstar.entity.RefreshToken;
import vn.iotstar.entity.User;
import vn.iotstar.exception.JwtAuthenticationException;
import vn.iotstar.repository.RefreshTokenRepository;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;

@Service
public class RefreshTokenService {

    public static final String REFRESH_COOKIE_NAME = "refresh_token";
    private static final int REFRESH_TOKEN_BYTES = 32; // 256 bits

    private final SecureRandom secureRandom = new SecureRandom();
    private final RefreshTokenRepository refreshTokenRepository;
    private final TokenBlacklistService tokenBlacklistService;
    private final JwtService jwtService;

    @Value("${security.jwt.refresh-expiration-time:604800000}")
    private long refreshExpirationMs;

    @Value("${security.jwt.refresh-cookie-secure:false}")
    private boolean refreshCookieSecure;

    public RefreshTokenService(
            RefreshTokenRepository refreshTokenRepository,
            TokenBlacklistService tokenBlacklistService,
            JwtService jwtService
    ) {
        this.refreshTokenRepository = refreshTokenRepository;
        this.tokenBlacklistService = tokenBlacklistService;
        this.jwtService = jwtService;
    }

    public record TokenPairResult(String accessToken, long expiresIn, ResponseCookie refreshCookie) {
    }

    @Transactional
    public TokenPairResult issueNewSession(User user) {
        String familyId = UUID.randomUUID().toString();
        return createTokenPairInFamily(user, familyId);
    }

    @Transactional(noRollbackFor = JwtAuthenticationException.class)
    public TokenPairResult rotateRefreshToken(String rawRefreshToken) {
        if (rawRefreshToken == null || rawRefreshToken.isBlank()) {
            throw new JwtAuthenticationException("Refresh token is missing");
        }

        String tokenHash = sha256Hex(rawRefreshToken);
        RefreshToken existing = refreshTokenRepository.findByTokenHashForUpdate(tokenHash)
                .orElseThrow(() -> new JwtAuthenticationException("Invalid refresh token"));

        Instant now = Instant.now();

        // Reuse detection: token was already revoked -> revoke entire family and COMMIT
        if (existing.getRevokedAt() != null) {
            revokeFamily(existing.getFamilyId(), now);
            throw new JwtAuthenticationException("Refresh token reuse detected. Session revoked.");
        }

        // Expiration check
        if (!existing.getExpiresAt().isAfter(now)) {
            refreshTokenRepository.revokeIfActive(existing.getId(), now);
            throw new JwtAuthenticationException("Refresh token has expired");
        }

        // Atomic conditional update to guarantee only one concurrent refresh succeeds
        int updated = refreshTokenRepository.revokeIfActive(existing.getId(), now);
        if (updated != 1) {
            revokeFamily(existing.getFamilyId(), now);
            throw new JwtAuthenticationException("Refresh token has already been used");
        }

        // Blacklist the old access token associated with this refresh token
        tokenBlacklistService.revokeAccessToken(existing.getAccessJti(), existing.getAccessExpiresAt());

        // Issue new access + refresh token pair in the same family
        User user = existing.getUser();
        JwtService.GeneratedAccessToken newAccess = jwtService.generateAccessToken(user);
        String newRawRefresh = generateRandomToken();
        RefreshToken newRefreshEntity = RefreshToken.builder()
                .tokenHash(sha256Hex(newRawRefresh))
                .user(user)
                .familyId(existing.getFamilyId())
                .accessJti(newAccess.jti())
                .accessExpiresAt(newAccess.expiresAt())
                .createdAt(now)
                .expiresAt(now.plusMillis(refreshExpirationMs))
                .build();

        RefreshToken savedNew = refreshTokenRepository.saveAndFlush(newRefreshEntity);
        refreshTokenRepository.updateReplacedById(existing.getId(), savedNew.getId());

        return new TokenPairResult(
                newAccess.token(),
                jwtService.getExpirationTime(),
                buildRefreshCookie(newRawRefresh)
        );
    }

    @Transactional
    public void logout(String rawRefreshToken, String bearerToken) {
        Instant now = Instant.now();

        if (rawRefreshToken != null && !rawRefreshToken.isBlank()) {
            String tokenHash = sha256Hex(rawRefreshToken);
            refreshTokenRepository.findByTokenHash(tokenHash).ifPresent(rt -> {
                if (rt.getRevokedAt() == null) {
                    rt.setRevokedAt(now);
                    refreshTokenRepository.save(rt);
                }
                tokenBlacklistService.revokeAccessToken(rt.getAccessJti(), rt.getAccessExpiresAt());
            });
        }

        blacklistBearerIfValid(bearerToken);
    }

    @Transactional
    public void logoutAll(User user, String bearerToken) {
        Instant now = Instant.now();
        List<RefreshToken> activeTokens = refreshTokenRepository.findByUserIdAndRevokedAtIsNull(user.getId());
        for (RefreshToken rt : activeTokens) {
            rt.setRevokedAt(now);
            tokenBlacklistService.revokeAccessToken(rt.getAccessJti(), rt.getAccessExpiresAt());
        }
        refreshTokenRepository.saveAll(activeTokens);

        blacklistBearerIfValid(bearerToken);
    }

    public ResponseCookie buildRefreshCookie(String rawRefreshToken) {
        return ResponseCookie.from(REFRESH_COOKIE_NAME, rawRefreshToken)
                .httpOnly(true)
                .secure(refreshCookieSecure)
                .path("/auth")
                .sameSite("Strict")
                .maxAge(Duration.ofMillis(refreshExpirationMs))
                .build();
    }

    public ResponseCookie buildClearRefreshCookie() {
        return ResponseCookie.from(REFRESH_COOKIE_NAME, "")
                .httpOnly(true)
                .secure(refreshCookieSecure)
                .path("/auth")
                .sameSite("Strict")
                .maxAge(0)
                .build();
    }

    private TokenPairResult createTokenPairInFamily(User user, String familyId) {
        Instant now = Instant.now();
        JwtService.GeneratedAccessToken access = jwtService.generateAccessToken(user);
        String rawRefresh = generateRandomToken();

        RefreshToken entity = RefreshToken.builder()
                .tokenHash(sha256Hex(rawRefresh))
                .user(user)
                .familyId(familyId)
                .accessJti(access.jti())
                .accessExpiresAt(access.expiresAt())
                .createdAt(now)
                .expiresAt(now.plusMillis(refreshExpirationMs))
                .build();
        refreshTokenRepository.save(entity);

        return new TokenPairResult(
                access.token(),
                jwtService.getExpirationTime(),
                buildRefreshCookie(rawRefresh)
        );
    }

    private void revokeFamily(String familyId, Instant now) {
        List<RefreshToken> familyTokens = refreshTokenRepository.findByFamilyId(familyId);
        for (RefreshToken token : familyTokens) {
            if (token.getRevokedAt() == null) {
                token.setRevokedAt(now);
            }
            tokenBlacklistService.revokeAccessToken(token.getAccessJti(), token.getAccessExpiresAt());
        }
        refreshTokenRepository.saveAllAndFlush(familyTokens);
    }

    private void blacklistBearerIfValid(String bearerToken) {
        if (bearerToken == null || bearerToken.isBlank()) {
            return;
        }
        try {
            JWTClaimsSet claims = jwtService.validateAndExtractClaims(bearerToken);
            if (claims.getJWTID() != null && claims.getExpirationTime() != null) {
                tokenBlacklistService.revokeAccessToken(claims.getJWTID(), claims.getExpirationTime().toInstant());
            }
        } catch (JwtAuthenticationException ignored) {
            // Expired or invalid access token does not need blacklisting on logout
        }
    }

    private String generateRandomToken() {
        byte[] bytes = new byte[REFRESH_TOKEN_BYTES];
        secureRandom.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    public static String sha256Hex(String value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(value.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 algorithm not available", e);
        }
    }
}
