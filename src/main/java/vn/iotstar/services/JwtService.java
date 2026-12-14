package vn.iotstar.services;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import jakarta.annotation.PostConstruct;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;
import vn.iotstar.exception.JwtAuthenticationException;

import java.text.ParseException;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

@Service
public class JwtService {

    @Value("${security.jwt.secret-key}")
    private String secretKey;

    @Value("${security.jwt.expiration-time}")
    private long jwtExpiration;

    @Value("${security.jwt.issuer:jwt-springboot3}")
    private String jwtIssuer;

    private byte[] secretKeyBytes;

    @PostConstruct
    void init() {
        this.secretKeyBytes = Base64.getDecoder().decode(secretKey);
        if (this.secretKeyBytes.length < 32) {
            throw new IllegalStateException("JWT secret key must be at least 32 bytes (256 bits) after Base64 decoding");
        }
    }

    public String extractUsername(String token) {
        return validateAndExtractClaims(token).getSubject();
    }

    public String extractJti(String token) {
        return validateAndExtractClaims(token).getJWTID();
    }

    public Date extractExpiration(String token) {
        return validateAndExtractClaims(token).getExpirationTime();
    }

    public record GeneratedAccessToken(String token, String jti, Instant expiresAt) {
    }

    public GeneratedAccessToken generateAccessToken(UserDetails userDetails) {
        return generateAccessToken(new HashMap<>(), userDetails);
    }

    public GeneratedAccessToken generateAccessToken(Map<String, Object> extraClaims, UserDetails userDetails) {
        return buildAccessToken(extraClaims, userDetails, jwtExpiration);
    }

    public String generateToken(UserDetails userDetails) {
        return generateAccessToken(new HashMap<>(), userDetails).token();
    }

    public String generateToken(Map<String, Object> extraClaims, UserDetails userDetails) {
        return generateAccessToken(extraClaims, userDetails).token();
    }

    public long getExpirationTime() {
        return jwtExpiration;
    }

    private GeneratedAccessToken buildAccessToken(
            Map<String, Object> extraClaims,
            UserDetails userDetails,
            long expiration
    ) {
        Date now = new Date();
        Date expiryDate = new Date(now.getTime() + expiration);
        String jti = UUID.randomUUID().toString();

        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.HS256)
                .type(JOSEObjectType.JWT)
                .build();

        JWTClaimsSet.Builder claimsBuilder = new JWTClaimsSet.Builder()
                .subject(userDetails.getUsername())
                .issuer(jwtIssuer)
                .issueTime(now)
                .expirationTime(expiryDate)
                .jwtID(jti);

        if (extraClaims != null) {
            extraClaims.forEach(claimsBuilder::claim);
        }

        SignedJWT signedJWT = new SignedJWT(header, claimsBuilder.build());
        try {
            signedJWT.sign(new MACSigner(secretKeyBytes));
            return new GeneratedAccessToken(signedJWT.serialize(), jti, expiryDate.toInstant());
        } catch (JOSEException e) {
            throw new JwtAuthenticationException("Failed to sign JWT token", e);
        }
    }

    public JWTClaimsSet validateAndExtractClaims(String token) {
        try {
            // 1. Parse JWT
            SignedJWT signedJWT = SignedJWT.parse(token);

            // 2. Enforce exact HS256 algorithm
            JWSAlgorithm alg = signedJWT.getHeader().getAlgorithm();
            if (!JWSAlgorithm.HS256.equals(alg)) {
                throw new JwtAuthenticationException("Unsupported JWT algorithm");
            }

            // 3. Verify HMAC signature
            if (!signedJWT.verify(new MACVerifier(secretKeyBytes))) {
                throw new JwtAuthenticationException("The JWT signature is invalid");
            }

            JWTClaimsSet claims = signedJWT.getJWTClaimsSet();

            // 4. Verify exp exists and is not expired (SignedJWT.verify() does NOT check exp)
            Date expirationTime = claims.getExpirationTime();
            if (expirationTime == null || !expirationTime.after(new Date())) {
                throw new JwtAuthenticationException("The JWT token has expired");
            }

            // 5. Verify issuer matches expected value
            if (!jwtIssuer.equals(claims.getIssuer())) {
                throw new JwtAuthenticationException("Invalid JWT issuer");
            }

            // 6. Verify subject and jti exist
            if (claims.getSubject() == null || claims.getSubject().isBlank()) {
                throw new JwtAuthenticationException("Missing JWT subject");
            }
            if (claims.getJWTID() == null || claims.getJWTID().isBlank()) {
                throw new JwtAuthenticationException("Missing JWT id (jti)");
            }

            return claims;
        } catch (JwtAuthenticationException e) {
            throw e;
        } catch (ParseException | JOSEException e) {
            throw new JwtAuthenticationException("Invalid JWT token", e);
        }
    }

    public boolean isTokenValid(String token, UserDetails userDetails) {
        JWTClaimsSet claims = validateAndExtractClaims(token);
        return claims.getSubject().equals(userDetails.getUsername());
    }
}
