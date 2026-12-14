package vn.iotstar.services;

import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import vn.iotstar.entity.RevokedAccessToken;
import vn.iotstar.repository.RevokedAccessTokenRepository;

import java.time.Instant;

@Service
public class TokenBlacklistService {

    private final RevokedAccessTokenRepository revokedAccessTokenRepository;

    public TokenBlacklistService(RevokedAccessTokenRepository revokedAccessTokenRepository) {
        this.revokedAccessTokenRepository = revokedAccessTokenRepository;
    }

    public boolean isRevoked(String jti) {
        if (jti == null || jti.isBlank()) {
            return false;
        }
        return revokedAccessTokenRepository.existsByJti(jti);
    }

    @Transactional
    public void revokeAccessToken(String jti, Instant expiresAt) {
        if (jti == null || jti.isBlank() || expiresAt == null) {
            return;
        }
        if (!expiresAt.isAfter(Instant.now())) {
            return;
        }
        if (revokedAccessTokenRepository.existsByJti(jti)) {
            return;
        }
        try {
            revokedAccessTokenRepository.save(
                    RevokedAccessToken.builder()
                            .jti(jti)
                            .expiresAt(expiresAt)
                            .build()
            );
        } catch (DataIntegrityViolationException ignored) {
            // Concurrent insert of the same jti is already revoked
        }
    }
}
