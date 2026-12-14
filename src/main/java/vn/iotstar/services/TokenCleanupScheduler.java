package vn.iotstar.services;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;
import vn.iotstar.repository.RefreshTokenRepository;
import vn.iotstar.repository.RevokedAccessTokenRepository;

import java.time.Instant;

@Component
public class TokenCleanupScheduler {

    private static final Logger log = LoggerFactory.getLogger(TokenCleanupScheduler.class);

    private final RefreshTokenRepository refreshTokenRepository;
    private final RevokedAccessTokenRepository revokedAccessTokenRepository;

    public TokenCleanupScheduler(
            RefreshTokenRepository refreshTokenRepository,
            RevokedAccessTokenRepository revokedAccessTokenRepository
    ) {
        this.refreshTokenRepository = refreshTokenRepository;
        this.revokedAccessTokenRepository = revokedAccessTokenRepository;
    }

    @Scheduled(fixedRateString = "${security.jwt.cleanup-interval-ms:3600000}")
    @Transactional
    public void purgeExpiredTokens() {
        Instant now = Instant.now();
        int deletedRefresh = refreshTokenRepository.deleteAllExpiredBefore(now);
        int deletedRevoked = revokedAccessTokenRepository.deleteAllExpiredBefore(now);
        if (deletedRefresh > 0 || deletedRevoked > 0) {
            log.info("Purged {} expired refresh tokens and {} expired revoked access tokens",
                    deletedRefresh, deletedRevoked);
        }
    }
}
